//! 路由与访问上下文：Ctx、Target 与 misc 出站。

#![allow(unused_imports)]

use crate::*;

/// 官方在握手阶段就写成功响应（`proxy/socks/protocol.go` 的 `handshake5`：先
/// `writeSocks5Response`，再由 dispatcher 拨号），所以 TCP 分支统一在这里回复，
/// 各 handler 之后一律用 `Reply::Silent`。
pub(crate) async fn write_conn_reply<C: AsyncWrite + Unpin>(
    client: &mut C,
    reply: Reply,
) -> io::Result<()> {
    use tokio::io::AsyncWriteExt as _;
    match reply {
        Reply::Socks { bnd } => match bnd {
            Some(addr) => socks::reply_addr(client, addr).await,
            None => socks::reply_ok(client).await,
        },
        Reply::Http200 => {
            client
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await
        }
        Reply::Silent => Ok(()),
    }
}

/// 入站侧在新建 TCP 隧道时如何应答。
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Reply {
    /// SOCKS5 success reply：`bnd` 是官方 `handshake5` 里填的 Gateway 地址（监听地址+端口）。
    Socks { bnd: Option<std::net::SocketAddr> },
    /// HTTP 代理的 `200 Connection established`。
    Http200,
    /// 无需发送：absolute-form 请求已经带上了完整的头。
    Silent,
}

/// 每连接分发器所需的全部信息；各入站共用。
impl Ctx {
    /// freedom 出站 tag 对应的 `streamSettings.sockopt`；`"direct"`（无出站归属）没有。
    pub(crate) fn freedom_sockopt(&self, tag: &str) -> Option<&config::Sockopt> {
        self.freedom_sockopts.get(tag)
    }

    /// `Some(None)` = 开了 obfs 但用默认头；`Some(Some(v))` = 自定义 request。
    pub(crate) fn freedom_obfs(&self, tag: &str) -> Option<&Option<serde_json::Value>> {
        self.freedom_obfs.get(tag)
    }

    pub(crate) fn freedom_proxyproto(&self, tag: &str) -> Option<u8> {
        self.freedom_proxyproto.get(tag).copied()
    }

    pub(crate) fn freedom_hop(&self, tag: &str) -> Option<&crate::sockopt::DialerHop> {
        self.freedom_dialers.get(tag).and_then(|h| h.as_ref())
    }

    pub(crate) fn freedom_dialer_tag<'a>(&'a self, tag: &'a str) -> Option<&'a str> {
        if self.freedom_dialer_tags.iter().any(|t| t == tag) {
            Some(tag)
        } else {
            None
        }
    }
}

pub(crate) struct Ctx {
    pub(crate) proxies: Vec<std::sync::Arc<ProxyOut>>,
    pub(crate) misc: Vec<(String, MiscOutbound)>,
    /// freedom 出站的 `settings.redirect`：直连流量发往这里。
    pub(crate) redirect: Option<(String, u16)>,
    pub(crate) freedom_tags: Vec<String>,
    /// 第一条配置的出站 tag，没有路由规则命中时使用。
    pub(crate) first_outbound: Option<String>,
    pub(crate) default_tag: String,
    pub(crate) router: Option<std::sync::Arc<route::Router>>,
    pub(crate) resolver: std::sync::Arc<dns::Resolver>,
    pub(crate) domain_strategy: String,
    /// freedom 的 `settings.finalRules`，合并覆盖到每个 freedom 出站上。
    pub(crate) final_rules: finalrule::RuleSet,
    /// freedom outbound `settings.fragment`（tag → 分段参数）。
    pub(crate) fragments: std::collections::HashMap<String, freedom_fragment::FragmentCfg>,
    /// freedom outbound `settings.noises`，合并后用于 UDP 首包前的噪声注入。
    pub(crate) noises: Vec<freedom_noise::NoiseCfg>,
    /// socks/mixed 入站里显式打开 `settings.udp` 的 tag（官方默认 false，关掉 UDP associate）。
    pub(crate) udp_tags: Vec<String>,
    /// socks/mixed 入站 UDP associate 的 `finalmask.filter`（udp 链），按 tag 索引。
    pub(crate) udp_filters:
        std::collections::HashMap<String, std::sync::Arc<maskfilter::MaskFilter>>,
    /// 出站 `sendThrough`（tag → 源地址规则），见 `send_through` 模块。
    pub(crate) send_throughs: std::collections::HashMap<String, send_through::SendThrough>,
    /// freedom 出站的 `streamSettings.sockopt`（tag → 选项）。官方 freedom 拿
    /// `session.StreamSettings.SocketSettings` 交给 `DialSystem`，所以 freedom 的
    /// mark/interface/domainStrategy/happyEyeballs 都是真的会生效的。
    pub(crate) freedom_sockopts: std::collections::HashMap<String, config::Sockopt>,
    /// freedom 出站的 `streamSettings.tcpSettings.header.type=http`（tag → request 原值）；
    /// 键存在即表示该出站要加 HTTP 伪装头，值 `None` 表示用内置模板。
    pub(crate) freedom_obfs: std::collections::HashMap<String, Option<serde_json::Value>>,
    /// freedom 出站 `streamSettings.finalmask.tcp` 里 `proxy-protocol` 的版本（按 tag）。
    pub(crate) freedom_proxyproto: std::collections::HashMap<String, u8>,
    /// freedom 出站里写了 `sockopt.dialerProxy` 的 tag → 解析好的跳板（`None` = tag 找不到）。
    pub(crate) freedom_dialers:
        std::collections::HashMap<String, Option<crate::sockopt::DialerHop>>,
    pub(crate) freedom_dialer_tags: Vec<String>,
    /// 入站 tag → sniffing 运行期配置（`enabled` 为 false 的不放进来）。
    pub(crate) sniffings: std::collections::HashMap<String, sniff::SniffCfg>,
    /// 协议为代理类（vless/vmess/trojan/ss/…）的入站 tag；
    /// freedom 的默认策略只对这类入站封锁私网地址。
    pub(crate) proxy_inbound_tags: Vec<String>,
}

/// `resolve_inner` 算出的最终路由判定：实际动作、是否命中规则、规则 tag。
/// access 摘要直接复用它，避免 `routing.script` 被执行两次（脚本里
/// `PickOutbound` 会推进 roundRobin，二次执行会让日志 outTag 与实际拨号成员不一致）。
pub(crate) type RouteDecision = (crate::route::Action, bool, Option<String>);

/// access / dispatcher 日志摘要：`(命中?, ruleTag, outTag, 选路失败原因)`。
/// 第 4 项只在 balancer 策略返回空 tag 且没有 `fallbackTag` 时有值（官方
/// `failed to pick route for <dest> > balancing strategy returns empty tag`）。
pub(crate) type RouteSummary = (bool, Option<String>, Option<String>, Option<String>);

/// 把 misc 出站映射为分发目标。Loopback 会以另一个入站 tag
/// 重新进入路由，而不是去拨号；深度上限用于打断
/// `outbound -> loopback -> 同一 outbound` 的环。
pub(crate) async fn target_of_misc(
    ctx: &Ctx,
    tag: &str,
    m: &MiscOutbound,
    req: &mut socks::Request,
    network: &str,
    meta: &crate::route::RouteMeta,
    depth: u8,
) -> Target {
    match m {
        // loopback 重新进路由时官方保留同一个 `routing.Context`（source/user/protocol 不变）。
        MiscOutbound::Loopback { inbound } if depth < 8 => {
            ctx.resolve_inner(req, inbound, network, meta, depth + 1)
                .await
                .0
        }
        MiscOutbound::Loopback { .. } => Target::Block,
        // tag 要一路带到拨号点：官方 `sendThrough` 是**每个出站**一份
        // （`OutboundDetourConfig.Build` → `SenderConfig.Via`），而不是按入站算。
        other => Target::Misc(other.clone(), tag.to_string()),
    }
}

pub(crate) enum Target {
    Block,
    /// 被 freedom `firewall`/`finalRules` 拒绝；与 xray 一样先回 `reply`（可能为空）、
    /// 再保持连接 `blockDelay` 时长后关闭。
    BlockDelay(finalrule::Gate),
    /// 批次 467：路由命中了不存在的出站 tag。官方在 dispatcher 层打
    /// `app/dispatcher: non existing outTag: <tag>`（Warning）后关掉 link；本仓在
    /// `resolve_inner` 里一般也按这个时点打。唯独 socks UDP ASSOCIATE 需要把这条 Warning
    /// 推迟到「首包四行之后」（`RouteMeta::defer_out_tag_warning`），此时用本变体把 tag 带回
    /// dispatcher，由调用方补日志；其余处理语义同 [`Target::Block`]。
    MissingTag(String),
    Direct,
    /// freedom 出站，但带自己的 tag：Xray 的出站统计是 per-tag 的，
    /// 这里必须按 tag 记，否则 v2rayN 的 `proxy` 桶永远是 0。
    DirectTag(String),
    Proxy(std::sync::Arc<ProxyOut>),
    /// 非代理出站 + 它自己的 tag（`sendThrough` 与 per-tag 统计都要按 tag 取）。
    Misc(MiscOutbound, String),
}

/// 仍然参与路由的非代理类出站。
#[derive(Clone, Debug)]
pub(crate) enum MiscOutbound {
    /// `blackhole`：可选地回一段固定响应，然后关闭。
    Blackhole { response: Option<String> },
    /// `loopback`：以另一个入站 tag 重新进入路由（从不拨号）。
    Loopback { inbound: String },
    /// `socks`：普通 SOCKS5 出站（目前只支持 TCP CONNECT）。
    Socks {
        addr: String,
        user: Option<String>,
        pass: Option<String>,
        /// 官方 `MuxConfig.Build`：`mux.enabled && concurrency > 0` 时开 mux 复用，
        /// `Some(n)` 是每 worker 允许的并发子流数。
        mux: Option<usize>,
    },
    /// `http`：HTTP CONNECT 出站，可选 Basic 凭据。
    Http {
        addr: String,
        user: Option<String>,
        pass: Option<String>,
        /// 同 `Socks::mux`。
        mux: Option<usize>,
    },
    /// `dns`: DNS 出站（A/AAAA 本地作答、其它按 `nonIPQuery` 处理）。
    Dns(std::sync::Arc<dns_out::DnsOutbound>),
    /// `hysteria`（Hysteria2 / QUIC + HTTP/3 鉴权），官方 `Network()` 只有 TCP。
    Hysteria(std::sync::Arc<hysteria::HysteriaOutbound>),
    /// `wireguard`: 用户态 netstack 出站（Noise + smoltcp）。
    Wireguard(std::sync::Arc<wireguard_out::WireguardOutbound>),
    /// `masque`：CONNECT-IP 隧道出站（一条隧道复用到所有会话）。
    Masque(std::sync::Arc<masque_out::MasqueOutbound>),
}

impl Ctx {
    /// 入站的 sniffing 配置（未开 `enabled` 的入站没有条目）。
    pub(crate) fn sniffing_for(&self, tag: &str) -> Option<&sniff::SniffCfg> {
        self.sniffings.get(tag)
    }

    /// 该直连出站是否有 freedom `fragment`；`direct`（未命名的默认出站）回落到默认 tag。
    pub(crate) fn fragment_for(&self, tag: &str) -> Option<freedom_fragment::FragmentCfg> {
        self.fragments
            .get(tag)
            .or_else(|| self.fragments.get(&self.default_tag))
            .or_else(|| self.fragments.values().next())
            .cloned()
    }

    /// 出站 `sendThrough` 的源地址：按 tag 取，缺省回落到 `default_tag`。
    // 按 tag 取 sendThrough 的非连接版，保留给后续调用方。
    #[allow(dead_code)]
    pub(crate) fn via_for(&self, tag: &str) -> Option<std::net::IpAddr> {
        self.send_throughs
            .get(tag)
            .or_else(|| self.send_throughs.get(&self.default_tag))
            .and_then(|s| s.resolve())
    }

    /// `sendThrough: origin` / `srcip` 要拿**这条入站连接**的本地地址 / 客户端源地址，
    /// 只能在每连接的调度入口算，`Ctx` 本身是共享的。
    pub(crate) fn via_for_conn(
        &self,
        tag: &str,
        local: Option<std::net::IpAddr>,
        source: Option<std::net::IpAddr>,
    ) -> Option<std::net::IpAddr> {
        send_through::pick_via(
            self.send_throughs
                .get(tag)
                .or_else(|| self.send_throughs.get(&self.default_tag)),
            local,
            source,
        )
    }

    /// 路由与 domainStrategy，与原先内联在 SOCKS 循环里的做法一致。
    pub(crate) async fn resolve(
        &self,
        req: &mut socks::Request,
        inbound_tag: &str,
        network: &str,
    ) -> Target {
        self.resolve_meta(
            req,
            inbound_tag,
            network,
            &crate::route::RouteMeta::default(),
        )
        .await
    }

    pub(crate) async fn resolve_meta(
        &self,
        req: &mut socks::Request,
        inbound_tag: &str,
        network: &str,
        meta: &crate::route::RouteMeta,
    ) -> Target {
        self.resolve_inner(req, inbound_tag, network, meta, 0)
            .await
            .0
    }

    /// 一次解析同时给出实际 [`Target`] 与日志摘要 `(hit, ruleTag, outTag)`。
    ///
    /// 批次 465：UDP 路径（socks UDP、dokodemo UDP）原先先 `resolve_meta` 选一次
    /// balancer 得到实际出站，再 `route_summary` 独立 `PickOutbound` 一次算日志 tag，
    /// `random` 策略下两者可能不同（日志写成员 B、实际拨成员 A）。这里让 `resolve_meta`
    /// 完成唯一一次选择，`outTag` 直接从解析出的 [`Target`] 成员派生，保证日志与数据面一致。
    pub(crate) async fn resolve_meta_summary(
        &self,
        req: &mut socks::Request,
        inbound_tag: &str,
        network: &str,
        meta: &crate::route::RouteMeta,
    ) -> (Target, RouteSummary) {
        // `resolve_inner` 已经完成唯一一次路由判定（含 routing.script 的一次执行），
        // 摘要直接复用其判定结果，不再二次 `route_with_rule`。脚本里 `PickOutbound`
        // 会推进 roundRobin，二次执行会让日志 outTag 与数据面实际拨号成员不一致。
        let (target, decision) = self.resolve_inner(req, inbound_tag, network, meta, 0).await;
        let summary = self.summary_from_decision(&target, decision);
        (target, summary)
    }

    /// 从「实际 Target」与「`resolve_inner` 已算出的路由判定」派生 access 摘要
    /// `(hit, ruleTag, outTag)`。复用同一次判定，**不再二次执行路由**（脚本）——
    /// `routing.script` 里 `PickOutbound` 会推进 roundRobin，二次执行会让日志
    /// outTag 与数据面实际拨号成员不一致。
    pub(crate) fn summary_from_decision(
        &self,
        target: &Target,
        decision: (route::Action, bool, Option<String>),
    ) -> RouteSummary {
        let (action, hit, rule_tag) = decision;
        if !hit {
            // 唯一会以「未命中」形态回来的 balancer 路径是策略返回空 tag 且没有
            // `fallbackTag`：官方 `PickOutbound` 报错、dispatcher 打
            // `failed to pick route for <dest> > ...` 后回落默认出站（access 尾巴 `>>`）。
            let pick_err = match &action {
                route::Action::Balancer(_) => Some(
                    // 官方这条 err 出自 `app/router` 包，dispatcher 用 `> ` 拼接后
                    // 打印成 `failed to pick route for <dest> > app/router: ...`。
                    "app/router: balancing strategy returns empty tag".to_string(),
                ),
                _ => None,
            };
            return (false, None, None, pick_err);
        }
        // 非 Balancer 分支严格沿用旧 `route_summary` 的 action 派生，避免改动 Direct/Proxy/Block
        // 的既有日志文案；唯独 Balancer 不再独立 `PickOutbound`，而是复用 `resolve_meta` 已选出的
        // 实际 `Target` 成员，保证 random 下日志成员与数据面拨号成员一致（批次 465）。
        let out = match action {
            route::Action::Direct => Some("direct".to_string()),
            route::Action::Proxy(t) => {
                let known = self.proxies.iter().any(|p| p.tag == t)
                    || self.freedom_tags.iter().any(|f| f == &t)
                    || self.misc.iter().any(|(m, _)| m == &t);
                if known {
                    Some(t)
                } else {
                    None
                }
            }
            route::Action::Balancer(_) => match target {
                Target::Proxy(p) => Some(p.tag.clone()),
                Target::DirectTag(t) => Some(t.clone()),
                // 选择器无候选且全部代理为空时 resolve 回落 direct；旧 route_summary 在此回退
                // default_tag（批次 443 单成员 freedom balancer e2e 依赖该文案）。
                Target::Direct => Some(self.default_tag.clone()),
                Target::Misc(_, t) => Some(t.clone()),
                Target::Block | Target::BlockDelay(_) => None,
                // 批次 467：缺 handler 与 block 一样没有可用出站 tag。
                Target::MissingTag(_) => None,
            },
            route::Action::Block => None,
        };
        (true, rule_tag, out, None)
    }

    /// 目标是否来自「命中的路由规则」（官方 `isPickRoute`）。dokodemo 的 access 行
    /// 靠它区分 `in -> out` 与 `in >> out`。
    // 路由判定辅助，当前走 route::decide 统一入口。
    #[allow(dead_code)]
    pub(crate) fn route_pick(
        &self,
        host: &str,
        port: u16,
        network: &str,
        inbound_tag: &str,
    ) -> bool {
        match self.router.as_ref() {
            Some(r) => {
                r.route_with_rule(
                    host,
                    port,
                    network,
                    inbound_tag,
                    &crate::route::RouteMeta::default(),
                )
                .1
            }
            None => false,
        }
    }

    /// 命中规则时返回 `Some(ruleTag)`（无 tag 为空串）；未命中返回 `None`。
    /// 官方 dispatcher 靠它区分 `default route` 与 `taking detour` / `Hit route rule`（批次 440）。
    pub(crate) fn route_hit_rule(
        &self,
        host: &str,
        port: u16,
        network: &str,
        inbound_tag: &str,
        meta: &crate::route::RouteMeta,
    ) -> Option<String> {
        match self.router.as_ref() {
            Some(r) => r.route_with_rule(host, port, network, inbound_tag, meta).2,
            None => None,
        }
    }

    /// 一次路由判定同时给出 `(命中?, ruleTag, 出站 tag)`。出站 tag 是官方
    /// `route.GetOutboundTag()` 的语义：命中规则时取规则目标（balancer 取选中的成员、
    /// freedom 取它自己的 tag），不存在于任何 handler 时返回 `None`（官方只报
    /// `non existing outTag` 而不打 `taking detour`，批次 442）。
    // 带 rule tag 的路由摘要，当前只用 route::decide 的布尔结果。
    #[allow(dead_code)]
    pub(crate) fn route_summary(
        &self,
        host: &str,
        port: u16,
        network: &str,
        inbound_tag: &str,
        meta: &crate::route::RouteMeta,
    ) -> (bool, Option<String>, Option<String>) {
        let Some(r) = self.router.as_ref() else {
            return (false, None, None);
        };
        let (action, hit, rule_tag) = r.route_with_rule(host, port, network, inbound_tag, meta);
        if !hit {
            return (false, None, None);
        }
        let out = match action {
            route::Action::Direct => Some("direct".to_string()),
            route::Action::Proxy(t) => {
                let known = self.proxies.iter().any(|p| p.tag == t)
                    || self.freedom_tags.iter().any(|f| f == &t)
                    || self.misc.iter().any(|(m, _)| m == &t);
                if known {
                    Some(t)
                } else {
                    None
                }
            }
            route::Action::Balancer(name) => {
                let (selector, strategy) = r.balancer_candidates(&name);
                let seq = r.balancer_round_robin_seq(&name).unwrap_or(0);
                let settings = r.balancer_settings(&name);
                match self.balancer_tag_sized(&selector, &strategy, seq, &settings) {
                    Some(tag) => Some(tag),
                    // 策略返回空 tag：有 `fallbackTag` 用它，否则走默认出站。
                    None => Some(
                        r.balancer_fallback(&name)
                            .unwrap_or_else(|| self.default_tag.clone()),
                    ),
                }
            }
            route::Action::Block => None,
        };
        (true, rule_tag, out)
    }

    pub(crate) fn resolve_inner<'a>(
        &'a self,
        req: &'a mut socks::Request,
        inbound_tag: &'a str,
        network: &'a str,
        meta: &'a crate::route::RouteMeta,
        depth: u8,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = (Target, RouteDecision)> + Send + 'a>>
    {
        Box::pin(async move {
            // 没有命中任何路由规则时的判定：access 摘要走 `>>`（不命中）。
            let no_route = || (route::Action::Proxy(self.default_tag.clone()), false, None);
            let Some(r) = self.router.as_ref() else {
                // 没有 `routing` 段：xray 把全部流量发给第一条出站。
                if let Some(tag) = self.first_outbound.as_deref() {
                    if let Some((t, m)) = self.misc.iter().find(|(t, _)| t == tag) {
                        return (
                            target_of_misc(self, t, m, req, network, meta, depth).await,
                            no_route(),
                        );
                    }
                    if let Some(p) = self.proxies.iter().find(|p| p.tag == tag) {
                        return (Target::Proxy(p.clone()), no_route());
                    }
                    if self.freedom_tags.iter().any(|t| t == tag) {
                        let (h, p) = (req.host.clone(), req.port);
                        let t = tag;
                        return (
                            self.direct_target(&h, p, network, inbound_tag, Some(t))
                                .await,
                            no_route(),
                        );
                    }
                }
                if let Some((t, m)) = self.misc.first() {
                    return (
                        target_of_misc(self, t, m, req, network, meta, depth).await,
                        no_route(),
                    );
                }
                let target = match self.proxies.first() {
                    Some(p) => Target::Proxy(p.clone()),
                    None => {
                        let (h, p) = (req.host.clone(), req.port);
                        self.direct_target(&h, p, network, inbound_tag, None).await
                    }
                };
                return (target, no_route());
            };
            // 唯一一次路由判定（脚本也只在这里执行一次），access 摘要复用其结果，
            // 避免脚本里 `PickOutbound` 因二次执行推进 roundRobin 而与数据面不一致。
            let (mut action, mut hit, mut rule_tag) =
                r.route_with_rule(&req.host, req.port, network, inbound_tag, meta);
            let unmatched = matches!(&action, route::Action::Proxy(t) if t == &self.default_tag);
            if unmatched
                && self.domain_strategy != "AsIs"
                && req.host.parse::<std::net::IpAddr>().is_err()
            {
                if let Some(ips) = self.resolver.lookup(&req.host).await {
                    if let Some(ip) = ips.first() {
                        let (by_ip, hit_ip, rule_ip) = r.route_with_rule(
                            &ip.to_string(),
                            req.port,
                            network,
                            inbound_tag,
                            meta,
                        );
                        if !matches!(&by_ip, route::Action::Proxy(t) if t == &self.default_tag) {
                            if matches!(by_ip, route::Action::Direct) {
                                req.host = ip.to_string();
                            }
                            action = by_ip;
                            hit = hit_ip;
                            rule_tag = rule_ip;
                        } else if self.domain_strategy.starts_with("UseIP") {
                            req.host = ip.to_string();
                            action = route::Action::Proxy(self.default_tag.clone());
                            hit = hit_ip;
                            rule_tag = rule_ip;
                        }
                    }
                }
            }
            let decision = (action.clone(), hit, rule_tag);
            match action {
                route::Action::Block => (Target::Block, decision),
                route::Action::Direct => {
                    let (h, p) = (req.host.clone(), req.port);
                    let target = self.direct_target(&h, p, network, inbound_tag, None).await;
                    (target, decision)
                }
                route::Action::Balancer(name) => {
                    // `name` 后面还要回传给 dispatcher 摘要（`action` 已被 match 消耗）。
                    // `xray api router bo` 的 override 优先于 selector/strategy（官方
                    // `balancer.override` 在 `SelectOutbound` 里最先被检查）。
                    if let Some(forced) = route::balancer_override(&name) {
                        if let Some(p) = self.proxies.iter().find(|p| p.tag == forced).cloned() {
                            return (Target::Proxy(p), decision.clone());
                        }
                    }
                    let (selector, strategy) = r.balancer_candidates(&name);
                    let seq = r.balancer_round_robin_seq(&name).unwrap_or(0);
                    let settings = r.balancer_settings(&name);
                    match self.balancer_tag_sized(&selector, &strategy, seq, &settings) {
                        Some(tag) => {
                            let target = self
                                .target_for_tag(tag, req, network, inbound_tag, meta, depth)
                                .await;
                            (target, decision)
                        }
                        None => match r.balancer_fallback(&name) {
                            // 官方 `Balancer.PickOutbound`：空 tag 且配了 `fallbackTag`
                            // 就回落并打 Info 行（`context.Background()`，不带 session id），
                            // 之后照常算命中规则（access `->`）。
                            Some(fb) => {
                                crate::log_line(
                                    crate::LogLevel::Info,
                                    &format!(
                                        "app/router: fallback to [{fb}], due to empty tag returned"
                                    ),
                                );
                                let target = self
                                    .target_for_tag(fb, req, network, inbound_tag, meta, depth)
                                    .await;
                                (target, decision)
                            }
                            // 没有回落目标：官方报 `balancing strategy returns empty tag`，
                            // dispatcher 打 Error 行后改用默认出站（`outbounds[0]`），
                            // access 尾巴是 `>>` 而不是 `->`。
                            None => {
                                let default_tag = self.default_tag.clone();
                                let target = self
                                    .target_for_tag(
                                        default_tag,
                                        req,
                                        network,
                                        inbound_tag,
                                        meta,
                                        depth,
                                    )
                                    .await;
                                (target, (route::Action::Balancer(name.clone()), false, None))
                            }
                        },
                    }
                }
                route::Action::Proxy(tag) => {
                    let target = self
                        .target_for_tag(tag, req, network, inbound_tag, meta, depth)
                        .await;
                    (target, decision)
                }
            }
        })
    }

    /// balancer 的成员是「所有出站 handler」，不只是代理出站：官方 `Balancer`
    /// 在 manager 的 handler 列表里按 selector 过滤，freedom / blackhole / dokodemo
    /// 同样是候选，因此只看 `self.proxies` 会让指向 freedom 的 selector 永远选不到人。
    /// 候选顺序按 selector 顺序，与实际选路共用 `balancer_pick_index`。
    #[cfg(test)]
    fn balancer_tag(&self, selector: &[String], strategy: &str, seq: usize) -> Option<String> {
        self.balancer_tag_sized(selector, strategy, seq, &Default::default())
    }

    /// 带 `leastLoad` 参数（`strategy.settings`）的选成员；未配置时调用方传默认值。
    fn balancer_tag_sized(
        &self,
        selector: &[String],
        strategy: &str,
        seq: usize,
        settings: &crate::route::LeastLoadSettings,
    ) -> Option<String> {
        let mut tags: Vec<(&str, u64, u32)> = Vec::new();
        for sel in selector {
            if let Some(p) = self.proxies.iter().find(|p| &p.tag == sel) {
                tags.push((
                    sel.as_str(),
                    p.inflight.load(std::sync::atomic::Ordering::Relaxed) as u64,
                    p.rtt_ms.load(std::sync::atomic::Ordering::Relaxed),
                ));
            } else if self.freedom_tags.iter().any(|t| t == sel)
                || self.misc.iter().any(|(t, _)| t == sel)
            {
                // 非代理出站没有在途计数，也没有 observatory 时延。
                tags.push((sel.as_str(), 0, u32::MAX));
            }
        }
        if tags.is_empty() {
            return None;
        }
        let picks: Vec<(u64, u32)> = tags.iter().map(|(_, l, r)| (*l, *r)).collect();
        // `None` = 官方 `Balancer.PickOutbound` 的「空 tag」：交给调用方走
        // fallbackTag / 默认出站，而不是随机挑一个死成员。
        crate::balancer_pick_index_with(strategy, &picks, seq, settings)
            .map(|idx| tags[idx].0.to_string())
    }

    /// `xray.router.PickOutbound`：与规则里的 balancer 走同一套候选与统计。
    fn pick_for_script(&self, tag: &str) -> Result<String, String> {
        let Some(router) = &self.router else {
            return Err("router is not initialized".to_string());
        };
        if !router.has_balancer(tag) {
            return Err(format!("balancer {tag} not found"));
        }
        let (selector, strategy) = router.balancer_candidates(tag);
        let seq = router.balancer_round_robin_seq(tag).unwrap_or(0);
        let settings = router.balancer_settings(tag);
        // 官方 `PickOutbound`：空 tag 且配置了 `fallbackTag` 时回落并打 Info 行
        // （`context.Background()`，不带 session id），否则报 `balancing strategy returns empty tag`。
        match self.balancer_tag_sized(&selector, &strategy, seq, &settings) {
            Some(out) => Ok(out),
            None => match router.balancer_fallback(tag) {
                Some(fb) => {
                    crate::log_line(
                        crate::LogLevel::Info,
                        &format!("app/router: fallback to [{fb}], due to empty tag returned"),
                    );
                    Ok(fb)
                }
                None => Err("balancing strategy returns empty tag".to_string()),
            },
        }
    }

    /// 按出站 tag 得到实际目标：dokodemo / freedom 这类非代理出站要落到各自的
    /// 处理分支，代理出站才交回 `Target::Proxy`。
    ///
    /// `pub(crate)`：DNS 上游的 `tcp://` / `https://`（不带 `+local`）用官方
    /// `internet.Dial` 语义拨号——不查路由规则，直接走默认出站。
    pub(crate) async fn target_for_tag(
        &self,
        tag: String,
        req: &mut socks::Request,
        network: &str,
        inbound_tag: &str,
        meta: &crate::route::RouteMeta,
        depth: u8,
    ) -> Target {
        if let Some((t, m)) = self.misc.iter().find(|(t, _)| t == &tag) {
            return target_of_misc(self, t, m, req, network, meta, depth).await;
        }
        if self.freedom_tags.iter().any(|t| t == &tag) {
            let (h, p) = (req.host.clone(), req.port);
            let t = tag.clone();
            return self
                .direct_target(&h, p, network, inbound_tag, Some(&t))
                .await;
        }
        match self.proxies.iter().find(|p| p.tag == tag).cloned() {
            Some(p) => Target::Proxy(p),
            None => {
                // 反向代理 portal：`reverse.tag` 是 bridge 连进来时**运行期**注册的出站，
                // 配置里没有对应 outbound，官方也不会打 `non existing outTag`。
                // 这里把 tag 原样带回 dispatcher，由它走反向通道转发。
                if crate::app::reverse::portal_for(&tag).is_some() {
                    return Target::MissingTag(tag);
                }
                // 官方 `app/dispatcher: non existing outTag: <tag>`（Warning），
                // 带连接 ctx id；然后关闭 link，不会退回第一个出站（批次 444）。
                // 批次 467：socks UDP ASSOCIATE 要求这条 Warning 落在「首包四行」之后，
                // 此时只把 tag 带回 dispatcher，不打日志（`defer_out_tag_warning`）。
                if meta.defer_out_tag_warning {
                    Target::MissingTag(tag)
                } else {
                    let msg = format!("app/dispatcher: non existing outTag: {tag}");
                    match meta.sid {
                        Some(id) => crate::session::log_warning(id, &msg),
                        None => crate::log_line(crate::LogLevel::Warning, &msg),
                    }
                    Target::Block
                }
            }
        }
    }

    /// 为 `finalRules` 解析直连目标；`None` 表示「未解析」，
    /// 此时只能匹配字面 IP（`sockopt.domainStrategy` 为 AsIs 时的
    /// 官方行为）。
    pub(crate) async fn screen_ips(&self, host: &str) -> Option<Vec<std::net::IpAddr>> {
        if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            return Some(vec![ip]);
        }
        if self.domain_strategy != "AsIs" {
            self.resolver.lookup(host).await
        } else {
            None
        }
    }

    /// 对直连目标套用 freedom `finalRules` 与内置私网策略，
    /// 必须丢弃时返回 `Target::BlockDelay`。
    pub(crate) async fn direct_target(
        &self,
        host: &str,
        port: u16,
        network: &str,
        inbound_tag: &str,
        outbound_tag: Option<&str>,
    ) -> Target {
        let direct = |tag: Option<&str>| match tag {
            Some(t) => Target::DirectTag(t.to_string()),
            None => Target::Direct,
        };
        // 官方 `Firewall.matchIP` 在规则没有 `ip` 条件时直接成立，不需要解析域名：
        // 先用空 IP 表判定一遍，命中就不用为了匹配去解析（`AsIs` 策略下尤其重要）。
        if let Some(d) = self.final_rules.decide(network, port, &[]) {
            return match d.action {
                finalrule::Action::Allow => direct(outbound_tag),
                finalrule::Action::Block => Target::BlockDelay(finalrule::Gate {
                    delay: finalrule::block_delay_and_log_host(
                        network,
                        host,
                        port,
                        d.delay_min,
                        d.delay_max,
                        d.log,
                    ),
                    reply: d.reply,
                    dest: finalrule::dest_display(network, host, port),
                    log: d.log,
                }),
            };
        }
        let Some(ips) = self.screen_ips(host).await else {
            return direct(outbound_tag);
        };
        if let Some(d) = self.final_rules.decide(network, port, &ips) {
            return match d.action {
                finalrule::Action::Allow => direct(outbound_tag),
                finalrule::Action::Block => Target::BlockDelay(finalrule::Gate {
                    delay: finalrule::block_delay_and_log(
                        network,
                        ips[0],
                        port,
                        d.delay_min,
                        d.delay_max,
                        d.log,
                    ),
                    reply: d.reply,
                    dest: finalrule::dest_display(network, &ips[0].to_string(), port),
                    log: d.log,
                }),
            };
        }
        if self.proxy_inbound_tags.iter().any(|t| t == inbound_tag)
            && ips.iter().any(|ip| finalrule::default_blocked(*ip))
        {
            let ip = *ips
                .iter()
                .find(|ip| finalrule::default_blocked(**ip))
                .unwrap_or(&ips[0]);
            return Target::BlockDelay(finalrule::Gate {
                delay: finalrule::block_delay_and_log(
                    network,
                    ip,
                    port,
                    30,
                    90,
                    finalrule::RuleLog::Info,
                ),
                reply: Vec::new(),
                dest: finalrule::dest_display(network, &ip.to_string(), port),
                log: finalrule::RuleLog::Info,
            });
        }
        direct(outbound_tag)
    }

    pub(crate) fn spawn_dispatch(
        self: &std::sync::Arc<Self>,
        mut client: TcpStream,
        mut req: socks::Request,
        inbound_tag: String,
        reply: Reply,
        prelude: Vec<u8>,
        attrs: Vec<(String, String)>,
        // 官方 dokodemo-door 与 socks（含 mixed 的 socks 部分）会创建 access 消息。
        access_dokodemo: bool,
        // socks 的 `AccessMessage.From` 是 `inbound.Source`（`net.Destination`，带 `tcp:` 前缀）；
        // dokodemo-door 用的是 `conn.RemoteAddr()`（不带前缀）。
        access_from_tcp: bool,
        // http/mixed 的 HTTP 部分：官方 `AccessMessage.To = request.URL`。
        access_http: Option<String>,
        // mixed 的 socks 部分：官方 To 来自 `request.URL`（CONNECT 的 authority），
        // 文本是 `//host:port` 而不是 socks 入站的 `tcp:host:port`。
        access_to_url: bool,
        // HTTP 入站解析期生成的 ctx id：让 `proxy/http: request to …`、
        // `failed to read response from …`、`proxy/freedom: connection opened` 共用同一个 id（批次 419）。
        sid: Option<u32>,
        // socks 协议处理器（socks 入站与 mixed 的 socks 部分）：官方在握手成功后、分发前
        // 对 TCP CONNECT 打一条 Info `proxy/socks: TCP Connect request to tcp:<dest>`（批次 438）。
        socks_connect: bool,
    ) {
        // `sendThrough: origin|srcip` 用的是这条入站连接的两端地址。
        let local = client.local_addr().ok();
        let local_ip = local.map(|a| a.ip());
        let local_port = local.map(|a| a.port()).unwrap_or(0);
        let peer = client.peer_addr().ok();
        let source_ip = peer.map(|a| a.ip());
        // access 日志要用带端口的完整来源地址（官方 `from tcp:ip:port`）。
        let source_addr = client.peer_addr().ok();
        // 批次 473：mux fetch 行需要客户端 socket 的真实两端地址（禁止硬编码）；
        // 任一缺失（理论上 TCP 入站不会）则传 None，handle 内不拼地址行。
        let client_addrs = match (local, source_addr) {
            (Some(l), Some(p)) => Some((l, p)),
            _ => None,
        };
        let ctx = self.clone();
        tokio::spawn(async move {
            // 官方 socks/mixed 入站默认不支持 UDP associate（`settings.udp` 必须是 true）。
            if req.cmd == 3 && !ctx.udp_tags.iter().any(|t| t == &inbound_tag) {
                use tokio::io::AsyncWriteExt as _;
                let _ = client.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                return;
            }
            let network = if req.cmd == 3 { "udp" } else { "tcp" };
            // 整条连接的 ctx id：官方从握手开始就用同一个 id（批次 444）。
            let conn_sid = sid.unwrap_or_else(crate::session::new_id);
            // 与 `dispatch_stream` 相同：source 恒有、protocol 仅嗅探命中后可用（批次 286）。
            let mut meta = crate::route::RouteMeta {
                source: source_ip,
                source_port: peer.map(|a| a.port()).unwrap_or(0),
                local_ip,
                local_port,
                sid: Some(conn_sid),
                // 批次 467：socks UDP ASSOCIATE 的缺 handler Warning 要排在首包四行之后。
                defer_out_tag_warning: req.cmd == 3,
                // 嗅探看到 `len(Attributes) != 0` 就不再写（`ShouldSniffAttr = false`）。
                attrs: if attrs.is_empty() { None } else { Some(attrs) },
                ..Default::default()
            };
            // 官方 sniffer：socks/http/dokodemo 也是「先 Peek 首包再分发」。
            // socks 与 http 隧道模式必须先回握手响应——客户端收到响应才会发 TLS/HTTP 首包，
            // 所以嗅探要排在回复之后；dokodemo / plain-http 没有握手层，直接 Peek。
            if req.cmd == 1 {
                if let Some(sn) = ctx.sniffing_for(&inbound_tag).cloned() {
                    // D7/D8：HTTP 明文 forward（原始 reply=Silent）需把已被 httpin 消费的请求
                    // 字节 prelude 写回上游、并启用响应头重写；CONNECT 隧道（Http200）与 socks
                    // 的 prelude 为空、不重写。必须在 reply 被 write_conn_reply 移动前判定。
                    let http_fwd = access_http.is_some() && matches!(reply, Reply::Silent);
                    if !matches!(reply, Reply::Silent) {
                        let _ = write_conn_reply(&mut client, reply).await;
                    }
                    let _reply = Reply::Silent;
                    // D7：socks 路径在嗅探/分发前打 TCP Connect（官方 proxy/socks/server.go:145，
                    // 与非嗅探内联路径 12401 行同文案）；http 路径 socks_connect=false 不打。
                    if socks_connect && req.cmd == 1 {
                        crate::session::log_info(
                            conn_sid,
                            &socks_connect_line(&req.host, req.port),
                        );
                    }
                    let peeked =
                        sniff::peek(&mut client, 4096, std::time::Duration::from_millis(300)).await;
                    // 官方 `SniffHTTP` 在判定 Host 之前就把请求头写进属性，所以即使嗅探
                    // 最终「没结论」这些属性也留在 content 上；有属性（HTTP 入站）则不覆盖。
                    if meta.attrs.is_none() && sn.sniffs_http() {
                        if let Some(a) = sniff::http_attrs(&peeked) {
                            if !a.is_empty() {
                                meta.attrs = Some(a);
                            }
                        }
                    }
                    let fake_pools = ctx.resolver.fake_pools();
                    let hit = sniff::detect_target(&peeked, &sn, &req.host, fake_pools.as_deref())
                        .filter(|d| !sniff::excluded(d, &req.host, &sn));
                    meta.protocol = hit.as_ref().map(|d| d.protocol.as_str().to_string());
                    // D7：仅隧道内 HTTP 嗅探命中（B3/B5，值为 127.0.0.1）才打 sniffed domain；
                    // B6 明文绝对 URI 已被 httpin 消费请求行、peek 为空 → hit=None，故不产生该行
                    // （b469c 脚本有反向守卫：B6 必须 0 条 sniffed domain）。
                    if let Some(d) = hit.as_ref() {
                        if d.protocol == sniff::Protocol::FakeDns {
                            crate::session::log_info(
                                conn_sid,
                                &format!(
                                    "app/dispatcher: fake dns got domain: {} for ip: {}",
                                    d.domain, req.host
                                ),
                            );
                        }
                        crate::session::log_info(
                            conn_sid,
                            &format!("app/dispatcher: sniffed domain: {}", d.domain),
                        );
                    }
                    if let Some(d) = hit {
                        if sn.route_only {
                            // 只改路由：拨号目标仍是客户端原始请求。
                            let mut probe = req.clone();
                            if !d.domain.is_empty() {
                                probe.host = d.domain.clone();
                            }
                            let (target, summary) = ctx
                                .resolve_meta_summary(&mut probe, &inbound_tag, "tcp", &meta)
                                .await;
                            let client = sniff::Prefixed::new(client, peeked);
                            let access = mixed_sniff_access(
                                source_addr,
                                access_from_tcp,
                                &access_http,
                                access_to_url,
                                access_dokodemo,
                                &req,
                                conn_sid,
                            );
                            dispatch_stream_resolved(
                                ctx,
                                client,
                                req,
                                target,
                                summary,
                                inbound_tag,
                                (local_ip, source_ip),
                                access,
                                &prelude,
                                http_fwd,
                                client_addrs,
                            )
                            .await;
                            return;
                        }
                        // BitTorrent 只有协议没有域名，不能把 host 清空。
                        if !d.domain.is_empty() {
                            req.host = d.domain;
                        }
                    }
                    let (target, summary) = ctx
                        .resolve_meta_summary(&mut req, &inbound_tag, "tcp", &meta)
                        .await;
                    let client = sniff::Prefixed::new(client, peeked);
                    let access = mixed_sniff_access(
                        source_addr,
                        access_from_tcp,
                        &access_http,
                        access_to_url,
                        access_dokodemo,
                        &req,
                        conn_sid,
                    );
                    dispatch_stream_resolved(
                        ctx,
                        client,
                        req,
                        target,
                        summary,
                        inbound_tag,
                        (local_ip, source_ip),
                        access,
                        &prelude,
                        http_fwd,
                        client_addrs,
                    )
                    .await;
                    return;
                }
            }
            // 官方 socks 的握手成功响应在 `ServerSession.Handshake` 里就写给了客户端，
            // 早于 `DispatchLink`；被路由拦截时客户端看到的是「成功 + 立即断开」，
            // 而不是 `0x02 connection not allowed`。所以这里先回成功再决策。
            let udp = req.cmd == 3;
            // UDP associate 的成功响应必须带上**真实 relay 端口**（`reply_udp_bind`），
            // 这一条由 `handle_udp_direct` 在绑好 socket 之后自己回；TCP 的成功响应
            // 则是握手层的事，先回再 `resolve`。
            // HTTP 入站 forward（absolute-form）且不是 tunnel 的 200 响应：官方会改写响应头。
            // 必须在下面把 `reply` 覆盖成 `Silent` 之前算，否则 CONNECT（原本 `Http200`）也会被当成 forward。
            let http_fwd = access_http.is_some() && matches!(reply, Reply::Silent);
            if !udp && !matches!(reply, Reply::Silent) {
                let _ = write_conn_reply(&mut client, reply).await;
            }
            let reply = Reply::Silent;
            // 官方 `AccessMessage.To` 用嗅探/路由之前的原始 destination。
            let orig_to = if access_to_url {
                format!("//{}:{}", req.host, req.port)
            } else {
                format!(
                    "{network}:{}",
                    crate::logsink::fmt_host(&req.host, req.port)
                )
            };
            // 官方 `proxy/socks/server.go:145`：握手成功后、DispatchLink 之前，
            // `errors.LogInfo(ctx, "TCP Connect request to ", dest)`；UDP ASSOCIATE 分支没有这条。
            if socks_connect && req.cmd == 1 {
                crate::session::log_info(conn_sid, &socks_connect_line(&req.host, req.port));
            }
            let (target, route_summary) = ctx
                .resolve_meta_summary(&mut req, &inbound_tag, network, &meta)
                .await;
            // 官方 dispatcher 对直连 TCP 目标固定三行，且在 access 之前：
            // `app/dispatcher: default route for tcp:<dest>`（命中规则时不打）→
            // `transport/internet/raw: dialing TCP to tcp:<dest>`（Info）→
            // `transport/internet: dialing to tcp:<dest>`（Debug）。
            let mut dispatcher_out: Option<String> = None;
            if req.cmd != 3 {
                let dest = format!("tcp:{}", crate::logsink::fmt_host(&req.host, req.port));
                // 官方 `outTag := route.GetOutboundTag()`：命中规则时取规则目标（balancer 取
                // 成员、freedom 取自身 tag）；handler 不存在时只报 `non existing outTag`（批次 442）。
                // 批次 465：与上面 `resolve_meta_summary` 同一次选择，不再二次 PickOutbound。
                let (_, rule_tag, rule_out, pick_err) = &route_summary;
                if let Some(err) = pick_err.as_deref() {
                    crate::log_line(
                        crate::LogLevel::Error,
                        &format!(
                            "[{conn_sid}] app/dispatcher: failed to pick route for {dest} > {err}"
                        ),
                    );
                }
                match (rule_tag.as_deref(), rule_out.as_deref()) {
                    (None, _) => crate::session::log_info(
                        conn_sid,
                        &format!("app/dispatcher: default route for {dest}"),
                    ),
                    (Some(""), Some(out_tag)) => {
                        dispatcher_out = Some(out_tag.to_string());
                        crate::session::log_info(
                            conn_sid,
                            &format!("app/dispatcher: taking detour [{out_tag}] for [{dest}]"),
                        );
                    }
                    (Some(tag), Some(out_tag)) => {
                        dispatcher_out = Some(out_tag.to_string());
                        crate::session::log_info(
                            conn_sid,
                            &format!(
                                "app/dispatcher: Hit route rule: [{tag}] so taking detour [{out_tag}] for [{dest}]"
                            ),
                        );
                    }
                    // 规则命中但 handler 不存在：官方只报 `non existing outTag`，不打 detour。
                    // 例外是反向代理：`reverse.tag` 在官方是运行期注册的 handler，
                    // 因此照样打 `taking detour [<reverse tag>]` 并写 access 行
                    // （portal 侧 `[portal -> reverse-out]`）。rxray 的 reverse tag 只在
                    // `portal_for` 里注册，路由结果因此落成 `MissingTag`。
                    (Some(_), None) => {
                        if let Target::MissingTag(t) = &target {
                            if crate::app::reverse::portal_for(t).is_some() {
                                dispatcher_out = Some(t.clone());
                                crate::session::log_info(
                                    conn_sid,
                                    &format!("app/dispatcher: taking detour [{t}] for [{dest}]"),
                                );
                            }
                        }
                    }
                }
                if matches!(target, Target::Direct | Target::DirectTag(_)) {
                    for (level, line) in direct_dial_lines(conn_sid, &dest, true) {
                        crate::log_line(level, &line);
                    }
                }
            }
            // SOCKS UDP associate 的 cmd=3 请求只是建 relay，官方在这一步不打 access
            // （真正的 access 是之后每个 UDP 包在 `udpServer.Dispatch` 前打的）。
            let is_udp_assoc = req.cmd == 3;
            if (access_dokodemo || access_http.is_some()) && !is_udp_assoc {
                let out_tag = dispatcher_out.clone().or_else(|| access_out_tag(&target));
                if let (Some(src), Some(tag)) = (source_addr, out_tag.as_deref()) {
                    let to = match access_http.as_deref() {
                        Some(url) => url.to_string(),
                        None => orig_to.clone(),
                    };
                    let from = if access_from_tcp {
                        format!("tcp:{}", crate::logsink::fmt_addr(src.ip(), src.port()))
                    } else {
                        crate::logsink::fmt_addr(src.ip(), src.port())
                    };
                    // 官方 `isPickRoute == 2`（命中规则）时 Detour 用 `in -> out`，否则 `in >> out`。
                    // 直接复用上面唯一一次路由判定的结果：官方 `isPickRoute` 就是路由阶段的
                    // 产物，若在这里再调一次 `route_hit_rule`，`routing.script` 会被重跑一遍，
                    // 脚本里的 `PickOutbound` 会把 roundRobin 推进两次——数据面每次都落到下一个
                    // 之外的成员（本轮 e2e 就是这样发现 rxray 三次连接全走同一个出站）。
                    let hit = route_summary.0;
                    let detour = udp_access_detour(&inbound_tag, tag, hit);
                    // 26.12.22 起 socks 的账密用户名 / http 的 Basic 用户名进 access 行尾
                    // （`email: <user>`）；dokodemo-door 没有用户概念，恒为空。
                    crate::logsink::write_access_detour(
                        &log_timestamp(),
                        &from,
                        &to,
                        Some(&detour),
                        req.user.as_deref(),
                    );
                }
            }
            let out_pkg = outbound_pkg(&target);
            let res = match target {
                Target::Block => {
                    if udp {
                        // 官方 associate 已经回过成功（带 relay 端口），被拦的包静默丢弃。
                        if let Ok(s) = tokio::net::UdpSocket::bind("127.0.0.1:0").await {
                            if let Ok(local) = s.local_addr() {
                                let _ = socks::reply_udp_bind(&mut client, local).await;
                            }
                        }
                    }
                    // 官方 dispatcher 只是在 `routedDispatch` 里把 link 关掉，
                    // socks 层已经回过成功，这里直接断开即可。
                    return;
                }
                // 批次 467：socks UDP ASSOCIATE 命中了不存在的出站 tag。官方顺序是
                // 「首包到达 → client UDP connection / send packet / dispatch request /
                // establishing new connection → dispatcher 报 `non existing outTag` → 关闭」，
                // 所以这里要先 bind relay、回 bind 响应、等首个包，再逐行补齐（全部用 conn_sid）。
                Target::MissingTag(tag) if udp => {
                    let Ok(s) = tokio::net::UdpSocket::bind("127.0.0.1:0").await else {
                        return;
                    };
                    let Ok(local) = s.local_addr() else { return };
                    if socks::reply_udp_bind(&mut client, local).await.is_err() {
                        return;
                    }
                    let mut buf = vec![0u8; 65536];
                    // 官方是「首包到达才触发」，这里给 3s 窗口；客户端不发包就什么都不打。
                    let recv = tokio::time::timeout(
                        std::time::Duration::from_secs(3),
                        s.recv_from(&mut buf),
                    )
                    .await;
                    if let Ok(Ok((n, peer))) = recv {
                        crate::session::log_info(
                            conn_sid,
                            &format!(
                                "proxy/socks: client UDP connection from udp:{}",
                                crate::logsink::fmt_addr(peer.ip(), peer.port())
                            ),
                        );
                        // 官方空载荷在 `proxy/socks/server.go` 就丢弃，不会打这些行。
                        if let Some((host, port, payload)) =
                            socks::parse_udp(&buf[..n]).filter(|(_, _, p)| !p.is_empty())
                        {
                            crate::log_line(
                                crate::LogLevel::Debug,
                                &format!(
                                    "[{conn_sid}] proxy/socks: send packet to udp:{} with {} bytes",
                                    crate::logsink::fmt_host(&host, port),
                                    payload.len()
                                ),
                            );
                            crate::log_line(
                                crate::LogLevel::Debug,
                                &format!(
                                    "[{conn_sid}] app/routing: dispatch request to: udp:{}",
                                    crate::logsink::fmt_host(&host, port)
                                ),
                            );
                            crate::session::log_info(
                                conn_sid,
                                &format!(
                                    "app/routing: establishing new connection for udp:{}",
                                    crate::logsink::fmt_host(&host, port)
                                ),
                            );
                        }
                        crate::session::log_warning(
                            conn_sid,
                            &format!("app/dispatcher: non existing outTag: {tag}"),
                        );
                        crate::session::log_info(
                            conn_sid,
                            &format!(
                                "app/proxyman/inbound: connection ends > read udp {}: use of closed network connection",
                                crate::logsink::fmt_addr(local.ip(), local.port())
                            ),
                        );
                    }
                    return;
                }
                // 反向代理 portal 的 tag：运行期注册，配置里没有对应 outbound。
                // 命中它时走反向通道，而不是当「不存在的出站」丢掉。
                Target::MissingTag(tag)
                    if !udp && crate::app::reverse::portal_for(&tag).is_some() =>
                {
                    if let Some(portal) = crate::app::reverse::portal_for(&tag) {
                        let _ = crate::app::dispatch::reverse_forward(
                            client,
                            req,
                            portal,
                            &tag,
                            Some(conn_sid),
                            &[],
                        )
                        .await;
                    }
                    return;
                }
                // 理论上只有 socks UDP 会置位 `defer_out_tag_warning`；其它路径兜底按 Block 处理，
                // 并补上原本由 `resolve_inner` 打的 Warning，避免静默丢包。
                Target::MissingTag(tag) => {
                    crate::session::log_warning(
                        conn_sid,
                        &format!("app/dispatcher: non existing outTag: {tag}"),
                    );
                    return;
                }
                Target::BlockDelay(gate) => {
                    // 对应 xray 的 `blackhole`：先写 `firewall[].reply`（HTTP 403 或自定义
                    // 字节），再保持连接打开、延迟到点后关闭。
                    if !gate.reply.is_empty() {
                        use tokio::io::AsyncWriteExt as _;
                        let _ = client.write_all(&gate.reply).await;
                        let _ = client.flush().await;
                    }
                    tokio::time::sleep(gate.delay).await;
                    finalrule::log_closed(&gate.dest, gate.log);
                    return;
                }
                Target::Direct if udp => {
                    handle_udp_direct(
                        &ctx,
                        &mut client,
                        &inbound_tag,
                        "direct",
                        None,
                        ctx.via_for_conn("direct", local_ip, source_ip),
                        ctx.freedom_sockopt("direct"),
                        ctx.freedom_hop("direct"),
                        ctx.freedom_dialer_tag("direct"),
                        Some(inbound_tag.as_str()),
                    )
                    .await
                }
                Target::DirectTag(tag) if udp => {
                    let via = ctx.via_for_conn(&tag, local_ip, source_ip);
                    handle_udp_direct(
                        &ctx,
                        &mut client,
                        &inbound_tag,
                        &tag,
                        None,
                        via,
                        ctx.freedom_sockopt(&tag),
                        ctx.freedom_hop(&tag),
                        ctx.freedom_dialer_tag(&tag),
                        Some(inbound_tag.as_str()),
                    )
                    .await
                }
                Target::Direct => {
                    let mut req = req;
                    if let Some((host, port)) = ctx.redirect.clone() {
                        req.host = host;
                        req.port = port;
                    }
                    handle_direct(
                        &mut client,
                        &req,
                        &inbound_tag,
                        "direct",
                        reply,
                        &prelude,
                        ctx.fragment_for("direct"),
                        ctx.via_for_conn("direct", local_ip, source_ip),
                        ctx.freedom_sockopt("direct"),
                        ctx.freedom_hop("direct"),
                        ctx.freedom_dialer_tag("direct"),
                        ctx.freedom_obfs("direct"),
                        ctx.freedom_proxyproto("direct"),
                        http_fwd,
                        Some(conn_sid),
                        Some(&ctx.resolver),
                    )
                    .await
                }
                Target::DirectTag(tag) => {
                    handle_direct(
                        &mut client,
                        &req,
                        &inbound_tag,
                        &tag,
                        reply,
                        &prelude,
                        ctx.fragment_for(&tag),
                        ctx.via_for_conn(&tag, local_ip, source_ip),
                        ctx.freedom_sockopt(&tag),
                        ctx.freedom_hop(&tag),
                        ctx.freedom_dialer_tag(&tag),
                        ctx.freedom_obfs(&tag),
                        ctx.freedom_proxyproto(&tag),
                        http_fwd,
                        Some(conn_sid),
                        Some(&ctx.resolver),
                    )
                    .await
                }
                Target::Misc(MiscOutbound::Wireguard(ob), tag) if udp => {
                    handle_udp_direct(
                        &ctx,
                        &mut client,
                        &inbound_tag,
                        &tag,
                        Some(UdpVia::Wireguard(ob)),
                        ctx.via_for_conn(&tag, local_ip, source_ip),
                        ctx.freedom_sockopt(&tag),
                        ctx.freedom_hop(&tag),
                        ctx.freedom_dialer_tag(&tag),
                        Some(inbound_tag.as_str()),
                    )
                    .await
                }
                Target::Misc(MiscOutbound::Masque(ob), tag) if udp => {
                    handle_udp_direct(
                        &ctx,
                        &mut client,
                        &inbound_tag,
                        &tag,
                        Some(UdpVia::Masque(ob)),
                        ctx.via_for_conn(&tag, local_ip, source_ip),
                        ctx.freedom_sockopt(&tag),
                        ctx.freedom_hop(&tag),
                        ctx.freedom_dialer_tag(&tag),
                        Some(inbound_tag.as_str()),
                    )
                    .await
                }
                Target::Misc(MiscOutbound::Hysteria(ob), tag) if udp => {
                    handle_udp_direct(
                        &ctx,
                        &mut client,
                        &inbound_tag,
                        &tag,
                        Some(UdpVia::Hysteria(ob)),
                        ctx.via_for_conn(&tag, local_ip, source_ip),
                        ctx.freedom_sockopt(&tag),
                        ctx.freedom_hop(&tag),
                        ctx.freedom_dialer_tag(&tag),
                        Some(inbound_tag.as_str()),
                    )
                    .await
                }
                // 批次 b474：socks 出站自身承载 UDP 目标——官方 proxy/socks/client.go:93-95
                // 对 UDP 目标自动切 UDP ASSOCIATE，数据面走独立 UDP socket（:146-163）。
                // 走专用原生会话泵（入站 relay + 出站 ASSOCIATE + 双向泵 + 控制连接生命周期）。
                Target::Misc(
                    MiscOutbound::Socks {
                        addr,
                        user,
                        pass,
                        mux,
                    },
                    tag,
                ) if udp => {
                    // 官方 `handler.go`：出站开了 mux 时 UDP 同样交给 `mux.Dispatch`
                    // ——载波是到 `v1.mux.cool:9527` 的 socks 隧道，xudp 子流跑在上面；
                    // 只有没开 mux 的 socks 出站才用独立 UDP ASSOCIATE。
                    if let Some(concurrency) = mux {
                        udp_via_mux_hop(
                            &ctx,
                            &mut client,
                            crate::sockopt::DialerHopKind::Socks,
                            &addr,
                            user.as_deref(),
                            pass.as_deref(),
                            concurrency,
                            &inbound_tag,
                            &tag,
                        )
                        .await;
                        return;
                    }
                    handle_socks_udp_outbound(
                        &ctx,
                        &mut client,
                        &inbound_tag,
                        conn_sid,
                        &tag,
                        &addr,
                        user.as_deref(),
                        pass.as_deref(),
                    )
                    .await
                }
                // http 出站自己也没有 UDP 数据面（官方 `proxy/http` 只有 TCP），但它开了
                // mux 时 UDP 同样先落到 `mux.Dispatch`：载波是 `CONNECT
                // v1.mux.cool:9527` 的 http 隧道，xudp 子流跑在上面。
                Target::Misc(
                    MiscOutbound::Http {
                        addr,
                        user,
                        pass,
                        mux,
                    },
                    tag,
                ) if udp => {
                    if let Some(concurrency) = mux {
                        udp_via_mux_hop(
                            &ctx,
                            &mut client,
                            crate::sockopt::DialerHopKind::Http,
                            &addr,
                            user.as_deref(),
                            pass.as_deref(),
                            concurrency,
                            &inbound_tag,
                            &tag,
                        )
                        .await;
                        return;
                    }
                    // http 出站没有 mux 时就真没有 UDP 数据面了：官方 `proxy/http` 的
                    // UDP 分支在 outbound handler 里报 `UDP is not supported by HTTP
                    // outbound`，而 socks 层已经回过 ASSOCIATE 成功。
                    udp_unsupported_http(&ctx, &mut client, conn_sid, &inbound_tag, &tag).await;
                    return;
                }
                Target::Misc(m, tag) => {
                    if udp {
                        // 仅 http 出站不支持 UDP（官方 proxy/http 无 UDP 数据面）；
                        // socks/http 开了 mux 的情况已由上方专用臂处理。客户端侧已经回过
                        // 成功响应，这里只能把连接关掉。
                        eprintln!("rxray: udp via {tag}: UDP is not supported");
                        return;
                    }
                    let via = ctx.via_for_conn(&tag, local_ip, source_ip);
                    handle_misc(
                        &mut client,
                        m,
                        req,
                        reply,
                        &prelude,
                        &ctx.resolver,
                        via,
                        &inbound_tag,
                        Some(conn_sid),
                        client_addrs,
                    )
                    .await
                }
                Target::Proxy(p) => {
                    p.inflight
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let _guard = InflightGuard(p.clone());
                    let chosen = p.pick();
                    if udp {
                        handle_udp(
                            &ctx,
                            &mut client,
                            &chosen.server,
                            &chosen.uuid,
                            &chosen.flow,
                            p.ss.clone(),
                            p.vmess_security,
                            p.vmess_experiments.clone(),
                            p.ss_server.clone(),
                            p.trojan_password.clone(),
                            &inbound_tag,
                            &p.tag,
                            chosen.enc.as_ref(),
                            p.mux_enabled,
                            p.mux_concurrency,
                            p.xudp_concurrency,
                            &p.udp443,
                            Some(&p),
                        )
                        .await
                    } else {
                        handle(
                            &mut client,
                            &chosen.server,
                            &chosen.uuid,
                            &chosen.flow,
                            req,
                            p.ss.clone(),
                            p.mux_enabled,
                            p.mux_concurrency,
                            p.max_reuse_times,
                            &inbound_tag,
                            &p.tag,
                            reply,
                            prelude,
                            p.trojan_password.clone(),
                            p.ss_server.clone(),
                            p.vmess_security,
                            p.vmess_experiments.clone(),
                            ctx.via_for_conn(&p.tag, local_ip, source_ip),
                            chosen.enc.clone(),
                            conn_sid,
                            client_addrs,
                        )
                        .await
                    }
                }
            };
            if let Err(e) = res {
                // 官方先落出站失败链，再回 503 与 `failed to read response`（批次 448 实测顺序）。
                log_outbound_failure_with_sid(Some(conn_sid), out_pkg, &e);
                // 官方 http 入站的上游失败响应（批次 388）：
                // - Forward（absolute-form）：`503 Service Unavailable` + Connection/Proxy-Connection/CL 五行头；
                // - Tunnel（CONNECT）：200 已在拨号前回过，官方此时只把连接关掉，不再补报文。
                if let Some(url) = access_http.as_deref() {
                    if !url.starts_with("//") {
                        use tokio::io::AsyncWriteExt as _;
                        let _ = client
                            .write_all(
                                b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nProxy-Connection: close\r\nContent-Length: 0\r\n\r\n",
                            )
                            .await;
                        let _ = client.flush().await;
                        // 官方 forward 上游没给响应（拨号失败/连接早断）时，503 之后补一条
                        // `[Warning] proxy/http: failed to read response from <h>:<p> > io: read/write on closed pipe`，
                        // 与 request / 出站失败行同 id（批次 448）。
                        let dest = url
                            .split_once("://")
                            .map(|(_, rest)| rest.split('/').next().unwrap_or(rest))
                            .unwrap_or(url);
                        crate::session::log_warning(
                            conn_sid,
                            &format!(
                                "proxy/http: failed to read response from {dest} > io: read/write on closed pipe"
                            ),
                        );
                    }
                }
            }
        });
    }
}

/// http 出站 + UDP + 没开 mux：官方先回 socks ASSOCIATE 成功，首个数据报进 dispatcher，
/// 路由行照打，随后 outbound handler 报 `UDP is not supported by HTTP outbound`，
/// udp 层收尾 `failed to handle UDP input`，最后 inbound 在 2s 上报 `connection ends`。
async fn udp_unsupported_http(
    ctx: &Ctx,
    client: &mut TcpStream,
    conn_sid: u32,
    inbound_tag: &str,
    outbound_tag: &str,
) {
    let Ok(s) = tokio::net::UdpSocket::bind("127.0.0.1:0").await else {
        return;
    };
    let Ok(local) = s.local_addr() else { return };
    if socks::reply_udp_bind(client, local).await.is_err() {
        return;
    }
    let mut buf = vec![0u8; 65536];
    let recv = tokio::time::timeout(std::time::Duration::from_secs(3), s.recv_from(&mut buf)).await;
    let Ok(Ok((n, peer))) = recv else { return };
    crate::session::log_info(
        conn_sid,
        &format!(
            "proxy/socks: client UDP connection from udp:{}",
            crate::logsink::fmt_addr(peer.ip(), peer.port())
        ),
    );
    if let Some((host, port, payload)) =
        socks::parse_udp(&buf[..n]).filter(|(_, _, p)| !p.is_empty())
    {
        let dest = format!("udp:{}", crate::logsink::fmt_host(&host, port));
        crate::log_line(
            crate::LogLevel::Debug,
            &format!(
                "[{conn_sid}] proxy/socks: send packet to {dest} with {} bytes",
                payload.len()
            ),
        );
        crate::log_line(
            crate::LogLevel::Debug,
            &format!("[{conn_sid}] app/routing: dispatch request to: {dest}"),
        );
        crate::logsink::write_access_detour(
            &log_timestamp(),
            &format!("udp:{}", crate::logsink::fmt_addr(peer.ip(), peer.port())),
            &dest,
            Some(&crate::app::outbound::udp_access_detour(
                inbound_tag,
                outbound_tag,
                true,
            )),
            None,
        );
        crate::session::log_info(
            conn_sid,
            &format!("app/routing: establishing new connection for {dest}"),
        );
        // dispatcher 行按路由命中情况区分：命中规则是 `taking detour [<out>] for [<dest>]`
        // （带 rule tag 时还会前置 `Hit route rule`），未命中才是 `default route for <dest>`。
        let rule_tag = ctx.route_hit_rule(
            &host,
            port,
            "udp",
            inbound_tag,
            &crate::route::RouteMeta::default(),
        );
        crate::session::log_info(
            conn_sid,
            &udp_dispatcher_line(&dest, outbound_tag, rule_tag.as_deref()),
        );
    }
    crate::session::log_info(
        conn_sid,
        "app/proxyman/outbound: app/proxyman/outbound: failed to process outbound traffic > proxy/http: UDP is not supported by HTTP outbound",
    );
    crate::session::log_info(
        conn_sid,
        "app/routing: failed to handle UDP input > io: read/write on closed pipe",
    );
    // 官方 socks 入站 udp 处理在给 link 写完错误后还有 2s 的收尾等待。
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    crate::session::log_info(
        conn_sid,
        &format!(
            "app/proxyman/inbound: connection ends > read udp {}: use of closed network connection",
            crate::logsink::fmt_addr(local.ip(), local.port())
        ),
    );
}

/// socks / http 出站开了 mux 时的 UDP：官方把 UDP 也交给 `mux.Dispatch`，载波是到
/// `v1.mux.cool:9527` 的 socks CONNECT / http CONNECT 隧道，xudp 子流跑在上面。
/// 这里把「载荷波句柄 → 跑 UDP 子流」的公共部分收在一处。
#[allow(clippy::too_many_arguments)]
async fn udp_via_mux_hop(
    ctx: &Ctx,
    client: &mut TcpStream,
    kind: crate::sockopt::DialerHopKind,
    addr: &str,
    user: Option<&str>,
    pass: Option<&str>,
    concurrency: usize,
    inbound_tag: &str,
    outbound_tag: &str,
) {
    let hop = crate::sockopt::DialerHop {
        kind,
        addr: addr.to_string(),
        user: user.map(|s| s.to_string()),
        pass: pass.map(|s| s.to_string()),
    };
    let r = crate::app::udp::handle_udp_mux(
        ctx,
        client,
        "",
        &[0u8; 16],
        "",
        Default::default(),
        None,
        None,
        None,
        None,
        inbound_tag,
        outbound_tag,
        None,
        concurrency,
        0,
        "reject",
        None,
        Some(&hop),
    )
    .await;
    if let Err(e) = r {
        eprintln!("rxray: udp via {outbound_tag}: mux 载波失败: {e}");
    }
}

/// blackhole / socks / http 出站共用同一个入口。
/// socks/http 出站开启 `mux` 时：先建一条到 `v1.mux.cool:9527` 的载波（握手按该出站
/// 自己的方式），再在其上开一条子流承载本次请求；载波由 `mux_acquire_hop` 按并发度复用。
async fn handle_mux_hop<C>(
    client: &mut C,
    hop: &crate::sockopt::DialerHop,
    req: &socks::Request,
    reply: Reply,
    prelude: &[u8],
    concurrency: usize,
    sid: Option<u32>,
    // 客户端 socket 的真实两端地址：载波断开时官方会补
    // `failed to fetch all input > read tcp <local>-><peer>: use of closed network connection`。
    client_addrs: Option<(std::net::SocketAddr, std::net::SocketAddr)>,
) -> io::Result<()>
where
    C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt as _;
    let mux_id = sid.unwrap_or_else(crate::session::new_id);
    let dispatch_line = format!(
        "proxy/vless/multiplex: dispatching request to tcp:{}",
        crate::logsink::fmt_host(&req.host, req.port)
    );
    // 官方两条出站建载波的时机不同：`proxy/socks` 在 dispatcher 的 Dial 里先拨再开子流
    // （日志顺序 = 拨号行 → dispatching），`proxy/http` 在 Process 里先 dispatch 再拨。
    // 实测逐行比对得出，按协议复刻。
    let worker = if matches!(hop.kind, crate::sockopt::DialerHopKind::Socks) {
        let w = crate::app::transport::mux_acquire_hop(hop, concurrency, 0, "mux").await?;
        crate::session::log_info(mux_id, &dispatch_line);
        w
    } else {
        crate::session::log_info(mux_id, &dispatch_line);
        crate::app::transport::mux_acquire_hop(hop, concurrency, 0, "mux").await?
    };
    let mut session = worker.open_session(mux::Target::new(&req.host, req.port))?;
    match reply {
        Reply::Socks { .. } => socks::reply_ok(client).await?,
        Reply::Http200 => {
            client
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await?
        }
        Reply::Silent => {}
    }
    if !prelude.is_empty() {
        session.write_all(prelude).await?;
        session.flush().await?;
    }
    // 应答与 prelude 已写过，这里只要双向搬运 + 官方失败文案。
    crate::app::serve::mux_relay(client, session, mux_id, client_addrs, Reply::Silent).await
}

pub(crate) async fn handle_misc<C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    client: &mut C,
    m: MiscOutbound,
    req: socks::Request,
    reply: Reply,
    prelude: &[u8],
    resolver: &std::sync::Arc<dns::Resolver>,
    via: Option<std::net::IpAddr>,
    inbound_tag: &str,
    // 本次连接的日志 id（官方同一 ctx 的 `dialing to` / `tunneling request` 共用）。
    sid: Option<u32>,
    // 客户端 socket 的两端地址，仅 socks/http 出站的 mux 收尾日志用得到。
    client_addrs: Option<(std::net::SocketAddr, std::net::SocketAddr)>,
) -> io::Result<()> {
    use base64::Engine as _;
    use tokio::io::AsyncWriteExt as _;
    match m {
        MiscOutbound::Blackhole { response } => {
            // xray-core 先完成入站握手，然后追加
            // 配置的响应体（如果有），最后关闭。
            match reply {
                Reply::Socks { .. } => socks::reply_ok(client).await?,
                Reply::Http200 => {
                    client
                        .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                        .await?
                }
                Reply::Silent => {}
            }
            if response.as_deref() == Some("http") {
                let _ = client
                    .write_all(
                        b"HTTP/1.1 403 Forbidden\r\nCache-Control: max-age=3600, public\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                    )
                    .await;
            }
            let _ = client.flush().await;
            Ok(())
        }
        // Loopback 在分发前就已解析；能走到这里说明成环。
        MiscOutbound::Loopback { .. } => Ok(()),
        MiscOutbound::Wireguard(ob) => {
            let dst = match req.host.parse::<std::net::IpAddr>() {
                Ok(ip) => std::net::SocketAddr::new(ip, req.port),
                Err(_) => {
                    // 官方 `MakeResolveLocal`：先解析，再按
                    // `streamSettings.sockopt.domainStrategy` 收窄 IP 池，最后随机挑一个。
                    let ips = resolver.lookup(&req.host).await.unwrap_or_default();
                    let pick = ob.pick_ip(&ips).ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::NotFound,
                            format!("wireguard 无法解析 {}", req.host),
                        )
                    })?;
                    std::net::SocketAddr::new(pick, req.port)
                }
            };
            let mut t = ob.connect_tcp(dst).await?;
            match reply {
                Reply::Socks { .. } => socks::reply_ok(client).await?,
                Reply::Http200 => {
                    client
                        .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                        .await?
                }
                Reply::Silent => {}
            }
            if !prelude.is_empty() {
                t.write_all(prelude).await?;
                t.flush().await?;
            }
            let _ = crate::app::stream::copy_both(client, &mut t).await;
            Ok(())
        }
        MiscOutbound::Masque(ob) => {
            let dst = match req.host.parse::<std::net::IpAddr>() {
                Ok(ip) => std::net::SocketAddr::new(ip, req.port),
                Err(_) => {
                    let ips = resolver.lookup(&req.host).await.unwrap_or_default();
                    let pick = ips.into_iter().find(|ip| ip.is_ipv4()).ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::NotFound,
                            format!("masque 无法解析 {}", req.host),
                        )
                    })?;
                    std::net::SocketAddr::new(pick, req.port)
                }
            };
            let mut t = ob.connect(dst, via).await?;
            match reply {
                Reply::Socks { .. } => socks::reply_ok(client).await?,
                Reply::Http200 => {
                    client
                        .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                        .await?
                }
                Reply::Silent => {}
            }
            if !prelude.is_empty() {
                t.write_all(prelude).await?;
                t.flush().await?;
            }
            let _ = crate::app::stream::copy_both(client, &mut t).await;
            Ok(())
        }
        MiscOutbound::Hysteria(ob) => {
            // 官方 `transport/internet/hysteria/dialer.go` 在真正拨 QUIC 时打
            // `[<id>] transport/internet: dialing to udp:<server>`（Debug）
            // 已有连接复用时不再重复（与官方连接复用语义一致）。
            if !ob.dialed_once() {
                if let Some(sid) = sid {
                    crate::log_line(
                        crate::LogLevel::Debug,
                        &format!("[{sid}] transport/internet: dialing to udp:{}", ob.server()),
                    );
                }
            }
            let mut t = ob.connect_tcp(&req.host, req.port).await?;
            // 官方 `proxy/hysteria/client.go:68`：`tunneling request to <dest> via <net>:<server>`
            // （这里注意官方是单 l 的 "tunneling"，与服务端 "tunnelling" 不同）。
            if let Some(sid) = sid {
                crate::session::log_info(
                    sid,
                    &format!(
                        "proxy/hysteria: tunneling request to tcp:{} via TCP:{}",
                        crate::logsink::fmt_host(&req.host, req.port),
                        ob.server()
                    ),
                );
            }
            match reply {
                Reply::Socks { .. } => socks::reply_ok(client).await?,
                Reply::Http200 => {
                    client
                        .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                        .await?
                }
                Reply::Silent => {}
            }
            if !prelude.is_empty() {
                t.write_all(prelude).await?;
                t.flush().await?;
            }
            let _ = crate::app::stream::copy_both(client, &mut t).await;
            Ok(())
        }
        MiscOutbound::Dns(d) => {
            // 官方先完成入站握手再处理 DNS（`Process` 只碰 link，不动握手）。
            let route = d.route(&req.host, req.port, true).await?;
            match reply {
                Reply::Socks { .. } => socks::reply_ok(client).await?,
                Reply::Http200 => {
                    client
                        .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                        .await?
                }
                Reply::Silent => {}
            }
            dns_out::serve_tcp(
                (*d).clone(),
                client,
                route,
                resolver.is_own_link(inbound_tag),
            )
            .await
        }
        MiscOutbound::Socks {
            addr,
            user,
            pass,
            mux,
        } => {
            if let Some(concurrency) = mux {
                return handle_mux_hop(
                    client,
                    &crate::sockopt::DialerHop {
                        kind: crate::sockopt::DialerHopKind::Socks,
                        addr: addr.clone(),
                        user: user.clone(),
                        pass: pass.clone(),
                    },
                    &req,
                    reply,
                    prelude,
                    concurrency,
                    sid,
                    client_addrs,
                )
                .await;
            }
            // 官方这条路径也过 `transport/internet/raw` 的 Dialer：info 打
            // `dialing TCP to tcp:<server>`（带 session id）。
            if let Some(sid) = sid {
                crate::session::log_info(
                    sid,
                    &format!(
                        "transport/internet/raw: dialing TCP to tcp:{}",
                        crate::logsink::fmt_hp(&addr)
                    ),
                );
            }
            // 官方 `proxy/socks/client.go:66`：5 次指数退避，外层 `failed to find an available destination`。
            let addr2 = addr.clone();
            let mut tcp = send_through::retry(|| {
                let addr2 = addr2.clone();
                async move {
                    dial_retry_once(
                        tokio::time::timeout(
                            std::time::Duration::from_secs(10),
                            TcpStream::connect(&addr2),
                        )
                        .await,
                        &addr2,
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
            socks_out_handshake(&mut tcp, &req, user.as_deref(), pass.as_deref()).await?;
            match reply {
                Reply::Socks { .. } => socks::reply_ok(client).await?,
                Reply::Http200 => {
                    client
                        .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                        .await?
                }
                Reply::Silent => {}
            }
            if !prelude.is_empty() {
                tcp.write_all(prelude).await?;
                tcp.flush().await?;
            }
            let _ = crate::app::stream::copy_both(client, &mut tcp).await;
            Ok(())
        }
        MiscOutbound::Http {
            addr,
            user,
            pass,
            mux,
        } => {
            if let Some(concurrency) = mux {
                return handle_mux_hop(
                    client,
                    &crate::sockopt::DialerHop {
                        kind: crate::sockopt::DialerHopKind::Http,
                        addr: addr.clone(),
                        user: user.clone(),
                        pass: pass.clone(),
                    },
                    &req,
                    reply,
                    prelude,
                    concurrency,
                    sid,
                    client_addrs,
                )
                .await;
            }
            // 官方这条路径也过 `transport/internet/raw` 的 Dialer：info 打
            // `dialing TCP to tcp:<server>`（带 session id）。
            if let Some(sid) = sid {
                crate::session::log_info(
                    sid,
                    &format!(
                        "transport/internet/raw: dialing TCP to tcp:{}",
                        crate::logsink::fmt_hp(&addr)
                    ),
                );
            }
            // 官方 `proxy/http/client.go:110`：5 次指数退避，外层 `failed to find an available destination`。
            let addr2 = addr.clone();
            let mut tcp = send_through::retry(|| {
                let addr2 = addr2.clone();
                async move {
                    dial_retry_once(
                        tokio::time::timeout(
                            std::time::Duration::from_secs(10),
                            TcpStream::connect(&addr2),
                        )
                        .await,
                        &addr2,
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
            // 官方 `proxy/http/client.go:79`：`targetAddr := target.NetAddr()`，v6 目标
            // 在 CONNECT 行与 Host 头里都是 `[<v6>]:<port>`。
            let target_addr = crate::logsink::fmt_host(&req.host, req.port);
            let mut head = format!(
                "CONNECT {target_addr} HTTP/1.1\r\nHost: {target_addr}\r\nProxy-Connection: keep-alive\r\n"
            );
            if let Some(u) = user.as_deref() {
                let token = base64::engine::general_purpose::STANDARD.encode(format!(
                    "{}:{}",
                    u,
                    pass.as_deref().unwrap_or("")
                ));
                head.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
            }
            head.push_str("\r\n");
            tcp.write_all(head.as_bytes()).await?;
            tcp.flush().await?;
            let mut buf = Vec::new();
            let mut b = [0u8; 1];
            while !buf.ends_with(b"\r\n\r\n") && buf.len() < 8192 {
                if tcp.read(&mut b).await? == 0 {
                    break;
                }
                buf.push(b[0]);
            }
            let status = String::from_utf8_lossy(&buf)
                .lines()
                .next()
                .unwrap_or("")
                .to_string();
            if !status.contains(" 200") {
                return Err(io::Error::other(format!(
                    "http out: proxy answered {status}"
                )));
            }
            match reply {
                Reply::Socks { .. } => socks::reply_ok(client).await?,
                Reply::Http200 => {
                    client
                        .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                        .await?
                }
                Reply::Silent => {}
            }
            if !prelude.is_empty() {
                tcp.write_all(prelude).await?;
                tcp.flush().await?;
            }
            let _ = crate::app::stream::copy_both(client, &mut tcp).await;
            Ok(())
        }
    }
}

impl crate::route::BalancerPicker for Ctx {
    fn pick(&self, tag: &str) -> Result<String, String> {
        self.pick_for_script(tag)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::*;

    /// 最小 Ctx：三个 freedom 出站（direct/member1/member2），无路由、无 DNS 解析。
    /// 与 `app/tests.rs` 的 `ctx_build` 同口径，这里在模块内自建以便测私有方法。
    fn minimal_ctx() -> Ctx {
        Ctx {
            proxies: vec![],
            misc: vec![],
            redirect: None,
            freedom_tags: vec![
                "direct".to_string(),
                "member1".to_string(),
                "member2".to_string(),
            ],
            first_outbound: Some("direct".to_string()),
            default_tag: "direct".to_string(),
            router: None,
            resolver: std::sync::Arc::new(net::dns::Resolver::new(vec![])),
            domain_strategy: "AsIs".to_string(),
            final_rules: net::finalrule::RuleSet::from_config(&[]),
            fragments: Default::default(),
            noises: vec![],
            udp_tags: vec![],
            udp_filters: Default::default(),
            send_throughs: Default::default(),
            freedom_sockopts: Default::default(),
            freedom_obfs: Default::default(),
            freedom_proxyproto: Default::default(),
            freedom_dialers: Default::default(),
            freedom_dialer_tags: vec![],
            sniffings: Default::default(),
            proxy_inbound_tags: vec![],
        }
    }

    /// balancer 策略返回空 tag 且没有 `fallbackTag`：摘要第 4 项要带上官方那句
    /// `app/router: balancing strategy returns empty tag`，dispatcher 才好拼
    /// `failed to pick route for <dest> > ...`。
    #[test]
    fn summary_balancer_empty_tag_reports_pick_error() {
        let ctx = minimal_ctx();
        let (hit, rule, out, err) = ctx.summary_from_decision(
            &Target::Direct,
            (route::Action::Balancer("b1".to_string()), false, None),
        );
        assert!(!hit);
        assert_eq!(rule, None);
        assert_eq!(out, None);
        assert_eq!(
            err.as_deref(),
            Some("app/router: balancing strategy returns empty tag")
        );
        // 别的动作不产生这条错误。
        let (_, _, _, err2) =
            ctx.summary_from_decision(&Target::Direct, (route::Action::Direct, false, None));
        assert_eq!(err2, None);
    }

    #[test]
    fn summary_not_hit_returns_all_none() {
        let ctx = minimal_ctx();
        let (hit, rule, out, _) = ctx.summary_from_decision(
            &Target::Direct,
            (route::Action::Direct, false, Some("r".to_string())),
        );
        assert!(!hit);
        assert_eq!(rule, None);
        assert_eq!(out, None);
    }

    #[test]
    fn summary_direct_action_uses_direct_tag() {
        let ctx = minimal_ctx();
        let (hit, rule, out, _) = ctx.summary_from_decision(
            &Target::Direct,
            (route::Action::Direct, true, Some("rule-1".to_string())),
        );
        assert!(hit);
        assert_eq!(rule.as_deref(), Some("rule-1"));
        assert_eq!(out.as_deref(), Some("direct"));
    }

    #[test]
    fn summary_proxy_action_known_and_unknown() {
        let mut ctx = minimal_ctx();
        ctx.misc.push((
            "misc1".to_string(),
            MiscOutbound::Blackhole { response: None },
        ));

        // freedom_tags 里的成员算已知出站
        let (_, _, out, _) = ctx.summary_from_decision(
            &Target::Direct,
            (route::Action::Proxy("member1".to_string()), true, None),
        );
        assert_eq!(out.as_deref(), Some("member1"));

        // misc 出站也算已知
        let (_, _, out, _) = ctx.summary_from_decision(
            &Target::Direct,
            (route::Action::Proxy("misc1".to_string()), true, None),
        );
        assert_eq!(out.as_deref(), Some("misc1"));

        // 不在任何 handler 列表里的 tag 不产出 outTag（官方 non existing outTag 口径）
        let (_, _, out, _) = ctx.summary_from_decision(
            &Target::Direct,
            (route::Action::Proxy("ghost".to_string()), true, None),
        );
        assert_eq!(out, None);
    }

    #[test]
    fn summary_balancer_target_variants() {
        let ctx = minimal_ctx();
        let bal = route::Action::Balancer("b1".to_string());

        // freedom 成员目标：直接取 tag
        let (_, _, out, _) = ctx.summary_from_decision(
            &Target::DirectTag("member2".to_string()),
            (bal.clone(), true, None),
        );
        assert_eq!(out.as_deref(), Some("member2"));

        // 回落 direct 目标：取 default_tag
        let (_, _, out, _) = ctx.summary_from_decision(&Target::Direct, (bal.clone(), true, None));
        assert_eq!(out.as_deref(), Some("direct"));

        // misc 目标：取它自己的 tag
        let (_, _, out, _) = ctx.summary_from_decision(
            &Target::Misc(
                MiscOutbound::Blackhole { response: None },
                "misc1".to_string(),
            ),
            (bal.clone(), true, None),
        );
        assert_eq!(out.as_deref(), Some("misc1"));

        // block / blockDelay / missing 都没有可用出站 tag
        for (label, target) in [
            ("block", Target::Block),
            (
                "block-delay",
                Target::BlockDelay(finalrule::Gate {
                    delay: std::time::Duration::from_secs(1),
                    reply: Vec::new(),
                    dest: "tcp:example.com:80".to_string(),
                    log: finalrule::RuleLog::Silent,
                }),
            ),
            ("missing", Target::MissingTag("gone".to_string())),
        ] {
            let (_, _, out, _) = ctx.summary_from_decision(&target, (bal.clone(), true, None));
            assert_eq!(out, None, "{label} 不应产出 outTag");
        }
    }

    #[test]
    fn summary_block_action_returns_none_out_but_keeps_rule() {
        let ctx = minimal_ctx();
        let (hit, rule, out, _) = ctx.summary_from_decision(
            &Target::Block,
            (route::Action::Block, true, Some("block-rule".to_string())),
        );
        assert!(hit);
        assert_eq!(rule.as_deref(), Some("block-rule"));
        assert_eq!(out, None);
    }

    #[test]
    fn balancer_tag_roundrobin_freedom_candidates() {
        let ctx = minimal_ctx();
        let sel = vec!["member1".to_string(), "member2".to_string()];
        assert_eq!(
            ctx.balancer_tag(&sel, "roundRobin", 0).as_deref(),
            Some("member1")
        );
        assert_eq!(
            ctx.balancer_tag(&sel, "roundRobin", 1).as_deref(),
            Some("member2")
        );
        // seq 取模轮转
        assert_eq!(
            ctx.balancer_tag(&sel, "roundRobin", 2).as_deref(),
            Some("member1")
        );
        assert_eq!(
            ctx.balancer_tag(&sel, "roundRobin", 3).as_deref(),
            Some("member2")
        );
    }

    #[test]
    fn balancer_tag_unknown_selector_skipped() {
        let ctx = minimal_ctx();
        // 全部未知：无候选
        assert_eq!(
            ctx.balancer_tag(&["nope".to_string()], "roundRobin", 0),
            None
        );
        assert_eq!(ctx.balancer_tag(&[], "roundRobin", 0), None);
        // 未知被跳过，已知候选仍可选
        let sel = vec!["nope".to_string(), "member1".to_string()];
        assert_eq!(
            ctx.balancer_tag(&sel, "roundRobin", 0).as_deref(),
            Some("member1")
        );
    }

    #[test]
    fn balancer_tag_leastload_picks_first_when_all_zero() {
        let ctx = minimal_ctx();
        let sel = vec!["member1".to_string(), "member2".to_string()];
        // freedom 候选在途都是 0，min_by_key 稳定取第一个；seq 不参与 leastLoad
        assert_eq!(
            ctx.balancer_tag(&sel, "leastLoad", 99).as_deref(),
            Some("member1")
        );
    }

    #[test]
    fn freedom_accessors_empty_and_dialer_tag_hit() {
        let mut ctx = minimal_ctx();
        assert!(ctx.freedom_sockopt("direct").is_none());
        assert!(ctx.freedom_obfs("direct").is_none());
        assert!(ctx.freedom_hop("direct").is_none());
        assert!(ctx.freedom_dialer_tag("direct").is_none());

        ctx.freedom_dialer_tags = vec!["hop1".to_string()];
        assert_eq!(ctx.freedom_dialer_tag("hop1"), Some("hop1"));
        assert_eq!(ctx.freedom_dialer_tag("other"), None);
    }

    #[test]
    fn fragment_for_falls_back_to_default_tag() {
        let mut ctx = minimal_ctx();
        assert!(ctx.fragment_for("unknown").is_none());

        ctx.fragments.insert(
            "direct".to_string(),
            freedom_fragment::FragmentCfg::default(),
        );
        // 未知 tag 回落到 default_tag=direct
        assert!(ctx.fragment_for("unknown").is_some());

        ctx.fragments.insert(
            "member1".to_string(),
            freedom_fragment::FragmentCfg::default(),
        );
        assert!(ctx.fragment_for("member1").is_some());
    }

    #[test]
    fn sniffing_for_empty_and_present() {
        let mut ctx = minimal_ctx();
        assert!(ctx.sniffing_for("socks-in").is_none());
        ctx.sniffings
            .insert("socks-in".to_string(), sniff::SniffCfg::default());
        assert!(ctx.sniffing_for("socks-in").is_some());
        assert!(ctx.sniffing_for("other-in").is_none());
    }

    #[test]
    fn route_methods_without_router_return_defaults() {
        let ctx = minimal_ctx();
        assert!(!ctx.route_pick("a.test", 443, "tcp", "socks-in"));
        assert!(ctx
            .route_hit_rule(
                "a.test",
                443,
                "tcp",
                "socks-in",
                &route::RouteMeta::default()
            )
            .is_none());
        let (hit, rule, out) = ctx.route_summary(
            "a.test",
            443,
            "tcp",
            "socks-in",
            &route::RouteMeta::default(),
        );
        assert!(!hit);
        assert!(rule.is_none());
        assert!(out.is_none());
    }
}
