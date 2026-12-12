//! Minimal DNS resolver for the client: `dns.servers` over UDP, A/AAAA only,
//! with a TTL cache. Enough for `domainStrategy: IPIfNonMatch` / `UseIP`.

use crate::util::lockok::LockOk;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// 一次解析的结果分类（官方 `LookupIP` + `dns.RCodeFromError` 的等价物）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Lookup {
    /// 拿到地址（按查询类型过滤后非空）与 TTL。
    Ips(Vec<IpAddr>, u32),
    /// 上游答了 NOERROR 但没有对应类型的记录。
    Empty,
    /// 上游应答带非零 rCode（NXDOMAIN = 3、SERVFAIL = 2 …）。
    Rcode(u16),
    /// 所有上游都没应答（超时、报文畸形、没配服务器）。
    Fail,
}

/// `dns.hosts` 的一条映射：官方 `Config_HostMapping` 三种形态。
#[derive(Clone, Debug)]
pub enum HostEntry {
    /// 一组 IP（`"1.2.3.4"` 或 `["1.2.3.4", "::1"]`）。
    Ips(Vec<IpAddr>),
    /// 域名替换（`"proxy.xray.com": "xray.com"`），可再解一层。
    Domain(String),
    /// `"#3"` 这类直接给 rCode。
    Rcode(u16),
}

/// `dns.hosts` 的静态映射表；官方用 `geodata.ParseDomainRule(rule, Domain_Full)`，
/// 也就是**默认精确匹配**，可以写 `domain:` / `keyword:` / `regexp:` 前缀。
#[derive(Clone, Default)]
pub struct Hosts {
    rules: Vec<(crate::route::DomainPattern, HostEntry)>,
}

impl Hosts {
    pub fn new(rules: Vec<(String, HostEntry)>) -> Self {
        let rules = rules
            .into_iter()
            .map(|(key, entry)| {
                let pat = if key.contains(':')
                    && ["regexp:", "domain:", "full:", "keyword:"]
                        .iter()
                        .any(|p| key.starts_with(p))
                {
                    crate::route::DomainPattern::parse(&key)
                } else {
                    crate::route::DomainPattern::parse(&format!("full:{key}"))
                };
                (pat, entry)
            })
            .collect();
        Hosts { rules }
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    fn lookup(&self, host: &str, qtype: u16) -> Option<Result<Vec<IpAddr>, u16>> {
        self.lookup_depth(host, qtype, 5)
    }

    /// 官方 `StaticHosts.lookup`：把所有命中条目 OR 起来（配置 hosts 与
    /// `useSystemHosts` 的同名条目会合并，例如 `9.9.9.9` + `127.0.0.2`），
    /// 任一命中条目是 `#rcode` 就直接返回；只有「唯一一条且是域名」才做替换展开。
    fn lookup_depth(&self, host: &str, qtype: u16, depth: u8) -> Option<Result<Vec<IpAddr>, u16>> {
        let mut found = false;
        let mut out: Vec<IpAddr> = Vec::new();
        let mut domains: Vec<String> = Vec::new();
        for (pat, entry) in &self.rules {
            if !pat.matches(host) {
                continue;
            }
            found = true;
            match entry {
                HostEntry::Rcode(rc) => return Some(Err(*rc)),
                HostEntry::Domain(d) => domains.push(d.to_ascii_lowercase()),
                HostEntry::Ips(ips) => out.extend(ips.iter().copied()),
            }
        }
        if !found {
            return None;
        }
        if out.is_empty() && domains.len() == 1 && depth > 0 {
            let d = &domains[0];
            if d != host {
                if let Some(r) = self.lookup_depth(d, qtype, depth - 1) {
                    return Some(r);
                }
            }
            return Some(Ok(Vec::new()));
        }
        let ipv4 = matches!(qtype, 1);
        out.retain(|ip| ip.is_ipv4() == ipv4);
        Some(Ok(out))
    }
}

/// 官方 `geodata.IPMatcher` 的最小实现：一堆 IP/CIDR 规则（`!` 表示反向）。
#[derive(Clone, Debug, Default)]
pub struct IpMatcher {
    rules: Vec<(IpAddr, u8, bool)>,
}

impl IpMatcher {
    /// 解析 `expectedIPs`/`unexpectedIPs`：`*` 由调用方先摘掉，非法规则在 Build 期
    /// 就已被 `jsonspan::ip_rule_error` 拦下，这里跳过即可。
    pub fn parse(rules: &[String]) -> Option<IpMatcher> {
        let mut out = Vec::new();
        for rule in rules {
            let mut r = rule.as_str();
            let mut reverse = false;
            while let Some(rest) = r.strip_prefix('!') {
                r = rest;
                reverse = !reverse;
            }
            // 官方 `parseGeoIPRule`：`geoip:<code>` 就是 `ext:geoip.dat:<code>`，`ext-ip:` 同义。
            if let Some(stripped) = r.strip_prefix("geoip:") {
                if let Ok((list, entry_rev)) = crate::geoip::load_cidrs("geoip.dat", stripped) {
                    for (ip, bits) in list {
                        out.push((ip, bits, reverse ^ entry_rev));
                    }
                }
                continue;
            }
            if let Some(rest) = r.strip_prefix("ext:").or_else(|| r.strip_prefix("ext-ip:")) {
                if let Some((file, code)) = rest.split_once(':') {
                    if let Ok((list, entry_rev)) = crate::geoip::load_cidrs(file, code) {
                        for (ip, bits) in list {
                            out.push((ip, bits, reverse ^ entry_rev));
                        }
                    }
                }
                continue;
            }
            let (ip_str, prefix) = match r.split_once('/') {
                Some((a, b)) => (a, Some(b)),
                None => (r, None),
            };
            let Ok(ip) = ip_str.parse::<IpAddr>() else {
                continue;
            };
            let max = if ip.is_ipv4() { 32 } else { 128 };
            let bits = match prefix {
                Some(p) if !p.is_empty() => p.parse::<u8>().ok().filter(|b| *b <= max),
                _ => Some(max),
            };
            if let Some(bits) = bits {
                out.push((ip, bits, reverse));
            }
        }
        (!out.is_empty()).then_some(IpMatcher { rules: out })
    }

    fn matches(&self, ip: IpAddr) -> bool {
        self.rules.iter().any(|(net, bits, reverse)| {
            let hit = cidr_match(*net, *bits, ip);
            hit != *reverse
        })
    }

    /// 官方 `FilterIPs`：返回 (命中, 未命中)。
    fn filter(&self, ips: &[IpAddr]) -> (Vec<IpAddr>, Vec<IpAddr>) {
        ips.iter().partition(|ip| self.matches(**ip))
    }
}

fn cidr_match(net: IpAddr, bits: u8, ip: IpAddr) -> bool {
    match (net, ip) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let mask = if bits == 0 {
                0
            } else {
                u32::MAX << (32 - bits as u32)
            };
            u32::from(a) & mask == u32::from(b) & mask
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let mask = if bits == 0 {
                0
            } else {
                u128::MAX << (128 - bits as u32)
            };
            u128::from(a) & mask == u128::from(b) & mask
        }
        _ => false,
    }
}

/// DNS 服务器的取址方式：官方 `NewServer` 按地址 scheme 分派。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServerKind {
    /// `1.1.1.1` / `1.1.1.1:5353`：经典 UDP。
    Udp,
    /// `"fakedns"`：不查上游，直接回假地址池里的地址（`addr` 只是占位）。
    Fake,
    /// `"localhost"`：交给系统解析器（`getaddrinfo`）。
    Local,
    /// `tcp://` / `tcp+local://`：DNS over TCP（RFC 7766，2 字节长度前缀）。
    Tcp,
    /// `https://` / `https+local://` / `h2c://` / `h2c+local://`：DoH。
    Doh,
    /// `quic+local://`：DNS over QUIC（RFC 9250，ALPN `doq`，默认端口 853）。
    Doq,
}

#[derive(Clone, Debug)]
pub struct DnsServer {
    pub addr: SocketAddr,
    /// 取址方式（`fake` 曾经是独立布尔，`localhost` / TCP 也需要同一处分支）。
    pub kind: ServerKind,
    /// `tcp://dns.example.com` 这类主机名：`addr` 是占位，查询前用系统解析补齐。
    pub host: Option<String>,
    /// DoH 的完整 URL（`https://dns.google/dns-query`）。
    pub url: Option<String>,
    /// 取址方式带 `+local`（或 `quic+local://`）：官方这类走 `internet.DialSystem` 直连，
    /// access 日志的 detour 记 `local`；不带 local 的走 dispatcher，记 `system >> <默认出站>`。
    pub via_local: bool,
    /// `servers[].domains`：非空时这个 server 只服务命中的域名（官方按 `Domain_Substr` 解析）。
    pub domains: Vec<crate::route::DomainPattern>,
    /// `servers[].skipFallback`：不参与兜底查询（只在域名规则命中时才用）。
    pub skip_fallback: bool,
    pub expected: Option<IpMatcher>,
    /// `expectedIPs` 里出现 `*`（官方 `actPrior`）：只做优先，不命中也保留原答案。
    pub act_prior: bool,
    pub unexpected: Option<IpMatcher>,
    pub act_unprior: bool,
    /// `servers[].finalQuery`：选中它就不再往后查（官方 `sortClients` 里提前返回）。
    pub final_query: bool,
    /// 生效的 A/AAAA 开关（顶层 `queryStrategy` 收窄 `servers[].queryStrategy`，批次 340）。
    pub v4: bool,
    pub v6: bool,
    /// `servers[].queryStrategy` 原文（批次 340）。
    pub strategy: Option<String>,
    /// 官方 `net.Endpoint` 的 proto text 形式，用于 `no QueryStrategy available for …`。
    pub endpoint: String,
    /// `servers[].timeoutMs`（缺省 4000ms，官方 `NewClient` 的默认值）。
    pub timeout: Duration,
    /// 生效的 EDNS0 Client Subnet 地址（`servers[].clientIp` 优先，其次顶层
    /// `dns.clientIp`，批次 343）。
    pub client_ip: Option<std::net::IpAddr>,
    /// `servers[].disableCache`：`Some(true)` 时这个 server 自己的应答既不读缓存也不写缓存；
    /// `None` 表示跟随顶层 `dns.disableCache`（批次 347）。
    pub disable_cache: Option<bool>,
    /// `servers[].serveStale`：`Some(_)` 时覆盖顶层 `dns.serveStale`（批次 348）。
    pub serve_stale: Option<bool>,
    /// `servers[].serveExpiredTTL`：过期记录还能用多久（秒），`None` 跟随顶层（批次 348）。
    pub serve_expired_ttl: Option<u32>,
    /// 生效的 client tag：`servers[].tag` → 顶层 `dns.tag` → `xray.system.<n>`（批次 349）。
    /// 官方 `IsOwnLink` 用它与入站 tag 比相等，命中就把 dns 出站的报文原样转发（防自环）。
    pub tag: String,
}

impl Resolver {
    /// 官方 `app/dns.DNS.MayUseSystemResolver()`：没有任何 name server，或某个
    /// server 是 `localhost` 时，解析可能落回系统解析器。tun 的 DNS 接管必须
    /// 在这种配置下拒绝，否则 systemd-resolved 指向 TUN 会形成解析回环。
    pub fn may_use_system_resolver(&self) -> bool {
        self.servers.is_empty() || self.servers.iter().any(|s| s.kind == ServerKind::Local)
    }
}

impl DnsServer {
    /// 官方各 name server 的 `Name()`（日志与 `will use DNS in order` 里用它标识上游）：
    /// UDP 走 `strings.ToUpper(dest.String())` → `UDP:1.1.1.1:53`；TCP 是 `TCP//host:port`
    /// （local 版 `TCPL//`）；DoH 是 `DOH//host[:port]` / `DOHL//`；DoQ 直接用原 url；
    /// `localhost` 与 fakedns 是固定名。
    pub fn name(&self) -> String {
        match self.kind {
            ServerKind::Udp => format!("UDP:{}", self.addr),
            ServerKind::Fake => "FakeDNS".to_string(),
            ServerKind::Local => "localhost".to_string(),
            ServerKind::Tcp => format!(
                "{}//{}",
                if self.via_local { "TCPL" } else { "TCP" },
                self.addr_text()
            ),
            ServerKind::Doh => {
                let host = self
                    .url
                    .as_deref()
                    .map(|u| u.split("://").nth(1).unwrap_or(u))
                    .map(|u| u.split('/').next().unwrap_or(u))
                    .unwrap_or_default();
                format!("{}//{}", if self.via_local { "DOHL" } else { "DOH" }, host)
            }
            ServerKind::Doq => format!("quic+local://{}", self.addr_text()),
        }
    }

    /// `host:port`：域名写法保留域名（官方 `dest.NetAddr()` 同口径）。
    fn addr_text(&self) -> String {
        match self.host.as_deref() {
            Some(h) => format!("{h}:{}", self.addr.port()),
            None => self.addr.to_string(),
        }
    }

    pub fn new(addr: SocketAddr) -> Self {
        DnsServer {
            addr,
            kind: ServerKind::Udp,
            host: None,
            url: None,
            via_local: false,
            domains: Vec::new(),
            skip_fallback: false,
            expected: None,
            act_prior: false,
            unexpected: None,
            act_unprior: false,
            final_query: false,
            v4: true,
            v6: true,
            strategy: None,
            endpoint: String::new(),
            timeout: Duration::from_millis(4000),
            client_ip: None,
            disable_cache: None,
            serve_stale: None,
            serve_expired_ttl: None,
            tag: String::new(),
        }
    }

    /// `domains` 非空且命中（`domains` 为空表示「默认 server」，不参与优先匹配）。
    fn domain_hit(&self, host: &str) -> bool {
        !self.domains.is_empty() && self.domains.iter().any(|d| d.matches(host))
    }

    /// 官方 `Client.QueryIP` 里的 expected/unexpected 过滤，返回最终可用地址。
    fn apply_ip_filters(&self, mut ips: Vec<IpAddr>) -> Vec<IpAddr> {
        if let Some(m) = &self.expected {
            if !self.act_prior {
                ips = m.filter(&ips).0;
                if ips.is_empty() {
                    return ips;
                }
            }
        }
        if let Some(m) = &self.unexpected {
            if !self.act_unprior {
                ips = m.filter(&ips).1;
                if ips.is_empty() {
                    return ips;
                }
            }
        }
        if let Some(m) = &self.expected {
            if self.act_prior {
                let (hit, _) = m.filter(&ips);
                if !hit.is_empty() {
                    ips = hit;
                }
            }
        }
        if let Some(m) = &self.unexpected {
            if self.act_unprior {
                let (_, rest) = m.filter(&ips);
                if !rest.is_empty() {
                    ips = rest;
                }
            }
        }
        ips
    }
}

/// 经 dispatcher 拨到 DNS 上游时用的流：freedom 直连的 `TcpStream` 与代理出站的
/// duplex 半端都归一到这个接口。
pub(crate) trait DnsIo: tokio::io::AsyncRead + tokio::io::AsyncWrite {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + ?Sized> DnsIo for T {}

pub(crate) type DispatchStream = Box<dyn DnsIo + Unpin + Send>;

/// 拨号回调 `(host, port) -> 流`。对应官方 `internet.Dial(ctx, dest)`：先按路由规则
/// 选出站，再由该出站把连接打到目标。由 `app/run.rs` 在 `Ctx` 建好后注入。
///
/// 用回调而不是直接传 `Ctx`，是为了让 `net` 层不依赖 `app` 层（DNS 也服务于
/// 启动早期的解析，此时 dispatcher 可能还没就绪，没有回调就退回直连）。
/// 第三个参数是「是否走路由」：
/// - `false`：官方 `internet.Dial` 语义（DNS over TCP 的 `tcp://`），只走默认出站；
/// - `true`：官方 `dispatcher.Dispatch` 语义（DoH 的 `https://` / `h2c://`），
///   先按路由规则选出站。
pub(crate) type DispatchDial = std::sync::Arc<
    dyn Fn(
            String,
            u16,
            bool,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = std::io::Result<DispatchStream>> + Send>,
        > + Send
        + Sync,
>;

/// UDP 上游的 dispatch 回调（官方 `nameserver_udp.go`：`udp.NewDispatcher(dispatcher, …)`
/// 的 `Dispatch`，走完整路由，可被规则指到代理出站）。
/// 第四个参数是等待回包的时长；返回 `Ok(None)` 表示「该目标不需要代发，按直连处理」。
pub(crate) type DispatchUdp = std::sync::Arc<
    dyn Fn(
            String,
            u16,
            Vec<u8>,
            Duration,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = std::io::Result<Option<Vec<u8>>>> + Send>,
        > + Send
        + Sync,
>;

#[derive(Clone)]
pub struct Resolver {
    servers: Vec<DnsServer>,
    hosts: Hosts,
    /// 官方 `dns.disableFallback` / `disableFallbackIfMatch`（批次 339）。
    disable_fallback: bool,
    disable_fallback_if_match: bool,
    /// 顶层 `dns.queryStrategy` 的生效开关（`useip4` 关 AAAA、`useip6` 关 A 等，批次 340）。
    v4: bool,
    v6: bool,
    /// `dns.enableParallelQuery`：按 `sortClients` 的顺序并发查，谁先拿到地址就用谁（批次 341）。
    parallel: bool,
    /// 顶层 `dns.disableCache`（批次 347）。
    disable_cache: bool,
    /// 顶层 `dns.serveStale` / `dns.serveExpiredTTL`（批次 348）。
    serve_stale: bool,
    serve_expired_ttl: u32,
    /// 缓存按官方「每个 client 一份」建模：key 带上 server 下标。
    cache: std::sync::Arc<Mutex<HashMap<(usize, String, u16), (Vec<IpAddr>, u32, Instant)>>>,
    /// `dns.script` 的 Lua 引擎；配了它就不再走上游串行/并行解析。
    /// 用 `OnceLock` 是为了能在 `Arc<Resolver>` 建好之后（启动校验阶段）再挂上去。
    script: std::sync::Arc<std::sync::OnceLock<std::sync::Arc<crate::dns_script::DnsScript>>>,
    /// DoH 客户端：真连一次就要 TLS + h2，按时懒建、按 server 下标复用。
    doh: std::sync::Arc<
        std::sync::Mutex<
            HashMap<
                usize,
                std::sync::Arc<tokio::sync::Mutex<Option<crate::net::xdns::doh::DohResolver>>>,
            >,
        >,
    >,
    /// 非 `+local` 的 DNS 上游经 dispatcher 拨号（官方 `internet.Dial`）。
    /// `OnceLock` 因为 `Arc<Resolver>` 建好、`Ctx` 就绪之后才能挂上。
    dial: std::sync::Arc<std::sync::OnceLock<DispatchDial>>,
    /// UDP 上游经 dispatcher 代发（官方 `udp.Dispatcher`）。没挂之前一律直连。
    udp_dial: std::sync::Arc<std::sync::OnceLock<DispatchUdp>>,
    /// DoQ 连接：一条 QUIC 连接上开多条双向流，按 server 下标懒建并复用。
    doq: std::sync::Arc<
        std::sync::Mutex<
            HashMap<
                usize,
                std::sync::Arc<tokio::sync::Mutex<Option<(quinn::Endpoint, quinn::Connection)>>>,
            >,
        >,
    >,
    /// 顶层 `fakeDns` 的池（官方 `FakeDNSEngine`），`servers: ["fakedns"]` 用它作答。
    fake_pools: std::sync::Arc<std::sync::OnceLock<std::sync::Arc<crate::fakedns::FakeDnsPools>>>,
}

/// 一次上游查询用到的共享状态。单独拆出来是为了让并行查询（`enableParallelQuery`）
/// 和 serveStale 的后台刷新能在 `tokio::spawn`（要求 `'static`）里跑——此前这两条路径
/// 都直接调 UDP 的 `query_addr`，对 DoH/TCP/DoQ/fakedns/localhost 上游是错的。
#[derive(Clone)]
pub(crate) struct QueryState {
    dial: Option<DispatchDial>,
    udp_dial: Option<DispatchUdp>,
    doh: std::sync::Arc<
        std::sync::Mutex<
            HashMap<
                usize,
                std::sync::Arc<tokio::sync::Mutex<Option<crate::net::xdns::doh::DohResolver>>>,
            >,
        >,
    >,
    doq: std::sync::Arc<
        std::sync::Mutex<
            HashMap<
                usize,
                std::sync::Arc<tokio::sync::Mutex<Option<(quinn::Endpoint, quinn::Connection)>>>,
            >,
        >,
    >,
    fake_pools: std::sync::Arc<std::sync::OnceLock<std::sync::Arc<crate::fakedns::FakeDnsPools>>>,
}

impl QueryState {
    fn fake_pools(&self) -> Option<std::sync::Arc<crate::fakedns::FakeDnsPools>> {
        self.fake_pools.get().cloned()
    }
}

impl Resolver {
    /// 把查询需要的共享状态按需克隆一份（Arc 计数 +1，很便宜）。
    fn qstate(&self) -> QueryState {
        QueryState {
            dial: self.dial.get().cloned(),
            udp_dial: self.udp_dial.get().cloned(),
            doh: self.doh.clone(),
            doq: self.doq.clone(),
            fake_pools: self.fake_pools.clone(),
        }
    }

    /// 挂上「经 dispatcher 拨号」的回调（`app/run.rs` 在 `Ctx` 建好后调用）。
    /// 没挂之前，`tcp://` / `https://` 退回直连（与 `+local` 同路径）。
    pub fn bind_dial(&self, f: DispatchDial) {
        let _ = self.dial.set(f);
    }

    /// 挂上「UDP 上游经 dispatcher 代发」的回调。
    pub fn bind_udp_dial(&self, f: DispatchUdp) {
        let _ = self.udp_dial.set(f);
    }

    pub fn new(servers: Vec<DnsServer>) -> Self {
        Self::with_hosts(servers, Hosts::default())
    }

    pub fn with_hosts(servers: Vec<DnsServer>, hosts: Hosts) -> Self {
        Self::with_options(servers, hosts, false, false)
    }

    pub fn with_options(
        servers: Vec<DnsServer>,
        hosts: Hosts,
        disable_fallback: bool,
        disable_fallback_if_match: bool,
    ) -> Self {
        Self::with_strategy(
            servers,
            hosts,
            disable_fallback,
            disable_fallback_if_match,
            true,
            true,
        )
    }

    pub fn with_strategy(
        servers: Vec<DnsServer>,
        hosts: Hosts,
        disable_fallback: bool,
        disable_fallback_if_match: bool,
        v4: bool,
        v6: bool,
    ) -> Self {
        Resolver {
            servers,
            hosts,
            disable_fallback,
            disable_fallback_if_match,
            v4,
            v6,
            parallel: false,
            disable_cache: false,
            serve_stale: false,
            serve_expired_ttl: 0,
            cache: std::sync::Arc::new(Mutex::new(HashMap::new())),
            script: std::sync::Arc::new(std::sync::OnceLock::new()),
            dial: std::sync::Arc::new(std::sync::OnceLock::new()),
            udp_dial: std::sync::Arc::new(std::sync::OnceLock::new()),
            doh: std::sync::Arc::new(std::sync::Mutex::new(HashMap::new())),
            doq: std::sync::Arc::new(std::sync::Mutex::new(HashMap::new())),
            fake_pools: std::sync::Arc::new(std::sync::OnceLock::new()),
        }
    }

    /// 挂上 `fakeDns` 的池（官方 `FakeDNSEngine` 特性）。
    pub fn set_fake_pools(&self, pools: std::sync::Arc<crate::fakedns::FakeDnsPools>) {
        let _ = self.fake_pools.set(pools);
    }

    /// 供 `destOverride: ["fakedns"]` 反查域名。
    /// 官方建各 name server 时的启动日志：DoH 打 `DNS: created DOH client for <url>, with h2c <bool>`，
    /// DoQ 打 `DNS: created Local DNS-over-QUIC client for <url>`；UDP/TCP/localhost/fakedns 不打。
    pub fn log_created(&self) {
        for s in &self.servers {
            match s.kind {
                ServerKind::Doh => {
                    let mode = if s.via_local { "DOHL" } else { "DOH" };
                    let h2c = s.url.as_deref().is_some_and(|u| u.starts_with("http://"));
                    let shown = s
                        .url
                        .as_deref()
                        .map(|u| u.replacen("http://", "https://", 1))
                        .unwrap_or_default();
                    crate::log_line(
                        crate::LogLevel::Info,
                        &format!("app/dns: DNS: created {mode} client for {shown}, with h2c {h2c}"),
                    );
                }
                ServerKind::Udp => crate::log_line(
                    crate::LogLevel::Info,
                    &format!(
                        "app/dns: DNS: created UDP client initialized for {}",
                        s.addr_text()
                    ),
                ),
                ServerKind::Tcp => crate::log_line(
                    crate::LogLevel::Info,
                    &format!(
                        "app/dns: DNS: created {}TCP client initialized for {}://{}",
                        if s.via_local { "Local " } else { "" },
                        if s.via_local { "tcp+local" } else { "tcp" },
                        s.addr_text()
                    ),
                ),
                ServerKind::Local => crate::log_line(
                    crate::LogLevel::Info,
                    "app/dns: DNS: created localhost client",
                ),
                ServerKind::Doq => crate::log_line(
                    crate::LogLevel::Info,
                    &format!(
                        "app/dns: DNS: created Local DNS-over-QUIC client for {}",
                        s.name()
                    ),
                ),
                _ => {}
            }
        }
    }

    pub fn fake_pools(&self) -> Option<std::sync::Arc<crate::fakedns::FakeDnsPools>> {
        self.fake_pools.get().cloned()
    }

    /// 挂上 `dns.script` 的引擎（官方 `DNS.script`）。
    pub fn set_script(&self, script: std::sync::Arc<crate::dns_script::DnsScript>) {
        let _ = self.script.set(script);
    }

    pub fn has_script(&self) -> bool {
        self.script.get().is_some()
    }

    /// 脚本 `Server:Query` 的桥（需要 `Arc<Resolver>` 自身，所以由启动流程构造后复用）。
    pub fn script_servers(
        self: &std::sync::Arc<Self>,
    ) -> std::sync::Arc<dyn crate::dns_script::ServerQuery> {
        std::sync::Arc::new(ScriptServers {
            resolver: self.clone(),
        })
    }

    /// servery 的对外名字：`servers[].tag`，没有 tag 时用地址（官方 `client.Name()`）。
    pub fn server_tags(&self) -> Vec<String> {
        self.servers
            .iter()
            .map(|s| {
                if s.tag.is_empty() {
                    s.addr.to_string()
                } else {
                    s.tag.clone()
                }
            })
            .collect()
    }

    /// 只查指定的第 `idx` 台服务器（脚本 `Server:Query` 用），带 `expectedIPs` 等过滤。
    pub async fn lookup_one_server(&self, idx: usize, name: &str, qtype: u16) -> Lookup {
        let Some(server) = self.servers.get(idx) else {
            return Lookup::Fail;
        };
        let ipv4 = matches!(qtype, 1);
        let Some((ips, ttl, rcode)) = self.query(idx, server, name, qtype).await else {
            return Lookup::Fail;
        };
        if rcode != 0 {
            return Lookup::Rcode(rcode);
        }
        if (ipv4 && !server.v4) || (!ipv4 && !server.v6) {
            return Lookup::Empty;
        }
        let ips: Vec<IpAddr> = ips.into_iter().filter(|ip| ip.is_ipv4() == ipv4).collect();
        let ips = server.apply_ip_filters(ips);
        if ips.is_empty() {
            return Lookup::Empty;
        }
        Lookup::Ips(ips, ttl.unwrap_or(60).max(1) as u32)
    }

    /// 交给 `dns.script` 作答：脚本是同步的，整段丢到阻塞线程里跑，
    /// 脚本内部的 `Server:Query` 再用 `block_on` 回到上游查询。
    async fn lookup_script(
        &self,
        script: std::sync::Arc<crate::dns_script::DnsScript>,
        name: &str,
        qtype: u16,
    ) -> Lookup {
        let Some(bridge) = script.servers().or_else(|| {
            crate::sockopt::resolver().map(|r| {
                std::sync::Arc::new(ScriptServers { resolver: r })
                    as std::sync::Arc<dyn crate::dns_script::ServerQuery>
            })
        }) else {
            return Lookup::Fail;
        };
        let ipv4 = matches!(qtype, 1);
        let domain = name.to_string();
        let joined =
            tokio::task::spawn_blocking(move || script.query(&domain, ipv4, !ipv4, false, bridge))
                .await;
        match joined {
            Ok(crate::dns_script::ScriptResult::Ips(ips, ttl)) => Lookup::Ips(ips, ttl.max(1)),
            Ok(crate::dns_script::ScriptResult::Empty) => Lookup::Empty,
            Ok(crate::dns_script::ScriptResult::Error(e)) => {
                crate::app::log::log_line(
                    crate::app::log::LogLevel::Warning,
                    &format!("app/dns: DNS script error: {e}"),
                );
                Lookup::Fail
            }
            Err(_) => Lookup::Fail,
        }
    }

    pub fn set_parallel(&mut self, parallel: bool) {
        self.parallel = parallel;
    }

    /// 顶层 `dns.disableCache`。
    pub fn set_disable_cache(&mut self, disable: bool) {
        self.disable_cache = disable;
    }

    /// 顶层 `dns.serveStale` / `dns.serveExpiredTTL`。
    /// 官方 `DNS.IsOwnLink`：入站 tag 与任一 client 的 tag 相同即视为自环。
    pub fn is_own_link(&self, inbound_tag: &str) -> bool {
        !inbound_tag.is_empty() && self.servers.iter().any(|s| s.tag == inbound_tag)
    }

    pub fn set_serve_stale(&mut self, serve_stale: bool, serve_expired_ttl: u32) {
        self.serve_stale = serve_stale;
        self.serve_expired_ttl = serve_expired_ttl;
    }

    fn serve_stale_for(&self, idx: usize) -> bool {
        self.servers
            .get(idx)
            .and_then(|s| s.serve_stale)
            .unwrap_or(self.serve_stale)
    }

    fn serve_expired_ttl_for(&self, idx: usize) -> u32 {
        self.servers
            .get(idx)
            .and_then(|s| s.serve_expired_ttl)
            .unwrap_or(self.serve_expired_ttl)
    }

    fn cache_disabled_for(&self, idx: usize) -> bool {
        self.servers
            .get(idx)
            .and_then(|s| s.disable_cache)
            .unwrap_or(self.disable_cache)
    }

    /// 官方 `sortClients`：域名规则命中的先查（`finalQuery` 命中即止），再按配置顺序
    /// 兜底（跳过已用过的和 `skipFallback`）；`disableFallback`/`disableFallbackIfMatch`
    /// 关掉兜底；一个都没有时退回第一个 server。
    fn order(&self, host: &str) -> Vec<usize> {
        let mut used = vec![false; self.servers.len()];
        let mut out: Vec<usize> = Vec::new();
        let mut has_match = false;
        for (idx, server) in self.servers.iter().enumerate() {
            if !server.domain_hit(host) {
                continue;
            }
            used[idx] = true;
            out.push(idx);
            has_match = true;
            if server.final_query {
                return out;
            }
        }
        if !(self.disable_fallback || (self.disable_fallback_if_match && has_match)) {
            for (idx, server) in self.servers.iter().enumerate() {
                if used[idx] || server.skip_fallback {
                    continue;
                }
                out.push(idx);
                if server.final_query {
                    return out;
                }
            }
        }
        if out.is_empty() && !self.servers.is_empty() {
            out.push(0);
        }
        out
    }

    /// Resolve a host name to addresses, cached until the record's TTL expires.
    pub async fn lookup(&self, host: &str) -> Option<Vec<IpAddr>> {
        self.lookup_type(host, 1).await
    }

    /// D8：仅查静态 `dns.hosts`（freedom 拨号前的 hosts 改写），**不**回退上游/系统解析。
    /// 命中且有 A（IPv4）记录时返回 IP 列表；未配置、未命中或仅有 AAAA 时返回 `None`，
    /// 由调用方回退到原有系统解析（resolv 配置）。与 `lookup_full` 的区别是同步、无缓存、
    /// 不触发上游查询，保证「先查 hosts，命中即用，未命中才走 resolv」的优先级。
    pub fn lookup_hosts(&self, host: &str) -> Option<Vec<IpAddr>> {
        if self.hosts.is_empty() {
            return None;
        }
        let name = host.trim_end_matches('.').to_ascii_lowercase();
        match self.hosts.lookup(&name, 1) {
            Some(Ok(ips)) => {
                let v4: Vec<IpAddr> = ips.into_iter().filter(|ip| ip.is_ipv4()).collect();
                if v4.is_empty() {
                    None
                } else {
                    Some(v4)
                }
            }
            _ => None,
        }
    }

    /// 按查询类型解析：`1` = A，`28` = AAAA（`dns` 出站本地作答要用）。
    pub async fn lookup_type(&self, host: &str, qtype: u16) -> Option<Vec<IpAddr>> {
        match self.lookup_full(host, qtype).await {
            Lookup::Ips(ips, _) => Some(ips),
            _ => None,
        }
    }

    /// `dns` 出站要按官方的分类回不同的应答：有地址 / 空应答（NOERROR 无记录）/
    /// 上游给了非零 rCode（例如 NXDOMAIN）/ 完全问不到（超时、报文坏）。
    pub async fn lookup_full(&self, host: &str, qtype: u16) -> Lookup {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Lookup::Ips(vec![ip], 10);
        }
        // `queryStrategy` 关掉的地址族直接算空应答（官方 `LookupIP` 起手就按 option 收窄）。
        let want_v4 = matches!(qtype, 1);
        if (want_v4 && !self.v4) || (!want_v4 && !self.v6) {
            return Lookup::Empty;
        }
        let name = host.trim_end_matches('.').to_ascii_lowercase();
        // 官方 `LookupIP` 先查静态 hosts（TTL 固定 10）。
        if !self.hosts.is_empty() {
            match self.hosts.lookup(&name, qtype) {
                Some(Err(0)) => return Lookup::Empty,
                Some(Err(rc)) => return Lookup::Rcode(rc),
                Some(Ok(ips)) if ips.is_empty() => return Lookup::Empty,
                Some(Ok(ips)) => {
                    let ips: Vec<IpAddr> = ips
                        .into_iter()
                        .filter(|ip| ip.is_ipv4() == want_v4)
                        .collect();
                    if ips.is_empty() {
                        return Lookup::Empty;
                    }
                    return Lookup::Ips(ips, 10);
                }
                None => {}
            }
        }
        // 官方 `DNS.LookupIP`：hosts 未命中时，配了 `dns.script` 就完全交给脚本；
        // 脚本自己用 `xray.dns.Servers` 决定怎么查（不再走下面的串行/并行解析）。
        if let Some(script) = self.script.get().cloned() {
            return self.lookup_script(script, &name, qtype).await;
        }
        self.lookup_servers_only(&name, qtype).await
    }

    /// hosts 之后的默认解析：按 `order` 走缓存、serveStale、并行/串行上游。
    async fn lookup_servers_only(&self, name: &str, qtype: u16) -> Lookup {
        let name = name.to_string();
        let want_v4 = matches!(qtype, 1);
        let order = self.order(&name);
        let now = Instant::now();
        // 官方每个 client 一份缓存：这里先按顺序看各自有没有未过期记录。
        // 命中时官方回的是「剩余 TTL」（`ceil(time.Until(Expire))`），不是记录的原始 TTL。
        for &idx in &order {
            if self.cache_disabled_for(idx) {
                continue;
            }
            let key = (idx, name.clone(), qtype);
            let hit = self
                .cache
                .lock()
                .unwrap()
                .get(&key)
                .map(|(ips, _ttl, until)| (ips.clone(), *until));
            if let Some((ips, until)) = hit {
                if until > now {
                    let ttl = ttl_ceil(until, now);
                    crate::logsink::write_dns(
                        &self.servers[idx].name(),
                        "cache HIT:",
                        &format!("{name}."),
                        &ips.iter().map(|i| i.to_string()).collect::<Vec<_>>(),
                        None,
                    );
                    return Lookup::Ips(ips, ttl);
                }
            }
        }
        // 官方 `queryIP` 的 `cache OPTIMISTE` 分支：记录已过期但 `serveStale` 允许时，
        // 立刻把旧地址以 TTL=1 回给客户端，同时在后台发起一次刷新（`pull`）。
        for &idx in &order {
            if self.cache_disabled_for(idx) || !self.serve_stale_for(idx) {
                continue;
            }
            let key = (idx, name.clone(), qtype);
            let hit = self
                .cache
                .lock()
                .unwrap()
                .get(&key)
                .map(|(ips, _ttl, until)| (ips.clone(), *until));
            let Some((ips, until)) = hit else { continue };
            if until > now {
                continue;
            }
            // 官方把 `serveExpiredTTL` 存成负数再比 `-limit < ttl`，等价「过期不超过 limit 秒」；
            // `0` 表示不限。
            let limit = self.serve_expired_ttl_for(idx);
            if limit != 0 && now.duration_since(until).as_secs() > limit as u64 {
                continue;
            }
            // 官方 `nameserver_cached.go` 的 `cache OPTIMISTE:` 分支（serveStale 回旧地址）。
            crate::logsink::write_dns(
                &self.servers[idx].name(),
                "cache OPTIMISTE:",
                &format!("{name}."),
                &ips.iter().map(|i| i.to_string()).collect::<Vec<_>>(),
                None,
            );
            self.spawn_refresh(idx, name.clone(), qtype);
            return Lookup::Ips(ips, 1);
        }
        // 官方 `logDecision`：缓存都 miss 之后才打这条决定顺序的 Debug。
        if !order.is_empty() {
            let names: Vec<String> = order.iter().map(|&i| self.servers[i].name()).collect();
            crate::log_line(
                crate::LogLevel::Debug,
                &format!(
                    "app/dns: domain {name} will use DNS in order: [{}]",
                    names.join(" ")
                ),
            );
        }
        if self.parallel && order.len() > 1 {
            return self.parallel_lookup(&name, qtype, order, want_v4).await;
        }
        let mut empty = false;
        for idx in order {
            let server = &self.servers[idx];
            let fqdn = format!("{}.", name.trim_end_matches('.'));
            // 官方 `sendQuery` 的第一行：UDP/TCP 是 `<server> querying DNS for: <fqdn>`，
            // DoH/DoQ 是 `<server> querying: <fqdn>`（三份 nameserver 各写各的）。
            let verb = match server.kind {
                ServerKind::Udp | ServerKind::Tcp => "querying DNS for:",
                _ => "querying:",
            };
            crate::log_line(
                crate::LogLevel::Info,
                &format!("app/dns: {} {verb} {fqdn}", server.name()),
            );
            let Some((ips, ttl, rcode)) = self.query(idx, server, &name, qtype).await else {
                // 官方 `serialQuery`：拿不到结果（含空应答）都记这一行。
                crate::log_line(
                    crate::LogLevel::Info,
                    &format!(
                        "app/dns: failed to lookup ip for domain {name} at server {} in serial query mode > app/dns: record not found",
                        server.name()
                    ),
                );
                continue;
            };
            if rcode != 0 {
                // 官方 `dns.RCodeFromError` 把 NXDOMAIN 之类的应答错误原样带回客户端。
                return Lookup::Rcode(rcode);
            }
            if (want_v4 && !server.v4) || (!want_v4 && !server.v6) {
                empty = true;
                continue;
            }
            // 一次应答里可能 A/AAAA 混排，按查询类型过滤。
            let ipv4 = matches!(qtype, 1);
            let ips: Vec<IpAddr> = ips.into_iter().filter(|ip| ip.is_ipv4() == ipv4).collect();
            let ips = server.apply_ip_filters(ips);
            if !ips.is_empty() {
                let ttl = ttl.unwrap_or(60).max(1) as u32;
                if !self.cache_disabled_for(idx) {
                    self.cache.lock_ok().insert(
                        (idx, name.clone(), qtype),
                        (
                            ips.clone(),
                            ttl,
                            Instant::now() + Duration::from_secs(ttl as u64),
                        ),
                    );
                }
                return Lookup::Ips(ips, ttl);
            }
            empty = true;
        }
        if empty {
            Lookup::Empty
        } else {
            Lookup::Fail
        }
    }

    /// 官方 `parallelQuery`：所有 client 同时发，第一个拿到地址的直接返回；全失败时按
    /// `mergeQueryErrors` 的口径（优先非空错、再空应答、最后无应答）收尾。
    async fn parallel_lookup(
        &self,
        name: &str,
        qtype: u16,
        order: Vec<usize>,
        want_v4: bool,
    ) -> Lookup {
        // 并行路径同样要按 kind 分派：Fake/Local/Tcp/DoH/DoQ server 不能直接走裸 UDP。
        let mut set = tokio::task::JoinSet::new();
        let st = self.qstate();
        for idx in order {
            let server = self.servers[idx].clone();
            let host = name.to_string();
            let st = st.clone();
            set.spawn(async move {
                // 每条分支都走完整的分派（UDP / DoH / DoQ / TCP / fakedns / localhost），
                // 不能再用 UDP 专用的 query_addr。
                let r = query_with(&st, idx, &server, &host, qtype).await;
                (idx, server, r)
            });
        }
        let mut saw_empty = false;
        let mut rcode: Option<u16> = None;
        while let Some(joined) = set.join_next().await {
            let Ok((idx, server, Some((ips, ttl, rc)))) = joined else {
                continue;
            };
            if rc != 0 {
                rcode.get_or_insert(rc);
                continue;
            }
            if (want_v4 && !server.v4) || (!want_v4 && !server.v6) {
                saw_empty = true;
                continue;
            }
            let ips: Vec<IpAddr> = ips
                .into_iter()
                .filter(|ip| ip.is_ipv4() == want_v4)
                .collect();
            let ips = server.apply_ip_filters(ips);
            if ips.is_empty() {
                saw_empty = true;
                continue;
            }
            let ttl = ttl.unwrap_or(60).max(1) as u32;
            if !self.cache_disabled_for(idx) {
                self.cache.lock_ok().insert(
                    (idx, name.to_string(), qtype),
                    (
                        ips.clone(),
                        ttl,
                        Instant::now() + Duration::from_secs(ttl as u64),
                    ),
                );
            }
            return Lookup::Ips(ips, ttl);
        }
        match rcode {
            Some(rc) => Lookup::Rcode(rc),
            None if saw_empty => Lookup::Empty,
            None => Lookup::Fail,
        }
    }

    /// 官方 `pull`：stale 命中后异步重查同一个 client，成功后写回它自己的缓存。
    fn spawn_refresh(&self, idx: usize, name: String, qtype: u16) {
        let Some(server) = self.servers.get(idx).cloned() else {
            return;
        };
        let cache = self.cache.clone();
        let st = self.qstate();
        tokio::spawn(async move {
            let Some((ips, ttl, rcode)) = query_with(&st, idx, &server, &name, qtype).await else {
                return;
            };
            if rcode != 0 {
                return;
            }
            let ipv4 = matches!(qtype, 1);
            let ips: Vec<IpAddr> = ips.into_iter().filter(|ip| ip.is_ipv4() == ipv4).collect();
            let ips = server.apply_ip_filters(ips);
            if ips.is_empty() {
                return;
            }
            let ttl = ttl.unwrap_or(60).max(1) as u32;
            cache.lock_ok().insert(
                (idx, name, qtype),
                (ips, ttl, Instant::now() + Duration::from_secs(ttl as u64)),
            );
        });
    }

    async fn query(
        &self,
        idx: usize,
        server: &DnsServer,
        host: &str,
        qtype: u16,
    ) -> Option<(Vec<IpAddr>, Option<u64>, u16)> {
        query_with(&self.qstate(), idx, server, host, qtype).await
    }
}

/// 真正的一次上游查询：按 `kind` 分派到 UDP / fakedns / localhost / DoH / DoQ / TCP。
async fn query_with(
    st: &QueryState,
    idx: usize,
    server: &DnsServer,
    host: &str,
    qtype: u16,
) -> Option<(Vec<IpAddr>, Option<u64>, u16)> {
    if server.kind == ServerKind::Fake {
        // 官方 `FakeDNSServer.QueryIP`：ttl 固定 1，池没挂上就是错误。
        let Some(pools) = st.fake_pools() else {
            crate::logsink::write_dns(
                "FakeDNS",
                "Unable to locate a fake DNS Engine",
                &format!("{}.", host.trim_end_matches('.')),
                &[],
                None,
            );
            return None;
        };
        let v4 = qtype == 1;
        let v6 = qtype == 28;
        let ips = pools.get_fake_ip_for_domain3(host, v4, v6);
        if ips.is_empty() {
            return Some((Vec::new(), None, 0));
        }
        crate::logsink::write_dns(
            "FakeDNS",
            "got answer:",
            &format!("{}.", host.trim_end_matches('.')),
            &ips.iter().map(|i| i.to_string()).collect::<Vec<_>>(),
            None,
        );
        return Some((ips, Some(1), 0));
    }
    if server.kind == ServerKind::Local {
        // 官方 `LocalNameServer`：直接问系统解析器，TTL 用 `dns.DefaultTTL`（300）。
        let ips = lookup_local(host, qtype).await;
        if ips.is_empty() {
            return Some((Vec::new(), None, 0));
        }
        crate::logsink::write_dns(
            "localhost",
            "got answer:",
            &format!("{}.", host.trim_end_matches('.')),
            &ips.iter().map(|i| i.to_string()).collect::<Vec<_>>(),
            Some(Instant::now().saturating_duration_since(Instant::now())),
        );
        return Some((ips, Some(300), 0));
    }
    if server.kind == ServerKind::Doh {
        let url = server.url.clone()?;
        return st
            .query_doh(idx, &url, server, host, qtype, server.client_ip)
            .await;
    }
    if server.kind == ServerKind::Doq {
        return st
            .query_doq(idx, server, host, qtype, server.client_ip)
            .await;
    }
    if server.kind == ServerKind::Tcp {
        return query_tcp(
            server.addr,
            server.host.as_deref(),
            server.via_local,
            st.dial.as_ref(),
            server.timeout,
            host,
            qtype,
            server.client_ip,
        )
        .await;
    }
    // 官方 `toDnsContext`：DNS 客户端查上游前挂 `AccessMessage{From: "DNS", To: addr}`，
    // dispatcher 再补 Detour `<xray.system.uuid> >> <默认出站>`（批次 371）。
    crate::logsink::write_access_detour(
        &crate::log_timestamp(),
        "DNS",
        &format!("udp:{}", server.addr),
        Some(&format!(
            "{} >> {}",
            crate::logsink::dns_system_tag(),
            crate::logsink::dns_default_out()
        )),
        None,
    );
    let start = Instant::now();
    let res = query_addr(
        server.addr,
        server.timeout,
        host,
        qtype,
        server.client_ip,
        st.udp_dial.as_ref(),
    )
    .await;
    if let Some((ips, _ttl, rcode)) = res.as_ref() {
        if *rcode == 0 && !ips.is_empty() {
            // 官方 `ClassicNameServer.QueryIP` 的 `log.Record(DNSLog{Status: got answer:})`。
            crate::logsink::write_dns(
                &format!("UDP:{}", server.addr),
                "got answer:",
                &format!("{}.", host.trim_end_matches('.')),
                &ips.iter().map(|i| i.to_string()).collect::<Vec<_>>(),
                Some(start.elapsed()),
            );
        }
    }
    res
}

/// 官方 `IPRecord.getIPs` 的 `ttl := int32(math.Ceil(time.Until(Expire).Seconds()))`：
/// 缓存命中回给客户端的是剩余秒数（向上取整）。
fn ttl_ceil(until: Instant, now: Instant) -> u32 {
    let left = until.saturating_duration_since(now);
    let secs = left.as_secs() + u64::from(left.subsec_nanos() > 0);
    secs.max(1) as u32
}

/// 官方 `genEDNS0Options(clientIP, padding)`：`clientIP` 非空或 `padding` 非零时，在报文
/// 尾部挂一条 OPT（UDP 载荷 1350、TTL 字节固定 `e0 00 80 00`），options 依次放
/// ECS（IPv4 /24、IPv6 /96）与 EDNS0 padding（code 0xc，`padding` 个全零字节）。
///
/// 官方只有 DoH 传非零 padding（`crypto.RandBetween(100, 300)`，即 [100, 299]）；
/// UDP / TCP / DoQ 三条都是 0，所以那三条不带 OPT（除非开了 `clientIp`）。
fn append_opt(msg: &mut Vec<u8>, ip: Option<IpAddr>, padding: usize) {
    const EDNS0SUBNET: u16 = 0x8;
    const EDNS0PADDING: u16 = 0xc;
    msg.push(0); // 根域名
    msg.extend_from_slice(&41u16.to_be_bytes()); // TYPE OPT
    msg.extend_from_slice(&1350u16.to_be_bytes()); // UDP payload size
    msg.extend_from_slice(&[0xe0, 0x00, 0x80, 0x00]); // 扩展 RCODE / version / DO
    let mut options = Vec::new();
    if let Some(ip) = ip {
        let mut data = Vec::new();
        match ip {
            IpAddr::V4(v4) => {
                data.extend_from_slice(&1u16.to_be_bytes()); // family 1
                data.push(24); // source prefix
                data.push(0); // scope prefix
                data.extend_from_slice(&v4.octets()[..3]);
            }
            IpAddr::V6(v6) => {
                data.extend_from_slice(&2u16.to_be_bytes()); // family 2
                data.push(96);
                data.push(0);
                data.extend_from_slice(&v6.octets()[..12]);
            }
        }
        options.extend_from_slice(&EDNS0SUBNET.to_be_bytes());
        options.extend_from_slice(&(data.len() as u16).to_be_bytes());
        options.extend_from_slice(&data);
    }
    if padding != 0 {
        // 官方的 padding 是 `make([]byte, padding)`，即全零。
        options.extend_from_slice(&EDNS0PADDING.to_be_bytes());
        options.extend_from_slice(&(padding as u16).to_be_bytes());
        options.resize(options.len() + padding, 0);
    }
    msg.extend_from_slice(&(options.len() as u16).to_be_bytes()); // RDLENGTH
    msg.extend_from_slice(&options);
}

/// 官方 DoH 的 `crypto.RandBetween(100, 300)`：上界开区间，取值 [100, 299]。
fn doh_padding_len() -> usize {
    use rand::Rng;
    100 + rand::thread_rng().gen_range(0..200)
}

/// 一条标准查询（RD=1、单问题、class IN），`client_ip` 非空时尾部补 OPT/ECS。
fn build_query_bytes(
    id: u16,
    host: &str,
    qtype: u16,
    client_ip: Option<IpAddr>,
    padding: usize,
) -> Vec<u8> {
    let mut msg = Vec::new();
    let has_opt = client_ip.is_some() || padding != 0;
    msg.extend_from_slice(&id.to_be_bytes());
    msg.extend_from_slice(&[0x01, 0x00]); // standard query, recursion desired
    msg.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, u8::from(has_opt)]);
    for label in host.trim_end_matches('.').split('.') {
        msg.push(label.len() as u8);
        msg.extend_from_slice(label.as_bytes());
    }
    msg.push(0);
    msg.extend_from_slice(&qtype.to_be_bytes());
    msg.extend_from_slice(&[0, 1]); // class IN
    if has_opt {
        append_opt(&mut msg, client_ip, padding);
    }
    msg
}

async fn query_addr(
    addr: SocketAddr,
    timeout: Duration,
    host: &str,
    qtype: u16,
    client_ip: Option<IpAddr>,
    udp_dial: Option<&DispatchUdp>,
) -> Option<(Vec<IpAddr>, Option<u64>, u16)> {
    {
        let server = addr;
        // 官方 ClassicNameServer：ID 递增。UDP 上游的 padding 是 0（只有 DoH 填）。
        let id = next_req_id();
        let msg = build_query_bytes(id, host, qtype, client_ip, 0);

        // 官方 `nameserver_udp.go` 走 `udp.NewDispatcher(dispatcher, handler).Dispatch(...)`，
        // 即这一刻真正的出站由 dispatcher 决定（可能被规则指到代理）。回调拿到 `None`
        // 表示目标就是直连，仍走下面的本地 socket。
        if let Some(cb) = udp_dial {
            if let Ok(Some(reply)) =
                cb(server.ip().to_string(), server.port(), msg.clone(), timeout).await
            {
                return parse_reply(&reply, id);
            }
        }

        let sock = tokio::net::UdpSocket::bind("0.0.0.0:0").await.ok()?;
        sock.connect(server).await.ok()?;
        sock.send(&msg).await.ok()?;
        let mut buf = vec![0u8; 2048];
        let n = tokio::time::timeout(timeout, sock.recv(&mut buf))
            .await
            .ok()?
            .ok()?;
        parse_reply(&buf[..n], id)
    }
}

/// 解析一条 DNS 应答：A/AAAA 记录、最小 TTL、rCode。UDP 与 TCP 共用。
fn parse_reply(reply: &[u8], id: u16) -> Option<(Vec<IpAddr>, Option<u64>, u16)> {
    if reply.len() < 12 || reply[0..2] != id.to_be_bytes() {
        return None;
    }
    let rcode = reply[3] & 0x0f;
    let qd = u16::from_be_bytes([reply[4], reply[5]]) as usize;
    let an = u16::from_be_bytes([reply[6], reply[7]]) as usize;
    let mut off = 12usize;
    for _ in 0..qd {
        off = skip_name(reply, off)?;
        off += 4;
    }
    let mut out = Vec::new();
    let mut ttl_min: Option<u64> = None;
    for _ in 0..an {
        off = skip_name(reply, off)?;
        if off + 10 > reply.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([reply[off], reply[off + 1]]);
        let ttl = u32::from_be_bytes([
            reply[off + 4],
            reply[off + 5],
            reply[off + 6],
            reply[off + 7],
        ]) as u64;
        let rdlen = u16::from_be_bytes([reply[off + 8], reply[off + 9]]) as usize;
        off += 10;
        if rtype == 1 && rdlen == 4 && off + 4 <= reply.len() {
            out.push(IpAddr::V4(std::net::Ipv4Addr::new(
                reply[off],
                reply[off + 1],
                reply[off + 2],
                reply[off + 3],
            )));
            ttl_min = Some(ttl_min.map_or(ttl, |t| t.min(ttl)));
        } else if rtype == 28 && rdlen == 16 && off + 16 <= reply.len() {
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&reply[off..off + 16]);
            out.push(IpAddr::V6(std::net::Ipv6Addr::from(oct)));
            ttl_min = Some(ttl_min.map_or(ttl, |t| t.min(ttl)));
        }
        off += rdlen;
    }
    Some((out, ttl_min, rcode as u16))
}

/// 官方 `LocalNameServer`：`getaddrinfo` 阻塞，丢到阻塞线程池里跑。
async fn lookup_local(host: &str, qtype: u16) -> Vec<IpAddr> {
    let name = format!("{}:0", host.trim_end_matches('.'));
    let want_v4 = qtype == 1;
    let res = tokio::task::spawn_blocking(move || {
        use std::net::ToSocketAddrs;
        name.to_socket_addrs()
            .map(|it| it.map(|s| s.ip()).collect::<Vec<IpAddr>>())
    })
    .await;
    match res {
        Ok(Ok(ips)) => ips
            .into_iter()
            .filter(|ip| ip.is_ipv4() == want_v4)
            .collect(),
        _ => Vec::new(),
    }
}

impl QueryState {
    /// DoH：`POST <url>`，`content-type/accept: application/dns-message`（官方
    /// `nameserver_doh.go` 用 `http2.Transport`，这里复用 `xdns` 里那套 h2/h1 客户端）。
    async fn query_doh(
        &self,
        idx: usize,
        url: &str,
        server: &DnsServer,
        host: &str,
        qtype: u16,
        client_ip: Option<IpAddr>,
    ) -> Option<(Vec<IpAddr>, Option<u64>, u16)> {
        // `h2c://`：官方 `http2.Transport` 明文 prior-knowledge，不能用 HTTP/1.1，
        // 这里单独走一条「每次新建连接」的 h2 路径。
        if let Some(rest) = url.strip_prefix("http://") {
            // 官方 `NewDoHNameServer` 会把 url.Scheme 强制成 https，`dohURL`（access 里的 To）
            // 因此也是 `https://…`，即便实际走的是明文 h2c。
            let shown = format!("https://{rest}");
            let dialer = if server.via_local {
                None
            } else {
                self.dial.clone()
            };
            return query_h2c(
                &shown,
                rest,
                server.timeout,
                server.via_local,
                dialer.as_ref(),
                host,
                qtype,
                client_ip,
            )
            .await;
        }
        let cell = {
            let mut g = self.doh.lock().unwrap_or_else(|e| e.into_inner());
            g.entry(idx)
                .or_insert_with(|| std::sync::Arc::new(tokio::sync::Mutex::new(None)))
                .clone()
        };
        let mut guard = cell.lock().await;
        if guard.is_none() {
            // 官方 DoH 不带 `tlsConfig`，用系统 CA；`{}` 走默认校验，不跳过验证。
            let tls = serde_json::json!({});
            // 不带 `+local`：官方 `http2.Transport.DialTLSContext` 里是 `internet.Dial`，
            // 也就是 TLS 那条 TCP 先经 dispatcher（默认出站）建立。`+local` 才直连。
            // access 行要在「拨号成功」时写：官方 `Dispatch` 成功后即使 TLS 握手失败，
            // access 也已经写出去了。所以这里把回调包一层，连接建立就记一条。
            let dialer = if server.via_local {
                None
            } else {
                self.dial.clone().map(|inner| {
                    let shown = url.to_string();
                    std::sync::Arc::new(
                        move |h: String,
                              p: u16,
                              routed: bool|
                              -> std::pin::Pin<
                            Box<
                                dyn std::future::Future<Output = std::io::Result<DispatchStream>>
                                    + Send,
                            >,
                        > {
                            let inner = inner.clone();
                            let shown = shown.clone();
                            Box::pin(async move {
                                let s = inner(h, p, routed).await?;
                                log_dns_access(&shown, false);
                                Ok(s)
                            })
                        },
                    ) as DispatchDial
                })
            };
            match crate::net::xdns::doh::DohResolver::connect_with_dial(
                url,
                Some(&tls),
                None,
                1,
                dialer,
            )
            .await
            {
                Ok(c) => {
                    // `+local` 走 `internet.DialSystem`：access 由这里补，Detour 是 `local`。
                    if server.via_local {
                        log_dns_access(url, true);
                    }
                    *guard = Some(c)
                }
                Err(e) => {
                    // 官方 `nameserver_doh.go` 的 transport 报错：`Post "<url>": <err>`。
                    crate::log_line(
                        crate::LogLevel::Error,
                        &format!(
                            "app/dns: failed to retrieve response for {}. > Post \"{url}\": {e}",
                            host.trim_end_matches('.')
                        ),
                    );
                    return None;
                }
            }
        }
        let client = guard.as_ref()?;
        // 官方 DoHNameServer.newReqID() 恒为 0。
        let id = 0u16;
        // 官方 DoH 的 OPT 一定会带 padding（[100, 299]），这是与 UDP/TCP/DoQ 的区别。
        let msg = build_query_bytes(id, host, qtype, client_ip, doh_padding_len());
        client.send(&msg);
        let mut buf = vec![0u8; 4096];
        let read = tokio::time::timeout(server.timeout, client.recv(&mut buf))
            .await
            .ok()?
            .ok()?;
        let res = parse_reply(&buf[..read], id);
        if let Some((ips, _ttl, rcode)) = res.as_ref() {
            if *rcode == 0 && !ips.is_empty() {
                crate::logsink::write_dns(
                    url,
                    "got answer:",
                    &format!("{}.", host.trim_end_matches('.')),
                    &ips.iter().map(|i| i.to_string()).collect::<Vec<_>>(),
                    None,
                );
            }
        }
        res
    }
}

impl QueryState {
    /// DoQ（RFC 9250）：一条 QUIC 连接上每条查询开一条双向流，报文同样是 2 字节长度前缀。
    async fn query_doq(
        &self,
        idx: usize,
        server: &DnsServer,
        host: &str,
        qtype: u16,
        client_ip: Option<IpAddr>,
    ) -> Option<(Vec<IpAddr>, Option<u64>, u16)> {
        // 目标是域名时 `addr` 是占位，先按族解析（与 `tcp://` 同一套做法）。
        let addrs: Vec<SocketAddr> = match server.host.as_deref() {
            Some(name) => lookup_local(name, if qtype == 1 { 1 } else { 28 })
                .await
                .into_iter()
                .map(|ip| SocketAddr::new(ip, server.addr.port()))
                .collect(),
            None => vec![server.addr],
        };
        let target = addrs.first().copied()?;
        let server_name = server
            .host
            .clone()
            .unwrap_or_else(|| target.ip().to_string());

        let cell = {
            let mut g = self.doq.lock().unwrap_or_else(|e| e.into_inner());
            g.entry(idx)
                .or_insert_with(|| std::sync::Arc::new(tokio::sync::Mutex::new(None)))
                .clone()
        };
        let mut guard = cell.lock().await;
        // 官方 `getConnection`：连接已关就重开一次，失败再重试一次。
        let alive = matches!(guard.as_ref(), Some((_, c)) if c.close_reason().is_none());
        if !alive {
            *guard = None;
            let mut last: Option<std::io::Error> = None;
            for _ in 0..2 {
                match doq_connect(target, &server_name).await {
                    Ok(v) => {
                        log_dns_access(&format!("udp:{target}"), server.via_local);
                        *guard = Some(v);
                        last = None;
                        break;
                    }
                    Err(e) => last = Some(e),
                }
            }
            if let Some(e) = last {
                crate::log_line(
                    crate::LogLevel::Error,
                    &format!(
                        "app/dns: failed to open quic connection > {}",
                        go_quic_err(&e)
                    ),
                );
                return None;
            }
        }
        let conn = guard.as_ref().map(|(_, c)| c.clone())?;

        // 官方 QUICNameServer.newReqID() 恒为 0。
        let id = 0u16;
        let msg = build_query_bytes(id, host, qtype, client_ip, 0);
        let fut = async {
            let (mut send, mut recv) = conn.open_bi().await.ok()?;
            let mut framed = Vec::with_capacity(msg.len() + 2);
            framed.extend_from_slice(&(msg.len() as u16).to_be_bytes());
            framed.extend_from_slice(&msg);
            send.write_all(&framed).await.ok()?;
            send.finish().ok()?;
            let out = recv.read_to_end(4096).await.ok()?;
            if out.len() < 2 {
                return None;
            }
            let len = u16::from_be_bytes([out[0], out[1]]) as usize;
            let body = out.get(2..2 + len)?;
            parse_reply(body, id)
        };
        let res = tokio::time::timeout(server.timeout, fut)
            .await
            .ok()
            .flatten();
        if let Some((ips, _ttl, rcode)) = res.as_ref() {
            if *rcode == 0 && !ips.is_empty() {
                crate::logsink::write_dns(
                    &format!("QUIC:{target}"),
                    "got answer:",
                    &format!("{}.", host.trim_end_matches('.')),
                    &ips.iter().map(|i| i.to_string()).collect::<Vec<_>>(),
                    None,
                );
            }
        }
        res
    }
}

/// 明文 HTTP/2 的 DoH（`h2c://`）：prior knowledge 直连，POST 一条查询。
async fn query_h2c(
    shown: &str,
    authority: &str,
    timeout: Duration,
    via_local: bool,
    dialer: Option<&DispatchDial>,
    host: &str,
    qtype: u16,
    client_ip: Option<IpAddr>,
) -> Option<(Vec<IpAddr>, Option<u64>, u16)> {
    use bytes::Bytes;
    let uri: http::Uri = format!("http://{authority}").parse().ok()?;
    let h = uri.host()?.to_string();
    let port = uri.port_u16().unwrap_or(80);
    let fut = async {
        // 官方 h2c 也是 `dispatcher.Dispatch`（只是不打 TLS），所以 `h2c://` 经路由，
        // `h2c+local://` 直连。
        let stream: crate::net::dns::DispatchStream = match dialer {
            Some(f) => match f(h.clone(), port, true).await {
                Ok(s) => s,
                Err(e) => {
                    crate::log_line(
                        crate::LogLevel::Error,
                        &format!(
                            "app/dns: failed to retrieve response for {}. > Post \"{shown}\": {e}",
                            host.trim_end_matches('.')
                        ),
                    );
                    return None;
                }
            },
            None => Box::new(
                tokio::net::TcpStream::connect((h.as_str(), port))
                    .await
                    .ok()?,
            ),
        };
        let tcp = stream;
        log_dns_access(shown, via_local);
        let (mut send, conn) = match h2::client::handshake(tcp).await {
            Ok(v) => v,
            Err(e) => {
                crate::log_line(
                    crate::LogLevel::Error,
                    &format!(
                        "app/dns: failed to retrieve response for {}. > Post \"{shown}\": {e}",
                        host.trim_end_matches('.')
                    ),
                );
                return None;
            }
        };
        tokio::spawn(async move {
            let _ = conn.await;
        });
        // 官方 DoH 的 newReqID() 恒为 0（h2c 也是同一个 name server），padding 同 TLS 版。
        let id = 0u16;
        let msg = build_query_bytes(id, host, qtype, client_ip, doh_padding_len());
        let req = http::Request::builder()
            .method("POST")
            .uri(uri.clone())
            .header("accept", "application/dns-message")
            .header("content-type", "application/dns-message")
            .body(())
            .ok()?;
        let (resp_fut, mut up) = send.send_request(req, false).ok()?;
        up.send_data(Bytes::from(msg), true).ok()?;
        let resp = resp_fut.await.ok()?;
        if resp.status() != http::StatusCode::OK {
            return None;
        }
        let mut body = resp.into_body();
        let mut out = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.ok()?;
            let len = chunk.len();
            out.extend_from_slice(&chunk);
            let _ = body.flow_control().release_capacity(len);
            if out.len() >= 4096 {
                break;
            }
        }
        parse_reply(&out, id)
    };
    let res = tokio::time::timeout(timeout, fut).await.ok().flatten();
    if let Some((ips, _ttl, rcode)) = res.as_ref() {
        if *rcode == 0 && !ips.is_empty() {
            crate::logsink::write_dns(
                &format!("h2c://{authority}"),
                "got answer:",
                &format!("{}.", host.trim_end_matches('.')),
                &ips.iter().map(|i| i.to_string()).collect::<Vec<_>>(),
                None,
            );
        }
    }
    res
}

/// DNS over TCP（RFC 7766）：2 字节长度前缀 + 同一条标准查询报文。
async fn query_tcp(
    addr: SocketAddr,
    host_name: Option<&str>,
    via_local: bool,
    dial: Option<&DispatchDial>,
    timeout: Duration,
    host: &str,
    qtype: u16,
    client_ip: Option<IpAddr>,
) -> Option<(Vec<IpAddr>, Option<u64>, u16)> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // 官方 `net.ParseAddress(url.Hostname())` 后由 dispatcher 解析域名；这里用系统解析器，
    // 按顺序试每个地址（`localhost` 常同时解出 127.0.0.1 与 ::1，桩可能只监听一个族）。
    let addrs: Vec<SocketAddr> = match host_name {
        Some(name) => lookup_local(name, 1)
            .await
            .into_iter()
            .map(|ip| SocketAddr::new(ip, addr.port()))
            .collect(),
        None => vec![addr],
    };
    // 官方 TCPNameServer：ID 递增。
    let id = next_req_id();
    let msg = build_query_bytes(id, host, qtype, client_ip, 0);
    // 不带 `+local` 的 `tcp://`：官方走 `internet.Dial`，也就是按路由规则选出站、
    // 可能经代理发出。回调存在就照这个语义拨，否则退回直连（等价于 `tcp+local://`）。
    let dialed: Option<DispatchStream> = match (via_local, dial) {
        (false, Some(f)) => {
            let target = match host_name {
                Some(h) if !h.is_empty() => h.to_string(),
                _ => addr.ip().to_string(),
            };
            f(target, addr.port(), false).await.ok()
        }
        _ => None,
    };
    let fut = async {
        let mut sock: Option<DispatchStream> = match dialed {
            Some(s) => Some(s),
            None => {
                let mut plain = None;
                for a in &addrs {
                    if let Ok(s) = tokio::net::TcpStream::connect(a).await {
                        plain = Some(s);
                        break;
                    }
                }
                plain.map(|s| {
                    s.set_nodelay(true).ok();
                    Box::new(s) as DispatchStream
                })
            }
        };
        let mut sock = sock.take()?;
        // 官方 `tcp+local://` 走 `internet.DialSystem`，不记 access；只有经 dispatcher 的
        // `tcp://` 才有那条 `AccessMessage`（由 dispatcher 记成 `<system> >> <默认出站>`）。
        if !via_local {
            log_dns_access(&format!("tcp:{addr}"), via_local);
        }
        let mut framed = Vec::with_capacity(msg.len() + 2);
        framed.extend_from_slice(&(msg.len() as u16).to_be_bytes());
        framed.extend_from_slice(&msg);
        sock.write_all(&framed).await.ok()?;
        let mut len = [0u8; 2];
        sock.read_exact(&mut len).await.ok()?;
        let mut body = vec![0u8; u16::from_be_bytes(len) as usize];
        sock.read_exact(&mut body).await.ok()?;
        parse_reply(&body, id)
    };
    let res = tokio::time::timeout(timeout, fut).await.ok().flatten();
    if let Some((ips, _ttl, rcode)) = res.as_ref() {
        if *rcode == 0 && !ips.is_empty() {
            crate::logsink::write_dns(
                &format!("TCP:{addr}"),
                "got answer:",
                &format!("{}.", host.trim_end_matches('.')),
                &ips.iter().map(|i| i.to_string()).collect::<Vec<_>>(),
                None,
            );
        }
    }
    res
}

/// 官方各 name server 拨号时都会记一条 `AccessMessage{From: "DNS", To: <目标>}`：
/// 带 `+local` 的走 `internet.DialSystem` 直连，detour 是 `local`；不带的走 dispatcher，
/// detour 由 dispatcher 填成 `<system> >> <默认出站>`。rxray 的 DNS 查询目前都直连，
/// 这里只按取址方式选日志内容，让 access 输出与官方一致（真实路径差异见提交说明）。
/// rustls/quinn 的握手错误折成 Go 侧文案：官方在 DoQ 上看到的就是
/// `CRYPTO_ERROR 0x12a (local): tls: failed to verify certificate: x509: <原因>`。
fn go_quic_err(e: &std::io::Error) -> String {
    let text = e.to_string();
    if text.contains("UnknownIssuer") {
        return "CRYPTO_ERROR 0x12a (local): tls: failed to verify certificate: x509: certificate signed by unknown authority".to_string();
    }
    if text.contains("NotValidForName") {
        let name = text.split_whitespace().last().unwrap_or("").to_string();
        return format!("CRYPTO_ERROR 0x12a (local): tls: failed to verify certificate: x509: certificate is not valid for any names, but wanted to match {name}");
    }
    text
}

fn log_dns_access(to: &str, via_local: bool) {
    let detour = if via_local {
        "local".to_string()
    } else {
        format!(
            "{} >> {}",
            crate::logsink::dns_system_tag(),
            crate::logsink::dns_default_out()
        )
    };
    crate::logsink::write_access_detour(&crate::log_timestamp(), "DNS", to, Some(&detour), None);
}

/// DoQ 客户端的 TLS 配置：官方 `nameserver_quic.go` 用空 `tls.Config{}`（系统 CA、不跳过校验），
/// ALPN 列表是 `http/1.1`、`h2`、`doq`，服务端挑 `doq`。
///
/// 根证书复刻 Go `crypto/x509` 的 Linux 规则：设了 `SSL_CERT_FILE` 就用该 PEM，
/// 否则用 Mozilla 根证书集（等价于系统 CA 的公共部分）。
fn doq_client_config() -> std::io::Result<quinn::ClientConfig> {
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    match std::env::var_os("SSL_CERT_FILE") {
        Some(path) => {
            let pem = std::fs::read(&path).map_err(|e| {
                std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("doq ca {}: {e}", path.to_string_lossy()),
                )
            })?;
            let mut reader = std::io::Cursor::new(pem);
            for cert in rustls_pemfile::certs(&mut reader) {
                let cert = cert.map_err(|e| {
                    std::io::Error::new(std::io::ErrorKind::InvalidData, format!("doq ca: {e}"))
                })?;
                roots.add(cert).ok();
            }
        }
        None => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
    }
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| std::io::Error::other(format!("doq tls: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"http/1.1".to_vec(), b"h2".to_vec(), b"doq".to_vec()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).map_err(|e| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("doq tls: {e}"))
    })?;
    Ok(quinn::ClientConfig::new(std::sync::Arc::new(crypto)))
}

/// 建一条 DoQ 连接（官方 `openConnection`：`HandshakeIdleTimeout` 8s，ServerName 取 url 主机名）。
async fn doq_connect(
    addr: SocketAddr,
    server_name: &str,
) -> std::io::Result<(quinn::Endpoint, quinn::Connection)> {
    let bind: SocketAddr = if addr.is_ipv6() {
        "[::]:0".parse().expect("v6 bind")
    } else {
        "0.0.0.0:0".parse().expect("v4 bind")
    };
    let raw: std::sync::Arc<dyn quinn::AsyncUdpSocket> =
        crate::finalmask_udp::PlainUdpSocket::bind_with_opts_via(
            bind,
            &crate::config::Sockopt::default(),
            None,
        )?;
    let mut endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        raw,
        std::sync::Arc::new(quinn::TokioRuntime),
    )?;
    endpoint.set_default_client_config(doq_client_config()?);
    let conn = endpoint
        .connect(addr, server_name)
        .map_err(|e| std::io::Error::other(format!("doq connect: {e}")))?
        .await
        .map_err(|e| std::io::Error::other(format!("doq handshake: {e}")))?;
    Ok((endpoint, conn))
}

fn skip_name(msg: &[u8], mut off: usize) -> Option<usize> {
    loop {
        let len = *msg.get(off)? as usize;
        if len == 0 {
            return Some(off + 1);
        }
        if len & 0xc0 == 0xc0 {
            return Some(off + 2);
        }
        off += 1 + len;
    }
}

/// 官方 UDP/TCP 的 `newReqID()`：`atomic.AddUint32(&s.reqID, 1)`，从 1 开始递增。
/// ID 只用于把回包对上，进程内共用一个计数器即可（比官方的 per-server 更严格唯一）。
static REQ_SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

fn next_req_id() -> u16 {
    REQ_SEQ
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        .wrapping_add(1) as u16
}

/// 脚本里 `xray.dns.Servers[i]:Query(...)` 的桥：按 server 下标做同步查询。
struct ScriptServers {
    resolver: std::sync::Arc<Resolver>,
}

impl crate::dns_script::ServerQuery for ScriptServers {
    fn servers(&self) -> Vec<String> {
        self.resolver.server_tags()
    }

    fn query(
        &self,
        idx: usize,
        domain: &str,
        ipv4: bool,
        ipv6: bool,
        fake: bool,
    ) -> (Vec<IpAddr>, u32, Option<String>) {
        let Some(server) = self.resolver.servers.get(idx) else {
            return (Vec::new(), 0, Some("server index out of range".to_string()));
        };
        // 官方：`fake` 为真时不问 FakeDNS 服务器，直接回 `ErrEmptyResponse`。
        if fake && server.tag.eq_ignore_ascii_case("FakeDNS") {
            return (Vec::new(), 0, Some("empty response".to_string()));
        }
        let handle = match tokio::runtime::Handle::try_current() {
            Ok(h) => h,
            Err(_) => return (Vec::new(), 0, Some("no runtime for DNS script".to_string())),
        };
        let mut ips: Vec<IpAddr> = Vec::new();
        let mut ttl: u32 = 0;
        // 两个地址族都开时官方一次请求带两组问题；这里分别查 A / AAAA 再合并。
        for (want, qt) in [(ipv4, 1u16), (ipv6, 28u16)] {
            if !want {
                continue;
            }
            match handle.block_on(self.resolver.lookup_one_server(idx, domain, qt)) {
                Lookup::Ips(mut got, t) => {
                    ttl = ttl.max(t);
                    ips.append(&mut got);
                }
                Lookup::Rcode(rc) => return (Vec::new(), 0, Some(format!("rcode {rc}"))),
                Lookup::Empty | Lookup::Fail => {
                    if ips.is_empty() {
                        return (Vec::new(), 0, Some("empty response".to_string()));
                    }
                }
            }
        }
        if ips.is_empty() {
            return (Vec::new(), 0, Some("empty response".to_string()));
        }
        (ips, ttl, None)
    }
}

impl std::fmt::Debug for Resolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Resolver")
            .field("servers", &self.servers)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_resolver_detection_matches_official() {
        assert!(Resolver::new(Vec::new()).may_use_system_resolver());
        let udp = DnsServer::new("1.1.1.1:53".parse().unwrap());
        let r = Resolver::new(vec![udp]);
        assert!(!r.may_use_system_resolver());
        let mut local = DnsServer::new("127.0.0.1:53".parse().unwrap());
        local.kind = ServerKind::Local;
        let r = Resolver::new(vec![DnsServer::new("8.8.8.8:53".parse().unwrap()), local]);
        assert!(r.may_use_system_resolver());
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn hosts_default_is_exact_match() {
        let h = Hosts::new(vec![(
            "example.com".into(),
            HostEntry::Ips(vec![ip("1.2.3.4")]),
        )]);
        assert_eq!(h.lookup("example.com", 1), Some(Ok(vec![ip("1.2.3.4")])));
        assert_eq!(h.lookup("www.example.com", 1), None);
        let h = Hosts::new(vec![(
            "domain:example.com".into(),
            HostEntry::Ips(vec![ip("1.2.3.4")]),
        )]);
        assert_eq!(
            h.lookup("www.example.com", 1),
            Some(Ok(vec![ip("1.2.3.4")]))
        );
    }

    #[test]
    fn hosts_domain_replacement_and_rcode() {
        let h = Hosts::new(vec![
            ("b.test".into(), HostEntry::Domain("c.test".into())),
            ("c.test".into(), HostEntry::Ips(vec![ip("5.6.7.8")])),
            ("blocked.test".into(), HostEntry::Rcode(3)),
        ]);
        assert_eq!(h.lookup("b.test", 1), Some(Ok(vec![ip("5.6.7.8")])));
        assert_eq!(h.lookup("blocked.test", 1), Some(Err(3)));
        // 记录在 hosts 里、但没有对应查询类型的地址 → 空数组（官方 ErrEmptyResponse）。
        assert_eq!(h.lookup("b.test", 28), Some(Ok(vec![])));
    }

    #[test]
    fn disable_cache_follows_server_override() {
        // 官方 `disableCache := config.DisableCache; if ns.DisableCache != nil {...}`：
        // server 写了就是 server 的，没写才跟随顶层。
        let mut r = Resolver::new(vec![
            DnsServer::new("127.0.0.1:53".parse().unwrap()),
            DnsServer {
                disable_cache: Some(false),
                ..DnsServer::new("127.0.0.1:54".parse().unwrap())
            },
            DnsServer {
                disable_cache: Some(true),
                ..DnsServer::new("127.0.0.1:55".parse().unwrap())
            },
        ]);
        r.set_disable_cache(true);
        assert!(r.cache_disabled_for(0), "缺省跟随顶层 true");
        assert!(!r.cache_disabled_for(1), "server 显式 false 覆盖顶层");
        r.set_disable_cache(false);
        assert!(!r.cache_disabled_for(0), "缺省跟随顶层 false");
        assert!(r.cache_disabled_for(2), "server 显式 true 覆盖顶层");
    }

    #[test]
    fn ttl_ceil_rounds_up_remaining() {
        let now = Instant::now();
        // 官方 `int32(math.Ceil(time.Until(Expire).Seconds()))`：1.5 秒剩 2。
        assert_eq!(ttl_ceil(now + Duration::from_millis(1500), now), 2);
        assert_eq!(ttl_ceil(now + Duration::from_secs(5), now), 5);
    }

    #[test]
    fn serve_stale_follows_server_override() {
        let mut r = Resolver::new(vec![
            DnsServer::new("127.0.0.1:53".parse().unwrap()),
            DnsServer {
                serve_stale: Some(false),
                serve_expired_ttl: Some(7),
                ..DnsServer::new("127.0.0.1:54".parse().unwrap())
            },
        ]);
        r.set_serve_stale(true, 30);
        assert!(r.serve_stale_for(0) && r.serve_expired_ttl_for(0) == 30);
        assert!(!r.serve_stale_for(1) && r.serve_expired_ttl_for(1) == 7);
        r.set_serve_stale(false, 0);
        assert!(!r.serve_stale_for(0) && r.serve_expired_ttl_for(0) == 0);
    }

    #[test]
    fn own_link_matches_client_tag() {
        // 官方 `DNS.IsOwnLink`：入站 tag 与任一 client tag 相等即自环。
        let r = Resolver::new(vec![
            DnsServer {
                tag: "dns-a".into(),
                ..DnsServer::new("127.0.0.1:53".parse().unwrap())
            },
            DnsServer {
                tag: "dns-b".into(),
                ..DnsServer::new("127.0.0.1:54".parse().unwrap())
            },
        ]);
        assert!(r.is_own_link("dns-b"));
        assert!(!r.is_own_link("socks-in"));
        assert!(!r.is_own_link(""));
    }

    #[test]
    fn server_domains_only_affect_priority() {
        let plain = DnsServer::new("127.0.0.1:53".parse().unwrap());
        let scoped = DnsServer {
            domains: vec![crate::route::DomainPattern::parse_dns("a.test")],
            ..DnsServer::new("127.0.0.1:54".parse().unwrap())
        };
        assert!(!plain.domain_hit("a.test"));
        assert!(scoped.domain_hit("a.test"));
        assert!(!scoped.domain_hit("b.test"));
    }

    #[test]
    fn ip_matcher_handles_cidr_and_reverse() {
        let m = IpMatcher::parse(&["8.8.4.0/24".to_string()]).unwrap();
        assert!(m.matches(ip("8.8.4.4")));
        assert!(!m.matches(ip("8.8.8.8")));
        let r = IpMatcher::parse(&["!8.8.4.0/24".to_string()]).unwrap();
        assert!(!r.matches(ip("8.8.4.4")));
        assert!(r.matches(ip("8.8.8.8")));
        let v6 = IpMatcher::parse(&["2001:db8::/32".to_string()]).unwrap();
        assert!(v6.matches("2001:db8::1".parse().unwrap()));
        assert!(!v6.matches("2001:db9::1".parse().unwrap()));
    }

    #[test]
    fn expected_and_unexpected_filters() {
        let server = DnsServer {
            expected: IpMatcher::parse(&["8.8.4.0/24".to_string()]),
            act_prior: false,
            ..DnsServer::new("127.0.0.1:53".parse().unwrap())
        };
        assert!(server.apply_ip_filters(vec![ip("1.1.1.1")]).is_empty());
        assert_eq!(
            server.apply_ip_filters(vec![ip("8.8.4.4")]),
            vec![ip("8.8.4.4")]
        );
        // `*`（actPrior）：不命中也保留原答案。
        let prior = DnsServer {
            expected: IpMatcher::parse(&["8.8.4.0/24".to_string()]),
            act_prior: true,
            ..DnsServer::new("127.0.0.1:53".parse().unwrap())
        };
        assert_eq!(
            prior.apply_ip_filters(vec![ip("1.1.1.1")]),
            vec![ip("1.1.1.1")]
        );
        let unprior = DnsServer {
            unexpected: IpMatcher::parse(&["1.1.1.0/24".to_string()]),
            act_unprior: true,
            ..DnsServer::new("127.0.0.1:53".parse().unwrap())
        };
        assert_eq!(
            unprior.apply_ip_filters(vec![ip("1.1.1.1")]),
            vec![ip("1.1.1.1")]
        );
    }

    #[test]
    fn skip_fallback_and_final_query_order() {
        let plain = DnsServer::new("127.0.0.1:53".parse().unwrap());
        let skip = DnsServer {
            skip_fallback: true,
            ..DnsServer::new("127.0.0.1:54".parse().unwrap())
        };
        let r = Resolver::with_hosts(vec![skip.clone(), plain.clone()], Hosts::default());
        let order: Vec<SocketAddr> = r
            .order("a.test")
            .iter()
            .map(|i| r.servers[*i].addr)
            .collect();
        assert_eq!(order, vec![plain.addr]);
        // 命中域名规则时 skipFallback 的 server 仍被选中。
        let scoped = DnsServer {
            domains: vec![crate::route::DomainPattern::parse_dns("a.test")],
            skip_fallback: true,
            ..DnsServer::new("127.0.0.1:55".parse().unwrap())
        };
        let r = Resolver::with_hosts(vec![scoped.clone(), plain.clone()], Hosts::default());
        assert_eq!(r.servers[r.order("a.test")[0]].addr, scoped.addr);
        // finalQuery：被选中就停。
        let fin = DnsServer {
            final_query: true,
            ..DnsServer::new("127.0.0.1:56".parse().unwrap())
        };
        let r = Resolver::with_hosts(vec![fin.clone(), plain.clone()], Hosts::default());
        assert_eq!(r.order("a.test").len(), 1);
        // disableFallbackIfMatch：命中后不再兜底；没命中仍然兜底。
        let scoped2 = DnsServer {
            domains: vec![crate::route::DomainPattern::parse_dns("a.test")],
            ..DnsServer::new("127.0.0.1:57".parse().unwrap())
        };
        let r = Resolver::with_options(
            vec![scoped2.clone(), plain.clone()],
            Hosts::default(),
            false,
            true,
        );
        assert_eq!(r.order("a.test").len(), 1);
        assert_eq!(r.order("b.test").len(), 2);
    }

    #[test]
    fn hosts_merge_matching_entries() {
        // 官方 `lookupInternal` 把命中条目 OR 起来（配置 hosts 与 useSystemHosts 同名时合并）。
        let h = Hosts::new(vec![
            ("a.test".into(), HostEntry::Ips(vec![ip("9.9.9.9")])),
            ("a.test".into(), HostEntry::Ips(vec![ip("127.0.0.2")])),
        ]);
        assert_eq!(
            h.lookup("a.test", 1),
            Some(Ok(vec![ip("9.9.9.9"), ip("127.0.0.2")]))
        );
        // 只有一个「域名替换」条目时才展开。
        let h = Hosts::new(vec![
            ("b.test".into(), HostEntry::Domain("c.test".into())),
            ("b.test".into(), HostEntry::Ips(vec![ip("5.6.7.8")])),
            ("c.test".into(), HostEntry::Ips(vec![ip("1.1.1.1")])),
        ]);
        assert_eq!(h.lookup("b.test", 1), Some(Ok(vec![ip("5.6.7.8")])));
    }

    #[test]
    fn lookup_hosts_is_static_only_and_filters_v4() {
        // D8：freedom 拨号前的静态 hosts 查询：命中返回 A 记录；大小写/尾点归一；
        // 仅 AAAA 时按 A（qtype=1）过滤为空；未命中与空配置都返回 None，且不触发上游。
        let hosts = Hosts::new(vec![
            (
                "sniff-example.test".into(),
                HostEntry::Ips(vec![ip("127.0.0.1")]),
            ),
            ("v6.test".into(), HostEntry::Ips(vec![ip("::1")])),
        ]);
        let r = Resolver::with_hosts(Vec::new(), hosts);
        assert_eq!(
            r.lookup_hosts("sniff-example.test"),
            Some(vec![ip("127.0.0.1")])
        );
        assert_eq!(
            r.lookup_hosts("SNIFF-EXAMPLE.TEST."),
            Some(vec![ip("127.0.0.1")])
        );
        // 仅 AAAA 记录：A 查询过滤后为空 → None（调用方回退系统解析）。
        assert_eq!(r.lookup_hosts("v6.test"), None);
        // 未命中返回 None（同步方法不回退上游）。
        assert_eq!(r.lookup_hosts("nx.example"), None);
        // 无 hosts 配置返回 None。
        let empty = Resolver::with_hosts(Vec::new(), Hosts::default());
        assert_eq!(empty.lookup_hosts("anything.test"), None);
    }

    #[tokio::test]
    async fn strategy_gates_address_families() {
        let r = Resolver::with_strategy(Vec::new(), Hosts::default(), false, false, true, false);
        assert_eq!(r.lookup_full("a.test", 28).await, Lookup::Empty);
        let r = Resolver::with_strategy(Vec::new(), Hosts::default(), false, false, false, true);
        assert_eq!(r.lookup_full("a.test", 1).await, Lookup::Empty);
        // hosts 命中也要按族过滤。
        let hosts = Hosts::new(vec![("v6.test".into(), HostEntry::Ips(vec![ip("::1")]))]);
        let r = Resolver::with_strategy(Vec::new(), hosts, false, false, true, false);
        assert_eq!(r.lookup_full("v6.test", 28).await, Lookup::Empty);
    }

    #[tokio::test]
    async fn parallel_lookup_fails_fast_when_nobody_answers() {
        let a = DnsServer::new("127.0.0.1:1".parse().unwrap());
        let b = DnsServer::new("127.0.0.1:2".parse().unwrap());
        let mut r = Resolver::with_hosts(vec![a, b], Hosts::default());
        r.set_parallel(true);
        let start = std::time::Instant::now();
        assert_eq!(r.lookup_full("x.test", 1).await, Lookup::Fail);
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[tokio::test]
    async fn parallel_lookup_honors_server_kind_fake_instead_of_raw_udp() {
        // 回归：parallel_lookup / spawn_refresh 曾直接调裸 UDP 的 `query_addr`，把
        // `fakedns` server 发到占位地址 0.0.0.0:0 → 并行模式下 fakeDns 被静默绕过，
        // 只剩不可达的 UDP server 时直接 Lookup::Fail。并行路径必须按 kind 分派。
        use crate::fakedns::{FakeDnsPool, FakeDnsPools};
        let mut fake = DnsServer::new("0.0.0.0:0".parse().unwrap());
        fake.kind = ServerKind::Fake;
        let unreachable = DnsServer::new("127.0.0.1:1".parse().unwrap());
        let pools = std::sync::Arc::new(FakeDnsPools::new(vec![FakeDnsPool::new(
            "10.111.0.0/16",
            65535,
        )
        .unwrap()]));
        let mut r = Resolver::with_hosts(vec![fake, unreachable], Hosts::default());
        r.set_parallel(true);
        r.set_fake_pools(pools.clone());
        match r.lookup_full("parallel-fake.test", 1).await {
            Lookup::Ips(ips, _) => {
                assert_eq!(ips.len(), 1, "并行模式应从 fakedns 拿到假地址：{ips:?}");
                assert!(pools.any_contains(ips[0]), "假地址应落在池内：{}", ips[0]);
            }
            other => panic!("并行模式应回 fakedns 假地址，实际得到 {other:?}"),
        }
        // 串行为对照组：同样应拿到池内地址。
        let mut serial = Resolver::with_hosts(
            vec![DnsServer::new("0.0.0.0:0".parse().unwrap())],
            Hosts::default(),
        );
        serial.servers[0].kind = ServerKind::Fake;
        serial.set_fake_pools(pools);
        match serial.lookup_full("serial-fake.test", 1).await {
            Lookup::Ips(ips, _) => assert_eq!(ips.len(), 1),
            other => panic!("串行模式应回 fakedns 假地址，实际得到 {other:?}"),
        }
    }

    #[test]
    fn server_timeout_defaults_to_four_seconds_and_timeout_ms_overrides() {
        let s = DnsServer::new("127.0.0.1:53".parse().unwrap());
        assert_eq!(s.timeout, Duration::from_millis(4000));
        let s = DnsServer {
            timeout: Duration::from_millis(300),
            ..DnsServer::new("127.0.0.1:53".parse().unwrap())
        };
        assert_eq!(s.timeout, Duration::from_millis(300));
    }

    #[test]
    fn skips_compressed_names() {
        let msg = [0b1100_0000u8, 0x0c, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(skip_name(&msg, 0), Some(2));
    }

    #[test]
    fn append_ecs_matches_official_v4_and_v6() {
        let mut msg = Vec::new();
        append_opt(&mut msg, Some("1.2.3.4".parse().unwrap()), 0);
        assert_eq!(
            msg.iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(" "),
            "00 00 29 05 46 e0 00 80 00 00 0b 00 08 00 07 00 01 18 00 01 02 03"
        );
        let mut msg = Vec::new();
        append_opt(&mut msg, Some("2001:db8:1234:5678::1".parse().unwrap()), 0);
        assert_eq!(
            msg.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" "),
            "00 00 29 05 46 e0 00 80 00 00 14 00 08 00 10 00 02 60 00 20 01 0d b8 12 34 56 78 00 00 00 00"
        );
    }

    #[test]
    fn doh_query_carries_edns0_padding() {
        // 官方 DoH：`genEDNS0Options(clientIP, RandBetween(100, 300))`，所以即使没有
        // `clientIp` 也会挂 OPT，里面只有一条 padding（code 0xc）option。
        let msg = build_query_bytes(0, "a.example.com", 1, None, 200);
        let arcount = u16::from_be_bytes([msg[10], msg[11]]);
        assert_eq!(arcount, 1, "DoH 查询必须带一条 OPT");
        let opt = &msg[msg.len() - (11 + 4 + 200)..];
        assert_eq!(opt[0], 0, "OPT 的 owner 是根域名");
        assert_eq!(&opt[1..3], &41u16.to_be_bytes(), "TYPE OPT");
        assert_eq!(&opt[3..5], &1350u16.to_be_bytes(), "UDP 载荷 1350");
        assert_eq!(
            &opt[5..9],
            &[0xe0, 0x00, 0x80, 0x00],
            "TTL 固定 e0 00 80 00"
        );
        assert_eq!(
            &opt[9..11],
            &(204u16).to_be_bytes(),
            "RDLENGTH = 4 + padding"
        );
        assert_eq!(
            &opt[11..13],
            &0x000cu16.to_be_bytes(),
            "padding option code"
        );
        assert_eq!(&opt[13..15], &200u16.to_be_bytes(), "padding 长度");
        assert!(opt[15..].iter().all(|b| *b == 0), "padding 数据全零");
    }

    #[test]
    fn doh_padding_len_in_official_range() {
        // `crypto.RandBetween(100, 300)` 上界开区间。
        for _ in 0..200 {
            let n = doh_padding_len();
            assert!((100..300).contains(&n), "padding={n}");
        }
    }

    #[test]
    fn ecs_and_padding_keep_official_order() {
        // 官方按 `genEDNS0Options` 的顺序先塞 SUBNET 再塞 PADDING。
        let msg = build_query_bytes(0, "a.example.com", 1, Some("1.2.3.4".parse().unwrap()), 120);
        let opt = &msg[msg.len() - (11 + 4 + 7 + 4 + 120)..];
        assert_eq!(&opt[11..13], &0x0008u16.to_be_bytes(), "先 ECS");
        assert_eq!(&opt[22..24], &0x000cu16.to_be_bytes(), "后 padding");
    }

    #[test]
    fn client_ip_none_keeps_arcount_zero() {
        // 没有 clientIp 时报文不带 OPT：这里只验 ARCOUNT 位与报文长度不变。
        let msg = build_query_bytes(0x4444, "a.example.com", 1, None, 0);
        assert_eq!(&msg[10..12], &[0, 0]);
        let msg = build_query_bytes(
            0x4444,
            "a.example.com",
            1,
            Some("1.2.3.4".parse().unwrap()),
            0,
        );
        assert_eq!(&msg[10..12], &[0, 1]);
    }

    #[test]
    fn cidr_match_covers_v4_v6_zero_full_and_cross_family() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
        // v4 /24 网段内/外。
        assert!(cidr_match(
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 0)),
            24,
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 99))
        ));
        assert!(!cidr_match(
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 0)),
            24,
            IpAddr::V4(Ipv4Addr::new(192, 168, 2, 1))
        ));
        // v4 /0 匹配任意地址（掩码为 0）。
        assert!(cidr_match(
            IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)),
            0,
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))
        ));
        // v4 /32 精确匹配。
        assert!(cidr_match(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            32,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))
        ));
        assert!(!cidr_match(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            32,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))
        ));
        // v6 /64 网段内/外。
        assert!(cidr_match(
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0)),
            64,
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1))
        ));
        assert!(!cidr_match(
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0)),
            64,
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db9, 0, 0, 0, 0, 0, 1))
        ));
        // v6 /0 与 /128。
        assert!(cidr_match(
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            0,
            IpAddr::V6(Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 1))
        ));
        assert!(cidr_match(
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)),
            128,
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1))
        ));
        assert!(!cidr_match(
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)),
            128,
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 2))
        ));
        // 跨族（v4 网络 vs v6 地址）一律不匹配。
        assert!(!cidr_match(
            IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)),
            0,
            IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1))
        ));
    }

    #[test]
    fn dns_server_addr_text_prefers_host_otherwise_socket_addr() {
        let mut srv = DnsServer::new("1.2.3.4:53".parse().unwrap());
        // 未设 host：直接显示 SocketAddr。
        assert_eq!(srv.addr_text(), "1.2.3.4:53");
        // 设了 host（DoH/DoT 域名）：显示 host:port。
        srv.host = Some("dns.example.com".to_string());
        assert_eq!(srv.addr_text(), "dns.example.com:53");
    }
}

#[cfg(test)]
mod dns_server_name_gap_tests {
    use super::*;

    fn srv(addr: &str) -> DnsServer {
        DnsServer::new(addr.parse().unwrap())
    }

    #[test]
    fn name_udp_fake_local_fixed_forms() {
        let udp = srv("1.1.1.1:53");
        assert_eq!(udp.name(), "UDP:1.1.1.1:53");

        let mut fake = srv("0.0.0.0:53");
        fake.kind = ServerKind::Fake;
        assert_eq!(fake.name(), "FakeDNS");

        let mut local = srv("127.0.0.1:53");
        local.kind = ServerKind::Local;
        assert_eq!(local.name(), "localhost");
    }

    #[test]
    fn name_tcp_uses_prefix_and_addr_text() {
        let mut tcp = srv("1.2.3.4:53");
        tcp.kind = ServerKind::Tcp;
        assert_eq!(tcp.name(), "TCP//1.2.3.4:53");

        tcp.via_local = true;
        assert_eq!(tcp.name(), "TCPL//1.2.3.4:53");

        // 域名 host 优先于占位 SocketAddr。
        tcp.host = Some("dns.example.com".to_string());
        assert_eq!(tcp.name(), "TCPL//dns.example.com:53");
    }

    #[test]
    fn name_doh_extracts_host_from_url_and_honors_local() {
        let mut doh = srv("1.2.3.4:443");
        doh.kind = ServerKind::Doh;
        doh.url = Some("https://dns.google/dns-query".to_string());
        assert_eq!(doh.name(), "DOH//dns.google");

        doh.via_local = true;
        assert_eq!(doh.name(), "DOHL//dns.google");

        // URL 带端口时保留 host:port，路径被截掉。
        doh.via_local = false;
        doh.url = Some("https://dns.google:443/dns-query".to_string());
        assert_eq!(doh.name(), "DOH//dns.google:443");

        // 无 scheme 的异常 URL：按原串截到首个 '/'。
        doh.url = Some("dns.google/dns-query".to_string());
        assert_eq!(doh.name(), "DOH//dns.google");
    }

    #[test]
    fn name_doq_uses_quic_local_prefix() {
        let mut doq = srv("1.2.3.4:853");
        doq.kind = ServerKind::Doq;
        assert_eq!(doq.name(), "quic+local://1.2.3.4:853");

        // DoQ 固定走 addr_text，host 优先。
        doq.host = Some("doq.example.com".to_string());
        assert_eq!(doq.name(), "quic+local://doq.example.com:853");
    }

    #[test]
    fn server_tags_falls_back_to_addr_when_tag_empty() {
        let mut tagged = srv("1.1.1.1:53");
        tagged.tag = "custom-tag".to_string();
        let untagged = srv("8.8.8.8:53");
        let resolver = Resolver::new(vec![tagged, untagged]);
        assert_eq!(resolver.server_tags(), vec!["custom-tag", "8.8.8.8:53"]);
    }
}

#[cfg(test)]
mod parse_reply_gap_tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    fn dns_header(id: u16, flags: u16, qd: u16, an: u16) -> Vec<u8> {
        let mut h = Vec::with_capacity(12);
        h.extend_from_slice(&id.to_be_bytes());
        h.extend_from_slice(&flags.to_be_bytes());
        h.extend_from_slice(&qd.to_be_bytes());
        h.extend_from_slice(&an.to_be_bytes());
        h.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
        h.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
        h
    }

    fn q_www_example_com() -> Vec<u8> {
        // www.example.com 标签编码 + QTYPE=A + QCLASS=IN
        let mut q = vec![
            3u8, b'w', b'w', b'w', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o',
            b'm', 0,
        ];
        q.extend_from_slice(&1u16.to_be_bytes());
        q.extend_from_slice(&1u16.to_be_bytes());
        q
    }

    /// 一条 answer RR：NAME 用压缩指针 0xC00C 指向 offset 12 的 question。
    fn a_rr(rtype: u16, ttl: u32, rdata: &[u8]) -> Vec<u8> {
        let mut a = vec![0xC0u8, 0x0C];
        a.extend_from_slice(&rtype.to_be_bytes());
        a.extend_from_slice(&1u16.to_be_bytes()); // CLASS=IN
        a.extend_from_slice(&ttl.to_be_bytes());
        a.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        a.extend_from_slice(rdata);
        a
    }

    #[test]
    fn parse_reply_extracts_a_record_and_ttl() {
        let mut pkt = dns_header(0x1234, 0x8180, 1, 1);
        pkt.extend_from_slice(&q_www_example_com());
        pkt.extend_from_slice(&a_rr(1, 300, &[1, 2, 3, 4]));
        let res = parse_reply(&pkt, 0x1234).expect("合法 A 响应");
        assert_eq!(res.0, vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))]);
        assert_eq!(res.1, Some(300u64));
        assert_eq!(res.2, 0u16);
    }

    #[test]
    fn parse_reply_extracts_aaaa_record() {
        let v6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let mut pkt = dns_header(0xABCD, 0x8180, 1, 1);
        pkt.extend_from_slice(&q_www_example_com());
        pkt.extend_from_slice(&a_rr(28, 60, &v6));
        let res = parse_reply(&pkt, 0xABCD).expect("合法 AAAA 响应");
        assert_eq!(res.0, vec![IpAddr::V6(Ipv6Addr::from(v6))]);
        assert_eq!(res.1, Some(60u64));
        assert_eq!(res.2, 0u16);
    }

    #[test]
    fn parse_reply_takes_min_ttl_across_answers() {
        let v6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        let mut pkt = dns_header(0x1111, 0x8180, 1, 2);
        pkt.extend_from_slice(&q_www_example_com());
        pkt.extend_from_slice(&a_rr(1, 300, &[1, 1, 1, 1]));
        pkt.extend_from_slice(&a_rr(28, 100, &v6));
        let res = parse_reply(&pkt, 0x1111).expect("多 answer 响应");
        assert_eq!(res.0.len(), 2);
        assert_eq!(res.0[0], IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
        assert_eq!(res.0[1], IpAddr::V6(Ipv6Addr::from(v6)));
        assert_eq!(res.1, Some(100u64), "TTL 取所有 A/AAAA 的最小值");
    }

    #[test]
    fn parse_reply_rejects_bad_id_and_short_packet() {
        let mut pkt = dns_header(0x1234, 0x8180, 1, 1);
        pkt.extend_from_slice(&q_www_example_com());
        pkt.extend_from_slice(&a_rr(1, 300, &[1, 2, 3, 4]));
        assert!(
            parse_reply(&pkt, 0x9999).is_none(),
            "事务 ID 不匹配必须丢弃"
        );
        assert!(
            parse_reply(&[0u8; 10], 0).is_none(),
            "短于 12 字节报文返回 None"
        );
    }

    #[test]
    fn parse_reply_passes_rcode_through_without_answers() {
        // flags=0x8183 → rcode=3（NXDOMAIN），ANCOUNT=0。
        let mut pkt = dns_header(0x2222, 0x8183, 1, 0);
        pkt.extend_from_slice(&q_www_example_com());
        let res = parse_reply(&pkt, 0x2222).expect("rcode 响应仍返回 Some");
        assert!(res.0.is_empty());
        assert_eq!(res.1, None);
        assert_eq!(res.2, 3u16);
    }

    #[test]
    fn parse_reply_skips_non_address_records() {
        // CNAME(type=5) 不进地址列表，也不更新 TTL 最小值。
        let mut pkt = dns_header(0x3333, 0x8180, 1, 1);
        pkt.extend_from_slice(&q_www_example_com());
        pkt.extend_from_slice(&a_rr(5, 60, &[0xC0, 0x0C]));
        let res = parse_reply(&pkt, 0x3333).expect("CNAME 响应可解析");
        assert!(res.0.is_empty());
        assert_eq!(res.1, None);
        assert_eq!(res.2, 0u16);
    }

    #[test]
    fn parse_reply_rejects_truncated_answer_header() {
        // ANCOUNT=1 但 answer 只有 5 字节（不足 10 字节 RR 头）。
        let pkt = dns_header(0x4444, 0x8180, 0, 1);
        let mut pkt = pkt;
        pkt.extend_from_slice(&[0xC0, 0x0C, 0x01, 0x00, 0x01]);
        assert!(parse_reply(&pkt, 0x4444).is_none());
    }
}
