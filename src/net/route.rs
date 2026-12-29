//! 客户端路由：官方的 `routing.rules`，支持字段匹配
//! （domain / ip / port / network / inboundTag）以及 `block` / `direct` /
//! 具名出站三类动作。

use crate::config::{Config, RoutingRule};

#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    Block,
    Direct,
    Proxy(String),
    /// 由主流程经 `Router::pick_balancer` 选出（random / leastLoad）。
    Balancer(String),
}

/// 一条解析好的 `domain` 条目。路由构建时统一编译一次，
/// 与 Xray 的 `strmatcher.MphMatcherGroup.AddPattern` 一致（regexp 在加载时
/// 编译，之后每次匹配复用）。
#[derive(Clone, Debug)]
pub(crate) enum DomainPattern {
    Full(String),
    Keyword(String),
    Domain(String),
    Regex(regex::Regex),
    /// 正则无效：Xray 记日志并跳过该条目，因此它永不匹配。
    Invalid,
}

fn compile_regex(pat: &str) -> Option<regex::Regex> {
    regex::Regex::new(pat).ok()
}

impl DomainPattern {
    pub(crate) fn parse(pattern: &str) -> Self {
        let (kind, pat) = if let Some(p) = pattern.strip_prefix("regexp:") {
            ("regexp", p)
        } else if let Some(p) = pattern.strip_prefix("domain:") {
            ("domain", p)
        } else if let Some(p) = pattern.strip_prefix("full:") {
            ("full", p)
        } else if let Some(p) = pattern.strip_prefix("keyword:") {
            ("keyword", p)
        } else {
            ("domain", pattern)
        };
        match kind {
            // Xray 保持正则原样：匹配区分大小写。
            "regexp" => match compile_regex(pat) {
                Some(re) => DomainPattern::Regex(re),
                None => DomainPattern::Invalid,
            },
            "full" => DomainPattern::Full(pat.to_ascii_lowercase()),
            "keyword" => DomainPattern::Keyword(pat.to_ascii_lowercase()),
            _ => DomainPattern::Domain(pat.to_ascii_lowercase()),
        }
    }

    /// 路由规则的默认类型：官方 `geodata.ParseDomainRules(..., Domain_Substr)`
    /// 里无前缀的规则按**子串**匹配（批次 345 修正，此前误按 `domain:` 后缀匹配）。
    pub(crate) fn parse_routing(pattern: &str) -> Self {
        if pattern.contains(':')
            && ["regexp:", "domain:", "full:", "keyword:", "dotless:"]
                .iter()
                .any(|p| pattern.starts_with(p))
        {
            return Self::parse(pattern);
        }
        Self::Keyword(pattern.to_ascii_lowercase())
    }

    /// `geodata.ParseDomainRules(..., Domain_Substr)`：无前缀的规则按「子串」匹配
    /// （与路由规则默认的 `domain:` 语义不同，批次 336）。
    pub(crate) fn parse_dns(pattern: &str) -> Self {
        if pattern.contains(':')
            && ["regexp:", "domain:", "full:", "keyword:", "dotless:"]
                .iter()
                .any(|p| pattern.starts_with(p))
        {
            return Self::parse(pattern);
        }
        Self::Keyword(pattern.to_ascii_lowercase())
    }

    pub(crate) fn matches(&self, host: &str) -> bool {
        match self {
            DomainPattern::Full(p) => host == p,
            DomainPattern::Keyword(p) => host.contains(p),
            DomainPattern::Domain(p) => host == p || host.ends_with(&format!(".{p}")),
            DomainPattern::Regex(re) => re.is_match(host),
            DomainPattern::Invalid => false,
        }
    }
}

/// dat 里的 `Domain.Type` → 运行期匹配模式；未知类型/坏 regexp 官方只记日志并跳过。
fn site_pattern(kind: i32, value: &str) -> Option<DomainPattern> {
    match kind {
        crate::geosite::SUBSTR => Some(DomainPattern::Keyword(value.to_ascii_lowercase())),
        crate::geosite::REGEX => compile_regex(value).map(DomainPattern::Regex),
        crate::geosite::DOMAIN => Some(DomainPattern::Domain(value.to_ascii_lowercase())),
        crate::geosite::FULL => Some(DomainPattern::Full(value.to_ascii_lowercase())),
        _ => None,
    }
}

fn expand_from_dat(file: &str, code: &str, attrs: &str) -> Vec<DomainPattern> {
    // Build 期已经 `checkFile` 过，这里失败只可能是资产在运行期被删。
    match crate::geosite::load_domains(file, code, attrs) {
        Ok(list) => list
            .into_iter()
            .filter_map(|(kind, value, _)| site_pattern(kind, &value))
            .collect(),
        Err(_) => Vec::new(),
    }
}

/// `geosite:<code>[@attr]` / `ext:<file>:<code>[@attr]` / `ext-domain:` / `ext-site:`。
pub(crate) fn expand_geosite(rest: &str) -> Vec<DomainPattern> {
    let Some((file, code_with_attrs)) = rest.split_once(':') else {
        return Vec::new();
    };
    let (code, attrs) = match code_with_attrs.split_once('@') {
        Some((c, a)) => (c, a),
        None => (code_with_attrs, ""),
    };
    expand_from_dat(file, code, &attrs.to_ascii_lowercase())
}

/// 一条 `domain` 规则 → 若干运行期模式：`geosite:`/`ext:` 在构建路由时展开成 dat
/// 里的每一条域名（批次 345），其余按官方 `parseCustomDomainRule` 的默认类型解析。
fn expand_domain_rule(rule: &str) -> Vec<DomainPattern> {
    if let Some(rest) = rule.strip_prefix("geosite:") {
        return expand_geosite(&format!("geosite.dat:{rest}"));
    }
    for ext in ["ext:", "ext-domain:", "ext-site:"] {
        if let Some(rest) = rule.strip_prefix(ext) {
            return expand_geosite(rest);
        }
    }
    vec![DomainPattern::parse_routing(rule)]
}

/// 官方 `app/router/condition.go` 的 `ProcessNameMatcher`（26.12.22）。
///
/// `process` 列表的元素按官方 `NewProcessNameMatcher` 分成四类：
/// - `"self/"` → 命中 xray 自身进程（按 pid 判，不看进程名）；
/// - `"xray/"` → 先换成自身可执行文件路径，再按「含 `/`」归到绝对路径；
/// - 以 `/` 结尾 → 文件夹前缀（`strings.HasPrefix(absPath, f)`）；
/// - 含 `/` → 绝对路径精确匹配；
/// - 其余 → 进程名精确匹配，`".exe"` 后缀会被去掉。
pub(crate) struct ProcessMatcher {
    names: Vec<String>,
    abs_paths: Vec<String>,
    folders: Vec<String>,
    match_self: bool,
}

impl ProcessMatcher {
    fn new(list: &[String]) -> Self {
        let mut m = Self {
            names: Vec::new(),
            abs_paths: Vec::new(),
            folders: Vec::new(),
            match_self: false,
        };
        for raw in list {
            if raw == "self/" {
                m.match_self = true;
                continue;
            }
            let mut name = raw.clone();
            if raw == "xray/" {
                match std::env::current_exe() {
                    Ok(p) => name = p.to_string_lossy().to_string(),
                    // 官方 `Failed to get xray executable path` 后 `continue`：这条被丢弃。
                    Err(_) => continue,
                }
            }
            let name = name.replace('\\', "/");
            if name.ends_with('/') {
                m.folders.push(name);
                continue;
            }
            if name.contains('/') {
                m.abs_paths.push(name);
                continue;
            }
            let name = name
                .strip_suffix(".exe")
                .map(|s| s.to_string())
                .unwrap_or(name);
            m.names.push(name);
        }
        m
    }

    /// 官方 `Apply`：源地址必须存在且是本机地址，否则不命中；查不到进程同样不命中
    /// （官方在这里会打一条 `Unables to find local process name`，本仓的 `/proc`
    /// 查法错误文案与官方 netlink 版本不同，故不打，避免引入逐字差异）。
    fn matches(&self, network: &str, meta: &RouteMeta) -> bool {
        if !matches!(network, "tcp" | "udp") {
            return false;
        }
        let Some(src) = meta.source else {
            return false;
        };
        let Ok((pid, name, abs)) = crate::net::find_process::find_process(
            network,
            &src.to_string(),
            meta.source_port,
            "",
            0,
        ) else {
            return false;
        };
        if self.match_self && pid == std::process::id() as i32 {
            return true;
        }
        self.names.contains(&name)
            || self.abs_paths.contains(&abs)
            || self.folders.iter().any(|f| abs.starts_with(f.as_str()))
    }
}

/// 官方 `runtime.GOOS` 的取值（macOS 上是 `darwin`，Rust 的 `consts::OS` 是 `macos`）。
fn go_os() -> &'static str {
    match std::env::consts::OS {
        "macos" => "darwin",
        other => other,
    }
}

struct Rule {
    domains: Vec<DomainPattern>,
    /// 官方 `geodata.IPMatcher` 的规则表：每条规则一组 CIDR + 反向标记，
    /// `geoip:`/`ext:` 在编译期展成 dat 里的 CIDR（批次 344）。
    nets: Vec<IpRule>,
    ports: Vec<(u16, u16)>,
    network: Vec<String>,
    inbound_tags: Vec<String>,
    /// 官方 `Rule.Source`：客户端源地址，同样是 `IPMatcher`（支持 `geoip:`/`!`）。
    sources: Vec<IpRule>,
    /// 官方 `Rule.LocalIp`：入站侧本地地址，同一套 `IPMatcher`（批次 346）。
    local_ips: Vec<IpRule>,
    /// 官方 `Rule.LocalPortList`：入站侧本地端口段（批次 346）。
    local_ports: Vec<(u16, u16)>,
    /// 官方 `Rule.User`：精确字符串或 `regexp:<re>` 前缀的正则。
    users: Vec<String>,
    user_res: Vec<regex::Regex>,
    /// 官方 `Rule.Protocol`：**前缀**匹配嗅探协议（`http`/`tls`/`quic`）。
    protocols: Vec<String>,
    /// 官方 `Rule.Process`（`ProcessNameMatcher`）：按来源地址:端口反查本机进程，
    /// `None` 表示该字段不施加约束。
    process: Option<ProcessMatcher>,
    /// 官方 `Rule.LocalOs`（`LocalOSMatcher`）：构建期就判定好，空表示无约束。
    local_os_ok: bool,
    /// `localOS` 是否出现（与 `local_os_ok` 配合区分「没写」与「写了但不匹配」）。
    local_os_set: bool,
    /// 官方 `Rule.Attributes`（批次 352）：键已小写、值是 `regexp.MustCompile` 后的正则。
    /// 官方对非法正则直接 panic；rxray 的惯例是不 panic，这类条件被丢弃。
    attrs: Vec<(String, regex::Regex)>,
    outbound: String,
    /// 官方 `Rule.RuleTag`：非空时命中后 dispatcher 打 `Hit route rule: [...]`（批次 440）。
    rule_tag: String,
    /// 官方 `Rule.Webhook`：命中后把连接事件 POST 出去（`app/router/webhook.go`）。
    webhook: Option<std::sync::Arc<crate::webhook::WebhookNotifier>>,
}

/// 一次路由决策可用的连接元信息（官方 `routing.Context` 的 `GetSourceIPs`/`GetUser`/`GetProtocol`）。
#[derive(Default, Clone, Debug)]
pub struct RouteMeta {
    pub source: Option<std::net::IpAddr>,
    /// 客户端源端口（官方 `routing.Context.GetSourcePort()`）。入站能拿到
    /// `peer_addr` 时填，拿不到就是 0（`routing.script` 与 `FindProcess` 用）。
    pub source_port: u16,
    /// 入站连接在本地这一侧绑定的地址/端口（官方 `routing.Context.GetLocalIPs/GetLocalPort`）。
    pub local_ip: Option<std::net::IpAddr>,
    pub local_port: u16,
    pub user: Option<String>,
    pub protocol: Option<String>,
    /// 会话属性（官方 `session.Content.Attributes`）：HTTP 嗅探或 HTTP 入站写入，
    /// 键一律小写。`None` 表示这条连接没有任何属性（官方 `GetAttributes() == nil`）。
    pub attrs: Option<Vec<(String, String)>>,
    /// 连接 ctx id（官方 `session.NewID()`）：缺 handler 的 `non existing outTag` 等
    /// Warning 带 `[<id>]` 前缀，用来与同连接其它行串起来（批次 444）。
    pub sid: Option<u32>,
    /// 批次 467：socks UDP ASSOCIATE 时把缺 handler 的 `non existing outTag` Warning 推迟到
    /// dispatcher 层再打。官方顺序是「首包到达 → client UDP connection / send packet /
    /// dispatch request / establishing new connection → dispatcher 发现 outTag 不存在」，
    /// 而本仓原先在 `resolve_inner` 里就打了 Warning，早于首包那四行。置位时 `resolve_inner`
    /// 返回 `Target::MissingTag` 且不打日志，由调用方按官方顺序补。
    pub defer_out_tag_warning: bool,
}

/// `xray api router bo`（`OverrideBalancerTarget`）的运行期落点：官方把
/// override 写进 balancer 的 `override` 字段，下一次选路直接用它（批次 297）。
static BALANCER_OVERRIDES: std::sync::OnceLock<
    std::sync::Mutex<std::collections::HashMap<String, String>>,
> = std::sync::OnceLock::new();

/// `leastLoad` 的 `strategy.settings`（官方 `strategyLeastLoadConfig`）。
/// 官方默认：`costs = [1.0, 0.5, 1.0]`（`RTTDeviationCost` / `Delay` 各段权重）、
/// `expected = 1`、`maxRTT = 0`（不设上限）、`tolerance = 0`（不按失败率过滤）。
#[derive(Clone, Debug, PartialEq)]
pub struct LeastLoadSettings {
    pub costs: Vec<f64>,
    pub baselines: Vec<f64>,
    /// `0` 表示未设置（官方 `expected <= 0` 时按 1 处理）。
    pub expected: i64,
    /// 毫秒，`0` 表示不设上限。
    pub max_rtt: u32,
    pub tolerance: f64,
}

impl Default for LeastLoadSettings {
    fn default() -> Self {
        Self {
            costs: vec![1.0, 0.5, 1.0],
            baselines: Vec::new(),
            expected: 0,
            max_rtt: 0,
            tolerance: 0.0,
        }
    }
}

impl LeastLoadSettings {
    pub fn from_value(v: Option<&serde_json::Value>) -> Self {
        let mut s = Self::default();
        let Some(serde_json::Value::Object(m)) = v else {
            return s;
        };
        let num = |k: &str| m.get(k).and_then(as_f64);
        if let Some(serde_json::Value::Array(a)) = m.get("costs") {
            let v: Vec<f64> = a.iter().filter_map(as_f64).collect();
            if !v.is_empty() {
                s.costs = v;
            }
        }
        // 官方 `baselines` 是 `[]duration.Duration`（字符串 duration），单位纳秒。
        if let Some(serde_json::Value::Array(a)) = m.get("baselines") {
            s.baselines = a
                .iter()
                .filter_map(|x| x.as_str())
                .filter_map(|t| crate::godur::parse_duration(t).ok())
                .map(|ns| ns as f64)
                .collect();
        }
        if let Some(x) = num("expected") {
            s.expected = x as i64;
        }
        // 官方 `maxRTT` 是 `time.Duration`（毫秒比较口径），配置里必须是 duration 字符串。
        if let Some(t) = m.get("maxRTT").and_then(|v| v.as_str()) {
            if let Ok(ns) = crate::godur::parse_duration(t) {
                s.max_rtt = (ns / 1_000_000).max(0) as u32;
            }
        }
        if let Some(x) = num("tolerance") {
            s.tolerance = x;
        }
        s
    }

    /// 第 `i` 段权重，越界时按官方 `WeightManager` 的口径取 `1.0`。
    pub fn cost(&self, i: usize) -> f64 {
        self.costs.get(i).copied().unwrap_or(1.0)
    }
}

fn as_f64(v: &serde_json::Value) -> Option<f64> {
    v.as_f64()
        .or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))
}

fn override_map() -> &'static std::sync::Mutex<std::collections::HashMap<String, String>> {
    BALANCER_OVERRIDES.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

/// 记录/清除（空串即清除）某个 balancer 的强制成员。
pub fn set_balancer_override(tag: &str, target: &str) {
    let mut map = override_map().lock().unwrap_or_else(|e| e.into_inner());
    if target.is_empty() {
        map.remove(tag);
    } else {
        map.insert(tag.to_string(), target.to_string());
    }
}

/// 当前生效的强制成员（没有则 `None`）。
pub fn balancer_override(tag: &str) -> Option<String> {
    let map = override_map().lock().unwrap_or_else(|e| e.into_inner());
    map.get(tag).cloned()
}

/// `Weak::<dyn Trait>::new()` 造不出空指针，这里用一个永不成功的占位实现。
struct CtxPickerStub;

impl BalancerPicker for CtxPickerStub {
    fn pick(&self, tag: &str) -> Result<String, String> {
        Err(format!("balancer {tag} not found"))
    }
}

/// `xray.router.PickOutbound` 的选路能力：由 `app::Ctx` 实现（它才有在途计数与
/// observatory 时延），`Router` 只保存一个弱引用。
pub trait BalancerPicker: Send + Sync {
    fn pick(&self, tag: &str) -> Result<String, String>;
}

pub struct Router {
    rules: Vec<Rule>,
    default: String,
    /// `(tag, selector, strategy, fallbackTag)`：`fallbackTag` 是官方
    /// `Balancer.fallbackTag`，策略返回空 tag（含无 alive 候选）时先回落到它，
    /// 没有回落目标才报错并落默认出站。
    balancers: Vec<(
        String,
        Vec<String>,
        String,
        Option<String>,
        LeastLoadSettings,
    )>,
    /// `roundRobin` 策略的轮转计数，按 balancer tag 分开记。
    rr_seq: std::collections::HashMap<String, std::sync::atomic::AtomicUsize>,
    /// 全部出站 tag（`xray.router.PickOutbound` 过滤 balancer 候选用）。
    outbound_tags: Vec<String>,
    /// 脚本 `PickOutbound` 优先走它（带真实在途数/时延）。
    picker: std::sync::Mutex<std::sync::Weak<dyn BalancerPicker>>,
    /// `routing.script`：配了就完全由脚本选路，`rules` 不再参与
    /// （官方 `Router.PickRoute` 的 `if r.script != nil` 分支）。
    script: Option<std::sync::Arc<crate::route_script::RouteScript>>,
}

impl Router {
    pub fn from_config(cfg: &Config) -> Option<Router> {
        let routing = cfg.routing.as_ref()?;
        // 只配了 `routing.script` 也是合法路由：官方这时完全不看 rules。
        let script = match routing.script.as_deref() {
            Some(path) if !path.is_empty() => {
                let (src, name) = match crate::app::dnsconf::lua_script_load(path) {
                    Ok(v) => v,
                    Err(e) => {
                        crate::log_line(
                            crate::LogLevel::Error,
                            &format!("app/router: failed to prepare routing script > {e}"),
                        );
                        return None;
                    }
                };
                match crate::route_script::RouteScript::new(src, name) {
                    Ok(s) => Some(std::sync::Arc::new(s)),
                    Err(e) => {
                        crate::log_line(
                            crate::LogLevel::Error,
                            &format!("app/router: failed to prepare routing script > {e}"),
                        );
                        return None;
                    }
                }
            }
            _ => None,
        };
        if routing.rules.is_empty() && script.is_none() {
            return None;
        }
        let balancers = routing
            .balancers
            .iter()
            .map(|b| {
                (
                    b.tag.clone(),
                    b.selector.clone(),
                    b.strategy
                        .as_ref()
                        .and_then(|s| s.kind.clone())
                        .unwrap_or_else(|| "random".to_string()),
                    b.fallback_tag.clone().filter(|t| !t.is_empty()),
                    LeastLoadSettings::from_value(
                        b.strategy.as_ref().and_then(|s| s.settings.as_ref()),
                    ),
                )
            })
            .collect();
        let rules: Vec<Rule> = routing
            .rules
            .iter()
            .filter_map(|r: &RoutingRule| {
                // 官方 `app/router/config.go`：带 `localIP` 的规则在 UDP 上不生效，
                // 建条件时就打一条 warning（每条规则一条）。
                if !r.local_ip.is_empty() {
                    crate::log_line(
                        crate::LogLevel::Warning,
                        "app/router: Due to some limitations, in UDP connections, localIP is always equal to listen interface IP, so \"localIP\" rule condition does not work properly on UDP inbound connections that listen on all interfaces",
                    );
                }
                let outbound = match (r.outbound_tag.clone(), r.balancer_tag.clone()) {
                    (Some(t), _) => t,
                    (None, Some(b)) => format!("@balancer:{b}"),
                    (None, None) => return None,
                };
                Some(Rule {
                    rule_tag: r.rule_tag.clone().unwrap_or_default(),
                    webhook: r.webhook.as_ref().and_then(crate::webhook::WebhookNotifier::from_rule),
                    domains: {
                        // 官方：`domains` 非空时覆盖 `domain`。
                        let list = if r.domains.is_empty() { &r.domain } else { &r.domains };
                        list.iter().flat_map(|d| expand_domain_rule(d)).collect()
                    },
                    nets: parse_ip_rules(&r.ip),
                    ports: r.port.as_deref().map(parse_ports).unwrap_or_default(),
                    network: r.network.clone(),
                    inbound_tags: r.inbound_tag.clone().unwrap_or_default(),
                    sources: {
                        // 官方：`sourceIP` 非空时覆盖 `source`。
                        let list = if r.source_ip.is_empty() { &r.source } else { &r.source_ip };
                        parse_ip_rules(list)
                    },
                    local_ips: parse_ip_rules(&r.local_ip),
                    local_ports: r.local_port.as_deref().map(parse_ports).unwrap_or_default(),
                    users: r
                        .user
                        .iter()
                        .filter(|u| !u.is_empty() && !u.starts_with("regexp:"))
                        .cloned()
                        .collect(),
                    user_res: r
                        .user
                        .iter()
                        .filter_map(|u| u.strip_prefix("regexp:"))
                        .filter_map(|re| regex::Regex::new(re).ok())
                        .collect(),
                    protocols: r.protocol.clone(),
                    process: if r.process.is_empty() {
                        None
                    } else {
                        Some(ProcessMatcher::new(&r.process))
                    },
                    local_os_set: !r.local_os.is_empty(),
                    local_os_ok: r
                        .local_os
                        .iter()
                        .any(|n| n.eq_ignore_ascii_case(go_os())),
                    attrs: r
                        .attrs
                        .iter()
                        .filter_map(|(k, v)| {
                            let pat = v.clone().unwrap_or_default();
                            regex::Regex::new(&pat)
                                .ok()
                                .map(|re| (k.to_ascii_lowercase(), re))
                        })
                        .collect(),
                    outbound,
                })
            })
            .collect();
        if rules.is_empty() && script.is_none() {
            None
        } else {
            // Xray 未命中任何规则时落到 `outbound.Manager.GetDefaultHandler()`，
            // 也就是**第一个出站**（与协议无关），不是"第一个 vless"。
            // v2rayN 生成的配置首出站就是 proxy，若这里按 vless 猜，freedom-only
            // 或首出站非 vless 的配置会把流量错投到 direct（统计也跟着记错）。
            let default = cfg
                .outbounds
                .first()
                .map(|o| o.tag.clone().unwrap_or_else(|| "direct".to_string()))
                .unwrap_or_else(|| "direct".to_string());
            // 每个 balancer 都留一个调用序号计数器：`roundRobin` 用它轮转，
            // `xray.router.PickOutbound` 也用它——两者共用同一个计数器，脚本连续
            // 多次选同一个 balancer 才能像官方那样在成员间轮转。只给 roundRobin
            // 建计数器会让非 roundRobin 的调用落到「按 rules 数量算出的常量」，
            // 结果是每次选中同一个成员。
            let rr_seq = routing
                .balancers
                .iter()
                .map(|b| (b.tag.clone(), std::sync::atomic::AtomicUsize::new(0)))
                .collect();
            let outbound_tags = cfg
                .outbounds
                .iter()
                .map(|o| o.tag.clone().unwrap_or_else(|| o.protocol.clone()))
                .collect();
            Some(Router {
                rules,
                default,
                balancers,
                rr_seq,
                outbound_tags,
                picker: std::sync::Mutex::new(std::sync::Weak::<CtxPickerStub>::new()),
                script,
            })
        }
    }

    /// 把 Router 自己回填给脚本（`xray.router.PickOutbound` 需要）。
    pub fn bind_script(self: &std::sync::Arc<Self>) {
        if let Some(script) = &self.script {
            script.bind_router(self);
        }
    }

    /// 配了 `routing.script` 时执行脚本顶层并校验 `HandleRoute`（官方 `Router.Start`）。
    pub fn start_script(&self) -> Result<(), String> {
        match &self.script {
            Some(script) => script.init(),
            None => Ok(()),
        }
    }

    /// 是否有路由脚本（`run` 用来决定启动失败的分支）。
    pub fn has_script(&self) -> bool {
        self.script.is_some()
    }

    /// 第一条命中的规则胜出，与 xray 的规则列表一致。
    pub fn route(&self, host: &str, port: u16, network: &str, inbound_tag: &str) -> Action {
        self.route_with(host, port, network, inbound_tag, &RouteMeta::default())
    }

    /// 带连接元信息的路由：`source`/`user`/`protocol` 三个字段只在这里匹配
    /// （官方 `app/router` 的 `IPMatcher(Source)`、`UserMatcher`、`ProtocolMatcher`）。
    pub fn route_with(
        &self,
        host: &str,
        port: u16,
        network: &str,
        inbound_tag: &str,
        meta: &RouteMeta,
    ) -> Action {
        self.route_with_rule(host, port, network, inbound_tag, meta)
            .0
    }

    /// `routing.script` 的选路：脚本返回 `(outboundTag, ruleTag)`，空 tag 视作
    /// 「没有可用路由」，与官方 `ErrNoClue` 一样落到默认出站。
    fn route_by_script(
        &self,
        script: &std::sync::Arc<crate::route_script::RouteScript>,
        host: &str,
        target_ip: Option<std::net::IpAddr>,
        port: u16,
        network: &str,
        inbound_tag: &str,
        meta: &RouteMeta,
    ) -> (Action, bool, Option<String>) {
        let host = host.trim_end_matches('.');
        // `TargetDomain` 与 `TargetIPs` 在官方是两份独立字段：host 本身是 IP 时
        // 域名为空，反之域名有值、IP 可能另有来源（`api router test`）。
        let is_ip_host = host.parse::<std::net::IpAddr>().is_ok();
        let ctx = crate::route_script::RouteCtx {
            inbound_tag: inbound_tag.to_string(),
            source_port: meta.source_port,
            target_port: port,
            local_port: meta.local_port,
            target_domain: if is_ip_host {
                String::new()
            } else {
                host.to_ascii_lowercase()
            },
            network: crate::route_script::RouteCtx::network_from_str(network),
            protocol: meta.protocol.clone().unwrap_or_default(),
            user: meta.user.clone().unwrap_or_default(),
            vless_route: 0,
            skip_dns_resolve: false,
            source_ips: meta.source.into_iter().collect(),
            target_ips: target_ip.into_iter().collect(),
            local_ips: meta.local_ip.into_iter().collect(),
            attributes: meta.attrs.clone().unwrap_or_default(),
        };
        match script.route(&ctx) {
            Ok((Some(tag), rule_tag)) => (Action::Proxy(tag), true, rule_tag),
            Ok((None, _)) => (Action::Proxy(self.default.clone()), false, None),
            Err(e) => {
                crate::log_line(
                    crate::LogLevel::Warning,
                    &format!("app/router: failed to pick route > {e}"),
                );
                (Action::Block, false, None)
            }
        }
    }

    /// `xray.router.PickOutbound(tag)`：按 balancer 名选一个出站。
    ///
    /// 脚本这条路径拿不到 `Ctx` 的在途数/时延，所以候选只按 selector 顺序过滤
    /// 真实存在的出站；`roundRobin` 轮转，其余策略按轮转序号取模（近似 random）。
    pub fn bind_picker(&self, picker: std::sync::Weak<dyn BalancerPicker>) {
        if let Ok(mut g) = self.picker.lock() {
            *g = picker;
        }
    }

    pub fn pick_balancer(&self, tag: &str) -> Result<String, String> {
        if let Some(p) = self.picker.lock().ok().and_then(|g| g.upgrade()) {
            return p.pick(tag);
        }
        let (selector, strategy) = self.balancer_candidates(tag);
        if selector.is_empty() {
            return Err(format!("balancer {tag} not found"));
        }
        let candidates: Vec<&String> = selector
            .iter()
            .filter(|t| self.outbound_tags.iter().any(|o| o == *t))
            .collect();
        if candidates.is_empty() {
            return Err(format!("balancer {tag} has no available outbound"));
        }
        // 每次调用都推进计数器：官方 `roundRobin` 就是按调用顺序取下一个成员。
        let seq = self.balancer_round_robin_seq(tag).unwrap_or(0);
        // 没有 observatory 数据可参考，random / leastLoad 也只能按轮转取，
        // 保证同一次配置下不会把脚本的 `PickOutbound` 固定在同一个出站。
        let _ = strategy;
        Ok(candidates[seq % candidates.len()].clone())
    }

    /// 同 [`Router::route_with`]，但额外告诉调用方「是否真的命中了一条规则」——
    /// 官方 `PickRoute` 命中规则才置 `isPickRoute`（access 用 `->`），没命中走默认出站（`>>`）。
    pub fn route_with_rule(
        &self,
        host: &str,
        port: u16,
        network: &str,
        inbound_tag: &str,
        meta: &RouteMeta,
    ) -> (Action, bool, Option<String>) {
        let target_ip = host.parse::<std::net::IpAddr>().ok();
        self.route_with_rule_ip(host, target_ip, port, network, inbound_tag, meta)
    }

    /// 同 [`Router::route_with_rule_ip`]，但目标 IP 单独给。
    ///
    /// 官方的 `routing.Context` 里 `TargetDomain` 与 `TargetIPs` 是两份独立字段
    /// （`IPMatcher` 只看后者、`DomainMatcher` 只看前者），所以 `api router test`
    /// 这类「只带上下文、不带连接」的选路必须能分别指定；普通连接路径两者同源，
    /// 走上面的 [`Router::route_with_rule`] 即可。
    pub fn route_with_rule_ip(
        &self,
        host: &str,
        target_ip: Option<std::net::IpAddr>,
        port: u16,
        network: &str,
        inbound_tag: &str,
        meta: &RouteMeta,
    ) -> (Action, bool, Option<String>) {
        if let Some(script) = &self.script {
            return self.route_by_script(script, host, target_ip, port, network, inbound_tag, meta);
        }
        // Xray 对输入做一次小写化（`ApplyDomain(strings.ToLower(domain))`）；
        // 正则模式本身不动。
        let host_lower = host.to_ascii_lowercase();
        let host_lower = host_lower.trim_end_matches('.');
        for rule in &self.rules {
            if !rule.inbound_tags.is_empty() && !rule.inbound_tags.iter().any(|t| t == inbound_tag)
            {
                continue;
            }
            if !rule.network.is_empty() && !rule.network.iter().any(|n| n == network) {
                continue;
            }
            if !rule.local_ips.is_empty() {
                let hit = meta
                    .local_ip
                    .is_some_and(|ip| ip_rules_match(&rule.local_ips, ip));
                if !hit {
                    continue;
                }
            }
            if !rule.local_ports.is_empty()
                && !rule
                    .local_ports
                    .iter()
                    .any(|(lo, hi)| meta.local_port >= *lo && meta.local_port <= *hi)
            {
                continue;
            }
            if !rule.sources.is_empty() {
                let hit = meta
                    .source
                    .is_some_and(|ip| ip_rules_match(&rule.sources, ip));
                if !hit {
                    continue;
                }
            }
            if !rule.users.is_empty() || !rule.user_res.is_empty() {
                let Some(user) = meta.user.as_deref() else {
                    continue;
                };
                let hit = rule.users.iter().any(|u| u == user)
                    || rule.user_res.iter().any(|re| re.is_match(user));
                if !hit {
                    continue;
                }
            }
            if !rule.protocols.is_empty() {
                let Some(proto) = meta.protocol.as_deref() else {
                    continue;
                };
                if !rule.protocols.iter().any(|p| proto.starts_with(p.as_str())) {
                    continue;
                }
            }
            // 官方 `LocalOSMatcher`：构建期就把 `runtime.GOOS` 比好，这里只落结论；
            // 写成不匹配的系统时整条规则永不命中（官方同样不报「no effective fields」）。
            if rule.local_os_set && !rule.local_os_ok {
                continue;
            }
            // 官方 `ProcessNameMatcher`：按来源地址:端口反查进程名/绝对路径。
            if let Some(pm) = rule.process.as_ref() {
                if !pm.matches(network, meta) {
                    continue;
                }
            }
            // 官方 `AttributeMatcher.Match`：配置里**每个**键都必须存在，且正则命中其值
            // （`regexp` 是部分匹配）；上下文没有属性时整条规则不命中。
            if !rule.attrs.is_empty() {
                let hit = meta.attrs.as_ref().is_some_and(|attrs| {
                    rule.attrs.iter().all(|(k, re)| {
                        attrs
                            .iter()
                            .any(|(ak, av)| ak.eq_ignore_ascii_case(k) && re.is_match(av))
                    })
                });
                if !hit {
                    continue;
                }
            }
            if !rule.ports.is_empty()
                && !rule.ports.iter().any(|(lo, hi)| port >= *lo && port <= *hi)
            {
                continue;
            }
            // xray 对字段条件是「与」的关系：写出的字段必须全部命中，
            // 未写出的字段不施加任何约束。这也让
            // 只写 port / network / inboundTag 的规则能成立。
            let domain_ok =
                rule.domains.is_empty() || rule.domains.iter().any(|p| p.matches(host_lower));
            let ip_ok = if rule.nets.is_empty() {
                true
            } else {
                target_ip
                    .map(|ip| ip_rules_match(&rule.nets, ip))
                    .unwrap_or(false)
            };
            if domain_ok && ip_ok {
                if let Some(hook) = rule.webhook.as_ref() {
                    // 官方 `PickRoute`：`GetTag()` 成功后才 `Fire(originalCtx, tag)`，
                    // 事件里的 `outboundTag` 就是命中规则的目标。
                    hook.fire(webhook_event(
                        host,
                        target_ip,
                        port,
                        network,
                        inbound_tag,
                        meta,
                        &rule.outbound,
                    ));
                }
                let action = match rule.outbound.as_str() {
                    "block" => Action::Block,
                    "direct" => Action::Direct,
                    tag if tag.starts_with("@balancer:") => {
                        Action::Balancer(tag["@balancer:".len()..].to_string())
                    }
                    tag => Action::Proxy(tag.to_string()),
                };
                return (action, true, Some(rule.rule_tag.clone()));
            }
        }
        (Action::Proxy(self.default.clone()), false, None)
    }

    /// `roundRobin` 的轮转序号：每次选路取一个，按 selector 顺序循环。
    pub fn balancer_round_robin_seq(&self, tag: &str) -> Option<usize> {
        let v = self
            .rr_seq
            .get(tag)
            .map(|c| c.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
        v
    }

    /// 配置里是否真有这个 balancer（`PickOutbound` 报错要区分「没这个 balancer」
    /// 与「balancer 没有可用出站」）。
    pub fn has_balancer(&self, tag: &str) -> bool {
        self.balancers.iter().any(|(t, ..)| t == tag)
    }

    /// 某个 balancer 的候选出站 tag，按 selector 顺序。
    pub fn balancer_candidates(&self, tag: &str) -> (Vec<String>, String) {
        for (t, sel, strategy, ..) in &self.balancers {
            if t == tag {
                return (sel.clone(), strategy.clone());
            }
        }
        (Vec::new(), "random".into())
    }

    /// 某个 balancer 的 `leastLoad` 参数（未配置时取官方默认）。
    pub fn balancer_settings(&self, tag: &str) -> LeastLoadSettings {
        self.balancers
            .iter()
            .find(|(t, ..)| t == tag)
            .map(|(.., s)| s.clone())
            .unwrap_or_default()
    }

    /// 官方 `Balancer.fallbackTag`：策略返回空 tag 时的回落目标（空字符串视作未配置）。
    pub fn balancer_fallback(&self, tag: &str) -> Option<String> {
        self.balancers
            .iter()
            .find(|(t, ..)| t == tag)
            .and_then(|(.., f, _)| f.clone())
    }
}

/// 把一次选路的上下文翻译成官方 `event`（`app/router/webhook.go` 的 `buildEvent`）。
fn webhook_event(
    host: &str,
    target_ip: Option<std::net::IpAddr>,
    port: u16,
    network: &str,
    inbound_tag: &str,
    meta: &RouteMeta,
    outbound_tag: &str,
) -> crate::webhook::WebhookEvent {
    let join = |ip: std::net::IpAddr, port: u16| match ip {
        std::net::IpAddr::V4(v4) => format!("{v4}:{port}"),
        std::net::IpAddr::V6(v6) => format!("[{v6}]:{port}"),
    };
    // 官方 `GetTargetDomain()` 优先；没有域名才回落到 `GetTargetIPs()[0]`。
    let host_is_ip = host.parse::<std::net::IpAddr>().is_ok();
    let destination = if !host_is_ip && !host.is_empty() {
        let bare = host.trim_end_matches('.');
        Some(if bare.contains(':') {
            format!("[{bare}]:{port}")
        } else {
            format!("{bare}:{port}")
        })
    } else {
        target_ip.map(|ip| join(ip, port))
    };
    crate::webhook::WebhookEvent {
        email: meta.user.clone().filter(|u| !u.is_empty()),
        level: None,
        protocol: meta.protocol.clone().filter(|p| !p.is_empty()),
        network: network.to_string(),
        source: meta.source.map(|ip| join(ip, meta.source_port)),
        destination,
        original_target: None,
        route_target: None,
        inbound_tag: Some(inbound_tag.to_string()).filter(|t| !t.is_empty()),
        inbound_name: None,
        inbound_local: meta.local_ip.map(|ip| join(ip, meta.local_port)),
        outbound_tag: Some(outbound_tag.to_string()),
    }
}

/// 测试与一次性检查用的薄封装。生产路径的路由在
/// 构建期走 `expand_domain_rule`，因此正则只编译一次。
fn domain_match(pattern: &str, host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    let host = host.trim_end_matches('.');
    DomainPattern::parse_routing(pattern).matches(host)
}

/// 规则前缀的 `!`：按官方 `cutReversePrefix` 叠着翻转。
fn cut_bangs(mut s: &str) -> (&str, bool) {
    let mut rev = false;
    while let Some(rest) = s.strip_prefix('!') {
        s = rest;
        rev = !rev;
    }
    (s, rev)
}

/// 一条 IP 规则：若干 CIDR 的并集，`reverse` 表示「不在并集里才算命中」。
pub(crate) type IpRule = (Vec<(std::net::IpAddr, u8)>, bool);

/// 官方 `geodata.ParseIPRules` 的运行期版本：`geoip:<code>` 就是
/// `ext:geoip.dat:<code>`，读 `geoip.dat` 展成一条「CIDR 并集」规则，
/// `!` 与条目 `reverse_match` 异或到整条规则上。
pub(crate) fn parse_ip_rules(list: &[String]) -> Vec<IpRule> {
    let mut out = Vec::new();
    for rule in list {
        let (r, rev) = cut_bangs(rule);
        if let Some(code) = r.strip_prefix("geoip:") {
            push_geoip("geoip.dat", code, rev, &mut out);
            continue;
        }
        if let Some(rest) = r.strip_prefix("ext:").or_else(|| r.strip_prefix("ext-ip:")) {
            if let Some((file, code)) = rest.split_once(':') {
                push_geoip(file, code, rev, &mut out);
            }
            continue;
        }
        if let Some((ip, len)) = parse_cidr(r) {
            out.push((vec![(ip, len)], rev));
        } else if let Ok(ip) = r.parse::<std::net::IpAddr>() {
            let len = if ip.is_ipv4() { 32 } else { 128 };
            out.push((vec![(ip, len)], rev));
        }
    }
    out
}

fn push_geoip(file: &str, code: &str, rev: bool, out: &mut Vec<IpRule>) {
    let (code, code_rev) = cut_bangs(code);
    let Ok((list, entry_rev)) = crate::geoip::load_cidrs(file, code) else {
        return;
    };
    out.push((list, rev ^ code_rev ^ entry_rev));
}

/// `IPMatcher.Match`：任一条规则命中即命中；反向规则是「整条并集取反」。
pub(crate) fn ip_rules_match(rules: &[IpRule], ip: std::net::IpAddr) -> bool {
    rules
        .iter()
        .any(|(cidrs, rev)| cidrs.iter().any(|(net, len)| ip_in_net(ip, *net, *len)) ^ *rev)
}

fn parse_cidr(s: &str) -> Option<(std::net::IpAddr, u8)> {
    let (ip, len) = s.split_once('/')?;
    let ip: std::net::IpAddr = ip.parse().ok()?;
    let len: u8 = len.parse().ok()?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    if len > max {
        return None;
    }
    Some((ip, len))
}

fn ip_in_net(ip: std::net::IpAddr, net: std::net::IpAddr, len: u8) -> bool {
    match (ip, net) {
        (std::net::IpAddr::V4(a), std::net::IpAddr::V4(b)) => {
            let mask = if len == 0 {
                0
            } else {
                u32::MAX << (32 - len as u32)
            };
            (u32::from(a) & mask) == (u32::from(b) & mask)
        }
        (std::net::IpAddr::V6(a), std::net::IpAddr::V6(b)) => {
            let mask = if len == 0 {
                0
            } else {
                u128::MAX << (128 - len as u32)
            };
            (u128::from(a) & mask) == (u128::from(b) & mask)
        }
        _ => false,
    }
}

fn parse_ports(s: &str) -> Vec<(u16, u16)> {
    s.split(',')
        .filter_map(|part| {
            let p = part.trim();
            if let Some((lo, hi)) = p.split_once('-') {
                Some((lo.trim().parse().ok()?, hi.trim().parse().ok()?))
            } else {
                let v: u16 = p.parse().ok()?;
                Some((v, v))
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `fallbackTag` 是官方 `Balancer.fallbackTag`：空字符串视作未配置（官方按 `!= ""` 判断）。
    #[test]
    fn leastload_settings_defaults_and_overrides() {
        // 未配置：官方默认 costs=[1, 0.5, 1]、expected=0（按 1 处理）、不设上限。
        let d = LeastLoadSettings::from_value(None);
        let _ = d.costs.clone();
        assert_eq!(d, LeastLoadSettings::default());
        assert_eq!(d.costs, vec![1.0, 0.5, 1.0]);
        assert_eq!((d.expected, d.max_rtt, d.tolerance), (0, 0, 0.0));
        assert_eq!(d.cost(0), 1.0);
        assert_eq!(d.cost(1), 0.5);
        // 越界按 1.0。
        assert_eq!(d.cost(9), 1.0);

        // 逐字段覆盖；数字按字符串写也接受（官方 yaml 里常见）。
        let v = serde_json::json!({
            "costs": [2, 0.25],
            "baselines": ["500ms", "1s"],
            "expected": 3,
            "maxRTT": "800ms",
            "tolerance": "0.2"
        });
        let s = LeastLoadSettings::from_value(Some(&v));
        assert_eq!(s.costs, vec![2.0, 0.25]);
        assert_eq!(s.baselines, vec![0.5, 1.0]);
        assert_eq!((s.expected, s.max_rtt), (3, 800));
        // `baselines` 是 duration 字符串，按纳秒存。
        assert_eq!(s.baselines, vec![500_000_000.0, 1_000_000_000.0]);
        assert!((s.tolerance - 0.2).abs() < 1e-9);
        // costs 越界段仍回 1.0。
        assert_eq!(s.cost(2), 1.0);
        // 空 costs 数组不覆盖默认。
        let e = LeastLoadSettings::from_value(Some(&serde_json::json!({"costs": []})));
        assert_eq!(e.costs, vec![1.0, 0.5, 1.0]);
    }

    #[test]
    fn balancer_fallback_tag_parsed_and_empty_ignored() {
        let r = Router {
            rules: vec![],
            default: "direct".into(),
            balancers: vec![
                (
                    "b1".into(),
                    vec!["p1".into(), "p2".into()],
                    "leastPing".into(),
                    Some("direct".into()),
                    LeastLoadSettings::default(),
                ),
                (
                    "b2".into(),
                    vec!["p1".into()],
                    "random".into(),
                    None,
                    LeastLoadSettings::default(),
                ),
            ],
            rr_seq: Default::default(),
            outbound_tags: vec!["direct".into()],
            picker: std::sync::Mutex::new(std::sync::Weak::<CtxPickerStub>::new()),
            script: None,
        };
        assert_eq!(r.balancer_fallback("b1"), Some("direct".to_string()));
        assert_eq!(r.balancer_fallback("b2"), None);
        assert_eq!(r.balancer_fallback("nope"), None);
        // 候选仍然按 selector 顺序返回。
        assert_eq!(
            r.balancer_candidates("b1"),
            (
                vec!["p1".to_string(), "p2".to_string()],
                "leastPing".to_string()
            )
        );
    }

    /// 26.12.22 的 `ProcessNameMatcher`：四类元素各归各桶，`self/` 单独标记。
    #[test]
    fn process_matcher_classifies_like_official() {
        let m = ProcessMatcher::new(&[
            "self/".into(),
            "xray/".into(),
            "/usr/bin/".into(),
            "/usr/bin/curl".into(),
            "curl.exe".into(),
            "bash".into(),
            "extra\\tools\\curl".into(),
        ]);
        assert!(m.match_self);
        // 进程名去掉 `.exe` 后缀；文件夹/绝对路径不受影响。
        assert_eq!(m.names, vec!["curl".to_string(), "bash".to_string()]);
        assert!(m.folders.contains(&"/usr/bin/".to_string()));
        assert!(m.abs_paths.contains(&"/usr/bin/curl".to_string()));
        // `xray/` 换成自身可执行文件路径（官方 `os.Executable()`）。
        let exe = std::env::current_exe()
            .unwrap()
            .to_string_lossy()
            .to_string();
        assert!(m.abs_paths.contains(&exe), "xray/ 应展开成 {exe}");
        // 反斜杠按官方 `filepath.ToSlash` 归一，归一后含 `/` 就进绝对路径桶。
        assert!(m.abs_paths.contains(&"extra/tools/curl".to_string()));
    }

    /// `localOS` 比较的是 `runtime.GOOS`：本机（linux）命中，写别的系统永不命中，
    /// 但规则仍被当作「有有效字段」（不报 no effective fields）。
    #[test]
    fn localos_matches_go_gos_only() {
        let cfg: Config = serde_json::from_str(
            r#"{
            "outbounds": [{"protocol":"freedom","tag":"out"}],
            "routing": {"rules":[
                {"localOS":["windows-only"],"outboundTag":"block"},
                {"localOS":["LINUX","Darwin"],"outboundTag":"out"}
            ]}
        }"#,
        )
        .unwrap();
        let r = Router::from_config(&cfg).unwrap();
        assert_eq!(
            r.route_with_rule("a.test", 443, "tcp", "in", &RouteMeta::default()),
            (Action::Proxy("out".into()), true, Some(String::new()))
        );
        let only_wrong = Router::from_config(
            &serde_json::from_str::<Config>(
                r#"{
            "outbounds": [{"protocol":"freedom","tag":"out"}],
            "routing": {"rules":[{"localOS":["windows-only"],"outboundTag":"block"}]}
        }"#,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            only_wrong.route_with_rule("a.test", 443, "tcp", "in", &RouteMeta::default()),
            (Action::Proxy("out".into()), false, None)
        );
    }

    /// `process` 走真实 `/proc` 查表：本进程起的本机连接应当被 `self/` 命中；
    /// 非本机源地址一律不命中（官方 `ErrNotLocal` 分支）。
    #[test]
    fn process_self_matches_own_connection() {
        let cfg: Config = serde_json::from_str(
            r#"{
            "outbounds": [{"protocol":"freedom","tag":"out"}],
            "routing": {"rules":[{"process":["self/"],"outboundTag":"block"}]}
        }"#,
        )
        .unwrap();
        let r = Router::from_config(&cfg).unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("监听失败");
        let addr = listener.local_addr().unwrap();
        let client = std::net::TcpStream::connect(addr).expect("连接失败");
        let local = client.local_addr().unwrap();
        let meta = RouteMeta {
            source: Some(local.ip()),
            source_port: local.port(),
            ..Default::default()
        };
        let (action, hit, _) = r.route_with_rule("a.test", 443, "tcp", "in", &meta);
        if !hit {
            // 沙箱里可能看不到 `/proc/<pid>/fd`，属环境限制而不是逻辑错误。
            eprintln!("跳过：当前环境查不到该 socket 的进程");
        } else {
            assert!(matches!(action, Action::Block), "应命中 self/ → block");
        }
        // 非本机源地址：官方 `FindProcess` 直接 ErrNotLocal，规则不命中。
        let remote = RouteMeta {
            source: Some("8.8.8.8".parse().unwrap()),
            source_port: 12345,
            ..Default::default()
        };
        assert!(
            !r.route_with_rule("a.test", 443, "tcp", "in", &remote).1,
            "外部源地址不应命中 process 规则"
        );
        drop(client);
    }

    /// 批次 440：`ruleTag` 解析与 `route_with_rule` 的第三个返回值。
    #[test]
    fn batch440_rule_tag_is_reported() {
        let cfg: Config = serde_json::from_str(
            r#"{
            "outbounds": [{"protocol":"freedom","tag":"out"},{"protocol":"freedom","tag":"alt"}],
            "routing": {"rules":[
                {"inboundTag":["in"],"outboundTag":"alt","ruleTag":"r2"},
                {"domain":["plain.example"],"outboundTag":"out"}
            ]}
        }"#,
        )
        .unwrap();
        let r = Router::from_config(&cfg).unwrap();
        assert_eq!(
            r.route_with_rule("x.test", 443, "tcp", "in", &RouteMeta::default()),
            (Action::Proxy("alt".into()), true, Some("r2".into()))
        );
        assert_eq!(
            r.route_with_rule("plain.example", 443, "tcp", "other", &RouteMeta::default()),
            (Action::Proxy("out".into()), true, Some(String::new()))
        );
        assert_eq!(
            r.route_with_rule("miss.example", 443, "tcp", "other", &RouteMeta::default()),
            (Action::Proxy("out".into()), false, None)
        );
    }

    #[test]
    fn port_only_and_balancer_rules() {
        let cfg: Config = serde_json::from_str(r#"{
            "inbounds": [{"protocol":"socks","port":1080,"tag":"socks-in"}],
            "outbounds": [{"protocol":"vless","tag":"proxy-a"},{"protocol":"vless","tag":"proxy-b"}],
            "routing": {"balancers":[{"tag":"lb","selector":["proxy-a","proxy-b"],"strategy":{"type":"random"}}],
                        "rules":[{"port":"443","balancerTag":"lb"},{"port":"80","outboundTag":"block"}]}
        }"#).unwrap();
        let r = Router::from_config(&cfg).unwrap();
        assert_eq!(
            r.route("anything.test", 443, "tcp", "socks-in"),
            Action::Balancer("lb".into())
        );
        assert_eq!(
            r.route("anything.test", 80, "tcp", "socks-in"),
            Action::Block
        );
        assert_eq!(r.balancer_candidates("lb").1, "random");
    }

    /// v2rayN 生成的配置：首出站是 freedom 的 `proxy`（测试/直连场景），规则里只有 block。
    /// Xray 未命中规则时落到第一个出站，所以这里必须是 Proxy("proxy")，不能猜 `proxy0`/`direct`。
    #[test]
    fn unmatched_falls_to_first_outbound_regardless_of_protocol() {
        let cfg: Config = serde_json::from_str(r#"{
            "outbounds": [{"protocol":"freedom","tag":"proxy"},{"protocol":"freedom","tag":"direct"},{"protocol":"blackhole","tag":"block"}],
            "routing": {"rules":[{"outboundTag":"block","domain":["domain:ads.example"]}]}
        }"#).unwrap();
        let r = Router::from_config(&cfg).unwrap();
        assert_eq!(r.default, "proxy");
        assert_eq!(
            r.route("normal.example", 443, "tcp", "socks"),
            Action::Proxy("proxy".into())
        );
        assert_eq!(r.route("ads.example", 443, "tcp", "socks"), Action::Block);
    }

    /// 批次 286：`source`/`user`/`protocol` 三个字段的运行期匹配（官方
    /// `IPMatcher(Source)`、`UserMatcher`、`ProtocolMatcher` 的 `HasPrefix`）。
    #[test]
    fn source_user_protocol_matching() {
        let cfg: Config = serde_json::from_str(r#"{
            "outbounds": [{"protocol":"freedom","tag":"direct"},{"protocol":"blackhole","tag":"block"},{"protocol":"vless","tag":"proxy"}],
            "routing": {"rules":[
                {"source":["10.0.0.0/8"],"user":["a@x","regexp:^svc-"],"protocol":"tls","outboundTag":"proxy"},
                {"source":["10.0.0.0/8"],"outboundTag":"direct"},
                {"protocol":"http","outboundTag":"block"}
            ]}
        }"#).unwrap();
        let r = Router::from_config(&cfg).unwrap();
        let src: std::net::IpAddr = "10.1.2.3".parse().unwrap();
        let meta = RouteMeta {
            source: Some(src),
            user: Some("a@x".into()),
            protocol: Some("tls".into()),
            ..Default::default()
        };
        assert_eq!(
            r.route_with("a.example", 443, "tcp", "in", &meta),
            Action::Proxy("proxy".into())
        );
        // user 不匹配 → 落到第二条（只有 source）
        let meta2 = RouteMeta {
            source: Some(src),
            user: Some("b@x".into()),
            protocol: Some("http".into()),
            ..Default::default()
        };
        assert_eq!(
            r.route_with("a.example", 443, "tcp", "in", &meta2),
            Action::Direct
        );
        // regexp: 前缀用户
        let meta3 = RouteMeta {
            source: Some(src),
            user: Some("svc-1".into()),
            protocol: Some("tls".into()),
            ..Default::default()
        };
        assert_eq!(
            r.route_with("a.example", 443, "tcp", "in", &meta3),
            Action::Proxy("proxy".into())
        );
        // 源地址不在 CIDR → 两条都跳过，命中 protocol http 规则
        let meta4 = RouteMeta {
            source: Some("192.168.1.5".parse().unwrap()),
            user: None,
            protocol: Some("http".into()),
            ..Default::default()
        };
        assert_eq!(
            r.route_with("a.example", 80, "tcp", "in", &meta4),
            Action::Block
        );
        // protocol 前缀匹配（官方 HasPrefix）
        let meta5 = RouteMeta {
            source: None,
            user: None,
            protocol: Some("http/1.1".into()),
            ..Default::default()
        };
        assert_eq!(
            r.route_with("a.example", 80, "tcp", "in", &meta5),
            Action::Block
        );
        // 没有嗅探结果时 protocol 规则不命中，按默认回落到第一个出站
        let meta6 = RouteMeta::default();
        assert_eq!(
            r.route_with("a.example", 80, "tcp", "in", &meta6),
            Action::Proxy("direct".into())
        );
    }

    #[test]
    fn domain_and_ip_matching() {
        assert!(domain_match("domain:example.com", "a.example.com"));
        assert!(domain_match("example.com", "example.com"));
        assert!(!domain_match("domain:example.com", "badexample.com"));
        assert!(domain_match("full:a.example.com", "a.example.com"));
        assert!(domain_match("keyword:tracker", "x.tracker.io"));
        assert!(domain_match("regexp:^ads\\.", "ads.example"));
        assert!(ip_in_net(
            "10.1.2.3".parse().unwrap(),
            "10.1.0.0".parse().unwrap(),
            16
        ));
        assert!(!ip_in_net(
            "10.2.2.3".parse().unwrap(),
            "10.1.0.0".parse().unwrap(),
            16
        ));
        assert_eq!(
            parse_ports("80,443,1000-2000"),
            vec![(80, 80), (443, 443), (1000, 2000)]
        );
    }

    #[test]
    fn regexp_stays_case_sensitive_while_domain_folds_case() {
        // Xray 只把输入转小写，不改正则本身，因此大写模式
        // 在输入被折叠后无法命中。
        assert!(!DomainPattern::parse("regexp:^Ads\\.").matches("ads.example"));
        assert!(DomainPattern::parse("regexp:^ads\\.").matches("ads.example"));
        assert!(DomainPattern::parse("full:Ads.Example").matches("ads.example"));
        // 无效正则按 Xray 的做法跳过，永不匹配。
        assert!(!domain_match("regexp:[", "ads.example"));
        assert!(matches!(
            DomainPattern::parse("regexp:["),
            DomainPattern::Invalid
        ));
    }

    #[test]
    fn geoip_ip_rules_match_union_and_reverse() {
        std::env::set_var("XRAY_LOCATION_ASSET", "testenv/bin");
        let rules = parse_ip_rules(&["geoip:private".to_string()]);
        assert_eq!(rules.len(), 1);
        assert!(ip_rules_match(&rules, "127.0.0.1".parse().unwrap()));
        assert!(!ip_rules_match(&rules, "8.8.8.8".parse().unwrap()));

        // 反向规则是「整条并集取反」：环回在 private 里，所以 !geoip:private 不命中。
        let rules = parse_ip_rules(&["!geoip:private".to_string()]);
        assert!(!ip_rules_match(&rules, "127.0.0.1".parse().unwrap()));
        assert!(ip_rules_match(&rules, "8.8.8.8".parse().unwrap()));

        // 多条规则按 OR 叠加。
        let rules = parse_ip_rules(&["10.0.0.0/8".to_string(), "geoip:private".to_string()]);
        assert!(ip_rules_match(&rules, "127.0.0.1".parse().unwrap()));
        assert!(ip_rules_match(&rules, "10.1.2.3".parse().unwrap()));
        assert!(!ip_rules_match(&rules, "1.1.1.1".parse().unwrap()));

        let rules = parse_ip_rules(&["ext:geoip.dat:private".to_string()]);
        assert!(ip_rules_match(&rules, "192.168.1.1".parse().unwrap()));
    }

    #[test]
    fn local_ip_and_local_port_conditions() {
        std::env::set_var("XRAY_LOCATION_ASSET", "testenv/bin");
        let cfg: Config = serde_json::from_str(
            r#"{
            "inbounds": [{"protocol":"socks","port":1080,"tag":"socks-in"}],
            "outbounds": [{"protocol":"freedom","tag":"direct"}],
            "routing": {"rules": [
                {"localIP":["geoip:private"],"localPort":1080,"outboundTag":"block"},
                {"localIP":["10.0.0.0/8"],"outboundTag":"block"}
            ]}
        }"#,
        )
        .unwrap();
        let r = Router::from_config(&cfg).unwrap();
        let hit = RouteMeta {
            local_ip: Some("127.0.0.1".parse().unwrap()),
            local_port: 1080,
            ..Default::default()
        };
        let wrong_port = RouteMeta {
            local_port: 2080,
            ..hit.clone()
        };
        let wrong_ip = RouteMeta {
            local_ip: Some("1.1.1.1".parse().unwrap()),
            local_port: 1080,
            ..Default::default()
        };
        let unknown = RouteMeta::default();
        assert!(matches!(
            r.route_with("a.test", 443, "tcp", "socks-in", &hit),
            Action::Block
        ));
        // 两条规则都不命中时落默认出站。
        assert!(matches!(
            r.route_with("a.test", 443, "tcp", "socks-in", &wrong_port),
            Action::Proxy(_)
        ));
        assert!(matches!(
            r.route_with("a.test", 443, "tcp", "socks-in", &wrong_ip),
            Action::Proxy(_)
        ));
        // 拿不到本地地址时 `localIP` 一律不命中（官方 `GetLocalIPs()` 返回 nil）。
        assert!(matches!(
            r.route_with("a.test", 443, "tcp", "socks-in", &unknown),
            Action::Proxy(_)
        ));
    }

    #[test]
    fn attrs_condition_requires_every_key() {
        // 批次 352：官方 `AttributeMatcher` —— 键小写、值按正则**部分**匹配，
        // 且配置里每个键都必须存在；上下文没有属性时整条规则不命中。
        std::env::set_var("XRAY_LOCATION_ASSET", "testenv/bin");
        let cfg: Config = serde_json::from_str(
            r#"{
            "inbounds": [{"protocol":"socks","port":1080,"tag":"socks-in"}],
            "outbounds": [{"protocol":"freedom","tag":"direct"}],
            "routing": {"rules": [
                {"attrs":{":path":"^/blocked$","User-Agent":"curl"},"outboundTag":"block"}
            ]}
        }"#,
        )
        .unwrap();
        let r = Router::from_config(&cfg).unwrap();
        let mk = |pairs: &[(&str, &str)]| RouteMeta {
            attrs: Some(
                pairs
                    .iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect(),
            ),
            ..Default::default()
        };
        let hit = mk(&[(":path", "/blocked"), ("user-agent", "curl/8.5.0")]);
        assert!(matches!(
            r.route_with("a.test", 80, "tcp", "socks-in", &hit),
            Action::Block
        ));
        // 正则只要求部分命中，且值区分大小写（`curl` 匹配不到 `Curl`）。
        let bad_case = mk(&[(":path", "/blocked"), ("user-agent", "Curl/8.5.0")]);
        assert!(matches!(
            r.route_with("a.test", 80, "tcp", "socks-in", &bad_case),
            Action::Proxy(_)
        ));
        // 配置里的键全都要在，缺一个就整条不命中。
        let missing_key = mk(&[(":path", "/blocked")]);
        assert!(matches!(
            r.route_with("a.test", 80, "tcp", "socks-in", &missing_key),
            Action::Proxy(_)
        ));
        // 路径锚定 `$`，`/blocked/x` 不该命中。
        let deeper = mk(&[(":path", "/blocked/x"), ("user-agent", "curl")]);
        assert!(matches!(
            r.route_with("a.test", 80, "tcp", "socks-in", &deeper),
            Action::Proxy(_)
        ));
        // 完全没有属性（官方 `GetAttributes() == nil`）时一律不命中。
        let none = RouteMeta::default();
        assert!(matches!(
            r.route_with("a.test", 80, "tcp", "socks-in", &none),
            Action::Proxy(_)
        ));
        // 属性键大小写不敏感（官方在匹配前把键 `ToLower`）。
        let upper = mk(&[(":PATH", "/blocked"), ("USER-AGENT", "curl")]);
        assert!(matches!(
            r.route_with("a.test", 80, "tcp", "socks-in", &upper),
            Action::Block
        ));
    }

    #[test]
    fn local_ip_plain_address_does_not_match_other_hosts() {
        // 批次 350：trojan / vless / vmess 入站回填本地地址后，`localIP` 里的裸地址
        // （不带前缀，按 /32 解析）只能命中该地址本身，不能因为「有这条规则」就命中。
        std::env::set_var("XRAY_LOCATION_ASSET", "testenv/bin");
        let cfg: Config = serde_json::from_str(
            r#"{
            "inbounds": [{"protocol":"trojan","port":443,"tag":"in"}],
            "outbounds": [{"protocol":"freedom","tag":"direct"}],
            "routing": {"rules": [{"localIP":["203.0.113.9"],"outboundTag":"block"}]}
        }"#,
        )
        .unwrap();
        let r = Router::from_config(&cfg).unwrap();
        let mine = RouteMeta {
            local_ip: Some("203.0.113.9".parse().unwrap()),
            ..Default::default()
        };
        let loopback = RouteMeta {
            local_ip: Some("127.0.0.1".parse().unwrap()),
            ..Default::default()
        };
        assert!(matches!(
            r.route_with("a.test", 443, "tcp", "in", &mine),
            Action::Block
        ));
        assert!(matches!(
            r.route_with("a.test", 443, "tcp", "in", &loopback),
            Action::Proxy(_)
        ));
    }

    #[test]
    fn routing_domain_default_substr_and_geosite_expansion() {
        std::env::set_var("XRAY_LOCATION_ASSET", "testenv/bin");
        // 官方 `ParseDomainRules(..., Domain_Substr)`：无前缀规则按子串匹配。
        assert!(DomainPattern::parse_routing("ample.co").matches("example.com"));
        assert!(!DomainPattern::parse_routing("ample.co").matches("other.net"));
        assert!(DomainPattern::parse_routing("domain:example.com").matches("a.example.com"));

        // `geosite:` 在构建路由时展开成 dat 里的条目（Substr/Domain/Regexp 混合）。
        let pats = expand_domain_rule("geosite:PRIVATE");
        assert!(!pats.is_empty());
        assert!(pats.iter().any(|p| p.matches("localhost")));
        assert!(pats.iter().any(|p| p.matches("abc"))); // dat 里的 `^[a-z]...$` 正则
        assert!(!pats.iter().any(|p| p.matches("abcdefgh.com")));

        let pats = expand_domain_rule("ext:geoip.dat:ZZ");
        assert!(pats.is_empty()); // 不存在的 code 在 Build 期已被拒，运行期不展开
    }

    /// 500 条正则规则、500 次不命中的查询：Xray 在加载时
    /// 一次性编译整个规则集。若每次匹配都编译，就是 25 万次 `regex::Regex::new`，
    /// 即便 debug 构建也要几秒；预编译后则只有
    /// 1 千次构造 + 25 万次廉价的 `is_match`。
    #[test]
    fn regexp_rules_are_not_recompiled_per_match() {
        const N: usize = 500;
        let domains: Vec<DomainPattern> = (0..N)
            .map(|i| DomainPattern::parse(&format!("regexp:^site{i}\\.example\\.com$")))
            .collect();
        let r = Router {
            rules: vec![Rule {
                domains,
                nets: vec![],
                ports: vec![],
                network: Vec::new(),
                inbound_tags: vec![],
                sources: vec![],
                local_ips: vec![],
                local_ports: vec![],
                users: vec![],
                user_res: vec![],
                protocols: vec![],
                process: None,
                local_os_ok: false,
                local_os_set: false,
                attrs: vec![],
                outbound: "block".into(),
                rule_tag: String::new(),
                webhook: None,
            }],
            default: "direct".into(),
            balancers: vec![],
            rr_seq: Default::default(),
            outbound_tags: vec!["direct".into()],
            picker: std::sync::Mutex::new(std::sync::Weak::<CtxPickerStub>::new()),
            script: None,
        };
        let started = std::time::Instant::now();
        for i in 0..N {
            // 这些都不命中，因此每次查询都要走完 500 条规则。
            let a = r.route(&format!("miss{i}.example.com"), 443, "tcp", "socks-in");
            assert_eq!(
                a,
                Action::Proxy("direct".into()),
                "miss{i} must fall through"
            );
        }
        let elapsed = started.elapsed();
        eprintln!("route bench: {} rules x {} lookups in {:?}", N, N, elapsed);
        assert!(
            elapsed < std::time::Duration::from_secs(3),
            "500x500 matches took {elapsed:?}; regexps are being recompiled per match"
        );
    }

    #[test]
    fn cut_bangs_toggles_reverse_prefix() {
        assert_eq!(cut_bangs("10.0.0.0/8"), ("10.0.0.0/8", false));
        assert_eq!(cut_bangs("!10.0.0.0/8"), ("10.0.0.0/8", true));
        // 多个 ! 逐次异或：两个回到正向，三个回到反向。
        assert_eq!(cut_bangs("!!10.0.0.0/8"), ("10.0.0.0/8", false));
        assert_eq!(cut_bangs("!!!10.0.0.0/8"), ("10.0.0.0/8", true));
        assert_eq!(cut_bangs(""), ("", false));
        assert_eq!(cut_bangs("!"), ("", true));
    }

    #[test]
    fn parse_cidr_v4_v6_and_reject_invalid() {
        assert_eq!(
            parse_cidr("10.1.2.3/16"),
            Some(("10.1.2.3".parse::<std::net::IpAddr>().unwrap(), 16))
        );
        assert_eq!(
            parse_cidr("0.0.0.0/0"),
            Some(("0.0.0.0".parse::<std::net::IpAddr>().unwrap(), 0))
        );
        assert_eq!(
            parse_cidr("192.168.1.1/32"),
            Some(("192.168.1.1".parse::<std::net::IpAddr>().unwrap(), 32))
        );
        assert_eq!(
            parse_cidr("2001:db8::1/64"),
            Some(("2001:db8::1".parse::<std::net::IpAddr>().unwrap(), 64))
        );
        assert_eq!(
            parse_cidr("::/0"),
            Some(("::".parse::<std::net::IpAddr>().unwrap(), 0))
        );
        assert_eq!(
            parse_cidr("::1/128"),
            Some(("::1".parse::<std::net::IpAddr>().unwrap(), 128))
        );
        // 超长前缀拒绝。
        assert_eq!(parse_cidr("10.0.0.0/33"), None);
        assert_eq!(parse_cidr("2001:db8::/129"), None);
        // 非法 IP / 非法长度 / 缺斜杠 / 空长度。
        assert_eq!(parse_cidr("not-an-ip/24"), None);
        assert_eq!(parse_cidr("10.0.0.0/xx"), None);
        assert_eq!(parse_cidr("10.0.0.0"), None);
        assert_eq!(parse_cidr("10.0.0.0/"), None);
    }

    #[test]
    fn ip_in_net_v4_v6_prefix_and_family_mismatch() {
        // v4 /0 全命中，/32 精确匹配。
        assert!(ip_in_net(
            "1.2.3.4".parse().unwrap(),
            "0.0.0.0".parse().unwrap(),
            0
        ));
        assert!(ip_in_net(
            "10.0.0.1".parse().unwrap(),
            "10.0.0.1".parse().unwrap(),
            32
        ));
        assert!(!ip_in_net(
            "10.0.0.2".parse().unwrap(),
            "10.0.0.1".parse().unwrap(),
            32
        ));
        // 主机位被掩码忽略：10.1.2.3 与网络 10.1.0.0/16 同网。
        assert!(ip_in_net(
            "10.1.2.3".parse().unwrap(),
            "10.1.0.0".parse().unwrap(),
            16
        ));
        assert!(!ip_in_net(
            "10.2.2.3".parse().unwrap(),
            "10.1.0.0".parse().unwrap(),
            16
        ));
        // v6 /64、/128、/0。
        assert!(ip_in_net(
            "2001:db8::1".parse().unwrap(),
            "2001:db8::".parse().unwrap(),
            64
        ));
        assert!(!ip_in_net(
            "2001:db9::1".parse().unwrap(),
            "2001:db8::".parse().unwrap(),
            64
        ));
        assert!(ip_in_net(
            "::1".parse().unwrap(),
            "::1".parse().unwrap(),
            128
        ));
        assert!(!ip_in_net(
            "::2".parse().unwrap(),
            "::1".parse().unwrap(),
            128
        ));
        assert!(ip_in_net(
            "ffff::1".parse().unwrap(),
            "::".parse().unwrap(),
            0
        ));
        // v4/v6 族不匹配一律 false。
        assert!(!ip_in_net(
            "10.0.0.1".parse().unwrap(),
            "::1".parse().unwrap(),
            0
        ));
        assert!(!ip_in_net(
            "::1".parse().unwrap(),
            "10.0.0.1".parse().unwrap(),
            0
        ));
    }

    #[test]
    fn parse_ports_trims_filters_and_keeps_ranges() {
        assert_eq!(
            parse_ports(" 80 , 443 , 1000-2000 "),
            vec![(80, 80), (443, 443), (1000, 2000)]
        );
        // 非法项被过滤：非数字、范围右端非法、超 u16。
        assert_eq!(
            parse_ports("abc,80,80-xx,99999,443"),
            vec![(80, 80), (443, 443)]
        );
        // 空串 / 连续逗号 / 纯空白 → 空。
        assert!(parse_ports("").is_empty());
        assert!(parse_ports(",, ,").is_empty());
        // 边界端口。
        assert_eq!(parse_ports("0,65535"), vec![(0, 0), (65535, 65535)]);
        // 范围两端各自 trim。
        assert_eq!(parse_ports(" 100 - 200 "), vec![(100, 200)]);
    }

    #[test]
    fn parse_ip_rules_plain_cidr_ip_bang_and_invalid_skipped() {
        // 裸 CIDR 与裸 IP（v4/v6），裸 IP 按 /32、/128 处理。
        let rules = parse_ip_rules(&[
            "10.0.0.0/8".to_string(),
            "192.168.1.1".to_string(),
            "2001:db8::1".to_string(),
        ]);
        assert_eq!(rules.len(), 3);
        let v4net: std::net::IpAddr = "10.0.0.0".parse().unwrap();
        let v4host: std::net::IpAddr = "192.168.1.1".parse().unwrap();
        let v6host: std::net::IpAddr = "2001:db8::1".parse().unwrap();
        assert_eq!(rules[0], (vec![(v4net, 8)], false));
        assert_eq!(rules[1], (vec![(v4host, 32)], false));
        assert_eq!(rules[2], (vec![(v6host, 128)], false));

        // ! 翻转整条规则的 reverse 标志，反向匹配取反。
        let rules = parse_ip_rules(&["!10.0.0.0/8".to_string()]);
        assert_eq!(rules.len(), 1);
        assert!(rules[0].1);
        assert!(!ip_rules_match(&rules, "10.1.2.3".parse().unwrap()));
        assert!(ip_rules_match(&rules, "8.8.8.8".parse().unwrap()));

        // 非法 CIDR/IP 与空串被静默跳过，不产出规则。
        let rules = parse_ip_rules(&[
            "not-an-ip".to_string(),
            "10.0.0.0/33".to_string(),
            "".to_string(),
        ]);
        assert!(rules.is_empty());

        // ext: 缺少 file:code 分隔时跳过，不 panic。
        let rules = parse_ip_rules(&["ext:geoip.dat".to_string()]);
        assert!(rules.is_empty());
    }
}

#[cfg(test)]
mod route_site_pattern_gap_tests {
    use super::*;

    #[test]
    fn site_pattern_substr_domain_full_mapping_and_lowercase() {
        // SUBSTR → Keyword 子串匹配，无边界要求，且值被小写归一。
        let sub = site_pattern(crate::geosite::SUBSTR, "Example.COM").unwrap();
        assert!(sub.matches("xexample.comy"));
        assert!(sub.matches("sub.example.com"));

        // DOMAIN → 后缀匹配：自身与子域命中，拼接域不命中。
        let dom = site_pattern(crate::geosite::DOMAIN, "Example.COM").unwrap();
        assert!(dom.matches("example.com"));
        assert!(dom.matches("www.example.com"));
        assert!(!dom.matches("xexample.comy"));
        assert!(!dom.matches("example.org"));

        // FULL → 精确匹配。
        let full = site_pattern(crate::geosite::FULL, "Example.COM").unwrap();
        assert!(full.matches("example.com"));
        assert!(!full.matches("www.example.com"));
    }

    #[test]
    fn site_pattern_regex_valid_and_invalid() {
        let re = site_pattern(crate::geosite::REGEX, r"^api\.example\.com$").unwrap();
        assert!(re.matches("api.example.com"));
        assert!(!re.matches("www.example.com"));

        // 非法正则编译失败 → None，不 panic。
        assert!(site_pattern(crate::geosite::REGEX, "[").is_none());
    }

    #[test]
    fn site_pattern_unknown_kind_returns_none() {
        assert!(site_pattern(999, "example.com").is_none());
    }
}

#[cfg(test)]
mod route_balancer_override_gap_tests {
    use super::*;

    #[test]
    fn balancer_override_set_get_clear_and_isolated() {
        let tag = "__gap_test_balancer_override__";
        let other = "__gap_test_balancer_override_other__";
        // 起始先清，避免同进程遗留。
        set_balancer_override(tag, "");
        set_balancer_override(other, "");
        assert_eq!(balancer_override(tag), None);

        set_balancer_override(tag, "outbound-a");
        assert_eq!(balancer_override(tag), Some("outbound-a".to_string()));

        // 不同 tag 互不影响。
        set_balancer_override(other, "outbound-b");
        assert_eq!(balancer_override(tag), Some("outbound-a".to_string()));
        assert_eq!(balancer_override(other), Some("outbound-b".to_string()));

        // 空串即清除该 tag，不影响其它 tag。
        set_balancer_override(tag, "");
        assert_eq!(balancer_override(tag), None);
        assert_eq!(balancer_override(other), Some("outbound-b".to_string()));

        // 收尾清理，避免全局状态残留影响全量测试。
        set_balancer_override(other, "");
        assert_eq!(balancer_override(other), None);
    }

    #[test]
    fn picker_stub_reports_missing_balancer() {
        let err = CtxPickerStub.pick("missing-tag").unwrap_err();
        assert_eq!(err, "balancer missing-tag not found");
    }
}
