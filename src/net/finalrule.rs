//! `freedom` 末段规则：`settings.finalRules` 列表，加上
//! `proxy/freedom` 依据入站 tag 推导出的内置默认规则。
//!
//! 匹配顺序与语义遵循 `proxy/freedom/freedom.go`：显式规则
//! 优先，之后由 `getDefaultFinalRule(inbound)` 决定 —— `vless-reverse` 封禁
//! 一切，协议同名 tag（`vless`/`vmess`/`trojan`/`hysteria`/
//! `wireguard`/`masque` 以及 `shadowsocks*`）封禁私网 / 保留地址，
//! 其它 tag 干脆没有默认规则。

use crate::config::{FinalRule, PortSpec};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::OnceLock;
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Allow,
    Block,
}

/// 官方 `firewall[].logLevel` 落成的日志级别（`none` 表示不打）；
/// 缺省是 `info`（官方 `buildRule` 里 `""`/`info` 都映射到 `Severity_Info`）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum RuleLog {
    #[default]
    Info,
    Debug,
    Warning,
    Error,
    Silent,
}

impl RuleLog {
    pub fn parse(v: Option<&str>) -> Self {
        match v.unwrap_or_default().to_ascii_lowercase().as_str() {
            "debug" => RuleLog::Debug,
            "warning" => RuleLog::Warning,
            "error" => RuleLog::Error,
            "none" => RuleLog::Silent,
            _ => RuleLog::Info,
        }
    }

    fn level(self) -> Option<crate::LogLevel> {
        Some(match self {
            RuleLog::Info => crate::LogLevel::Info,
            RuleLog::Debug => crate::LogLevel::Debug,
            RuleLog::Warning => crate::LogLevel::Warning,
            RuleLog::Error => crate::LogLevel::Error,
            RuleLog::Silent => return None,
        })
    }
}

#[derive(Clone, Debug)]
pub struct Decision {
    pub action: Action,
    /// `blockDelay` 解析出的区间（官方 `[min,max]` 每次随机取）；实际延迟看 `delay_min/delay_max`。
    pub delay_min: u64,
    pub delay_max: u64,
    /// 26.12.22 `firewall[].reply` 编译出的字节：命中 block 后先回给客户端。
    pub reply: Vec<u8>,
    /// 该规则要求的日志级别（`logLevel`）。
    pub log: RuleLog,
}

/// 命中 block 时需要做的两件事：先写 `reply`（可能为空），再黑洞 `delay` 时长。
#[derive(Clone, Debug)]
pub struct Gate {
    pub delay: Duration,
    pub reply: Vec<u8>,
    /// 日志里的目标形态（`tcp:example.com:80`），到点关闭时复用。
    pub dest: String,
    /// 该规则要求的日志级别。
    pub log: RuleLog,
}

/// 进程级服务端策略：配置里的 freedom `finalRules`，加上
/// 内置的「代理类入站不得访问私网」兜底。
struct Policy {
    rules: RuleSet,
    /// 配置里存在协议名（`vless`/`vmess`/`trojan`/`shadowsocks*` 等）tag 的入站时，
    /// 与官方 `getDefaultFinalRule` 一样对私有/保留地址兜底阻断。
    block_private: bool,
}

/// 官方 `getDefaultFinalRule(inbound)`：默认规则完全取决于入站 tag。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DefaultRule {
    None,
    BlockPrivate,
    BlockAll,
}

pub fn default_rule_for_tag(tag: &str) -> DefaultRule {
    match tag {
        "vless-reverse" => DefaultRule::BlockAll,
        "vless" | "vmess" | "trojan" | "hysteria" | "wireguard" | "masque" => {
            DefaultRule::BlockPrivate
        }
        t if t.starts_with("shadowsocks") => DefaultRule::BlockPrivate,
        _ => DefaultRule::None,
    }
}

static POLICY: OnceLock<Policy> = OnceLock::new();

/// 启动时安装一次服务端策略（每进程一份配置）。
pub fn install(rules: RuleSet, block_private: bool) {
    let _ = POLICY.set(Policy {
        rules,
        block_private,
    });
}

/// `Some(delay)` 表示服务端必须把该目标黑洞 `delay` 时长
/// 后再关闭。vless/vmess/trojan 的中继路径直接拨号，会用到它。
pub fn server_gate(network: &str, port: u16, ip: IpAddr) -> Option<Duration> {
    server_gate_full(network, port, ip).map(|g| g.delay)
}

/// 同 [`server_gate`]，但同时给出该规则要回给客户端的 `reply`（官方
/// `freedom.blackhole` 先写 reply、睡 1 s，再丢读、到点中断）。
pub fn server_gate_full(network: &str, port: u16, ip: IpAddr) -> Option<Gate> {
    let policy = POLICY.get()?;
    if let Some(d) = policy.rules.decide(network, port, &[ip]) {
        return match d.action {
            Action::Allow => None,
            Action::Block => Some(Gate {
                delay: block_delay_and_log(network, ip, port, d.delay_min, d.delay_max, d.log),
                reply: d.reply,
                dest: dest_display(network, &ip.to_string(), port),
                log: d.log,
            }),
        };
    }
    if policy.block_private && default_blocked(ip) {
        // 官方 `defaultBlockPrivateRule` 的 `blockDuration()`：30–90s 随机。
        return Some(Gate {
            delay: block_delay_and_log(network, ip, port, 30, 90, RuleLog::Info),
            reply: Vec::new(),
            dest: dest_display(network, &ip.to_string(), port),
            log: RuleLog::Info,
        });
    }
    None
}

/// 官方 `proxy/freedom/freedom.go` 的 `http403response` 经 `http.Response.Write`
/// 序列化后的字节（实测抓包：状态行 → 按 key 排序的头 → `Content-Length: 0`）。
pub const HTTP_403_REPLY: &[u8] = b"HTTP/1.1 403 Forbidden\r\nCache-Control: max-age=3600, public\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

/// 编译 `firewall[].reply`：`none`/`""` 无内容，`http` 是固定 403，`custom` 是
/// base64 解出的原始字节（非 base64 已在 `validate` 阶段报错，这里只做容错）。
fn compile_reply(r: &FinalRule) -> Vec<u8> {
    let Some(rep) = r.reply.as_ref() else {
        return Vec::new();
    };
    match rep
        .kind
        .as_deref()
        .unwrap_or_default()
        .to_ascii_lowercase()
        .as_str()
    {
        "http" => HTTP_403_REPLY.to_vec(),
        "custom" => {
            use base64::Engine as _;
            base64::engine::general_purpose::STANDARD
                .decode(rep.custom_response_data.as_deref().unwrap_or_default())
                .unwrap_or_default()
        }
        _ => Vec::new(),
    }
}

/// 官方 `FinalRule.log(ctx, "target blocked by a finalrule: ", dest, ", blackholing connection for ", delay)`：
/// `[Warning] [<id>] proxy/freedom: target blocked by a finalrule: tcp:1.2.3.4:80, blackholing connection for 1m8s`。
fn log_blocked(network: &str, ip: IpAddr, port: u16, delay: Duration, log: RuleLog) {
    log_blocked_dest(&dest_display(network, &ip.to_string(), port), delay, log);
}

/// 官方 `freedom.blackhole` 在 `delay` 到点中断时补的那行
/// `closed blackholed connection to blocked target: <dest>`。
pub fn log_closed(dest: &str, log: RuleLog) {
    let Some(level) = log.level() else {
        return;
    };
    crate::log_line(
        level,
        &format!(
            "[{}] proxy/freedom: closed blackholed connection to blocked target: {dest}",
            crate::session::new_id()
        ),
    );
}

/// 官方日志里的目标形态：`tcp:1.2.3.4:80` / `tcp:[::1]:80` / `tcp:example.com:80`。
pub fn dest_display(network: &str, host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("{network}:[{host}]:{port}")
    } else {
        format!("{network}:{host}:{port}")
    }
}

fn log_blocked_dest(dest: &str, delay: Duration, log: RuleLog) {
    let Some(level) = log.level() else {
        return;
    };
    crate::log_line(
        level,
        &format!(
            "[{}] proxy/freedom: target blocked by a firewall rule: {dest}, blackholing connection for {}",
            crate::session::new_id(),
            go_duration(delay.as_secs())
        ),
    );
}

/// Go `time.Duration.String()` 的秒级子集：`45s` / `1m8s` / `1m30s` / `2m0s`。
pub fn go_duration(secs: u64) -> String {
    if secs < 60 {
        format!("{secs}s")
    } else {
        format!("{}m{}s", secs / 60, secs % 60)
    }
}

/// 命中 block 但还没解析出 IP（纯域名规则）时的版本：`dest` 用域名回显。
pub fn block_delay_and_log_host(
    network: &str,
    host: &str,
    port: u16,
    min: u64,
    max: u64,
    log: RuleLog,
) -> Duration {
    let delay = random_between(min, max);
    log_blocked_dest(&dest_display(network, host, port), delay, log);
    delay
}

/// 命中 block 时取随机延迟并落官方日志行，返回给调用方做黑洞。
pub fn block_delay_and_log(
    network: &str,
    ip: IpAddr,
    port: u16,
    min: u64,
    max: u64,
    log: RuleLog,
) -> Duration {
    let delay = random_between(min, max);
    log_blocked(network, ip, port, delay, log);
    delay
}

fn random_between(min: u64, max: u64) -> Duration {
    if max <= min {
        return Duration::from_secs(min);
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(0);
    Duration::from_secs(min + nanos % (max - min + 1))
}

#[derive(Clone, Debug, Default)]
pub struct RuleSet {
    rules: Vec<CompiledRule>,
}

#[derive(Clone, Debug)]
struct CompiledRule {
    action: Action,
    networks: Option<Vec<String>>,
    ports: Option<Vec<(u16, u16)>>,
    ips: Option<Vec<Cidr>>,
    delay_min: u64,
    delay_max: u64,
    /// `reply` 编译结果（`http` 是固定 403 响应，`custom` 是 base64 解出的字节）。
    reply: Vec<u8>,
    /// 规则自身的 `logLevel`。
    log: RuleLog,
    /// `ip` 写了但其中没有可编译的内容（比如全是 `geoip:*`）。
    never_matches: bool,
}

#[derive(Clone, Copy, Debug)]
struct Cidr {
    base: IpAddr,
    prefix: u8,
}

impl RuleSet {
    /// 由 `settings.finalRules` 构建；`geoip:*` 之类未知字段
    /// 会告警后忽略，这样合法的官方配置仍能加载。
    pub fn from_config(rules: &[FinalRule]) -> Self {
        let mut out = Vec::new();
        for (i, r) in rules.iter().enumerate() {
            let action = match r.action.as_deref().unwrap_or("allow") {
                "allow" => Action::Allow,
                "block" => Action::Block,
                other => {
                    eprintln!("rxray: finalRules[{i}]: unknown action {other:?}, ignored");
                    continue;
                }
            };
            let networks = r.network.as_ref().map(|n| {
                n.all()
                    .iter()
                    .map(|s| s.to_ascii_lowercase())
                    .collect::<Vec<_>>()
            });
            let ports = r.port.as_ref().and_then(|p| parse_ports(&p.text()));
            let mut never_matches = false;
            let ips = (!r.ip.is_empty()).then_some(&r.ip).and_then(|list| {
                let mut out = Vec::new();
                for item in list {
                    match parse_cidr(item) {
                        Some(c) => out.push(c),
                        None => {
                            eprintln!("rxray: finalRules[{i}]: unsupported ip {item:?}, ignored")
                        }
                    }
                }
                if out.is_empty() {
                    // 只有 geoip / 不支持的条目：该规则永不匹配，
                    // 但不能退化成「匹配所有 IP」。
                    never_matches = true;
                    None
                } else {
                    Some(out)
                }
            });
            // 官方 `FreedomFirewallConfig.Build` 里 `blockDelay` 是旧键，会先告警再
            // `c.Delay = c.BlockDelay` 覆盖新键，所以两者共存时旧键胜。
            let delay_text = r.block_delay.as_deref().map(str::to_string).or_else(|| {
                r.delay
                    .as_ref()
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
            });
            let (delay_min, delay_max) = parse_delay(delay_text.as_deref());
            let reply = compile_reply(r);
            let log = RuleLog::parse(r.log_level.as_deref());
            out.push(CompiledRule {
                action,
                networks,
                ports,
                ips,
                delay_min,
                delay_max,
                reply,
                log,
                never_matches,
            });
        }
        RuleSet { rules: out }
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// 第一条命中的规则；需要由兜底决定时返回 `None`。
    pub fn decide(&self, network: &str, port: u16, ips: &[IpAddr]) -> Option<Decision> {
        for rule in &self.rules {
            if rule.never_matches {
                continue;
            }
            if let Some(nets) = &rule.networks {
                if !nets.iter().any(|n| n == network) {
                    continue;
                }
            }
            if let Some(ranges) = &rule.ports {
                if !ranges.iter().any(|(lo, hi)| (*lo..=*hi).contains(&port)) {
                    continue;
                }
            }
            if let Some(cidrs) = &rule.ips {
                // 一个域名解析出多个 IP 时，只要有任意一个命中就封禁。
                if !ips.iter().any(|ip| cidrs.iter().any(|c| c.contains(*ip))) {
                    continue;
                }
            }
            return Some(Decision {
                action: rule.action,
                delay_min: rule.delay_min,
                delay_max: rule.delay_max,
                reply: rule.reply.clone(),
                log: rule.log,
            });
        }
        None
    }
}

/// 兜底策略：代理类入站不得访问私有或保留地址。
pub fn default_blocked(host_ip: IpAddr) -> bool {
    is_private_or_reserved(host_ip)
}

pub fn is_private_or_reserved(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.octets()[0] == 0
                || is_cgnat(v4)
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || is_unique_local(v6)
                || is_link_local_v6(v6)
                || is_v4_mapped_private(v6)
        }
    }
}

fn is_cgnat(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    o[0] == 100 && (64..=127).contains(&o[1])
}

fn is_unique_local(v6: Ipv6Addr) -> bool {
    (v6.segments()[0] & 0xfe00) == 0xfc00
}

fn is_link_local_v6(v6: Ipv6Addr) -> bool {
    (v6.segments()[0] & 0xffc0) == 0xfe80
}

fn is_v4_mapped_private(v6: Ipv6Addr) -> bool {
    match v6.to_ipv4_mapped() {
        Some(v4) => is_private_or_reserved(IpAddr::V4(v4)),
        None => false,
    }
}

impl Cidr {
    fn contains(&self, ip: IpAddr) -> bool {
        match (self.base, ip) {
            (IpAddr::V4(base), IpAddr::V4(ip)) => {
                let prefix = self.prefix.min(32);
                if prefix == 0 {
                    return true;
                }
                let mask = u32::MAX << (32 - prefix);
                (u32::from(base) & mask) == (u32::from(ip) & mask)
            }
            (IpAddr::V6(base), IpAddr::V6(ip)) => {
                let prefix = self.prefix.min(128);
                if prefix == 0 {
                    return true;
                }
                let mask = u128::MAX << (128 - prefix);
                (u128::from(base) & mask) == (u128::from(ip) & mask)
            }
            _ => false,
        }
    }
}

fn parse_cidr(s: &str) -> Option<Cidr> {
    let text = s.trim();
    if text.starts_with("geoip:") {
        return None;
    }
    let (addr, prefix) = match text.split_once('/') {
        Some((a, p)) => (a, p.parse::<u8>().ok()?),
        None => (text, u8::MAX),
    };
    let base: IpAddr = addr.parse().ok()?;
    let prefix = match base {
        IpAddr::V4(_) => prefix.min(32),
        IpAddr::V6(_) => prefix.min(128),
    };
    Some(Cidr { base, prefix })
}

/// `"53,443"` / `"1000-2000"` / `"53,1000-2000"`。空列表表示「任意」。
fn parse_ports(text: &str) -> Option<Vec<(u16, u16)>> {
    let mut out = Vec::new();
    for part in text.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        match part.split_once('-') {
            Some((a, b)) => {
                let lo = a.trim().parse::<u16>().ok()?;
                let hi = b.trim().parse::<u16>().ok()?;
                out.push((lo.min(hi), lo.max(hi)));
            }
            None => {
                let p = part.parse::<u16>().ok()?;
                out.push((p, p));
            }
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

fn parse_delay(text: Option<&str>) -> (u64, u64) {
    // 官方默认是 30–90s 的随机黑洞（`blockDuration()`: min=30,max=90）。
    let fallback = (30u64, 90u64);
    let Some(text) = text else { return fallback };
    let text = text.trim();
    if text.is_empty() {
        return fallback;
    }
    let secs = match text.split_once('-') {
        Some((a, b)) => match (a.trim().parse::<u64>(), b.trim().parse::<u64>()) {
            (Ok(a), Ok(b)) => (a.min(b), a.max(b)),
            _ => return fallback,
        },
        None => match text.parse::<u64>() {
            Ok(v) => (v, v),
            Err(_) => return fallback,
        },
    };
    (secs.0.max(1), secs.1.max(1))
}

#[allow(dead_code)]
fn port_text(p: &PortSpec) -> String {
    p.text()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(json: &str) -> Vec<FinalRule> {
        serde_json::from_str::<Vec<FinalRule>>(json).expect("parse rules")
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn private_ranges() {
        for s in [
            "127.0.0.1",
            "10.1.2.3",
            "172.20.0.1",
            "192.168.1.1",
            "169.254.1.1",
            "0.0.0.0",
            "100.64.0.1",
            "224.0.0.1",
            "::1",
            "fc00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
        ] {
            assert!(
                is_private_or_reserved(ip(s)),
                "{s} should be private/reserved"
            );
        }
        for s in ["8.8.8.8", "1.1.1.1", "2606:4700::1111"] {
            assert!(!is_private_or_reserved(ip(s)), "{s} should be public");
        }
    }

    #[test]
    fn first_match_wins_and_allow_beats_fallback() {
        let set = RuleSet::from_config(&rule(
            r#"[{"action":"block","port":"39182"},{"action":"allow","ip":["127.0.0.0/8"]}]"#,
        ));
        let d = set.decide("tcp", 39182, &[ip("127.0.0.1")]).unwrap();
        assert_eq!(d.action, Action::Block);
        let d = set.decide("tcp", 39181, &[ip("127.0.0.1")]).unwrap();
        assert_eq!(d.action, Action::Allow);
    }

    #[test]
    fn network_and_port_filters() {
        let set =
            RuleSet::from_config(&rule(r#"[{"action":"block","network":["udp"],"port":53}]"#));
        assert!(set.decide("tcp", 53, &[ip("1.2.3.4")]).is_none());
        assert!(set.decide("udp", 443, &[ip("1.2.3.4")]).is_none());
        assert_eq!(
            set.decide("udp", 53, &[ip("1.2.3.4")]).unwrap().action,
            Action::Block
        );
    }

    #[test]
    fn any_ip_of_domain_can_block() {
        let set = RuleSet::from_config(&rule(r#"[{"action":"block","ip":["10.0.0.0/8"]}]"#));
        let d = set
            .decide("tcp", 80, &[ip("1.1.1.1"), ip("10.9.9.9")])
            .unwrap();
        assert_eq!(d.action, Action::Block);
    }

    #[test]
    fn port_ranges_and_lists() {
        let set = RuleSet::from_config(&rule(r#"[{"action":"block","port":"1000-1002,443"}]"#));
        assert!(set.decide("tcp", 1001, &[ip("1.1.1.1")]).is_some());
        assert!(set.decide("tcp", 443, &[ip("1.1.1.1")]).is_some());
        assert!(set.decide("tcp", 1003, &[ip("1.1.1.1")]).is_none());
    }

    #[test]
    fn block_delay_parsing() {
        let set = RuleSet::from_config(&rule(r#"[{"action":"block","blockDelay":"10-20"}]"#));
        let d = set.decide("tcp", 1, &[ip("1.1.1.1")]).unwrap();
        assert_eq!((d.delay_min, d.delay_max), (10, 20));
        let set = RuleSet::from_config(&rule(r#"[{"action":"block","blockDelay":"7"}]"#));
        let d = set.decide("tcp", 1, &[ip("1.1.1.1")]).unwrap();
        assert_eq!((d.delay_min, d.delay_max), (7, 7));
        // 官方默认 30–90s 随机。
        let set = RuleSet::from_config(&rule(r#"[{"action":"block"}]"#));
        let d = set.decide("tcp", 1, &[ip("1.1.1.1")]).unwrap();
        assert_eq!((d.delay_min, d.delay_max), (30, 90));
    }

    #[test]
    fn geoip_entries_are_ignored() {
        let set = RuleSet::from_config(&rule(r#"[{"action":"block","ip":["geoip:cn"]}]"#));
        assert!(set.decide("tcp", 80, &[ip("1.1.1.1")]).is_none());
    }

    /// 官方 `getDefaultFinalRule` 按 `session.Inbound.Name`（各入站实现写入的协议名）
    /// 选择默认规则：代理协议阻断私有地址，`socks`/`http`/`dokodemo-door`/`tun` 不阻断。
    #[test]
    fn default_rule_follows_inbound_protocol_name() {
        for name in [
            "vless",
            "vmess",
            "trojan",
            "hysteria",
            "wireguard",
            "masque",
            "shadowsocks",
            "shadowsocks-2022",
        ] {
            assert_eq!(
                default_rule_for_tag(name),
                DefaultRule::BlockPrivate,
                "{name}"
            );
        }
        assert_eq!(default_rule_for_tag("vless-reverse"), DefaultRule::BlockAll);
        for name in ["socks", "http", "dokodemo-door", "tun", ""] {
            assert_eq!(default_rule_for_tag(name), DefaultRule::None, "{name}");
        }
    }

    #[test]
    fn go_duration_seconds_under_minute() {
        assert_eq!(go_duration(0), "0s");
        assert_eq!(go_duration(45), "45s");
        assert_eq!(go_duration(59), "59s");
    }

    #[test]
    fn go_duration_minutes_and_seconds() {
        assert_eq!(go_duration(60), "1m0s");
        assert_eq!(go_duration(68), "1m8s");
        assert_eq!(go_duration(90), "1m30s");
        assert_eq!(go_duration(125), "2m5s");
        // 现状：只做分/秒拆分，不向上转小时。
        assert_eq!(go_duration(3600), "60m0s");
    }

    #[test]
    fn parse_cidr_plain_address_defaults_mask() {
        let v4 = parse_cidr("1.2.3.4").unwrap();
        assert_eq!(v4.base, ip("1.2.3.4"));
        assert_eq!(v4.prefix, 32);
        let v6 = parse_cidr("::1").unwrap();
        assert_eq!(v6.base, ip("::1"));
        assert_eq!(v6.prefix, 128);
    }

    #[test]
    fn parse_cidr_explicit_prefix_and_clamp() {
        let c = parse_cidr("10.0.0.0/24").unwrap();
        assert_eq!(c.base, ip("10.0.0.0"));
        assert_eq!(c.prefix, 24);
        // 超位宽前缀被 clamp 到地址族上限，不报错。
        assert_eq!(parse_cidr("10.0.0.0/99").unwrap().prefix, 32);
        assert_eq!(parse_cidr("2001:db8::/200").unwrap().prefix, 128);
    }

    #[test]
    fn parse_cidr_geoip_and_invalid() {
        assert!(parse_cidr("geoip:cn").is_none());
        assert!(parse_cidr("not-an-ip/24").is_none());
        assert!(parse_cidr("1.2.3.4/abc").is_none());
        assert!(parse_cidr("1.2.3.4/").is_none());
    }

    #[test]
    fn parse_ports_single_and_list() {
        assert_eq!(parse_ports("53"), Some(vec![(53u16, 53u16)]));
        assert_eq!(parse_ports("53,443"), Some(vec![(53, 53), (443, 443)]));
        assert_eq!(parse_ports(" 80 , 443 "), Some(vec![(80, 80), (443, 443)]));
    }

    #[test]
    fn parse_ports_range_normalizes_order() {
        assert_eq!(parse_ports("1000-1002"), Some(vec![(1000u16, 1002u16)]));
        // 起大于止时归一为 (lo, hi)。
        assert_eq!(parse_ports("2000-1000"), Some(vec![(1000u16, 2000u16)]));
        assert_eq!(
            parse_ports("53,1000-1001"),
            Some(vec![(53u16, 53u16), (1000, 1001)])
        );
    }

    #[test]
    fn parse_ports_empty_and_invalid() {
        assert_eq!(parse_ports(""), None);
        assert_eq!(parse_ports("  , "), None);
        assert_eq!(parse_ports("abc"), None);
        assert_eq!(parse_ports("80,xyz"), None); // 任一段非法整体失败
        assert_eq!(parse_ports("70000"), None); // 超 u16
    }

    #[test]
    fn firewall_delay_key_and_legacy_override() {
        // 26.12.22 新键 `delay` 生效。
        let set = RuleSet::from_config(&rule(r#"[{"action":"block","delay":"1-2"}]"#));
        let d = set.decide("tcp", 80, &[ip("1.1.1.1")]).unwrap();
        assert_eq!((d.delay_min, d.delay_max), (1, 2));
        // 两者共存时官方 `c.Delay = c.BlockDelay`，旧键胜。
        let set = RuleSet::from_config(&rule(
            r#"[{"action":"block","delay":"5-5","blockDelay":"9-9"}]"#,
        ));
        let d = set.decide("tcp", 80, &[ip("1.1.1.1")]).unwrap();
        assert_eq!((d.delay_min, d.delay_max), (9, 9));
        // 都缺省时回落 30–90。
        let set = RuleSet::from_config(&rule(r#"[{"action":"block"}]"#));
        let d = set.decide("tcp", 80, &[ip("1.1.1.1")]).unwrap();
        assert_eq!((d.delay_min, d.delay_max), (30, 90));
    }

    #[test]
    fn reply_kinds_compile() {
        // 三条规则都没有 port 条件，必须分别建集合，否则永远只命中第一条。
        let http = RuleSet::from_config(&rule(r#"[{"action":"block","reply":{"type":"http"}}]"#))
            .decide("tcp", 80, &[ip("1.1.1.1")])
            .unwrap();
        assert_eq!(http.reply, HTTP_403_REPLY);
        let custom = RuleSet::from_config(&rule(
            r#"[{"action":"block","reply":{"type":"custom","customResponseData":"aGk="}}]"#,
        ))
        .decide("tcp", 80, &[ip("1.1.1.1")])
        .unwrap();
        assert_eq!(custom.reply, b"hi");
        let none = RuleSet::from_config(&rule(r#"[{"action":"block","reply":{"type":"none"}}]"#))
            .decide("tcp", 80, &[ip("1.1.1.1")])
            .unwrap();
        assert!(none.reply.is_empty());
        // 缺省 / 未知 type 都按 `none`（官方 default 分支）。
        let missing = RuleSet::from_config(&rule(r#"[{"action":"block","reply":{}}]"#))
            .decide("tcp", 80, &[ip("1.1.1.1")])
            .unwrap();
        assert!(missing.reply.is_empty());
    }

    #[test]
    fn parse_delay_default_and_empty() {
        assert_eq!(parse_delay(None), (30, 90));
        assert_eq!(parse_delay(Some("")), (30, 90));
    }

    #[test]
    fn parse_delay_range_single_invalid_and_floor() {
        assert_eq!(parse_delay(Some("10-20")), (10, 20));
        assert_eq!(parse_delay(Some("7")), (7, 7));
        assert_eq!(parse_delay(Some("abc")), (30, 90)); // 非法回落默认
        assert_eq!(parse_delay(Some("0-0")), (1, 1)); // 下限 max(1)
        assert_eq!(parse_delay(Some("20-10")), (10, 20)); // 乱序归一
    }

    #[test]
    fn random_between_boundary_and_range() {
        // max <= min 时直接返回 min 秒。
        assert_eq!(random_between(5, 5), Duration::from_secs(5));
        assert_eq!(random_between(10, 5), Duration::from_secs(10));
        for _ in 0..50 {
            let d = random_between(0, 100);
            assert!((0..=100).contains(&d.as_secs()));
        }
    }

    #[test]
    fn default_blocked_wrapper_matches_private() {
        assert!(default_blocked(ip("127.0.0.1")));
        assert!(default_blocked(ip("10.1.2.3")));
        assert!(!default_blocked(ip("8.8.8.8")));
        assert!(!default_blocked(ip("1.1.1.1")));
    }
}

#[cfg(test)]
mod finalrule_addr_gap_tests {
    use super::*;

    fn v4(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }
    fn v6(s: &str) -> Ipv6Addr {
        s.parse().unwrap()
    }

    #[test]
    fn cgnat_covers_100_64_0_0_slash10_boundaries() {
        // 100.64.0.0/10：第二字节 64..=127。
        assert!(is_cgnat(v4("100.64.0.0")));
        assert!(is_cgnat(v4("100.64.255.255")));
        assert!(is_cgnat(v4("100.127.255.255")));
        assert!(is_cgnat(v4("100.100.5.5")));
        assert!(is_cgnat(v4("100.64.0.1")));
        // 下界外（63）与上界外（128）均不属于 CGNAT。
        assert!(!is_cgnat(v4("100.63.255.255")));
        assert!(!is_cgnat(v4("100.128.0.0")));
        assert!(!is_cgnat(v4("101.64.0.1")));
    }

    #[test]
    fn unique_local_v6_covers_fc00_slash7() {
        // fc00::/7：首段高 7 位为 1111110。
        assert!(is_unique_local(v6("fc00::")));
        assert!(is_unique_local(v6(
            "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
        )));
        assert!(is_unique_local(v6("fd12:3456::1")));
        // fe00::/8 与 fbff:: 都落在 /7 之外。
        assert!(!is_unique_local(v6("fe00::1")));
        assert!(!is_unique_local(v6("fbff:ffff::1")));
        assert!(!is_unique_local(v6("2001:db8::1")));
    }

    #[test]
    fn link_local_v6_covers_fe80_slash10() {
        // fe80::/10：首段高 10 位为 1111111010。
        assert!(is_link_local_v6(v6("fe80::")));
        assert!(is_link_local_v6(v6(
            "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
        )));
        assert!(is_link_local_v6(v6("fe80::1")));
        // fec0:: 起超出 /10，fe7f:: 在下界之前。
        assert!(!is_link_local_v6(v6("fec0::1")));
        assert!(!is_link_local_v6(v6("fe7f:ffff::1")));
        assert!(!is_link_local_v6(v6("fc00::1")));
    }

    #[test]
    fn v4_mapped_private_recurses_through_v4_judgement() {
        // ::ffff:a.b.c.d 映射地址按内嵌 IPv4 判定。
        assert!(is_v4_mapped_private(v6("::ffff:127.0.0.1")));
        assert!(is_v4_mapped_private(v6("::ffff:10.0.0.1")));
        assert!(is_v4_mapped_private(v6("::ffff:192.168.1.1")));
        assert!(is_v4_mapped_private(v6("::ffff:169.254.1.1")));
        // 映射到公网 IPv4 时为 false。
        assert!(!is_v4_mapped_private(v6("::ffff:8.8.8.8")));
        assert!(!is_v4_mapped_private(v6("::ffff:1.1.1.1")));
        // 非 v4-mapped 的普通 v6 直接 false。
        assert!(!is_v4_mapped_private(v6("2001:db8::1")));
        assert!(!is_v4_mapped_private(v6("fe80::1")));
    }

    #[test]
    fn ruleset_is_empty_reflects_rule_count() {
        let empty = RuleSet::from_config(&[]);
        assert!(empty.is_empty());
        let one = RuleSet::from_config(&[FinalRule {
            action: Some("block".to_string()),
            network: None,
            port: None,
            ip: Vec::new(),
            block_delay: None,
            delay: None,
            log_level: None,
            reply: None,
        }]);
        assert!(!one.is_empty());
    }
}
