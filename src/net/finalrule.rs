//! `freedom` final-stage rules: the `settings.finalRules` list plus the built-in
//! default rule that `proxy/freedom` derives from the inbound tag.
//!
//! Matching order and semantics follow `proxy/freedom/freedom.go`: explicit rules
//! win, then `getDefaultFinalRule(inbound)` decides — `vless-reverse` blocks
//! everything, protocol-named tags (`vless`/`vmess`/`trojan`/`hysteria`/
//! `wireguard`/`masque` and `shadowsocks*`) block private/reserved IPs, and any
//! other tag gets no default rule at all.

use crate::config::{FinalRule, PortSpec};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::OnceLock;
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Allow,
    Block,
}

#[derive(Clone, Debug)]
pub struct Decision {
    pub action: Action,
    /// `blockDelay` 解析出的区间（官方 `[min,max]` 每次随机取）；实际延迟看 `delay_min/delay_max`。
    pub delay_min: u64,
    pub delay_max: u64,
}

/// Per-process server policy: the config's freedom `finalRules` plus the
/// built-in "proxy inbounds may not reach private IPs" fallback.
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

/// Install the server-side policy once at startup (one config per process).
pub fn install(rules: RuleSet, block_private: bool) {
    let _ = POLICY.set(Policy {
        rules,
        block_private,
    });
}

/// `Some(delay)` means the server must blackhole this target for `delay`
/// before closing. Used by vless/vmess/trojan relay paths, which dial directly.
pub fn server_gate(network: &str, port: u16, ip: IpAddr) -> Option<Duration> {
    let policy = POLICY.get()?;
    if let Some(d) = policy.rules.decide(network, port, &[ip]) {
        return match d.action {
            Action::Allow => None,
            Action::Block => Some(block_delay_and_log(
                network,
                ip,
                port,
                d.delay_min,
                d.delay_max,
            )),
        };
    }
    if policy.block_private && default_blocked(ip) {
        // 官方 `defaultBlockPrivateRule` 的 `blockDuration()`：30–90s 随机。
        return Some(block_delay_and_log(network, ip, port, 30, 90));
    }
    None
}

/// 官方 `FinalRule.log(ctx, "target blocked by a finalrule: ", dest, ", blackholing connection for ", delay)`：
/// `[Warning] [<id>] proxy/freedom: target blocked by a finalrule: tcp:1.2.3.4:80, blackholing connection for 1m8s`。
fn log_blocked(network: &str, ip: IpAddr, port: u16, delay: Duration) {
    let dest = match ip {
        IpAddr::V6(v6) => format!("{network}:[{v6}]:{port}"),
        IpAddr::V4(v4) => format!("{network}:{v4}:{port}"),
    };
    crate::log_line(
        crate::LogLevel::Warning,
        &format!(
            "[{}] proxy/freedom: target blocked by a finalrule: {dest}, blackholing connection for {}",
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

/// 命中 block 时取随机延迟并落官方 Warning 行，返回给调用方做黑洞。
pub fn block_delay_and_log(network: &str, ip: IpAddr, port: u16, min: u64, max: u64) -> Duration {
    let delay = random_between(min, max);
    log_blocked(network, ip, port, delay);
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
    /// `ip` was present but nothing in it could be compiled (e.g. all `geoip:*`).
    never_matches: bool,
}

#[derive(Clone, Copy, Debug)]
struct Cidr {
    base: IpAddr,
    prefix: u8,
}

impl RuleSet {
    /// Build from `settings.finalRules`; unknown fields such as `geoip:*` are
    /// ignored with a warning so a valid official config still loads.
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
            let ips = r.ip.as_ref().and_then(|list| {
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
                    // Only geoip/unsupported entries: this rule can never match,
                    // but it must not fall back to "matches every IP".
                    never_matches = true;
                    None
                } else {
                    Some(out)
                }
            });
            let (delay_min, delay_max) = parse_delay(r.block_delay.as_deref());
            out.push(CompiledRule {
                action,
                networks,
                ports,
                ips,
                delay_min,
                delay_max,
                never_matches,
            });
        }
        RuleSet { rules: out }
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// First matching rule, or `None` when the fallback should decide.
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
                // A domain resolving to several IPs is blocked if any of them is.
                if !ips.iter().any(|ip| cidrs.iter().any(|c| c.contains(*ip))) {
                    continue;
                }
            }
            return Some(Decision {
                action: rule.action,
                delay_min: rule.delay_min,
                delay_max: rule.delay_max,
            });
        }
        None
    }
}

/// Fallback policy: proxy inbounds may not reach private or reserved addresses.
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

/// `"53,443"` / `"1000-2000"` / `"53,1000-2000"`. An empty list means "any".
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
}
