//! `xray.geodata` 的 Lua 绑定（脚本侧 `require("xray.geodata")`）。
//!
//! 官方（26.11.9，`common/geodata/lua.go`）暴露两个构造器：
//! - `BuildDomainMatcher(rules)` → `Match(domain)` 返回命中规则的下标数组（0 起）、
//!   `MatchAny(domain)` 返回布尔；
//! - `BuildIPMatcher(rules)` → `Match(ip)`、`AnyMatch(ips)`、`Matches(ips)`、
//!   `FilterIPs(ips)`（返回「命中/未命中」两组地址）。
//!
//! 规则写法与 `geodata.ParseDomainRules` / `ParseIPRules` 一致：`geosite:<code>`、
//! `ext:<file>:<code>`、`full:` / `domain:` / `regexp:` / `keyword:`，IP 侧是 CIDR、
//! `geoip:<code>`、`ext:<file>:<code>`，并支持条目级 `!` 取反。

use mlua::{UserData, UserDataMethods, Value};
use std::net::IpAddr;

use crate::route::{expand_geosite, ip_rules_match, parse_ip_rules, DomainPattern, IpRule};

/// 域名匹配器：每条规则展开成若干 `DomainPattern`，`Match` 回的是规则下标。
pub(crate) struct LuaDomainMatcher {
    rules: Vec<Vec<DomainPattern>>,
}

impl LuaDomainMatcher {
    pub(crate) fn new(rules: &[String]) -> Self {
        let rules = rules
            .iter()
            .map(|rule| {
                // `geosite:` / `ext:` 在构造期展开成 dat 里的每条域名；其余按
                // `Domain_Domain`（无前缀 = 后缀匹配）解析，与官方 BuildDomainMatcher 一致。
                if let Some(rest) = rule.strip_prefix("geosite:") {
                    return expand_geosite(&format!("geosite.dat:{rest}"));
                }
                for ext in ["ext:", "ext-domain:", "ext-site:"] {
                    if let Some(rest) = rule.strip_prefix(ext) {
                        return expand_geosite(rest);
                    }
                }
                vec![DomainPattern::parse(rule)]
            })
            .collect();
        LuaDomainMatcher { rules }
    }

    fn match_indices(&self, host: &str) -> Vec<u32> {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        self.rules
            .iter()
            .enumerate()
            .filter(|(_, pats)| pats.iter().any(|p| p.matches(&host)))
            .map(|(idx, _)| idx as u32)
            .collect()
    }

    fn match_any(&self, host: &str) -> bool {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        self.rules
            .iter()
            .any(|pats| pats.iter().any(|p| p.matches(&host)))
    }
}

impl UserData for LuaDomainMatcher {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_method("Match", |lua, this, host: String| {
            let list = lua.create_table()?;
            for (i, idx) in this.match_indices(&host).into_iter().enumerate() {
                list.set(i + 1, idx)?;
            }
            Ok(list)
        });
        methods.add_method(
            "MatchAny",
            |_, this, host: String| Ok(this.match_any(&host)),
        );
    }
}

/// IP 匹配器。
///
/// 官方 `buildOptimizedIPMatcher` 把同极性的规则先合并成一个 ipset，再对若干子
/// matcher 取「或」：正向一组、反向一组。因此 `["!A", "!B"]` 的语义是
/// 「不在 A∪B 内」，而不是「不在 A」或「不在 B」（后者恒真）。
pub(crate) struct LuaIpMatcher {
    pos: Vec<IpRule>,
    neg: Vec<IpRule>,
    /// 官方另暴露 `SetReverse` / `ToggleReverse`，对整个 matcher 取反。
    reverse: std::sync::atomic::AtomicBool,
}

impl LuaIpMatcher {
    pub(crate) fn new(rules: &[String]) -> Self {
        let mut pos = Vec::new();
        let mut neg = Vec::new();
        for (cidrs, rev) in parse_ip_rules(rules) {
            if rev {
                neg.push((cidrs, false));
            } else {
                pos.push((cidrs, false));
            }
        }
        LuaIpMatcher {
            pos,
            neg,
            reverse: std::sync::atomic::AtomicBool::new(false),
        }
    }

    fn match_ip(&self, ip: IpAddr) -> bool {
        let hit = if ip_rules_match(&self.pos, ip) {
            true
        } else {
            // 反向组存在时，落在反向并集之外的地址也算命中。
            !self.neg.is_empty() && !ip_rules_match(&self.neg, ip)
        };
        hit ^ self.reverse.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn any_match(&self, ips: &[IpAddr]) -> bool {
        ips.iter().any(|ip| self.match_ip(*ip))
    }

    fn matches_all(&self, ips: &[IpAddr], had_invalid: bool) -> bool {
        // 官方：任一无效地址或任一未命中即 false。
        !had_invalid && !ips.is_empty() && ips.iter().all(|ip| self.match_ip(*ip))
    }

    fn filter(&self, ips: &[IpAddr]) -> (Vec<IpAddr>, Vec<IpAddr>) {
        ips.iter().copied().partition(|ip| self.match_ip(*ip))
    }
}

impl UserData for LuaIpMatcher {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        // 官方只接受原生 IP userdata（`Servers:Query` 的元素）；字符串是我们
        // 额外兼容的写法，官方那边会当成无效地址返回 false。
        methods.add_method("Match", |_, this, value: Value| {
            let ip = match &value {
                Value::UserData(ud) => match ud.borrow::<crate::dns_script::LuaIp>() {
                    Ok(ip) => Some(ip.0),
                    Err(_) => None,
                },
                Value::String(s) => s.to_string_lossy().trim().parse::<IpAddr>().ok(),
                _ => None,
            };
            Ok(ip.map(|ip| this.match_ip(ip)).unwrap_or(false))
        });
        methods.add_method("AnyMatch", |_, this, value: Value| {
            let (ips, _) = read_ips(&value)?;
            Ok(this.any_match(&ips))
        });
        methods.add_method("Matches", |_, this, value: Value| {
            let (ips, had_invalid) = read_ips(&value)?;
            Ok(this.matches_all(&ips, had_invalid))
        });
        methods.add_method("SetReverse", |_, this, on: bool| {
            this.reverse.store(on, std::sync::atomic::Ordering::Relaxed);
            Ok(())
        });
        methods.add_method("ToggleReverse", |_, this, ()| {
            let on = this
                .reverse
                .fetch_xor(true, std::sync::atomic::Ordering::Relaxed);
            Ok(!on)
        });
        methods.add_method("FilterIPs", |_, this, value: Value| {
            let (ips, _) = read_ips(&value)?;
            let (matched, unmatched) = this.filter(&ips);
            Ok((
                crate::dns_script::LuaIps(matched),
                crate::dns_script::LuaIps(unmatched),
            ))
        });
    }
}

/// 读地址参数：字符串、字符串表，或 `Servers:Query` 返回的 IP userdata。
///
/// 返回（有效地址, 是否夹带无效项）。官方 `FilterIPs` 会静默丢弃无效地址，
/// 而 `Matches` 遇到无效地址直接 false，所以无效标志要留给调用方判断。
fn read_ips(value: &Value) -> mlua::Result<(Vec<IpAddr>, bool)> {
    let mut invalid = false;
    let raw: Vec<String> = match value {
        Value::String(s) => vec![s.to_string_lossy().to_string()],
        Value::Table(t) => t.sequence_values::<String>().collect::<mlua::Result<_>>()?,
        Value::UserData(ud) => {
            if let Ok(list) = ud.borrow::<crate::dns_script::LuaIps>() {
                list.0.iter().map(|ip| ip.to_string()).collect()
            } else if let Ok(ip) = ud.borrow::<crate::dns_script::LuaIp>() {
                vec![ip.0.to_string()]
            } else {
                return Err(mlua::Error::runtime(
                    "geodata: IPs must be an IP string, a table of strings, or an IP slice",
                ));
            }
        }
        _ => {
            return Err(mlua::Error::runtime(
                "geodata: IPs must be an IP string, a table of strings, or an IP slice",
            ))
        }
    };
    let mut out = Vec::with_capacity(raw.len());
    for item in raw {
        match item.trim().parse::<IpAddr>() {
            Ok(ip) => out.push(ip),
            Err(_) => invalid = true,
        }
    }
    Ok((out, invalid))
}

#[cfg(test)]
mod tests {
    use super::*;
    use mlua::Lua;
    use std::net::IpAddr;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    // ---------- LuaDomainMatcher ----------

    #[test]
    fn domain_default_is_suffix_match() {
        // 无前缀规则走 Domain 变体：根域与子域命中，无关域不命中。
        let m = LuaDomainMatcher::new(&["example.com".to_string()]);
        assert_eq!(m.match_indices("example.com"), vec![0]);
        assert_eq!(m.match_indices("www.example.com"), vec![0]);
        assert!(m.match_indices("example.org").is_empty());
    }

    #[test]
    fn domain_full_is_exact_only() {
        let m = LuaDomainMatcher::new(&["full:example.com".to_string()]);
        assert_eq!(m.match_indices("example.com"), vec![0]);
        assert!(m.match_indices("www.example.com").is_empty());
    }

    #[test]
    fn domain_keyword_is_substring() {
        let m = LuaDomainMatcher::new(&["keyword:foo".to_string()]);
        assert_eq!(m.match_indices("foobar.example"), vec![0]);
        assert!(m.match_indices("bar.example").is_empty());
    }

    #[test]
    fn domain_explicit_domain_prefix_suffix() {
        let m = LuaDomainMatcher::new(&["domain:example.com".to_string()]);
        assert_eq!(m.match_indices("example.com"), vec![0]);
        assert_eq!(m.match_indices("a.b.example.com"), vec![0]);
        assert!(m.match_indices("notexample.com").is_empty());
    }

    #[test]
    fn domain_case_and_trailing_dot_normalized() {
        let m = LuaDomainMatcher::new(&["Example.COM".to_string()]);
        assert_eq!(m.match_indices("WWW.EXAMPLE.COM."), vec![0]);
        assert_eq!(m.match_indices("example.com"), vec![0]);
    }

    #[test]
    fn domain_multiple_rules_return_indices() {
        let m = LuaDomainMatcher::new(&["a.com".to_string(), "b.com".to_string()]);
        assert_eq!(m.match_indices("a.com"), vec![0]);
        assert_eq!(m.match_indices("b.com"), vec![1]);
        assert!(m.match_indices("c.com").is_empty());
    }

    #[test]
    fn domain_match_any_bool() {
        let m = LuaDomainMatcher::new(&["keyword:foo".to_string()]);
        assert!(m.match_any("xfooy"));
        assert!(!m.match_any("bar"));
    }

    #[test]
    fn domain_empty_rules() {
        let m = LuaDomainMatcher::new(&[]);
        assert!(m.match_indices("anything").is_empty());
        assert!(!m.match_any("anything"));
    }

    #[test]
    fn domain_regexp_case_sensitive() {
        // match_indices 先把 host 小写化再匹配，故 pattern 自身的大小写敏感性体现在 pattern 上。
        let lower = LuaDomainMatcher::new(&["regexp:^foo".to_string()]);
        assert_eq!(lower.match_indices("foobar"), vec![0]);
        assert_eq!(lower.match_indices("FooBar"), vec![0]); // host 归一为小写后命中
        let upper = LuaDomainMatcher::new(&["regexp:^Foo".to_string()]);
        assert!(upper.match_indices("foobar").is_empty()); // 大写 pattern 不匹配小写 host
    }

    // ---------- LuaIpMatcher ----------

    #[test]
    fn ip_positive_cidr_v4() {
        let m = LuaIpMatcher::new(&["10.0.0.0/8".to_string()]);
        assert!(m.match_ip(ip("10.1.2.3")));
        assert!(m.match_ip(ip("10.255.255.255")));
        assert!(!m.match_ip(ip("11.0.0.1")));
    }

    #[test]
    fn ip_exact_v4_host() {
        let m = LuaIpMatcher::new(&["192.168.1.1".to_string()]);
        assert!(m.match_ip(ip("192.168.1.1")));
        assert!(!m.match_ip(ip("192.168.1.2")));
    }

    #[test]
    fn ip_v6_cidr() {
        let m = LuaIpMatcher::new(&["2001:db8::/32".to_string()]);
        assert!(m.match_ip(ip("2001:db8::1")));
        assert!(m.match_ip(ip("2001:db8:ffff::1")));
        assert!(!m.match_ip(ip("2001:db9::1")));
    }

    #[test]
    fn ip_negative_single_is_complement() {
        // 只有反向组时，落在反向并集之外的地址算命中。
        let m = LuaIpMatcher::new(&["!10.0.0.0/8".to_string()]);
        assert!(!m.match_ip(ip("10.1.1.1")));
        assert!(m.match_ip(ip("8.8.8.8")));
    }

    #[test]
    fn ip_negative_multiple_union() {
        // ["!A","!B"] 语义为「不在 A∪B 内」。
        let m = LuaIpMatcher::new(&["!10.0.0.0/8".to_string(), "!192.168.0.0/16".to_string()]);
        assert!(!m.match_ip(ip("10.1.1.1")));
        assert!(!m.match_ip(ip("192.168.1.1")));
        assert!(m.match_ip(ip("8.8.8.8")));
    }

    #[test]
    fn ip_pos_and_neg_mixed() {
        let m = LuaIpMatcher::new(&["10.0.0.0/8".to_string(), "!192.168.0.0/16".to_string()]);
        assert!(m.match_ip(ip("10.1.1.1"))); // 正向组命中
        assert!(!m.match_ip(ip("192.168.1.1"))); // 正向未中且在反向组内
        assert!(m.match_ip(ip("8.8.8.8"))); // 正向未中、不在反向组 → 命中
    }

    #[test]
    fn ip_any_match() {
        let m = LuaIpMatcher::new(&["10.0.0.0/8".to_string()]);
        assert!(m.any_match(&[ip("11.0.0.1"), ip("10.0.0.1")]));
        assert!(!m.any_match(&[ip("11.0.0.1"), ip("12.0.0.1")]));
        assert!(!m.any_match(&[]));
    }

    #[test]
    fn ip_matches_all_semantics() {
        let m = LuaIpMatcher::new(&["10.0.0.0/8".to_string()]);
        assert!(!m.matches_all(&[], false)); // 空切片恒 false
        assert!(!m.matches_all(&[ip("10.0.0.1")], true)); // 夹带无效地址 → false
        assert!(m.matches_all(&[ip("10.0.0.1"), ip("10.1.1.1")], false));
        assert!(!m.matches_all(&[ip("10.0.0.1"), ip("11.0.0.1")], false));
    }

    #[test]
    fn ip_filter_partitions_preserving_order() {
        let m = LuaIpMatcher::new(&["10.0.0.0/8".to_string()]);
        let (matched, unmatched) = m.filter(&[ip("10.0.0.1"), ip("8.8.8.8"), ip("10.1.1.1")]);
        assert_eq!(matched, vec![ip("10.0.0.1"), ip("10.1.1.1")]);
        assert_eq!(unmatched, vec![ip("8.8.8.8")]);
    }

    #[test]
    fn ip_reverse_flips_result() {
        let m = LuaIpMatcher::new(&["10.0.0.0/8".to_string()]);
        assert!(m.match_ip(ip("10.1.1.1")));
        m.reverse.store(true, std::sync::atomic::Ordering::Relaxed);
        assert!(!m.match_ip(ip("10.1.1.1"))); // 整体取反
        assert!(m.match_ip(ip("8.8.8.8")));
    }

    // ---------- read_ips（依赖 mlua Value） ----------

    fn lua() -> Lua {
        Lua::new()
    }

    #[test]
    fn read_ips_string() -> mlua::Result<()> {
        let lua = lua();
        let v = Value::String(lua.create_string("1.2.3.4")?);
        let (ips, invalid) = read_ips(&v)?;
        assert_eq!(ips, vec![ip("1.2.3.4")]);
        assert!(!invalid);
        Ok(())
    }

    #[test]
    fn read_ips_string_table() -> mlua::Result<()> {
        let lua = lua();
        let t = lua.create_table()?;
        t.set(1, "1.1.1.1")?;
        t.set(2, "8.8.8.8")?;
        let (ips, invalid) = read_ips(&Value::Table(t))?;
        assert_eq!(ips, vec![ip("1.1.1.1"), ip("8.8.8.8")]);
        assert!(!invalid);
        Ok(())
    }

    #[test]
    fn read_ips_invalid_flag_keeps_valid() -> mlua::Result<()> {
        let lua = lua();
        let t = lua.create_table()?;
        t.set(1, "not-an-ip")?;
        t.set(2, "1.1.1.1")?;
        let (ips, invalid) = read_ips(&Value::Table(t))?;
        assert_eq!(ips, vec![ip("1.1.1.1")]);
        assert!(invalid);
        Ok(())
    }

    #[test]
    fn read_ips_empty_table() -> mlua::Result<()> {
        let lua = lua();
        let t = lua.create_table()?;
        let (ips, invalid) = read_ips(&Value::Table(t))?;
        assert!(ips.is_empty());
        assert!(!invalid);
        Ok(())
    }

    #[test]
    fn read_ips_trimmed() -> mlua::Result<()> {
        let lua = lua();
        let v = Value::String(lua.create_string("  1.2.3.4  ")?);
        let (ips, invalid) = read_ips(&v)?;
        assert_eq!(ips, vec![ip("1.2.3.4")]);
        assert!(!invalid);
        Ok(())
    }

    #[test]
    fn read_ips_unsupported_type_errors() {
        // 整数等非字符串/表/userdata 类型直接报错。
        assert!(read_ips(&Value::Integer(1)).is_err());
    }
}
