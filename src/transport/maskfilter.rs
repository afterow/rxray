//! `finalmask` 的 `filter` 类型（官方 `transport/internet/finalmask/filter`）。
//!
//! 官方语义：入站监听层按**来源 IP** 过滤，TCP 在 accept 之后立即 Close，
//! UDP 在读包后丢弃。判定顺序是「blocked 命中则拒；allowed 非空且不命中则拒」。
//!
//! 本模块只做规则编译与判定，accept 侧接线见 `main.rs` 各入站分支。

use std::net::IpAddr;

/// 一条 IP 规则：若干 CIDR 的并集，`reverse` 表示「不在并集里才算命中」。
///
/// 裸 IP / CIDR 是只有一个元素的情形；`geoip:<code>` / `ext:<file>:<code>`
/// 会被展开成整张列表（官方 `geodata.IPReg.BuildIPMatcher` 的同一语义）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpRule {
    cidrs: Vec<(IpAddr, u8)>,
    reverse: bool,
}

impl IpRule {
    fn parse(text: &str) -> Result<Self, String> {
        let (addr, prefix) = match text.split_once('/') {
            Some((a, p)) => {
                let prefix: u8 = p.parse().map_err(|_| format!("illegal ip rule: {text}"))?;
                (a, Some(prefix))
            }
            None => (text, None),
        };
        let base: IpAddr = addr
            .parse()
            .map_err(|_| format!("illegal ip rule: {text}"))?;
        let max = if base.is_ipv4() { 32 } else { 128 };
        let prefix = prefix.unwrap_or(max);
        if prefix > max {
            return Err(format!("illegal ip rule: {text}"));
        }
        Ok(Self {
            cidrs: vec![(base, prefix)],
            reverse: false,
        })
    }

    /// `geoip:<code>` / `ext:<file>:<code>`：读 dat 展开，`!` 与条目
    /// `reverse_match` 异或到整条规则上（与路由规则的 `push_geoip` 一致）。
    fn from_geoip(file: &str, code: &str, rev: bool) -> Result<Self, String> {
        let mut rev = rev;
        let mut code = code;
        while let Some(rest) = code.strip_prefix('!') {
            rev = !rev;
            code = rest;
        }
        let (cidrs, entry_rev) = crate::geoip::load_cidrs(file, code)?;
        Ok(Self {
            cidrs,
            reverse: rev ^ entry_rev,
        })
    }

    fn contains(&self, ip: IpAddr) -> bool {
        let hit = self.cidrs.iter().any(|(base, prefix)| {
            // `::ffff:a.b.c.d` 归一到 v4，避免双栈监听时规则失配。
            let ip = match (base, ip) {
                (IpAddr::V4(_), IpAddr::V6(v6)) => match v6.to_ipv4_mapped() {
                    Some(v4) => IpAddr::V4(v4),
                    None => return false,
                },
                _ => ip,
            };
            match (base, ip) {
                (IpAddr::V4(a), IpAddr::V4(b)) => {
                    let mask = if *prefix == 0 {
                        0u32
                    } else {
                        u32::MAX << (32 - *prefix)
                    };
                    (u32::from(*a) & mask) == (u32::from(b) & mask)
                }
                (IpAddr::V6(a), IpAddr::V6(b)) => {
                    let mask = if *prefix == 0 {
                        0u128
                    } else {
                        u128::MAX << (128 - *prefix)
                    };
                    (u128::from(*a) & mask) == (u128::from(b) & mask)
                }
                _ => false,
            }
        });
        hit ^ self.reverse
    }
}

/// 一条 `filter` 条目编译出来的规则集：空的 blocked/allowed 表示这一层不过滤。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct FilterLayer {
    blocked: Vec<IpRule>,
    allowed: Vec<IpRule>,
}

impl FilterLayer {
    fn rejects(&self, ip: IpAddr) -> bool {
        if self.blocked.iter().any(|r| r.contains(ip)) {
            return true;
        }
        !self.allowed.is_empty() && !self.allowed.iter().any(|r| r.contains(ip))
    }
}

/// 一条链上所有 `filter` 条目的叠加：任一层的 blocked 命中、或某层 allowed 不命中即拒。
///
/// 官方把每个 `filter` 包一层 listener，多层等价于逐层过筛，即逻辑与。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MaskFilter {
    layers: Vec<FilterLayer>,
}

impl MaskFilter {
    /// 从 `settings` 解析 `blockedSourceIPs` / `allowedSourceIPs`。
    ///
    /// 全空时返回 `None`（官方 `buildFilter` 同样返回 nil，等价于不装过滤器）。
    pub fn from_settings(settings: Option<&serde_json::Value>) -> Result<Option<Self>, String> {
        let Some(obj) = settings.and_then(|v| v.as_object()) else {
            return Ok(None);
        };
        let blocked = parse_list(obj.get("blockedSourceIPs"), "blockedSourceIPs")?;
        let allowed = parse_list(obj.get("allowedSourceIPs"), "allowedSourceIPs")?;
        if blocked.is_empty() && allowed.is_empty() {
            return Ok(None);
        }
        Ok(Some(Self {
            layers: vec![FilterLayer { blocked, allowed }],
        }))
    }

    /// 把同一方向的所有 `filter` 条目叠成一层过滤；一条都没有时返回 `None`。
    fn from_layers(mut layers: Vec<FilterLayer>) -> Option<Self> {
        layers.retain(|l| !l.blocked.is_empty() || !l.allowed.is_empty());
        if layers.is_empty() {
            None
        } else {
            Some(Self { layers })
        }
    }

    /// 官方 `filter.rejects`：blocked 命中 → 拒；allowed 非空且不命中 → 拒。
    pub fn rejects(&self, ip: IpAddr) -> bool {
        self.layers.iter().any(|l| l.rejects(ip))
    }
}

fn parse_list(value: Option<&serde_json::Value>, field: &str) -> Result<Vec<IpRule>, String> {
    let Some(v) = value else {
        return Ok(Vec::new());
    };
    if v.is_null() {
        return Ok(Vec::new());
    }
    let Some(items) = v.as_array() else {
        // 官方 `Filter` 字段是 `[]string`：非数组在 `encoding/json` 解码阶段报类型错。
        let kind = match v {
            serde_json::Value::Object(_) => "object",
            serde_json::Value::String(_) => "string",
            serde_json::Value::Number(_) => "number",
            serde_json::Value::Bool(_) => "bool",
            _ => "null",
        };
        return Err(format!(
            "json: cannot unmarshal {kind} into Go struct field Filter.{field} of type []string"
        ));
    };
    let mut out = Vec::new();
    for (i, item) in items.iter().enumerate() {
        // 官方 `[]string` 元素类型错在 `encoding/json` 解码期报（带下标、无 `Go struct field`）。
        let Some(text) = item.as_str() else {
            let kind = match item {
                serde_json::Value::Object(_) => "object",
                serde_json::Value::Array(_) => "array",
                serde_json::Value::Number(_) => "number",
                serde_json::Value::Bool(_) => "bool",
                serde_json::Value::String(_) => "string",
                _ => "null",
            };
            return Err(format!(
                "json: cannot unmarshal {kind} into Filter.{field}.{i} of type string"
            ));
        };
        // `!` 前缀：官方 `cutReversePrefix`，叠着翻转整条规则。
        let (mut body, mut rev) = (text, false);
        while let Some(rest) = body.strip_prefix('!') {
            body = rest;
            rev = !rev;
        }
        if let Some(code) = body.strip_prefix("geoip:") {
            // 官方 `BuildIPMatcher` 的文案：`invalid "x" > common/geodata: illegal ip rule: geoip:zzz
            // > common/geodata: failed to check code ZZZ from geoip.dat > EOF`
            let rule = IpRule::from_geoip("geoip.dat", code, rev).map_err(|e| {
                format!(
                    "invalid \"{field}\" > common/geodata: illegal ip rule: {text} > common/geodata: {e}"
                )
            })?;
            out.push(rule);
            continue;
        }
        if let Some(rest) = body
            .strip_prefix("ext:")
            .or_else(|| body.strip_prefix("ext-ip:"))
        {
            let Some((file, code)) = rest.split_once(':') else {
                return Err(format!(
                    "invalid \"{field}\": {text} > common/geodata: illegal ip rule: {text}"
                ));
            };
            let rule = IpRule::from_geoip(file, code, rev).map_err(|e| {
                format!(
                    "invalid \"{field}\" > common/geodata: illegal ip rule: {text} > common/geodata: {e}"
                )
            })?;
            out.push(rule);
            continue;
        }
        match IpRule::parse(body) {
            Ok(mut r) => {
                r.reverse = rev;
                out.push(r);
            }
            Err(e) => {
                return Err(format!(
                    "invalid \"{field}\" > common/geodata: {e} > common/geodata: unsupported address family"
                ));
            }
        }
    }
    Ok(out)
}

/// 从入站配置编译 `filter`（`tcp` 链或 `udp` 链里的 `filter` 条目）。
///
/// 官方支持任意多条 mask 串联，本批只支持 `filter`，因此同一方向出现多条 `filter`
/// 由配置校验直接拒绝（见 `main.rs::validate_finalmask`）。
pub fn from_inbound(
    inbound: &crate::config::Inbound,
    tcp: bool,
) -> Result<Option<MaskFilter>, String> {
    from_stream_settings(inbound.stream_settings.as_ref(), tcp)
}

/// 同一套规则，但只看 `streamSettings`（出站侧也用同一份配置结构）。
pub fn from_stream_settings(
    ss: Option<&crate::config::StreamSettings>,
    tcp: bool,
) -> Result<Option<MaskFilter>, String> {
    let Some(fm) = ss.and_then(|s| s.finalmask.as_ref()) else {
        return Ok(None);
    };
    let entries: Vec<&crate::config::MaskEntry> = if tcp {
        fm.tcp.iter().collect()
    } else {
        fm.udp.iter().collect()
    };
    let mut layers = Vec::new();
    for e in entries {
        if e.kind != "filter" {
            continue;
        }
        let Some(obj) = e.settings.as_ref().and_then(|v| v.as_object()) else {
            continue;
        };
        layers.push(FilterLayer {
            blocked: parse_list(obj.get("blockedSourceIPs"), "blockedSourceIPs")?,
            allowed: parse_list(obj.get("allowedSourceIPs"), "allowedSourceIPs")?,
        });
    }
    Ok(MaskFilter::from_layers(layers))
}

/// 入站 accept 的统一钩子：被 `filter` 拒绝的连接立即关闭并继续 accept，
/// 与官方 `filter.listener.Accept` 行为一致（不打日志）。
pub async fn accept_checked(
    listener: &tokio::net::TcpListener,
    filter: Option<&MaskFilter>,
) -> std::io::Result<(tokio::net::TcpStream, std::net::SocketAddr)> {
    loop {
        let (socket, peer) = listener.accept().await?;
        if filter.is_some_and(|f| f.rejects(peer.ip())) {
            drop(socket);
            continue;
        }
        return Ok((socket, peer));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn settings(v: serde_json::Value) -> Option<MaskFilter> {
        MaskFilter::from_settings(Some(&v)).unwrap()
    }

    #[test]
    fn rejects_blocked_then_allowed() {
        let f = settings(serde_json::json!({
            "blockedSourceIPs": ["127.0.0.1", "10.0.0.0/8"],
            "allowedSourceIPs": ["9.107.139.186/32"]
        }))
        .unwrap();
        assert!(f.rejects(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(f.rejects("10.1.2.3".parse().unwrap()));
        assert!(f.rejects("9.107.139.187".parse().unwrap()));
        assert!(!f.rejects("9.107.139.186".parse().unwrap()));
    }

    #[test]
    fn empty_lists_mean_no_filter() {
        let v = serde_json::json!({"blockedSourceIPs": [], "allowedSourceIPs": []});
        assert!(MaskFilter::from_settings(Some(&v)).unwrap().is_none());
        assert!(MaskFilter::from_settings(None).unwrap().is_none());
        assert!(MaskFilter::from_settings(Some(&serde_json::json!({})))
            .unwrap()
            .is_none());
    }

    #[test]
    fn allowed_only_requires_match() {
        let f = settings(serde_json::json!({"allowedSourceIPs": ["0.0.0.0/0"]})).unwrap();
        assert!(!f.rejects("1.2.3.4".parse().unwrap()));
        let f = settings(serde_json::json!({"allowedSourceIPs": ["::1/128"]})).unwrap();
        assert!(f.rejects("1.2.3.4".parse().unwrap()));
        assert!(!f.rejects("::1".parse().unwrap()));
    }

    #[test]
    fn illegal_rule_matches_official_text() {
        let v = serde_json::json!({"blockedSourceIPs": ["not-an-ip"]});
        let e = MaskFilter::from_settings(Some(&v)).unwrap_err();
        assert_eq!(
            e,
            "invalid \"blockedSourceIPs\" > common/geodata: illegal ip rule: not-an-ip > common/geodata: unsupported address family"
        );
    }

    #[test]
    fn v4_mapped_v6_is_normalized() {
        let f = settings(serde_json::json!({"blockedSourceIPs": ["127.0.0.0/8"]})).unwrap();
        assert!(f.rejects("::ffff:127.0.0.1".parse().unwrap()));
    }

    /// `ext:` 不允许跳出 asset 目录（官方同一道防线），所以这里用
    /// `XRAY_LOCATION_ASSET` 指向仓库里的 testenv/bin。
    fn geoip_ref() -> &'static str {
        std::env::set_var(
            "XRAY_LOCATION_ASSET",
            concat!(env!("CARGO_MANIFEST_DIR"), "/testenv/bin"),
        );
        "geoip:cn"
    }

    /// 从规则展开出的 CIDR 里取一个确定的 IPv4 命中样本。
    ///
    /// `geoip.dat` 随官方发版更新（26.12.22 的 CN 段已不含旧的 `1.0.1.0/24` 之类），
    /// 所以测试不能写死具体网段，只能拿「数据自己给的地址」验证命中语义。
    fn first_v4_in(rules: &[IpRule]) -> IpAddr {
        rules
            .iter()
            .flat_map(|r| r.cidrs.iter())
            .find(|(ip, _)| ip.is_ipv4())
            .map(|(ip, _)| *ip)
            .expect("geoip:cn 应展开出 IPv4 段")
    }

    /// `geoip:` / `ext:` 展开为整张 CIDR 列表：CN 段放行、非 CN 拒绝。
    #[test]
    fn geoip_rules_expand_and_match() {
        let f = settings(serde_json::json!({"allowedSourceIPs": [geoip_ref()]})).unwrap();
        let cn = first_v4_in(&f.layers[0].allowed);
        assert!(!f.rejects(cn), "{cn} 来自 geoip:cn 展开列表");
        assert!(f.rejects(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(f.rejects("8.8.8.8".parse().unwrap()));
    }

    /// `!` 前缀翻转整条规则（官方 `cutReversePrefix`）。
    #[test]
    fn bang_prefix_reverses_rule() {
        let f = settings(serde_json::json!({"blockedSourceIPs": [format!("!{}", geoip_ref())]}))
            .unwrap();
        let cn = first_v4_in(&f.layers[0].blocked);
        assert!(f.rejects("8.8.8.8".parse().unwrap()), "非 CN 命中反向规则");
        assert!(!f.rejects(cn), "{cn} 在反向规则里应被放行");
    }

    /// 一条链里多条 `filter` 是逻辑与：任一层拒绝就拒。
    #[test]
    fn multiple_filters_are_anded() {
        let json = serde_json::json!({
            "protocol": "socks",
            "port": 10808,
            "streamSettings": {"finalmask": {"tcp": [
                {"type": "filter", "settings": {"allowedSourceIPs": ["0.0.0.0/0"]}},
                {"type": "filter", "settings": {"blockedSourceIPs": ["10.0.0.0/8"]}}
            ]}}
        });
        let inbound: crate::config::Inbound = serde_json::from_value(json).unwrap();
        let f = from_inbound(&inbound, true).unwrap().unwrap();
        assert!(!f.rejects("1.2.3.4".parse().unwrap()));
        assert!(
            f.rejects("10.1.2.3".parse().unwrap()),
            "第二层 blocked 生效"
        );

        // 两层都是白名单：必须同时命中。
        let json = serde_json::json!({
            "protocol": "socks",
            "port": 10808,
            "streamSettings": {"finalmask": {"tcp": [
                {"type": "filter", "settings": {"allowedSourceIPs": ["10.0.0.0/8"]}},
                {"type": "filter", "settings": {"allowedSourceIPs": ["10.20.0.0/16"]}}
            ]}}
        });
        let inbound: crate::config::Inbound = serde_json::from_value(json).unwrap();
        let f = from_inbound(&inbound, true).unwrap().unwrap();
        assert!(!f.rejects("10.20.1.1".parse().unwrap()));
        assert!(f.rejects("10.30.1.1".parse().unwrap()));
    }
}

#[cfg(test)]
mod parse_list_gap_tests {
    use super::*;
    use serde_json::json;

    fn parse_ok(v: serde_json::Value, field: &str) -> Vec<IpRule> {
        parse_list(Some(&v), field).expect("parse_list 不应报错")
    }

    #[test]
    fn pl_none_and_null_return_empty() {
        assert!(parse_list(None, "f").unwrap().is_empty());
        assert!(parse_list(Some(&json!(null)), "f").unwrap().is_empty());
    }

    #[test]
    fn pl_non_array_rejected_with_go_type_text() {
        // 官方 `Filter` 的这两个字段是 `[]string`：非数组在 `encoding/json` 解码期报，
        // 文案带 `Go struct field`、不带 `invalid "<field>"` 前缀。
        let err = parse_list(Some(&json!("x")), "blockedSourceIPs").unwrap_err();
        assert_eq!(
            err,
            "json: cannot unmarshal string into Go struct field Filter.blockedSourceIPs of type []string"
        );

        let err = parse_list(Some(&json!({"a": 1})), "allowedSourceIPs").unwrap_err();
        assert_eq!(
            err,
            "json: cannot unmarshal object into Go struct field Filter.allowedSourceIPs of type []string"
        );
    }

    #[test]
    fn pl_array_non_string_element_rejected() {
        // 元素类型错同样在解码期报，文案带下标。
        let err = parse_list(Some(&json!([123])), "f").unwrap_err();
        assert_eq!(
            err,
            "json: cannot unmarshal number into Filter.f.0 of type string"
        );
        let err = parse_list(Some(&json!([null])), "f").unwrap_err();
        assert_eq!(
            err,
            "json: cannot unmarshal null into Filter.f.0 of type string"
        );
    }

    #[test]
    fn pl_plain_cidrs_parsed_in_order() {
        let rules = parse_ok(json!(["127.0.0.1", "10.0.0.0/8", "::1/128"]), "f");
        assert_eq!(rules.len(), 3);
        assert!(!rules[0].reverse);
        assert!(!rules[1].reverse);
        assert!(!rules[2].reverse);
    }

    #[test]
    fn pl_bang_prefix_toggles_reverse_evenly() {
        // 单个 ! 翻转。
        let one = parse_ok(json!(["!127.0.0.1"]), "f");
        assert!(one[0].reverse);
        // 两个 ! 叠翻回 false。
        let two = parse_ok(json!(["!!127.0.0.1"]), "f");
        assert!(!two[0].reverse);
        // 三个 ! 再翻成 true。
        let three = parse_ok(json!(["!!!127.0.0.1"]), "f");
        assert!(three[0].reverse);
    }

    #[test]
    fn pl_ext_prefix_without_colon_rejected() {
        // ext: / ext-ip: 后必须是 file:code，缺冒号在触达 geodata 前早退。
        let err = parse_list(Some(&json!(["ext:geoip"])), "f").unwrap_err();
        assert!(err.contains("illegal ip rule: ext:geoip"), "{err}");
        let err = parse_list(Some(&json!(["ext-ip:cn"])), "f").unwrap_err();
        assert!(err.contains("illegal ip rule: ext-ip:cn"), "{err}");
    }

    #[test]
    fn pl_invalid_plain_rule_wrapped_with_official_text() {
        let err = parse_list(Some(&json!(["not-an-ip"])), "blockedSourceIPs").unwrap_err();
        assert_eq!(
            err,
            "invalid \"blockedSourceIPs\" > common/geodata: illegal ip rule: not-an-ip > common/geodata: unsupported address family"
        );
    }

    #[test]
    fn pl_invalid_cidr_prefix_rejected() {
        // 前缀超范围（IPv4 /33）在 IpRule::parse 报 illegal ip rule，再被 parse_list 包装。
        let err = parse_list(Some(&json!(["1.2.3.4/33"])), "f").unwrap_err();
        assert!(err.contains("illegal ip rule: 1.2.3.4/33"), "{err}");
    }
}
