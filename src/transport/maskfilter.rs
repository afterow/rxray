//! `finalmask` 的 `filter` 类型（官方 `transport/internet/finalmask/filter`）。
//!
//! 官方语义：入站监听层按**来源 IP** 过滤，TCP 在 accept 之后立即 Close，
//! UDP 在读包后丢弃。判定顺序是「blocked 命中则拒；allowed 非空且不命中则拒」。
//!
//! 本模块只做规则编译与判定，accept 侧接线见 `main.rs` 各入站分支。

use std::net::IpAddr;

/// 一条 IP 规则：裸 IP（prefix 取满长度）或 CIDR。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpRule {
    base: IpAddr,
    prefix: u8,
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
        Ok(Self { base, prefix })
    }

    fn contains(&self, ip: IpAddr) -> bool {
        // `::ffff:a.b.c.d` 归一到 v4，避免双栈监听时规则失配。
        let ip = match (self.base, ip) {
            (IpAddr::V4(_), IpAddr::V6(v6)) => match v6.to_ipv4_mapped() {
                Some(v4) => IpAddr::V4(v4),
                None => return false,
            },
            _ => ip,
        };
        match (self.base, ip) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                let mask = if self.prefix == 0 {
                    0u32
                } else {
                    u32::MAX << (32 - self.prefix)
                };
                (u32::from(a) & mask) == (u32::from(b) & mask)
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                let mask = if self.prefix == 0 {
                    0u128
                } else {
                    u128::MAX << (128 - self.prefix)
                };
                (u128::from(a) & mask) == (u128::from(b) & mask)
            }
            _ => false,
        }
    }
}

/// 编译好的 `filter`：空的 blocked/allowed 表示「不过滤」。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MaskFilter {
    blocked: Vec<IpRule>,
    allowed: Vec<IpRule>,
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
        Ok(Some(Self { blocked, allowed }))
    }

    /// 官方 `filter.rejects`：blocked 命中 → 拒；allowed 非空且不命中 → 拒。
    pub fn rejects(&self, ip: IpAddr) -> bool {
        if self.blocked.iter().any(|r| r.contains(ip)) {
            return true;
        }
        !self.allowed.is_empty() && !self.allowed.iter().any(|r| r.contains(ip))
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
        return Err(format!(
            "invalid \"{field}\": json: cannot unmarshal value into Go value of type []string"
        ));
    };
    let mut out = Vec::new();
    for item in items {
        let Some(text) = item.as_str() else {
            return Err(format!(
                "invalid \"{field}\": json: cannot unmarshal value into Go value of type string"
            ));
        };
        if text.starts_with("geoip:") || text.starts_with("ext:") {
            // 官方走 `geodata.ParseIPRules`，支持 geoip/ext 引用；rxray 本批只做字面 IP/CIDR，
            // 显式拒绝而不是静默跳过（否则等于没装过滤器）。
            return Err(format!(
                "invalid \"{field}\": {text}: geoip/ext rules are not implemented (rxray supports literal IP/CIDR)"
            ));
        }
        match IpRule::parse(text) {
            Ok(r) => out.push(r),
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
    for e in entries {
        if e.kind == "filter" {
            return MaskFilter::from_settings(e.settings.as_ref());
        }
    }
    Ok(None)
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
}
