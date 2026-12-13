//! Windows `autoSystemWfpBlockLeak` 的规则规划层（官方
//! `proxy/tun/tun_windows_wfp.go` 的纯逻辑部分）。
//!
//! 这里不碰 FFI：把展开后的值解析成 `Leak`，按官方四层 ALE + 七档权重生成
//! `FilterSpec`。真正的 `FwpmEngineOpen0`/`FwpmFilterAdd0` 由 Windows TUN
//! 后端在拿到 LUID 后消费这些 spec；本机没有 Wintun，先让规则可单测。

#![allow(dead_code)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// 一个 CIDR；`bits` 已按掩码归一。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Prefix {
    addr: IpAddr,
    bits: u8,
}

impl Prefix {
    pub(crate) fn parse(text: &str) -> Option<Prefix> {
        let (addr, bits) = text.split_once('/')?;
        let addr: IpAddr = addr.parse().ok()?;
        let bits: u8 = bits.parse().ok()?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        if bits > max {
            return None;
        }
        Some(Prefix {
            addr: mask_addr(addr, bits),
            bits,
        })
    }

    fn all(ipv6: bool) -> Prefix {
        if ipv6 {
            Prefix {
                addr: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                bits: 0,
            }
        } else {
            Prefix {
                addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                bits: 0,
            }
        }
    }

    fn is_ipv6(self) -> bool {
        self.addr.is_ipv6()
    }

    /// `FWP_V4_ADDR_AND_MASK` 的 `(addr, mask)`，主机字节序。
    pub(crate) fn v4_addr_mask(self) -> Option<(u32, u32)> {
        match self.addr {
            IpAddr::V4(a) => Some((u32::from(a), v4_mask(self.bits))),
            _ => None,
        }
    }

    /// `FWP_V6_ADDR_AND_MASK` 的 `(addr, prefixLength)`。
    pub(crate) fn v6_addr_mask(self) -> Option<([u8; 16], u8)> {
        match self.addr {
            IpAddr::V6(a) => Some((a.octets(), self.bits)),
            _ => None,
        }
    }

    pub(crate) fn contains(self, addr: IpAddr) -> bool {
        match (self.addr, addr) {
            (IpAddr::V4(net), IpAddr::V4(a)) => {
                let mask = v4_mask(self.bits);
                (u32::from(net) & mask) == (u32::from(a) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(a)) => {
                let (net, a) = (u128::from(net), u128::from(a));
                let mask = v6_mask(self.bits);
                (net & mask) == (a & mask)
            }
            _ => false,
        }
    }

    fn overlaps(self, other: Prefix) -> bool {
        if self.is_ipv6() != other.is_ipv6() {
            return false;
        }
        let bits = self.bits.min(other.bits);
        let (a, b) = (mask_addr(self.addr, bits), mask_addr(other.addr, bits));
        a == b
    }
}

fn v4_mask(bits: u8) -> u32 {
    if bits == 0 {
        0
    } else {
        u32::MAX << (32 - bits)
    }
}

fn v6_mask(bits: u8) -> u128 {
    if bits == 0 {
        0
    } else {
        u128::MAX << (128 - bits)
    }
}

fn mask_addr(addr: IpAddr, bits: u8) -> IpAddr {
    match addr {
        IpAddr::V4(a) => IpAddr::V4(Ipv4Addr::from(u32::from(a) & v4_mask(bits))),
        IpAddr::V6(a) => IpAddr::V6(Ipv6Addr::from(u128::from(a) & v6_mask(bits))),
    }
}

/// `autoSystemWfpBlockLeak` 的一个值。
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Leak {
    pub(crate) prefix: Option<Prefix>,
    pub(crate) name: String,
    pub(crate) low: u16,
    pub(crate) high: u16,
}

impl Leak {
    /// 与官方 `parseLeak` 同口径；值来自 `expand_wfp_block_leak`，已经小写。
    pub(crate) fn parse(value: &str) -> Option<Leak> {
        let value = value.trim().to_ascii_lowercase();
        let (prefix, rest) = if let Some(inner) = value.strip_prefix('[') {
            let (cidr, rest) = inner.split_once("]:")?;
            (Some(Prefix::parse(cidr)?), rest.to_string())
        } else if let Some((cidr, rest)) = value.split_once(':') {
            if cidr.contains('/') {
                (Some(Prefix::parse(cidr)?), rest.to_string())
            } else {
                (None, value.clone())
            }
        } else {
            (None, value.clone())
        };
        if let Some(p) = prefix {
            // IPv4-mapped IPv6 在 Windows 侧按 IPv4 判定，官方直接拒绝。
            if let IpAddr::V6(v6) = p.addr {
                if v6.to_ipv4_mapped().is_some() {
                    return None;
                }
            }
        }
        let (name, ports) = match rest.split_once('/') {
            Some((name, ports)) => (name.to_string(), Some(ports.to_string())),
            None => (rest.clone(), None),
        };
        let mut leak = Leak {
            prefix,
            name: String::new(),
            low: 0,
            high: 0,
        };
        let ports = match name.as_str() {
            "tcp" | "udp" => {
                leak.name = name;
                match ports {
                    Some(p) => p,
                    None => return Some(leak),
                }
            }
            "dns" | "windnsclient" | "misconfigtun" | "all" | "allexceptlan" | "icmp" => {
                if ports.is_some() {
                    return None;
                }
                leak.name = name;
                return Some(leak);
            }
            _ => {
                if ports.is_some() {
                    return None;
                }
                name
            }
        };
        let (low, high) = match ports.split_once('-') {
            Some((low, high)) => (low.parse::<u16>().ok()?, high.parse::<u16>().ok()?),
            None => {
                let v = ports.parse::<u16>().ok()?;
                (v, v)
            }
        };
        if low == 0 || high < low {
            return None;
        }
        if !leak.name.is_empty() || low != 1 || high != 65535 {
            leak.low = low;
            leak.high = high;
        }
        Some(leak)
    }

    fn over(&self, ipv6: bool) -> Option<Prefix> {
        match self.prefix {
            None => Some(Prefix::all(ipv6)),
            Some(p) if p.is_ipv6() == ipv6 => Some(p),
            Some(_) => None,
        }
    }

    fn covers(&self, protocol: &str, port: u16) -> bool {
        match self.name.as_str() {
            "all" => true,
            "" => self.low == 0 || (self.low <= port && port <= self.high),
            name if name == protocol => self.low == 0 || (self.low <= port && port <= self.high),
            _ => false,
        }
    }
}

/// 官方 `lanPrefixes`：`allexceptlan` 留给本地网络的地址。
const LAN_PREFIXES: &[&str] = &[
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "224.0.0.0/4",
    "255.255.255.255/32",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];

fn lan_prefixes() -> Vec<Prefix> {
    LAN_PREFIXES
        .iter()
        .filter_map(|s| Prefix::parse(s))
        .collect()
}

fn lan_within(prefixes: &[Prefix]) -> Vec<Prefix> {
    let mut out = Vec::new();
    for lan in lan_prefixes() {
        for p in prefixes {
            if !p.overlaps(lan) {
                continue;
            }
            let part = if p.bits > lan.bits { *p } else { lan };
            if !out.contains(&part) {
                out.push(part);
            }
        }
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Layer {
    AuthConnectV4,
    RecvAcceptV4,
    AuthConnectV6,
    RecvAcceptV6,
}

impl Layer {
    fn ipv6(self) -> bool {
        matches!(self, Layer::AuthConnectV6 | Layer::RecvAcceptV6)
    }

    fn via(self) -> Via {
        match self {
            Layer::AuthConnectV4 | Layer::AuthConnectV6 => Via::Nexthop,
            Layer::RecvAcceptV4 | Layer::RecvAcceptV6 => Via::Arrival,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Via {
    Nexthop,
    Arrival,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Action {
    Block,
    Permit,
}

/// FFI 执行器要翻译的条件；`SelfAppId` / `DnsClientSid` 需要 Windows 侧句柄。
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Cond {
    Protocol(u8),
    LocalPort(u16),
    RemotePort(u16),
    RemotePortRange(u16, u16),
    RemoteAddr(Prefix),
    RemoteAddr16([u8; 16]),
    LocalInterface(u64),
    NexthopInterface(u64),
    ArrivalInterface(u64),
    Loopback,
    SelfAppId,
    DnsClientSid,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FilterSpec {
    pub(crate) layer: Layer,
    pub(crate) name: String,
    pub(crate) flags: u32,
    pub(crate) action: Action,
    pub(crate) weight: u8,
    pub(crate) conditions: Vec<Cond>,
}

const WEIGHT_ALL_EXCEPT_LAN: u8 = 0;
const WEIGHT_LAN: u8 = 1;
const WEIGHT_DNS_CLIENT: u8 = 2;
const WEIGHT_LOCAL_LINK: u8 = 3;
const WEIGHT_BLOCK: u8 = 4;
const WEIGHT_PERMIT: u8 = 5;
const WEIGHT_SELF: u8 = 6;

const FLAG_CLEAR_ACTION_RIGHT: u32 = 8;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const IPPROTO_ICMP: u8 = 1;
const IPPROTO_ICMPV6: u8 = 58;

const DHCPV6_SERVERS: [u8; 16] = [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0, 0x02];

fn remote(prefixes: &[Prefix]) -> Vec<Cond> {
    if prefixes.iter().any(|p| p.bits == 0) {
        return Vec::new();
    }
    prefixes.iter().map(|p| Cond::RemoteAddr(*p)).collect()
}

fn to_ports(leak: &Leak) -> Vec<Cond> {
    match (leak.low, leak.high) {
        (0, _) => Vec::new(),
        (low, high) if low == high => vec![Cond::RemotePort(low)],
        (low, high) => vec![Cond::RemotePortRange(low, high)],
    }
}

fn prefixes_named(block: &[Leak], name: &str, ipv6: bool) -> Vec<Prefix> {
    block
        .iter()
        .filter(|l| l.name == name)
        .filter_map(|l| l.over(ipv6))
        .collect()
}

fn has_name(block: &[Leak], name: &str) -> bool {
    block.iter().any(|l| l.name == name)
}

/// 按官方 `blockLeaks` 的 `addLeakFilters` 生成过滤器。
///
/// `luid` 是 TUN 适配器的 64 位 LUID（`WintunGetAdapterLUID` 的低 64 位）；
/// `route4`/`route6` 表示该 IP 版本有路由指向 TUN，供 `misconfigtun` 使用。
pub(crate) fn plan_block(
    leaks: &[String],
    luid: u64,
    route4: bool,
    route6: bool,
) -> Vec<FilterSpec> {
    let mut block: Vec<Leak> = Vec::new();
    for value in leaks {
        let mut l = match Leak::parse(value) {
            Some(l) => l,
            None => continue,
        };
        if l.name == "misconfigtun" {
            let mut unrouted4 = !route4;
            let mut unrouted6 = !route6;
            if let Some(p) = l.prefix {
                unrouted4 = unrouted4 && !p.is_ipv6();
                unrouted6 = unrouted6 && p.is_ipv6();
            }
            if !unrouted4 && !unrouted6 {
                continue;
            }
            match l.prefix {
                None if !unrouted4 => l.prefix = Some(Prefix::all(true)),
                None if !unrouted6 => l.prefix = Some(Prefix::all(false)),
                _ => {}
            }
        }
        if !block.contains(&l) {
            block.push(l);
        }
    }

    let mut specs = Vec::new();
    let add = |specs: &mut Vec<FilterSpec>,
               layer: Layer,
               name: &str,
               flags: u32,
               action: Action,
               weight: u8,
               conditions: Vec<Cond>| {
        specs.push(FilterSpec {
            layer,
            name: name.to_string(),
            flags,
            action,
            weight,
            conditions,
        });
    };

    let self_cond = vec![Cond::SelfAppId];
    for layer in [
        Layer::AuthConnectV4,
        Layer::RecvAcceptV4,
        Layer::AuthConnectV6,
        Layer::RecvAcceptV6,
    ] {
        add(
            &mut specs,
            layer,
            "permit Xray",
            if matches!(layer, Layer::AuthConnectV4 | Layer::AuthConnectV6) {
                FLAG_CLEAR_ACTION_RIGHT
            } else {
                0
            },
            Action::Permit,
            WEIGHT_SELF,
            self_cond.clone(),
        );

        let mut permits: Vec<(&str, Vec<Cond>)> = Vec::new();
        permits.push(("loopback", vec![Cond::Loopback]));
        if !layer.ipv6() {
            permits.push((
                "DHCP",
                vec![
                    Cond::Protocol(IPPROTO_UDP),
                    Cond::LocalPort(68),
                    Cond::RemotePort(67),
                ],
            ));
        } else {
            let mut discovery = vec![Cond::Protocol(IPPROTO_ICMPV6)];
            for typ in [130u16, 131, 132, 133, 134, 135, 136, 137, 143] {
                discovery.push(Cond::LocalPort(typ));
            }
            discovery.push(Cond::RemotePort(0));
            permits.push(("IPv6 neighbor and multicast listener discovery", discovery));
            permits.push((
                "DHCPv6",
                vec![
                    Cond::Protocol(IPPROTO_UDP),
                    Cond::LocalPort(546),
                    Cond::RemotePort(547),
                    Cond::RemoteAddr16(DHCPV6_SERVERS),
                ],
            ));
        }

        let through = vec![
            Cond::LocalInterface(luid),
            match layer.via() {
                Via::Nexthop => Cond::NexthopInterface(luid),
                Via::Arrival => Cond::ArrivalInterface(luid),
            },
        ];
        add(
            &mut specs,
            layer,
            "permit through the TUN",
            if matches!(layer, Layer::AuthConnectV4 | Layer::AuthConnectV6) {
                FLAG_CLEAR_ACTION_RIGHT
            } else {
                0
            },
            Action::Permit,
            WEIGHT_PERMIT,
            through,
        );
        for (name, conds) in permits {
            add(
                &mut specs,
                layer,
                &format!("permit {name}"),
                0,
                Action::Permit,
                WEIGHT_PERMIT,
                conds,
            );
        }

        for leak in &block {
            let Some(prefix) = leak.over(layer.ipv6()) else {
                continue;
            };
            let protocols: Vec<u8> = match leak.name.as_str() {
                "tcp" => vec![IPPROTO_TCP],
                "udp" => vec![IPPROTO_UDP],
                "" => vec![IPPROTO_TCP, IPPROTO_UDP],
                "icmp" => vec![if layer.ipv6() {
                    IPPROTO_ICMPV6
                } else {
                    IPPROTO_ICMP
                }],
                "all" | "misconfigtun" => Vec::new(),
                _ => continue,
            };
            let mut conds: Vec<Cond> = protocols.into_iter().map(Cond::Protocol).collect();
            conds.extend(to_ports(leak));
            conds.extend(remote(&[prefix]));
            add(
                &mut specs,
                layer,
                &format!("block {}", leak.name),
                0,
                Action::Block,
                WEIGHT_BLOCK,
                conds,
            );
        }

        let all_except_lan = prefixes_named(&block, "allexceptlan", layer.ipv6());
        if !all_except_lan.is_empty() {
            let lan = lan_within(&all_except_lan);
            if !lan.is_empty() {
                add(
                    &mut specs,
                    layer,
                    "permit the local network",
                    0,
                    Action::Permit,
                    WEIGHT_LAN,
                    remote(&lan),
                );
            }
            add(
                &mut specs,
                layer,
                "block allexceptlan",
                0,
                Action::Block,
                WEIGHT_ALL_EXCEPT_LAN,
                remote(&all_except_lan),
            );
        }
    }

    if has_name(&block, "windnsclient") {
        for layer in [Layer::AuthConnectV4, Layer::AuthConnectV6] {
            let prefixes = prefixes_named(&block, "windnsclient", layer.ipv6());
            if prefixes.is_empty() {
                continue;
            }
            let lan = lan_within(&[Prefix::all(layer.ipv6())]);
            let mut permit = vec![
                Cond::DnsClientSid,
                Cond::RemotePort(5353),
                Cond::RemotePort(5355),
            ];
            permit.extend(remote(&lan));
            add(
                &mut specs,
                layer,
                "permit the DNS Client service's mDNS and LLMNR",
                0,
                Action::Permit,
                WEIGHT_LOCAL_LINK,
                permit,
            );
            let mut block_conds = vec![Cond::DnsClientSid];
            block_conds.extend(remote(&prefixes));
            add(
                &mut specs,
                layer,
                "block the DNS Client service",
                0,
                Action::Block,
                WEIGHT_DNS_CLIENT,
                block_conds,
            );
        }
    }
    specs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_expanded_values() {
        let l = Leak::parse("tcp/853").unwrap();
        assert_eq!(l.name, "tcp");
        assert_eq!((l.low, l.high), (853, 853));
        let l = Leak::parse("[::/0]:all").unwrap();
        assert!(l.prefix.unwrap().is_ipv6());
        assert_eq!(l.name, "all");
        let l = Leak::parse("10.0.0.0/8:53").unwrap();
        assert_eq!(l.prefix.unwrap().bits, 8);
        assert_eq!(l.low, 53);
        assert!(Leak::parse("tcp/0").is_none());
        assert!(Leak::parse("dns/53").is_none());
    }

    #[test]
    fn plan_all_covers_both_families() {
        let specs = plan_block(&["all".to_string()], 7, true, true);
        let v4: Vec<_> = specs.iter().filter(|s| !s.layer.ipv6()).collect();
        let v6: Vec<_> = specs.iter().filter(|s| s.layer.ipv6()).collect();
        // 每个 v4 层 5 条、每个 v6 层 6 条，两个层各一份。
        assert_eq!(v4.len(), 10);
        assert_eq!(v6.len(), 12);
        assert!(v4
            .iter()
            .any(|s| s.weight == WEIGHT_SELF && s.action == Action::Permit));
        assert!(v4
            .iter()
            .any(|s| s.name == "block all" && s.action == Action::Block));
        assert_eq!(v6.iter().filter(|s| s.weight == WEIGHT_PERMIT).count(), 8);
    }

    #[test]
    fn plan_allexceptlan_splits_lan() {
        let specs = plan_block(&["allexceptlan".to_string()], 7, true, true);
        let names: Vec<_> = specs.iter().map(|s| s.name.as_str()).collect();
        assert!(names.contains(&"permit the local network"));
        assert!(names.contains(&"block allexceptlan"));
        let permit = specs
            .iter()
            .find(|s| s.name == "permit the local network")
            .unwrap();
        assert!(permit
            .conditions
            .iter()
            .any(|c| matches!(c, Cond::RemoteAddr(_))));
        // 没有 CIDR 的 allexceptlan 就是「全部地址」，block 不再挂地址条件。
        let block = specs
            .iter()
            .find(|s| s.name == "block allexceptlan")
            .unwrap();
        assert!(!block
            .conditions
            .iter()
            .any(|c| matches!(c, Cond::RemoteAddr(_))));
    }

    #[test]
    fn plan_dns_client_has_sid_rule() {
        let specs = plan_block(&["windnsclient".to_string()], 7, true, true);
        let spec = specs
            .iter()
            .find(|s| s.name == "block the DNS Client service")
            .unwrap();
        assert_eq!(spec.weight, WEIGHT_DNS_CLIENT);
        assert!(spec.conditions.contains(&Cond::DnsClientSid));
        assert!(specs.iter().any(|s| s.name.contains("mDNS")));
    }

    #[test]
    fn misconfig_blocks_only_unrouted_family() {
        // IPv4 有路由、IPv6 没有：只补一条 IPv6 的 block all。
        let specs = plan_block(&["misconfigtun".to_string()], 7, true, false);
        let block: Vec<_> = specs
            .iter()
            .filter(|s| s.name == "block misconfigtun")
            .collect();
        assert_eq!(block.len(), 2); // 两个 IPv6 层
        assert!(block.iter().all(|s| s.layer.ipv6()));
        // 两族都有路由：misconfigtun 不生成任何 block。
        let specs = plan_block(&["misconfigtun".to_string()], 7, true, true);
        assert!(!specs.iter().any(|s| s.name == "block misconfigtun"));
    }

    #[test]
    fn plan_without_leaks_keeps_base_permits() {
        // 官方即使 block 为空也会装 self + TUN + loopback/DHCP 这些底条。
        assert_eq!(plan_block(&[], 7, true, true).len(), 18);
    }

    #[test]
    fn prefix_parse_normalizes_and_validates() {
        let p = Prefix::parse("192.168.1.100/24").unwrap();
        assert_eq!(p.addr, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 0)));
        assert_eq!(p.bits, 24);
        let (addr, mask) = p.v4_addr_mask().unwrap();
        assert_eq!(addr, 0xC0A8_0100);
        assert_eq!(mask, 0xFFFF_FF00);

        let p6 = Prefix::parse("2001:db8::1234/64").unwrap();
        assert_eq!(
            p6.addr,
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0))
        );
        let (bytes, bits) = p6.v6_addr_mask().unwrap();
        assert_eq!(bits, 64);
        assert_eq!(&bytes[0..4], &[0x20, 0x01, 0x0d, 0xb8]);

        assert!(Prefix::parse("10.0.0.0/33").is_none());
        assert!(Prefix::parse("2001:db8::/129").is_none());
        assert!(Prefix::parse("not-ip/24").is_none());
        assert!(Prefix::parse("1.2.3.4").is_none());
        assert!(Prefix::parse("1.2.3.4/xx").is_none());
    }

    #[test]
    fn mask_functions_boundaries() {
        assert_eq!(v4_mask(0), 0);
        assert_eq!(v4_mask(1), 0x8000_0000);
        assert_eq!(v4_mask(24), 0xFFFF_FF00);
        assert_eq!(v4_mask(32), 0xFFFF_FFFF);
        assert_eq!(v6_mask(0), 0);
        assert_eq!(v6_mask(64), 0xFFFF_FFFF_FFFF_FFFF_0000_0000_0000_0000);
        assert_eq!(v6_mask(128), u128::MAX);

        assert_eq!(
            mask_addr(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100)), 24),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 0))
        );
        assert_eq!(
            mask_addr(
                IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)),
                64
            ),
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0))
        );
    }

    #[test]
    fn prefix_contains_and_overlaps() {
        let net = Prefix::parse("10.0.0.0/8").unwrap();
        assert!(net.contains("10.1.2.3".parse().unwrap()));
        assert!(net.contains("10.255.255.255".parse().unwrap()));
        assert!(!net.contains("11.0.0.1".parse().unwrap()));
        // 跨族不匹配
        assert!(!net.contains("2001:db8::1".parse().unwrap()));

        let v6 = Prefix::parse("fc00::/7").unwrap();
        assert!(v6.contains("fd00::1".parse().unwrap()));
        assert!(!v6.contains("2001:db8::1".parse().unwrap()));

        // overlaps：同族前缀相交
        let a = Prefix::parse("10.0.0.0/8").unwrap();
        let b = Prefix::parse("10.1.0.0/16").unwrap();
        assert!(a.overlaps(b));
        let c = Prefix::parse("192.168.0.0/16").unwrap();
        assert!(!a.overlaps(c));
        // 跨族不相交
        assert!(!a.overlaps(Prefix::parse("fc00::/7").unwrap()));
    }

    #[test]
    fn leak_parse_extended_branches() {
        // 裸端口：name 为空、端口落到 low/high
        let l = Leak::parse("53").unwrap();
        assert_eq!(l.name, "");
        assert_eq!((l.low, l.high), (53, 53));
        let l = Leak::parse("10-20").unwrap();
        assert_eq!((l.low, l.high), (10, 20));

        // 协议带端口
        let l = Leak::parse("udp/53").unwrap();
        assert_eq!(l.name, "udp");
        assert_eq!((l.low, l.high), (53, 53));

        // 全端口范围在本实现中保留
        let l = Leak::parse("tcp/1-65535").unwrap();
        assert_eq!(l.name, "tcp");
        assert_eq!((l.low, l.high), (1, 65535));

        // CIDR 前缀 + IPv6 括号
        let l = Leak::parse("192.168.1.0/24:tcp/80").unwrap();
        assert!(l.prefix.is_some());
        assert_eq!(l.name, "tcp");
        let l = Leak::parse("[2001:db8::/64]:udp/53").unwrap();
        assert!(l.prefix.unwrap().is_ipv6());

        // 非法输入
        assert!(Leak::parse("tcp/100-50").is_none()); // 区间倒置
        assert!(Leak::parse("tcp/70000").is_none()); // 超 u16
                                                     // /96 以上才会在掩码后保留 ::ffff: 前缀并触发 v4-mapped 拒绝
        assert!(Leak::parse("[::ffff:1.2.3.4/96]:tcp/80").is_none());
        assert!(Leak::parse("not-a-cidr:tcp/80").is_none());
    }

    #[test]
    fn leak_covers_protocol_and_port() {
        let all = Leak::parse("all").unwrap();
        assert!(all.covers("tcp", 1));
        assert!(all.covers("udp", 65535));

        let tcp80 = Leak::parse("tcp/80").unwrap();
        assert!(tcp80.covers("tcp", 80));
        assert!(!tcp80.covers("tcp", 81));
        assert!(!tcp80.covers("udp", 80));

        let p53 = Leak::parse("53").unwrap();
        assert!(p53.covers("udp", 53));
        assert!(p53.covers("tcp", 53)); // name 为空时不区分协议
        assert!(!p53.covers("udp", 54));

        let tcp_range = Leak::parse("tcp/100-200").unwrap();
        assert!(tcp_range.covers("tcp", 100));
        assert!(tcp_range.covers("tcp", 200));
        assert!(!tcp_range.covers("tcp", 99));
        assert!(!tcp_range.covers("tcp", 201));
    }

    #[test]
    fn lan_prefixes_and_within() {
        let lans = lan_prefixes();
        assert_eq!(lans.len(), 9);
        assert!(lans.iter().any(|p| p.contains("10.1.2.3".parse().unwrap())));
        assert!(lans
            .iter()
            .any(|p| p.contains("192.168.1.1".parse().unwrap())));
        assert!(lans.iter().any(|p| p.contains("fd00::1".parse().unwrap())));

        // 与 LAN 重叠的细前缀被保留（取更细的 p）
        let fine = vec![Prefix::parse("10.1.2.0/24").unwrap()];
        let within = lan_within(&fine);
        assert_eq!(within.len(), 1);
        assert_eq!(within[0].bits, 24);

        // 与 LAN 同宽时取 LAN 前缀
        let same = vec![Prefix::parse("10.0.0.0/8").unwrap()];
        let within = lan_within(&same);
        assert_eq!(within.len(), 1);
        assert_eq!(within[0].bits, 8);
        assert_eq!(within[0].addr, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)));

        // 不重叠返回空
        let outside = vec![Prefix::parse("8.8.8.0/24").unwrap()];
        assert!(lan_within(&outside).is_empty());

        // 去重
        let dup = vec![
            Prefix::parse("10.1.2.0/24").unwrap(),
            Prefix::parse("10.1.2.0/24").unwrap(),
        ];
        assert_eq!(lan_within(&dup).len(), 1);
    }

    fn mk_leak(name: &str, prefix: Option<Prefix>, low: u16, high: u16) -> Leak {
        Leak {
            prefix,
            name: name.to_string(),
            low,
            high,
        }
    }

    #[test]
    fn remote_returns_empty_when_any_zero_prefix() {
        assert!(remote(&[]).is_empty());
        let p1 = Prefix::parse("10.0.0.0/24").unwrap();
        let p2 = Prefix::parse("192.168.1.0/24").unwrap();
        let v = remote(&[p1, p2]);
        assert_eq!(v, vec![Cond::RemoteAddr(p1), Cond::RemoteAddr(p2)]);
        // 任一 bits=0（默认路由）即整体不挂地址条件。
        let zero = Prefix::parse("0.0.0.0/0").unwrap();
        assert!(remote(&[p1, zero, p2]).is_empty());
    }

    #[test]
    fn to_ports_maps_zero_single_and_range() {
        let none = mk_leak("", None, 0, 0);
        assert!(to_ports(&none).is_empty());
        let single = mk_leak("tcp", None, 853, 853);
        assert_eq!(to_ports(&single), vec![Cond::RemotePort(853)]);
        let range = mk_leak("tcp", None, 1000, 2000);
        assert_eq!(to_ports(&range), vec![Cond::RemotePortRange(1000, 2000)]);
        let full = mk_leak("tcp", None, 1, 65535);
        assert_eq!(to_ports(&full), vec![Cond::RemotePortRange(1, 65535)]);
    }

    #[test]
    fn prefixes_named_filters_name_and_family() {
        let v4 = Prefix::parse("10.0.0.0/24").unwrap();
        let v6 = Prefix::parse("2001:db8::/64").unwrap();
        let block = vec![
            mk_leak("tcp", Some(v4), 1, 65535),
            mk_leak("tcp", Some(v6), 1, 65535),
            mk_leak("udp", Some(v4), 53, 53),
            mk_leak("tcp", None, 0, 0),
        ];
        let tcp_v4 = prefixes_named(&block, "tcp", false);
        // v4 显式前缀 + 无 CIDR 的 all（v4 族）；v6 被族过滤，udp 被 name 过滤。
        assert_eq!(tcp_v4.len(), 2);
        assert!(tcp_v4.contains(&v4));
        assert!(tcp_v4.iter().any(|p| p.bits == 0));
        let tcp_v6 = prefixes_named(&block, "tcp", true);
        assert_eq!(tcp_v6.len(), 2);
        assert!(tcp_v6.contains(&v6));
        assert!(tcp_v6.iter().any(|p| p.bits == 0));
        assert!(prefixes_named(&block, "icmp", false).is_empty());
    }

    #[test]
    fn has_name_detects_presence() {
        let block = vec![mk_leak("tcp", None, 0, 0), mk_leak("udp", None, 0, 0)];
        assert!(has_name(&block, "tcp"));
        assert!(has_name(&block, "udp"));
        assert!(!has_name(&block, "icmp"));
        assert!(!has_name(&[], "tcp"));
    }
}
