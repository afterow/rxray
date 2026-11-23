//! Client-side routing: official `routing.rules` with field matching
//! (domain / ip / port / network / inboundTag) and `block` / `direct` /
//! named-outbound actions.

use crate::config::{Config, RoutingRule};

#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    Block,
    Direct,
    Proxy(String),
    /// Resolved by main via `Router::pick_balancer` (random / leastLoad).
    Balancer(String),
}

struct Rule {
    domains: Vec<String>,
    nets: Vec<(std::net::IpAddr, u8)>,
    ips: Vec<std::net::IpAddr>,
    ports: Vec<(u16, u16)>,
    network: Option<String>,
    inbound_tags: Vec<String>,
    outbound: String,
}

pub struct Router {
    rules: Vec<Rule>,
    default: String,
    balancers: Vec<(String, Vec<String>, String)>,
}

impl Router {
    pub fn from_config(cfg: &Config) -> Option<Router> {
        let routing = cfg.routing.as_ref()?;
        if routing.rules.is_empty() {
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
                )
            })
            .collect();
        let rules: Vec<Rule> = routing
            .rules
            .iter()
            .filter_map(|r: &RoutingRule| {
                let outbound = match (r.outbound_tag.clone(), r.balancer_tag.clone()) {
                    (Some(t), _) => t,
                    (None, Some(b)) => format!("@balancer:{b}"),
                    (None, None) => return None,
                };
                Some(Rule {
                    domains: r.domain.clone(),
                    nets: r.ip.iter().filter_map(|s| parse_cidr(s)).collect(),
                    ips: r.ip.iter().filter_map(|s| s.parse().ok()).collect(),
                    ports: r.port.as_deref().map(parse_ports).unwrap_or_default(),
                    network: r.network.clone(),
                    inbound_tags: r.inbound_tag.clone().unwrap_or_default(),
                    outbound,
                })
            })
            .collect();
        if rules.is_empty() {
            None
        } else {
            let default = cfg
                .outbounds
                .iter()
                .find(|o| o.protocol == "vless")
                .and_then(|o| o.tag.clone())
                .unwrap_or_else(|| "proxy0".to_string());
            Some(Router { rules, default, balancers })
        }
    }

    /// First matching rule wins, exactly like xray's rule list.
    pub fn route(&self, host: &str, port: u16, network: &str, inbound_tag: &str) -> Action {
        for rule in &self.rules {
            if !rule.inbound_tags.is_empty() && !rule.inbound_tags.iter().any(|t| t == inbound_tag) {
                continue;
            }
            if let Some(n) = &rule.network {
                if n != network {
                    continue;
                }
            }
            if !rule.ports.is_empty() && !rule.ports.iter().any(|(lo, hi)| port >= *lo && port <= *hi) {
                continue;
            }
            // xray ANDs the field conditions: every specified field must hit,
            // while a field that is absent imposes nothing. This also lets
            // port-only / network-only / inboundTag-only rules match.
            let domain_ok = rule.domains.is_empty()
                || rule.domains.iter().any(|p| domain_match(p, host));
            let ip_ok = if rule.ips.is_empty() && rule.nets.is_empty() {
                true
            } else {
                host.parse::<std::net::IpAddr>()
                    .map(|ip| {
                        rule.ips.contains(&ip)
                            || rule.nets.iter().any(|(net, len)| ip_in_net(ip, *net, *len))
                    })
                    .unwrap_or(false)
            };
            if domain_ok && ip_ok {
                return match rule.outbound.as_str() {
                    "block" => Action::Block,
                    "direct" => Action::Direct,
                    tag if tag.starts_with("@balancer:") => {
                        Action::Balancer(tag["@balancer:".len()..].to_string())
                    }
                    tag => Action::Proxy(tag.to_string()),
                };
            }
        }
        Action::Proxy(self.default.clone())
    }

    /// Candidate outbound tags for a balancer, in selector order.
    pub fn balancer_candidates(&self, tag: &str) -> (Vec<String>, String) {
        for (t, sel, strategy) in &self.balancers {
            if t == tag {
                return (sel.clone(), strategy.clone());
            }
        }
        (Vec::new(), "random".into())
    }
}

fn domain_match(pattern: &str, host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    let host = host.trim_end_matches('.');
    let (kind, pat) = if let Some(p) = pattern.strip_prefix("domain:") {
        ("domain", p)
    } else if let Some(p) = pattern.strip_prefix("full:") {
        ("full", p)
    } else if let Some(p) = pattern.strip_prefix("keyword:") {
        ("keyword", p)
    } else if let Some(p) = pattern.strip_prefix("regexp:") {
        ("regexp", p)
    } else {
        ("domain", pattern)
    };
    let pat = pat.to_ascii_lowercase();
    if kind == "regexp" {
        return regex::Regex::new(&pat).map(|re| re.is_match(&host)).unwrap_or(false);
    }
    match kind {
        "full" => host == pat,
        "keyword" => host.contains(&pat),
        // xray's plain strings and `domain:` both match the domain and its subdomains.
        _ => host == pat || host.ends_with(&format!(".{pat}")),
    }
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
            let mask = if len == 0 { 0 } else { u32::MAX << (32 - len as u32) };
            (u32::from(a) & mask) == (u32::from(b) & mask)
        }
        (std::net::IpAddr::V6(a), std::net::IpAddr::V6(b)) => {
            let mask = if len == 0 { 0 } else { u128::MAX << (128 - len as u32) };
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

    #[test]
    fn port_only_and_balancer_rules() {
        let cfg: Config = serde_json::from_str(r#"{
            "inbounds": [{"protocol":"socks","port":1080,"tag":"socks-in"}],
            "outbounds": [{"protocol":"vless","tag":"proxy-a"},{"protocol":"vless","tag":"proxy-b"}],
            "routing": {"balancers":[{"tag":"lb","selector":["proxy-a","proxy-b"],"strategy":{"type":"random"}}],
                        "rules":[{"port":"443","balancerTag":"lb"},{"port":"80","outboundTag":"block"}]}
        }"#).unwrap();
        let r = Router::from_config(&cfg).unwrap();
        assert_eq!(r.route("anything.test", 443, "tcp", "socks-in"), Action::Balancer("lb".into()));
        assert_eq!(r.route("anything.test", 80, "tcp", "socks-in"), Action::Block);
        assert_eq!(r.balancer_candidates("lb").1, "random");
    }

    #[test]
    fn domain_and_ip_matching() {
        assert!(domain_match("domain:example.com", "a.example.com"));
        assert!(domain_match("example.com", "example.com"));
        assert!(!domain_match("domain:example.com", "badexample.com"));
        assert!(domain_match("full:a.example.com", "a.example.com"));
        assert!(domain_match("keyword:tracker", "x.tracker.io"));
        assert!(domain_match("regexp:^ads\\.", "ads.example"));
        assert!(ip_in_net("10.1.2.3".parse().unwrap(), "10.1.0.0".parse().unwrap(), 16));
        assert!(!ip_in_net("10.2.2.3".parse().unwrap(), "10.1.0.0".parse().unwrap(), 16));
        assert_eq!(parse_ports("80,443,1000-2000"), vec![(80, 80), (443, 443), (1000, 2000)]);
    }
}

