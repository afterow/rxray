//! Minimal DNS resolver for the client: `dns.servers` over UDP, A/AAAA only,
//! with a TTL cache. Enough for `domainStrategy: IPIfNonMatch` / `UseIP`.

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

    /// 官方 `StaticHosts.lookup`：命中的条目 OR 起来，遇到 `#rcode` 直接返回。
    fn lookup(&self, host: &str, qtype: u16) -> Option<Result<Vec<IpAddr>, u16>> {
        let mut found = false;
        let mut out: Vec<IpAddr> = Vec::new();
        let mut replaced: Option<String> = None;
        for (pat, entry) in &self.rules {
            if !pat.matches(host) {
                continue;
            }
            found = true;
            match entry {
                HostEntry::Rcode(rc) => return Some(Err(*rc)),
                HostEntry::Domain(d) => replaced = Some(d.to_ascii_lowercase()),
                HostEntry::Ips(ips) => out.extend(ips.iter().copied()),
            }
        }
        if !found {
            return None;
        }
        if let Some(d) = replaced {
            // 官方 `lookup` 先解一层域名替换（maxDepth），这里重新查一次。
            if d != host {
                if let Some(r) = self.lookup(&d, qtype) {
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

#[derive(Clone, Debug)]
pub struct DnsServer {
    pub addr: SocketAddr,
    /// `servers[].domains`：非空时这个 server 只服务命中的域名（官方按 `Domain_Substr` 解析）。
    pub domains: Vec<crate::route::DomainPattern>,
}

impl DnsServer {
    /// `domains` 非空且命中（`domains` 为空表示「默认 server」，不参与优先匹配）。
    fn domain_hit(&self, host: &str) -> bool {
        !self.domains.is_empty() && self.domains.iter().any(|d| d.matches(host))
    }
}

#[derive(Clone)]
pub struct Resolver {
    servers: Vec<DnsServer>,
    hosts: Hosts,
    cache: std::sync::Arc<Mutex<HashMap<(String, u16), (Vec<IpAddr>, u32, Instant)>>>,
}

impl Resolver {
    pub fn new(servers: Vec<DnsServer>) -> Self {
        Self::with_hosts(servers, Hosts::default())
    }

    pub fn with_hosts(servers: Vec<DnsServer>, hosts: Hosts) -> Self {
        Resolver {
            servers,
            hosts,
            cache: std::sync::Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Resolve a host name to addresses, cached until the record's TTL expires.
    pub async fn lookup(&self, host: &str) -> Option<Vec<IpAddr>> {
        self.lookup_type(host, 1).await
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
        let name = host.trim_end_matches('.').to_ascii_lowercase();
        // 官方 `LookupIP` 先查静态 hosts（TTL 固定 10）。
        if !self.hosts.is_empty() {
            match self.hosts.lookup(&name, qtype) {
                Some(Err(0)) => return Lookup::Empty,
                Some(Err(rc)) => return Lookup::Rcode(rc),
                Some(Ok(ips)) if ips.is_empty() => return Lookup::Empty,
                Some(Ok(ips)) => return Lookup::Ips(ips, 10),
                None => {}
            }
        }
        let key = (name.clone(), qtype);
        if let Some((ips, ttl, until)) = self.cache.lock().unwrap().get(&key) {
            if *until > Instant::now() {
                return Lookup::Ips(ips.clone(), *ttl);
            }
        }
        // 官方 `sortClients`：先按域名规则命中排序，未命中的按配置顺序做兜底
        // （`domains` 只影响优先级，不做硬过滤）。
        let mut order: Vec<&DnsServer> =
            self.servers.iter().filter(|s| s.domain_hit(&name)).collect();
        order.extend(self.servers.iter().filter(|s| !s.domain_hit(&name)));
        let mut empty = false;
        for server in order {
            let Some((ips, ttl, rcode)) = self.query(server.addr, &name, qtype).await else {
                continue;
            };
            if rcode != 0 {
                // 官方 `dns.RCodeFromError` 把 NXDOMAIN 之类的应答错误原样带回客户端。
                return Lookup::Rcode(rcode);
            }
            // 一次应答里可能 A/AAAA 混排，按查询类型过滤。
            let ipv4 = matches!(qtype, 1);
            let ips: Vec<IpAddr> = ips.into_iter().filter(|ip| ip.is_ipv4() == ipv4).collect();
            if !ips.is_empty() {
                let ttl = ttl.unwrap_or(60).max(1) as u32;
                self.cache.lock().unwrap().insert(key, (ips.clone(), ttl, Instant::now() + Duration::from_secs(ttl as u64)));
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

    async fn query(&self, server: SocketAddr, host: &str, qtype: u16) -> Option<(Vec<IpAddr>, Option<u64>, u16)> {
        let id = rand_u16();
        let mut msg = Vec::new();
        msg.extend_from_slice(&id.to_be_bytes());
        msg.extend_from_slice(&[0x01, 0x00]); // standard query, recursion desired
        msg.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
        for label in host.trim_end_matches('.').split('.') {
            msg.push(label.len() as u8);
            msg.extend_from_slice(label.as_bytes());
        }
        msg.push(0);
        msg.extend_from_slice(&qtype.to_be_bytes());
        msg.extend_from_slice(&[0, 1]); // class IN

        let sock = tokio::net::UdpSocket::bind("0.0.0.0:0").await.ok()?;
        sock.connect(server).await.ok()?;
        sock.send(&msg).await.ok()?;
        let mut buf = vec![0u8; 2048];
        let n = tokio::time::timeout(Duration::from_secs(4), sock.recv(&mut buf)).await.ok()?.ok()?;
        let reply = &buf[..n];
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
            let ttl = u32::from_be_bytes([reply[off + 4], reply[off + 5], reply[off + 6], reply[off + 7]]) as u64;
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

fn rand_u16() -> u16 {
    use rand::Rng;
    rand::thread_rng().gen()
}

impl std::fmt::Debug for Resolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Resolver").field("servers", &self.servers).finish_non_exhaustive()
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn hosts_default_is_exact_match() {
        let h = Hosts::new(vec![("example.com".into(), HostEntry::Ips(vec![ip("1.2.3.4")]))]);
        assert_eq!(h.lookup("example.com", 1), Some(Ok(vec![ip("1.2.3.4")])));
        assert_eq!(h.lookup("www.example.com", 1), None);
        let h = Hosts::new(vec![("domain:example.com".into(), HostEntry::Ips(vec![ip("1.2.3.4")]))]);
        assert_eq!(h.lookup("www.example.com", 1), Some(Ok(vec![ip("1.2.3.4")])));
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
    fn server_domains_only_affect_priority() {
        let plain = DnsServer { addr: "127.0.0.1:53".parse().unwrap(), domains: vec![] };
        let scoped = DnsServer {
            addr: "127.0.0.1:54".parse().unwrap(),
            domains: vec![crate::route::DomainPattern::parse_dns("a.test")],
        };
        assert!(!plain.domain_hit("a.test"));
        assert!(scoped.domain_hit("a.test"));
        assert!(!scoped.domain_hit("b.test"));
    }

    #[test]
    fn skips_compressed_names() {
        let msg = [0b1100_0000u8, 0x0c, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(skip_name(&msg, 0), Some(2));
    }
}
