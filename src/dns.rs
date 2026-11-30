//! Minimal DNS resolver for the client: `dns.servers` over UDP, A/AAAA only,
//! with a TTL cache. Enough for `domainStrategy: IPIfNonMatch` / `UseIP`.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// 一次解析的结果分类（官方 `LookupIP` + `dns.RCodeFromError` 的等价物）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Lookup {
    /// 拿到地址（按查询类型过滤后非空）。
    Ips(Vec<IpAddr>),
    /// 上游答了 NOERROR 但没有对应类型的记录。
    Empty,
    /// 上游应答带非零 rCode（NXDOMAIN = 3、SERVFAIL = 2 …）。
    Rcode(u16),
    /// 所有上游都没应答（超时、报文畸形、没配服务器）。
    Fail,
}

#[derive(Clone, Debug)]
pub struct DnsServer {
    pub addr: SocketAddr,
}

#[derive(Clone)]
pub struct Resolver {
    servers: Vec<DnsServer>,
    cache: std::sync::Arc<Mutex<HashMap<(String, u16), (Vec<IpAddr>, Instant)>>>,
}

impl Resolver {
    pub fn new(servers: Vec<DnsServer>) -> Self {
        Resolver { servers, cache: std::sync::Arc::new(Mutex::new(HashMap::new())) }
    }

    /// Resolve a host name to addresses, cached until the record's TTL expires.
    pub async fn lookup(&self, host: &str) -> Option<Vec<IpAddr>> {
        self.lookup_type(host, 1).await
    }

    /// 按查询类型解析：`1` = A，`28` = AAAA（`dns` 出站本地作答要用）。
    pub async fn lookup_type(&self, host: &str, qtype: u16) -> Option<Vec<IpAddr>> {
        match self.lookup_full(host, qtype).await {
            Lookup::Ips(ips) => Some(ips),
            _ => None,
        }
    }

    /// `dns` 出站要按官方的分类回不同的应答：有地址 / 空应答（NOERROR 无记录）/
    /// 上游给了非零 rCode（例如 NXDOMAIN）/ 完全问不到（超时、报文坏）。
    pub async fn lookup_full(&self, host: &str, qtype: u16) -> Lookup {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Lookup::Ips(vec![ip]);
        }
        let key = (host.to_ascii_lowercase(), qtype);
        if let Some((ips, until)) = self.cache.lock().unwrap().get(&key) {
            if *until > Instant::now() {
                return Lookup::Ips(ips.clone());
            }
        }
        let mut empty = false;
        for server in &self.servers {
            let Some((ips, ttl, rcode)) = self.query(server.addr, host, qtype).await else {
                continue;
            };
            if rcode != 0 {
                // 官方 `dns.RCodeFromError` 把 NXDOMAIN 之类的应答错误原样带回客户端。
                return Lookup::Rcode(rcode);
            }
            // 一次应答里可能 A/AAAA 混排，按查询类型过滤。
            let ips: Vec<IpAddr> = match qtype {
                28 => ips.into_iter().filter(|ip| ip.is_ipv6()).collect(),
                _ => ips.into_iter().filter(|ip| ip.is_ipv4()).collect(),
            };
            if !ips.is_empty() {
                self.cache
                    .lock()
                    .unwrap()
                    .insert(key, (ips.clone(), Instant::now() + Duration::from_secs(ttl.unwrap_or(60).max(1))));
                return Lookup::Ips(ips);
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

    #[test]
    fn skips_compressed_names() {
        let msg = [0b1100_0000u8, 0x0c, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(skip_name(&msg, 0), Some(2));
    }
}
