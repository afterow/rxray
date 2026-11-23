//! Minimal DNS resolver for the client: `dns.servers` over UDP, A/AAAA only,
//! with a TTL cache. Enough for `domainStrategy: IPIfNonMatch` / `UseIP`.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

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
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Some(vec![ip]);
        }
        let key = (host.to_ascii_lowercase(), qtype);
        if let Some((ips, until)) = self.cache.lock().unwrap().get(&key) {
            if *until > Instant::now() {
                return Some(ips.clone());
            }
        }
        for server in &self.servers {
            if let Some((ips, ttl)) = self.query(server.addr, host, qtype).await {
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
                    return Some(ips);
                }
            }
        }
        None
    }

    async fn query(&self, server: SocketAddr, host: &str, qtype: u16) -> Option<(Vec<IpAddr>, Option<u64>)> {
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
        if reply[3] & 0x0f != 0 {
            return None; // NXDOMAIN / SERVFAIL / REFUSED
        }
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
        Some((out, ttl_min))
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
