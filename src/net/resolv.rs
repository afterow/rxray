//! `sockopt.addressPortStrategy`：按 SRV / TXT 记录改写拨号目标。
//!
//! 官方在 `transport/internet/dialer.go` 的 `DialSystem` 里调用
//! `checkAddressPortStrategy`，语义是：
//!
//! - 只对**域名**目标生效（IP 直接返回 nil，不改）；
//! - `srv*`：要求域名形如 `_service._proto.name`（`.splitN(3, ".")` 恰好 3 段），
//!   然后 `net.DefaultResolver.LookupSRV(parts[0][1:], parts[1][1:], parts[2])`，
//!   取**第一条**记录改端口/地址（Go 的 LookupSRV 会自动补 `_service._proto.`）；
//! - `txt*`：`net.DefaultResolver.LookupTXT(域名)`，逐条按 `host:port` 拆，
//!   第一条能解析出端口的就用；
//! - 查不到/解析失败时**只打日志，不改目标**（调用方写的是
//!   `if newDest, err := ...; err == nil && newDest != nil`）。
//!
//! 官方这里用的是 **系统解析器**（`net.DefaultResolver`，读 `/etc/resolv.conf`），
//! 不是 Xray 自己的 dns app，所以这里也直接问 nameserver。

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

/// 官方 `internet.AddressPortStrategy` 的七个取值（大小写不敏感）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PortStrategy {
    SrvPortOnly,
    SrvAddressOnly,
    SrvPortAndAddress,
    TxtPortOnly,
    TxtAddressOnly,
    TxtPortAndAddress,
}

impl PortStrategy {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s.to_ascii_lowercase().as_str() {
            "srvportonly" => Self::SrvPortOnly,
            "srvaddressonly" => Self::SrvAddressOnly,
            "srvportandaddress" => Self::SrvPortAndAddress,
            "txtportonly" => Self::TxtPortOnly,
            "txtaddressonly" => Self::TxtAddressOnly,
            "txtportandaddress" => Self::TxtPortAndAddress,
            _ => return None,
        })
    }

    fn overrides(self) -> (bool, bool) {
        match self {
            Self::SrvPortOnly | Self::TxtPortOnly => (true, false),
            Self::SrvAddressOnly | Self::TxtAddressOnly => (false, true),
            Self::SrvPortAndAddress | Self::TxtPortAndAddress => (true, true),
        }
    }

    fn by_srv(self) -> bool {
        matches!(
            self,
            Self::SrvPortOnly | Self::SrvAddressOnly | Self::SrvPortAndAddress
        )
    }
}

/// 改写目标。返回 `None` 表示「按官方语义什么都不做」：
/// 目标是 IP、域名不是 `_service._proto.name` 形式、或查询失败。
pub async fn apply(strategy: PortStrategy, host: &str, port: u16) -> Option<(String, u16)> {
    if host.parse::<IpAddr>().is_ok() {
        return None;
    }
    let (set_port, set_addr) = strategy.overrides();
    if strategy.by_srv() {
        // 官方 `strings.SplitN(host, ".", 3)` + `parts[0][1:]` / `parts[1][1:]`，
        // 即无条件下标掉首字符（并不检查是不是 `_`）。
        let parts: Vec<&str> = host.splitn(3, '.').collect();
        if parts.len() != 3 {
            return None;
        }
        let service = parts[0].get(1..)?;
        let proto = parts[1].get(1..)?;
        // Go 的 `LookupSRV` 会自己补前导下划线。
        let qname = format!("_{service}._{proto}.{}", parts[2]);
        let (target, rec_port) = lookup_srv(&qname).await?;
        return Some((
            if set_addr {
                target.trim_end_matches('.').to_string()
            } else {
                host.to_string()
            },
            if set_port { rec_port } else { port },
        ));
    }
    for rec in lookup_txt(host).await {
        let Some((addr, p)) = split_host_port(&rec) else {
            continue;
        };
        return Some((
            if set_addr { addr } else { host.to_string() },
            if set_port { p } else { port },
        ));
    }
    None
}

/// `net.SplitHostPort` 的够用版本：支持 `[v6]:port`、`host:port`。
fn split_host_port(s: &str) -> Option<(String, u16)> {
    let s = s.trim();
    if let Some(rest) = s.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        let port = tail.strip_prefix(':')?.parse::<u16>().ok()?;
        return Some((host.to_string(), port));
    }
    let (host, port) = s.rsplit_once(':')?;
    if host.is_empty() {
        return None;
    }
    Some((host.to_string(), port.parse::<u16>().ok()?))
}

/// 系统 nameserver 列表（`/etc/resolv.conf` 的 `nameserver` 行，端口 53）。
fn nameservers() -> Vec<SocketAddr> {
    let mut out = Vec::new();
    if let Ok(text) = std::fs::read_to_string("/etc/resolv.conf") {
        for line in text.lines() {
            let line = line.trim();
            let Some(rest) = line.strip_prefix("nameserver") else {
                continue;
            };
            let Some(ip) = rest.split_whitespace().next() else {
                continue;
            };
            if let Ok(ip) = ip.parse::<IpAddr>() {
                out.push(SocketAddr::new(ip, 53));
            }
        }
    }
    if out.is_empty() {
        out.push(SocketAddr::new(
            IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
            53,
        ));
    }
    out
}

async fn lookup_srv(qname: &str) -> Option<(String, u16)> {
    let resp = query(qname, 33).await?;
    let rrs = parse_records(&resp, 33)?;
    let (_, _, port, target) = parse_srv_rdata(rrs.first()?)?;
    Some((target, port))
}

async fn lookup_txt(qname: &str) -> Vec<String> {
    let Some(resp) = query(qname, 16).await else {
        return Vec::new();
    };
    let Some(rrs) = parse_records(&resp, 16) else {
        return Vec::new();
    };
    rrs.iter().filter_map(|rd| parse_txt_rdata(rd)).collect()
}

/// 一次 UDP 查询，返回完整响应。
async fn query(qname: &str, qtype: u16) -> Option<Vec<u8>> {
    let id = next_id();
    let msg = build_query(id, qname, qtype)?;
    for ns in nameservers() {
        let Ok(sock) = tokio::net::UdpSocket::bind("0.0.0.0:0").await else {
            continue;
        };
        if sock.connect(ns).await.is_err() {
            continue;
        }
        if sock.send(&msg).await.is_err() {
            continue;
        }
        let mut buf = vec![0u8; 4096];
        let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(2), sock.recv(&mut buf)).await
        else {
            continue;
        };
        if n >= 12 && buf[0..2] == id.to_be_bytes() {
            return Some(buf[..n].to_vec());
        }
    }
    None
}

fn next_id() -> u16 {
    use std::sync::atomic::{AtomicU16, Ordering};
    static ID: AtomicU16 = AtomicU16::new(0x1a2b);
    ID.fetch_add(0x1111, Ordering::Relaxed)
}

fn build_query(id: u16, qname: &str, qtype: u16) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&[0x01, 0x00]); // RD
    out.extend_from_slice(&1u16.to_be_bytes()); // qdcount
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // an/ns/ar
    for label in qname.trim_end_matches('.').split('.') {
        if label.len() > 63 {
            return None;
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // IN
    Some(out)
}

/// 解一个可能带压缩指针的名字；返回 (名字, 下一段的偏移)。
fn read_name(msg: &[u8], mut off: usize) -> Option<(String, usize)> {
    let mut out = String::new();
    let mut next: Option<usize> = None;
    let mut hops = 0;
    loop {
        let len = *msg.get(off)?;
        if len & 0xc0 == 0xc0 {
            let lo = *msg.get(off + 1)?;
            let ptr = (((len & 0x3f) as usize) << 8) | lo as usize;
            next.get_or_insert(off + 2);
            hops += 1;
            if hops > 16 {
                return None;
            }
            off = ptr;
            continue;
        }
        if len == 0 {
            off += 1;
            break;
        }
        let end = off + 1 + len as usize;
        let label = std::str::from_utf8(msg.get(off + 1..end)?).ok()?;
        if !out.is_empty() {
            out.push('.');
        }
        out.push_str(label);
        off = end;
    }
    Some((out, next.unwrap_or(off)))
}

/// 取出应答里所有 `rtype` 记录（rdata 切片）。
fn parse_records(msg: &[u8], rtype: u16) -> Option<Vec<&[u8]>> {
    if msg.len() < 12 {
        return None;
    }
    let qd = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let an = u16::from_be_bytes([msg[6], msg[7]]) as usize;
    let mut off = 12usize;
    for _ in 0..qd {
        off = read_name(msg, off)?.1 + 4;
    }
    let mut out = Vec::new();
    for _ in 0..an {
        let (_, next) = read_name(msg, off)?;
        off = next;
        if off + 10 > msg.len() {
            return None;
        }
        let t = u16::from_be_bytes([msg[off], msg[off + 1]]);
        let rdlen = u16::from_be_bytes([msg[off + 8], msg[off + 9]]) as usize;
        off += 10;
        let rd = msg.get(off..off + rdlen)?;
        if t == rtype {
            out.push(rd);
        }
        off += rdlen;
    }
    Some(out)
}

/// SRV rdata：priority(2) weight(2) port(2) target(域名)。
fn parse_srv_rdata(rd: &[u8]) -> Option<(u16, u16, u16, String)> {
    if rd.len() < 7 {
        return None;
    }
    let priority = u16::from_be_bytes([rd[0], rd[1]]);
    let weight = u16::from_be_bytes([rd[2], rd[3]]);
    let port = u16::from_be_bytes([rd[4], rd[5]]);
    // rdata 里的目标名一般不带压缩指针，但仍按压缩指针解一遍更稳。
    let (target, _) = read_name(rd, 6)?;
    Some((priority, weight, port, target))
}

/// TXT rdata：一串 `len + 字节`，拼起来就是整条记录。
fn parse_txt_rdata(rd: &[u8]) -> Option<String> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < rd.len() {
        let len = rd[i] as usize;
        i += 1;
        out.extend_from_slice(rd.get(i..i + len)?);
        i += len;
    }
    String::from_utf8(out).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_seven_official_values() {
        for (raw, want) in [
            ("srvPortOnly", PortStrategy::SrvPortOnly),
            ("srvAddressOnly", PortStrategy::SrvAddressOnly),
            ("srvPortAndAddress", PortStrategy::SrvPortAndAddress),
            ("txtPortOnly", PortStrategy::TxtPortOnly),
            ("TXTADDRESSONLY", PortStrategy::TxtAddressOnly),
            ("txtPortAndAddress", PortStrategy::TxtPortAndAddress),
        ] {
            assert_eq!(PortStrategy::parse(raw), Some(want), "raw={raw}");
        }
        assert_eq!(PortStrategy::parse("bogus"), None);
        assert_eq!(PortStrategy::parse(""), None);
    }

    #[test]
    fn overrides_map_to_official_flags() {
        assert_eq!(PortStrategy::SrvPortOnly.overrides(), (true, false));
        assert_eq!(PortStrategy::SrvAddressOnly.overrides(), (false, true));
        assert_eq!(PortStrategy::SrvPortAndAddress.overrides(), (true, true));
        assert_eq!(PortStrategy::TxtPortOnly.overrides(), (true, false));
        assert_eq!(PortStrategy::TxtAddressOnly.overrides(), (false, true));
        assert_eq!(PortStrategy::TxtPortAndAddress.overrides(), (true, true));
    }

    fn srv_reply(target: &str, port: u16) -> Vec<u8> {
        let mut q = build_query(7, "_https._tcp.example.com", 33).unwrap();
        // 应答头：QR + AA，1 问 1 答。
        q[2] = 0x84;
        q[3] = 0x00;
        q[6..8].copy_from_slice(&1u16.to_be_bytes());
        // 答案名用压缩指针指向 12。
        q.extend_from_slice(&[0xc0, 0x0c]);
        q.extend_from_slice(&33u16.to_be_bytes());
        q.extend_from_slice(&1u16.to_be_bytes());
        q.extend_from_slice(&60u32.to_be_bytes());
        let mut rd = Vec::new();
        rd.extend_from_slice(&0u16.to_be_bytes()); // priority
        rd.extend_from_slice(&0u16.to_be_bytes()); // weight
        rd.extend_from_slice(&port.to_be_bytes());
        for label in target.trim_end_matches('.').split('.') {
            rd.push(label.len() as u8);
            rd.extend_from_slice(label.as_bytes());
        }
        rd.push(0);
        q.extend_from_slice(&(rd.len() as u16).to_be_bytes());
        q.extend_from_slice(&rd);
        q
    }

    #[test]
    fn parses_srv_answer() {
        let resp = srv_reply("real.example.net", 8443);
        let rrs = parse_records(&resp, 33).expect("answers");
        assert_eq!(rrs.len(), 1);
        let (_p, _w, port, target) = parse_srv_rdata(rrs[0]).unwrap();
        assert_eq!(port, 8443);
        assert_eq!(target, "real.example.net");
    }

    fn txt_reply(records: &[&str]) -> Vec<u8> {
        let mut q = build_query(9, "example.com", 16).unwrap();
        q[2] = 0x84;
        q[6..8].copy_from_slice(&(records.len() as u16).to_be_bytes());
        for rec in records {
            q.extend_from_slice(&[0xc0, 0x0c]);
            q.extend_from_slice(&16u16.to_be_bytes());
            q.extend_from_slice(&1u16.to_be_bytes());
            q.extend_from_slice(&30u32.to_be_bytes());
            let mut rd = vec![rec.len() as u8];
            rd.extend_from_slice(rec.as_bytes());
            q.extend_from_slice(&(rd.len() as u16).to_be_bytes());
            q.extend_from_slice(&rd);
        }
        q
    }

    #[test]
    fn parses_txt_answer() {
        let resp = txt_reply(&["1.2.3.4:8080", "9.9.9.9:53"]);
        let rrs = parse_records(&resp, 16).expect("answers");
        assert_eq!(rrs.len(), 2);
        assert_eq!(parse_txt_rdata(rrs[0]).as_deref(), Some("1.2.3.4:8080"));
    }

    #[test]
    fn split_host_port_matches_go() {
        assert_eq!(
            split_host_port("1.2.3.4:8080"),
            Some(("1.2.3.4".into(), 8080))
        );
        assert_eq!(split_host_port("[::1]:53"), Some(("::1".into(), 53)));
        assert_eq!(split_host_port("nohostport"), None);
        assert_eq!(split_host_port(":80"), None);
        assert_eq!(split_host_port("h:bad"), None);
    }

    #[test]
    fn srv_name_split_follows_official_splitn() {
        // 官方 `strings.SplitN(".", 3)`：恰好 3 段才查 SRV；少一段直接什么都不做。
        assert_eq!("_https._tcp.example.com".splitn(3, '.').count(), 3);
        assert_eq!("a.b".splitn(3, '.').count(), 2);
        // `parts[0][1:]` 是无条件下标掉首字符，不检查是不是 `_`。
        assert_eq!("_https".get(1..), Some("https"));
        assert_eq!("https".get(1..), Some("ttps"));
    }

    #[test]
    fn port_strategy_by_srv_flags() {
        assert!(PortStrategy::SrvPortOnly.by_srv());
        assert!(PortStrategy::SrvAddressOnly.by_srv());
        assert!(PortStrategy::SrvPortAndAddress.by_srv());
        assert!(!PortStrategy::TxtPortOnly.by_srv());
        assert!(!PortStrategy::TxtAddressOnly.by_srv());
        assert!(!PortStrategy::TxtPortAndAddress.by_srv());
    }

    #[test]
    fn build_query_encodes_header_and_qname() {
        let q = build_query(0x1234, "www.example.com", 1).unwrap();
        // 头：id、flags=RD(0x0100)、qdcount=1、an/ns/ar=0。
        assert_eq!(&q[0..2], &[0x12, 0x34]);
        assert_eq!(&q[2..4], &[0x01, 0x00]);
        assert_eq!(&q[4..6], &[0x00, 0x01]);
        assert_eq!(&q[6..12], &[0u8; 6]);
        // QNAME：长度前缀标签 + 0 终止，随后 qtype=A、qclass=IN。
        let mut expect = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        expect.extend_from_slice(&[
            3, b'w', b'w', b'w', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm',
            0,
        ]);
        expect.extend_from_slice(&1u16.to_be_bytes());
        expect.extend_from_slice(&1u16.to_be_bytes());
        assert_eq!(q, expect);
        // 末尾点被 trim，编码一致。
        let q2 = build_query(0x1234, "www.example.com.", 1).unwrap();
        assert_eq!(q2, q);
        // 单个 label 超 63 字节返回 None。
        assert!(build_query(1, &"a".repeat(64), 1).is_none());
    }

    #[test]
    fn read_name_plain_compressed_and_truncated() {
        // 普通未压缩名字。
        let msg = [
            3u8, b'w', b'w', b'w', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o',
            b'm', 0,
        ];
        let (name, next) = read_name(&msg, 0).unwrap();
        assert_eq!(name, "www.example.com");
        assert_eq!(next, msg.len());
        // 截断：label 声明 3 但只给 2 字节。
        assert!(read_name(&[3, b'w', b'w'], 0).is_none());
        // 压缩指针越界（指向报文外）。
        assert!(read_name(&[3, b'w', b'w', b'w', 0xc0, 0x0c], 0).is_none());
        // 合法压缩指针：offset 0 指向 offset 8 的 "com"，next 回到指针后。
        let mut msg = vec![0xc0, 0x08];
        msg.extend(std::iter::repeat_n(0u8, 6)); // offset 2..8 填充
        msg.extend_from_slice(&[3, b'c', b'o', b'm', 0]); // offset 8..13
        let (name, next) = read_name(&msg, 0).unwrap();
        assert_eq!(name, "com");
        assert_eq!(next, 2);
    }

    #[test]
    fn parse_records_boundaries() {
        // 报文过短。
        assert!(parse_records(&[0u8; 11], 1).is_none());
        // TXT 应答里查 SRV 类型：返回空 Vec（Some([])）而非 None。
        let resp = txt_reply(&["1.2.3.4:8080"]);
        assert!(parse_records(&resp, 33).unwrap().is_empty());
        // 答案 rdlength 超出报文 → None。
        let mut bad = build_query(1, "example.com", 1).unwrap();
        bad[2] = 0x84;
        bad[6..8].copy_from_slice(&1u16.to_be_bytes()); // ancount=1
        bad.extend_from_slice(&[
            0xc0, 0x0c, // 名字压缩指针
            1, 0, // type=A
            1, 0, // class=IN
            0, 0, 0, 0, // TTL
            0x01, 0x00, // rdlength=256（远超剩余）
        ]);
        assert!(parse_records(&bad, 1).is_none());
    }

    #[test]
    fn parse_srv_rdata_short_and_fields() {
        // 不足 7 字节 → None。
        assert!(parse_srv_rdata(&[0u8; 6]).is_none());
        // 完整 rdata：priority=10 weight=20 port=53 + 目标名。
        let mut rd = Vec::new();
        rd.extend_from_slice(&10u16.to_be_bytes());
        rd.extend_from_slice(&20u16.to_be_bytes());
        rd.extend_from_slice(&53u16.to_be_bytes());
        rd.extend_from_slice(&[3, b'c', b'o', b'm', 0]);
        let (p, w, port, target) = parse_srv_rdata(&rd).unwrap();
        assert_eq!((p, w, port), (10, 20, 53));
        assert_eq!(target, "com");
    }

    #[test]
    fn parse_txt_rdata_multi_segment_and_malformed() {
        // 多段 TXT 拼接。
        let rd = [3u8, b'a', b'b', b'c', 3, b'd', b'e', b'f'];
        assert_eq!(parse_txt_rdata(&rd).as_deref(), Some("abcdef"));
        // 空 rdata → 空字符串。
        assert_eq!(parse_txt_rdata(&[]).as_deref(), Some(""));
        // 长度越界 → None。
        assert!(parse_txt_rdata(&[10, b'a', b'b']).is_none());
        // 非 UTF-8 → None。
        assert!(parse_txt_rdata(&[1, 0xff]).is_none());
    }

    #[test]
    fn split_host_port_extra_cases() {
        assert_eq!(
            split_host_port("  1.2.3.4:80  "),
            Some(("1.2.3.4".into(), 80))
        );
        assert_eq!(split_host_port("[::1]"), None); // 有括号无端口
        assert_eq!(split_host_port("[::1]:abc"), None); // 坏端口
        assert_eq!(split_host_port("h:0"), Some(("h".into(), 0)));
        assert_eq!(split_host_port("a:b:c"), None); // 非 IPv6 多冒号且端口非数字
    }
}
