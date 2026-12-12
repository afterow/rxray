//! 最小 STUN（RFC 5389）子集：只做官方 realm 用到的 Binding Request / Success Response，
//! 以及 `XOR-MAPPED-ADDRESS` / `MAPPED-ADDRESS` 的解析。
//!
//! 官方用 `pion/stun/v3`：客户端只发 `stun.Build(stun.TransactionID, stun.BindingRequest)`，
//! 解析时先试 XOR-MAPPED-ADDRESS 再退回 MAPPED-ADDRESS（`stun.go: parseSTUNBindingResponse`）。

use std::net::{IpAddr, SocketAddr};

const MAGIC_COOKIE: u32 = 0x2112_A442;
const BINDING_REQUEST: u16 = 0x0001;
const BINDING_SUCCESS: u16 = 0x0101;

const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

/// 官方 `stun.TransactionIDSize` = 12。
pub const TRANSACTION_ID_SIZE: usize = 12;

/// 该地址族偏好（官方 proto `Family`）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    Dual,
    V4,
    V6,
}

impl Family {
    /// 官方 `NewConnClient/NewConnServer` 的映射：`"dual"`/其他 → Dual，`"v4"` → V4，`"v6"` → V6。
    pub fn from_ip_mode(mode: &str) -> Self {
        match mode {
            "v4" => Family::V4,
            "v6" => Family::V6,
            _ => Family::Dual,
        }
    }
}

/// 构造一个 binding request（20 字节头，无属性）。
pub fn binding_request(txid: &[u8; TRANSACTION_ID_SIZE]) -> Vec<u8> {
    let mut out = Vec::with_capacity(20);
    out.extend_from_slice(&BINDING_REQUEST.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // message length
    out.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
    out.extend_from_slice(txid);
    out
}

/// 解析 binding success response：返回 `(transaction id, mapped addr)`。
pub fn parse_binding_response(
    packet: &[u8],
) -> Result<([u8; TRANSACTION_ID_SIZE], SocketAddr), String> {
    if packet.len() < 20 {
        return Err("not a STUN binding success response".to_string());
    }
    let ty = u16::from_be_bytes([packet[0], packet[1]]);
    if ty != BINDING_SUCCESS {
        return Err("not a STUN binding success response".to_string());
    }
    let cookie = u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]);
    if cookie != MAGIC_COOKIE {
        return Err("not a STUN binding success response".to_string());
    }
    let mut txid = [0u8; TRANSACTION_ID_SIZE];
    txid.copy_from_slice(&packet[8..20]);

    let msglen = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    let end = (20 + msglen).min(packet.len());
    let mut off = 20;
    let mut mapped: Option<SocketAddr> = None;
    let mut xor_mapped: Option<SocketAddr> = None;
    while off + 4 <= end {
        let at = u16::from_be_bytes([packet[off], packet[off + 1]]);
        let alen = u16::from_be_bytes([packet[off + 2], packet[off + 3]]) as usize;
        let body_start = off + 4;
        if body_start + alen > end {
            break;
        }
        let body = &packet[body_start..body_start + alen];
        match at {
            ATTR_XOR_MAPPED_ADDRESS => {
                if let Ok(a) = parse_xor_mapped(body, &txid) {
                    xor_mapped = Some(a);
                }
            }
            ATTR_MAPPED_ADDRESS => {
                if let Ok(a) = parse_mapped(body) {
                    mapped = Some(a);
                }
            }
            _ => {}
        }
        // 属性按 4 字节对齐
        off = body_start + alen + ((4 - alen % 4) % 4);
    }

    if let Some(a) = xor_mapped {
        return Ok((txid, a));
    }
    if let Some(a) = mapped {
        return Ok((txid, a));
    }
    Err("STUN mapped address not found".to_string())
}

fn parse_mapped(body: &[u8]) -> Result<SocketAddr, String> {
    if body.len() < 4 + 4 {
        return Err("STUN mapped address not found".to_string());
    }
    let family = body[1];
    let port = u16::from_be_bytes([body[2], body[3]]) as i32;
    let ip = parse_ip_attr(family, &body[4..])?;
    finish_mapped(ip, port)
}

fn parse_xor_mapped(body: &[u8], txid: &[u8; TRANSACTION_ID_SIZE]) -> Result<SocketAddr, String> {
    if body.len() < 4 + 4 {
        return Err("STUN mapped address not found".to_string());
    }
    let family = body[1];
    let xport = u16::from_be_bytes([body[2], body[3]]) as i32;
    // 端口与 magic cookie 的高 16 位异或。
    let port = xport ^ ((MAGIC_COOKIE >> 16) as i32);
    let ip = match family {
        0x01 => {
            if body.len() < 4 + 4 {
                return Err("STUN mapped address not found".to_string());
            }
            let b = [
                body[4] ^ (MAGIC_COOKIE >> 24) as u8,
                body[5] ^ (MAGIC_COOKIE >> 16) as u8,
                body[6] ^ (MAGIC_COOKIE >> 8) as u8,
                body[7] ^ MAGIC_COOKIE as u8,
            ];
            IpAddr::from(b)
        }
        0x02 => {
            if body.len() < 4 + 16 {
                return Err("STUN mapped address not found".to_string());
            }
            let mut mask = [0u8; 16];
            mask[..4].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
            mask[4..].copy_from_slice(txid);
            let mut b = [0u8; 16];
            for i in 0..16 {
                b[i] = body[4 + i] ^ mask[i];
            }
            IpAddr::from(b)
        }
        _ => return Err("STUN mapped address not found".to_string()),
    };
    finish_mapped(ip, port)
}

fn parse_ip_attr(family: u8, body: &[u8]) -> Result<IpAddr, String> {
    match family {
        0x01 => {
            if body.len() < 4 {
                return Err("invalid STUN mapped IP".to_string());
            }
            Ok(IpAddr::from([body[0], body[1], body[2], body[3]]))
        }
        0x02 => {
            if body.len() < 16 {
                return Err("invalid STUN mapped IP".to_string());
            }
            let mut b = [0u8; 16];
            b.copy_from_slice(&body[..16]);
            Ok(IpAddr::from(b))
        }
        _ => Err("invalid STUN mapped IP".to_string()),
    }
}

/// 官方 `netIPPortToAddrPort`：`port <= 0 || port > 65535` 报 invalid port。
fn finish_mapped(ip: IpAddr, port: i32) -> Result<SocketAddr, String> {
    if port <= 0 || port > 65535 {
        return Err("invalid STUN mapped port".to_string());
    }
    Ok(SocketAddr::new(ip, port as u16))
}

/// 官方 `resolveSTUNServers`：按 `family` 与本地地址挑 `ip`/`ip4`/`ip6`，
/// 同名服务器只取解析结果里的第一个，按 `host:port` 去重。
pub fn resolve_servers(
    local: Option<IpAddr>,
    servers: &[String],
    family: Family,
) -> Vec<SocketAddr> {
    use std::net::ToSocketAddrs;

    let v4_only = match family {
        Family::V4 => true,
        Family::V6 => false,
        Family::Dual => matches!(local, Some(ip) if ip.is_ipv4()),
    };
    let v6_only = match family {
        Family::V6 => true,
        Family::V4 => false,
        Family::Dual => matches!(local, Some(ip) if ip.is_ipv6()),
    };

    let mut seen: Vec<String> = Vec::new();
    let mut out = Vec::new();
    for server in servers {
        let Ok((h, p)) = crate::realm::config::split_host_port(server) else {
            continue;
        };
        if p.parse::<u16>().is_err() {
            continue;
        }
        let Ok(addrs) = (h.as_str(), 0u16).to_socket_addrs() else {
            continue;
        };
        for a in addrs {
            if v4_only && !a.ip().is_ipv4() {
                continue;
            }
            if v6_only && !a.ip().is_ipv6() {
                continue;
            }
            let key = format!("{}:{}", a.ip(), p);
            if seen.contains(&key) {
                continue;
            }
            seen.push(key);
            out.push(SocketAddr::new(a.ip(), p.parse().unwrap()));
            break;
        }
    }
    out
}

/// 官方 `candidatePunchAddrs`：按本机 locals 的族过滤 peers，并去重。
pub fn candidate_punch_addrs(
    locals: &[SocketAddr],
    peers: &[SocketAddr],
    family: Family,
) -> (Vec<SocketAddr>, Vec<SocketAddr>) {
    let mut allow4 = false;
    let mut allow6 = false;
    for l in locals {
        if l.is_ipv4() {
            allow4 = true;
        } else {
            allow6 = true;
        }
        if allow4 && allow6 {
            break;
        }
    }
    if family == Family::V4 {
        allow6 = false;
    }
    if family == Family::V6 {
        allow4 = false;
    }
    let mut seen = Vec::new();
    let mut out = Vec::new();
    for p in peers {
        if seen.contains(p) {
            continue;
        }
        if p.ip().is_ipv4() {
            if allow4 {
                seen.push(*p);
                out.push(*p);
            }
        } else if allow6 {
            seen.push(*p);
            out.push(*p);
        }
    }
    (out, seen)
}

/// 官方 `expandSymmetricNATCandidates`：同一 IP 的端口组「可预测」（相邻差 ≤ 4）
/// 时向后扩 4 个端口，每 IP 最多补 32 个。
pub fn expand_symmetric_nat_candidates(
    candidates: &[SocketAddr],
    seen: &[SocketAddr],
) -> Vec<SocketAddr> {
    const PORT_GAP: u16 = 4;
    const EXTRA_PORTS: u16 = 4;
    const MAX_PER_HOST: usize = 32;

    let mut groups: Vec<(IpAddr, Vec<u16>)> = Vec::new();
    for c in candidates {
        if !c.is_ipv4() {
            continue;
        }
        match groups.iter_mut().find(|(ip, _)| *ip == c.ip()) {
            Some((_, ports)) => ports.push(c.port()),
            None => groups.push((c.ip(), vec![c.port()])),
        }
    }

    let mut out: Vec<SocketAddr> = candidates.to_vec();
    let mut seen = seen.to_vec();
    for (ip, ports) in groups {
        let ports = unique_sorted_ports(&ports);
        if !predictable_port_group(&ports) {
            continue;
        }
        let start = ports[0] as u32;
        let mut end = ports[ports.len() - 1] as u32 + EXTRA_PORTS as u32;
        if end > 65535 {
            end = 65535;
        }
        let mut added = 0usize;
        let mut port = start;
        while port <= end && added < MAX_PER_HOST {
            let addr = SocketAddr::new(ip, port as u16);
            if seen.contains(&addr) {
                port += 1;
                continue;
            }
            seen.push(addr);
            out.push(addr);
            added += 1;
            port += 1;
        }
    }
    out.sort_by_key(|a| a.to_string());
    out
}

pub fn unique_sorted_ports(ports: &[u16]) -> Vec<u16> {
    let mut p: Vec<u16> = ports.to_vec();
    p.sort();
    p.dedup();
    p
}

fn predictable_port_group(ports: &[u16]) -> bool {
    if ports.len() < 2 {
        return false;
    }
    for w in ports.windows(2) {
        if w[1] - w[0] > 4 {
            return false;
        }
    }
    true
}

/// 官方 `insertAddr`：按字符串序二分插入（已存在则不插）。
pub fn insert_addr(addrs: &mut Vec<SocketAddr>, addr: Option<SocketAddr>) {
    let Some(addr) = addr else { return };
    let mut tmp = addrs.clone();
    tmp.push(addr);
    tmp.sort_by_key(|a| a.to_string());
    tmp.dedup();
    *addrs = tmp;
}

/// 官方 `addrPortStrings` / `parseAddrPorts` 的字符串形式（`netip.AddrPort` 的 `String()`）。
pub fn addr_port_strings(addrs: &[SocketAddr]) -> Vec<String> {
    addrs.iter().map(|a| a.to_string()).collect()
}

pub fn parse_addr_ports(addrs: &[String]) -> Result<Vec<SocketAddr>, String> {
    let mut out = Vec::with_capacity(addrs.len());
    for s in addrs {
        let a: SocketAddr = s
            .parse()
            .map_err(|_| format!("ParseAddrPort(\"{s}\"): unable to parse IP"))?;
        out.push(a);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn txid(n: u8) -> [u8; TRANSACTION_ID_SIZE] {
        let mut t = [0u8; TRANSACTION_ID_SIZE];
        for (i, b) in t.iter_mut().enumerate() {
            *b = n.wrapping_add(i as u8);
        }
        t
    }

    fn success_with(attrs: &[(u16, Vec<u8>)], t: &[u8; TRANSACTION_ID_SIZE]) -> Vec<u8> {
        let mut body = Vec::new();
        for (ty, payload) in attrs {
            body.extend_from_slice(&ty.to_be_bytes());
            body.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            body.extend_from_slice(payload);
            while body.len() % 4 != 0 {
                body.push(0);
            }
        }
        let mut out = Vec::new();
        out.extend_from_slice(&BINDING_SUCCESS.to_be_bytes());
        out.extend_from_slice(&(body.len() as u16).to_be_bytes());
        out.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
        out.extend_from_slice(t);
        out.extend_from_slice(&body);
        out
    }

    #[test]
    fn request_bytes() {
        let t = txid(1);
        let pkt = binding_request(&t);
        assert_eq!(pkt.len(), 20);
        assert_eq!(&pkt[0..2], &[0x00, 0x01]);
        assert_eq!(&pkt[2..4], &[0x00, 0x00]);
        assert_eq!(&pkt[4..8], &MAGIC_COOKIE.to_be_bytes());
        assert_eq!(&pkt[8..20], &t);
    }

    #[test]
    fn parses_xor_mapped_v4() {
        let t = txid(7);
        // 127.0.0.1:5000 的 XOR 形式
        let port = 5000u16 ^ ((MAGIC_COOKIE >> 16) as u16);
        let ip = [
            127u8 ^ (MAGIC_COOKIE >> 24) as u8,
            ((MAGIC_COOKIE >> 16) as u8),
            ((MAGIC_COOKIE >> 8) as u8),
            1u8 ^ MAGIC_COOKIE as u8,
        ];
        let mut attr = vec![0u8, 0x01];
        attr.extend_from_slice(&port.to_be_bytes());
        attr.extend_from_slice(&ip);
        let pkt = success_with(&[(ATTR_XOR_MAPPED_ADDRESS, attr)], &t);
        let (got_t, addr) = parse_binding_response(&pkt).unwrap();
        assert_eq!(got_t, t);
        assert_eq!(addr, "127.0.0.1:5000".parse().unwrap());
    }

    #[test]
    fn parses_plain_mapped_and_rejects_bad() {
        let t = txid(3);
        let mut attr = vec![0u8, 0x01];
        attr.extend_from_slice(&7000u16.to_be_bytes());
        attr.extend_from_slice(&[10, 1, 2, 3]);
        let pkt = success_with(&[(ATTR_MAPPED_ADDRESS, attr)], &t);
        assert_eq!(
            parse_binding_response(&pkt).unwrap().1,
            "10.1.2.3:7000".parse().unwrap()
        );

        // 非 success 类型
        let mut bad = pkt.clone();
        bad[0] = 0x00;
        bad[1] = 0x03;
        assert_eq!(
            parse_binding_response(&bad).err().unwrap(),
            "not a STUN binding success response"
        );
        // 没有 mapped 属性
        let empty = success_with(&[], &t);
        assert_eq!(
            parse_binding_response(&empty).err().unwrap(),
            "STUN mapped address not found"
        );
        // 端口非法：单个属性解析失败会被上层忽略，最终仍报 not found
        // （官方先试 XOR-MAPPED、再退回 MAPPED，两条都取不到就报同一句）。
        let mut zero = vec![0u8, 0x01];
        zero.extend_from_slice(&0u16.to_be_bytes());
        zero.extend_from_slice(&[10, 1, 2, 3]);
        let pkt = success_with(&[(ATTR_MAPPED_ADDRESS, zero)], &t);
        assert_eq!(
            parse_binding_response(&pkt).err().unwrap(),
            "STUN mapped address not found"
        );
    }

    #[test]
    fn candidate_filter_and_expand() {
        let locals: Vec<SocketAddr> = vec!["10.0.0.2:1000".parse().unwrap()];
        let peers: Vec<SocketAddr> = vec![
            "1.2.3.4:5000".parse().unwrap(),
            "1.2.3.4:5000".parse().unwrap(),
            "[::1]:6000".parse().unwrap(),
        ];
        let (cand, seen) = candidate_punch_addrs(&locals, &peers, Family::Dual);
        assert_eq!(cand.len(), 1);
        assert_eq!(cand[0], "1.2.3.4:5000".parse().unwrap());
        assert!(seen.contains(&cand[0]));

        // v4 模式下 v6 peer 被过滤
        let (cand, _) = candidate_punch_addrs(&locals, &peers, Family::V4);
        assert!(cand.iter().all(|a| a.is_ipv4()));

        // 端口可预测（差 ≤ 4）才扩展
        let cands: Vec<SocketAddr> = vec![
            "1.2.3.4:5000".parse().unwrap(),
            "1.2.3.4:5002".parse().unwrap(),
        ];
        let expanded = expand_symmetric_nat_candidates(&cands, &cands);
        assert!(expanded.len() > cands.len());
        assert!(expanded.contains(&"1.2.3.4:5006".parse().unwrap()));

        // 端口间隔 > 4 不扩展
        let cands: Vec<SocketAddr> = vec![
            "1.2.3.4:5000".parse().unwrap(),
            "1.2.3.4:6000".parse().unwrap(),
        ];
        let expanded = expand_symmetric_nat_candidates(&cands, &cands);
        assert_eq!(expanded.len(), cands.len());
    }

    #[test]
    fn addr_port_strings_roundtrip() {
        let a: Vec<SocketAddr> = vec![
            "127.0.0.1:5000".parse().unwrap(),
            "[::1]:6000".parse().unwrap(),
        ];
        let s = addr_port_strings(&a);
        assert_eq!(s, vec!["127.0.0.1:5000", "[::1]:6000"]);
        assert_eq!(parse_addr_ports(&s).unwrap(), a);
    }

    #[test]
    fn resolve_servers_dedup_and_family() {
        let out = resolve_servers(
            Some("127.0.0.1".parse().unwrap()),
            &["127.0.0.1:3478".to_string(), "127.0.0.1:3478".to_string()],
            Family::Dual,
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0], "127.0.0.1:3478".parse().unwrap());
        // 端口不是数字的 server 在运行期被跳过（配置期放行）
        let out = resolve_servers(None, &["127.0.0.1:abc".to_string()], Family::Dual);
        assert!(out.is_empty());
    }

    #[test]
    fn family_from_ip_mode() {
        assert_eq!(Family::from_ip_mode("v4"), Family::V4);
        assert_eq!(Family::from_ip_mode("v6"), Family::V6);
        assert_eq!(Family::from_ip_mode("dual"), Family::Dual);
        assert_eq!(Family::from_ip_mode(""), Family::Dual);
        // 大小写敏感："V4" 不匹配，落 Dual。
        assert_eq!(Family::from_ip_mode("V4"), Family::Dual);
        assert_eq!(Family::from_ip_mode("anything"), Family::Dual);
    }

    #[test]
    fn response_header_errors_and_unknown_attr_ignored() {
        let t = txid(2);
        // 不足 20 字节。
        assert_eq!(
            parse_binding_response(&[0u8; 10]).unwrap_err(),
            "not a STUN binding success response"
        );
        // magic cookie 错误。
        let mut pkt = success_with(&[], &t);
        pkt[4] ^= 0xFF;
        assert_eq!(
            parse_binding_response(&pkt).unwrap_err(),
            "not a STUN binding success response"
        );

        // 未知属性被忽略，已知 mapped 仍能解析。
        let mut mapped = vec![0u8, 0x01];
        mapped.extend_from_slice(&7000u16.to_be_bytes());
        mapped.extend_from_slice(&[10, 1, 2, 3]);
        let pkt = success_with(
            &[(0x9999, vec![1, 2, 3]), (ATTR_MAPPED_ADDRESS, mapped)],
            &t,
        );
        let (got_t, addr) = parse_binding_response(&pkt).unwrap();
        assert_eq!(got_t, t);
        assert_eq!(addr, "10.1.2.3:7000".parse().unwrap());
    }

    #[test]
    fn xor_mapped_v6_and_xor_takes_priority() {
        let t = txid(9);
        // XOR-MAPPED-ADDRESS v6：::1:5000，mask = cookie + txid。
        let port = 5000u16 ^ ((MAGIC_COOKIE >> 16) as u16);
        let mut mask = [0u8; 16];
        mask[..4].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
        mask[4..].copy_from_slice(&t);
        let plain_v6 = [0u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let mut xor_ip = [0u8; 16];
        for i in 0..16 {
            xor_ip[i] = plain_v6[i] ^ mask[i];
        }
        let mut attr = vec![0u8, 0x02];
        attr.extend_from_slice(&port.to_be_bytes());
        attr.extend_from_slice(&xor_ip);
        let pkt = success_with(&[(ATTR_XOR_MAPPED_ADDRESS, attr)], &t);
        let (_, addr) = parse_binding_response(&pkt).unwrap();
        assert_eq!(addr, "[::1]:5000".parse().unwrap());

        // 同时给 plain 与 XOR：XOR 优先返回。
        let xport = 5000u16 ^ ((MAGIC_COOKIE >> 16) as u16);
        let xip = [
            127u8 ^ (MAGIC_COOKIE >> 24) as u8,
            (MAGIC_COOKIE >> 16) as u8,
            (MAGIC_COOKIE >> 8) as u8,
            1u8 ^ MAGIC_COOKIE as u8,
        ];
        let mut xattr = vec![0u8, 0x01];
        xattr.extend_from_slice(&xport.to_be_bytes());
        xattr.extend_from_slice(&xip);
        let mut pattr = vec![0u8, 0x01];
        pattr.extend_from_slice(&7000u16.to_be_bytes());
        pattr.extend_from_slice(&[10, 1, 2, 3]);
        let pkt = success_with(
            &[
                (ATTR_MAPPED_ADDRESS, pattr),
                (ATTR_XOR_MAPPED_ADDRESS, xattr),
            ],
            &t,
        );
        let (_, addr) = parse_binding_response(&pkt).unwrap();
        assert_eq!(addr, "127.0.0.1:5000".parse().unwrap());
    }

    #[test]
    fn mapped_address_parse_error_matrix() {
        // parse_mapped 体过短。
        assert_eq!(
            parse_mapped(&[0u8; 6]).unwrap_err(),
            "STUN mapped address not found"
        );
        // parse_ip_attr 各族长度不足 / 未知族。
        assert_eq!(
            parse_ip_attr(0x01, &[1, 2]).unwrap_err(),
            "invalid STUN mapped IP"
        );
        assert_eq!(
            parse_ip_attr(0x02, &[0u8; 10]).unwrap_err(),
            "invalid STUN mapped IP"
        );
        assert_eq!(
            parse_ip_attr(0x03, &[]).unwrap_err(),
            "invalid STUN mapped IP"
        );
        assert_eq!(
            parse_ip_attr(0x01, &[1, 2, 3, 4]).unwrap(),
            "1.2.3.4".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            parse_ip_attr(0x02, &[0u8; 16]).unwrap(),
            "::".parse::<IpAddr>().unwrap()
        );
        // finish_mapped 端口边界。
        let ip = IpAddr::V4(std::net::Ipv4Addr::new(1, 2, 3, 4));
        assert_eq!(
            finish_mapped(ip, 0).unwrap_err(),
            "invalid STUN mapped port"
        );
        assert_eq!(
            finish_mapped(ip, -1).unwrap_err(),
            "invalid STUN mapped port"
        );
        assert_eq!(
            finish_mapped(ip, 70000).unwrap_err(),
            "invalid STUN mapped port"
        );
        assert_eq!(
            finish_mapped(ip, 5000).unwrap(),
            "1.2.3.4:5000".parse().unwrap()
        );
    }

    #[test]
    fn candidate_filter_empty_and_v6_force() {
        let peers: Vec<SocketAddr> = vec![
            "1.2.3.4:5000".parse().unwrap(),
            "[::1]:6000".parse().unwrap(),
        ];
        // 无本机地址：两族都不允许，全部过滤。
        let (cand, seen) = candidate_punch_addrs(&[], &peers, Family::Dual);
        assert!(cand.is_empty() && seen.is_empty());

        // 仅 v6 local + Dual：保留 v6 peer，过滤 v4。
        let locals = vec!["[::1]:1000".parse::<SocketAddr>().unwrap()];
        let (cand, _) = candidate_punch_addrs(&locals, &peers, Family::Dual);
        assert_eq!(cand, vec!["[::1]:6000".parse::<SocketAddr>().unwrap()]);

        // Family::V6 强制关闭 v4，即使有 v4 local。
        let locals4 = vec!["10.0.0.2:1000".parse::<SocketAddr>().unwrap()];
        let (cand, _) = candidate_punch_addrs(&locals4, &peers, Family::V6);
        assert!(cand.is_empty());

        // Family::V4 强制关闭 v6，即使有 v6 local。
        let (cand, _) = candidate_punch_addrs(&locals, &peers, Family::V4);
        assert!(cand.is_empty());
    }

    #[test]
    fn expand_nat_skips_v6_single_and_wraps_port() {
        // v6 候选不参与分组，但仍保留在输出中。
        let cands: Vec<SocketAddr> = vec![
            "[::1]:5000".parse().unwrap(),
            "1.2.3.4:5000".parse().unwrap(),
            "1.2.3.4:5002".parse().unwrap(),
        ];
        let out = expand_symmetric_nat_candidates(&cands, &[]);
        assert!(out.contains(&"[::1]:5000".parse::<SocketAddr>().unwrap()));
        assert!(out.contains(&"1.2.3.4:5006".parse::<SocketAddr>().unwrap()));

        // 单端口组不可预测，不扩展。
        let single = vec!["1.2.3.4:5000".parse::<SocketAddr>().unwrap()];
        let out = expand_symmetric_nat_candidates(&single, &[]);
        assert_eq!(out.len(), 1);

        // 端口接近 65535：end 钳到 65535，不产生越界端口。
        let wrap: Vec<SocketAddr> = vec![
            "1.2.3.4:65530".parse().unwrap(),
            "1.2.3.4:65532".parse().unwrap(),
        ];
        let out = expand_symmetric_nat_candidates(&wrap, &wrap);
        assert!(out.contains(&"1.2.3.4:65535".parse::<SocketAddr>().unwrap()));
    }

    #[test]
    fn expand_nat_cap_per_host_and_sorts() {
        // 11 个步长 4 的可预测端口，区间内未 seen 端口足够多，新增被 MAX_PER_HOST=32 截断。
        let cands: Vec<SocketAddr> = (0..11)
            .map(|k| format!("1.2.3.4:{}", 1000 + k * 4).parse().unwrap())
            .collect();
        let out = expand_symmetric_nat_candidates(&cands, &cands);
        assert_eq!(out.len(), cands.len() + 32);

        // 不可预测组不扩展，但输出按字符串序排序。
        let unsorted: Vec<SocketAddr> = vec![
            "1.2.3.4:6000".parse().unwrap(),
            "1.2.3.4:5000".parse().unwrap(),
        ];
        let out = expand_symmetric_nat_candidates(&unsorted, &[]);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].port(), 5000);
        assert_eq!(out[1].port(), 6000);
    }

    #[test]
    fn unique_sorted_ports_and_insert_addr() {
        assert_eq!(
            unique_sorted_ports(&[5002, 5000, 5002, 5001]),
            vec![5000, 5001, 5002]
        );

        let mut addrs = vec!["1.2.3.4:5000".parse::<SocketAddr>().unwrap()];
        insert_addr(&mut addrs, None);
        assert_eq!(addrs.len(), 1);
        insert_addr(&mut addrs, Some("1.2.3.4:4000".parse().unwrap()));
        assert_eq!(addrs.len(), 2);
        assert_eq!(addrs[0], "1.2.3.4:4000".parse::<SocketAddr>().unwrap());
        // 已存在地址不重复插入。
        insert_addr(&mut addrs, Some("1.2.3.4:4000".parse().unwrap()));
        assert_eq!(addrs.len(), 2);
    }

    #[test]
    fn parse_addr_ports_rejects_bad_and_resolve_family() {
        assert!(parse_addr_ports(&["not-an-addr".to_string()])
            .unwrap_err()
            .contains("unable to parse IP"));

        // Family::V4 过滤 v6 字面地址；Family::V6 反之。
        let servers = vec!["127.0.0.1:3478".to_string(), "[::1]:3478".to_string()];
        let v4 = resolve_servers(None, &servers, Family::V4);
        assert_eq!(v4, vec!["127.0.0.1:3478".parse::<SocketAddr>().unwrap()]);
        let v6 = resolve_servers(None, &servers, Family::V6);
        assert_eq!(v6, vec!["[::1]:3478".parse::<SocketAddr>().unwrap()]);
        // Dual + 本机 v4：v4_only，过滤 v6。
        let dual = resolve_servers(Some("127.0.0.1".parse().unwrap()), &servers, Family::Dual);
        assert_eq!(dual, vec!["127.0.0.1:3478".parse::<SocketAddr>().unwrap()]);
    }

    #[test]
    fn predictable_port_group_requires_close_ascending_ports() {
        // 少于两个端口无法构成端口组。
        assert!(!predictable_port_group(&[]));
        assert!(!predictable_port_group(&[100]));
        // 相等端口相邻差为 0，视为可预测。
        assert!(predictable_port_group(&[100, 100]));
        // 相邻差 ≤ 4 可预测（边界 4 放行）。
        assert!(predictable_port_group(&[100, 104]));
        assert!(predictable_port_group(&[100, 101, 102, 103, 104]));
        assert!(predictable_port_group(&[65531, 65535]));
        // 相邻差 > 4 不可预测（边界 5 拒绝）。
        assert!(!predictable_port_group(&[100, 105]));
        assert!(!predictable_port_group(&[100, 101, 110]));
        assert!(!predictable_port_group(&[65530, 65535]));
    }
}
