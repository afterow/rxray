//! MASQUE（CONNECT-IP over HTTP/3，RFC 9484）。
//!
//! 9-6a 先落「配置 + capsule 编解码」：配置口径对齐官方
//! `infra/conf/transport_method.go` 的 `MasqueConfig` 与 `infra/conf/masque.go` 的
//! `MasqueClientConfig`；capsule 布局对齐官方
//! `transport/internet/masque/connectip/{capsule.go,conn.go}`。

use std::collections::HashMap;

use crate::config::{OutSettings, StreamSettings};
use crate::hysteria::{varint_len, varint_put, varint_read};

/// 官方 `transport/internet/masque.DefaultPath`。
pub const DEFAULT_PATH: &str = "/.well-known/masque/ip/*/*/";
/// 官方 `masque.MinPacketSize`。
pub const MIN_PACKET_SIZE: usize = 1280;
/// 官方 `connectip.maxCapsulePacketSize`。
pub const MAX_CAPSULE_PAYLOAD: usize = (1 << 16) - 1;

pub const CAPSULE_DATAGRAM: u64 = 0;
pub const CAPSULE_ADDRESS_ASSIGN: u64 = 1;
pub const CAPSULE_ADDRESS_REQUEST: u64 = 2;
pub const CAPSULE_ROUTE_ADVERTISEMENT: u64 = 3;

/// 官方 `connectip.errCapsuleLimit` 的文案前缀（`capsule 数量超上限` 错误都以它开头）。
pub const CAPSULE_LIMIT: &str = "connect-ip: capsule limit exceeded";

/// 一个 IP 前缀（`ip` 是 4 或 16 字节）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpPrefix {
    pub ip: Vec<u8>,
    pub bits: u8,
}

impl IpPrefix {
    pub fn new(ip: Vec<u8>, bits: u8) -> Result<Self, String> {
        if ip.len() != 4 && ip.len() != 16 {
            return Err(format!("invalid IP length {}", ip.len()));
        }
        if bits as usize > ip.len() * 8 {
            return Err(format!(
                "prefix length {bits} exceeds IP address length {}",
                ip.len() * 8
            ));
        }
        // 官方要求低位必须已被前缀长度覆盖（prefix == prefix.Masked()）。
        let masked = mask_prefix(&ip, bits);
        if masked != ip {
            return Err("lower bits not covered by prefix length are not all zero".to_string());
        }
        Ok(Self { ip, bits })
    }

    pub fn is_v4(&self) -> bool {
        self.ip.len() == 4
    }

    /// 隧道内可用的本地地址：官方 `localAddrs` 对非全位前缀取 `Masked().Next()`。
    pub fn local_addr(&self) -> Vec<u8> {
        if self.bits as usize == self.ip.len() * 8 {
            return self.ip.clone();
        }
        next_addr(&mask_prefix(&self.ip, self.bits))
    }
}

impl std::fmt::Display for IpPrefix {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let a = format_addr(&self.ip);
        write!(f, "{a}/{}", self.bits)
    }
}

fn mask_prefix(ip: &[u8], bits: u8) -> Vec<u8> {
    let mut out = ip.to_vec();
    for (i, b) in out.iter_mut().enumerate() {
        let keep = (bits as usize).saturating_sub(i * 8);
        if keep == 0 {
            *b = 0;
        } else if keep < 8 {
            *b &= 0xffu8 << (8 - keep);
        }
    }
    out
}

/// 前缀内最后一个地址（IPv4 广播地址判定用）。
pub(crate) fn last_addr(ip: &[u8], bits: u8) -> Vec<u8> {
    let mut out = ip.to_vec();
    for (i, b) in out.iter_mut().enumerate() {
        let keep = (bits as usize).saturating_sub(i * 8);
        if keep >= 8 {
            continue;
        }
        let mask = if keep == 0 {
            0xff
        } else {
            !(0xffu16 << (8 - keep)) as u8
        };
        *b |= mask;
    }
    out
}

pub(crate) fn next_addr(ip: &[u8]) -> Vec<u8> {
    let mut out = ip.to_vec();
    for b in out.iter_mut().rev() {
        let (v, carry) = b.overflowing_add(1);
        *b = v;
        if !carry {
            break;
        }
    }
    out
}

pub fn format_addr(ip: &[u8]) -> String {
    match ip.len() {
        4 => format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]),
        16 => {
            let mut parts = Vec::new();
            for i in 0..8 {
                parts.push(format!(
                    "{:x}",
                    u16::from_be_bytes([ip[i * 2], ip[i * 2 + 1]])
                ));
            }
            parts.join(":")
        }
        _ => String::new(),
    }
}

/// `ADDRESS_ASSIGN` 里的一条（官方 `AssignedAddress`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssignedAddress {
    pub request_id: u64,
    pub prefix: IpPrefix,
}

/// `ROUTE_ADVERTISEMENT` 里的一段（官方 `IPRoute`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpRoute {
    pub start: Vec<u8>,
    pub end: Vec<u8>,
    pub ip_protocol: u8,
}

/// 一条 raw capsule（type + payload）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capsule {
    pub type_id: u64,
    pub payload: Vec<u8>,
}

/// 把整段缓冲切成 capsule 序列（官方 `http3.CapsuleReader` 的等价实现）。
pub fn parse_capsules(buf: &[u8]) -> Result<Vec<Capsule>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < buf.len() {
        let (type_id, n) = varint_read(&buf[pos..]).ok_or("capsule: truncated type")?;
        pos += n;
        let (len, n) = varint_read(&buf[pos..]).ok_or("capsule: truncated length")?;
        pos += n;
        let len = len as usize;
        if len > MAX_CAPSULE_PAYLOAD {
            return Err(format!(
                "capsule: payload {len} exceeds {MAX_CAPSULE_PAYLOAD}"
            ));
        }
        let end = pos.checked_add(len).ok_or("capsule: length overflow")?;
        if end > buf.len() {
            return Err("capsule: truncated payload".to_string());
        }
        out.push(Capsule {
            type_id,
            payload: buf[pos..end].to_vec(),
        });
        pos = end;
    }
    Ok(out)
}

/// 编码一条 capsule。
pub fn encode_capsule(type_id: u64, payload: &[u8]) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(varint_len(type_id) + varint_len(payload.len() as u64) + payload.len());
    varint_put(&mut out, type_id);
    varint_put(&mut out, payload.len() as u64);
    out.extend_from_slice(payload);
    out
}

fn encode_addr_entry(request_id: u64, prefix: &IpPrefix, out: &mut Vec<u8>) {
    varint_put(out, request_id);
    out.push(if prefix.is_v4() { 4 } else { 6 });
    out.extend_from_slice(&prefix.ip);
    out.push(prefix.bits);
}

fn parse_addr_entry(buf: &[u8], pos: &mut usize) -> Result<(u64, IpPrefix), String> {
    let (request_id, n) = varint_read(&buf[*pos..]).ok_or("address: truncated request id")?;
    *pos += n;
    if *pos >= buf.len() {
        return Err("address: truncated ip version".to_string());
    }
    let ver = buf[*pos];
    *pos += 1;
    let len = match ver {
        4 => 4,
        6 => 16,
        other => return Err(format!("invalid IP version: {other}")),
    };
    if *pos + len + 1 > buf.len() {
        return Err("address: truncated ip".to_string());
    }
    let ip = buf[*pos..*pos + len].to_vec();
    *pos += len;
    let bits = buf[*pos];
    *pos += 1;
    Ok((request_id, IpPrefix::new(ip, bits)?))
}

/// 编码 `ADDRESS_REQUEST`（客户端向服务端申请地址）。
pub fn encode_address_request(reqs: &[(u64, IpPrefix)]) -> Vec<u8> {
    let mut payload = Vec::new();
    for (id, p) in reqs {
        encode_addr_entry(*id, p, &mut payload);
    }
    encode_capsule(CAPSULE_ADDRESS_REQUEST, &payload)
}

pub fn parse_address_request(payload: &[u8]) -> Result<Vec<(u64, IpPrefix)>, String> {
    if payload.is_empty() {
        return Err("ADDRESS_REQUEST capsule contains no addresses".to_string());
    }
    let mut pos = 0usize;
    let mut out = Vec::new();
    while pos < payload.len() {
        if out.len() >= 8192 {
            return Err(CAPSULE_LIMIT.to_string()
                + ": ADDRESS_REQUEST capsule contains too many addresses (maximum 8192)");
        }
        let (id, prefix) = parse_addr_entry(payload, &mut pos)?;
        if id == 0 {
            return Err("ADDRESS_REQUEST capsule contains a zero request ID".to_string());
        }
        out.push((id, prefix));
    }
    Ok(out)
}

pub fn encode_address_assign(assigned: &[AssignedAddress]) -> Vec<u8> {
    let mut payload = Vec::new();
    for a in assigned {
        encode_addr_entry(a.request_id, &a.prefix, &mut payload);
    }
    encode_capsule(CAPSULE_ADDRESS_ASSIGN, &payload)
}

pub fn parse_address_assign(payload: &[u8]) -> Result<Vec<AssignedAddress>, String> {
    let mut pos = 0usize;
    let mut out = Vec::new();
    while pos < payload.len() {
        if out.len() >= 8192 {
            return Err(CAPSULE_LIMIT.to_string()
                + ": ADDRESS_ASSIGN capsule contains too many addresses (maximum 8192)");
        }
        let (request_id, prefix) = parse_addr_entry(payload, &mut pos)?;
        out.push(AssignedAddress { request_id, prefix });
    }
    Ok(out)
}

pub fn encode_route_advertisement(routes: &[IpRoute]) -> Vec<u8> {
    let mut payload = Vec::new();
    for r in routes {
        payload.push(if r.start.len() == 4 { 4 } else { 6 });
        payload.extend_from_slice(&r.start);
        payload.extend_from_slice(&r.end);
        payload.push(r.ip_protocol);
    }
    encode_capsule(CAPSULE_ROUTE_ADVERTISEMENT, &payload)
}

pub fn parse_route_advertisement(payload: &[u8]) -> Result<Vec<IpRoute>, String> {
    let mut pos = 0usize;
    let mut out = Vec::new();
    while pos < payload.len() {
        if out.len() >= 8192 {
            return Err(CAPSULE_LIMIT.to_string()
                + ": ROUTE_ADVERTISEMENT capsule contains too many routes (maximum 8192)");
        }
        let ver = payload[pos];
        pos += 1;
        let len = match ver {
            4 => 4,
            6 => 16,
            other => return Err(format!("invalid IP version: {other}")),
        };
        if pos + len * 2 + 1 > payload.len() {
            return Err("ROUTE_ADVERTISEMENT capsule truncated".to_string());
        }
        let start = payload[pos..pos + len].to_vec();
        pos += len;
        let end = payload[pos..pos + len].to_vec();
        pos += len;
        let ip_protocol = payload[pos];
        pos += 1;
        if start > end {
            return Err("start IP is greater than end IP".to_string());
        }
        if let Some(prev) = out.last() {
            check_route_order(
                prev,
                &IpRoute {
                    start: start.clone(),
                    end: end.clone(),
                    ip_protocol,
                },
            )?;
        }
        out.push(IpRoute {
            start,
            end,
            ip_protocol,
        });
    }
    Ok(out)
}

/// `ROUTE_ADVERTISEMENT` 相邻两段的顺序校验（官方 `checkRouteOrder`）：
/// 先按地址族（位宽）再按 `ipProtocol` 升序；同族同协议时要求前段 `end` 严格小于后段 `start`。
fn check_route_order(prev: &IpRoute, next: &IpRoute) -> Result<(), String> {
    let prev_family = prev.start.len();
    let next_family = next.start.len();
    let cmp = prev_family
        .cmp(&next_family)
        .then(prev.ip_protocol.cmp(&next.ip_protocol));
    match cmp {
        std::cmp::Ordering::Greater => Err(format!(
            "routes are not ordered by IP version and IP protocol: {}-{} (protocol {}) precedes {}-{} (protocol {})",
            format_addr(&prev.start),
            format_addr(&prev.end),
            prev.ip_protocol,
            format_addr(&next.start),
            format_addr(&next.end),
            next.ip_protocol
        )),
        std::cmp::Ordering::Equal => {
            if prev.end >= next.start {
                return Err(format!(
                    "IP address ranges {}-{} and {}-{} (protocol {}) overlap or are not in ascending order",
                    format_addr(&prev.start),
                    format_addr(&prev.end),
                    format_addr(&next.start),
                    format_addr(&next.end),
                    next.ip_protocol
                ));
            }
            Ok(())
        }
        std::cmp::Ordering::Less => Ok(()),
    }
}

/// 某个地址是否落在前缀内（官方 `netip.Prefix.Contains`，要求地址族一致）。
pub fn prefix_contains(prefix: &IpPrefix, addr: &[u8]) -> bool {
    if prefix.ip.len() != addr.len() {
        return false;
    }
    mask_prefix(addr, prefix.bits) == prefix.ip
}

/// 官方 `connectip` 的两个拒绝前缀：`0.0.0.0/32`（v4）/ `::/128`（v6）。
pub fn rejected_prefix(v4: bool) -> IpPrefix {
    if v4 {
        IpPrefix::new(vec![0; 4], 32).expect("0.0.0.0/32")
    } else {
        IpPrefix::new(vec![0; 16], 128).expect("::/128")
    }
}

/// 官方 `connectip.AssignedAddress.Rejected()`：`0.0.0.0/32` 与 `::/128` 表示「拒绝了该请求」。
pub fn is_rejected(prefix: &IpPrefix) -> bool {
    (prefix.ip.len() == 4 && prefix.ip == [0u8; 4] && prefix.bits == 32)
        || (prefix.ip.len() == 16 && prefix.ip == [0u8; 16] && prefix.bits == 128)
}

/// 官方 `transport/internet/masque.Conn.serveAddressAssignments` 的核心判定：
/// 收到新 `ADDRESS_ASSIGN` 后，只要本地某个地址不再被任何「非拒绝」前缀覆盖，
/// 就说明代理撤回了地址 → 隧道必须关闭。
pub fn withdrawn_local(local: &[IpPrefix], assigned: &[AssignedAddress]) -> Option<IpPrefix> {
    local
        .iter()
        .find(|p| {
            let addr = p.local_addr();
            !assigned
                .iter()
                .any(|a| !is_rejected(&a.prefix) && prefix_contains(&a.prefix, &addr))
        })
        .cloned()
}

fn ipv4_checksum(header: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < header.len() {
        sum += u16::from_be_bytes([header[i], header[i + 1]]) as u32;
        i += 2;
    }
    if i < header.len() {
        sum += (header[i] as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// 组装一条 datagram capsule：`contextID(0) | IPv4/IPv6 包`，
/// 并按官方 `composeDatagram` 递减 TTL / HopLimit 后重算 IPv4 头校验和。
/// 只做「TTL-1 + IPv4 头校验和重算」，返回可直接塞进 DATAGRAM 的 IP 包。
/// h2 还要再包一层 capsule（`compose_datagram`），h3 直接发 QUIC DATAGRAM。
pub fn compose_ip_packet(packet: &[u8]) -> Result<Vec<u8>, String> {
    if packet.is_empty() {
        return Err("empty IP packet".to_string());
    }
    let mut body = packet.to_vec();
    match body[0] >> 4 {
        4 => {
            if body.len() < 20 {
                return Err("connect-ip: IPv4 packet too short".to_string());
            }
            let hdr_len = ((body[0] & 0x0f) as usize) << 2;
            let total_len = u16::from_be_bytes([body[2], body[3]]) as usize;
            if hdr_len < 20 || hdr_len > total_len || total_len > body.len() {
                return Err(format!(
                    "connect-ip: malformed IPv4 header: header length {hdr_len}, total length {total_len}, packet length {}",
                    body.len()
                ));
            }
            let ttl = body[8];
            if ttl <= 1 {
                return Err(format!("connect-ip: datagram TTL too small: {ttl}"));
            }
            body[8] -= 1;
            // 官方 `calculateIPv4Checksum` 按「校验和字段置零」计算；这里保持同样的口径。
            body[10..12].copy_from_slice(&[0, 0]);
            let sum = ipv4_checksum(&body[..hdr_len]);
            body[10..12].copy_from_slice(&sum.to_be_bytes());
        }
        6 => {
            if body.len() < 40 {
                return Err("connect-ip: IPv6 packet too short".to_string());
            }
            let hop = body[7];
            if hop <= 1 {
                return Err(format!("connect-ip: datagram Hop Limit too small: {hop}"));
            }
            body[7] -= 1;
        }
        other => return Err(format!("connect-ip: unknown IP versions: {other}")),
    }
    Ok(body)
}

/// h2 的 DATAGRAM capsule：`type=0 + len + [contextID 0][IP 包]`。
pub fn compose_datagram(packet: &[u8]) -> Result<Vec<u8>, String> {
    let body = compose_ip_packet(packet)?;
    let mut payload = vec![0u8]; // contextID = 0
    payload.extend_from_slice(&body);
    Ok(encode_capsule(CAPSULE_DATAGRAM, &payload))
}

/// 打开一条 datagram capsule，返回其中的 IP 包（忽略 contextID）。
pub fn parse_datagram_capsule(payload: &[u8]) -> Result<&[u8], String> {
    if payload.is_empty() {
        return Err("datagram capsule: empty".to_string());
    }
    let (ctx, n) = varint_read(payload).ok_or("datagram capsule: bad context id")?;
    if ctx != 0 {
        return Err(format!("datagram capsule: unsupported context id {ctx}"));
    }
    Ok(&payload[n..])
}

/// masque 出站的生效参数（等价官方 `masque.ClientConfig` + `masque.Config`）。
/// masque 入站账号：官方 `MasqueUserConfig`（`email` 即账号名，`pass` 是 Basic 密码）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MasqueServerUser {
    pub email: String,
    pub pass: String,
    pub level: u32,
}

/// masque 入站配置：官方 `MasqueServerConfig{Users, Clients, Address []string, MTU}`。
/// `address` 必须是带前缀的地址（`127.0.0.1/32`、`::/128`），最多一个 IPv4 加一个 IPv6。
#[derive(Debug, Clone, Default)]
pub struct MasqueServerSettings {
    pub users: Vec<MasqueServerUser>,
    /// 官方 `pathMatcher`：`masqueSettings.path` 模板（`{target}`/`{ipproto}` 已替换成 `*`）
    /// 解析出的路径部分（已做 percent 解码，对齐 Go `url.URL.Path`）。
    pub path: String,
    /// 模板里的查询参数（键、值都已解码），比较时按键集合 + 值序列逐项相等。
    pub path_query: Vec<(String, Vec<String>)>,
    /// 每个地址族一项：`prefix` 是官方 `Masked()` 后的池前缀，`server` 是配置里写的主机地址。
    pub address: Vec<MasqueServerAddress>,
    pub mtu: u32,
    /// 官方 `transport/internet/masque/hub.go` 的 `FinalMask.ListenPacket`：
    /// 入站的 QUIC socket 同样要过 `finalmask.udp` 链。
    pub udp_layers: Vec<crate::finalmask_udp::UdpLayer>,
    /// `streamSettings.sockopt`：官方 `hub.go` 的 `ListenSystemPacket(..., SocketSettings)`
    /// 对入站 UDP socket 同样设 mark/interface。
    pub sockopt: Option<crate::config::Sockopt>,
}

#[derive(Debug, Clone)]
pub struct MasqueServerAddress {
    pub prefix: IpPrefix,
    pub server: Vec<u8>,
    /// 配置里写的原始 `address` 文本。官方报错回显的是它（`fd00::1/128`），
    /// 不是规范化后的 `fd00:0:0:0:0:0:0:1/128`。
    pub raw: String,
}

/// 官方 `transport/internet/masque/hub.go` 的 `serverVersions`：
/// `h2 = alpn 含 h2`，`h3 = alpn 含 h3 || !h2`（没写 alpn 时默认只开 h3）。
pub fn server_versions(alpn: &[String]) -> (bool, bool) {
    let h2 = alpn.iter().any(|a| a.eq_ignore_ascii_case("h2"));
    let h3 = alpn.iter().any(|a| a.eq_ignore_ascii_case("h3")) || !h2;
    (h2, h3)
}

impl MasqueServerSettings {
    pub fn sockopt_active(&self) -> bool {
        self.sockopt.as_ref().is_some_and(sockopt_is_active)
    }

    /// 按官方 `infra/conf/masque.go` 的 `Build` 顺序逐条校验，报错措辞尽量保持官方原文。
    pub fn from_in(
        s: &crate::config::InSettings,
        stream: Option<&crate::config::StreamSettings>,
    ) -> Result<Self, String> {
        let mut users = Vec::new();
        let mut emails: Vec<String> = Vec::new();
        // 官方 `Build`：`clients` 非空时覆盖 `users`。
        let list = if s.clients.is_empty() {
            &s.users
        } else {
            &s.clients
        };
        for u in list {
            let email = u.email.clone().unwrap_or_default();
            if email.is_empty() {
                return Err(r#"MASQUE: "email" is empty"#.to_string());
            }
            if email.contains(':') {
                return Err(format!(r#"MASQUE: invalid "email" {email}"#));
            }
            let pass = u.pass.clone().unwrap_or_default();
            if pass.is_empty() {
                return Err(format!(r#"MASQUE: "pass" of {email} is empty"#));
            }
            let key = email.to_lowercase();
            if emails.contains(&key) {
                return Err(format!(r#"MASQUE: duplicate "email" {email}"#));
            }
            emails.push(key);
            users.push(MasqueServerUser {
                email,
                pass,
                level: u.level.unwrap_or(0),
            });
        }
        let addrs = s.address.as_ref().map(|a| a.all()).unwrap_or_default();
        if addrs.is_empty() {
            return Err(r#"MASQUE: "address" is not set"#.to_string());
        }
        let mut prefixes = Vec::new();
        let mut v4 = false;
        let mut v6 = false;
        for a in &addrs {
            // 官方 `netip.ParsePrefix` 保留配置里的主机地址，池用的是 `Masked()`。
            let (server, bits) = parse_server_addr(a)
                .map_err(|e| format!(r#"MASQUE: invalid "address" {a} > {e}"#))?;
            let masked = mask_prefix(&server, bits);
            let prefix = IpPrefix::new(masked.clone(), bits)?;
            if (prefix.is_v4() && v4) || (!prefix.is_v4() && v6) {
                return Err(
                    r#"MASQUE: "address" takes at most one IPv4 and one IPv6 prefix"#.to_string(),
                );
            }
            v4 |= prefix.is_v4();
            v6 |= !prefix.is_v4();
            prefixes.push(MasqueServerAddress {
                prefix,
                server,
                raw: a.clone(),
            });
        }
        // 官方 `Build()` 末尾：`users`、`address` 之后才校验 `mtu` 范围（批次 458）。
        if let Some(mtu) = s.mtu {
            if mtu != 0 && !(1280..=65535).contains(&mtu) {
                return Err(r#"MASQUE: "mtu" must be between 1280 and 65535"#.to_string());
            }
        }
        // 官方 `NewServer`（创建期，不在 `Build` 期）：先要求传输是 masque，再要求
        // security=tls。用 `CREATE:` 前缀让上层包成
        // `main: failed to create server > proxy/masque: …`。`users`/`address` 这些
        // `Build` 期校验都在它之前跑完。
        let network = stream.and_then(|st| st.network.clone()).unwrap_or_default();
        if network != "masque" {
            return Err("CREATE:not masque transport".to_string());
        }
        // 官方顺序实测：`users`/`email` 与 `address` 都先于 `security: "tls"`（批次 282）。
        // 与 `not masque transport` 一样，这条也在创建期（`NewServer`）报。
        let security = stream
            .and_then(|st| st.security.clone())
            .unwrap_or_default();
        if security != "tls" {
            return Err(r#"CREATE:MASQUE requires "security": "tls""#.to_string());
        }
        // 官方 `newPathMatcher(config.Path)`：`url.ParseRequestURI` 后必须有 `/` 开头的 Path；
        // 模板变量已在 `infra/conf` 里换成 `*`（batch 77 起由 `normalize_path` 复刻）。
        let raw_path = stream
            .and_then(|st| st.masque_settings.as_ref())
            .and_then(|ms| ms.path.clone())
            .filter(|p| !p.is_empty())
            .map(|p| normalize_path(&p))
            .transpose()?
            .unwrap_or_else(|| DEFAULT_PATH.to_string());
        let (path, path_query) = split_path_and_query(&raw_path);
        let mtu = s.mtu.unwrap_or(0);
        // 官方 `proxy/masque.NewServer`：`mtu == 0` 时回落到 `masque.MinPacketSize`（1280）。
        // 配置构建期不报错（`-test` 对 mtu=0 仍是 `Configuration OK.`），运行时才取默认值。
        let mtu = if mtu == 0 {
            MIN_PACKET_SIZE as u32
        } else {
            mtu
        };
        let udp_layers = stream
            .and_then(|st| st.finalmask.as_ref())
            .map(|fm| crate::finalmask_udp::layers_from_chain(&fm.udp))
            .transpose()?
            .unwrap_or_default();
        let sockopt = stream.and_then(|st| st.sockopt.clone());
        Ok(Self {
            users,
            path,
            path_query,
            address: prefixes,
            mtu,
            udp_layers,
            sockopt,
        })
    }

    /// 官方在 `proxy/masque.NewServer` 里才检查「前缀内必须是可用主机地址」
    /// （不是网络地址/广播地址），因此错误链挂在服务创建期而不是配置构建期。
    /// 官方 `pathMatcher.match`：`u.Path == m.path && maps.EqualFunc(u.Query(), m.query, slices.Equal)`。
    /// `uri_path` / `query` 传请求 URI 里的原始片段（内部做 percent 解码）。
    pub fn path_matches(&self, uri_path: &str, query: Option<&str>) -> bool {
        if percent_decode(uri_path) != self.path {
            return false;
        }
        let mut got: Vec<(String, Vec<String>)> = Vec::new();
        for pair in query.unwrap_or("").split('&').filter(|p| !p.is_empty()) {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            let k = percent_decode(&k.replace('+', " "));
            let v = percent_decode(&v.replace('+', " "));
            match got.iter_mut().find(|(ek, _)| *ek == k) {
                Some((_, vals)) => vals.push(v),
                None => got.push((k, vec![v])),
            }
        }
        if got.len() != self.path_query.len() {
            return false;
        }
        got.iter().all(|(k, vals)| {
            self.path_query
                .iter()
                .find(|(ek, _)| ek == k)
                .map(|(_, want)| want == vals)
                .unwrap_or(false)
        })
    }

    pub fn validate_host_addrs(&self) -> Result<(), String> {
        for a in &self.address {
            let masked = a.prefix.ip.clone();
            let bits = a.prefix.bits;
            let server = &a.server;
            let is_bcast = a.prefix.is_v4() && last_addr(&masked, bits) == *server;
            if masked == *server || is_bcast {
                return Err(format!("address {} is not a host address", a.raw));
            }
        }
        Ok(())
    }
}

/// Go `url.Parse` 的 percent 解码（`%XX` 失败时原样保留，与 Go 的宽松行为近似）。
/// 官方 `Int32Range` 的 `rand()`：在 `[from, to]` 里随机取一个（`from == to` 时是定值）。
/// 显式配 0 时返回 0，调用方按官方语义处理成「不限」。
fn int_range_pick(r: &crate::config::XmuxIntRange, dflt: (i64, i64)) -> i64 {
    pick_in_range(r.from, r.to, dflt)
}

fn int_range_pick_default(dflt: (i64, i64)) -> i64 {
    pick_in_range(dflt.0, dflt.1, dflt)
}

fn pick_in_range(from: i64, to: i64, dflt: (i64, i64)) -> i64 {
    let (mut f, mut t) = (from, to);
    if f == 0 && t == 0 {
        return 0;
    }
    if f <= 0 || t <= 0 {
        f = dflt.0;
        t = dflt.1;
    }
    let (lo, hi) = (f.min(t), f.max(t));
    let span = (hi - lo + 1) as u64;
    lo + (next_rand() % span) as i64
}

/// 无依赖的 LCG：只用来「在区间里随机取一个」，同一个连接内值固定。
fn next_rand() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEED: AtomicU64 = AtomicU64::new(0x9E37_79B9_7F4A_7C15);
    let mut cur = SEED.load(Ordering::Relaxed);
    loop {
        let next = cur
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        match SEED.compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return next >> 17,
            Err(seen) => cur = seen,
        }
    }
}

pub fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (hex_val(b[i + 1]), hex_val(b[i + 2])) {
                out.push((h * 16 + l) as char);
                i += 3;
                continue;
            }
        }
        out.push(b[i] as char);
        i += 1;
    }
    out
}

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// 把 `path?query` 拆成「路径 + 查询项列表」，供 `pathMatcher` 比较用。
pub fn split_path_and_query(raw: &str) -> (String, Vec<(String, Vec<String>)>) {
    let (path, query) = raw.split_once('?').unwrap_or((raw, ""));
    let mut list: Vec<(String, Vec<String>)> = Vec::new();
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let k = percent_decode(k);
        let v = percent_decode(v);
        match list.iter_mut().find(|(ek, _)| *ek == k) {
            Some((_, vals)) => vals.push(v),
            None => list.push((k, vec![v])),
        }
    }
    (percent_decode(path), list)
}

/// 解析 `a.b.c.d/n` 或 `[::]/n` 为「主机地址 + 前缀长度」，不要求低位全零。
pub fn parse_server_addr(s: &str) -> Result<(Vec<u8>, u8), String> {
    let (addr, bits) = s
        .rsplit_once('/')
        .ok_or_else(|| format!("netip.ParsePrefix({s:?}): no '/'"))?;
    // 官方 `netip.ParsePrefix`：先 `ParseAddr`，再解析位数，所以地址非法时位数错误不会
    // 被报出来。地址解析复用 `net/xicmp/netip.rs` 里对 `netip.ParseAddr` 的逐字复刻——
    // 方括号不在 Go 的语法里（`[::]/0` 在官方报 ParseAddr 错），这里不能再宽容掉。
    use crate::net::xicmp::netip::{go_quote, parse_addr};
    let ip: std::net::IpAddr =
        parse_addr(addr).map_err(|e| format!("netip.ParsePrefix({}): {e}", go_quote(s)))?;
    // 位数先按 32 位整数解析：`300` 这种超出 8 位的官方报的是范围错，而不是语法错。
    let bits_val: u32 = bits.parse().map_err(|_| {
        format!(
            "netip.ParsePrefix({}): bad bits after slash: {}",
            go_quote(s),
            go_quote(bits)
        )
    })?;
    let bytes = match ip {
        std::net::IpAddr::V4(v4) => v4.octets().to_vec(),
        std::net::IpAddr::V6(v6) => v6.octets().to_vec(),
    };
    if bits_val as usize > bytes.len() * 8 {
        return Err(format!(
            "netip.ParsePrefix({}): prefix length out of range",
            go_quote(s)
        ));
    }
    Ok((bytes, bits_val as u8))
}

/// `mark` / `interface` 必须落在 socket 上（官方 `SocketSettings` 的 `Control`）。
pub fn sockopt_is_active(o: &crate::config::Sockopt) -> bool {
    o.mark.is_some() || o.interface.as_deref().is_some_and(|d| !d.is_empty())
}

/// 解析 `a.b.c.d/n` 或 `[::]/n`：与官方 `netip.ParsePrefix` 的 `Masked()` 要求一致。
pub fn parse_prefix(s: &str) -> Result<IpPrefix, String> {
    let (server, bits) = parse_server_addr(s)?;
    IpPrefix::new(mask_prefix(&server, bits), bits)
}

#[derive(Debug, Clone, Default)]
pub struct MasqueClientSettings {
    pub address: String,
    pub port: u16,
    pub remote_dns: Vec<String>,
    pub host: Option<String>,
    pub path: String,
    pub headers: HashMap<String, String>,
    /// 是否带 WARP（官方 `config.Warp != nil` 时走 Cloudflare 协议）。
    pub warp: bool,
    /// WARP 客户端证书（私钥现算，见 `masque_warp`）。
    pub warp_cert: Option<std::sync::Arc<crate::transport::masque_warp::WarpCert>>,
    /// WARP 对端公钥 SPKI DER（钉扎用）。
    pub warp_public_key: Option<Vec<u8>>,
    /// `warp.address`：隧道本地地址（官方 `SetAssignedAddresses`）。
    pub warp_address: Vec<String>,
    /// TLS SNI：`tlsSettings.serverName`，缺省回落到 `masqueSettings.host`。
    pub sni: Option<String>,
    /// 是否接受自签名证书，默认 `true`；`allowSelfSigned=false` 时必须有 pin 才放行。
    pub allow_self_signed: bool,
    /// `tlsSettings.pinnedPeerCertSha256`（hex，可带冒号）。
    pub pin: Option<[u8; 32]>,
    /// `tlsSettings` 的 pcs/vcn 校验策略；非空时优先于 `allowSelfSigned`。
    pub policy: crate::peer_verify::TlsClientPolicy,
    /// h2 保活周期（官方 `xmux.hKeepAlivePeriod`，0/缺省 → 45s，负数 → 关闭）。
    pub keep_alive: Option<std::time::Duration>,
    /// `xmux.hKeepAlivePeriod` 的原始秒数（未配置为 `None`）：h3 的 KeepAlivePeriod 直接用它。
    pub keep_alive_raw: Option<i64>,
    /// 官方 `xmux.hMaxReusableSecs`（默认 1800–3000 随机取一个）：一条隧道用满多久就不再复用。
    /// `None` 表示不限（配成 0 时官方不设 `UnreusableAt`）。官方 masque 会真的消费这个值。
    pub max_reusable: Option<std::time::Duration>,
    /// `tlsSettings.alpn`：官方 `usesHTTP2` 据此选择 h2 / h3。
    pub alpn: Vec<String>,
    /// 官方 `streamSettings.quicParams`（masque h3 的 idle/窗口/MTU 参数）。
    pub quic: Option<crate::config::QuicParams>,
    /// 官方 `streamSettings.finalmask` 的 **udp** 链：masque 的 QUIC socket 也要过这层
    /// （`transport/internet/masque/dialer.go` 里 `FinalMask.DialUDP`）。
    pub udp_layers: Vec<crate::finalmask_udp::UdpLayer>,
    /// **tcp** 链（h2 分支）：官方 `FinalMask.DialTCP` 包住 h2 的 TCP 连接，
    /// TLS 握手与 HTTP/2 帧都走包好之后的流。
    pub tcp_masks: Vec<crate::config::MaskEntry>,
    /// `streamSettings.sockopt`：官方 `dialer.go` 的 `DialSystem(ctx, dest, SocketSettings)`
    /// 会把 mark/interface/tcpFastOpen 等设到底层 socket 上，h2 的 TCP 与 h3 的 UDP 都吃。
    pub sockopt: Option<crate::config::Sockopt>,
    /// `sockopt.dialerProxy` 的 tag（官方 `redirect()` 用）。
    pub dialer_proxy_tag: Option<String>,
    /// 解析好的中转出站；`None` 表示 tag 不存在或不是可用的明文代理。
    pub dialer_hop: Option<crate::sockopt::DialerHop>,
}

/// 官方 path 模板只允许 `{target}` / `{ipproto}` 两个变量，其余花括号直接报错。
fn normalize_path(path: &str) -> Result<String, String> {
    let replaced = path
        .replace("{target}", "*")
        .replace("{ipproto}", "*")
        .replace("{?target,ipproto}", "?target=*&ipproto=*")
        .replace("{?ipproto,target}", "?ipproto=*&target=*")
        .replace("{&target,ipproto}", "&target=*&ipproto=*")
        .replace("{&ipproto,target}", "&ipproto=*&target=*");
    if !replaced.starts_with('/') || replaced.contains('{') || replaced.contains('}') {
        return Err(format!(
            "invalid \"path\": {path}, only the variables {{target}} and {{ipproto}} are supported"
        ));
    }
    Ok(replaced)
}

impl MasqueClientSettings {
    /// `sockopt` 里有没有「必须在 bind 前设下去」的项（mark / interface）。
    pub fn sockopt_active(&self) -> bool {
        self.sockopt.as_ref().is_some_and(sockopt_is_active)
    }

    /// 官方 `usesHTTP2`：ALPN 含 `h2` 且不含 `h3` 时走 HTTP/2，否则（含未配置）走 h3。
    pub fn uses_http2(&self) -> bool {
        self.alpn.iter().any(|a| a == "h2") && !self.alpn.iter().any(|a| a == "h3")
    }

    /// 官方 `masque/dialer.go` 的 `authority(config, serverName, port)`：
    /// 配了 `host`（`masqueSettings.host`）就直接用它；否则拿 TLS serverName 去掉方括号，
    /// 443 端口裸主机名（IPv6 补方括号），其它端口 `JoinHostPort`。少这一步，
    /// `address` 写成裸 IPv6 时 `https://::1/...` 会被 `http::Uri` 判成非法 authority。
    pub fn authority(&self) -> String {
        if let Some(h) = self.host.as_ref().filter(|h| !h.is_empty()) {
            return h.clone();
        }
        let server_name = self.sni.clone().unwrap_or_else(|| self.address.clone());
        let name = server_name
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        if self.port == 443 {
            if name.parse::<std::net::Ipv6Addr>().is_ok() {
                return format!("[{name}]");
            }
            return name;
        }
        crate::sockopt::join_host_port(&name, self.port)
    }

    pub fn from_out(
        settings: &OutSettings,
        stream: Option<&StreamSettings>,
    ) -> Result<Self, String> {
        let address = settings
            .address
            .as_ref()
            .and_then(|a| a.text())
            .ok_or_else(|| "MASQUE: \"address\" is not set".to_string())?;
        // 官方 `MasqueClientConfig.Build`：`c.Port == 0` 即报未设置（`uint16` 零值）。
        let port = settings
            .port
            .filter(|p| *p != 0)
            .ok_or_else(|| "MASQUE: \"port\" is not set".to_string())?;
        let mut out = Self {
            address,
            port,
            remote_dns: settings.remote_dns.clone().unwrap_or_default(),
            path: DEFAULT_PATH.to_string(),
            dialer_proxy_tag: stream
                .and_then(|s| s.sockopt.as_ref())
                .and_then(|so| so.dialer_proxy.clone())
                .filter(|t| !t.is_empty()),
            allow_self_signed: true,
            keep_alive: Some(std::time::Duration::from_secs(45)),
            // 官方在 `xmux` 缺省时也走 `&splithttp.XmuxConfig{}`，于是拿归一化默认值
            // 1800–3000s 随机取一个当 `UnreusableAt`；这里同样给个默认到期时刻。
            max_reusable: Some(std::time::Duration::from_secs(
                int_range_pick_default((1800, 3000)) as u64,
            )),
            ..Default::default()
        };
        for s in &out.remote_dns.clone() {
            if s.parse::<std::net::IpAddr>().is_err() {
                return Err(format!("MASQUE: invalid \"remoteDNS\" {s}"));
            }
        }
        if let Some(st) = stream {
            // 官方 `masque` 传输只能配 `tls`；network 不填时按 masque 处理。
            if let Some(net) = st.network.as_deref() {
                if net != "masque" {
                    return Err(format!("transport must be \"masque\", got {net}"));
                }
            }
            if st.security.as_deref() != Some("tls") {
                // 官方不用 load 期报错，而是在创建 handler 时报（见 main.rs 的 CREATE 标记）。
                return Err("CREATE:MASQUE requires \"security\": \"tls\"".to_string());
            }
            if let Some(ts) = st.tls_settings.as_ref() {
                out.sni = ts.server_name.clone().or(out.sni.clone());
                if let Some(p) = ts.pinned_peer_cert_sha256.as_ref() {
                    out.pin = Some(parse_pin_hex(p)?);
                }
                out.policy =
                    crate::peer_verify::TlsClientPolicy::from_settings(ts, out.sni.as_deref())
                        .map_err(|e| e.to_string())?;
                out.alpn = ts.alpn.clone();
            }
            out.quic = st.quic_params.clone();
            out.sockopt = st.sockopt.clone();
            if let Some(ms) = st.masque_settings.as_ref() {
                if let Some(w) = ms.warp.as_ref() {
                    // 官方 `useWarp`：私钥必须在造证书时就校验，失败即 `invalid WARP private key`。
                    let cert = crate::transport::masque_warp::WarpCert::from_private_key(
                        w.private_key.as_deref().unwrap_or_default(),
                    )
                    .map_err(|e| format!("MASQUE: {e}"))?;
                    let public = crate::transport::masque_warp::parse_public_key(
                        w.public_key.as_deref().unwrap_or_default(),
                    )
                    .map_err(|e| format!("MASQUE: invalid WARP publicKey > {e}"))?;
                    out.warp = true;
                    out.warp_cert = Some(std::sync::Arc::new(cert));
                    out.warp_public_key = Some(public);
                    out.warp_address = w.address.clone().unwrap_or_default();
                    // 官方：warp 下 host/path 缺省分别回落到 WarpHost / WarpPath。
                    if out.host.as_deref().map(|h| h.is_empty()).unwrap_or(true) {
                        out.host = Some("cloudflareaccess.com".to_string());
                    }
                    if out.path.is_empty() || out.path == DEFAULT_PATH {
                        out.path = "/".to_string();
                    }
                }
                if let Some(v) = ms.allow_self_signed {
                    out.allow_self_signed = v;
                    // 关闭自签名放行时，必须能和某个 pin 对上，否则握手阶段必然失败。
                    if !v && out.policy.is_empty() {
                        return Err(
                            "\"allowSelfSigned\" is false but no pinnedPeerCertSha256 is set"
                                .to_string(),
                        );
                    }
                }
                // `warp` 的配置校验一律由 main.rs 的 `check_masque_warp` 完成（顺序早于本函数），
                // warp 的运行期数据面（`cf-connect-ip` 协议头、H3 datagram-draft-00 设置、QUIC 20 字节 CID、
                // `SetAssignedAddresses` 由 `masque_h2` 在建隧道时落地）见 `masque_h2.rs`。
                let _ = ms.warp.as_ref();
                if let Some(x) = ms.xmux.as_ref() {
                    // 官方 masque 确实用 `splithttp.NewXmuxManager`（`proxy/masque/client.go:97-100`
                    // 把整个 `transportConfig.Xmux` 传进去），但两条上限在 masque 路径上一条生效、
                    // 一条不生效：
                    // - `hMaxReusableSecs` → `XmuxClient.UnreusableAt`，`getXmuxClient` 到点淘汰，
                    //   在 masque 里**真的生效**（显式配 `"1-1"` 时能观测到每次都换新连接）；
                    // - `hMaxRequestTimes` → `LeftRequests`，而 masque 的 `getTunnel` 从不递减它
                    //   （只有 splithttp 的 dialer 和 xdrive 会 `LeftRequests.Add(-1)`），配了也不生效。
                    // 所以这里只把 `hMaxReusableSecs` 接进运行期，`hMaxRequestTimes` 只校验写法。
                    if let Some(v) = x.h_max_request_times.as_ref() {
                        // 官方 `LeftRequests` 在 masque 路径上从不递减，配了也不生效；这里只校验写法。
                        v.bounds(600, 900).map_err(|e| format!("MASQUE: {e}"))?;
                    }
                    if let Some(v) = x.h_max_reusable_secs.as_ref() {
                        let secs = int_range_pick(v, (1800, 3000));
                        out.max_reusable = if secs > 0 {
                            Some(std::time::Duration::from_secs(secs as u64))
                        } else {
                            None
                        };
                    }
                    if let Some(v) = x.h_keep_alive_period {
                        out.keep_alive_raw = Some(v);
                        out.keep_alive = if v > 0 {
                            Some(std::time::Duration::from_secs(v as u64))
                        } else if v == 0 {
                            Some(std::time::Duration::from_secs(45))
                        } else {
                            None
                        };
                    }
                }
                if let Some(h) = ms.host.as_ref() {
                    out.host = Some(h.clone());
                }
                if let Some(p) = ms.path.as_ref() {
                    if !p.is_empty() {
                        out.path = normalize_path(p)?;
                    }
                }
                for (k, v) in ms.headers.clone().unwrap_or_default() {
                    match k.to_ascii_lowercase().as_str() {
                        "host" | "capsule-protocol" => {
                            return Err(format!("\"headers\" can't contain \"{k}\""));
                        }
                        "authorization" if (ms.user.is_some() || ms.pass.is_some()) => {
                            return Err(format!(
                                    "\"headers\" can't contain \"{k}\" when \"user\" or \"pass\" is set"
                                ));
                        }
                        _ => {}
                    }
                    out.headers.insert(k, v);
                }
                if let Some(u) = ms.user.as_ref() {
                    if u.contains(':') {
                        return Err(format!("invalid \"user\": {u}"));
                    }
                    let pass = ms.pass.clone().unwrap_or_default();
                    out.headers.insert(
                        "Authorization".to_string(),
                        format!("Basic {}", base64_encode(format!("{u}:{pass}").as_bytes())),
                    );
                }
            }
            // 官方 `masque/dialer.go`：`FinalMask.DialUDP(ctx, dest)` —— 出站的 QUIC
            // socket 也要过 udp 链（这里只建层；真正包 socket 在 dial_h3 里）。
            out.udp_layers = st
                .finalmask
                .as_ref()
                .map(|fm| crate::finalmask_udp::layers_from_chain(&fm.udp))
                .transpose()?
                .unwrap_or_default();
            // 官方 `masque/dialer.go`：`FinalMask.DialTCP` —— h2 分支的 TCP 连接同样过链。
            out.tcp_masks = st
                .finalmask
                .as_ref()
                .map(|fm| fm.tcp.clone())
                .unwrap_or_default();
        }
        Ok(out)
    }
}

/// `pinnedPeerCertSha256` 是 64 位 hex（允许冒号分隔）。
fn parse_pin_hex(s: &str) -> Result<[u8; 32], String> {
    let clean: String = s.chars().filter(|c| *c != ':').collect();
    if clean.len() != 64 {
        return Err(format!("MASQUE: invalid \"pinnedPeerCertSha256\": {s}"));
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16)
            .map_err(|_| format!("MASQUE: invalid \"pinnedPeerCertSha256\": {s}"))?;
    }
    Ok(out)
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    let mut i = 0;
    while i + 2 < input.len() {
        let b = [input[i], input[i + 1], input[i + 2]];
        out.push(TABLE[(b[0] >> 2) as usize] as char);
        out.push(TABLE[(((b[0] & 0x03) << 4) | (b[1] >> 4)) as usize] as char);
        out.push(TABLE[(((b[1] & 0x0f) << 2) | (b[2] >> 6)) as usize] as char);
        out.push(TABLE[(b[2] & 0x3f) as usize] as char);
        i += 3;
    }
    match input.len() - i {
        1 => {
            let b = [input[i], 0, 0];
            out.push(TABLE[(b[0] >> 2) as usize] as char);
            out.push(TABLE[(((b[0] & 0x03) << 4) | (b[1] >> 4)) as usize] as char);
            out.push('=');
            out.push('=');
        }
        2 => {
            let b = [input[i], input[i + 1], 0];
            out.push(TABLE[(b[0] >> 2) as usize] as char);
            out.push(TABLE[(((b[0] & 0x03) << 4) | (b[1] >> 4)) as usize] as char);
            out.push(TABLE[(((b[1] & 0x0f) << 2) | (b[2] >> 6)) as usize] as char);
            out.push('=');
        }
        _ => {}
    }
    out
}

/// 请求地址时官方固定申请 `0.0.0.0/32` 与 `::/128`。
pub fn default_address_requests() -> Vec<(u64, IpPrefix)> {
    vec![
        (
            1,
            IpPrefix {
                ip: vec![0, 0, 0, 0],
                bits: 32,
            },
        ),
        (
            2,
            IpPrefix {
                ip: vec![0; 16],
                bits: 128,
            },
        ),
    ]
}

#[cfg(test)]
mod tests {

    #[test]
    fn int_range_pick_uses_explicit_value_and_defaults() {
        let exact = crate::config::XmuxIntRange { from: 1, to: 1 };
        assert_eq!(
            int_range_pick(&exact, (1800, 3000)),
            1,
            "from==to 必须取定值"
        );
        let none = crate::config::XmuxIntRange { from: 0, to: 0 };
        assert_eq!(int_range_pick(&none, (1800, 3000)), 0, "显式 0 = 不限");
        for _ in 0..50 {
            let r = int_range_pick(
                &crate::config::XmuxIntRange { from: 5, to: 9 },
                (1800, 3000),
            );
            assert!((5..=9).contains(&r), "区间写法落在 [5,9]，实际 {r}");
            let d = int_range_pick_default((1800, 3000));
            assert!(
                (1800..=3000).contains(&d),
                "默认区间落在 [1800,3000]，实际 {d}"
            );
        }
    }

    use super::*;
    use crate::config::{MasqueStreamSettings, TlsSettings};

    #[test]
    fn authority_matches_official_rules() {
        let base = MasqueClientSettings {
            address: "example.com".into(),
            port: 443,
            ..Default::default()
        };
        assert_eq!(base.authority(), "example.com");
        let with_host = MasqueClientSettings {
            host: Some("cdn.example".into()),
            ..base.clone()
        };
        assert_eq!(with_host.authority(), "cdn.example");
        let v6 = MasqueClientSettings {
            address: "::1".into(),
            ..base.clone()
        };
        assert_eq!(v6.authority(), "[::1]");
        let v6_port = MasqueClientSettings {
            address: "::1".into(),
            port: 8443,
            ..base.clone()
        };
        assert_eq!(v6_port.authority(), "[::1]:8443");
        let v4_port = MasqueClientSettings {
            address: "127.0.0.1".into(),
            port: 8080,
            ..base
        };
        assert_eq!(v4_port.authority(), "127.0.0.1:8080");
        // 显式 `serverName` 带方括号时按官方去括号后再拼
        let sni = MasqueClientSettings {
            sni: Some("[2001:db8::1]".into()),
            port: 8443,
            ..Default::default()
        };
        assert_eq!(sni.authority(), "[2001:db8::1]:8443");
    }

    #[test]
    fn address_assign_roundtrip() {
        let assigned = vec![
            AssignedAddress {
                request_id: 1,
                prefix: IpPrefix::new(vec![10, 0, 0, 0], 24).unwrap(),
            },
            AssignedAddress {
                request_id: 2,
                prefix: IpPrefix::new(vec![0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 64)
                    .unwrap(),
            },
        ];
        let buf = encode_address_assign(&assigned);
        let caps = parse_capsules(&buf).unwrap();
        assert_eq!(caps.len(), 1);
        assert_eq!(caps[0].type_id, CAPSULE_ADDRESS_ASSIGN);
        assert_eq!(parse_address_assign(&caps[0].payload).unwrap(), assigned);
    }

    #[test]
    fn address_request_roundtrip_and_rejects_zero_id() {
        let reqs = default_address_requests();
        let buf = encode_address_request(&reqs);
        let caps = parse_capsules(&buf).unwrap();
        assert_eq!(parse_address_request(&caps[0].payload).unwrap(), reqs);

        let mut payload = Vec::new();
        encode_addr_entry(
            0,
            &IpPrefix::new(vec![0, 0, 0, 0], 32).unwrap(),
            &mut payload,
        );
        assert!(parse_address_request(&payload).is_err());
    }

    #[test]
    fn address_assign_rejects_non_masked_prefix() {
        // 10.0.0.1/24 的低 8 位非零，官方会拒绝。
        assert!(IpPrefix::new(vec![10, 0, 0, 1], 24).is_err());
        assert!(IpPrefix::new(vec![10, 0, 0, 0], 24).is_ok());
    }

    #[test]
    fn local_addr_masks_and_steps() {
        assert_eq!(
            IpPrefix::new(vec![10, 0, 0, 0], 24).unwrap().local_addr(),
            vec![10, 0, 0, 1]
        );
        assert_eq!(
            IpPrefix::new(vec![10, 0, 0, 7], 32).unwrap().local_addr(),
            vec![10, 0, 0, 7]
        );
    }

    #[test]
    fn route_advertisement_roundtrip() {
        let routes = vec![IpRoute {
            start: vec![0, 0, 0, 0],
            end: vec![255, 255, 255, 255],
            ip_protocol: 0,
        }];
        let buf = encode_route_advertisement(&routes);
        let caps = parse_capsules(&buf).unwrap();
        assert_eq!(caps[0].type_id, CAPSULE_ROUTE_ADVERTISEMENT);
        assert_eq!(parse_route_advertisement(&caps[0].payload).unwrap(), routes);
    }

    #[test]
    fn route_advertisement_order_and_overlap() {
        let v4 = |a: [u8; 4], b: [u8; 4], p: u8| IpRoute {
            start: a.to_vec(),
            end: b.to_vec(),
            ip_protocol: p,
        };
        let payload = |routes: &[IpRoute]| {
            let buf = encode_route_advertisement(routes);
            let caps = parse_capsules(&buf).unwrap();
            caps[0].payload.clone()
        };
        // 重叠（前段 end >= 后段 start）
        let err = parse_route_advertisement(&payload(&[
            v4([10, 0, 0, 0], [10, 0, 0, 255], 0),
            v4([10, 0, 0, 128], [10, 0, 1, 255], 0),
        ]))
        .unwrap_err();
        assert!(
            err.contains("overlap or are not in ascending order"),
            "{err}"
        );
        // 协议降序
        let err = parse_route_advertisement(&payload(&[
            v4([10, 0, 0, 0], [10, 0, 0, 255], 6),
            v4([10, 0, 1, 0], [10, 0, 1, 255], 0),
        ]))
        .unwrap_err();
        assert!(
            err.contains("not ordered by IP version and IP protocol"),
            "{err}"
        );
        // v6 在 v4 之后
        let err = parse_route_advertisement(&payload(&[
            IpRoute {
                start: vec![0xfd; 16],
                end: vec![0xff; 16],
                ip_protocol: 0,
            },
            v4([10, 0, 0, 0], [10, 0, 0, 255], 0),
        ]))
        .unwrap_err();
        assert!(
            err.contains("not ordered by IP version and IP protocol"),
            "{err}"
        );
        // 合法：v4 两段升序、再 v6
        let ok = vec![
            v4([10, 0, 0, 0], [10, 0, 0, 255], 0),
            v4([10, 0, 1, 0], [10, 0, 1, 255], 0),
            IpRoute {
                start: vec![0xfd; 16],
                end: vec![0xff; 16],
                ip_protocol: 0,
            },
        ];
        assert_eq!(parse_route_advertisement(&payload(&ok)).unwrap(), ok);
    }

    #[test]
    fn capsule_limit_errors_carry_official_prefix() {
        // ADDRESS_ASSIGN：8193 条即超上限
        let mut payload = Vec::new();
        for i in 0..8193u64 {
            encode_addr_entry(
                i + 1,
                &IpPrefix::new(vec![10, 0, 0, 0], 24).unwrap(),
                &mut payload,
            );
        }
        let err = parse_address_assign(&payload).unwrap_err();
        assert_eq!(
            err,
            "connect-ip: capsule limit exceeded: ADDRESS_ASSIGN capsule contains too many addresses (maximum 8192)"
        );
        let err = parse_address_request(&payload).unwrap_err();
        assert!(
            err.starts_with("connect-ip: capsule limit exceeded: ADDRESS_REQUEST")
                && err.ends_with("(maximum 8192)"),
            "{err}"
        );
    }

    #[test]
    fn assigned_address_withdrawal_closes_tunnel() {
        let local = vec![
            IpPrefix::new(vec![10, 0, 0, 2], 32).unwrap(),
            IpPrefix::new(vec![0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2], 128).unwrap(),
        ];
        let kept = vec![
            AssignedAddress {
                request_id: 0,
                prefix: IpPrefix::new(vec![10, 0, 0, 2], 32).unwrap(),
            },
            AssignedAddress {
                request_id: 0,
                prefix: IpPrefix::new(vec![0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2], 128)
                    .unwrap(),
            },
        ];
        assert!(withdrawn_local(&local, &kept).is_none());
        // 只留下 v4：v6 地址被撤回
        let v4_only = vec![AssignedAddress {
            request_id: 0,
            prefix: IpPrefix::new(vec![10, 0, 0, 2], 32).unwrap(),
        }];
        let gone = withdrawn_local(&local, &v4_only).expect("v6 withdrawal");
        assert_eq!(gone.local_addr().len(), 16);
        // 拒绝前缀不算覆盖
        let rejected = vec![AssignedAddress {
            request_id: 1,
            prefix: rejected_prefix(false),
        }];
        assert!(withdrawn_local(&local, &rejected).is_some());
        // 前缀覆盖地址（而非等于地址）
        let via_prefix = vec![
            AssignedAddress {
                request_id: 1,
                prefix: IpPrefix::new(vec![10, 0, 0, 0], 24).unwrap(),
            },
            AssignedAddress {
                request_id: 1,
                prefix: IpPrefix::new(vec![0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 64)
                    .unwrap(),
            },
        ];
        assert!(withdrawn_local(&local, &via_prefix).is_none());
        assert!(prefix_contains(
            &IpPrefix::new(vec![10, 0, 0, 0], 24).unwrap(),
            &[10, 0, 0, 2]
        ));
        assert!(!prefix_contains(
            &IpPrefix::new(vec![10, 0, 0, 0], 24).unwrap(),
            &[10, 0, 1, 2]
        ));
        assert!(is_rejected(&rejected_prefix(true)));
    }

    #[test]
    fn datagram_decrements_ttl_and_fixes_checksum() {
        // 一个最小 IPv4/UDP 包：20 字节头 + 8 字节 UDP 头。
        let mut pkt = vec![0u8; 28];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&28u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 17;
        let orig_sum = ipv4_checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&orig_sum.to_be_bytes());
        let cap = compose_datagram(&pkt).unwrap();
        let caps = parse_capsules(&cap).unwrap();
        assert_eq!(caps[0].type_id, CAPSULE_DATAGRAM);
        let body = parse_datagram_capsule(&caps[0].payload).unwrap();
        assert_eq!(body[8], 63);
        assert_eq!(
            ipv4_checksum(&body[..20]),
            0,
            "重算后的头校验和必须自校验为 0"
        );
    }

    #[test]
    fn datagram_rejects_small_ttl_and_bad_version() {
        let mut pkt = vec![0u8; 28];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&28u16.to_be_bytes());
        pkt[8] = 1;
        assert!(compose_datagram(&pkt).is_err());
        let mut v6 = vec![0u8; 40];
        v6[0] = 0x60;
        v6[7] = 64;
        assert!(compose_datagram(&v6).is_ok());
        let mut bad = vec![0u8; 40];
        bad[0] = 0x30;
        assert!(compose_datagram(&bad).is_err());
    }

    #[test]
    fn capsule_stream_truncation_is_error() {
        let buf = encode_capsule(9, b"abc");
        assert!(parse_capsules(&buf[..buf.len() - 1]).is_err());
    }

    #[test]
    fn settings_require_address_and_port() {
        let mut o = OutSettings::default();
        assert!(MasqueClientSettings::from_out(&o, None).is_err());
        o.address = Some(crate::config::AddressValue::One("127.0.0.1".to_string()));
        assert!(MasqueClientSettings::from_out(&o, None).is_err());
        o.port = Some(443);
        let s = MasqueClientSettings::from_out(&o, None).unwrap();
        assert_eq!(s.path, DEFAULT_PATH);
        assert_eq!(s.address, "127.0.0.1");
    }

    #[test]
    fn settings_build_basic_auth_and_reject_bad_path() {
        let o = OutSettings {
            address: Some(crate::config::AddressValue::One("example.com".to_string())),
            port: Some(443),
            ..Default::default()
        };
        let st = StreamSettings {
            network: Some("masque".to_string()),
            security: Some("tls".to_string()),
            masque_settings: Some(crate::config::MasqueStreamSettings {
                user: Some("u".to_string()),
                pass: Some("p".to_string()),
                path: Some("/{target}/{ipproto}".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let s = MasqueClientSettings::from_out(&o, Some(&st)).unwrap();
        assert_eq!(s.headers["Authorization"], "Basic dTpw");
        assert_eq!(s.path, "/*/*");

        let bad = StreamSettings {
            network: Some("masque".to_string()),
            security: Some("tls".to_string()),
            masque_settings: Some(crate::config::MasqueStreamSettings {
                path: Some("/{foo}".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(MasqueClientSettings::from_out(&o, Some(&bad)).is_err());
    }

    fn in_cfg(
        address: Option<&[&str]>,
        mtu: Option<u32>,
        users: Vec<crate::config::User>,
    ) -> crate::config::InSettings {
        crate::config::InSettings {
            address: address.map(|a| {
                crate::config::AddressValue::Many(a.iter().map(|s| s.to_string()).collect())
            }),
            mtu,
            users,
            ..Default::default()
        }
    }

    fn stream(network: &str, security: &str) -> crate::config::StreamSettings {
        crate::config::StreamSettings {
            network: Some(network.into()),
            security: Some(security.into()),
            ..Default::default()
        }
    }

    fn user(email: &str, pass: &str) -> crate::config::User {
        crate::config::User {
            auth: None,
            id: String::new(),
            password: None,
            cipher: None,
            flow: String::new(),
            security: None,
            alter_id: None,
            experiments: None,
            reverse: None,
            email: Some(email.into()),
            user: None,
            pass: Some(pass.into()),
            level: Some(0),
            encryption: None,
            xor_mode: None,
            seconds: None,
            padding: None,
        }
    }

    #[test]
    fn server_settings_accept_host_prefix() {
        let s = in_cfg(
            Some(&["10.0.0.1/24", "fd00::1/120"]),
            Some(1280),
            vec![user("u1", "p1")],
        );
        let st = stream("masque", "tls");
        let cfg = MasqueServerSettings::from_in(&s, Some(&st)).unwrap();
        assert_eq!(cfg.address.len(), 2);
        assert_eq!(cfg.address[0].server, vec![10, 0, 0, 1]);
        assert_eq!(cfg.address[0].prefix.to_string(), "10.0.0.0/24");
        assert_eq!(cfg.mtu, 1280);
        assert_eq!(cfg.users[0].email, "u1");
    }

    #[test]
    fn server_settings_require_masque_transport_and_tls() {
        let s = in_cfg(Some(&["10.0.0.1/24"]), None, vec![user("u1", "p1")]);
        assert!(
            MasqueServerSettings::from_in(&s, Some(&stream("tcp", "tls")))
                .unwrap_err()
                .contains("not masque transport")
        );
        assert!(
            MasqueServerSettings::from_in(&s, Some(&stream("masque", "none")))
                .unwrap_err()
                .contains("security")
        );
    }

    #[test]
    fn server_settings_reject_network_and_broadcast_addresses() {
        // 官方把这条校验放在服务创建期（`proxy/masque.NewServer`），配置构建期只解析前缀。
        let s = in_cfg(Some(&["10.0.0.0/24"]), None, vec![user("u1", "p1")]);
        let settings = MasqueServerSettings::from_in(&s, Some(&stream("masque", "tls"))).unwrap();
        let err = settings.validate_host_addrs().unwrap_err();
        assert!(err.contains("is not a host address"), "{err}");
        let s = in_cfg(Some(&["10.0.0.255/24"]), None, vec![user("u1", "p1")]);
        let settings = MasqueServerSettings::from_in(&s, Some(&stream("masque", "tls"))).unwrap();
        let err = settings.validate_host_addrs().unwrap_err();
        assert!(err.contains("is not a host address"), "{err}");
    }

    #[test]
    fn path_matcher_matches_official() {
        // 缺省模板 `/.well-known/masque/ip/*/*/` 只匹配「路径逐字相等且无查询」。
        let (path, q) = split_path_and_query(DEFAULT_PATH);
        assert_eq!(path, "/.well-known/masque/ip/*/*/");
        assert!(q.is_empty());
        let m = MasqueServerSettings {
            path,
            path_query: q,
            ..Default::default()
        };
        assert!(m.path_matches("/.well-known/masque/ip/*/*/", None));
        assert!(m.path_matches("/.well-known/masque/ip/*/*/", Some("")));
        assert!(
            !m.path_matches("/.well-known/masque/ip/*/*", None),
            "少一个斜杠不匹配"
        );
        assert!(
            !m.path_matches("/.well-known/masque/ip/*/*/", Some("a=1")),
            "多带查询不匹配"
        );

        // 带查询的模板：键集合一致、值逐项相等才算命中（顺序无关，值顺序有关）。
        let (path, q) = split_path_and_query("/masque/ip?target=*&ipproto=*");
        let m = MasqueServerSettings {
            path,
            path_query: q,
            ..Default::default()
        };
        assert!(m.path_matches("/masque/ip", Some("target=*&ipproto=*")));
        assert!(m.path_matches("/masque/ip", Some("ipproto=*&target=*")));
        assert!(!m.path_matches("/masque/ip", Some("target=*")));
        assert!(!m.path_matches("/masque/ip", Some("target=*&ipproto=v4")));
        assert!(!m.path_matches("/masque/ip/", Some("target=*&ipproto=*")));

        // percent 解码对齐 Go `url.Path`。
        let (path, q) = split_path_and_query("/a%20b");
        let m = MasqueServerSettings {
            path,
            path_query: q,
            ..Default::default()
        };
        assert!(m.path_matches("/a%20b", None));
        assert!(m.path_matches("/a b", None));
    }

    #[test]
    fn server_versions_match_official() {
        assert_eq!(
            server_versions(&[]),
            (false, true),
            "没写 alpn 默认 h3-only"
        );
        assert_eq!(server_versions(&["h2".into()]), (true, false));
        assert_eq!(server_versions(&["h3".into()]), (false, true));
        assert_eq!(server_versions(&["h2".into(), "h3".into()]), (true, true));
        assert_eq!(
            server_versions(&["H2".into()]),
            (true, false),
            "大小写不敏感"
        );
    }

    #[test]
    fn mtu_zero_defaults_to_min_packet_size() {
        let s = in_cfg(Some(&["10.0.0.1/24"]), None, vec![user("u1", "p1")]);
        let cfg = MasqueServerSettings::from_in(&s, Some(&stream("masque", "tls"))).unwrap();
        assert_eq!(
            cfg.mtu, MIN_PACKET_SIZE as u32,
            "缺省 mtu 必须是官方 MinPacketSize"
        );
        let s = in_cfg(Some(&["10.0.0.1/24"]), Some(0), vec![user("u1", "p1")]);
        let cfg = MasqueServerSettings::from_in(&s, Some(&stream("masque", "tls"))).unwrap();
        assert_eq!(cfg.mtu, MIN_PACKET_SIZE as u32, "显式 mtu=0 同样回落");
        let s = in_cfg(Some(&["10.0.0.1/24"]), Some(1400), vec![user("u1", "p1")]);
        let cfg = MasqueServerSettings::from_in(&s, Some(&stream("masque", "tls"))).unwrap();
        assert_eq!(cfg.mtu, 1400);
    }

    #[test]
    fn server_settings_validate_users_and_mtu() {
        let st = stream("masque", "tls");
        let s = in_cfg(Some(&["10.0.0.1/24"]), None, vec![user("", "p")]);
        assert_eq!(
            MasqueServerSettings::from_in(&s, Some(&st)).unwrap_err(),
            r#"MASQUE: "email" is empty"#
        );
        let s = in_cfg(Some(&["10.0.0.1/24"]), None, vec![user("a:b", "p")]);
        assert!(MasqueServerSettings::from_in(&s, Some(&st))
            .unwrap_err()
            .contains("invalid \"email\""));
        let s = in_cfg(Some(&["10.0.0.1/24"]), None, vec![user("a", "")]);
        assert!(MasqueServerSettings::from_in(&s, Some(&st))
            .unwrap_err()
            .contains("is empty"));
        let s = in_cfg(
            Some(&["10.0.0.1/24"]),
            None,
            vec![user("a", "p"), user("A", "q")],
        );
        assert!(MasqueServerSettings::from_in(&s, Some(&st))
            .unwrap_err()
            .contains("duplicate"));
        let s = in_cfg(Some(&["10.0.0.1/24"]), Some(1000), vec![user("u1", "p1")]);
        assert!(MasqueServerSettings::from_in(&s, Some(&st))
            .unwrap_err()
            .contains("between 1280 and 65535"));
        let s = in_cfg(None, None, vec![user("u1", "p1")]);
        assert_eq!(
            MasqueServerSettings::from_in(&s, Some(&st)).unwrap_err(),
            r#"MASQUE: "address" is not set"#
        );
    }

    #[test]
    fn server_settings_clients_override_users() {
        let mut s = in_cfg(Some(&["10.0.0.1/24"]), None, vec![user("u1", "p1")]);
        s.clients = vec![user("c1", "p2")];
        let cfg = MasqueServerSettings::from_in(&s, Some(&stream("masque", "tls"))).unwrap();
        assert_eq!(cfg.users.len(), 1);
        assert_eq!(cfg.users[0].email, "c1");
    }

    fn out_with(ms: Option<MasqueStreamSettings>, ts: Option<TlsSettings>) -> MasqueClientSettings {
        let o = OutSettings {
            address: Some(crate::config::AddressValue::One("127.0.0.1".into())),
            port: Some(443),
            ..Default::default()
        };
        let st = StreamSettings {
            network: Some("masque".into()),
            security: Some("tls".into()),
            tls_settings: ts,
            masque_settings: ms,
            ..Default::default()
        };
        MasqueClientSettings::from_out(&o, Some(&st)).unwrap()
    }

    #[test]
    fn self_signed_is_allowed_by_default() {
        let s = out_with(Some(MasqueStreamSettings::default()), None);
        assert!(s.allow_self_signed);
        assert!(s.pin.is_none());
    }

    #[test]
    fn xmux_keep_alive_period_defaults_and_overrides() {
        use std::time::Duration;
        // 缺省（没有 xmux）→ 官方默认 45s
        let s = out_with(Some(MasqueStreamSettings::default()), None);
        assert_eq!(s.keep_alive, Some(Duration::from_secs(45)));
        // hKeepAlivePeriod: 0 也回落到 45s
        let ms = MasqueStreamSettings {
            xmux: Some(crate::config::MasqueXmuxSettings {
                h_keep_alive_period: Some(0),
                ..Default::default()
            }),
            ..Default::default()
        };
        let s = out_with(Some(ms), None);
        assert_eq!(s.keep_alive, Some(Duration::from_secs(45)));
        // 正数按秒
        let ms = MasqueStreamSettings {
            xmux: Some(crate::config::MasqueXmuxSettings {
                h_keep_alive_period: Some(20),
                ..Default::default()
            }),
            ..Default::default()
        };
        let s = out_with(Some(ms), None);
        assert_eq!(s.keep_alive, Some(Duration::from_secs(20)));
        // 负数关闭（官方 `keepAlivePeriod <= 0` 不起保活任务）
        let ms = MasqueStreamSettings {
            xmux: Some(crate::config::MasqueXmuxSettings {
                h_keep_alive_period: Some(-1),
                ..Default::default()
            }),
            ..Default::default()
        };
        let s = out_with(Some(ms), None);
        assert_eq!(s.keep_alive, None);
    }

    #[test]
    fn allow_self_signed_false_requires_pin() {
        let ms = MasqueStreamSettings {
            allow_self_signed: Some(false),
            ..Default::default()
        };
        let st = StreamSettings {
            network: Some("masque".into()),
            security: Some("tls".into()),
            masque_settings: Some(ms),
            ..Default::default()
        };
        let o = OutSettings {
            address: Some(crate::config::AddressValue::One("127.0.0.1".into())),
            port: Some(443),
            ..Default::default()
        };
        let err = MasqueClientSettings::from_out(&o, Some(&st)).unwrap_err();
        assert!(err.contains("pinnedPeerCertSha256"), "{err}");
    }

    #[test]
    fn allow_self_signed_false_with_pin_parses_hex_and_sni() {
        let pin = "AA:".to_string() + &"bb".repeat(31);
        let ts = TlsSettings {
            server_name: Some("masque.example".into()),
            allow_insecure: None,
            alpn: vec![],
            curve_preferences: vec![],
            pinned_peer_cert_sha256: Some(pin),
            verify_peer_cert_by_name: None,
            certificates: vec![],
            fingerprint: None,
        };
        let ms = MasqueStreamSettings {
            allow_self_signed: Some(false),
            ..Default::default()
        };
        let s = out_with(Some(ms), Some(ts));
        assert!(!s.allow_self_signed);
        assert_eq!(s.pin.unwrap()[0], 0xaa);
        assert_eq!(s.sni.as_deref(), Some("masque.example"));
    }

    #[test]
    fn bad_pin_is_rejected() {
        let ts = TlsSettings {
            server_name: None,
            allow_insecure: None,
            alpn: vec![],
            curve_preferences: vec![],
            pinned_peer_cert_sha256: Some("zz".into()),
            verify_peer_cert_by_name: None,
            certificates: vec![],
            fingerprint: None,
        };
        let o = OutSettings {
            address: Some(crate::config::AddressValue::One("127.0.0.1".into())),
            port: Some(443),
            ..Default::default()
        };
        let st = StreamSettings {
            network: Some("masque".into()),
            security: Some("tls".into()),
            tls_settings: Some(ts),
            ..Default::default()
        };
        assert!(MasqueClientSettings::from_out(&o, Some(&st)).is_err());
    }
}

/// 一条 IPv4/IPv6 UDP 数据报的字段视图（入站转发与出站封包共用）。
pub(crate) struct UdpPacket {
    pub src: Vec<u8>,
    pub dst: Vec<u8>,
    pub sport: u16,
    pub dport: u16,
    pub payload: Vec<u8>,
}

/// 解析 IPv4 + UDP；其它协议返回 None。
pub(crate) fn parse_ipv4_udp(packet: &[u8]) -> Option<UdpPacket> {
    if packet.len() < 20 || packet[0] >> 4 != 4 {
        return None;
    }
    let hdr_len = ((packet[0] & 0x0f) as usize) << 2;
    if hdr_len < 20 || packet.len() < hdr_len + 8 {
        return None;
    }
    if packet[9] != 17 {
        return None;
    }
    let total = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if total > packet.len() || total < hdr_len + 8 {
        return None;
    }
    Some(UdpPacket {
        src: packet[12..16].to_vec(),
        dst: packet[16..20].to_vec(),
        sport: u16::from_be_bytes([packet[hdr_len], packet[hdr_len + 1]]),
        dport: u16::from_be_bytes([packet[hdr_len + 2], packet[hdr_len + 3]]),
        payload: packet[hdr_len + 8..total].to_vec(),
    })
}

pub(crate) fn build_ipv4_udp(
    src: &[u8],
    dst: &[u8],
    sport: u16,
    dport: u16,
    payload: &[u8],
) -> Vec<u8> {
    let total = 20 + 8 + payload.len();
    let mut pkt = vec![0u8; 20];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 17;
    pkt[12..16].copy_from_slice(src);
    pkt[16..20].copy_from_slice(dst);
    let hck = ipv4_hdr_checksum(&pkt);
    pkt[10..12].copy_from_slice(&hck.to_be_bytes());
    pkt.extend_from_slice(&sport.to_be_bytes());
    pkt.extend_from_slice(&dport.to_be_bytes());
    pkt.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    pkt.extend_from_slice(&[0, 0]);
    pkt.extend_from_slice(payload);
    let mut pseudo = Vec::with_capacity(12 + pkt.len() - 20);
    pseudo.extend_from_slice(src);
    pseudo.extend_from_slice(dst);
    pseudo.extend_from_slice(&[0, 17]);
    pseudo.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    pseudo.extend_from_slice(&pkt[20..]);
    let ck = ipv4_hdr_checksum(&pseudo);
    let off = 20 + 6;
    pkt[off..off + 2].copy_from_slice(&if ck == 0 { 0xffffu16 } else { ck }.to_be_bytes());
    pkt
}

pub(crate) fn ipv4_hdr_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod udp_shared_tests {
    use super::*;

    #[test]
    fn ipv4_udp_build_parse_roundtrip() {
        let pkt = build_ipv4_udp(
            &[10, 0, 0, 2],
            &[192, 168, 1, 5],
            41234,
            39399,
            b"rxray-udp",
        );
        let back = parse_ipv4_udp(&pkt).expect("parse");
        assert_eq!((back.sport, back.dport), (41234, 39399));
        assert_eq!(back.src, vec![10, 0, 0, 2]);
        assert_eq!(back.dst, vec![192, 168, 1, 5]);
        assert_eq!(back.payload, b"rxray-udp");
        // 头校验和自校验：整头求和取反应为 0
        assert_eq!(ipv4_hdr_checksum(&pkt[..20]), 0);
    }

    #[test]
    fn ipv6_udp_checksum_matches_official_verifier() {
        let src = [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let dst = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let pkt = build_ipv6_udp(&src, &dst, 41000, 39397, b"rxray-v6-udp-ok");
        let checksum = u16::from_be_bytes([pkt[46], pkt[47]]);
        // 跟随官方 tun 校验和口径：协议号按 0x0011 计入伪头，而不是 RFC 字节序里的 0x1100。
        assert_eq!(checksum, 0x9c63);
    }
}

/// Go `base64.StdEncoding` 出错位置的近似：返回第一个非法字符的字节下标。
fn base64_first_error(s: &str) -> Option<usize> {
    let b = s.as_bytes();
    if b.is_empty() {
        return Some(0);
    }
    for (i, c) in b.iter().enumerate() {
        let ok = c.is_ascii_alphanumeric() || *c == b'+' || *c == b'/' || *c == b'=';
        if !ok {
            return Some(i);
        }
    }
    if !b.len().is_multiple_of(4) {
        return Some(b.len() - 1);
    }
    None
}

pub(crate) fn build_ipv6_udp(
    src: &[u8],
    dst: &[u8],
    sport: u16,
    dport: u16,
    payload: &[u8],
) -> Vec<u8> {
    let plen = 8 + payload.len();
    let mut pkt = vec![0u8; 40];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&(plen as u16).to_be_bytes());
    pkt[6] = 17;
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(src);
    pkt[24..40].copy_from_slice(dst);
    pkt.extend_from_slice(&sport.to_be_bytes());
    pkt.extend_from_slice(&dport.to_be_bytes());
    pkt.extend_from_slice(&(plen as u16).to_be_bytes());
    pkt.extend_from_slice(&[0, 0]);
    pkt.extend_from_slice(payload);
    let mut pseudo = Vec::new();
    pseudo.extend_from_slice(src);
    pseudo.extend_from_slice(dst);
    pseudo.extend_from_slice(&(plen as u32).to_be_bytes());
    // 官方 tun 校验和口径把协议号按 0x0011 计入伪头，而不是 RFC 字节序里的 0x1100；互操作必须跟随官方实现。
    pseudo.extend_from_slice(&[0, 17, 0, 0]);
    pseudo.extend_from_slice(&pkt[40..]);
    let ck = {
        let s = ipv4_hdr_checksum(&pseudo);
        if s == 0 {
            0xffff
        } else {
            s
        }
    };
    let off = 40 + 6;
    pkt[off..off + 2].copy_from_slice(&ck.to_be_bytes());
    pkt
}

pub(crate) fn parse_ipv6_udp(packet: &[u8]) -> Option<UdpPacket> {
    if packet.len() < 48 || packet[0] >> 4 != 6 || packet[6] != 17 {
        return None;
    }
    let payload_len = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    if packet.len() < 40 + payload_len || payload_len < 8 {
        return None;
    }
    Some(UdpPacket {
        src: packet[8..24].to_vec(),
        dst: packet[24..40].to_vec(),
        sport: u16::from_be_bytes([packet[40], packet[41]]),
        dport: u16::from_be_bytes([packet[42], packet[43]]),
        payload: packet[48..40 + payload_len].to_vec(),
    })
}

pub(crate) fn fmt_ip6(ip: &[u8]) -> String {
    if ip.len() != 16 {
        return "::1".to_string();
    }
    let mut parts = Vec::new();
    for c in ip.chunks(2) {
        parts.push(format!("{:x}", u16::from_be_bytes([c[0], c[1]])));
    }
    parts.join(":")
}

#[cfg(test)]
mod masque_finalmask_tests {
    use super::*;
    use crate::config::{OutSettings, StreamSettings};

    #[test]
    fn masque_stream_finalmask_udp_layers() {
        // 官方 `masque` 的 streamSettings 也吃 `finalmask.udp`：出站/入站各建一条链，
        // 真正包 QUIC socket 的动作在 dial_h3 / endpoint_with_masks 里。
        let st: StreamSettings = serde_json::from_str(
            r#"{"network":"masque","security":"tls","finalmask":{"udp":[{"type":"salamander","settings":{"password":"psk"}}]}}"#,
        )
        .unwrap();
        let out_settings: OutSettings =
            serde_json::from_str(r#"{"address":"127.0.0.1","port":1}"#).unwrap();
        let cli = MasqueClientSettings::from_out(&out_settings, Some(&st)).unwrap();
        assert_eq!(cli.udp_layers.len(), 1);
        assert!(matches!(
            cli.udp_layers[0],
            crate::finalmask_udp::UdpLayer::Salamander { .. }
        ));

        // 空 / 缺省 finalmask：一条链都不建，运行期就走原生 socket（保留 DPLPMTUD）。
        let st2: StreamSettings =
            serde_json::from_str(r#"{"network":"masque","security":"tls"}"#).unwrap();
        let cli2 = MasqueClientSettings::from_out(&out_settings, Some(&st2)).unwrap();
        assert!(cli2.udp_layers.is_empty());

        // TCP 链不进 udp 槽位（masque 的 h3 只认 udp 链），但要进 tcp_masks（h2 用）。
        let st3: StreamSettings = serde_json::from_str(
            r#"{"network":"masque","security":"tls","finalmask":{"tcp":[{"type":"fragment"}]}}"#,
        )
        .unwrap();
        let cli3 = MasqueClientSettings::from_out(&out_settings, Some(&st3)).unwrap();
        assert!(cli3.udp_layers.is_empty());
        assert_eq!(cli3.tcp_masks.len(), 1);
        assert_eq!(cli3.tcp_masks[0].kind, "fragment");
    }
}

#[cfg(test)]
mod addr_math_tests {
    use super::*;

    #[test]
    fn mask_prefix_masks_v4_v6_and_non_byte_aligned() {
        assert_eq!(mask_prefix(&[192, 168, 1, 99], 24), vec![192, 168, 1, 0]);
        // /25：第 4 字节只保留最高 1 位，99 最高位为 0 → 0。
        assert_eq!(mask_prefix(&[192, 168, 1, 99], 25), vec![192, 168, 1, 0]);
        assert_eq!(mask_prefix(&[192, 168, 1, 99], 0), vec![0, 0, 0, 0]);
        assert_eq!(mask_prefix(&[192, 168, 1, 99], 32), vec![192, 168, 1, 99]);
        let v6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let masked64 = mask_prefix(&v6, 64);
        assert_eq!(&masked64[..8], &v6[..8]);
        assert!(masked64[8..].iter().all(|&b| b == 0));
        assert_eq!(mask_prefix(&v6, 128), v6.to_vec());
    }

    #[test]
    fn last_addr_sets_host_bits_to_all_ones() {
        assert_eq!(last_addr(&[192, 168, 1, 0], 24), vec![192, 168, 1, 255]);
        // /25：主机位 7 bit 全 1，网络位保留。
        assert_eq!(last_addr(&[192, 168, 1, 0], 25), vec![192, 168, 1, 127]);
        assert_eq!(last_addr(&[10, 0, 0, 1], 32), vec![10, 0, 0, 1]);
        assert_eq!(last_addr(&[0, 0, 0, 0], 0), vec![255, 255, 255, 255]);
        let p64 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let last = last_addr(&p64, 64);
        assert_eq!(&last[..8], &p64[..8]);
        assert!(last[8..].iter().all(|&b| b == 0xff));
    }

    #[test]
    fn next_addr_increments_with_carry() {
        assert_eq!(next_addr(&[192, 168, 1, 99]), vec![192, 168, 1, 100]);
        assert_eq!(next_addr(&[192, 168, 1, 255]), vec![192, 168, 2, 0]);
        assert_eq!(next_addr(&[255, 255, 255, 255]), vec![0, 0, 0, 0]);
        let v6 = [
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff,
        ];
        let n = next_addr(&v6);
        assert_eq!(&n[..14], &v6[..14]);
        assert_eq!(n[14], 1);
        assert_eq!(n[15], 0);
    }

    #[test]
    fn format_addr_renders_v4_v6_and_rejects_bad_length() {
        assert_eq!(format_addr(&[192, 168, 1, 1]), "192.168.1.1");
        assert_eq!(format_addr(&[0, 0, 0, 0]), "0.0.0.0");
        let v6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        assert_eq!(format_addr(&v6), "2001:db8:0:0:0:0:0:1");
        // 非 4/16 字节长度返回空串。
        assert_eq!(format_addr(&[1, 2, 3]), "");
    }
}

#[cfg(test)]
mod path_addr_tests {
    use super::*;

    #[test]
    fn hex_val_maps_nibbles() {
        assert_eq!(hex_val(b'0'), Some(0));
        assert_eq!(hex_val(b'9'), Some(9));
        assert_eq!(hex_val(b'a'), Some(10));
        assert_eq!(hex_val(b'f'), Some(15));
        assert_eq!(hex_val(b'A'), Some(10));
        assert_eq!(hex_val(b'F'), Some(15));
        assert_eq!(hex_val(b'g'), None);
        assert_eq!(hex_val(b'G'), None);
        assert_eq!(hex_val(b' '), None);
        assert_eq!(hex_val(b'/'), None);
    }

    #[test]
    fn percent_decode_decodes_and_keeps_invalid() {
        assert_eq!(percent_decode("%41%42"), "AB");
        assert_eq!(percent_decode("%61"), "a");
        assert_eq!(percent_decode("/a%20b"), "/a b");
        assert_eq!(percent_decode("%2F"), "/");
        // 非法 hex 与截断序列原样保留。
        assert_eq!(percent_decode("%zz"), "%zz");
        assert_eq!(percent_decode("%4"), "%4");
        assert_eq!(percent_decode("plain"), "plain");
        assert_eq!(percent_decode(""), "");
    }

    #[test]
    fn split_path_and_query_parses_pairs_and_aggregates() {
        let (p, q) = split_path_and_query("/health");
        assert_eq!(p, "/health");
        assert!(q.is_empty());

        let (p, q) = split_path_and_query("/p?a=1");
        assert_eq!(p, "/p");
        assert_eq!(q, vec![("a".to_string(), vec!["1".to_string()])]);

        let (p, q) = split_path_and_query("/p?a=1&b=2");
        assert_eq!(p, "/p");
        assert_eq!(
            q,
            vec![
                ("a".to_string(), vec!["1".to_string()]),
                ("b".to_string(), vec!["2".to_string()]),
            ]
        );

        // 重复 key 聚合到同一键，保持首次出现顺序。
        let (_, q) = split_path_and_query("/p?a=1&a=2");
        assert_eq!(
            q,
            vec![("a".to_string(), vec!["1".to_string(), "2".to_string()])]
        );

        // 无 = 的键值为空串；空段被过滤。
        let (_, q) = split_path_and_query("/p?flag&a=1&&b=2");
        assert_eq!(
            q,
            vec![
                ("flag".to_string(), vec![String::new()]),
                ("a".to_string(), vec!["1".to_string()]),
                ("b".to_string(), vec!["2".to_string()]),
            ]
        );

        // key/value 与 path 都做百分号解码。
        let (p, q) = split_path_and_query("/a%20b?k%20x=hello%20world");
        assert_eq!(p, "/a b");
        assert_eq!(
            q,
            vec![("k x".to_string(), vec!["hello world".to_string()])]
        );
    }

    #[test]
    fn parse_server_addr_v4_v6_and_errors() {
        let (ip, bits) = parse_server_addr("1.2.3.4/24").unwrap();
        assert_eq!(ip, vec![1, 2, 3, 4]);
        assert_eq!(bits, 24);

        // 方括号不在 Go `netip` 的语法里，官方会报 ParseAddr 错（不是宽容掉）。
        assert!(parse_server_addr("[2001:db8::1]/64")
            .unwrap_err()
            .contains("ParseAddr(\"[2001:db8::1]\")"));

        let (ip, bits) = parse_server_addr("2001:db8::1/64").unwrap();
        assert_eq!(ip.len(), 16);
        assert_eq!(bits, 64);
        assert_eq!(&ip[0..3], &[0x20, 0x01, 0x0d]);

        // /0、/32、/128 为边界。
        assert!(parse_server_addr("2001:db8::1/128").is_ok());
        assert!(parse_server_addr("1.2.3.4/0").is_ok());
        assert!(parse_server_addr("1.2.3.4/32").is_ok());

        // 错误分支。
        assert!(parse_server_addr("1.2.3.4").unwrap_err().contains("no '/'"));
        assert!(parse_server_addr("1.2.3.4/abc")
            .unwrap_err()
            .contains("bad bits after slash"));
        assert!(parse_server_addr("1.2.3.4/33")
            .unwrap_err()
            .contains("prefix length out of range"));
        // Go `ParseAddr` 报的是具体原因（IPv4 字段超 255），不是笼统的 parse 失败。
        assert!(parse_server_addr("999.1.1.1/24")
            .unwrap_err()
            .contains("IPv4 field has value >255"));
        assert!(parse_server_addr("2001:db8::1/129")
            .unwrap_err()
            .contains("prefix length out of range"));
    }

    #[test]
    fn parse_prefix_masks_host_bits() {
        let p = parse_prefix("1.2.3.4/24").unwrap();
        assert_eq!(p.ip, vec![1, 2, 3, 0]);
        assert_eq!(p.bits, 24);

        // /25 末字节掩码为 128，100 的最高位为 0，主机位清零。
        let p = parse_prefix("1.2.3.100/25").unwrap();
        assert_eq!(p.ip, vec![1, 2, 3, 0]);
        assert_eq!(p.bits, 25);

        let p = parse_prefix("2001:db8::1/64").unwrap();
        assert_eq!(
            p.ip,
            vec![0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(p.bits, 64);

        // 非法输入透传错误。
        assert!(parse_prefix("not-an-ip/24").is_err());
        assert!(parse_prefix("1.2.3.4/99").is_err());
    }

    #[test]
    fn normalize_path_replaces_known_vars_and_rejects_unknown() {
        assert_eq!(normalize_path("/api/{target}").unwrap(), "/api/*");
        assert_eq!(normalize_path("/{ipproto}/{target}").unwrap(), "/*/*");
        assert_eq!(
            normalize_path("/x{?target,ipproto}").unwrap(),
            "/x?target=*&ipproto=*"
        );
        assert_eq!(
            normalize_path("/x{?ipproto,target}").unwrap(),
            "/x?ipproto=*&target=*"
        );
        assert_eq!(
            normalize_path("/x{&target,ipproto}").unwrap(),
            "/x&target=*&ipproto=*"
        );
        assert_eq!(
            normalize_path("/x{&ipproto,target}").unwrap(),
            "/x&ipproto=*&target=*"
        );
        assert_eq!(normalize_path("/health").unwrap(), "/health");

        // 不以 / 开头。
        assert!(normalize_path("api/{target}").is_err());
        // 未知花括号变量残留。
        assert!(normalize_path("/api/{foo}").is_err());
        // 残留孤立花括号。
        assert!(normalize_path("/api/{target").is_err());
    }

    #[test]
    fn sockopt_is_active_detects_mark_or_interface() {
        let mark = crate::config::Sockopt {
            mark: Some(1),
            ..Default::default()
        };
        assert!(sockopt_is_active(&mark));
        let iface = crate::config::Sockopt {
            interface: Some("eth0".to_string()),
            ..Default::default()
        };
        assert!(sockopt_is_active(&iface));
        // 空 interface 不算激活。
        let empty_iface = crate::config::Sockopt {
            interface: Some(String::new()),
            ..Default::default()
        };
        assert!(!sockopt_is_active(&empty_iface));
        assert!(!sockopt_is_active(&crate::config::Sockopt::default()));
    }
}

#[cfg(test)]
mod pin_b64_route_tests {
    use super::*;

    fn route(start: &[u8], end: &[u8], proto: u8) -> IpRoute {
        IpRoute {
            start: start.to_vec(),
            end: end.to_vec(),
            ip_protocol: proto,
        }
    }

    #[test]
    fn parse_pin_hex_accepts_colon_and_uppercase() {
        let raw = "aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:\
                   aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99";
        let pin = parse_pin_hex(raw).unwrap();
        assert_eq!(pin[0], 0xaa);
        assert_eq!(pin[15], 0x99);
        assert_eq!(pin[16], 0xaa);
        assert_eq!(pin[31], 0x99);

        // 无冒号、全小写。
        let compact = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert_eq!(parse_pin_hex(compact).unwrap()[0], 0x01);
        // 大写 hex。
        let upper = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";
        assert_eq!(parse_pin_hex(upper).unwrap()[31], 0xef);
    }

    #[test]
    fn parse_pin_hex_rejects_bad_length_and_chars() {
        assert!(parse_pin_hex("").is_err());
        // 仅 63 个 hex 字符。
        assert!(
            parse_pin_hex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde")
                .is_err()
        );
        // 64 长度但含非法字符 g。
        assert!(
            parse_pin_hex("g123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
                .is_err()
        );
        // 冒号分隔后总长度不足。
        assert!(parse_pin_hex("aa:bb:cc").is_err());
    }

    #[test]
    fn base64_encode_matches_rfc4648_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foob"), "Zm9vYg==");
        assert_eq!(base64_encode(b"fooba"), "Zm9vYmE=");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn check_route_order_accepts_ascending_and_family_order() {
        // 同族同协议、区间不重叠且升序。
        let prev = route(&[10, 0, 0, 0], &[10, 0, 0, 255], 6);
        let next = route(&[10, 0, 1, 0], &[10, 0, 1, 255], 6);
        assert!(check_route_order(&prev, &next).is_ok());

        // v4 在前、v6 在后（族长度递增）允许。
        let v4 = route(&[10, 0, 0, 0], &[10, 0, 0, 255], 6);
        let v6 = route(
            &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            &[
                0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff,
            ],
            6,
        );
        assert!(check_route_order(&v4, &v6).is_ok());

        // 同族同协议、协议号递增也允许（cmp 先族后协议，Equal 才比区间；
        // 协议不同时走 Less/Greater 分支，不做区间重叠判断）。
        let p6 = route(&[10, 0, 0, 0], &[10, 0, 0, 255], 6);
        let p17 = route(&[10, 0, 1, 0], &[10, 0, 1, 255], 17);
        assert!(check_route_order(&p6, &p17).is_ok());
    }

    #[test]
    fn check_route_order_rejects_overlap_and_descending() {
        // 同族同协议但区间重叠（prev.end >= next.start）。
        let prev = route(&[10, 0, 0, 0], &[10, 0, 0, 200], 6);
        let next = route(&[10, 0, 0, 100], &[10, 0, 0, 255], 6);
        let err = check_route_order(&prev, &next).unwrap_err();
        assert!(
            err.contains("overlap or are not in ascending order"),
            "{}",
            err
        );

        // 完全相同的区间也判重叠。
        let same = route(&[10, 0, 0, 0], &[10, 0, 0, 255], 6);
        assert!(check_route_order(&same, &same).is_err());

        // v6 在前、v4 在后（族长度递减）报错。
        let v6 = route(
            &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            &[
                0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff,
            ],
            6,
        );
        let v4 = route(&[10, 0, 0, 0], &[10, 0, 0, 255], 6);
        let err = check_route_order(&v6, &v4).unwrap_err();
        assert!(
            err.contains("not ordered by IP version and IP protocol"),
            "{}",
            err
        );
    }

    #[test]
    fn pick_in_range_returns_value_within_bounds() {
        // 0/0 特殊分支直接返回 0。
        assert_eq!(pick_in_range(0, 0, (10, 20)), 0);

        // 正常正区间，多次取值都落在 [lo, hi]。
        for _ in 0..50 {
            let v = pick_in_range(5, 10, (0, 0));
            assert!((5..=10).contains(&v), "v={v}");
        }
        // 倒序输入自动摆正。
        for _ in 0..50 {
            let v = pick_in_range(10, 5, (0, 0));
            assert!((5..=10).contains(&v), "v={v}");
        }
        // 非正端点回落到默认区间。
        for _ in 0..50 {
            let v = pick_in_range(-1, -1, (100, 200));
            assert!((100..=200).contains(&v), "v={v}");
            let v = pick_in_range(0, 5, (100, 200));
            assert!((100..=200).contains(&v), "v={v}");
        }
    }
}

#[cfg(test)]
mod masque_compose_gap_tests {
    use super::*;

    fn v4_pkt(len: usize, ihl: u8, total: u16, ttl: u8) -> Vec<u8> {
        let mut p = vec![0u8; len];
        p[0] = 0x40 | ihl;
        p[2..4].copy_from_slice(&total.to_be_bytes());
        p[8] = ttl;
        p
    }

    fn v6_pkt(len: usize, hop: u8) -> Vec<u8> {
        let mut p = vec![0u8; len];
        p[0] = 0x60;
        p[7] = hop;
        p
    }

    #[test]
    fn compose_empty_and_unknown_version() {
        assert_eq!(compose_ip_packet(&[]).unwrap_err(), "empty IP packet");
        // 版本号 7 既非 4 也非 6。
        let err = compose_ip_packet(&[0x70, 0, 0, 0]).unwrap_err();
        assert!(err.contains("unknown IP versions: 7"), "{}", err);
    }

    #[test]
    fn compose_ipv4_too_short_and_malformed_header() {
        // 短于 20 字节。
        let err = compose_ip_packet(&[0x45u8; 10]).unwrap_err();
        assert!(err.contains("IPv4 packet too short"), "{}", err);

        // IHL=4（头长 16 < 20）。
        let p = v4_pkt(28, 4, 28, 64);
        let err = compose_ip_packet(&p).unwrap_err();
        assert!(err.contains("malformed IPv4 header"), "{}", err);
        assert!(err.contains("header length 16"), "{}", err);

        // 头长 20 但 total length 小于头长。
        let p = v4_pkt(28, 5, 10, 64);
        let err = compose_ip_packet(&p).unwrap_err();
        assert!(err.contains("header length 20"), "{}", err);
        assert!(err.contains("total length 10"), "{}", err);

        // total length 超过实际包长。
        let p = v4_pkt(28, 5, 100, 64);
        let err = compose_ip_packet(&p).unwrap_err();
        assert!(err.contains("total length 100"), "{}", err);
        assert!(err.contains("packet length 28"), "{}", err);
    }

    #[test]
    fn compose_ipv4_ttl_and_checksum() {
        // TTL=0/1 均拒绝。
        for ttl in [0u8, 1] {
            let p = v4_pkt(28, 5, 28, ttl);
            let err = compose_ip_packet(&p).unwrap_err();
            assert!(err.contains("TTL too small"), "ttl={} => {}", ttl, err);
        }
        // 合法包：TTL 减 1，头校验和重算且自校验为 0。
        let p = v4_pkt(28, 5, 28, 64);
        let out = compose_ip_packet(&p).unwrap();
        assert_eq!(out[8], 63);
        assert_eq!(ipv4_checksum(&out[..20]), 0);
    }

    #[test]
    fn compose_ipv6_short_and_hop_limit() {
        // 短于 40 字节。
        let err = compose_ip_packet(&v6_pkt(30, 64)).unwrap_err();
        assert!(err.contains("IPv6 packet too short"), "{}", err);
        // Hop Limit=1 拒绝。
        let err = compose_ip_packet(&v6_pkt(40, 1)).unwrap_err();
        assert!(err.contains("Hop Limit too small: 1"), "{}", err);
        // 合法包：Hop Limit 减 1。
        let out = compose_ip_packet(&v6_pkt(40, 64)).unwrap();
        assert_eq!(out[7], 63);
    }

    #[test]
    fn parse_address_request_truncated_and_bad_version() {
        // 只有 request id，缺 IP version 字节。
        let err = parse_address_request(&[0x01]).unwrap_err();
        assert!(err.contains("truncated ip version"), "{}", err);

        // 非法 IP 版本号 5。
        let err = parse_address_request(&[0x01, 0x05]).unwrap_err();
        assert!(err.contains("invalid IP version: 5"), "{}", err);

        // 声明 IPv4 但 IP 字节不足（ver=4，仅 2 字节）。
        let err = parse_address_request(&[0x01, 0x04, 0x0a, 0x00]).unwrap_err();
        assert!(err.contains("truncated ip"), "{}", err);

        // 完整 entry 但前缀未掩码（10.0.0.1/24），IpPrefix 构造失败。
        let payload = [0x01, 0x04, 10, 0, 0, 1, 24];
        assert!(parse_address_request(&payload).is_err());
    }
}

#[cfg(test)]
mod masque_alpn_v4_tests {
    use super::*;

    fn client(alpn: &[&str]) -> MasqueClientSettings {
        MasqueClientSettings {
            alpn: alpn.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn uses_http2_requires_h2_without_h3() {
        // 仅 h2（可夹带其它 ALPN）走 HTTP/2。
        assert!(client(&["h2"]).uses_http2());
        assert!(client(&["h2", "http/1.1"]).uses_http2());
        // 含 h3 即走 h3，即使同时有 h2（顺序无关）。
        assert!(!client(&["h2", "h3"]).uses_http2());
        assert!(!client(&["h3", "h2"]).uses_http2());
        // 仅 h3、空 ALPN（默认 h3-only）均不走 h2。
        assert!(!client(&["h3"]).uses_http2());
        assert!(!client(&[]).uses_http2());
        // 精确匹配，大小写敏感（"H2" 不算）。
        assert!(!client(&["H2"]).uses_http2());
    }

    #[test]
    fn ip_prefix_is_v4_distinguishes_family() {
        let v4 = IpPrefix::new(vec![10, 0, 0, 0], 24).unwrap();
        assert!(v4.is_v4());
        let v4_host = IpPrefix::new(vec![192, 168, 1, 1], 32).unwrap();
        assert!(v4_host.is_v4());

        let v6 = IpPrefix::new(vec![0u8; 16], 64).unwrap();
        assert!(!v6.is_v4());
        let v6_host = IpPrefix::new(
            vec![0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            128,
        )
        .unwrap();
        assert!(!v6_host.is_v4());
    }
}
