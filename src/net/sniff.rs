//! 入站 sniffing：官方 `app/dispatcher` 的 sniffer + `common/protocol/{http,tls}/sniff.go`。
//!
//! 官方对每条 TCP 连接在分发前先 `Peek` 前若干字节，按 TCP 嗅探器顺序（HTTP → TLS → BitTorrent）
//! 取到目标域名，再交给路由；`destOverride` 决定哪些协议的结果会改写目标，
//! `domainsExcluded`/`ipsExcluded` 决定哪些目标跳过改写，`routeOnly` 决定改写只作用于路由
//! 还是连拨号目标一起改（`routeOnly: true` 时仍然拨客户端原始目标）。

use std::net::IpAddr;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// 官方 `SniffingConfig` 的运行期形态。
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SniffCfg {
    pub enabled: bool,
    /// 小写后的 `destOverride`（`http` / `tls` / `https` / `ssl` / ...）。
    pub dest_override: Vec<String>,
    pub domains_excluded: Vec<String>,
    pub ips_excluded: Vec<String>,
    pub route_only: bool,
    pub metadata_only: bool,
}

impl SniffCfg {
    /// 官方 `SniffingConfig` 里是否包含 `http`（`destOverride` 里写 http 才算）。
    pub fn sniffs_http(&self) -> bool {
        self.enabled && self.dest_override.iter().any(|p| p == "http")
    }

    pub fn from_cfg(c: &crate::config::SniffingCfg) -> Self {
        Self {
            enabled: c.enabled,
            dest_override: c
                .dest_override
                .iter()
                .map(|p| p.to_ascii_lowercase())
                .collect(),
            domains_excluded: c
                .domains_excluded
                .iter()
                .map(|p| p.to_ascii_lowercase())
                .collect(),
            ips_excluded: c
                .ips_excluded
                .iter()
                .map(|p| p.trim().to_string())
                .collect(),
            route_only: c.route_only,
            metadata_only: c.metadata_only,
        }
    }

    /// `destOverride` 里是否包含会改写目标的协议名。`fakedns` / `fakedns+others`
    /// 不靠字节嗅探，单独在 `detect_target` 里处理，这里一律不算。
    fn allows(&self, protocol: Protocol) -> bool {
        self.dest_override.iter().any(|p| match protocol {
            Protocol::Http => p == "http",
            // 官方把 https/ssl 当成 tls 的别名（`SniffingConfig.Build` 归一化）。
            Protocol::Tls => p == "tls" || p == "https" || p == "ssl",
            Protocol::Quic => p == "quic",
            Protocol::BitTorrent => p == "bittorrent",
            Protocol::FakeDns | Protocol::FakeDnsPlus => false,
        })
    }

    /// `destOverride` 里是否写了 `fakedns`（只认整串）。
    fn wants_fake_dns(&self) -> bool {
        self.dest_override.iter().any(|p| p == "fakedns")
    }

    /// `destOverride` 里是否写了 `fakedns+others`（先反查假地址，再回落到字节嗅探）。
    fn wants_fake_dns_others(&self) -> bool {
        self.dest_override.iter().any(|p| p == "fakedns+others")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Http,
    Tls,
    /// 官方 `common/protocol/quic/sniff.go`：UDP 上解 QUIC Initial 的 CRYPTO 帧。
    Quic,
    /// 官方 `common/protocol/bittorrent`：TCP 的握手串与 UDP 的 uTP ST_SYN。
    /// 只有协议、没有域名（官方 `SniffHeader.Domain()` 返回空串）。
    BitTorrent,
    /// 官方 `app/dispatcher/fakednssniffer.go`：目标地址在 `fakeDns` 池里，
    /// 域名直接从池里查回来，一个字节都不用解。
    FakeDns,
    /// `fakedns+others`：池命中后再跑字节嗅探，域名取嗅探结果。
    FakeDnsPlus,
}

impl Protocol {
    /// 官方 sniffer 写进 `routing.Context` 的协议字符串，供 `Rule.Protocol` 前缀匹配。
    pub fn as_str(self) -> &'static str {
        match self {
            Protocol::Http => "http",
            Protocol::Tls => "tls",
            Protocol::Quic => "quic",
            Protocol::BitTorrent => "bittorrent",
            Protocol::FakeDns => "fakedns",
            Protocol::FakeDnsPlus => "fakedns+others",
        }
    }
}

/// 嗅探结果：协议 + 目标域名（官方 `SniffResult`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sniffed {
    pub protocol: Protocol,
    pub domain: String,
}

/// 按官方顺序嗅探：HTTP 先、TLS 后；只返回 `destOverride` 允许的协议结果。
pub fn detect(buf: &[u8], cfg: &SniffCfg) -> Option<Sniffed> {
    if !cfg.enabled || cfg.metadata_only {
        return None;
    }
    for protocol in [Protocol::Http, Protocol::Tls, Protocol::BitTorrent] {
        if !cfg.allows(protocol) {
            continue;
        }
        let domain = match protocol {
            Protocol::Http => parse_http_host(buf)?,
            Protocol::Tls => parse_tls_sni(buf)?,
            // BitTorrent 只有协议没有域名（官方 `Domain()` 返回空串）。
            Protocol::BitTorrent => {
                if sniff_bittorrent(buf) {
                    String::new()
                } else {
                    return None;
                }
            }
            // TCP 数据集里没有 QUIC（QUIC 只走 `detect_udp`），假地址也不靠字节嗅探。
            Protocol::Quic | Protocol::FakeDns | Protocol::FakeDnsPlus => return None,
        };
        return Some(Sniffed { protocol, domain });
    }
    None
}

/// 带目标地址的 TCP 嗅探：先看 `destOverride` 里的 `fakedns` / `fakedns+others`，
/// 没有这两项时与 `detect` 等价。
pub fn detect_target(
    buf: &[u8],
    cfg: &SniffCfg,
    host: &str,
    pools: Option<&crate::fakedns::FakeDnsPools>,
) -> Option<Sniffed> {
    if !cfg.enabled || cfg.metadata_only {
        return None;
    }
    if !cfg.wants_fake_dns() && !cfg.wants_fake_dns_others() {
        return detect(buf, cfg);
    }
    let domain = host
        .parse::<IpAddr>()
        .ok()
        .and_then(|ip| pools.map(|p| p.get_domain(ip)))
        .filter(|d| !d.is_empty());
    if cfg.wants_fake_dns() {
        // 官方只配 fakedns 时，池里查不到就不可能有结论。
        return domain.map(|d| Sniffed {
            protocol: Protocol::FakeDns,
            domain: d,
        });
    }
    // `fakedns+others`：官方要求地址先落在池内，才允许继续跑字节嗅探。
    domain?;
    detect(buf, cfg).map(|d| Sniffed {
        protocol: Protocol::FakeDnsPlus,
        domain: d.domain,
    })
}

/// UDP 侧的 `detect_target`：多一层 QUIC 嗅探。
pub fn detect_udp_target(
    buf: &[u8],
    cfg: &SniffCfg,
    host: &str,
    pools: Option<&crate::fakedns::FakeDnsPools>,
) -> Option<Sniffed> {
    if !cfg.enabled || cfg.metadata_only {
        return None;
    }
    if !cfg.wants_fake_dns() && !cfg.wants_fake_dns_others() {
        return detect_udp(buf, cfg);
    }
    let domain = host
        .parse::<IpAddr>()
        .ok()
        .and_then(|ip| pools.map(|p| p.get_domain(ip)))
        .filter(|d| !d.is_empty());
    if cfg.wants_fake_dns() {
        return domain.map(|d| Sniffed {
            protocol: Protocol::FakeDns,
            domain: d,
        });
    }
    domain?;
    detect_udp(buf, cfg).map(|d| Sniffed {
        protocol: Protocol::FakeDnsPlus,
        domain: d.domain,
    })
}

/// UDP 侧嗅探，顺序与官方一致：QUIC 先，uTP 后。
pub fn detect_udp(buf: &[u8], cfg: &SniffCfg) -> Option<Sniffed> {
    if !cfg.enabled || cfg.metadata_only {
        return None;
    }
    if cfg.allows(Protocol::Quic) {
        if let Some(domain) = parse_quic_sni(buf) {
            return Some(Sniffed {
                protocol: Protocol::Quic,
                domain,
            });
        }
    }
    if cfg.allows(Protocol::BitTorrent) && sniff_utp(buf) {
        return Some(Sniffed {
            protocol: Protocol::BitTorrent,
            domain: String::new(),
        });
    }
    None
}

/// 官方 `bittorrent.SniffBittorrent`：19 后面跟固定握手串。
fn sniff_bittorrent(b: &[u8]) -> bool {
    b.len() >= 20 && b[0] == 19 && &b[1..20] == b"BitTorrent protocol"
}

/// 官方 `bittorrent.SniffUTP`：ST_SYN（`0x41`）、时间差为 0、扩展链恰好铺满载荷。
fn sniff_utp(b: &[u8]) -> bool {
    if b.len() < 20 {
        return false;
    }
    if b[0] != 0x41 {
        return false;
    }
    if u32::from_be_bytes([b[8], b[9], b[10], b[11]]) != 0 {
        return false;
    }
    let mut extension = b[1];
    let mut offset = 20usize;
    while extension != 0 {
        if b.len() < offset + 2 {
            return false;
        }
        let length = b[offset + 1] as usize;
        match extension {
            1 => {
                // selective ack：长度是 4 的倍数且至少 4。
                if length < 4 || !length.is_multiple_of(4) {
                    return false;
                }
            }
            2 => {
                // extension bits：ST_SYN 里固定 8 字节。
                if length != 8 {
                    return false;
                }
            }
            _ => return false,
        }
        if b.len() < offset + 2 + length {
            return false;
        }
        extension = b[offset];
        offset += 2 + length;
    }
    b.len() == offset
}

/// `domainsExcluded` / `ipsExcluded`：命中就不改写目标（官方 `shouldOverride` 的语义）。
pub fn excluded(d: &Sniffed, original_host: &str, cfg: &SniffCfg) -> bool {
    let domain = d.domain.to_ascii_lowercase();
    // 官方 `strmatcher.Domain`：相等或作为子域命中。
    for pat in &cfg.domains_excluded {
        let pat = pat
            .trim_start_matches("domain:")
            .trim_start_matches("full:");
        if domain == pat || domain.ends_with(&format!(".{pat}")) {
            return true;
        }
    }
    if let Ok(ip) = original_host.parse::<std::net::IpAddr>() {
        let ip = ip.to_string();
        if cfg.ips_excluded.iter().any(|p| p == &ip) {
            return true;
        }
    }
    false
}

// ------------------------------------------------------------------ HTTP

const HTTP_METHODS: [&str; 9] = [
    "GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS", "CONNECT", "TRACE", "PATCH",
];

/// 官方 `http.SniffHTTP` 往 `content.Attributes` 写的那些键值（批次 352）。
///
/// 逐字照官方：按 `\n` 切行（`\r` 由 `TrimSpace` 去掉）、每行按第一个 `:` 切、键小写、
/// 值 trim、没有 `:` 的行跳过；最后补 `:method` 与 `:path`（请求行恰好三段才有）。
/// 请求行不是 HTTP 方法时返回 `None`（官方在 `beginWithHTTPMethod` 就退出，不写 attribute）。
pub fn http_attrs(buf: &[u8]) -> Option<Vec<(String, String)>> {
    const METHODS: [&str; 7] = ["get", "post", "head", "put", "delete", "options", "connect"];
    let head_len = buf.iter().position(|b| *b == b'\n').unwrap_or(buf.len());
    let (head_line, rest) = buf.split_at(head_len);
    // 官方逐字符序比对方法名，长度不够直接 `ErrNoClue`。
    let method = std::str::from_utf8(head_line).ok()?;
    let ok = METHODS
        .iter()
        .any(|m| method.len() >= m.len() && method[..m.len()].eq_ignore_ascii_case(m));
    if !ok {
        return None;
    }
    let mut out: Vec<(String, String)> = Vec::new();
    for line in rest.split(|b| *b == b'\n').skip(1) {
        if line.is_empty() {
            break;
        }
        let line = String::from_utf8_lossy(line);
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        out.push((k.to_ascii_lowercase(), v.trim().to_string()));
    }
    let parts: Vec<&str> = method.split(' ').collect();
    if parts.len() == 3 {
        out.push((":method".to_string(), parts[0].to_string()));
        out.push((":path".to_string(), parts[1].to_string()));
    }
    Some(out)
}

/// 官方 `http.SniffHTTP`：请求行必须是已知方法，再取 `Host` 头（小写、去端口）。
pub fn parse_http_host(buf: &[u8]) -> Option<String> {
    let first = HTTP_METHODS
        .iter()
        .find(|m| buf.len() > m.len() && buf.starts_with(m.as_bytes()) && buf[m.len()] == b' ')?;
    debug_assert!(!first.is_empty());
    let mut host: Option<String> = None;
    for line in buf.split(|b| *b == b'\n').skip(1) {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            break;
        }
        let Some(colon) = line.iter().position(|b| *b == b':') else {
            continue;
        };
        let key = String::from_utf8_lossy(&line[..colon]).to_ascii_lowercase();
        if key != "host" {
            continue;
        }
        let value = String::from_utf8_lossy(&line[colon + 1..])
            .trim()
            .to_ascii_lowercase();
        if value.is_empty() {
            continue;
        }
        host = Some(strip_port(&value));
    }
    host
}

/// `Host: example.com:8443` → `example.com`；IPv6 字面量 `[::1]:443` → `[::1]`。
fn strip_port(value: &str) -> String {
    if let Some(rest) = value.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            return rest[..end].to_string();
        }
        return value.to_string();
    }
    match value.rsplit_once(':') {
        Some((host, port)) if port.chars().all(|c| c.is_ascii_digit()) => host.to_string(),
        _ => value.to_string(),
    }
}

// ------------------------------------------------------------------ TLS

fn is_valid_tls_version(b: &[u8]) -> bool {
    b.len() >= 2 && b[0] == 0x03 && (0x01..=0x04).contains(&b[1])
}

/// 官方 `tls.SniffTLS`：校验 record 头，再解 ClientHello 的 `server_name` 扩展。
pub fn parse_tls_sni(buf: &[u8]) -> Option<String> {
    if buf.len() < 5 || buf[0] != 0x16 || !is_valid_tls_version(&buf[1..3]) {
        return None;
    }
    let header_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if 5 + header_len > buf.len() {
        return None;
    }
    parse_client_hello(&buf[5..5 + header_len])
}

fn parse_client_hello(hs: &[u8]) -> Option<String> {
    // 握手类型 1 = ClientHello
    if hs.len() < 4 || hs[0] != 0x01 {
        return None;
    }
    let body_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | hs[3] as usize;
    parse_client_hello_body(hs.get(4..4 + body_len)?)
}

/// ClientHello 的主体（不含 handshake 头）：TLS record 路径与 QUIC `CRYPTO` 帧共用。
fn parse_client_hello_body(body: &[u8]) -> Option<String> {
    // 版本(2) + random(32)
    let mut pos = 34usize;
    // 会话 id（session_id）
    let sid_len = *body.get(pos)? as usize;
    pos += 1 + sid_len;
    // 密码套件（cipher_suites）
    let cs_len = u16::from_be_bytes([*body.get(pos)?, *body.get(pos + 1)?]) as usize;
    pos += 2 + cs_len;
    // 压缩方法（compression_methods）
    let cm_len = *body.get(pos)? as usize;
    pos += 1 + cm_len;
    // 扩展（extensions）
    if body.len() <= pos {
        return None;
    }
    let ext_total = u16::from_be_bytes([*body.get(pos)?, *body.get(pos + 1)?]) as usize;
    pos += 2;
    let end = (pos + ext_total).min(body.len());
    while pos + 4 <= end {
        let kind = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        let data_start = pos + 4;
        let data_end = data_start + len;
        if data_end > end {
            return None;
        }
        // 0 = server_name
        if kind == 0 {
            let data = &body[data_start..data_end];
            let list_len = u16::from_be_bytes([*data.first()?, *data.get(1)?]) as usize;
            let mut p = 2usize;
            let list_end = (2 + list_len).min(data.len());
            while p + 3 <= list_end {
                let name_type = data[p];
                let name_len = u16::from_be_bytes([data[p + 1], data[p + 2]]) as usize;
                let start = p + 3;
                let stop = start + name_len;
                if stop > list_end {
                    return None;
                }
                // name_type 0 = host_name（主机名）
                if name_type == 0 {
                    let name = String::from_utf8_lossy(&data[start..stop]).to_ascii_lowercase();
                    if !name.is_empty() {
                        return Some(name);
                    }
                }
                p = stop;
            }
            return None;
        }
        pos = data_end;
    }
    None
}

// ------------------------------------------------------------------ QUIC

struct QuicVersion {
    ver: u32,
    initial_type: u8,
    salt: [u8; 20],
    label: &'static str,
}

const QUIC_VERSIONS: [QuicVersion; 3] = [
    QuicVersion {
        ver: 0xff00_001d,
        initial_type: 0,
        salt: [
            0xaf, 0xbf, 0xec, 0x28, 0x99, 0x93, 0xd2, 0x4c, 0x9e, 0x97, 0x86, 0xf1, 0x9c, 0x61,
            0x11, 0xe0, 0x43, 0x90, 0xa8, 0x99,
        ],
        label: "quic",
    },
    QuicVersion {
        ver: 0x0000_0001,
        initial_type: 0,
        salt: [
            0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8,
            0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
        ],
        label: "quic",
    },
    QuicVersion {
        ver: 0x6b33_43cf,
        initial_type: 1,
        salt: [
            0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26,
            0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
        ],
        label: "quicv2",
    },
];

/// 官方 `readShortQUICVarint`：只处理 Initial 里的短量（>65535 视为非法）。
fn quic_varint(b: &[u8], pos: &mut usize) -> Option<u32> {
    let first = *b.get(*pos)? as usize;
    let len = 1usize << (first >> 6);
    if *pos + len > b.len() {
        return None;
    }
    let mut v: u32 = (first as u32) & (0xff >> len);
    for i in 1..len {
        v = (v << 8) | b[*pos + i] as u32;
    }
    *pos += len;
    if v > 65535 {
        return None;
    }
    Some(v)
}

fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let (prk, _) = hkdf::Hkdf::<sha2::Sha256>::extract(Some(salt), ikm);
    let mut out = [0u8; 32];
    out.copy_from_slice(&prk[..32]);
    out
}

/// TLS 1.3 `HKDF-Expand-Label`（官方同名函数）。
fn hkdf_expand_label(secret: &[u8], label: &str, len: usize) -> Vec<u8> {
    let mut info = Vec::with_capacity(2 + 1 + 6 + label.len() + 1);
    info.extend_from_slice(&(len as u16).to_be_bytes());
    info.push((6 + label.len()) as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label.as_bytes());
    info.push(0); // context
    let hk = hkdf::Hkdf::<sha2::Sha256>::from_prk(secret).expect("prk len 32");
    let mut out = vec![0u8; len];
    hk.expand(&info, &mut out).expect("hkdf expand");
    out
}

/// 解一条 QUIC Initial（官方 `SniffQUIC` 的单包核心）：
/// 头保护解掩码 → AEAD 开包 → 收集 `CRYPTO` 帧里的 ClientHello → SNI。
fn quic_initial_sni(buf: &[u8]) -> Option<Vec<u8>> {
    use aes::cipher::BlockEncrypt;
    use aes_gcm::aead::{Aead as _, Payload};
    use aes_gcm::{Aes128Gcm, KeyInit as _};

    if buf.len() < 8 || buf[0] & 0x80 == 0 || buf[0] & 0x40 == 0 {
        return None;
    }
    let version = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
    let spec = QUIC_VERSIONS.iter().find(|v| v.ver == version)?;

    let mut pos = 5usize;
    let dcid_len = *buf.get(pos)? as usize;
    pos += 1;
    let dcid = buf.get(pos..pos + dcid_len)?;
    pos += dcid_len;
    let scid_len = *buf.get(pos)? as usize;
    pos += 1 + scid_len;
    if pos > buf.len() {
        return None;
    }

    let packet_type = (buf[0] & 0x30) >> 4;
    let is_initial = packet_type == spec.initial_type;
    if is_initial {
        // 只有 Initial 包才带 token。
        let token_len = quic_varint(buf, &mut pos)? as usize;
        pos += token_len;
        if pos > buf.len() {
            return None;
        }
    }
    let packet_len = quic_varint(buf, &mut pos)? as usize;
    if packet_len < 4 {
        return None;
    }
    let hdr_len = pos;
    if buf.len() < hdr_len + packet_len {
        return None;
    }

    if !is_initial {
        return None;
    }

    // 由 DCID 派生 Initial 密钥（RFC 9001 §5.2）。
    let initial_secret = hkdf_extract(&spec.salt, dcid);
    let secret = hkdf_expand_label(&initial_secret, "client in", 32);
    let hp_key = hkdf_expand_label(&secret, &format!("{} hp", spec.label), 16);
    let key = hkdf_expand_label(&secret, &format!("{} key", spec.label), 16);
    let iv = hkdf_expand_label(&secret, &format!("{} iv", spec.label), 12);

    if buf.len() < hdr_len + 4 + 16 {
        return None;
    }
    // 头保护：AES-ECB 加密 pn 后 16 字节样本得到掩码。
    let hp = aes::Aes128::new_from_slice(&hp_key).ok()?;
    let mut sample = [0u8; 16];
    sample.copy_from_slice(&buf[hdr_len + 4..hdr_len + 4 + 16]);
    hp.encrypt_block((&mut sample).into());
    let pn_len = ((buf[0] ^ (sample[0] & 0x0f)) & 0x03) as usize + 1;
    if buf.len() < hdr_len + pn_len {
        return None;
    }
    let first = buf[0] ^ (sample[0] & 0x0f);
    let mut pn = [0u8; 4];
    for i in 0..pn_len {
        pn[i] = buf[hdr_len + i] ^ sample[1 + i];
    }

    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&iv);
    for i in 0..pn_len {
        nonce[12 - pn_len + i] ^= pn[i];
    }
    // AAD = 未加掩码的头部（首字节低两位与 pn 已还原）。
    let mut aad = buf[..hdr_len].to_vec();
    aad[0] = first;
    aad.extend_from_slice(&pn[..pn_len]);
    let ct = &buf[hdr_len + pn_len..hdr_len + packet_len];

    let cipher = Aes128Gcm::new_from_slice(&key).ok()?;
    let plain = cipher
        .decrypt(&nonce.into(), Payload { msg: ct, aad: &aad })
        .ok()?;

    // 帧解析：只认 Initial 允许的帧类型。
    let mut p = 0usize;
    let mut crypto = vec![0u8; 32767];
    let mut crypto_len = 0usize;
    while p < plain.len() {
        let frame = plain[p];
        p += 1;
        match frame {
            0x00 | 0x01 => {}
            0x02 | 0x03 => {
                quic_varint(&plain, &mut p)?; // Largest Acknowledged
                quic_varint(&plain, &mut p)?; // ACK Delay
                let ranges = quic_varint(&plain, &mut p)?; // ACK Range Count
                quic_varint(&plain, &mut p)?; // First ACK Range
                for _ in 0..ranges {
                    quic_varint(&plain, &mut p)?;
                    quic_varint(&plain, &mut p)?;
                }
                if frame == 0x03 {
                    quic_varint(&plain, &mut p)?;
                    quic_varint(&plain, &mut p)?;
                    quic_varint(&plain, &mut p)?;
                }
            }
            0x06 => {
                let offset = quic_varint(&plain, &mut p)? as usize;
                let len = quic_varint(&plain, &mut p)? as usize;
                if p + len > plain.len() {
                    return None;
                }
                let end = offset + len;
                if end > crypto.len() {
                    return None;
                }
                crypto[offset..end].copy_from_slice(&plain[p..p + len]);
                crypto_len = crypto_len.max(end);
                p += len;
            }
            0x1c => {
                quic_varint(&plain, &mut p)?;
                quic_varint(&plain, &mut p)?;
                let len = quic_varint(&plain, &mut p)? as usize;
                p += len;
                if p > plain.len() {
                    return None;
                }
            }
            _ => return None,
        }
    }
    if crypto_len == 0 {
        return None;
    }
    crypto.truncate(crypto_len);
    Some(crypto)
}

/// QUIC 首包 → ClientHello SNI（官方 `SniffQUIC`；这里只处理单包，Datagram 合并留给上层）。
pub fn parse_quic_sni(buf: &[u8]) -> Option<String> {
    let crypto = quic_initial_sni(buf)?;
    // CRYPTO 帧里是裸 handshake 消息（没有 TLS record 头）。
    if crypto.len() < 4 || crypto[0] != 0x01 {
        return None;
    }
    let body_len = ((crypto[1] as usize) << 16) | ((crypto[2] as usize) << 8) | crypto[3] as usize;
    parse_client_hello_body(crypto.get(4..4 + body_len)?)
}

// ------------------------------------------------------------------ 缓冲包装

/// 已经 `Peek` 过的字节要先吐出去，之后的读写一律透传。
pub struct Prefixed<C> {
    inner: C,
    pre: Vec<u8>,
    pos: usize,
}

impl<C> Prefixed<C> {
    pub fn new(inner: C, pre: Vec<u8>) -> Self {
        Self { inner, pre, pos: 0 }
    }
}

impl<C: AsyncRead + Unpin> AsyncRead for Prefixed<C> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.pos < this.pre.len() {
            let room = buf.remaining().min(this.pre.len() - this.pos);
            let chunk = this.pre[this.pos..this.pos + room].to_vec();
            buf.put_slice(&chunk);
            this.pos += room;
            if this.pos >= this.pre.len() {
                this.pre.clear();
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<C: AsyncWrite + Unpin> AsyncWrite for Prefixed<C> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// 嗅探用的 `Peek`：最多读 `limit` 字节，读到能识别或超时就停（官方对首包做带超时的 Peek）。
pub async fn peek<C: AsyncRead + Unpin>(
    client: &mut C,
    limit: usize,
    wait: std::time::Duration,
) -> Vec<u8> {
    use tokio::io::AsyncReadExt as _;
    let mut buf = Vec::with_capacity(limit.min(1024));
    while buf.len() < limit {
        let mut chunk = vec![0u8; limit - buf.len()];
        match tokio::time::timeout(wait, client.read(&mut chunk)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                chunk.truncate(n);
                buf.extend_from_slice(&chunk);
            }
            // 超时 / 读错误：客户端还没发够字节，就用手上的数据去嗅探。
            _ => break,
        }
    }
    buf
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_attrs_follow_official_layout() {
        // 批次 352：官方 `SniffHTTP` 的 attribute 写入口径。
        let a = http_attrs(
            b"GET /a?b=1 HTTP/1.1\r\nHost: Example.test:8080\r\nUser-Agent:  curl/8 \r\nX-Empty:\r\n\r\nbody",
        )
        .unwrap();
        assert!(a.contains(&("host".into(), "Example.test:8080".into())));
        assert!(a.contains(&("user-agent".into(), "curl/8".into())));
        assert!(a.contains(&("x-empty".into(), "".into())));
        // `:method` 保持客户端原始大小写（官方这里不做 `ToUpper`，只有 HTTP 入站才大写）。
        assert!(a.contains(&(":method".into(), "GET".into())));
        // `:path` 含 query（官方直接取请求行第二段）。
        assert!(a.contains(&(":path".into(), "/a?b=1".into())));
        // 方法名不是 HTTP 方法时官方在 `beginWithHTTPMethod` 就退出，不写任何属性。
        assert!(http_attrs(b"SSH-2.0-OpenSSH\r\n").is_none());
        // 请求行不足三段时不补 `:method`/`:path`，但头照写。
        let b = http_attrs(b"GET /\r\nHost: h.test\r\n\r\n").unwrap();
        assert!(b.contains(&("host".into(), "h.test".into())));
        assert!(!b.iter().any(|(k, _)| k == ":path"));
    }

    fn tls_client_hello(sni: &str) -> Vec<u8> {
        // 只构造嗅探器需要的最小结构：record 头 + ClientHello + server_name 扩展。
        let mut sni_ext = Vec::new();
        let name_len = sni.len();
        let list_len = 3 + name_len;
        sni_ext.extend_from_slice(&(list_len as u16).to_be_bytes());
        sni_ext.push(0);
        sni_ext.extend_from_slice(&(name_len as u16).to_be_bytes());
        sni_ext.extend_from_slice(sni.as_bytes());

        let mut exts = Vec::new();
        exts.extend_from_slice(&0u16.to_be_bytes()); // type server_name
        exts.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni_ext);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x01]); // version
        body.extend_from_slice(&[0u8; 32]); // random
        body.push(0); // session id len
        body.extend_from_slice(&2u16.to_be_bytes()); // cipher suites len
        body.extend_from_slice(&[0x13, 0x01]);
        body.push(1); // compression len
        body.push(0);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut hs = vec![0x01u8];
        let blen = body.len();
        hs.extend_from_slice(&[(blen >> 16) as u8, (blen >> 8) as u8, blen as u8]);
        hs.extend_from_slice(&body);

        let mut rec = vec![0x16u8, 0x03, 0x01];
        let rlen = hs.len();
        rec.extend_from_slice(&(rlen as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn tls_sni_parsed_from_client_hello() {
        let b = tls_client_hello("Sniff.Example.COM");
        assert_eq!(parse_tls_sni(&b).as_deref(), Some("sniff.example.com"));
        // 截断的 record 不能报错也不能猜
        assert!(parse_tls_sni(&b[..b.len() - 3]).is_none());
        // 非 TLS
        assert!(parse_tls_sni(b"GET / HTTP/1.1\r\n").is_none());
    }

    #[test]
    fn http_host_parsed_and_port_stripped() {
        let req = b"GET /x HTTP/1.1\r\nUser-Agent: t\r\nHost: Example.com:8080\r\n\r\n";
        assert_eq!(parse_http_host(req).as_deref(), Some("example.com"));
        let req6 = b"CONNECT a:1 HTTP/1.1\r\nhost: [::1]:443\r\n\r\n";
        // 官方 `ParseHost` 把 `[::1]:443` 解成 Address("::1")
        assert_eq!(parse_http_host(req6).as_deref(), Some("::1"));
        // 未知方法不认（官方 beginWithHTTPMethod 只认固定集合）
        assert!(parse_http_host(b"BREW / HTTP/1.1\r\nHost: a.com\r\n\r\n").is_none());
    }

    fn cfg(overrides: &[&str]) -> SniffCfg {
        SniffCfg {
            enabled: true,
            dest_override: overrides.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn detect_respects_dest_override() {
        let tls = tls_client_hello("a.example.com");
        let hit = detect(&tls, &cfg(&["tls"]));
        assert_eq!(hit.map(|d| d.domain).as_deref(), Some("a.example.com"));
        assert!(detect(&tls, &cfg(&["http"])).is_none());
        // 空 destOverride 不改写（官方 sniffer 结果不会覆盖目标）
        assert!(detect(&tls, &cfg(&[])).is_none());
        assert_eq!(
            detect(&tls, &cfg(&["https"])).map(|d| d.protocol),
            Some(Protocol::Tls)
        );
        let mut off = cfg(&["tls"]);
        off.enabled = false;
        assert!(detect(&tls, &off).is_none());
    }

    /// RFC 9001 A.1 的初始密钥向量：锁死盐、HKDF-Expand-Label 与 label 拼接。
    #[test]
    fn rfc9001_initial_keys() {
        let dcid: Vec<u8> = vec![0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let salt = [
            0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8,
            0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
        ];
        let isec = hkdf_extract(&salt, &dcid);
        let sec = hkdf_expand_label(&isec, "client in", 32);
        let key = hkdf_expand_label(&sec, "quic key", 16);
        let iv = hkdf_expand_label(&sec, "quic iv", 12);
        let hp = hkdf_expand_label(&sec, "quic hp", 16);
        assert_eq!(
            key,
            vec![
                0x1f, 0x36, 0x96, 0x13, 0xdd, 0x76, 0xd5, 0x46, 0x77, 0x30, 0xef, 0xcb, 0xe3, 0xb1,
                0xa2, 0x2d
            ]
        );
        assert_eq!(
            iv,
            vec![0xfa, 0x04, 0x4b, 0x2f, 0x42, 0xa3, 0xfd, 0x3b, 0x46, 0xfb, 0x25, 0x5c]
        );
        assert_eq!(
            hp,
            vec![
                0x9f, 0x50, 0x44, 0x9e, 0x04, 0xa0, 0xe8, 0x10, 0x28, 0x3a, 0x1e, 0x99, 0x33, 0xad,
                0xed, 0xd2
            ]
        );
    }

    /// 真实构造的 QUIC v1 Initial（CRYPTO 帧里带 ClientHello，SNI=sniff.example.com）。
    fn quic_sample() -> Vec<u8> {
        vec![
            198, 0, 0, 0, 1, 8, 17, 17, 17, 17, 17, 17, 17, 17, 4, 34, 34, 34, 34, 0, 64, 94, 243,
            115, 248, 183, 251, 99, 244, 206, 59, 32, 74, 45, 7, 169, 161, 6, 135, 144, 181, 43,
            115, 96, 143, 191, 210, 17, 226, 107, 223, 15, 118, 171, 108, 50, 27, 19, 173, 195, 95,
            171, 141, 183, 3, 13, 190, 252, 244, 132, 155, 13, 205, 178, 98, 152, 160, 47, 225,
            247, 36, 177, 27, 89, 85, 120, 180, 230, 34, 233, 84, 94, 140, 101, 167, 39, 221, 235,
            121, 160, 201, 187, 238, 227, 194, 117, 31, 53, 51, 179, 41, 211, 247, 170, 7, 188,
        ]
    }

    /// 整包解析：CRYPTO 帧里的 ClientHello 取 SNI。
    #[test]
    fn quic_initial_sni_parsed() {
        let pkt = quic_sample();
        assert_eq!(parse_quic_sni(&pkt).as_deref(), Some("sniff.example.com"));
        assert!(parse_quic_sni(b"\x00\x00\x00\x00").is_none());
    }

    #[test]
    fn detect_udp_respects_dest_override() {
        let pkt = quic_sample();
        assert_eq!(
            detect_udp(&pkt, &cfg(&["quic"]))
                .map(|d| d.domain)
                .as_deref(),
            Some("sniff.example.com")
        );
        // `destOverride` 不含 quic 时不改写
        assert!(detect_udp(&pkt, &cfg(&["tls"])).is_none());
        assert!(detect_udp(&pkt, &cfg(&[])).is_none());
        // 老版本 UDP+TCP 嗅探共用开关：enabled:false 直接不嗅
        let mut off = cfg(&["quic"]);
        off.enabled = false;
        assert!(detect_udp(&pkt, &off).is_none());
    }

    #[test]
    fn exclusions_skip_override() {
        let d = Sniffed {
            protocol: Protocol::Tls,
            domain: "a.example.com".into(),
        };
        let mut c = cfg(&["tls"]);
        c.domains_excluded = vec!["example.com".into()];
        assert!(excluded(&d, "1.2.3.4", &c));
        c.domains_excluded = vec!["a.example.com".into()];
        assert!(excluded(&d, "1.2.3.4", &c));
        c.domains_excluded = vec!["other.com".into()];
        assert!(!excluded(&d, "1.2.3.4", &c));
        c.ips_excluded = vec!["1.2.3.4".into()];
        assert!(excluded(&d, "1.2.3.4", &c));
        assert!(!excluded(&d, "5.6.7.8", &c));
    }

    #[tokio::test]
    async fn prefixed_replays_bytes_then_delegates() {
        use tokio::io::AsyncReadExt as _;
        let (a, b) = tokio::io::duplex(16);
        drop(a);
        let mut p = Prefixed::new(b, b"hello ".to_vec());
        let mut out = Vec::new();
        p.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"hello ");
    }
    fn pools_for(ip_pool: &str) -> crate::fakedns::FakeDnsPools {
        crate::fakedns::FakeDnsPools::from_config(&serde_json::json!({
            "ipPool": ip_pool,
            "poolSize": 100
        }))
        .expect("池应能建起来")
    }

    fn cfg_with(dest: &str) -> SniffCfg {
        SniffCfg {
            enabled: true,
            dest_override: vec![dest.to_string()],
            ..Default::default()
        }
    }

    #[test]
    fn fakedns_sniff_maps_fake_ip_back_to_domain() {
        let pools = pools_for("10.111.0.0/16");
        let ip = pools.get_fake_ip_for_domain3("allow.test", true, false)[0];
        let cfg = cfg_with("fakedns");
        let got = detect_target(b"", &cfg, &ip.to_string(), Some(&pools));
        assert_eq!(got.as_ref().map(|d| d.domain.as_str()), Some("allow.test"));
        assert_eq!(got.map(|d| d.protocol), Some(Protocol::FakeDns));
        // 池外地址：只配 fakedns 时没有任何结论，也不会回落到字节嗅探。
        let http = b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n";
        assert!(detect_target(http, &cfg, "127.0.0.1", Some(&pools)).is_none());
        // 没挂池时同样没结论。
        assert!(detect_target(b"", &cfg, &ip.to_string(), None).is_none());
    }

    #[test]
    fn fakedns_plus_others_needs_pool_hit_then_sniffs() {
        let pools = pools_for("10.111.0.0/16");
        let ip = pools.get_fake_ip_for_domain3("allow.test", true, false)[0];
        let http = b"GET / HTTP/1.1\r\nHost: allow.test\r\n\r\n";
        // 官方 `fakedns+others` 只是「假地址命中后才允许继续嗅探」的开关，
        // 真正嗅什么仍由 destOverride 里的 http/tls 决定。
        let cfg = SniffCfg {
            dest_override: vec!["fakedns+others".into(), "http".into()],
            ..cfg_with("fakedns")
        };
        let got = detect_target(http, &cfg, &ip.to_string(), Some(&pools));
        assert_eq!(
            got.as_ref().map(|d| d.protocol),
            Some(Protocol::FakeDnsPlus)
        );
        assert_eq!(got.as_ref().map(|d| d.domain.as_str()), Some("allow.test"));
        // 池外地址：官方直接不嗅探，即使载荷里有明文 Host。
        assert!(detect_target(http, &cfg, "127.0.0.1", Some(&pools)).is_none());
    }

    #[test]
    fn fakedns_udp_path_shares_the_pool() {
        let pools = pools_for("10.111.0.0/16");
        let ip = pools.get_fake_ip_for_domain3("quic.test", true, false)[0];
        let cfg = cfg_with("fakedns");
        let got = detect_udp_target(b"", &cfg, &ip.to_string(), Some(&pools));
        assert_eq!(got.as_ref().map(|d| d.domain.as_str()), Some("quic.test"));
    }

    fn bt_cfg() -> SniffCfg {
        SniffCfg {
            enabled: true,
            dest_override: vec!["bittorrent".to_string()],
            ..Default::default()
        }
    }

    #[test]
    fn sniffs_bittorrent_handshake_without_domain() {
        let mut hs = vec![19u8];
        hs.extend_from_slice(b"BitTorrent protocol");
        hs.extend_from_slice(&[0u8; 8]);
        let got = detect(&hs, &bt_cfg()).expect("应识别为 bittorrent");
        assert_eq!(got.protocol, Protocol::BitTorrent);
        assert_eq!(got.domain, "");
        // 官方 `Domain()` 返回空串：不在 destOverride 里就不产生结果。
        let off = SniffCfg {
            enabled: true,
            dest_override: vec!["tls".to_string()],
            ..Default::default()
        };
        assert!(detect(&hs, &off).is_none());
    }

    #[test]
    fn sniffs_utp_st_syn() {
        // ST_SYN + version 1，时间差 0，无扩展（extension = 0，载荷正好 20 字节）。
        let mut pkt = vec![0x41u8, 0x00]; // type=ST_SYN+version1, extension=0
        pkt.extend_from_slice(&[0u8; 2]); // connection_id
        pkt.extend_from_slice(&[0u8; 4]); // timestamp_microseconds
        pkt.extend_from_slice(&[0u8, 0, 0, 0]); // timestamp_difference
        pkt.extend_from_slice(&[0u8; 4]); // wnd_size
        pkt.extend_from_slice(&[0u8; 2]); // seq_nr
        pkt.extend_from_slice(&[0u8; 2]); // ack_nr
        assert_eq!(pkt.len(), 20);
        let got = detect_udp(&pkt, &bt_cfg()).expect("应识别为 uTP");
        assert_eq!(got.protocol, Protocol::BitTorrent);
        assert_eq!(got.domain, "");

        // 时间差非 0 → 不是新建连接。
        let mut bad = pkt.clone();
        bad[11] = 1;
        assert!(detect_udp(&bad, &bt_cfg()).is_none());
    }
}

#[cfg(test)]
mod sniff_helpers_gap_tests {
    use super::*;

    fn cfg(enabled: bool, override_: &[&str]) -> SniffCfg {
        SniffCfg {
            enabled,
            dest_override: override_.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn sniffs_http_requires_enabled_and_exact_name() {
        assert!(cfg(true, &["http"]).sniffs_http());
        // enabled 关闭时即使写了 http 也不嗅探。
        assert!(!cfg(false, &["http"]).sniffs_http());
        // 只认精确的 "http"，https/tls 别名不算。
        assert!(!cfg(true, &["https", "tls"]).sniffs_http());
        // 字段预期在 from_cfg 已小写，直接构造时大写不匹配。
        assert!(!cfg(true, &["HTTP"]).sniffs_http());
        assert!(!cfg(true, &[]).sniffs_http());
    }

    #[test]
    fn allows_maps_aliases_and_never_for_fakedns() {
        // allows 只看 dest_override，不检查 enabled。
        assert!(cfg(false, &["http"]).allows(Protocol::Http));

        assert!(cfg(true, &["http"]).allows(Protocol::Http));
        assert!(!cfg(true, &["https"]).allows(Protocol::Http));

        // https/ssl 是 tls 的别名。
        for alias in ["tls", "https", "ssl"] {
            assert!(cfg(true, &[alias]).allows(Protocol::Tls), "{}", alias);
        }
        assert!(!cfg(true, &["http"]).allows(Protocol::Tls));

        assert!(cfg(true, &["quic"]).allows(Protocol::Quic));
        assert!(!cfg(true, &["tls"]).allows(Protocol::Quic));
        assert!(cfg(true, &["bittorrent"]).allows(Protocol::BitTorrent));

        // fakedns 不靠字节嗅探，allows 恒为 false。
        let fd = cfg(true, &["fakedns", "fakedns+others"]);
        assert!(!fd.allows(Protocol::FakeDns));
        assert!(!fd.allows(Protocol::FakeDnsPlus));
    }

    #[test]
    fn wants_fake_dns_matches_exact_token_only() {
        assert!(cfg(true, &["fakedns"]).wants_fake_dns());
        assert!(cfg(true, &["fakedns", "http"]).wants_fake_dns());
        // fakedns+others 是另一个 token，不算纯 fakedns。
        assert!(!cfg(true, &["fakedns+others"]).wants_fake_dns());
        assert!(!cfg(true, &[]).wants_fake_dns());
    }

    #[test]
    fn strip_port_handles_ipv4_ipv6_and_non_numeric() {
        assert_eq!(strip_port("example.com:8443"), "example.com");
        assert_eq!(strip_port("1.2.3.4:443"), "1.2.3.4");
        assert_eq!(strip_port("example.com"), "example.com");
        // 端口段非纯数字时原样返回。
        assert_eq!(strip_port("example.com:abc"), "example.com:abc");
        // 冒号后为空串（空端口）按数字空迭代处理，去掉尾冒号。
        assert_eq!(strip_port("example.com:"), "example.com");
        // IPv6 字面量：取方括号内地址，忽略括号后端口。
        assert_eq!(strip_port("[::1]:443"), "::1");
        assert_eq!(strip_port("[::1]"), "::1");
        assert_eq!(strip_port("[2001:db8::1]:8443"), "2001:db8::1");
        // 括号未闭合时原样返回。
        assert_eq!(strip_port("[::1"), "[::1");
    }

    #[test]
    fn is_valid_tls_version_accepts_1_0_to_1_3() {
        for minor in 0x01u8..=0x04 {
            assert!(is_valid_tls_version(&[0x03, minor]), "minor={}", minor);
        }
        // 次版本 0 与 5 越界。
        assert!(!is_valid_tls_version(&[0x03, 0x00]));
        assert!(!is_valid_tls_version(&[0x03, 0x05]));
        // record 主版本字节必须是 3。
        assert!(!is_valid_tls_version(&[0x02, 0x03]));
        // 长度不足。
        assert!(!is_valid_tls_version(&[0x03]));
        assert!(!is_valid_tls_version(&[]));
        // 只校验前两字节，后续字节不影响。
        assert!(is_valid_tls_version(&[0x03, 0x03, 0x00, 0x00]));
    }
}
