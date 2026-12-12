//! `finalmask.udp.mkcp-legacy`（官方 `transport/internet/finalmask/mkcp`）。
//!
//! 官方按配置分成三条互斥路径：
//! - `header: ""` + `value: ""` → `original`：`[FNV32a(4)][len(2)][payload]` 再整体做
//!   「字异或」（`x[i] ^= x[i-4]`，长度补到 4 的倍数后再截回）；
//! - `header: ""` + 有 `value` → `aes128gcm`：`sha256(value)[..16]` 当 AES-128-GCM 密钥，
//!   每包 `[nonce(12)][sealed]`；
//! - `header:` 六种之一（`dns`/`dtls`/`srtp`/`utp`/`wechat`/`wireguard`，`strings.ToLower` 后比较）
//!   → `mkcp/header` 的固定头部模板：`dns` 用 `value` 当域名（空则 `www.baidu.com`）拼一个
//!   标准 A 查询，首个 2 字节事务 ID 每包随机；`dtls`/`srtp`/`wechat` 带递增计数器
//!   （`dtls` 的 `length` 还会 `+=17`、超过 100 减 50）；`utp`/`wireguard` 是恒定 4 字节。

use std::{
    fmt, io,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};

use aes_gcm::{
    aead::{Aead as _, AeadCore, KeyInit, OsRng},
    Aes128Gcm,
};
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};

/// 官方 `original` 的固定开销：4 字节校验和 + 2 字节长度。
pub const ORIGINAL_OVERHEAD: usize = 6;
/// 官方 `aes128gcm` 的 nonce 长度。
pub const GCM_NONCE_LEN: usize = 12;
/// 官方 `aes128gcm` 的 tag 长度。
pub const GCM_TAG_LEN: usize = 16;
/// 官方 `aes128gcm` 的 `Size()` 返回 nonce 长度（不是 overhead）。
pub const GCM_SIZE: usize = GCM_NONCE_LEN;

/// 官方 `header` 允许的取值（`strings.ToLower` 后比较）。
pub const HEADER_KINDS: [&str; 6] = ["dns", "dtls", "srtp", "utp", "wechat", "wireguard"];

/// 官方 `header.Config` 的 `ID` 枚举（顺序与 `header.HeaderID` 一致）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderKind {
    Dns,
    Dtls,
    Srtp,
    Utp,
    Wechat,
    Wireguard,
}

impl HeaderKind {
    fn from_name(name: &str) -> Option<Self> {
        Some(match name.to_ascii_lowercase().as_str() {
            "dns" => Self::Dns,
            "dtls" => Self::Dtls,
            "srtp" => Self::Srtp,
            "utp" => Self::Utp,
            "wechat" => Self::Wechat,
            "wireguard" => Self::Wireguard,
            _ => return None,
        })
    }

    /// 官方 `Size()`：`dns` 是模板长度（随域名变化），其余固定。
    pub fn size(&self, dns_len: usize) -> usize {
        match self {
            Self::Dns => dns_len,
            Self::Dtls => 1 + 2 + 2 + 6 + 2,
            Self::Srtp | Self::Utp | Self::Wireguard => 4,
            Self::Wechat => 13,
        }
    }
}

/// 官方 `header` 的可变状态（`dtls` 的 epoch/length/sequence、`srtp` 的 number、
/// `wechat` 的 sn）。Go 侧是单 goroutine 读写，这里用 `Mutex` 串起来。
#[derive(Debug, Default)]
struct HeaderState {
    epoch: u16,
    length: u16,
    sequence: u32,
    srtp_header: u16,
    srtp_number: u16,
    utp_header: u8,
    utp_extension: u8,
    utp_connection_id: u16,
    wechat_sn: u32,
}

/// 一种固定头部掩码：`seal` 时把头部写到包首，`open` 时按固定长度剥掉（不校验内容）。
#[derive(Debug)]
pub struct HeaderMask {
    kind: HeaderKind,
    domain: String,
    /// `dns` 的报文头模板，**运行期**才构造（官方 `header.NewConnClient` 也是运行期才
    /// `NewHeaderDNS`，所以配置期非法域名在官方 `-test` 里是放行的）。
    dns_header: Mutex<Option<Vec<u8>>>,
    state: Mutex<HeaderState>,
}

impl HeaderMask {
    pub fn new(kind: HeaderKind, domain: String) -> Self {
        Self {
            kind,
            domain,
            dns_header: Mutex::new(None),
            state: Mutex::new(HeaderState::default()),
        }
    }

    pub fn kind(&self) -> HeaderKind {
        self.kind
    }

    pub fn domain(&self) -> &str {
        &self.domain
    }

    /// 运行期准备（等价官方 `NewConnClient` 里的 `NewHeaderDNS`）。
    pub fn prepare(&self) -> Result<(), String> {
        if self.kind != HeaderKind::Dns {
            return Ok(());
        }
        let mut slot = self.dns_header.lock().unwrap_or_else(|e| e.into_inner());
        if slot.is_none() {
            *slot = Some(dns_header(&self.domain)?);
        }
        Ok(())
    }

    /// 官方 `Size()`。
    pub fn size(&self) -> usize {
        match self.kind {
            HeaderKind::Dns => self
                .dns_header
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
                .map(|v| v.len())
                .unwrap_or(0),
            other => other.size(0),
        }
    }

    /// 官方 `Serialize(b []byte)`：只写头部占用的前 `Size()` 字节。
    fn serialize(&self, b: &mut [u8]) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        match self.kind {
            HeaderKind::Dns => {
                let guard = self.dns_header.lock().unwrap_or_else(|e| e.into_inner());
                let Some(tpl) = guard.as_ref() else { return };
                b[..tpl.len()].copy_from_slice(tpl);
                drop(guard);
                // 官方 `dice.RollUint16()`：每包换一个事务 ID。
                b[..2].copy_from_slice(&rand::random::<u16>().to_be_bytes());
            }
            HeaderKind::Dtls => {
                b[0] = 23;
                b[1] = 254;
                b[2] = 253;
                b[3] = (st.epoch >> 8) as u8;
                b[4] = st.epoch as u8;
                b[5] = 0;
                b[6] = 0;
                b[7] = (st.sequence >> 24) as u8;
                b[8] = (st.sequence >> 16) as u8;
                b[9] = (st.sequence >> 8) as u8;
                b[10] = st.sequence as u8;
                st.sequence = st.sequence.wrapping_add(1);
                b[11] = (st.length >> 8) as u8;
                b[12] = st.length as u8;
                st.length = st.length.wrapping_add(17);
                if st.length > 100 {
                    st.length -= 50;
                }
            }
            HeaderKind::Srtp => {
                st.srtp_number = st.srtp_number.wrapping_add(1);
                b[..2].copy_from_slice(&st.srtp_header.to_be_bytes());
                b[2..4].copy_from_slice(&st.srtp_number.to_be_bytes());
            }
            HeaderKind::Utp => {
                b[..2].copy_from_slice(&st.utp_connection_id.to_be_bytes());
                b[2] = st.utp_header;
                b[3] = st.utp_extension;
            }
            HeaderKind::Wechat => {
                st.wechat_sn = st.wechat_sn.wrapping_add(1);
                b[0] = 0xa1;
                b[1] = 0x08;
                b[2..6].copy_from_slice(&st.wechat_sn.to_be_bytes());
                b[6] = 0x00;
                b[7] = 0x10;
                b[8] = 0x11;
                b[9] = 0x18;
                b[10] = 0x30;
                b[11] = 0x22;
                b[12] = 0x30;
            }
            HeaderKind::Wireguard => {
                b[0] = 0x04;
                b[1] = 0x00;
                b[2] = 0x00;
                b[3] = 0x00;
            }
        }
    }
}

/// 官方 `header/header_dns.go` 的 `NewHeaderDNS`：标准查询报文头 + A/IN 问题段。
pub fn dns_header(domain: &str) -> Result<Vec<u8>, String> {
    let mut header = Vec::with_capacity(0x100);
    header.extend_from_slice(&0x0000u16.to_be_bytes()); // Transaction ID
    header.extend_from_slice(&0x0100u16.to_be_bytes()); // Flags: Standard query
    header.extend_from_slice(&0x0001u16.to_be_bytes()); // Questions
    header.extend_from_slice(&0x0000u16.to_be_bytes()); // Answer RRs
    header.extend_from_slice(&0x0000u16.to_be_bytes()); // Authority RRs
    header.extend_from_slice(&0x0000u16.to_be_bytes()); // Additional RRs
    let mut buf = vec![0u8; 0x100];
    let off = pack_domain_name(&format!("{domain}."), &mut buf)?;
    header.extend_from_slice(&buf[..off]);
    header.extend_from_slice(&0x0001u16.to_be_bytes()); // Type: A
    header.extend_from_slice(&0x0001u16.to_be_bytes()); // Class: IN
    Ok(header)
}

/// 官方 `packDomainName`（`header/header_dns.go`）：把点分域名写成 DNS 计数标签串。
/// 反斜杠转义（`\.`）按官方实现的做法「删掉反斜杠字节后继续往下扫」。
fn pack_domain_name(s: &str, msg: &mut [u8]) -> Result<usize, String> {
    let mut buf: Vec<u8> = s.as_bytes().to_vec();
    let mut ls = buf.len();
    let mut off = 0usize;
    let mut begin = 0usize;
    let mut i = 0usize;
    while i < ls {
        let c = buf[i];
        match c {
            b'\\' => {
                if off + 1 > msg.len() {
                    return Err("buffer size too small".to_string());
                }
                buf.remove(i);
                ls -= 1;
            }
            b'.' => {
                let label_len = i - begin;
                if label_len >= 1 << 6 {
                    return Err("bad rdata".to_string());
                }
                if off + 1 + label_len > msg.len() {
                    return Err("buffer size too small".to_string());
                }
                msg[off] = label_len as u8;
                msg[off + 1..off + 1 + label_len].copy_from_slice(&buf[begin..i]);
                off += 1 + label_len;
                begin = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    if off < msg.len() {
        msg[off] = 0;
    }
    Ok(off + 1)
}

#[derive(Clone)]
pub enum MkcpLegacy {
    /// `[FNV32a][len][payload]` + 字异或。
    Original,
    /// `sha256(password)[..16]` 派生的 AES-128-GCM。
    Aes128Gcm(Box<Aes128Gcm>),
    /// 六种固定头部之一（`mkcp/header`）。内部计数器可变，故用 `Arc` 共享。
    Header(Arc<HeaderMask>),
}

impl fmt::Debug for MkcpLegacy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Original => f.write_str("Original"),
            Self::Aes128Gcm(_) => f.write_str("Aes128Gcm"),
            Self::Header(h) => write!(f, "Header({:?})", h.kind),
        }
    }
}

impl MkcpLegacy {
    /// 官方 `MkcpLegacy.Build`：`header` 空时按 `value` 选 original / aes128gcm。
    pub fn from_settings(settings: Option<&serde_json::Value>) -> Result<Self, String> {
        let header = settings
            .and_then(|v| v.get("header"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let value = settings
            .and_then(|v| v.get("value"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if header.is_empty() {
            if value.is_empty() {
                return Ok(Self::Original);
            }
            use sha2::{Digest as _, Sha256};
            let digest = Sha256::digest(value.as_bytes());
            let key = Aes128Gcm::new_from_slice(&digest[..16])
                .map_err(|_| "invalid aes key".to_string())?;
            return Ok(Self::Aes128Gcm(Box::new(key)));
        }
        // 官方 `invalid header <原文>`（`errors.New("invalid header ", c.Header)`）。
        let Some(kind) = HeaderKind::from_name(header) else {
            return Err(format!("invalid header {header}"));
        };
        // 官方 `Build` 对 `dns` 只把 `value` 当域名（空则 `www.baidu.com`）塞进 `header.Config`，
        // 真正的报文头在运行期 `NewConnClient` 才拼（非法域名因此 `-test` 放行）。
        let domain = if kind == HeaderKind::Dns && !value.is_empty() {
            value.to_string()
        } else if kind == HeaderKind::Dns {
            "www.baidu.com".to_string()
        } else {
            String::new()
        };
        Ok(Self::Header(Arc::new(HeaderMask::new(kind, domain))))
    }

    /// 发送：拼出线上字节（不含任何预留空间）。
    pub fn seal(&self, plain: &[u8]) -> Vec<u8> {
        match self {
            Self::Original => original_seal(plain),
            Self::Aes128Gcm(key) => {
                let nonce = Aes128Gcm::generate_nonce(&mut OsRng);
                // 官方 `common.Must2` 不会失败；这里失败就退化成空包（上层按 drop 处理）。
                let Ok(sealed) = key.encrypt(&nonce, plain) else {
                    return Vec::new();
                };
                let mut out = nonce.to_vec();
                out.extend_from_slice(&sealed);
                out
            }
            Self::Header(h) => {
                let mut out = vec![0u8; h.size()];
                h.serialize(&mut out);
                out.extend_from_slice(plain);
                out
            }
        }
    }

    /// 接收：返回剥掉头部后的明文；校验失败返回 `None`（与 `headerManagerConn` 的 drop 口径一致）。
    pub fn open(&self, wire: &[u8]) -> Option<Vec<u8>> {
        match self {
            Self::Original => original_open(wire),
            Self::Aes128Gcm(key) => {
                if wire.len() < GCM_NONCE_LEN + GCM_TAG_LEN {
                    return None;
                }
                let (nonce, sealed) = wire.split_at(GCM_NONCE_LEN);
                let nonce = aes_gcm::Nonce::from_slice(nonce);
                key.decrypt(nonce, sealed).ok()
            }
            // 官方 `headerConn.ReadFrom`：只按 `Size()` 剥头，不校验内容。
            Self::Header(h) => {
                let size = h.size();
                if wire.len() <= size {
                    return None;
                }
                Some(wire[size..].to_vec())
            }
        }
    }
}

/// 官方 `xor.go` 的 FNV-1a 32（`hash/fnv` `New32a`）。
fn fnv1a32(data: &[u8]) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    for &b in data {
        h ^= b as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

/// 官方 `xorfwd`：`x[i] ^= x[i-4]`，i 从 4 到 len。
fn xor_fwd(x: &mut [u8]) {
    for i in 4..x.len() {
        x[i] ^= x[i - 4];
    }
}

/// 官方 `xorbkd`：`x[i] ^= x[i-4]`，i 从 len-1 递减到 4。
fn xor_bkd(x: &mut [u8]) {
    if x.len() < 4 {
        return;
    }
    let mut i = x.len() - 1;
    while i >= 4 {
        x[i] ^= x[i - 4];
        i -= 1;
    }
}

pub fn original_seal(plain: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; ORIGINAL_OVERHEAD + plain.len()];
    out[4..6].copy_from_slice(&(plain.len() as u16).to_be_bytes());
    out[6..].copy_from_slice(plain);
    let checksum = fnv1a32(&out[4..]);
    out[..4].copy_from_slice(&checksum.to_be_bytes());
    let total = out.len();
    let xtra = (4 - total % 4) % 4;
    out.resize(total + xtra, 0);
    xor_fwd(&mut out);
    out.truncate(total);
    out
}

pub fn original_open(wire: &[u8]) -> Option<Vec<u8>> {
    if wire.len() < ORIGINAL_OVERHEAD {
        return None;
    }
    let total = wire.len();
    let xtra = (4 - total % 4) % 4;
    let mut buf = wire.to_vec();
    buf.resize(total + xtra, 0);
    xor_bkd(&mut buf);
    buf.truncate(total);
    let checksum = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    if checksum != fnv1a32(&buf[4..]) {
        return None;
    }
    let len = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    if buf.len() - ORIGINAL_OVERHEAD != len {
        return None;
    }
    Some(buf[ORIGINAL_OVERHEAD..].to_vec())
}

/// 官方 `original` / `aes128gcm` 的 `net.PacketConn` 包装。
pub struct MkcpLegacySocket {
    inner: Arc<dyn AsyncUdpSocket>,
    mask: MkcpLegacy,
}

impl fmt::Debug for MkcpLegacySocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MkcpLegacySocket")
            .field("mask", &self.mask)
            .finish()
    }
}

impl MkcpLegacySocket {
    pub fn new(inner: Arc<dyn AsyncUdpSocket>, mask: MkcpLegacy) -> io::Result<Arc<Self>> {
        // 官方 `NewConnClient` 在 Wrap 阶段拼 dns 报文头，非法域名此时才会失败。
        if let MkcpLegacy::Header(h) = &mask {
            h.prepare()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        }
        Ok(Arc::new(Self { inner, mask }))
    }
}

impl AsyncUdpSocket for MkcpLegacySocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        let inner = self.inner.clone().create_io_poller();
        Box::pin(InnerPoller { inner })
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let wire = self.mask.seal(transmit.contents);
        if wire.is_empty() {
            // 空包不可能是合法密文：直接吞掉（官方 `Must2` 路径不会失败）。
            return Ok(());
        }
        let out = Transmit {
            destination: transmit.destination,
            ecn: transmit.ecn,
            contents: &wire,
            segment_size: transmit.segment_size,
            src_ip: None,
        };
        self.inner.try_send(&out)
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        for _ in 0..8 {
            let n = match std::task::ready!(self.inner.poll_recv(cx, bufs, meta)) {
                Ok(n) => n,
                Err(e) => return Poll::Ready(Err(e)),
            };
            let mut kept: Vec<(Vec<u8>, RecvMeta)> = Vec::new();
            for i in 0..n {
                let len = meta[i].len;
                if let Some(plain) = self.mask.open(&bufs[i][..len]) {
                    kept.push((plain, meta[i]))
                }
            }
            if kept.is_empty() {
                continue;
            }
            for (j, (payload, src_meta)) in kept.iter().enumerate() {
                let cap = bufs[j].len();
                let len = payload.len().min(cap);
                bufs[j][..len].copy_from_slice(&payload[..len]);
                meta[j] = *src_meta;
                meta[j].len = len;
                meta[j].stride = len;
            }
            return Poll::Ready(Ok(kept.len()));
        }
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
}

struct InnerPoller {
    inner: Pin<Box<dyn UdpPoller>>,
}

impl fmt::Debug for InnerPoller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MkcpLegacyPoller")
    }
}

impl UdpPoller for InnerPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().inner.as_mut().poll_writable(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn original_round_trip_and_tamper() {
        for len in [0usize, 1, 3, 4, 5, 8, 13, 64] {
            let plain: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(7)).collect();
            let wire = original_seal(&plain);
            assert!(wire.len() >= ORIGINAL_OVERHEAD + len);
            let back = original_open(&wire).expect("round trip");
            assert_eq!(back, plain);
        }
        let cipher = original_seal(b"hello-mkcp");
        // 改一个字节 → FNV 校验失败
        let mut bad = cipher.clone();
        bad[0] ^= 0x01;
        assert!(original_open(&bad).is_none());
        // 长度不足
        assert!(original_open(&cipher[..ORIGINAL_OVERHEAD - 1]).is_none());
    }

    #[test]
    fn aes128gcm_round_trip_and_wrong_key() {
        let a = MkcpLegacy::from_settings(Some(&serde_json::json!({"value":"sekret"}))).unwrap();
        let b = MkcpLegacy::from_settings(Some(&serde_json::json!({"value":"sekret"}))).unwrap();
        let c = MkcpLegacy::from_settings(Some(&serde_json::json!({"value":"other"}))).unwrap();
        let plain = b"hello aes";
        let wire = a.seal(plain);
        assert_eq!(wire.len(), GCM_NONCE_LEN + plain.len() + GCM_TAG_LEN);
        assert_eq!(b.open(&wire).unwrap(), plain);
        assert!(c.open(&wire).is_none());
    }

    #[test]
    fn settings_select_original_aes_and_reject_unknown_header() {
        assert!(matches!(
            MkcpLegacy::from_settings(None).unwrap(),
            MkcpLegacy::Original
        ));
        let v: serde_json::Value = serde_json::json!({"value":"pw"});
        assert!(matches!(
            MkcpLegacy::from_settings(Some(&v)).unwrap(),
            MkcpLegacy::Aes128Gcm(_)
        ));
        assert_eq!(
            MkcpLegacy::from_settings(Some(&serde_json::json!({"header":"bogus"}))).unwrap_err(),
            "invalid header bogus"
        );
        // 合法 header 名称（大小写不敏感）→ 对应固定头部模板。
        for (name, kind) in [
            ("dns", HeaderKind::Dns),
            ("DTLS", HeaderKind::Dtls),
            ("srtp", HeaderKind::Srtp),
            ("utp", HeaderKind::Utp),
            ("wechat", HeaderKind::Wechat),
            ("WireGuard", HeaderKind::Wireguard),
        ] {
            match MkcpLegacy::from_settings(Some(&serde_json::json!({"header": name}))).unwrap() {
                MkcpLegacy::Header(h) => assert_eq!(h.kind(), kind),
                other => panic!("{name} 选中了 {other:?}"),
            }
        }
    }

    #[test]
    fn header_sizes_and_templates() {
        // 官方 `Size()` 与六个模板的固定字节。
        for (name, size) in [
            ("dtls", 13usize),
            ("srtp", 4),
            ("utp", 4),
            ("wechat", 13),
            ("wireguard", 4),
        ] {
            let m = MkcpLegacy::from_settings(Some(&serde_json::json!({"header": name}))).unwrap();
            let MkcpLegacy::Header(h) = &m else {
                panic!("{name}")
            };
            assert_eq!(h.size(), size, "{name}");
        }
        // wireguard / utp 恒定，srtp 的 number 从 1 起，wechat 的 sn 从 1 起。
        let wg =
            MkcpLegacy::from_settings(Some(&serde_json::json!({"header":"wireguard"}))).unwrap();
        assert_eq!(wg.seal(b"x"), [0x04, 0, 0, 0, b'x']);
        let utp = MkcpLegacy::from_settings(Some(&serde_json::json!({"header":"utp"}))).unwrap();
        assert_eq!(utp.seal(b"x"), [0, 0, 0, 0, b'x']);
        let srtp = MkcpLegacy::from_settings(Some(&serde_json::json!({"header":"srtp"}))).unwrap();
        assert_eq!(srtp.seal(b"x"), [0, 0, 0, 1, b'x']);
        assert_eq!(srtp.seal(b"y"), [0, 0, 0, 2, b'y']);
        let wc = MkcpLegacy::from_settings(Some(&serde_json::json!({"header":"wechat"}))).unwrap();
        let wire = wc.seal(b"x");
        assert_eq!(&wire[..2], &[0xa1, 0x08]);
        assert_eq!(&wire[2..6], &[0, 0, 0, 1]);
        assert_eq!(&wire[6..13], &[0x00, 0x10, 0x11, 0x18, 0x30, 0x22, 0x30]);
        assert_eq!(wire[13], b'x');
        // dtls 的 sequence 递增、length 从 0 起 +17，超过 100 后减 50。
        let dtls = MkcpLegacy::from_settings(Some(&serde_json::json!({"header":"dtls"}))).unwrap();
        let a = dtls.seal(b"x");
        assert_eq!(&a[..3], &[23, 254, 253]);
        assert_eq!(&a[3..5], &[0, 0]);
        assert_eq!(&a[5..7], &[0, 0]);
        assert_eq!(&a[7..11], &[0, 0, 0, 0]);
        assert_eq!(&a[11..13], &[0, 0]);
        let b = dtls.seal(b"x");
        assert_eq!(&b[7..11], &[0, 0, 0, 1]);
        assert_eq!(u16::from_be_bytes([b[11], b[12]]), 17);
    }

    #[test]
    fn header_dns_matches_official_layout() {
        // `www.baidu.com` → 15 字节问题段 + 12 字节报文头 + 4 字节类型/类 = 31
        let m = MkcpLegacy::from_settings(Some(&serde_json::json!({"header":"dns"}))).unwrap();
        let MkcpLegacy::Header(h) = &m else {
            panic!("dns")
        };
        h.prepare().expect("dns prepare");
        assert_eq!(h.size(), 31);
        let wire = m.seal(b"x");
        assert_eq!(&wire[2..4], &[0x01, 0x00]);
        assert_eq!(&wire[4..12], &[0, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(&wire[12..16], &[3, b'w', b'w', b'w']);
        assert_eq!(&wire[16..22], &[5, b'b', b'a', b'i', b'd', b'u']);
        assert_eq!(&wire[22..26], &[3, b'c', b'o', b'm']);
        assert_eq!(wire[26], 0);
        assert_eq!(&wire[27..31], &[0, 1, 0, 1]);
        assert_eq!(wire[31], b'x');
        // 事务 ID 每包随机：多包采样不应全部相同。
        let ids: Vec<[u8; 2]> = (0..8)
            .map(|_| {
                let w = m.seal(b"x");
                [w[0], w[1]]
            })
            .collect();
        assert!(ids.windows(2).any(|w| w[0] != w[1]), "事务 ID 应随机变化");
        // 自定义域名与反斜杠转义、空域名默认 www.baidu.com
        let custom =
            MkcpLegacy::from_settings(Some(&serde_json::json!({"header":"dns","value":"a.b"})))
                .unwrap();
        let MkcpLegacy::Header(h2) = &custom else {
            panic!()
        };
        h2.prepare().expect("dns prepare");
        // "a.b." → [1,a][1,b][0] = 5 字节问题段，加 12 字节报文头 + 4 字节类型/类
        assert_eq!(h2.size(), 12 + 5 + 4);
        // 默认域名
        let MkcpLegacy::Header(h3) =
            MkcpLegacy::from_settings(Some(&serde_json::json!({"header":"dns"}))).unwrap()
        else {
            panic!()
        };
        assert_eq!(h3.domain(), "www.baidu.com");
        // 非法域名：`-test` 放行（`from_settings` 成功），运行期 `prepare` 才报官方文案。
        // 单标签超过 63 字节 → 官方 `bad rdata`
        let long = "x".repeat(300);
        let m = MkcpLegacy::from_settings(Some(&serde_json::json!({"header":"dns","value":long})))
            .unwrap();
        let MkcpLegacy::Header(h) = &m else { panic!() };
        assert_eq!(h.prepare().unwrap_err(), "bad rdata");
        // 总长超过 0x100 的缓冲区 → 官方 `buffer size too small`
        let many = "a.".repeat(130) + "b";
        let m = MkcpLegacy::from_settings(Some(&serde_json::json!({"header":"dns","value":many})))
            .unwrap();
        let MkcpLegacy::Header(h) = &m else { panic!() };
        assert_eq!(h.prepare().unwrap_err(), "buffer size too small");
    }

    #[test]
    fn header_round_trip_strips_fixed_size() {
        for name in HEADER_KINDS {
            let m = MkcpLegacy::from_settings(Some(&serde_json::json!({"header": name}))).unwrap();
            if let MkcpLegacy::Header(h) = &m {
                h.prepare().expect("prepare");
            }
            let wire = m.seal(b"payload");
            assert_eq!(m.open(&wire).as_deref(), Some(&b"payload"[..]), "{name}");
            // 短于头部的包直接丢弃（官方 ReadFrom 会得到负长度）
            let short = &wire[..wire.len() - 8];
            assert!(m.open(short).is_none(), "{name}");
        }
    }

    #[test]
    fn fnv1a32_known_vectors() {
        assert_eq!(fnv1a32(b""), 0x811c9dc5);
        assert_eq!(fnv1a32(b"a"), 0xe40c292c);
        assert_eq!(fnv1a32(b"foobar"), 0xbf9cf968);
    }

    #[test]
    fn xor_fwd_spreads_and_bkd_inverts() {
        // 链式扩散：i 从 4 起，x[i] ^= 已更新的 x[i-4]
        let mut v = vec![1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        xor_fwd(&mut v);
        assert_eq!(v, vec![1, 2, 3, 4, 4, 4, 4, 12, 13, 14, 15, 0]);

        // fwd -> bkd 往返恢复（覆盖 0/1/3/4/5/8/13/16 长度）
        for len in [0usize, 1, 3, 4, 5, 8, 13, 16] {
            let original: Vec<u8> = (0..len)
                .map(|i| (i as u8).wrapping_mul(7).wrapping_add(1))
                .collect();
            let mut fwd = original.clone();
            xor_fwd(&mut fwd);
            xor_bkd(&mut fwd);
            assert_eq!(fwd, original, "len={len} 往返失败");
        }

        // 短于 4 字节：两个变换都不 panic、不改内容
        for mut short in [vec![], vec![1u8], vec![1, 2, 3]] {
            let before = short.clone();
            xor_fwd(&mut short);
            xor_bkd(&mut short);
            assert_eq!(short, before);
        }
    }
}
