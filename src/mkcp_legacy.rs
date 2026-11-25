//! `finalmask.udp.mkcp-legacy`（官方 `transport/internet/finalmask/mkcp`）。
//!
//! 官方按配置分成三条互斥路径：
//! - `header: ""` + `value: ""` → `original`：`[FNV32a(4)][len(2)][payload]` 再整体做
//!   「字异或」（`x[i] ^= x[i-4]`，长度补到 4 的倍数后再截回）；
//! - `header: ""` + 有 `value` → `aes128gcm`：`sha256(value)[..16]` 当 AES-128-GCM 密钥，
//!   每包 `[nonce(12)][sealed]`；
//! - `header:` 六种之一（`dns`/`dtls`/`srtp`/`utp`/`wechat`/`wireguard`）→ 固定头部模板，
//!   本批未实现（见 `KNOWN-DIFF` #34），配置期仍按官方文案校验 `header` 名称。

use std::{
    fmt, io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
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

#[derive(Clone)]
pub enum MkcpLegacy {
    /// `[FNV32a][len][payload]` + 字异或。
    Original,
    /// `sha256(password)[..16]` 派生的 AES-128-GCM。
    Aes128Gcm(Box<Aes128Gcm>),
}

impl fmt::Debug for MkcpLegacy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Original => f.write_str("Original"),
            Self::Aes128Gcm(_) => f.write_str("Aes128Gcm"),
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
        if !HEADER_KINDS.contains(&header.to_ascii_lowercase().as_str()) {
            return Err(format!("invalid header {header}"));
        }
        Err(format!(
            "mkcp-legacy header {header} is not implemented (rxray supports original and aes128gcm)"
        ))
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
        f.debug_struct("MkcpLegacySocket").field("mask", &self.mask).finish()
    }
}

impl MkcpLegacySocket {
    pub fn new(inner: Arc<dyn AsyncUdpSocket>, mask: MkcpLegacy) -> io::Result<Arc<Self>> {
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
                match self.mask.open(&bufs[i][..len]) {
                    Some(plain) => kept.push((plain, meta[i])),
                    None => {}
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
        assert!(matches!(MkcpLegacy::from_settings(Some(&v)).unwrap(), MkcpLegacy::Aes128Gcm(_)));
        assert_eq!(
            MkcpLegacy::from_settings(Some(&serde_json::json!({"header":"bogus"}))).unwrap_err(),
            "invalid header bogus"
        );
        // 合法的 header 名称：本批未实现，错误里点名两条已实现的路径。
        let err = MkcpLegacy::from_settings(Some(&serde_json::json!({"header":"DNS"}))).unwrap_err();
        assert!(err.starts_with("mkcp-legacy header DNS is not implemented"), "{err}");
    }
}
