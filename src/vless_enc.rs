//! VLESS Encryption（`mlkem768x25519plus.*`）的公共层：记录头、AEAD、XOR 流与 padding。
//!
//! 协议来自官方 `proxy/vless/encryption/common.go`：每条记录是
//! `[0x17 0x03 0x03 | len(2, 大端) | AEAD(明文) ]`，`len` 含 16 字节 tag，
//! 取值 17..=16640。`AEAD` 的密钥由 `blake3.DeriveKey(ctx, UnitedKey)` 派生，
//! 而 `ctx` 是**这条记录自身的头+密文**（首次握手时是 IV / 公钥 / ticket 等）。
//! 每次 nonce 用到 `[0xff;12]` 就换一个新 AEAD 实例（新 ctx = 当前整条记录）。
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use aes_gcm::aead::{Aead as _, Payload};
use aes_gcm::{Aes256Gcm, KeyInit as _};
use chacha20poly1305::ChaCha20Poly1305;
use rand::Rng as _;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::blake3_kdf;

/// nonce 用尽标记（Go 的 `MaxNonce`）。
pub const MAX_NONCE: [u8; 12] = [0xff; 12];

const CHUNK_MAX: usize = 8192;
const TAG_LEN: usize = 16;

fn invalid_header_err(h: &[u8]) -> String {
    // 官方文案是 `fmt.Sprintf("%v", h[:5])`，即 Go 的字节切片打印格式。
    let mut s = String::from("invalid header: [");
    for (i, b) in h.iter().take(5).enumerate() {
        if i > 0 {
            s.push(' ');
        }
        s.push_str(&b.to_string());
    }
    s.push(']');
    s
}

/// 写记录头（`l` 是「明文长度 + 16」）。
pub fn encode_header(h: &mut [u8], l: usize) {
    h[0] = 23;
    h[1] = 3;
    h[2] = 3;
    h[3] = (l >> 8) as u8;
    h[4] = l as u8;
}

/// 解析记录头，返回 `l`（17..=16640）。
pub fn decode_header(h: &[u8]) -> Result<usize, String> {
    let mut l = ((h[3] as usize) << 8) | (h[4] as usize);
    if h[0] != 23 || h[1] != 3 || h[2] != 3 {
        l = 0;
    }
    // TLS 1.3 最大记录 16384 + 256（RFC 8446 §5.2）
    if !(17..=16640).contains(&l) {
        return Err(invalid_header_err(h));
    }
    Ok(l)
}

fn increase_nonce(n: &mut [u8; 12]) {
    for i in 0..12 {
        let idx = 11 - i;
        n[idx] = n[idx].wrapping_add(1);
        if n[idx] != 0 {
            break;
        }
    }
}

enum Cipher {
    Aes(Aes256Gcm),
    ChaCha(ChaCha20Poly1305),
}

pub struct Aead {
    cipher: Cipher,
    nonce: [u8; 12],
}

/// `blake3.DeriveKey(k, string(ctx), key)` 后建 AES-256-GCM / ChaCha20-Poly1305。
pub fn new_aead(ctx: &[u8], key: &[u8], use_aes: bool) -> Aead {
    let k = blake3_kdf::derive_key_raw(ctx, key);
    let cipher = if use_aes {
        match Aes256Gcm::new_from_slice(&k) {
            Ok(c) => Cipher::Aes(c),
            Err(_) => Cipher::ChaCha(ChaCha20Poly1305::new_from_slice(&k).expect("chacha key")),
        }
    } else {
        Cipher::ChaCha(ChaCha20Poly1305::new_from_slice(&k).expect("chacha key"))
    };
    Aead { cipher, nonce: [0u8; 12] }
}

impl Aead {
    pub fn nonce(&self) -> [u8; 12] {
        self.nonce
    }

    pub fn nonce_is_max(&self) -> bool {
        self.nonce == MAX_NONCE
    }

    pub fn seal(&mut self, plaintext: &[u8], ad: &[u8]) -> Vec<u8> {
        increase_nonce(&mut self.nonce);
        let nonce = aes_gcm::Nonce::from(self.nonce);
        let payload = Payload { msg: plaintext, aad: ad };
        match &self.cipher {
            Cipher::Aes(c) => c.encrypt(&nonce, payload).expect("aes seal"),
            Cipher::ChaCha(c) => c.encrypt(&nonce, payload).expect("chacha seal"),
        }
    }

    pub fn open(&mut self, ciphertext: &[u8], ad: &[u8]) -> io::Result<Vec<u8>> {
        increase_nonce(&mut self.nonce);
        let nonce = aes_gcm::Nonce::from(self.nonce);
        let payload = Payload { msg: ciphertext, aad: ad };
        let out = match &self.cipher {
            Cipher::Aes(c) => c.decrypt(&nonce, payload),
            Cipher::ChaCha(c) => c.decrypt(&nonce, payload),
        };
        out.map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "vless enc: aead open failed"))
    }
}

/// XOR 包装：跳过前 `skip` 字节，其余整段用 CTR 流异或；记录头（5 字节）也异或，
/// 只有 payload 会被计入下一段 skip（即整条记录长度）。
pub struct XorConn<S> {
    inner: S,
    ctr: Ctr,
    peer_ctr: Option<Ctr>,
    out_skip: usize,
    out_header: Vec<u8>,
    in_skip: usize,
    in_header: Vec<u8>,
}

/// Go `cipher.NewCTR`：大端整 128 位计数器，初始值就是 `iv` 本身。
pub struct Ctr {
    cipher: aes::Aes256,
    counter: [u8; 16],
    ks: [u8; 16],
    pos: usize,
}

pub fn new_ctr_stream(key: &[u8], iv: &[u8]) -> Ctr {
    use aes::cipher::{BlockEncrypt, KeyInit};
    let k = blake3_kdf::derive_key_raw(b"VLESS", key);
    let cipher = aes::Aes256::new_from_slice(&k).expect("aes256 key");
    let mut counter = [0u8; 16];
    let n = iv.len().min(16);
    counter[..n].copy_from_slice(&iv[..n]);
    let block = aes::Block::from(counter);
    let mut ks = [0u8; 16];
    let mut out = block;
    cipher.encrypt_block(&mut out);
    ks.copy_from_slice(out.as_slice());
    // 计数器前进一格（第一块就是 iv）
    let mut c = counter;
    for i in (0..16).rev() {
        c[i] = c[i].wrapping_add(1);
        if c[i] != 0 {
            break;
        }
    }
    Ctr { cipher, counter: c, ks, pos: 16 }
}

impl Ctr {
    pub fn apply_keystream(&mut self, buf: &mut [u8]) {
        use aes::cipher::BlockEncrypt as _;
        for b in buf.iter_mut() {
            if self.pos >= 16 {
                let mut block = aes::Block::from(self.counter);
                self.cipher.encrypt_block(&mut block);
                self.ks.copy_from_slice(block.as_slice());
                self.pos = 0;
                for i in (0..16).rev() {
                    self.counter[i] = self.counter[i].wrapping_add(1);
                    if self.counter[i] != 0 {
                        break;
                    }
                }
            }
            *b ^= self.ks[self.pos];
            self.pos += 1;
        }
    }
}

impl<S> XorConn<S> {
    pub fn new(inner: S, ctr: Ctr, peer_ctr: Option<Ctr>, out_skip: usize, in_skip: usize) -> Self {
        Self {
            inner,
            ctr,
            peer_ctr,
            out_skip,
            out_header: Vec::with_capacity(5),
            in_skip,
            in_header: Vec::with_capacity(5),
        }
    }

    fn xor_write(&mut self, buf: &mut [u8]) {
        let mut p = 0usize;
        while p < buf.len() {
            if buf.len() - p <= self.out_skip {
                self.out_skip -= buf.len() - p;
                return;
            }
            p += self.out_skip;
            self.out_skip = 0;
            let need = 5 - self.out_header.len();
            let rest = buf.len() - p;
            if rest < need {
                self.out_header.extend_from_slice(&buf[p..]);
                self.ctr.apply_keystream(&mut buf[p..]);
                return;
            }
            let mut h = Vec::with_capacity(5);
            h.extend_from_slice(&self.out_header);
            h.extend_from_slice(&buf[p..p + need]);
            self.out_skip = decode_header(&h).unwrap_or(0);
            self.out_header.clear();
            self.ctr.apply_keystream(&mut buf[p..p + need]);
            p += need;
        }
    }

    fn xor_read(&mut self, buf: &mut [u8]) {
        let Some(peer) = self.peer_ctr.as_mut() else {
            return;
        };
        let mut p = 0usize;
        while p < buf.len() {
            if buf.len() - p <= self.in_skip {
                self.in_skip -= buf.len() - p;
                return;
            }
            p += self.in_skip;
            self.in_skip = 0;
            let need = 5 - self.in_header.len();
            let rest = buf.len() - p;
            if rest < need {
                peer.apply_keystream(&mut buf[p..]);
                self.in_header.extend_from_slice(&buf[p..]);
                return;
            }
            peer.apply_keystream(&mut buf[p..p + need]);
            let mut h = Vec::with_capacity(5);
            h.extend_from_slice(&self.in_header);
            h.extend_from_slice(&buf[p..p + need]);
            self.in_skip = decode_header(&h).unwrap_or(0);
            self.in_header.clear();
            p += need;
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for XorConn<S> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        let filled = buf.filled().len();
        let res = Pin::new(&mut me.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = res {
            let n = buf.filled().len() - filled;
            if n > 0 {
                let slice = &mut buf.filled_mut()[filled..];
                me.xor_read(slice);
            }
        }
        res
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for XorConn<S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let me = self.get_mut();
        let mut buf = data.to_vec();
        if !buf.is_empty() {
            me.xor_write(&mut buf);
        }
        Pin::new(&mut me.inner).poll_write(cx, &buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// 与 Go 的 `crypto.RandBetween(l, h)` 一致：`[l, h)`。
pub fn rand_between(l: i64, h: i64) -> i64 {
    debug_assert!(h >= l);
    if h == l {
        return l;
    }
    let mut rng = rand::thread_rng();
    l + rng.gen_range(0..(h - l))
}

/// `ParsePadding`：偶段是长度组、奇段是间隙组。
pub fn parse_padding(padding: &str) -> Result<(Vec<[i64; 3]>, Vec<[i64; 3]>), String> {
    let mut lens = Vec::new();
    let mut gaps = Vec::new();
    if padding.is_empty() {
        return Ok((lens, gaps));
    }
    let mut max_len: i64 = 0;
    for (i, s) in padding.split('.').enumerate() {
        let x: Vec<&str> = s.split('-').collect();
        if x.len() < 3 || x[0].is_empty() || x[1].is_empty() || x[2].is_empty() {
            return Err(format!("invalid padding lent/gap parameter: {s}"));
        }
        let y = [
            x[0].parse::<i64>().map_err(|_| format!("invalid padding lent/gap parameter: {s}"))?,
            x[1].parse::<i64>().map_err(|_| format!("invalid padding lent/gap parameter: {s}"))?,
            x[2].parse::<i64>().map_err(|_| format!("invalid padding lent/gap parameter: {s}"))?,
        ];
        if i == 0 && (y[0] < 100 || y[1] < 18 + 17 || y[2] < 18 + 17) {
            return Err("first padding length must not be smaller than 35".to_string());
        }
        if i % 2 == 0 {
            lens.push(y);
            max_len += y[1].max(y[2]);
        } else {
            gaps.push(y);
        }
    }
    if max_len > 18 + 65535 {
        return Err("total padding length must not be larger than 65535".to_string());
    }
    Ok((lens, gaps))
}

/// `CreatPadding`：返回 (总长度, 本组长度, 本组间隙)。
pub fn create_padding(
    padding_lens: &[[i64; 3]],
    padding_gaps: &[[i64; 3]],
) -> (usize, Vec<i64>, Vec<std::time::Duration>) {
    let default_lens = vec![[100, 111, 1111], [50, 0, 3333]];
    let default_gaps = vec![[75, 0, 111]];
    let (lens_cfg, gaps_cfg) = if padding_lens.is_empty() {
        (default_lens, default_gaps)
    } else {
        (padding_lens.to_vec(), padding_gaps.to_vec())
    };
    let mut length = 0i64;
    let mut lens = Vec::new();
    for y in &lens_cfg {
        let mut l = 0i64;
        if y[0] >= rand_between(0, 100) {
            l = rand_between(y[1], y[2]);
        }
        lens.push(l);
        length += l;
    }
    let mut gaps = Vec::new();
    for y in &gaps_cfg {
        let mut g = 0i64;
        if y[0] >= rand_between(0, 100) {
            g = rand_between(y[1], y[2]);
        }
        gaps.push(std::time::Duration::from_millis(g as u64));
    }
    (length as usize, lens, gaps)
}

/// 记录切分的最大明文长度（Go 的 `8192`）。
pub const MAX_PLAINTEXT_PER_RECORD: usize = CHUNK_MAX;
pub const RECORD_TAG_LEN: usize = TAG_LEN;

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt as _;

    #[test]
    fn header_roundtrip_and_bounds() {
        let mut h = [0u8; 5];
        encode_header(&mut h, 17);
        assert_eq!(&h[..3], &[23, 3, 3]);
        assert_eq!(decode_header(&h).unwrap(), 17);
        encode_header(&mut h, 16640);
        assert_eq!(decode_header(&h).unwrap(), 16640);
        encode_header(&mut h, 16641);
        let err = decode_header(&h).unwrap_err();
        assert!(err.starts_with("invalid header: ["), "{err}");
        assert!(err.contains("23 3 3"), "{err}");
        encode_header(&mut h, 16);
        assert!(decode_header(&h).is_err());
        let bad = [1u8, 2, 3, 0, 20];
        assert_eq!(decode_header(&bad).unwrap_err(), "invalid header: [1 2 3 0 20]");
    }

    #[test]
    fn aead_roundtrip_and_nonce_walks() {
        let key = [9u8; 96];
        let mut a = new_aead(b"ctx-a-binary\x00\xff", &key, true);
        let ct = a.seal(b"hello", b"17 03 03 00 15");
        assert_eq!(ct.len(), 5 + 16);
        let mut b = new_aead(b"ctx-a-binary\x00\xff", &key, true);
        assert_eq!(b.open(&ct, b"17 03 03 00 15").unwrap(), b"hello");
        assert_eq!(a.nonce(), [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let _ = a.seal(b"x", b"");
        assert_eq!(a.nonce()[11], 2);
        // 不同 ctx 必须解不开
        let mut c = new_aead(b"ctx-a-binary\x00\xfe", &key, true);
        assert!(c.open(&ct, b"17 03 03 00 15").is_err());
        // ChaCha 分支同样可对称
        let mut d = new_aead(b"ctx", &key, false);
        let ct = d.seal(b"abc", b"");
        let mut e = new_aead(b"ctx", &key, false);
        assert_eq!(e.open(&ct, b"").unwrap(), b"abc");
    }

    #[test]
    fn aead_nonce_saturates_to_max() {
        let mut a = new_aead(b"c", b"k", true);
        a.nonce = [0xff; 12];
        a.nonce[11] = 0xfe;
        let _ = a.seal(b"x", b"");
        assert!(a.nonce_is_max());
    }

    #[test]
    fn padding_matches_go_rules() {
        assert!(parse_padding("").unwrap().0.is_empty());
        let (l, g) = parse_padding("100-111-1111.75-0-111.50-0-3333").unwrap();
        assert_eq!(l.len(), 2);
        assert_eq!(g.len(), 1);
        assert_eq!(l[0], [100, 111, 1111]);
        // 首段太小
        assert_eq!(
            parse_padding("99-111-1111").unwrap_err(),
            "first padding length must not be smaller than 35"
        );
        assert_eq!(
            parse_padding("100-111").unwrap_err(),
            "invalid padding lent/gap parameter: 100-111"
        );
        // 超过 65553
        let big = "100-35-60000.0-0-0.100-35-6000".to_string();
        assert_eq!(
            parse_padding(&big).unwrap_err(),
            "total padding length must not be larger than 65535"
        );
        // 默认组
        let (len, lens, gaps) = create_padding(&[], &[]);
        assert!(lens.len() == 2 && gaps.len() == 1);
        assert!(len <= 1111 + 3333);
    }

    #[tokio::test]
    async fn xor_conn_roundtrips_records() {
        let key = [3u8; 96];
        let iv = [7u8; 16];
        let (a, b) = tokio::io::duplex(4096);
        let mut tx: XorConn<_> = XorConn::new(a, new_ctr_stream(&key, &iv), None, 0, 0);
        let mut rx: XorConn<_> =
            XorConn::new(b, new_ctr_stream(&key, &iv), Some(new_ctr_stream(&key, &iv)), 0, 0);

        // 一条记录：头 5 + 8 字节明文 + 16 tag
        let mut hdr = [0u8; 5];
        encode_header(&mut hdr, 8 + 16);
        let mut all = Vec::new();
        all.extend_from_slice(&hdr);
        all.extend_from_slice(&[7u8; 8]);
        all.extend_from_slice(&[0u8; 16]);
        let want = all.clone();
        let want_len = want.len();

        let handle = tokio::spawn(async move {
            use tokio::io::AsyncReadExt as _;
            let mut got = vec![0u8; want_len];
            rx.read_exact(&mut got).await.unwrap();
            got
        });
        tx.write_all(&all).await.unwrap();
        tx.flush().await.unwrap();
        let got = handle.await.unwrap();
        assert_eq!(got, want, "对端 XOR 后应还原明文记录");
    }

    #[tokio::test]
    async fn xor_conn_skips_outgoing_prefix() {
        use tokio::io::AsyncReadExt as _;
        let key = [3u8; 96];
        let iv = [7u8; 16];
        let (a, b) = tokio::io::duplex(1024);
        // out_skip=16：前 16 字节不加密（对应 0-RTT 的 `PreWrite`）
        let mut tx: XorConn<_> = XorConn::new(a, new_ctr_stream(&key, &iv), None, 16, 0);
        let mut raw = b;
        let handle = tokio::spawn(async move {
            let mut head = [0u8; 16];
            raw.read_exact(&mut head).await.unwrap();
            head
        });
        tx.write_all(&[0xABu8; 16]).await.unwrap();
        let head = handle.await.unwrap();
        assert_eq!(head, [0xAB; 16], "skip 段必须保持原样");
    }
}
