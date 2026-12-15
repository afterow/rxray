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

// 变体尺寸差异只是不同 AEAD/密钥类型的内联缓冲，Box 化会改变热路径上的取用方式，
// 这里保持直译。
#[allow(clippy::large_enum_variant)]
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
    Aead {
        cipher,
        nonce: [0u8; 12],
    }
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
        let payload = Payload {
            msg: plaintext,
            aad: ad,
        };
        match &self.cipher {
            Cipher::Aes(c) => c.encrypt(&nonce, payload).expect("aes seal"),
            Cipher::ChaCha(c) => c.encrypt(&nonce, payload).expect("chacha seal"),
        }
    }

    pub fn seal_with_nonce(&mut self, nonce: [u8; 12], plaintext: &[u8], ad: &[u8]) -> Vec<u8> {
        let n = aes_gcm::Nonce::from(nonce);
        let payload = Payload {
            msg: plaintext,
            aad: ad,
        };
        match &self.cipher {
            Cipher::Aes(c) => c.encrypt(&n, payload).expect("aes seal"),
            Cipher::ChaCha(c) => c.encrypt(&n, payload).expect("chacha seal"),
        }
    }

    pub fn open_with_nonce(
        &mut self,
        nonce: [u8; 12],
        ciphertext: &[u8],
        ad: &[u8],
    ) -> io::Result<Vec<u8>> {
        let n = aes_gcm::Nonce::from(nonce);
        let payload = Payload {
            msg: ciphertext,
            aad: ad,
        };
        let out = match &self.cipher {
            Cipher::Aes(c) => c.decrypt(&n, payload),
            Cipher::ChaCha(c) => c.decrypt(&n, payload),
        };
        out.map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "vless enc: aead open failed"))
    }

    pub fn open(&mut self, ciphertext: &[u8], ad: &[u8]) -> io::Result<Vec<u8>> {
        increase_nonce(&mut self.nonce);
        let nonce = aes_gcm::Nonce::from(self.nonce);
        let payload = Payload {
            msg: ciphertext,
            aad: ad,
        };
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
    use aes::cipher::KeyInit;
    let k = blake3_kdf::derive_key_raw(b"VLESS", key);
    let cipher = aes::Aes256::new_from_slice(&k).expect("aes256 key");
    let mut counter = [0u8; 16];
    let n = iv.len().min(16);
    counter[..n].copy_from_slice(&iv[..n]);
    // Go `cipher.NewCTR(block, iv)`：第一块密钥流就是 E(iv)，计数器随后自增。
    // 因此计数从 iv 本身开始，首次 `apply_keystream` 时才生成 E(iv)。
    Ctr {
        cipher,
        counter,
        ks: [0u8; 16],
        pos: 16,
    }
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
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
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
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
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
            x[0].parse::<i64>()
                .map_err(|_| format!("invalid padding lent/gap parameter: {s}"))?,
            x[1].parse::<i64>()
                .map_err(|_| format!("invalid padding lent/gap parameter: {s}"))?,
            x[2].parse::<i64>()
                .map_err(|_| format!("invalid padding lent/gap parameter: {s}"))?,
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
        assert_eq!(
            decode_header(&bad).unwrap_err(),
            "invalid header: [1 2 3 0 20]"
        );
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
        let mut rx: XorConn<_> = XorConn::new(
            b,
            new_ctr_stream(&key, &iv),
            Some(new_ctr_stream(&key, &iv)),
            0,
            0,
        );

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

    #[test]
    fn tls_record_header_len_and_two_byte_length_codec() {
        // 合法 TLS record 头 23 03 03 + 大端长度。
        assert_eq!(header_len(&[0x17, 0x03, 0x03, 0x00, 0x15]), 21);
        assert_eq!(header_len(&[0x17, 0x03, 0x03, 0xff, 0xff]), 65535);

        // 前 3 字节不符或不足 5 字节：返回 0（XOR 流不跳过）。
        assert_eq!(header_len(&[0x17, 0x03, 0x02, 0x00, 0x15]), 0);
        assert_eq!(header_len(&[0x16, 0x03, 0x03, 0x00, 0x15]), 0);
        assert_eq!(header_len(&[0x17, 0x03, 0x03, 0x00]), 0);
        assert_eq!(header_len(&[]), 0);

        // 两字节大端长度编解码往返与边界。
        for l in [0usize, 1, 21, 255, 256, 16640, 65535] {
            let enc = encode_length(l);
            assert_eq!(enc, [(l >> 8) as u8, l as u8]);
            assert_eq!(decode_length(&enc), l);
        }
        assert_eq!(decode_length(&[0x12, 0x34]), 0x1234);
    }
}

// ---------------------------------------------------------------------------
// 握手：官方 `client.go` / `server.go`
// ---------------------------------------------------------------------------

use ml_kem::kem::Decapsulate as _;
use ml_kem::{EncapsulateDeterministic as _, EncodedSizeUser, KemCore, MlKem768};

type Ek768 = <MlKem768 as KemCore>::EncapsulationKey;
type Dk768 = <MlKem768 as KemCore>::DecapsulationKey;

const MLKEM_CT: usize = 1088;
const MLKEM_PUB: usize = 1184;
const MLKEM_SS: usize = 32;

fn b32(bytes: &[u8]) -> ml_kem::B32 {
    ml_kem::B32::from(<[u8; 32]>::try_from(bytes).expect("32 bytes"))
}

fn mlkem_ek_from_bytes(bytes: &[u8]) -> io::Result<Ek768> {
    if bytes.len() != MLKEM_PUB {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "vless enc: bad mlkem public key",
        ));
    }
    let enc = ml_kem::Encoded::<Ek768>::try_from(bytes).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "vless enc: bad mlkem public key",
        )
    })?;
    Ok(<Ek768 as EncodedSizeUser>::from_bytes(&enc))
}

fn mlkem_ek_bytes(ek: &Ek768) -> Vec<u8> {
    ek.as_bytes().to_vec()
}

/// 服务端 `mlkem.NewDecapsulationKey768(seed)`：seed = d ‖ z。
fn mlkem_dk_from_seed(seed: &[u8]) -> io::Result<Dk768> {
    if seed.len() != 64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "vless enc: bad mlkem seed",
        ));
    }
    let (dk, _ek) = MlKem768::generate_deterministic(&b32(&seed[..32]), &b32(&seed[32..]));
    Ok(dk)
}

// 变体尺寸差异只是不同 AEAD/密钥类型的内联缓冲，Box 化会改变热路径上的取用方式，
// 这里保持直译。
#[allow(clippy::large_enum_variant)]
pub enum ClientKey {
    X25519([u8; 32]),
    MlKem(Ek768),
}

// 变体尺寸差异只是不同 AEAD/密钥类型的内联缓冲，Box 化会改变热路径上的取用方式，
// 这里保持直译。
#[allow(clippy::large_enum_variant)]
pub enum ServerKey {
    X25519([u8; 32]),
    MlKem(Dk768),
}

/// 官方 `ClientInstance`。
pub struct ClientInstance {
    pub keys_raw: Vec<Vec<u8>>,
    pub keys: Vec<ClientKey>,
    pub hash32s: Vec<[u8; 32]>,
    pub relays_len: usize,
    pub xor_mode: u32,
    pub seconds: u32,
    pub padding_lens: Vec<[i64; 3]>,
    pub padding_gaps: Vec<[i64; 3]>,
    pub expire: Option<std::time::Instant>,
    pub pfs_key: Vec<u8>,
    pub ticket: Vec<u8>,
}

/// 加密连接写半边：从 [`CommonConn::into_halves`] 拿到。
pub struct EncWriter<W> {
    io: W,
    use_aes: bool,
    united_key: Vec<u8>,
    aead: Option<Aead>,
    pre_write: Vec<u8>,
    xor: Option<XorOut>,
}

impl<W: AsyncWrite + Unpin> EncWriter<W> {
    /// 写一段明文：按记录上限切条，每条 `header + AEAD(明文)`。
    pub async fn write_plain(&mut self, data: &[u8]) -> io::Result<usize> {
        use tokio::io::AsyncWriteExt as _;
        if data.is_empty() {
            return Ok(0);
        }
        if !self.pre_write.is_empty() {
            let mut pw = std::mem::take(&mut self.pre_write);
            if let Some(x) = self.xor.as_mut() {
                x.apply(&mut pw);
            }
            self.io.write_all(&pw).await?;
        }
        let mut n = 0usize;
        while n < data.len() {
            let take = (data.len() - n).min(MAX_PLAINTEXT_PER_RECORD);
            let chunk = &data[n..n + take];
            let mut header = [0u8; 5];
            encode_header(&mut header, take + RECORD_TAG_LEN);
            let max = self
                .aead
                .as_ref()
                .map(|a| a.nonce_is_max())
                .unwrap_or(false);
            let ct = self.aead.as_mut().expect("aead").seal(chunk, &header);
            let mut rec = Vec::with_capacity(5 + ct.len());
            rec.extend_from_slice(&header);
            rec.extend_from_slice(&ct);
            if let Some(x) = self.xor.as_mut() {
                x.apply(&mut rec);
            }
            if max {
                self.aead = Some(new_aead(&rec, &self.united_key, self.use_aes));
            }
            self.io.write_all(&rec).await?;
            n += take;
        }
        Ok(n)
    }

    pub async fn flush(&mut self) -> io::Result<()> {
        use tokio::io::AsyncWriteExt as _;
        self.io.flush().await
    }
}

/// 加密连接读半边。
pub struct EncReader<R> {
    io: R,
    use_aes: bool,
    united_key: Vec<u8>,
    peer_aead: Option<Aead>,
    peer_padding: Option<Vec<u8>>,
    need_peer_random: bool,
    rnd: [u8; 16],
    rnd_len: usize,
    buf: Vec<u8>,
    pos: usize,
    xor: Option<XorIn>,
}

impl<R: AsyncRead + Unpin> EncReader<R> {
    /// 读定长原始字节，并按需就地解 XOR。
    async fn read_raw(&mut self, buf: &mut [u8]) -> io::Result<()> {
        use tokio::io::AsyncReadExt as _;
        self.io.read_exact(buf).await?;
        if let Some(x) = self.xor.as_mut() {
            x.apply(buf);
        }
        Ok(())
    }

    /// 读一段明文（至少 1 字节；0 表示对端 EOF）。
    pub async fn read_plain(&mut self, out: &mut [u8]) -> io::Result<usize> {
        use tokio::io::AsyncReadExt as _;
        if out.is_empty() {
            return Ok(0);
        }
        if self.pos < self.buf.len() {
            let take = (self.buf.len() - self.pos).min(out.len());
            out[..take].copy_from_slice(&self.buf[self.pos..self.pos + take]);
            self.pos += take;
            if self.pos >= self.buf.len() {
                self.buf.clear();
                self.pos = 0;
            }
            return Ok(take);
        }
        if self.need_peer_random {
            while self.rnd_len < 16 {
                let n = self.io.read(&mut self.rnd[self.rnd_len..]).await?;
                if n == 0 {
                    return Ok(0);
                }
                if let Some(x) = self.xor.as_mut() {
                    x.apply(&mut self.rnd[self.rnd_len..self.rnd_len + n]);
                }
                self.rnd_len += n;
            }
            self.peer_aead = Some(new_aead(&self.rnd, &self.united_key, self.use_aes));
            self.need_peer_random = false;
        }
        if let Some(pad) = self.peer_padding.take() {
            let mut got = vec![0u8; pad.len()];
            self.read_raw(&mut got).await?;
            self.peer_aead
                .as_mut()
                .expect("peer aead")
                .open(&got, &[])?;
        }
        let mut header = [0u8; 5];
        self.read_raw(&mut header).await?;
        let l = match decode_header(&header) {
            Ok(l) => l,
            Err(e) => {
                if e.starts_with("invalid header: ") {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "new handshake needed",
                    ));
                }
                return Err(io::Error::new(io::ErrorKind::InvalidData, e));
            }
        };
        let mut ct = vec![0u8; l];
        self.read_raw(&mut ct).await?;
        let max = self
            .peer_aead
            .as_ref()
            .map(|a| a.nonce_is_max())
            .unwrap_or(false);
        let mut new_peer = None;
        if max {
            let mut ctx = Vec::with_capacity(5 + l);
            ctx.extend_from_slice(&header);
            ctx.extend_from_slice(&ct);
            new_peer = Some(new_aead(&ctx, &self.united_key, self.use_aes));
        }
        let plain = self
            .peer_aead
            .as_mut()
            .expect("peer aead")
            .open(&ct, &header)?;
        if let Some(a) = new_peer {
            self.peer_aead = Some(a);
        }
        self.buf = plain;
        self.pos = 0;
        let take = self.buf.len().min(out.len());
        out[..take].copy_from_slice(&self.buf[..take]);
        self.pos = take;
        if self.pos >= self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        }
        Ok(take)
    }
}

impl ClientInstance {
    /// `Init`：`keys_raw` 每项 32 字节（X25519 公钥）或 1184 字节（ML-KEM 公钥）。
    pub fn init(
        keys_raw: Vec<Vec<u8>>,
        xor_mode: u32,
        seconds: u32,
        padding: &str,
    ) -> io::Result<Self> {
        if keys_raw.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "vless enc: empty keys",
            ));
        }
        let mut keys = Vec::with_capacity(keys_raw.len());
        let mut hash32s = Vec::with_capacity(keys_raw.len());
        let mut relays_len = 0usize;
        for k in &keys_raw {
            if k.len() == 32 {
                let mut a = [0u8; 32];
                a.copy_from_slice(k);
                keys.push(ClientKey::X25519(a));
                relays_len += 32 + 32;
            } else if k.len() == MLKEM_PUB {
                keys.push(ClientKey::MlKem(mlkem_ek_from_bytes(k)?));
                relays_len += MLKEM_CT + 32;
            } else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "vless enc: bad key length",
                ));
            }
            hash32s.push(*blake3::hash(k).as_bytes());
        }
        relays_len -= 32;
        let (padding_lens, padding_gaps) =
            parse_padding(padding).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        Ok(Self {
            keys_raw: keys_raw.clone(),
            keys,
            hash32s,
            relays_len,
            xor_mode,
            seconds,
            padding_lens,
            padding_gaps,
            expire: None,
            pfs_key: Vec::new(),
            ticket: Vec::new(),
        })
    }
}

/// 官方 `ServerInstance`。
pub struct ServerInstance {
    pub keys: Vec<ServerKey>,
    pub keys_bytes: Vec<Vec<u8>>,
    pub hash32s: Vec<[u8; 32]>,
    pub relays_len: usize,
    pub xor_mode: u32,
    pub seconds_from: i64,
    pub seconds_to: i64,
    pub padding_lens: Vec<[i64; 3]>,
    pub padding_gaps: Vec<[i64; 3]>,
    /// 0-RTT 票据 → PFS 密钥（官方 `Sessions`）。
    pub sessions: std::collections::HashMap<[u8; 16], Vec<u8>>,
}

impl ServerInstance {
    /// `Init`：`keys_raw` 每项 32 字节（X25519 私钥）或 64 字节（ML-KEM 种子）。
    pub fn new(
        keys_raw: Vec<Vec<u8>>,
        xor_mode: u32,
        seconds_from: i64,
        seconds_to: i64,
        padding: &str,
    ) -> io::Result<Self> {
        Self::init(keys_raw, xor_mode, seconds_from, seconds_to, padding)
    }

    pub fn init(
        keys_raw: Vec<Vec<u8>>,
        xor_mode: u32,
        seconds_from: i64,
        seconds_to: i64,
        padding: &str,
    ) -> io::Result<Self> {
        if keys_raw.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "vless enc: empty keys",
            ));
        }
        let mut keys = Vec::with_capacity(keys_raw.len());
        let mut keys_bytes = Vec::with_capacity(keys_raw.len());
        let mut hash32s = Vec::with_capacity(keys_raw.len());
        let mut relays_len = 0usize;
        for k in &keys_raw {
            if k.len() == 32 {
                let mut a = [0u8; 32];
                a.copy_from_slice(k);

                let sk = x25519_dalek::StaticSecret::from(a);
                let pk = x25519_dalek::PublicKey::from(&sk);
                keys_bytes.push(pk.as_bytes().to_vec());
                keys.push(ServerKey::X25519(a));
                relays_len += 32 + 32;
            } else if k.len() == 64 {
                let dk = mlkem_dk_from_seed(k)?;
                keys_bytes.push(mlkem_ek_bytes(dk.encapsulation_key()));
                keys.push(ServerKey::MlKem(dk));
                relays_len += MLKEM_CT + 32;
            } else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "vless enc: bad key length",
                ));
            }
            hash32s.push(*blake3::hash(keys_bytes.last().unwrap()).as_bytes());
        }
        relays_len -= 32;
        let (padding_lens, padding_gaps) =
            parse_padding(padding).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        Ok(Self {
            keys,
            keys_bytes,
            hash32s,
            relays_len,
            xor_mode,
            seconds_from,
            seconds_to,
            padding_lens,
            padding_gaps,
            sessions: std::collections::HashMap::new(),
        })
    }
}

/// Go `DecodeHeader` 里决定跳过量用的 l：前 3 字节不是 `23 3 3` 就视为 0。
fn header_len(h: &[u8]) -> usize {
    if h.len() < 5 || h[0] != 23 || h[1] != 3 || h[2] != 3 {
        return 0;
    }
    ((h[3] as usize) << 8) | (h[4] as usize)
}

fn encode_length(l: usize) -> [u8; 2] {
    [(l >> 8) as u8, l as u8]
}

fn decode_length(b: &[u8]) -> usize {
    ((b[0] as usize) << 8) | (b[1] as usize)
}

/// 握手产物：一条带加密的流。读写都按 5 字节记录头分帧。
/// Go `XorConn` 的纯流状态：跳过 `skip` 字节不加密，其余按记录头推算跳过量后整段 XOR。
pub struct XorState {
    out_ctr: Ctr,
    in_ctr: Option<Ctr>,
    out_skip: usize,
    in_skip: usize,
    out_hdr: Vec<u8>,
    in_hdr: Vec<u8>,
}

impl XorState {
    pub fn new(out_ctr: Ctr, in_ctr: Option<Ctr>, out_skip: usize, in_skip: usize) -> Self {
        Self {
            out_ctr,
            in_ctr,
            out_skip,
            in_skip,
            out_hdr: Vec::with_capacity(5),
            in_hdr: Vec::with_capacity(5),
        }
    }

    fn out_xor(&mut self, b: &mut [u8]) {
        let mut off = 0usize;
        loop {
            let remain = b.len() - off;
            if remain == 0 {
                break;
            }
            if remain <= self.out_skip {
                self.out_skip -= remain;
                break;
            }
            off += self.out_skip;
            self.out_skip = 0;
            let need = 5 - self.out_hdr.len();
            let remain = b.len() - off;
            if remain < need {
                self.out_hdr.extend_from_slice(&b[off..]);
                self.out_ctr.apply_keystream(&mut b[off..]);
                break;
            }
            let mut hdr = self.out_hdr.clone();
            hdr.extend_from_slice(&b[off..off + need]);
            self.out_skip = header_len(&hdr);
            self.out_hdr.clear();
            self.out_ctr.apply_keystream(&mut b[off..off + need]);
            off += need;
        }
    }

    fn in_xor(&mut self, b: &mut [u8]) {
        let Some(ctr) = self.in_ctr.as_mut() else {
            return;
        };
        let mut off = 0usize;
        loop {
            let remain = b.len() - off;
            if remain == 0 {
                break;
            }
            if remain <= self.in_skip {
                self.in_skip -= remain;
                break;
            }
            off += self.in_skip;
            self.in_skip = 0;
            let need = 5 - self.in_hdr.len();
            let remain = b.len() - off;
            if remain < need {
                ctr.apply_keystream(&mut b[off..]);
                self.in_hdr.extend_from_slice(&b[off..]);
                break;
            }
            ctr.apply_keystream(&mut b[off..off + need]);
            let mut hdr = self.in_hdr.clone();
            hdr.extend_from_slice(&b[off..off + need]);
            self.in_skip = header_len(&hdr);
            self.in_hdr.clear();
            off += need;
        }
    }
}

/// `xorMode=random` 的写方向状态。
///
/// 拆出来是为了让读写两半可以各自推进：`XorState` 的 in/out 计数器本来就独立
/// （Go 的 `XorConn` 也是两个方向各一套），只是原先存在同一个结构里，
/// 导致 pump 只能单任务半双工地搬运。
pub struct XorOut {
    ctr: Ctr,
    skip: usize,
    hdr: Vec<u8>,
}

impl XorOut {
    fn apply(&mut self, b: &mut [u8]) {
        let mut off = 0usize;
        loop {
            let remain = b.len() - off;
            if remain == 0 {
                break;
            }
            if remain <= self.skip {
                self.skip -= remain;
                break;
            }
            off += self.skip;
            self.skip = 0;
            let need = 5 - self.hdr.len();
            let remain = b.len() - off;
            if remain < need {
                self.hdr.extend_from_slice(&b[off..]);
                self.ctr.apply_keystream(&mut b[off..]);
                break;
            }
            let mut hdr = self.hdr.clone();
            hdr.extend_from_slice(&b[off..off + need]);
            self.skip = header_len(&hdr);
            self.hdr.clear();
            self.ctr.apply_keystream(&mut b[off..off + need]);
            off += need;
        }
    }
}

/// `xorMode=random` 的读方向状态。
pub struct XorIn {
    ctr: Ctr,
    skip: usize,
    hdr: Vec<u8>,
}

impl XorIn {
    fn apply(&mut self, b: &mut [u8]) {
        let mut off = 0usize;
        loop {
            let remain = b.len() - off;
            if remain == 0 {
                break;
            }
            if remain <= self.skip {
                self.skip -= remain;
                break;
            }
            off += self.skip;
            self.skip = 0;
            let need = 5 - self.hdr.len();
            let remain = b.len() - off;
            if remain < need {
                self.ctr.apply_keystream(&mut b[off..]);
                self.hdr.extend_from_slice(&b[off..]);
                break;
            }
            self.ctr.apply_keystream(&mut b[off..off + need]);
            let mut hdr = self.hdr.clone();
            hdr.extend_from_slice(&b[off..off + need]);
            self.skip = header_len(&hdr);
            self.hdr.clear();
            off += need;
        }
    }
}

impl XorState {
    fn into_halves(self) -> (XorOut, Option<XorIn>) {
        (
            XorOut {
                ctr: self.out_ctr,
                skip: self.out_skip,
                hdr: self.out_hdr,
            },
            self.in_ctr.map(|ctr| XorIn {
                ctr,
                skip: self.in_skip,
                hdr: self.in_hdr,
            }),
        )
    }
}

pub struct CommonConn<S> {
    io: S,
    pub use_aes: bool,
    pub united_key: Vec<u8>,
    aead: Option<Aead>,
    peer_aead: Option<Aead>,
    peer_padding: Option<Vec<u8>>,
    pre_write: Vec<u8>,
    /// 0-RTT 客户端：首次读先收 16 字节 serverRandom 才能建 `PeerAEAD`。
    need_peer_random: bool,
    rnd: [u8; 16],
    rnd_len: usize,
    buf: Vec<u8>,
    pos: usize,
    /// `xorMode=random(2)`：整条记录流再套一层 XOR（Go `XorConn`）。
    xor: Option<XorState>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> CommonConn<S> {
    fn new(io: S, use_aes: bool) -> Self {
        Self {
            io,
            use_aes,
            united_key: Vec::new(),
            aead: None,
            peer_aead: None,
            peer_padding: None,
            pre_write: Vec::new(),
            need_peer_random: false,
            rnd: [0u8; 16],
            rnd_len: 0,
            buf: Vec::new(),
            pos: 0,
            xor: None,
        }
    }

    /// 写一段明文：按 8192 切条，每条 `header + AEAD(明文)`。
    pub async fn write_plain(&mut self, data: &[u8]) -> io::Result<usize> {
        use tokio::io::AsyncWriteExt as _;
        if data.is_empty() {
            return Ok(0);
        }
        if !self.pre_write.is_empty() {
            let mut pw = std::mem::take(&mut self.pre_write);
            if let Some(x) = self.xor.as_mut() {
                x.out_xor(&mut pw);
            }
            self.io.write_all(&pw).await?;
        }
        let mut n = 0usize;
        while n < data.len() {
            let take = (data.len() - n).min(MAX_PLAINTEXT_PER_RECORD);
            let chunk = &data[n..n + take];
            let mut header = [0u8; 5];
            encode_header(&mut header, take + RECORD_TAG_LEN);
            let max = self
                .aead
                .as_ref()
                .map(|a| a.nonce_is_max())
                .unwrap_or(false);
            let ct = self.aead.as_mut().expect("aead").seal(chunk, &header);
            let mut rec = Vec::with_capacity(5 + ct.len());
            rec.extend_from_slice(&header);
            rec.extend_from_slice(&ct);
            if let Some(x) = self.xor.as_mut() {
                x.out_xor(&mut rec);
            }
            if max {
                self.aead = Some(new_aead(&rec, &self.united_key, self.use_aes));
            }
            self.io.write_all(&rec).await?;
            n += take;
        }
        Ok(n)
    }

    /// 读原始字节并（若启用了 `xorMode=random`）就地解 XOR。
    async fn read_raw(&mut self, buf: &mut [u8]) -> io::Result<()> {
        use tokio::io::AsyncReadExt as _;
        self.io.read_exact(buf).await?;
        if let Some(x) = self.xor.as_mut() {
            x.in_xor(buf);
        }
        Ok(())
    }

    /// 读一段明文（至少 1 字节）。
    pub async fn read_plain(&mut self, out: &mut [u8]) -> io::Result<usize> {
        use tokio::io::AsyncReadExt as _;
        if out.is_empty() {
            return Ok(0);
        }
        if self.pos < self.buf.len() {
            let take = (self.buf.len() - self.pos).min(out.len());
            out[..take].copy_from_slice(&self.buf[self.pos..self.pos + take]);
            self.pos += take;
            if self.pos >= self.buf.len() {
                self.buf.clear();
                self.pos = 0;
            }
            return Ok(take);
        }
        if self.need_peer_random {
            while self.rnd_len < 16 {
                let n = self.io.read(&mut self.rnd[self.rnd_len..]).await?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "vless enc: eof",
                    ));
                }
                if let Some(x) = self.xor.as_mut() {
                    x.in_xor(&mut self.rnd[self.rnd_len..self.rnd_len + n]);
                }
                self.rnd_len += n;
            }
            self.peer_aead = Some(new_aead(&self.rnd, &self.united_key, self.use_aes));
            self.need_peer_random = false;
        }
        if let Some(pad) = self.peer_padding.take() {
            let mut got = vec![0u8; pad.len()];
            self.read_raw(&mut got).await?;
            self.peer_aead
                .as_mut()
                .expect("peer aead")
                .open(&got, &[])?;
        }
        let mut header = [0u8; 5];
        self.read_raw(&mut header).await?;
        let l = match decode_header(&header) {
            Ok(l) => l,
            Err(e) => {
                if e.starts_with("invalid header: ") {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "new handshake needed",
                    ));
                }
                return Err(io::Error::new(io::ErrorKind::InvalidData, e));
            }
        };
        let mut ct = vec![0u8; l];
        self.read_raw(&mut ct).await?;
        let max = self
            .peer_aead
            .as_ref()
            .map(|a| a.nonce_is_max())
            .unwrap_or(false);
        let mut new_peer = None;
        if max {
            let mut ctx = Vec::with_capacity(5 + l);
            ctx.extend_from_slice(&header);
            ctx.extend_from_slice(&ct);
            new_peer = Some(new_aead(&ctx, &self.united_key, self.use_aes));
        }
        let plain = self
            .peer_aead
            .as_mut()
            .expect("peer aead")
            .open(&ct, &header)?;
        if let Some(a) = new_peer {
            self.peer_aead = Some(a);
        }
        self.buf = plain;
        self.pos = 0;
        let take = self.buf.len().min(out.len());
        out[..take].copy_from_slice(&self.buf[..take]);
        self.pos = take;
        if self.pos >= self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        }
        Ok(take)
    }

    /// 拆成读、写两半。
    ///
    /// 官方 Go 版的读写跑在不同 goroutine 里；rxray 早先把两个方向塞进一个
    /// `select!` 循环，但分支体内 `write_plain` / `write_all` 的 await 一旦挂起，
    /// 整个循环就不再 poll 另一个方向——双向同时有大流量时会互相卡死
    /// （32KB 回环在 CI 的小 socket 缓冲下必现）。拆成两半后可真正并发推进。
    pub fn into_halves(
        self,
    ) -> (
        EncReader<tokio::io::ReadHalf<S>>,
        EncWriter<tokio::io::WriteHalf<S>>,
    )
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let CommonConn {
            io,
            use_aes,
            united_key,
            aead,
            peer_aead,
            peer_padding,
            pre_write,
            need_peer_random,
            rnd,
            rnd_len,
            buf,
            pos,
            xor,
        } = self;
        let (rd, wr) = tokio::io::split(io);
        let (xor_out, xor_in) = match xor {
            Some(x) => {
                let (o, i) = x.into_halves();
                (Some(o), i)
            }
            None => (None, None),
        };
        (
            EncReader {
                io: rd,
                use_aes,
                united_key: united_key.clone(),
                peer_aead,
                peer_padding,
                need_peer_random,
                rnd,
                rnd_len,
                buf,
                pos,
                xor: xor_in,
            },
            EncWriter {
                io: wr,
                use_aes,
                united_key,
                aead,
                pre_write,
                xor: xor_out,
            },
        )
    }
}

impl ClientInstance {
    /// 官方 `ClientInstance.Handshake`。`use_aes` 对应 `HasAESGCMHardwareSupport`。
    pub async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(
        &mut self,
        conn: S,
        use_aes: bool,
    ) -> io::Result<CommonConn<S>> {
        use rand::Rng as _;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use x25519_dalek::{PublicKey as XPub, StaticSecret as XSecret};

        let iv_and_relays = 16 + self.relays_len;
        let pfs_len = 18 + MLKEM_PUB + 32 + 16; // 1250
        let (pad_l, padding_lens, padding_gaps) =
            create_padding(&self.padding_lens, &self.padding_gaps);
        let padding_len = 18 + pad_l + if 18 + pad_l >= 35 { 16 } else { 0 };
        let mut hello = vec![0u8; iv_and_relays + pfs_len + padding_len];
        let mut iv = [0u8; 16];
        rand::thread_rng().fill(&mut iv);
        hello[..16].copy_from_slice(&iv);

        let mut nfs_key: Vec<u8> = Vec::new();
        let mut last_ctr: Option<Ctr> = None;
        let mut relays_off = 16usize;
        for j in 0..self.keys.len() {
            let index = match &self.keys[j] {
                ClientKey::X25519(_) => 32usize,
                ClientKey::MlKem(_) => MLKEM_CT,
            };
            match &self.keys[j] {
                ClientKey::X25519(pk) => {
                    let rng = rand::rngs::OsRng;
                    let eph = XSecret::random_from_rng(rng);
                    let pub_bytes = XPub::from(&eph).to_bytes();
                    hello[relays_off..relays_off + 32].copy_from_slice(&pub_bytes);
                    nfs_key = eph.diffie_hellman(&XPub::from(*pk)).to_bytes().to_vec();
                }
                ClientKey::MlKem(ek) => {
                    let mut m = [0u8; 32];
                    rand::thread_rng().fill(&mut m);
                    let (ct, ss) = ek.encapsulate_deterministic(&b32(&m)).map_err(|e| {
                        io::Error::new(io::ErrorKind::InvalidInput, format!("vless enc: {e:?}"))
                    })?;
                    hello[relays_off..relays_off + MLKEM_CT].copy_from_slice(ct.as_slice());
                    nfs_key = ss.as_slice().to_vec();
                }
            }
            if self.xor_mode > 0 {
                let mut ctr = new_ctr_stream(&self.keys_raw[j], &iv);
                ctr.apply_keystream(&mut hello[relays_off..relays_off + index]);
            }
            if let Some(ctr) = last_ctr.as_mut() {
                ctr.apply_keystream(&mut hello[relays_off..relays_off + 32]);
            }
            if j == self.keys.len() - 1 {
                break;
            }
            let mut ctr = new_ctr_stream(&nfs_key, &iv);
            hello[relays_off + index..relays_off + index + 32]
                .copy_from_slice(&self.hash32s[j + 1]);
            ctr.apply_keystream(&mut hello[relays_off + index..relays_off + index + 32]);
            last_ctr = Some(ctr);
            relays_off += index + 32;
        }

        let mut nfs_aead = new_aead(&iv, &nfs_key, use_aes);

        // 0-RTT：复用上一次的 PFS 密钥与票据。
        if self.seconds > 0 && self.ticket.len() == 16 && self.xor_mode != 2 {
            if let Some(exp) = self.expire {
                if std::time::Instant::now() < exp {
                    let mut c = CommonConn::new(conn, use_aes);
                    c.united_key = {
                        let mut u = self.pfs_key.clone();
                        u.extend_from_slice(&nfs_key);
                        u
                    };
                    let mut len18 = [0u8; 18];
                    let ct = nfs_aead_seal_default(&mut nfs_aead, &encode_length(32));
                    len18.copy_from_slice(&ct);
                    hello[iv_and_relays..iv_and_relays + 18].copy_from_slice(&len18);
                    let ticket_ct = nfs_aead_seal_default(&mut nfs_aead, &self.ticket);
                    hello[iv_and_relays + 18..iv_and_relays + 18 + 32].copy_from_slice(&ticket_ct);
                    c.pre_write = hello[..iv_and_relays + 18 + 32].to_vec();
                    c.aead = Some(new_aead(
                        &hello[iv_and_relays + 18..iv_and_relays + 18 + 32],
                        &c.united_key,
                        use_aes,
                    ));
                    c.need_peer_random = true;
                    return Ok(c);
                }
            }
        }

        // 1-RTT：本端 PFS 公钥（ML-KEM 封装公钥 ‖ X25519 公钥）。
        let mut mlkem_seed = [0u8; 64];
        rand::thread_rng().fill(&mut mlkem_seed);
        let (mlkem_dk, mlkem_ek) =
            MlKem768::generate_deterministic(&b32(&mlkem_seed[..32]), &b32(&mlkem_seed[32..]));
        let rng = rand::rngs::OsRng;
        // 服务端强校验：末字节最高位必须为 0，否则对整个公钥的一个 bit 的改动都无法被发现。
        let x_sk = loop {
            let candidate = XSecret::random_from_rng(rng);
            if XPub::from(&candidate).to_bytes()[31] < 128 {
                break candidate;
            }
        };
        let mut pfs_pub = mlkem_ek_bytes(&mlkem_ek);
        pfs_pub.extend_from_slice(&XPub::from(&x_sk).to_bytes());

        let pfs_off = iv_and_relays;
        let len_ct = nfs_aead_seal_default(&mut nfs_aead, &encode_length(pfs_len - 18));
        hello[pfs_off..pfs_off + 18].copy_from_slice(&len_ct);
        let pub_ct = nfs_aead_seal_default(&mut nfs_aead, &pfs_pub);
        hello[pfs_off + 18..pfs_off + 18 + pub_ct.len()].copy_from_slice(&pub_ct);

        let pad_off = pfs_off + pfs_len;
        let pad_ct_len = if padding_len >= 35 {
            padding_len - 18
        } else {
            0
        };
        let pad_len_ct = nfs_aead_seal_default(&mut nfs_aead, &encode_length(pad_ct_len));
        hello[pad_off..pad_off + 18].copy_from_slice(&pad_len_ct);
        if padding_len >= 35 {
            let mut buf = vec![0u8; padding_len - 34];
            rand::thread_rng().fill(&mut buf[..]);
            let pad_ct = nfs_aead_seal_default(&mut nfs_aead, &buf);
            hello[pad_off + 18..pad_off + 18 + pad_ct.len()].copy_from_slice(&pad_ct);
        }

        let mut io = conn;
        let mut frags = padding_lens.clone();
        frags[0] += (iv_and_relays + pfs_len) as i64;
        let mut sent = 0usize;
        for (i, l) in frags.iter().enumerate() {
            if *l > 0 {
                let l = (*l as usize).min(hello.len() - sent);
                io.write_all(&hello[sent..sent + l]).await?;
                sent += l;
            }
            if let Some(g) = padding_gaps.get(i) {
                if !g.is_zero() {
                    tokio::time::sleep(*g).await;
                }
            }
        }
        if sent < hello.len() {
            io.write_all(&hello[sent..]).await?;
        }

        // 服务端 PFS 公钥（用 MaxNonce 解）。
        let mut enc_pfs = vec![0u8; MLKEM_CT + 32 + 16];
        io.read_exact(&mut enc_pfs).await?;
        let peer_pfs = nfs_aead.open_with_nonce(MAX_NONCE, &enc_pfs, &[])?;
        if peer_pfs.len() != MLKEM_CT + 32 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "vless enc: bad server pfs key",
            ));
        }
        let mlkem_ct =
            ml_kem::Ciphertext::<MlKem768>::try_from(&peer_pfs[..MLKEM_CT]).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "vless enc: bad mlkem ciphertext",
                )
            })?;
        let mlkem_ss = mlkem_dk
            .decapsulate(&mlkem_ct)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "vless enc: decapsulate"))?;
        let peer_x = XPub::from(<[u8; 32]>::try_from(&peer_pfs[MLKEM_CT..MLKEM_CT + 32]).unwrap());
        let x_ss = x_sk.diffie_hellman(&peer_x);
        let mut pfs_key = mlkem_ss.as_slice().to_vec();
        pfs_key.extend_from_slice(x_ss.as_bytes());

        let mut c = CommonConn::new(io, use_aes);
        c.united_key = pfs_key.clone();
        c.united_key.extend_from_slice(&nfs_key);
        c.aead = Some(new_aead(&pfs_pub, &c.united_key, use_aes));
        c.peer_aead = Some(new_aead(&peer_pfs[..MLKEM_CT + 32], &c.united_key, use_aes));

        let mut enc_ticket = vec![0u8; 32];
        c.io.read_exact(&mut enc_ticket).await?;
        let ticket_plain = c.peer_aead.as_mut().unwrap().open(&enc_ticket, &[])?;
        enc_ticket[..16].copy_from_slice(&ticket_plain[..16]);
        let seconds = decode_length(&enc_ticket[..2]) as u64;
        if self.seconds > 0 && seconds > 0 {
            self.expire = Some(std::time::Instant::now() + std::time::Duration::from_secs(seconds));
            self.pfs_key = pfs_key.clone();
            self.ticket = enc_ticket[..16].to_vec();
        }

        let mut enc_len = vec![0u8; 18];
        c.io.read_exact(&mut enc_len).await?;
        let len_plain = c.peer_aead.as_mut().unwrap().open(&enc_len, &[])?;
        let pad_len = decode_length(&len_plain[..2]);
        c.peer_padding = if pad_len == 0 {
            None
        } else {
            Some(vec![0u8; pad_len])
        };
        if self.xor_mode == 2 {
            c.xor = Some(XorState::new(
                new_ctr_stream(&c.united_key, &iv),
                Some(new_ctr_stream(&c.united_key, &enc_ticket[..16])),
                0,
                pad_len,
            ));
        }
        Ok(c)
    }
}

fn nfs_aead_seal_default(aead: &mut Aead, plain: &[u8]) -> Vec<u8> {
    aead.seal(plain, &[])
}

impl ServerInstance {
    /// 官方 `ServerInstance.Handshake`。
    pub async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(
        &mut self,
        conn: S,
        use_aes: bool,
    ) -> io::Result<CommonConn<S>> {
        use rand::Rng as _;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use x25519_dalek::{PublicKey as XPub, StaticSecret as XSecret};

        let mut io = conn;
        let mut use_aes = use_aes;
        let iv_and_relays = 16 + self.relays_len;
        let mut head = vec![0u8; iv_and_relays];
        io.read_exact(&mut head).await?;
        let mut iv = [0u8; 16];
        iv.copy_from_slice(&head[..16]);

        let mut nfs_key: Vec<u8> = Vec::new();
        let mut last_ctr: Option<Ctr> = None;
        let mut off = 16usize;
        for j in 0..self.keys.len() {
            let index = match &self.keys[j] {
                ServerKey::X25519(_) => 32usize,
                ServerKey::MlKem(_) => MLKEM_CT,
            };
            if let Some(ctr) = last_ctr.as_mut() {
                ctr.apply_keystream(&mut head[off..off + 32]);
            }
            if self.xor_mode > 0 {
                let mut ctr = new_ctr_stream(&self.keys_bytes[j], &iv);
                ctr.apply_keystream(&mut head[off..off + index]);
            }
            match &self.keys[j] {
                ServerKey::X25519(sk) => {
                    let pk_bytes: [u8; 32] = head[off..off + 32].try_into().unwrap();
                    if pk_bytes[31] > 127 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "the highest bit of the last byte of the peer-sent X25519 public key is not 0",
                        ));
                    }
                    let peer = XPub::from(pk_bytes);
                    let secret = XSecret::from(*sk);
                    nfs_key = secret.diffie_hellman(&peer).to_bytes().to_vec();
                }
                ServerKey::MlKem(dk) => {
                    let ct = ml_kem::Ciphertext::<MlKem768>::try_from(&head[off..off + MLKEM_CT])
                        .map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "vless enc: bad mlkem ciphertext",
                        )
                    })?;
                    let ss = dk.decapsulate(&ct).map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidData, "vless enc: decapsulate")
                    })?;
                    nfs_key = ss.as_slice().to_vec();
                }
            }
            if j == self.keys.len() - 1 {
                break;
            }
            off += index;
            let mut ctr = new_ctr_stream(&nfs_key, &iv);
            ctr.apply_keystream(&mut head[off..off + 32]);
            if head[off..off + 32] != self.hash32s[j + 1] {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected hash32",
                ));
            }
            off += 32;
            // 保留这个已前进 32 字节的实例：下一轮顶部要用它的 32..64 段解链式掩码。
            last_ctr = Some(ctr);
        }

        let mut nfs_aead = new_aead(&iv, &nfs_key, use_aes);
        let mut enc_len = vec![0u8; 18];
        io.read_exact(&mut enc_len).await?;
        let len_plain = match nfs_aead.open(&enc_len, &[]) {
            Ok(p) => p,
            Err(_) => {
                use_aes = !use_aes;
                nfs_aead = new_aead(&iv, &nfs_key, use_aes);
                nfs_aead.open(&enc_len, &[]).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "vless enc: aead open failed")
                })?
            }
        };
        let length = decode_length(&len_plain[..2]);

        // 0-RTT
        if length == 32 {
            if self.seconds_from == 0 && self.seconds_to == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "0-RTT is not allowed",
                ));
            }
            let mut enc_ticket = vec![0u8; 32];
            io.read_exact(&mut enc_ticket).await?;
            let ticket = nfs_aead.open(&enc_ticket, &[])?;
            let key: [u8; 16] = ticket[..16].try_into().unwrap();
            let Some(pfs) = self.sessions.get(&key).cloned() else {
                // 回一段随机噪声，让客户端读头失败后重新握手。
                let mut noise = vec![0u8; rand_between(1279, 2279) as usize];
                loop {
                    rand::thread_rng().fill(&mut noise[..]);
                    if decode_header(&noise).is_err() {
                        break;
                    }
                }
                let _ = io.write_all(&noise).await;
                return Err(io::Error::new(io::ErrorKind::InvalidData, "expired ticket"));
            };
            let mut c = CommonConn::new(io, use_aes);
            c.united_key = pfs;
            c.united_key.extend_from_slice(&nfs_key);
            let mut pw = [0u8; 16];
            rand::thread_rng().fill(&mut pw);
            c.pre_write = pw.to_vec();
            c.aead = Some(new_aead(&pw, &c.united_key, use_aes));
            c.peer_aead = Some(new_aead(&enc_ticket, &c.united_key, use_aes));
            return Ok(c);
        }

        if length < MLKEM_PUB + 32 + 16 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "too short length",
            ));
        }
        let mut enc_pfs = vec![0u8; length];
        io.read_exact(&mut enc_pfs).await?;
        let peer_pfs = nfs_aead.open(&enc_pfs, &[])?;
        if peer_pfs.len() < MLKEM_PUB + 32 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "vless enc: bad client pfs key",
            ));
        }
        let ek = mlkem_ek_from_bytes(&peer_pfs[..MLKEM_PUB])?;
        let mut m = [0u8; 32];
        rand::thread_rng().fill(&mut m);
        let (mlkem_ct, mlkem_ss) = ek
            .encapsulate_deterministic(&b32(&m))
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("vless enc: {e:?}")))?;
        let peer_x =
            XPub::from(<[u8; 32]>::try_from(&peer_pfs[MLKEM_PUB..MLKEM_PUB + 32]).unwrap());
        let rng = rand::rngs::OsRng;
        let x_sk = XSecret::random_from_rng(rng);
        let x_ss = x_sk.diffie_hellman(&peer_x);
        let mut pfs_key = mlkem_ss.as_slice().to_vec();
        pfs_key.extend_from_slice(x_ss.as_bytes());
        let mut pfs_pub = mlkem_ct.as_slice().to_vec();
        pfs_pub.extend_from_slice(&XPub::from(&x_sk).to_bytes());

        let mut c = CommonConn::new(io, use_aes);
        c.united_key = pfs_key.clone();
        c.united_key.extend_from_slice(&nfs_key);
        c.aead = Some(new_aead(&pfs_pub, &c.united_key, use_aes));
        c.peer_aead = Some(new_aead(
            &peer_pfs[..MLKEM_PUB + 32],
            &c.united_key,
            use_aes,
        ));

        let mut ticket = [0u8; 16];
        rand::thread_rng().fill(&mut ticket);
        let seconds: i64 = if self.seconds_to == 0 {
            self.seconds_from * rand_between(50, 100) / 100
        } else {
            rand_between(self.seconds_from, self.seconds_to)
        };
        ticket[..2].copy_from_slice(&encode_length(seconds as usize));
        if seconds > 0 {
            self.sessions.insert(ticket, pfs_key.clone());
        }

        let (pad_l, padding_lens, padding_gaps) =
            create_padding(&self.padding_lens, &self.padding_gaps);
        let padding_len = 18 + pad_l + if 18 + pad_l >= 35 { 16 } else { 0 };
        let pfs_exchange_len = MLKEM_CT + 32 + 16; // 1136
        let hello_len = pfs_exchange_len + 32 + padding_len;
        let mut hello = vec![0u8; hello_len];
        let pfs_ct = nfs_aead.seal_with_nonce(MAX_NONCE, &pfs_pub, &[]);
        hello[..pfs_ct.len()].copy_from_slice(&pfs_ct);
        let ticket_ct = c.aead.as_mut().unwrap().seal(&ticket, &[]);
        hello[pfs_exchange_len..pfs_exchange_len + 32].copy_from_slice(&ticket_ct);
        let pad_off = pfs_exchange_len + 32;
        let pad_ct_len = if padding_len >= 35 {
            padding_len - 18
        } else {
            0
        };
        let len_ct = c
            .aead
            .as_mut()
            .unwrap()
            .seal(&encode_length(pad_ct_len), &[]);
        hello[pad_off..pad_off + 18].copy_from_slice(&len_ct);
        if padding_len >= 35 {
            let mut buf = vec![0u8; padding_len - 34];
            rand::thread_rng().fill(&mut buf[..]);
            let pad_ct = c.aead.as_mut().unwrap().seal(&buf, &[]);
            hello[pad_off + 18..pad_off + 18 + pad_ct.len()].copy_from_slice(&pad_ct);
        }
        let mut frags = padding_lens.clone();
        frags[0] += (pfs_exchange_len + 32) as i64;
        let mut sent = 0usize;
        for (i, l) in frags.iter().enumerate() {
            if *l > 0 {
                let l = (*l as usize).min(hello.len() - sent);
                c.io.write_all(&hello[sent..sent + l]).await?;
                sent += l;
            }
            if let Some(g) = padding_gaps.get(i) {
                if !g.is_zero() {
                    tokio::time::sleep(*g).await;
                }
            }
        }
        if sent < hello.len() {
            c.io.write_all(&hello[sent..]).await?;
        }

        let mut enc_len = vec![0u8; 18];
        c.io.read_exact(&mut enc_len).await?;
        let pad_len_plain = nfs_aead.open(&enc_len, &[])?;
        let pad_len = decode_length(&pad_len_plain[..2]);
        if pad_len > 0 {
            let mut enc_pad = vec![0u8; pad_len];
            c.io.read_exact(&mut enc_pad).await?;
            nfs_aead.open(&enc_pad, &[])?;
        }
        if self.xor_mode == 2 {
            c.xor = Some(XorState::new(
                new_ctr_stream(&c.united_key, &ticket[..16]),
                Some(new_ctr_stream(&c.united_key, &iv)),
                0,
                0,
            ));
        }
        Ok(c)
    }
}

/// 把 `CommonConn` 与一条明文 `DuplexStream` 双向桥接：记录层在后台跑，上层按普通流读写。
pub async fn pump<S>(conn: CommonConn<S>, io: tokio::io::DuplexStream) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    // 读写两半各自推进：官方 Go 版就是两个方向各一个 goroutine，单任务
    // `select!` 在双向大流量时会把彼此堵死（见 `CommonConn::into_halves`）。
    let (mut rd, mut wr) = conn.into_halves();
    let (mut plain_r, mut plain_w) = tokio::io::split(io);
    let up = async {
        let mut buf = vec![0u8; 8192];
        loop {
            let n = plain_r.read(&mut buf).await?;
            if n == 0 {
                wr.flush().await?;
                return Ok::<(), io::Error>(());
            }
            wr.write_plain(&buf[..n]).await?;
        }
    };
    let down = async {
        let mut buf = vec![0u8; 8192];
        loop {
            match rd.read_plain(&mut buf).await {
                Ok(0) => return Ok::<(), io::Error>(()),
                Ok(n) => plain_w.write_all(&buf[..n]).await?,
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                    return Ok::<(), io::Error>(())
                }
                Err(e) => return Err(e),
            }
        }
    };
    tokio::select! {
        r = up => r,
        r = down => r,
    }
}

#[cfg(test)]
mod handshake_tests {
    use super::*;

    fn server_material() -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
        use x25519_dalek::{PublicKey as XPub, StaticSecret as XSecret};
        let sk_bytes = [9u8; 32];
        let sk = XSecret::from(sk_bytes);
        let xpub = XPub::from(&sk).to_bytes().to_vec();
        let mut seed = [0u8; 64];
        for (i, b) in seed.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(13).wrapping_add(7);
        }
        let dk = mlkem_dk_from_seed(&seed).unwrap();
        let ek_bytes = mlkem_ek_bytes(dk.encapsulation_key());
        (vec![sk_bytes.to_vec(), seed.to_vec()], vec![xpub, ek_bytes])
    }

    #[tokio::test]
    async fn handshake_roundtrips_both_directions() {
        let (srv_keys, cli_keys) = server_material();
        let (a, b) = tokio::io::duplex(1 << 16);
        let mut srv = ServerInstance::init(srv_keys, 0, 0, 0, "").unwrap();
        let mut cli = ClientInstance::init(cli_keys, 0, 0, "").unwrap();

        let server = tokio::spawn(async move {
            let mut c = srv.handshake(a, true).await.unwrap();
            let mut buf = [0u8; 128];
            let n = c.read_plain(&mut buf).await.unwrap();
            c.write_plain(&buf[..n]).await.unwrap();
            n
        });

        let mut cc = cli.handshake(b, true).await.unwrap();
        cc.write_plain(b"hello-vless-enc").await.unwrap();
        let mut buf = [0u8; 128];
        let n = cc.read_plain(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"hello-vless-enc");
        let echoed = server.await.unwrap();
        assert_eq!(echoed, 15);
    }

    #[tokio::test]
    async fn second_handshake_uses_0rtt_ticket() {
        use std::sync::Arc;
        let (srv_keys, cli_keys) = server_material();
        let srv = Arc::new(tokio::sync::Mutex::new(
            ServerInstance::init(srv_keys, 0, 300, 600, "").unwrap(),
        ));
        let mut cli = ClientInstance::init(cli_keys, 0, 300, "").unwrap();

        // 第一次：1-RTT，随后拿到票据。
        let (a1, b1) = tokio::io::duplex(1 << 16);
        let srv1 = srv.clone();
        let t1 = tokio::spawn(async move {
            let mut s = srv1.lock().await;
            let mut c = s.handshake(a1, true).await.unwrap();
            let mut buf = [0u8; 64];
            let n = c.read_plain(&mut buf).await.unwrap();
            c.write_plain(&buf[..n]).await.unwrap();
        });
        let mut c1 = cli.handshake(b1, true).await.unwrap();
        c1.write_plain(b"first").await.unwrap();
        let mut buf = [0u8; 64];
        let n = c1.read_plain(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"first");
        t1.await.unwrap();
        assert!(cli.ticket.len() == 16, "首次 1-RTT 应保存票据");

        // 第二次：同一 ClientInstance → 0-RTT。
        let (a2, b2) = tokio::io::duplex(1 << 16);
        let srv2 = srv.clone();
        let t2 = tokio::spawn(async move {
            let mut s = srv2.lock().await;
            let mut c = s.handshake(a2, true).await.unwrap();
            let mut buf = [0u8; 64];
            let n = c.read_plain(&mut buf).await.unwrap();
            c.write_plain(&buf[..n]).await.unwrap();
        });
        let mut c2 = cli.handshake(b2, true).await.unwrap();
        c2.write_plain(b"second").await.unwrap();
        let n = c2.read_plain(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"second");
        t2.await.unwrap();
    }

    #[tokio::test]
    async fn xorpub_mode_still_handshakes() {
        let (srv_keys, cli_keys) = server_material();
        let (a, b) = tokio::io::duplex(1 << 16);
        let mut srv = ServerInstance::init(srv_keys, 1, 0, 0, "100-111-1111.75-0-111").unwrap();
        let mut cli = ClientInstance::init(cli_keys, 1, 0, "100-111-1111.75-0-111").unwrap();
        let server = tokio::spawn(async move {
            let mut c = srv.handshake(a, true).await.unwrap();
            let mut buf = [0u8; 64];
            let n = c.read_plain(&mut buf).await.unwrap();
            c.write_plain(&buf[..n]).await.unwrap();
        });
        let mut cc = cli.handshake(b, true).await.unwrap();
        cc.write_plain(b"xorpub").await.unwrap();
        let mut buf = [0u8; 64];
        let n = cc.read_plain(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"xorpub");
        server.await.unwrap();
    }

    /// `xorMode=random(2)`：1-RTT 双向都能过（含尾部 XOR 与 padding 跳过）。
    #[tokio::test]
    async fn random_mode_1rtt_roundtrips() {
        let (srv_keys, cli_keys) = server_material();
        let (a, b) = tokio::io::duplex(1 << 16);
        let mut srv = ServerInstance::init(srv_keys, 2, 0, 0, "100-111-1111.75-0-111").unwrap();
        let mut cli = ClientInstance::init(cli_keys, 2, 0, "100-111-1111.75-0-111").unwrap();
        let server = tokio::spawn(async move {
            let mut c = srv.handshake(a, true).await.unwrap();
            let mut buf = [0u8; 64];
            let n = c.read_plain(&mut buf).await.unwrap();
            c.write_plain(&buf[..n]).await.unwrap();
        });
        let mut cc = cli.handshake(b, true).await.unwrap();
        cc.write_plain(b"random-1rtt").await.unwrap();
        let mut buf = [0u8; 64];
        let n = cc.read_plain(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"random-1rtt");
        server.await.unwrap();
    }

    /// Go `XorConn` 语义：跳过 `skip` 字节不加密；只加密 5 字节记录头，记录体整体跳过。
    #[test]
    fn xor_state_masks_headers_only() {
        let key = [7u8; 32];
        let iv = [3u8; 16];
        let mut x = XorState::new(new_ctr_stream(&key, &iv), None, 0, 0);
        let body_len = 20usize;
        let mut rec = Vec::new();
        rec.extend_from_slice(&[23, 3, 3, 0, body_len as u8]);
        rec.extend_from_slice(&[0xAA; 20]);
        let plain = rec.clone();
        x.out_xor(&mut rec);
        assert_ne!(&rec[..5], &plain[..5], "记录头应被 XOR");
        assert_eq!(&rec[5..], &plain[5..], "记录体应保持原样");
        assert_eq!(x.out_skip, 0, "体长度被整体跳过");
        // 第二块：再来一条，头继续被同一密钥流加密
        let mut rec2 = vec![23, 3, 3, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8];
        let plain2 = rec2.clone();
        x.out_xor(&mut rec2);
        assert_ne!(&rec2[..5], &plain2[..5]);
        assert_eq!(&rec2[5..], &plain2[5..]);
        // 前置 skip：整段不动
        let mut y = XorState::new(new_ctr_stream(&key, &iv), None, 16, 0);
        let mut pre = [0x55u8; 16];
        let before = pre;
        y.out_xor(&mut pre);
        assert_eq!(pre, before);
        assert_eq!(y.out_skip, 0);
    }
}

#[cfg(test)]
mod vless_nonce_gap_tests {
    use super::*;

    #[test]
    fn increase_nonce_walks_big_endian_with_carry() {
        // 全零：仅末字节 +1。
        let mut n = [0u8; 12];
        increase_nonce(&mut n);
        assert_eq!(n, [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);

        // 末字节 0xFF 溢出，向倒数第二字节进位。
        let mut n = [0u8; 12];
        n[11] = 0xFF;
        increase_nonce(&mut n);
        assert_eq!(n[10], 1);
        assert_eq!(n[11], 0);
        assert_eq!(&n[..10], &[0u8; 10]);

        // 末两字节均 0xFF，连续进位到倒数第三字节。
        let mut n = [0u8; 12];
        n[10] = 0xFF;
        n[11] = 0xFF;
        increase_nonce(&mut n);
        assert_eq!(n[9], 1);
        assert_eq!(n[10], 0);
        assert_eq!(n[11], 0);
        assert_eq!(&n[..9], &[0u8; 9]);

        // 无进位时前缀保持不变，仅末字节 +1。
        let mut n = [1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        increase_nonce(&mut n);
        assert_eq!(n[11], 13);
        assert_eq!(&n[..11], &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
    }

    #[test]
    fn increase_nonce_all_ff_wraps_to_zero() {
        // 底层 wrapping_add：12 字节全 0xFF 逐字节溢出后回到全零（饱和由上层 Aead 负责）。
        let mut n = [0xFFu8; 12];
        increase_nonce(&mut n);
        assert_eq!(n, [0u8; 12]);
    }
}

#[cfg(test)]
mod invalid_header_err_gap_tests {
    use super::*;

    #[test]
    fn ihe_empty_and_short_slices() {
        assert_eq!(invalid_header_err(&[]), "invalid header: []");
        assert_eq!(invalid_header_err(&[23]), "invalid header: [23]");
        assert_eq!(invalid_header_err(&[23, 3, 3]), "invalid header: [23 3 3]");
    }

    #[test]
    fn ihe_takes_first_five_and_decimal() {
        // 超过 5 字节只取前 5；字节按十进制、空格分隔。
        assert_eq!(
            invalid_header_err(&[1, 2, 3, 4, 5, 6, 7]),
            "invalid header: [1 2 3 4 5]"
        );
        assert_eq!(
            invalid_header_err(&[0xff, 0x00, 0x0a]),
            "invalid header: [255 0 10]"
        );
        // 恰好 5 字节全量输出。
        assert_eq!(
            invalid_header_err(&[23, 3, 3, 0, 17]),
            "invalid header: [23 3 3 0 17]"
        );
    }
}

#[cfg(test)]
mod vless_enc_padding_tests {
    use super::*;

    #[test]
    fn parse_padding_empty_and_basic_groups() {
        assert_eq!(parse_padding("").unwrap(), (Vec::new(), Vec::new()));
        let (lens, gaps) = parse_padding("100-111-1111").unwrap();
        assert_eq!(lens, vec![[100, 111, 1111]]);
        assert!(gaps.is_empty());
        // 偶段是长度组、奇段是间隙组。
        let (lens, gaps) = parse_padding("100-111-1111.75-0-111").unwrap();
        assert_eq!(lens, vec![[100, 111, 1111]]);
        assert_eq!(gaps, vec![[75, 0, 111]]);
    }

    #[test]
    fn parse_padding_first_group_needs_35() {
        // 首个长度组的后两段下限是 18 + 17 = 35。
        assert!(parse_padding("100-35-35").is_ok());
        for bad in ["100-34-35", "100-35-34", "99-35-35"] {
            assert_eq!(
                parse_padding(bad).unwrap_err(),
                "first padding length must not be smaller than 35",
                "{bad}"
            );
        }
        // 非首组的同位置没有 35 的下限。
        assert!(parse_padding("100-35-35.0-1-1").is_ok());
    }

    #[test]
    fn parse_padding_rejects_malformed_segments() {
        for bad in ["100-111", "100--111", "100-111-", "abc-1-1", "100-111-x"] {
            let err = parse_padding(bad).unwrap_err();
            assert!(
                err.starts_with("invalid padding lent/gap parameter: "),
                "{bad} => {err}"
            );
        }
    }

    #[test]
    fn parse_padding_caps_total_length() {
        // 只有长度组累加；三组各 30000 → 90000 超过 65535 + 18。
        let err =
            parse_padding("100-30000-30000.0-1-1.0-30000-30000.0-1-1.0-30000-30000").unwrap_err();
        assert_eq!(err, "total padding length must not be larger than 65535");
        // 两组各 30000 = 60000 仍在界内。
        assert!(parse_padding("100-30000-30000.0-1-1.0-30000-30000").is_ok());
    }

    #[test]
    fn decode_header_bounds_and_error_text() {
        // 合法范围 17..=16640。
        assert_eq!(decode_header(&[23, 3, 3, 0, 17]).unwrap(), 17);
        assert_eq!(decode_header(&[23, 3, 3, 0x41, 0x00]).unwrap(), 16640);
        assert_eq!(
            decode_header(&[23, 3, 3, 0, 16]).unwrap_err(),
            "invalid header: [23 3 3 0 16]"
        );
        assert_eq!(
            decode_header(&[23, 3, 3, 0x41, 0x01]).unwrap_err(),
            "invalid header: [23 3 3 65 1]"
        );
        // 记录类型/版本不对时长度清零，错误文案仍打印原始前 5 字节。
        assert_eq!(
            decode_header(&[22, 3, 3, 0, 100]).unwrap_err(),
            "invalid header: [22 3 3 0 100]"
        );
    }

    #[test]
    fn rand_between_is_half_open_and_handles_empty_range() {
        assert_eq!(rand_between(5, 5), 5);
        assert_eq!(rand_between(-3, -3), -3);
        for _ in 0..200 {
            let v = rand_between(10, 12);
            assert!((10..12).contains(&v), "越界: {v}");
            let n = rand_between(-2, 0);
            assert!((-2..0).contains(&n), "越界: {n}");
        }
    }
}
