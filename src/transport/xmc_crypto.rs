//! `finalmask.tcp.xmc` 的密码学底座：Minecraft 用 AES-128-CFB8，密钥协商是
//! 「由 password 派生的 1024-bit RSA + PKCS#1 v1.5」，全部照抄官方
//! `transport/internet/finalmask/xmc/{cfb8.go,derivation.go,stream.go}`。

use aes::cipher::{BlockEncrypt, KeyInit};
use aes::Aes128;
use num_bigint::{BigInt, BigUint, Sign};
use num_integer::Integer;
use rand::{Rng, RngCore};
use sha2::{Digest, Sha256};

/// Minecraft 的 CFB8：逐字节 `keystream = E(iv)[0]`，`iv = iv[1..] || ciphertext`。
pub struct Cfb8 {
    cipher: Aes128,
    iv: [u8; 16],
}

impl Cfb8 {
    pub fn new(key: &[u8], iv: &[u8]) -> Self {
        let cipher = Aes128::new_from_slice(key).expect("AES-128 key");
        let mut ivbuf = [0u8; 16];
        ivbuf.copy_from_slice(&iv[..16]);
        Self { cipher, iv: ivbuf }
    }

    fn step(&mut self, input: u8, decrypt: bool) -> u8 {
        let mut block = self.iv;
        let block = aes::cipher::generic_array::GenericArray::from_mut_slice(&mut block);
        self.cipher.encrypt_block(block);
        let ks = block[0];
        let out = input ^ ks;
        // iv 左移 1 字节，尾部放密文字节（解密时密文是输入，加密时密文是输出）。
        self.iv.copy_within(1..16, 0);
        self.iv[15] = if decrypt { input } else { out };
        out
    }

    pub fn encrypt(&mut self, data: &mut [u8]) {
        for b in data.iter_mut() {
            *b = self.step(*b, false);
        }
    }

    pub fn decrypt(&mut self, data: &mut [u8]) {
        for b in data.iter_mut() {
            *b = self.step(*b, true);
        }
    }
}

/// `sha256Stream`：`sha256(seed + "-<counter>")` 拼接成无限字节流。
struct Sha256Stream {
    seed: Vec<u8>,
    counter: u64,
    buf: Vec<u8>,
}

impl Sha256Stream {
    fn new(seed: Vec<u8>) -> Self {
        Self {
            seed,
            counter: 0,
            buf: Vec::new(),
        }
    }

    fn fill(&mut self, out: &mut [u8]) {
        let mut written = 0;
        while written < out.len() {
            if self.buf.is_empty() {
                let mut h = Sha256::new();
                h.update(&self.seed);
                h.update(format!("-{}", self.counter).as_bytes());
                self.counter += 1;
                self.buf.extend_from_slice(&h.finalize());
            }
            let take = (out.len() - written).min(self.buf.len());
            out[written..written + take].copy_from_slice(&self.buf[..take]);
            self.buf.drain(..take);
            written += take;
        }
    }
}

fn probably_prime(n: &BigUint, rounds: u32) -> bool {
    if *n == BigUint::from(0u32) {
        return false;
    }
    let two = BigUint::from(2u32);
    if *n < two {
        return false;
    }
    // 小素数试除，快速排除绝大多数候选。
    for p in [2u32, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37] {
        let p = BigUint::from(p);
        if n == &p {
            return true;
        }
        if n % &p == BigUint::from(0u32) {
            return false;
        }
    }
    let n_minus_1 = n - BigUint::from(1u32);
    let mut d = n_minus_1.clone();
    let mut s = 0u32;
    while d.is_even() {
        d >>= 1;
        s += 1;
    }
    let mut bases: Vec<BigUint> = vec![BigUint::from(2u32)];
    let mut rng = rand::thread_rng();
    for _ in 1..rounds {
        let mut bytes = [0u8; 64];
        rng.fill_bytes(&mut bytes);
        let base = BigUint::from_bytes_be(&bytes) % (&n_minus_1 - BigUint::from(2u32));
        bases.push(base + BigUint::from(2u32));
    }
    'outer: for a in bases {
        let mut x = a.modpow(&d, n);
        if x == BigUint::from(1u32) || x == n_minus_1 {
            continue;
        }
        for _ in 0..s - 1 {
            x = (&x * &x) % n;
            if x == n_minus_1 {
                continue 'outer;
            }
        }
        return false;
    }
    true
}

fn derive_prime(mut p: BigUint) -> BigUint {
    let e = BigUint::from(65537u32);
    let one = BigUint::from(1u32);
    loop {
        if probably_prime(&p, 20) {
            let p_minus_1 = &p - &one;
            if p_minus_1.gcd(&e) == one {
                return p;
            }
        }
        p += BigUint::from(2u32);
    }
}

/// 由 password 派生的 1024-bit RSA 私钥（与官方 `DeriveRSAKey` 逐位一致）。
pub struct RsaKey {
    pub n: BigUint,
    pub e: BigUint,
    pub d: BigUint,
    pub p: BigUint,
    pub q: BigUint,
}

impl RsaKey {
    pub fn derive(password: &str) -> Result<Self, String> {
        let seed = password.as_bytes();
        let mut p_stream = Sha256Stream::new([seed, b"-p-prime".as_slice()].concat());
        let mut q_stream = Sha256Stream::new([seed, b"-q-prime".as_slice()].concat());

        let mut p_bytes = [0u8; 64];
        p_stream.fill(&mut p_bytes);
        p_bytes[0] |= 0xc0;
        p_bytes[63] |= 0x01;
        let p = derive_prime(BigUint::from_bytes_be(&p_bytes));

        let mut q_bytes = [0u8; 64];
        q_stream.fill(&mut q_bytes);
        q_bytes[0] |= 0xc0;
        q_bytes[63] |= 0x01;
        let mut q = derive_prime(BigUint::from_bytes_be(&q_bytes));

        while p == q {
            q += BigUint::from(2u32);
            q = derive_prime(q);
        }

        let n = &p * &q;
        let one = BigUint::from(1u32);
        let totient = (&p - &one) * (&q - &one);
        let e = BigUint::from(65537u32);
        let d =
            mod_inverse(&e, &totient).ok_or_else(|| "failed to compute mod inverse".to_string())?;

        Ok(Self { n, e, d, p, q })
    }

    pub fn modulus_len(&self) -> usize {
        self.n.to_bytes_be().len()
    }

    /// RSAES-PKCS1-v1_5 加密（EM = 0x00 || 0x02 || PS || 0x00 || msg）。
    pub fn encrypt_pkcs1(&self, msg: &[u8]) -> Result<Vec<u8>, String> {
        let k = self.modulus_len();
        if msg.len() + 11 > k {
            return Err("message too long for rsa".into());
        }
        let mut em = vec![0u8; k];
        em[1] = 0x02;
        let mut rng = rand::thread_rng();
        for b in em.iter_mut().skip(2).take(k - msg.len() - 3) {
            loop {
                let v = rng.gen::<u8>();
                if v != 0 {
                    *b = v;
                    break;
                }
            }
        }
        em[k - msg.len() - 1] = 0x00;
        em[k - msg.len()..].copy_from_slice(msg);
        let m = BigUint::from_bytes_be(&em);
        let c = m.modpow(&self.e, &self.n);
        let mut out = vec![0u8; k];
        let bytes = c.to_bytes_be();
        out[k - bytes.len()..].copy_from_slice(&bytes);
        Ok(out)
    }

    /// RSAES-PKCS1-v1_5 解密。
    pub fn decrypt_pkcs1(&self, ct: &[u8]) -> Result<Vec<u8>, String> {
        let k = self.modulus_len();
        if ct.len() != k {
            return Err("invalid ciphertext length".into());
        }
        let c = BigUint::from_bytes_be(ct);
        let m = c.modpow(&self.d, &self.n);
        let mut em = vec![0u8; k];
        let bytes = m.to_bytes_be();
        if bytes.len() > k {
            return Err("decryption error".into());
        }
        em[k - bytes.len()..].copy_from_slice(&bytes);
        if em[0] != 0 || em[1] != 0x02 {
            return Err("decryption error".into());
        }
        let sep = em[2..]
            .iter()
            .position(|b| *b == 0)
            .ok_or_else(|| "decryption error".to_string())?;
        if sep < 8 {
            return Err("decryption error".into());
        }
        Ok(em[2 + sep + 1..].to_vec())
    }

    /// `x509.MarshalPKIXPublicKey` 的等价编码（SubjectPublicKeyInfo）。
    pub fn pkix_public_der(&self) -> Vec<u8> {
        // rsaEncryption 1.2.840.113549.1.1.1
        const OID: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
        let mut rsa_pub = Vec::new();
        rsa_pub.extend(der_integer(&self.n.to_bytes_be()));
        rsa_pub.extend(der_integer(&self.e.to_bytes_be()));
        let rsa_pub_seq = der_sequence(&rsa_pub);
        let mut bit = vec![0x00];
        bit.extend(rsa_pub_seq);
        let bit_string = der_tagged(0x03, &bit);
        let mut alg = der_tagged(0x06, &OID);
        alg.extend(der_null());
        let alg_seq = der_sequence(&alg);
        let mut spki = alg_seq;
        spki.extend(bit_string);
        der_sequence(&spki)
    }

    /// `x509.MarshalPKCS1PrivateKey` 的等价编码。
    pub fn pkcs1_private_der(&self) -> Vec<u8> {
        let p = &self.p;
        let q = &self.q;
        let one = BigUint::from(1u32);
        let dp = &self.d % &(p - &one);
        let dq = &self.d % &(q - &one);
        // coefficient = q^-1 mod p
        let qinv = mod_inverse(q, p).unwrap_or_else(|| BigUint::from(0u32));
        let mut out = Vec::new();
        out.extend(der_integer(&[0u8]));
        out.extend(der_integer(&self.n.to_bytes_be()));
        out.extend(der_integer(&self.e.to_bytes_be()));
        out.extend(der_integer(&self.d.to_bytes_be()));
        out.extend(der_integer(&p.to_bytes_be()));
        out.extend(der_integer(&q.to_bytes_be()));
        out.extend(der_integer(&dp.to_bytes_be()));
        out.extend(der_integer(&dq.to_bytes_be()));
        out.extend(der_integer(&qinv.to_bytes_be()));
        der_sequence(&out)
    }

    /// 解析 PKIX SubjectPublicKeyInfo，取 (n, e)。
    pub fn parse_pkix_public(der: &[u8]) -> Result<(BigUint, BigUint), String> {
        let (tag, body) = der_split(der)?;
        if tag != 0x30 {
            return Err("parse server public key: not a sequence".into());
        }
        let (alg_tag, alg_body, rest1) = der_split_at(body)?;
        if alg_tag != 0x30 {
            return Err("parse server public key: bad algorithm".into());
        }
        let (bit_tag, bit_body, _rest2) = der_split_at(rest1)?;
        if bit_tag != 0x03 || bit_body.is_empty() || bit_body[0] != 0 {
            return Err("parse server public key: bad bit string".into());
        }
        let (seq_tag, seq_body) = der_split(&bit_body[1..])?;
        if seq_tag != 0x30 {
            return Err("parse server public key: bad rsa key".into());
        }
        let (n_tag, n_body, rest) = der_split_at(seq_body)?;
        if n_tag != 0x02 {
            return Err("parse server public key: bad modulus".into());
        }
        let (e_tag, e_body, _) = der_split_at(rest)?;
        if e_tag != 0x02 {
            return Err("parse server public key: bad exponent".into());
        }
        let _ = alg_body;
        Ok((
            BigUint::from_bytes_be(n_body),
            BigUint::from_bytes_be(e_body),
        ))
    }

    /// 只有公钥时也能加密（客户端拿到的是服务端公钥 DER）。
    pub fn encrypt_with(n: &BigUint, e: &BigUint, msg: &[u8]) -> Result<Vec<u8>, String> {
        let modulus_len = n.to_bytes_be().len();
        if msg.len() + 11 > modulus_len {
            return Err("message too long for rsa".into());
        }
        let mut em = vec![0u8; modulus_len];
        em[1] = 0x02;
        let mut rng = rand::thread_rng();
        for b in em.iter_mut().skip(2).take(modulus_len - msg.len() - 3) {
            loop {
                let v = rng.gen::<u8>();
                if v != 0 {
                    *b = v;
                    break;
                }
            }
        }
        em[modulus_len - msg.len() - 1] = 0x00;
        em[modulus_len - msg.len()..].copy_from_slice(msg);
        let m = BigUint::from_bytes_be(&em);
        let c = m.modpow(e, n);
        let mut out = vec![0u8; modulus_len];
        let bytes = c.to_bytes_be();
        out[modulus_len - bytes.len()..].copy_from_slice(&bytes);
        Ok(out)
    }
}

fn mod_inverse(a: &BigUint, m: &BigUint) -> Option<BigUint> {
    let a = BigInt::from_biguint(Sign::Plus, a.clone());
    let m_i = BigInt::from_biguint(Sign::Plus, m.clone());
    let g = a.extended_gcd(&m_i);
    if g.gcd != BigInt::from(1u32) {
        return None;
    }
    let x = g.x % &m_i;
    let x = if x.sign() == Sign::Minus { x + &m_i } else { x };
    x.to_biguint()
}

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        return vec![len as u8];
    }
    let bytes = len.to_be_bytes();
    let first = bytes
        .iter()
        .position(|b| *b != 0)
        .unwrap_or(bytes.len() - 1);
    let content = &bytes[first..];
    let mut out = vec![0x80 | content.len() as u8];
    out.extend_from_slice(content);
    out
}

fn der_tagged(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend(der_len(body.len()));
    out.extend_from_slice(body);
    out
}

fn der_sequence(body: &[u8]) -> Vec<u8> {
    der_tagged(0x30, body)
}

fn der_null() -> Vec<u8> {
    vec![0x05, 0x00]
}

fn der_integer(bytes: &[u8]) -> Vec<u8> {
    // 去掉多余前导 0，再按需补一个 0x00（最高位为 1 时表示正数）。
    let mut data = bytes.to_vec();
    while data.len() > 1 && data[0] == 0 && data[1] < 0x80 {
        data.remove(0);
    }
    if data[0] & 0x80 != 0 {
        data.insert(0, 0);
    }
    der_tagged(0x02, &data)
}

fn der_split(der: &[u8]) -> Result<(u8, &[u8]), String> {
    let (tag, body, _) = der_split_at(der)?;
    if body.is_empty() && der.len() > 1 {
        // der_split_at 已经消费到末尾，这里只是保持签名一致。
    }
    Ok((tag, body))
}

/// 从一段 DER 里取出 `(tag, body, rest)`。
fn der_split_at(der: &[u8]) -> Result<(u8, &[u8], &[u8]), String> {
    if der.len() < 2 {
        return Err("short der".into());
    }
    let tag = der[0];
    let len_byte = der[1];
    let (len, header) = if len_byte < 0x80 {
        (len_byte as usize, 2)
    } else {
        let n = (len_byte & 0x7f) as usize;
        if n == 0 || n > 4 || der.len() < 2 + n {
            return Err("bad der length".into());
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | der[2 + i] as usize;
        }
        (len, 2 + n)
    };
    if der.len() < header + len {
        return Err("truncated der".into());
    }
    Ok((tag, &der[header..header + len], &der[header + len..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cfb8_matches_go_reference() {
        // key = 0x11*16、iv = 0x22*16、明文 0x00..0x07 + 0x40..0x67 两段连续调用，
        // 真值由官方 cfb8.go 在同参数下生成。
        let key = [0x11u8; 16];
        let iv = [0x22u8; 16];
        let mut enc = Cfb8::new(&key, &iv);
        let mut first = (0u8..8).collect::<Vec<u8>>();
        enc.encrypt(&mut first);
        assert_eq!(hex::encode(&first), "0dd5a9931140d114");
        let mut second = (0u8..40).map(|i| 0x40 + i).collect::<Vec<u8>>();
        enc.encrypt(&mut second);
        assert_eq!(
            hex::encode(&second),
            "a0753fb9a9446edcef5d048a6bd07335f94a40be95d82a49ed3e2db7f390d2b1547758e11ce71429"
        );
        // 解密侧要能还原（同一密钥、同一 IV 重新开流）。
        let mut dec = Cfb8::new(&key, &iv);
        let mut round = first.clone();
        dec.decrypt(&mut round);
        assert_eq!(round, (0u8..8).collect::<Vec<u8>>());
    }

    #[test]
    fn derive_matches_go_golden() {
        let key = RsaKey::derive("deterministic-rsa-key-golden").unwrap();
        let der = key.pkcs1_private_der();
        let mut h = Sha256::new();
        h.update(&der);
        let got = hex::encode(h.finalize());
        assert_eq!(
            got, "3a8c4ad56a6fb42dab73c4d5fc3af754460a2db1441edc0970cbc7f4e0798d2f",
            "derived private key changed"
        );
    }

    #[test]
    fn der_len_short_and_long_forms() {
        assert_eq!(der_len(0), vec![0x00]);
        assert_eq!(der_len(127), vec![0x7f]);
        assert_eq!(der_len(128), vec![0x81, 0x80]);
        assert_eq!(der_len(255), vec![0x81, 0xff]);
        assert_eq!(der_len(256), vec![0x82, 0x01, 0x00]);
        assert_eq!(der_len(65535), vec![0x82, 0xff, 0xff]);
        assert_eq!(der_len(65536), vec![0x83, 0x01, 0x00, 0x00]);
    }

    #[test]
    fn der_integer_normalizes_and_pads() {
        assert_eq!(der_integer(&[0x00]), vec![0x02, 0x01, 0x00]);
        assert_eq!(der_integer(&[0x00, 0x7f]), vec![0x02, 0x01, 0x7f]);
        assert_eq!(der_integer(&[0x00, 0x00, 0x01]), vec![0x02, 0x01, 0x01]);
        // 最高位为 1 时必须补一个 0x00 表示正数。
        assert_eq!(der_integer(&[0x80]), vec![0x02, 0x02, 0x00, 0x80]);
        assert_eq!(der_integer(&[0x00, 0x80]), vec![0x02, 0x02, 0x00, 0x80]);
        // 前导 0 后面紧跟高位为 1 的字节时，不能再剥（等价于 0x00 0x80 的写法）。
        assert_eq!(
            der_tagged(0x04, &[1, 2, 3]),
            vec![0x04, 0x03, 0x01, 0x02, 0x03]
        );
        assert_eq!(der_sequence(&[]), vec![0x30, 0x00]);
        assert_eq!(der_null(), vec![0x05, 0x00]);
    }

    #[test]
    fn der_split_at_handles_short_and_long_lengths() {
        // 短格式，空 body。
        assert_eq!(der_split(&[0x05, 0x00]).unwrap(), (0x05, &[][..]));
        // 长格式 0x81：130 字节 body，后面还有残留。
        let mut der = vec![0x30, 0x81, 130];
        der.extend(std::iter::repeat_n(0xAA, 130));
        der.push(0xEE);
        let (tag, body, rest) = der_split_at(&der).unwrap();
        assert_eq!(tag, 0x30);
        assert_eq!(body.len(), 130);
        assert_eq!(rest, &[0xEE]);

        // 错误：太短、长度字节为 0、长度字节个数 > 4、长度超出剩余数据。
        assert_eq!(der_split_at(&[0x30]).unwrap_err(), "short der");
        assert_eq!(der_split_at(&[0x30, 0x80]).unwrap_err(), "bad der length");
        assert_eq!(
            der_split_at(&[0x30, 0x85, 0, 0, 0, 0, 0]).unwrap_err(),
            "bad der length"
        );
        assert_eq!(
            der_split_at(&[0x30, 0x03, 0x01]).unwrap_err(),
            "truncated der"
        );
    }

    #[test]
    fn mod_inverse_produces_multiplicative_inverse() {
        let m = BigUint::from(11u32);
        let inv = mod_inverse(&BigUint::from(3u32), &m).unwrap();
        assert_eq!(inv, BigUint::from(4u32));
        assert_eq!((BigUint::from(3u32) * &inv) % &m, BigUint::from(1u32));

        // 不互素时无解。
        assert!(mod_inverse(&BigUint::from(2u32), &BigUint::from(4u32)).is_none());
        assert!(mod_inverse(&BigUint::from(0u32), &BigUint::from(4u32)).is_none());

        let big_m = BigUint::from(1_000_000_007u64);
        let a = BigUint::from(123_456_789u64);
        let inv = mod_inverse(&a, &big_m).unwrap();
        assert_eq!((a * inv) % &big_m, BigUint::from(1u32));
    }

    #[test]
    fn probably_prime_filters_composites() {
        let primes = [2u32, 3, 5, 37, 7919, 104729];
        for p in primes {
            assert!(probably_prime(&BigUint::from(p), 8), "{p} 应判定为素数");
        }
        let composites = [0u32, 1, 4, 9, 561, 1105, 7919 * 3, 65536];
        for c in composites {
            assert!(!probably_prime(&BigUint::from(c), 8), "{c} 应判定为合数");
        }
    }

    fn spki_for(n: &BigUint, e: &BigUint) -> Vec<u8> {
        const OID: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
        let mut alg = der_tagged(0x06, &OID);
        alg.extend(der_null());
        let alg_seq = der_sequence(&alg);
        let mut rsa_pub = der_integer(&n.to_bytes_be());
        rsa_pub.extend(der_integer(&e.to_bytes_be()));
        let mut bit = vec![0x00];
        bit.extend(der_sequence(&rsa_pub));
        let mut spki = alg_seq;
        spki.extend(der_tagged(0x03, &bit));
        der_sequence(&spki)
    }

    #[test]
    fn parse_pkix_public_roundtrips_constructed_spki() {
        let n = BigUint::from_bytes_be(&[0xC1; 8]);
        let e = BigUint::from(65537u32);
        let der = spki_for(&n, &e);
        let (got_n, got_e) = RsaKey::parse_pkix_public(&der).unwrap();
        assert_eq!(got_n, n);
        assert_eq!(got_e, e);
    }

    #[test]
    fn parse_pkix_public_rejects_wrong_shapes() {
        // 顶层不是 SEQUENCE。
        let not_seq = der_tagged(0x31, &[]);
        assert!(RsaKey::parse_pkix_public(&not_seq)
            .unwrap_err()
            .contains("not a sequence"));

        // BIT STRING 首字节必须是 0（无 unused bits）。
        let n = BigUint::from(3233u32);
        let e = BigUint::from(17u32);
        let mut rsa_pub = der_integer(&n.to_bytes_be());
        rsa_pub.extend(der_integer(&e.to_bytes_be()));
        let mut bit = vec![0x07];
        bit.extend(der_sequence(&rsa_pub));
        let mut spki = der_sequence(&der_tagged(0x06, &[0x2a, 0x86, 0x48]));
        spki.extend(der_tagged(0x03, &bit));
        let bad_bit = der_sequence(&spki);
        assert!(RsaKey::parse_pkix_public(&bad_bit)
            .unwrap_err()
            .contains("bad bit string"));

        // 两个 INTEGER 顺序颠倒：第一个不是 INTEGER 直接报 modulus。
        let mut pub_seq = der_tagged(0x04, &[1]);
        pub_seq.extend(der_integer(&e.to_bytes_be()));
        let mut bit = vec![0x00];
        bit.extend(der_sequence(&pub_seq));
        let mut spki = der_sequence(&der_tagged(0x06, &[0x2a, 0x86, 0x48]));
        spki.extend(der_tagged(0x03, &bit));
        assert!(RsaKey::parse_pkix_public(&der_sequence(&spki))
            .unwrap_err()
            .contains("bad modulus"));

        // 截断的 DER。
        assert!(RsaKey::parse_pkix_public(&[0x30]).is_err());
    }

    #[test]
    fn encrypt_with_rejects_oversized_message() {
        let n = BigUint::from(0x00FF_FFFFu32); // 3 字节模数
        let e = BigUint::from(65537u32);
        assert_eq!(
            RsaKey::encrypt_with(&n, &e, &[0u8; 1]).unwrap_err(),
            "message too long for rsa"
        );
        // 长度刚好允许（k = 11 + msg.len()）时应能产出定长密文。
        let n12 = BigUint::from_bytes_be(&[0xFF; 12]);
        let ct = RsaKey::encrypt_with(&n12, &e, &[]).unwrap();
        assert_eq!(ct.len(), 12);
    }
}

#[cfg(test)]
mod xmc_rsa_pkcs1_gap_tests {
    use super::*;
    use std::sync::OnceLock;

    fn test_key() -> &'static RsaKey {
        static KEY: OnceLock<RsaKey> = OnceLock::new();
        KEY.get_or_init(|| RsaKey::derive("gap-test-password").expect("派生 RSA 密钥"))
    }

    #[test]
    fn pkcs1_encrypt_decrypt_roundtrip_and_public_der() {
        let key = test_key();
        assert_eq!(key.modulus_len(), 128); // 1024-bit 模数

        let msg = b"hello xmc pkcs1-v1.5";
        let ct1 = key.encrypt_pkcs1(msg).unwrap();
        assert_eq!(ct1.len(), 128);
        let ct2 = key.encrypt_pkcs1(msg).unwrap();
        assert_ne!(ct1, ct2, "PKCS#1 随机填充使两次密文不同");

        let pt = key.decrypt_pkcs1(&ct1).unwrap();
        assert_eq!(pt, msg.to_vec());

        // 公钥 DER 可被本仓库解析器回读，n/e 一致。
        let der = key.pkix_public_der();
        let (n, e) = RsaKey::parse_pkix_public(&der).unwrap();
        assert_eq!(n, key.n);
        assert_eq!(e, key.e);
    }

    #[test]
    fn pkcs1_rejects_oversized_and_malformed_ciphertext() {
        let key = test_key();
        // 明文过长：128 字节模数上限为 117 字节。
        assert_eq!(
            key.encrypt_pkcs1(&[0u8; 118]).unwrap_err(),
            "message too long for rsa"
        );
        // 密文长度不符。
        assert_eq!(
            key.decrypt_pkcs1(&[0u8; 127]).unwrap_err(),
            "invalid ciphertext length"
        );
        assert_eq!(
            key.decrypt_pkcs1(&[0u8; 129]).unwrap_err(),
            "invalid ciphertext length"
        );
        // 全零密文解密后 PKCS#1 头（0x00 0x02）校验失败。
        assert_eq!(
            key.decrypt_pkcs1(&[0u8; 128]).unwrap_err(),
            "decryption error"
        );
    }
}
