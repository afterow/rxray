//! VMess（AEAD 头）—— 客户端与服务端两侧实现，与 xtls/xray-core 互通。
//!
//! 布局参照 `proxy/vmess/{aead,encoding}`：
//! * `authID` = AES-128-ECB(cmdKey→KDF16("AES Auth ID Encryption")) 作用于
//!   `time(8) || rand(4) || crc32(前 12 字节)`。
//! * 请求头明文 = `version(1) iv(16) key(16) respHdr(1) option(1)
//!   padLen<<4|security(1) reserved(1) cmd(1) [port(2) address] pad(n) fnv1a(4)`，
//!   封装为 `[len:2+16 以 AAD=authID 封装][nonce8][payload 以 AAD=authID 封装]`。
//! * 响应头用 `sha256(requestBodyKey/IV)[..16]` 派生的密钥封装，
//!   AAD 为空，格式为 `[len][payload]`。
//! * body 分块 `[size][payload+tag][明文填充]`：`ChunkMasking` 时 size 由 SHAKE128(iv) 掩码，
//!   `GlobalPadding` 时填充取自同一条 SHAKE 流，
//!   `AuthenticatedLength` 时 size 本身也被 AEAD 封装。

use std::io;

use aes::cipher::{BlockEncrypt, KeyInit};
use md5::{Digest as _, Md5};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM, CHACHA20_POLY1305};
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::Shake128;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

// ---------------------------------------------------------------------------
// 与 Go 保持一致的 KDF
// ---------------------------------------------------------------------------

const KDF_SALT: &[u8] = b"VMess AEAD KDF";

pub const K_AUTH_ID: &[u8] = b"AES Auth ID Encryption";
pub const K_HDR_LEN_KEY: &[u8] = b"VMess Header AEAD Key_Length";
pub const K_HDR_LEN_IV: &[u8] = b"VMess Header AEAD Nonce_Length";
pub const K_HDR_KEY: &[u8] = b"VMess Header AEAD Key";
pub const K_HDR_IV: &[u8] = b"VMess Header AEAD Nonce";
pub const K_RESP_LEN_KEY: &[u8] = b"AEAD Resp Header Len Key";
pub const K_RESP_LEN_IV: &[u8] = b"AEAD Resp Header Len IV";
pub const K_RESP_KEY: &[u8] = b"AEAD Resp Header Key";
pub const K_RESP_IV: &[u8] = b"AEAD Resp Header IV";

mod kdf {
    //! 当哈希工厂一直返回**同一个**对象时（`vmessaead.KDF` 就是这样嵌套
    //! `hmac.New` 的），忠实模拟 Go 的 `crypto/hmac`。
    //! Go 的 `Sum` 会在吸收 opad 之前重置外层哈希，于是 inner 与 outer
    //! 相同时，共享状态被清两次；`MarshalBinary` 快照
    //! 让这一点可观察。复刻同样的记账即可得到逐字节一致的输出，
    //! 已用 Go 参考程序打印的三组向量验证。

    use std::cell::RefCell;
    use std::rc::Rc;

    use sha2::{Digest, Sha256};

    pub type NodeRef = Rc<RefCell<Node>>;

    pub enum Node {
        /// 普通 sha256，吸收一组数据块。
        Sha(Vec<Vec<u8>>),
        /// HMAC；`inner`/`outer` 可能是同一个对象。
        Hmac {
            inner: NodeRef,
            outer: NodeRef,
            ipad: Vec<u8>,
            opad: Vec<u8>,
            marshaled: bool,
        },
    }

    fn sha_parts(parts: &[Vec<u8>]) -> [u8; 32] {
        let mut h = Sha256::new();
        for p in parts {
            h.update(p);
        }
        h.finalize().into()
    }

    fn marshalable(n: &NodeRef) -> bool {
        matches!(&*n.borrow(), Node::Sha(_))
    }

    fn snapshot(n: &NodeRef) -> Vec<u8> {
        match &*n.borrow() {
            Node::Sha(parts) => parts.concat(),
            Node::Hmac { .. } => Vec::new(),
        }
    }

    fn restore(n: &NodeRef, saved: &[u8]) {
        if let Node::Sha(parts) = &mut *n.borrow_mut() {
            parts.clear();
            parts.push(saved.to_vec());
        }
    }

    pub fn write(n: &NodeRef, data: &[u8]) {
        // 递归前先结束借用：inner 可能是 `n` 的兄弟节点。
        let inner = match &*n.borrow() {
            Node::Sha(_) => None,
            Node::Hmac { inner, .. } => Some(inner.clone()),
        };
        match inner {
            None => {
                if let Node::Sha(parts) = &mut *n.borrow_mut() {
                    parts.push(data.to_vec());
                }
            }
            Some(i) => write(&i, data),
        }
    }

    pub fn reset(n: &NodeRef) {
        let fields = match &*n.borrow() {
            Node::Sha(_) => None,
            Node::Hmac {
                inner,
                outer,
                ipad,
                opad,
                marshaled,
            } => Some((
                inner.clone(),
                outer.clone(),
                ipad.clone(),
                opad.clone(),
                *marshaled,
            )),
        };
        let Some((inner, outer, ipad, opad, marshaled)) = fields else {
            if let Node::Sha(parts) = &mut *n.borrow_mut() {
                parts.clear();
            }
            return;
        };
        if marshaled {
            restore(&inner, &ipad);
            return;
        }
        reset(&inner);
        write(&inner, &ipad);
        if !marshalable(&inner) {
            return;
        }
        let im = snapshot(&inner);
        reset(&outer);
        write(&outer, &opad);
        let om = snapshot(&outer);
        if let Node::Hmac {
            ipad,
            opad,
            marshaled,
            ..
        } = &mut *n.borrow_mut()
        {
            *ipad = im;
            *opad = om;
            *marshaled = true;
        }
    }

    pub fn sum(n: &NodeRef) -> [u8; 32] {
        let fields = match &*n.borrow() {
            Node::Sha(parts) => return sha_parts(parts),
            Node::Hmac {
                inner,
                outer,
                opad,
                marshaled,
                ..
            } => (inner.clone(), outer.clone(), opad.clone(), *marshaled),
        };
        let (inner, outer, opad, marshaled) = fields;
        let d = sum(&inner);
        if marshaled {
            restore(&outer, &opad);
        } else {
            reset(&outer);
            write(&outer, &opad);
        }
        write(&outer, &d);
        sum(&outer)
    }

    fn pads(key: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let mut k = key.to_vec();
        if k.len() > 64 {
            k = Sha256::digest(&k).to_vec();
        }
        k.resize(64, 0);
        let ipad = k.iter().map(|b| b ^ 0x36).collect();
        let opad = k.iter().map(|b| b ^ 0x5c).collect();
        (ipad, opad)
    }

    fn new_hmac(inner: NodeRef, outer: NodeRef, key: &[u8]) -> NodeRef {
        let (ipad, opad) = pads(key);
        write(&inner, &ipad);
        Rc::new(RefCell::new(Node::Hmac {
            inner,
            outer,
            ipad,
            opad,
            marshaled: false,
        }))
    }

    pub fn kdf(key: &[u8], path: &[&[u8]]) -> [u8; 32] {
        let first = Rc::new(RefCell::new(Node::Sha(Vec::new())));
        let second = Rc::new(RefCell::new(Node::Sha(Vec::new())));
        let mut h = new_hmac(first, second, super::KDF_SALT);
        for v in path {
            // Go 用同一个工厂嵌套时，inner 和 outer 拿到的是同一个 HMAC，
            // 也就是同一个共享对象。
            h = new_hmac(h.clone(), h.clone(), v);
        }
        write(&h, key);
        sum(&h)
    }

    #[cfg(test)]
    mod pads_gap_tests {
        use super::*;

        #[test]
        fn pads_short_key_xor_and_zero_padding() {
            let (ipad, opad) = pads(b"key");
            assert_eq!(ipad.len(), 64);
            assert_eq!(opad.len(), 64);
            // "key" = 6b 65 79；分别异或 0x36 / 0x5c。
            assert_eq!(&ipad[..3], &[0x5d, 0x53, 0x4f]);
            assert_eq!(&opad[..3], &[0x37, 0x39, 0x25]);
            // 补零区：0 XOR 0x36 = 0x36，0 XOR 0x5c = 0x5c。
            assert!(ipad[3..].iter().all(|&b| b == 0x36));
            assert!(opad[3..].iter().all(|&b| b == 0x5c));
            // ipad/opad 对应字节异或恒为 0x6a（0x36 ^ 0x5c）。
            for (i, o) in ipad.iter().zip(opad.iter()) {
                assert_eq!(i ^ o, 0x6a);
            }
        }

        #[test]
        fn pads_exact_64_bytes_skips_hash() {
            let key = [0xAAu8; 64];
            let (ipad, opad) = pads(&key);
            assert_eq!(ipad.len(), 64);
            assert_eq!(opad.len(), 64);
            assert!(ipad.iter().all(|&b| b == 0xAA ^ 0x36));
            assert!(opad.iter().all(|&b| b == 0xAA ^ 0x5c));
        }

        #[test]
        fn pads_long_key_hashes_then_pads() {
            let key = [0x11u8; 100]; // 超过 64 字节：先 SHA256（32B）再补零到 64。
            let (ipad, opad) = pads(&key);
            assert_eq!(ipad.len(), 64);
            assert_eq!(opad.len(), 64);
            let digest = Sha256::digest(key);
            for i in 0..32 {
                assert_eq!(ipad[i], digest[i] ^ 0x36);
                assert_eq!(opad[i], digest[i] ^ 0x5c);
            }
            // 摘要之后的补零区。
            assert!(ipad[32..].iter().all(|&b| b == 0x36));
            assert!(opad[32..].iter().all(|&b| b == 0x5c));
        }
    }
}

pub fn kdf(key: &[u8], path: &[&[u8]]) -> [u8; 32] {
    kdf::kdf(key, path)
}

pub fn kdf16(key: &[u8], path: &[&[u8]]) -> [u8; 16] {
    let r = kdf(key, path);
    let mut out = [0u8; 16];
    out.copy_from_slice(&r[..16]);
    out
}

// ---------------------------------------------------------------------------
// 小工具
// ---------------------------------------------------------------------------

pub fn cmd_key(uuid: &[u8; 16]) -> [u8; 16] {
    let mut h = Md5::new();
    h.update(uuid);
    h.update(b"c48619fe-8f02-49e0-b9e9-edf763e17e21");
    h.finalize().into()
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xffff_ffff;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

fn fnv1a32(data: &[u8]) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    for &b in data {
        h ^= b as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

fn aes128_ecb_encrypt(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    let cipher = aes::Aes128::new(key.into());
    let mut b = aes::Block::clone_from_slice(block);
    cipher.encrypt_block(&mut b);
    b.into()
}

fn aes128_ecb_decrypt(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    use aes::cipher::BlockDecrypt;
    let cipher = aes::Aes128::new(key.into());
    let mut b = aes::Block::clone_from_slice(block);
    cipher.decrypt_block(&mut b);
    b.into()
}

/// VMess 使用的 AEAD（头部 AES-128-GCM，
/// body 用 AES-128-GCM 或 ChaCha20-Poly1305）。ring 已是依赖，两种变体都放在这里。
#[derive(Clone)]
pub struct AeadCipher {
    key: LessSafeKey,
}

impl std::fmt::Debug for AeadCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AeadCipher")
    }
}

impl AeadCipher {
    pub fn aes128_gcm(key: &[u8; 16]) -> io::Result<Self> {
        let k = UnboundKey::new(&AES_128_GCM, key).map_err(|_| invalid("aes-gcm key"))?;
        Ok(AeadCipher {
            key: LessSafeKey::new(k),
        })
    }

    pub fn chacha20_poly1305(key: &[u8; 32]) -> io::Result<Self> {
        let k = UnboundKey::new(&CHACHA20_POLY1305, key).map_err(|_| invalid("chacha key"))?;
        Ok(AeadCipher {
            key: LessSafeKey::new(k),
        })
    }

    fn seal(&self, nonce: &[u8], plain: &[u8], aad: &[u8]) -> io::Result<Vec<u8>> {
        let n = Nonce::assume_unique_for_key(nonce.try_into().map_err(|_| invalid("nonce"))?);
        let mut in_out = plain.to_vec();
        self.key
            .seal_in_place_append_tag(n, Aad::from(aad), &mut in_out)
            .map_err(|_| invalid("seal"))?;
        Ok(in_out)
    }

    fn open(&self, nonce: &[u8], cipher: &[u8], aad: &[u8]) -> io::Result<Vec<u8>> {
        let n = Nonce::assume_unique_for_key(nonce.try_into().map_err(|_| invalid("nonce"))?);
        let mut in_out = cipher.to_vec();
        let plain = self
            .key
            .open_in_place(n, Aad::from(aad), &mut in_out)
            .map_err(|_| invalid("open"))?;
        Ok(plain.to_vec())
    }
}

fn invalid(what: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("vmess: {what}"))
}

// ---------------------------------------------------------------------------
// authID
// ---------------------------------------------------------------------------

pub fn create_auth_id(cmd_key: &[u8; 16], time: i64) -> [u8; 16] {
    let mut buf = [0u8; 16];
    buf[..8].copy_from_slice(&(time as u64).to_be_bytes());
    let mut r = [0u8; 4];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut r);
    buf[8..12].copy_from_slice(&r);
    let crc = crc32_ieee(&buf[..12]);
    buf[12..].copy_from_slice(&crc.to_be_bytes());
    let key = kdf16(cmd_key, &[K_AUTH_ID]);
    aes128_ecb_encrypt(&key, &buf)
}

/// 解出 authID 并校验 crc；返回 `(time, rand)`。
pub fn decode_auth_id(cmd_key: &[u8; 16], auth_id: &[u8; 16]) -> Option<(i64, u32)> {
    let key = kdf16(cmd_key, &[K_AUTH_ID]);
    let plain = aes128_ecb_decrypt(&key, auth_id);
    let expect = crc32_ieee(&plain[..12]);
    let actual = u32::from_be_bytes([plain[12], plain[13], plain[14], plain[15]]);
    if expect != actual {
        return None;
    }
    let time = i64::from_be_bytes(plain[..8].try_into().unwrap());
    let rand = u32::from_be_bytes([plain[8], plain[9], plain[10], plain[11]]);
    Some((time, rand))
}

// ---------------------------------------------------------------------------
// 请求头与响应头
// ---------------------------------------------------------------------------

pub const OPT_CHUNK_STREAM: u8 = 0x01;
pub const OPT_CHUNK_MASKING: u8 = 0x04;
pub const OPT_GLOBAL_PADDING: u8 = 0x08;
pub const OPT_AUTH_LEN: u8 = 0x10;

// 线上取值遵循 xray 的 `protocol.SecurityType` 枚举。
pub const SEC_UNKNOWN: u8 = 0x00;
pub const SEC_AUTO: u8 = 0x02;
pub const SEC_AES128_GCM: u8 = 0x03;
pub const SEC_CHACHA20: u8 = 0x04;
pub const SEC_NONE: u8 = 0x05;
pub const SEC_ZERO: u8 = 0x06;

pub const CMD_TCP: u8 = 0x01;
pub const CMD_UDP: u8 = 0x02;
pub const CMD_MUX: u8 = 0x03;

/// 客户端在整个连接生命周期内保存的内容。
#[derive(Clone, Debug)]
pub struct SessionKeys {
    pub cmd_key: [u8; 16],
    pub body_key: [u8; 16],
    pub body_iv: [u8; 16],
    pub response_header: u8,
    pub response_body_key: [u8; 16],
    pub response_body_iv: [u8; 16],
}

fn write_addr(out: &mut Vec<u8>, host: &str, port: u16) {
    out.extend_from_slice(&port.to_be_bytes());
    match host.parse::<std::net::Ipv4Addr>() {
        Ok(ip) => {
            out.push(1);
            out.extend_from_slice(&ip.octets());
        }
        Err(_) => match host.parse::<std::net::Ipv6Addr>() {
            Ok(ip) => {
                out.push(3);
                out.extend_from_slice(&ip.octets());
            }
            Err(_) => {
                out.push(2);
                out.push(host.len() as u8);
                out.extend_from_slice(host.as_bytes());
            }
        },
    }
}

fn read_addr(buf: &[u8]) -> Option<(String, u16, usize)> {
    if buf.len() < 3 {
        return None;
    }
    let port = u16::from_be_bytes([buf[0], buf[1]]);
    let atyp = buf[2];
    match atyp {
        1 if buf.len() >= 3 + 4 => {
            let ip = std::net::Ipv4Addr::new(buf[3], buf[4], buf[5], buf[6]);
            Some((ip.to_string(), port, 7))
        }
        3 if buf.len() >= 3 + 16 => {
            let mut o = [0u8; 16];
            o.copy_from_slice(&buf[3..19]);
            Some((std::net::Ipv6Addr::from(o).to_string(), port, 19))
        }
        2 if buf.len() >= 4 => {
            let n = buf[3] as usize;
            if buf.len() < 4 + n {
                return None;
            }
            Some((
                String::from_utf8_lossy(&buf[4..4 + n]).to_string(),
                port,
                4 + n,
            ))
        }
        _ => None,
    }
}

pub struct RequestHeader {
    pub body_key: [u8; 16],
    pub body_iv: [u8; 16],
    pub response_header: u8,
    pub option: u8,
    pub security: u8,
    pub command: u8,
    pub host: String,
    pub port: u16,
}

impl RequestHeader {
    /// 封装前的完整明文：先是静态部分，然后 `port || address`、填充、
    /// fnv1a 校验和。
    fn plaintext(&self) -> Vec<u8> {
        let padding_len = rand::random::<u8>() % 16;
        let mut out = Vec::with_capacity(64);
        out.push(1u8); // version
        out.extend_from_slice(&self.body_iv);
        out.extend_from_slice(&self.body_key);
        out.push(self.response_header);
        out.push(self.option);
        out.push((padding_len << 4) | (self.security & 0x0f));
        out.push(0);
        out.push(self.command);
        if self.command != 3 {
            write_addr(&mut out, &self.host, self.port);
        }
        for _ in 0..padding_len {
            out.push(rand::random());
        }
        let hash = fnv1a32(&out);
        out.extend_from_slice(&hash.to_be_bytes());
        out
    }
}

/// 构造并封装请求头（`SealVMessAEADHeader`）。
pub fn seal_request_header(cmd_key: &[u8; 16], header: &RequestHeader) -> Vec<u8> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let auth_id = create_auth_id(cmd_key, now);
    let plaintext = header.plaintext();

    let mut nonce = [0u8; 8];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut nonce);
    // Go 把 `string(authID[:])` 直接送进 KDF，也就是原始 16 字节
    // 的值，而不是它的十六进制形式。
    let len_key = kdf16(cmd_key, &[K_HDR_LEN_KEY, &auth_id, &nonce]);
    let len_iv = kdf(cmd_key, &[K_HDR_LEN_IV, &auth_id, &nonce]);
    let len_aead = AeadCipher::aes128_gcm(&len_key).expect("header len key");
    let len_plain = (plaintext.len() as u16).to_be_bytes();
    let len_cipher = len_aead
        .seal(&len_iv[..12], &len_plain, &auth_id)
        .expect("seal header length");

    let key = kdf16(cmd_key, &[K_HDR_KEY, &auth_id, &nonce]);
    let iv = kdf(cmd_key, &[K_HDR_IV, &auth_id, &nonce]);
    let aead = AeadCipher::aes128_gcm(&key).expect("header key");
    let cipher = aead
        .seal(&iv[..12], &plaintext, &auth_id)
        .expect("seal header");

    let mut out = Vec::with_capacity(16 + 18 + 8 + cipher.len());
    out.extend_from_slice(&auth_id);
    out.extend_from_slice(&len_cipher);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&cipher);
    out
}

/// 服务端视角：给定已从套接字读到的 16 字节 authID，解开头部的
/// 剩余封装。
/// 官方 vmess AEAD 失败时会 drain 的文本（`server.go`：`errors.New("AEAD read failed").Base(errorReason)`，
/// 内层是 Go GCM 的 `cipher: message authentication failed`）。
pub const AEAD_READ_FAILED: &str = "cipher: message authentication failed";
/// 读不满固定头时的内层错误（`io.ErrUnexpectedEOF`，`shouldDrain=false` → `AEAD read failed, drain skipped`）。
pub const AEAD_UNEXPECTED_EOF: &str = "unexpected EOF";

fn aead_failed() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, AEAD_READ_FAILED)
}

async fn read_exact_eof<S: AsyncRead + Unpin>(stream: &mut S, buf: &mut [u8]) -> io::Result<()> {
    stream
        .read_exact(buf)
        .await
        .map(|_| ())
        .map_err(|_| io::Error::new(io::ErrorKind::UnexpectedEof, AEAD_UNEXPECTED_EOF))
}

pub async fn open_request_header<S: AsyncRead + Unpin>(
    stream: &mut S,
    cmd_key: &[u8; 16],
    auth_id: &[u8; 16],
) -> io::Result<(RequestHeader, u64)> {
    let mut len_cipher = [0u8; 18];
    read_exact_eof(stream, &mut len_cipher).await?;
    let mut nonce = [0u8; 8];
    read_exact_eof(stream, &mut nonce).await?;
    let len_key = kdf16(cmd_key, &[K_HDR_LEN_KEY, auth_id, &nonce]);
    let len_iv = kdf(cmd_key, &[K_HDR_LEN_IV, auth_id, &nonce]);
    let len_aead = AeadCipher::aes128_gcm(&len_key)?;
    // 官方 `OpenVMessAEADHeader` 的 `erropenAEAD` 由 GCM 直接给出
    // `cipher: message authentication failed`；这个分支 `shouldDrain=true`。
    let len_plain = len_aead
        .open(&len_iv[..12], &len_cipher, auth_id)
        .map_err(|_| aead_failed())?;
    if len_plain.len() != 2 {
        return Err(invalid("header length"));
    }
    let length = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;

    let key = kdf16(cmd_key, &[K_HDR_KEY, auth_id, &nonce]);
    let iv = kdf(cmd_key, &[K_HDR_IV, auth_id, &nonce]);
    let aead = AeadCipher::aes128_gcm(&key)?;
    let mut cipher = vec![0u8; length + 16];
    read_exact_eof(stream, &mut cipher).await?;
    let plain = aead
        .open(&iv[..12], &cipher, auth_id)
        .map_err(|_| aead_failed())?;
    // 请求头在线上占的字节数：长度密文 18 + nonce 8 + 密文头 length+16。
    // 官方 `inbound>>>tag>>>traffic>>>uplink` 含这一段（不含前面的 16 字节 authID）。
    let read = 18 + 8 + (length + 16) as u64;
    let hdr = parse_request_plaintext(&plain).ok_or_else(|| invalid("request header"))?;
    Ok((hdr, read))
}

fn parse_request_plaintext(buf: &[u8]) -> Option<RequestHeader> {
    if buf.len() < 38 {
        return None;
    }
    let mut body_iv = [0u8; 16];
    body_iv.copy_from_slice(&buf[1..17]);
    let mut body_key = [0u8; 16];
    body_key.copy_from_slice(&buf[17..33]);
    let response_header = buf[33];
    let option = buf[34];
    let padding_len = (buf[35] >> 4) as usize;
    let security = buf[35] & 0x0f;
    let command = buf[37];

    let (host, port, consumed) = if command == 3 {
        ("v1.mux.cool".to_string(), 0u16, 0usize)
    } else {
        read_addr(&buf[38..])?
    };
    let expect = 38 + consumed + padding_len + 4;
    if buf.len() < expect {
        return None;
    }
    let hash = fnv1a32(&buf[..expect - 4]);
    let actual = u32::from_be_bytes([
        buf[expect - 4],
        buf[expect - 3],
        buf[expect - 2],
        buf[expect - 1],
    ]);
    if hash != actual {
        return None;
    }
    Some(RequestHeader {
        body_key,
        body_iv,
        response_header,
        option,
        security,
        command,
        host,
        port,
    })
}

/// 响应头，用 `sha256` 派生的密钥封装（`EncodeResponseHeader`）。
pub fn seal_response_header(
    body_key: &[u8; 16],
    body_iv: &[u8; 16],
    response_header: u8,
    option: u8,
) -> Vec<u8> {
    let keys = response_keys(body_key, body_iv);
    let payload = vec![response_header, option, 0x00, 0x00];

    let len_key = kdf16(&keys.0, &[K_RESP_LEN_KEY]);
    let len_iv = kdf(&keys.1, &[K_RESP_LEN_IV]);
    let len_aead = AeadCipher::aes128_gcm(&len_key).expect("resp len key");
    let len_cipher = len_aead
        .seal(&len_iv[..12], &(payload.len() as u16).to_be_bytes(), &[])
        .expect("seal resp len");

    let key = kdf16(&keys.0, &[K_RESP_KEY]);
    let iv = kdf(&keys.1, &[K_RESP_IV]);
    let aead = AeadCipher::aes128_gcm(&key).expect("resp key");
    let cipher = aead.seal(&iv[..12], &payload, &[]).expect("seal resp");

    let mut out = Vec::with_capacity(len_cipher.len() + cipher.len());
    out.extend_from_slice(&len_cipher);
    out.extend_from_slice(&cipher);
    out
}

fn response_keys(body_key: &[u8; 16], body_iv: &[u8; 16]) -> ([u8; 16], [u8; 16]) {
    use sha2::{Digest, Sha256};
    let mut k = [0u8; 16];
    k.copy_from_slice(&Sha256::digest(body_key)[..16]);
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&Sha256::digest(body_iv)[..16]);
    (k, iv)
}

fn open_response_header(
    body_key: &[u8; 16],
    body_iv: &[u8; 16],
    len_cipher: &[u8],
    payload_cipher: &[u8],
) -> Option<Vec<u8>> {
    let keys = response_keys(body_key, body_iv);
    let len_key = kdf16(&keys.0, &[K_RESP_LEN_KEY]);
    let len_iv = kdf(&keys.1, &[K_RESP_LEN_IV]);
    let len_aead = AeadCipher::aes128_gcm(&len_key).ok()?;
    let plain_len = len_aead.open(&len_iv[..12], len_cipher, &[]).ok()?;
    if plain_len.len() != 2 {
        return None;
    }
    let want = u16::from_be_bytes([plain_len[0], plain_len[1]]) as usize;
    if payload_cipher.len() != want + 16 {
        return None;
    }
    let key = kdf16(&keys.0, &[K_RESP_KEY]);
    let iv = kdf(&keys.1, &[K_RESP_IV]);
    let aead = AeadCipher::aes128_gcm(&key).ok()?;
    aead.open(&iv[..12], payload_cipher, &[]).ok()
}

// ---------------------------------------------------------------------------
// body 分帧
// ---------------------------------------------------------------------------

struct ShakeMask {
    reader: sha3::Shake128Reader,
}

impl ShakeMask {
    fn new(seed: &[u8; 16]) -> Self {
        let mut h = Shake128::default();
        h.update(seed);
        ShakeMask {
            reader: h.finalize_xof(),
        }
    }

    fn next16(&mut self) -> u16 {
        let mut b = [0u8; 2];
        self.reader.read(&mut b);
        u16::from_be_bytes(b)
    }
}

/// `GenerateChunkNonce`：把大端计数器拼进 IV 的前几个字节。
struct ChunkNonce {
    iv: [u8; 16],
    count: u16,
}

impl ChunkNonce {
    fn new(iv: &[u8; 16]) -> Self {
        ChunkNonce { iv: *iv, count: 0 }
    }

    fn next(&mut self) -> [u8; 12] {
        let mut c = self.iv;
        c[..2].copy_from_slice(&self.count.to_be_bytes());
        self.count = self.count.wrapping_add(1);
        let mut out = [0u8; 12];
        out.copy_from_slice(&c[..12]);
        out
    }
}

fn chacha_key(body_key: &[u8; 16]) -> [u8; 32] {
    let t = Md5::digest(body_key);
    let mut key = [0u8; 32];
    key[..16].copy_from_slice(&t);
    let t2 = Md5::digest(&key[..16]);
    key[16..].copy_from_slice(&t2);
    key
}

struct SecCipher {
    aead: AeadCipher,
    overhead: usize,
}

fn sec_cipher(security: u8, key: &[u8; 16]) -> io::Result<Option<SecCipher>> {
    match security {
        SEC_AES128_GCM => Ok(Some(SecCipher {
            aead: AeadCipher::aes128_gcm(key)?,
            overhead: 16,
        })),
        SEC_CHACHA20 => Ok(Some(SecCipher {
            aead: AeadCipher::chacha20_poly1305(&chacha_key(key))?,
            overhead: 16,
        })),
        SEC_NONE | SEC_ZERO | SEC_UNKNOWN => Ok(None),
        SEC_AUTO => Ok(Some(SecCipher {
            aead: AeadCipher::aes128_gcm(key)?,
            overhead: 16,
        })),
        _ => Err(invalid("security type")),
    }
}

/// 分块写入器。
///
/// * security 为 `none` 且 `ChunkStream` → `[掩码后的 len][payload]`，无填充
///   （xray 的 `ChunkStreamWriter` 在该模式下忽略填充生成器）。
/// * security 为 `none` 且不分块 → 原样透传。
/// * AEAD 类 security → `[len][payload+tag][明文填充]`，填充长度
///   与 size 掩码取自同一条 SHAKE128 流，先取填充。
pub struct BodyWriter {
    chunk_stream: bool,
    plain: bool,
    mask: Option<ShakeMask>,
    padding: bool,
    auth_len: bool,
    cipher: Option<SecCipher>,
    len_cipher: Option<AeadCipher>,
    nonce: ChunkNonce,
    len_nonce: ChunkNonce,
}

impl BodyWriter {
    pub fn new(security: u8, key: &[u8; 16], iv: &[u8; 16], option: u8) -> io::Result<Self> {
        Self::new_with_len(security, key, iv, key, iv, option)
    }

    /// 响应方向用**请求**的 body key/IV 认证其分块长度（官方
    /// `DecodeResponseBody` / `EncodeResponseBody` 会派生
    /// `KDF16(requestBodyKey, "auth_len")`），因此长度密钥
    /// 必须显式传入。
    pub fn new_with_len(
        security: u8,
        key: &[u8; 16],
        iv: &[u8; 16],
        len_key: &[u8; 16],
        len_iv: &[u8; 16],
        option: u8,
    ) -> io::Result<Self> {
        let chunk_stream = option & OPT_CHUNK_STREAM != 0;
        let cipher = sec_cipher(security, key)?;
        let auth_len = option & OPT_AUTH_LEN != 0 && cipher.is_some();
        let len_cipher = if auth_len {
            let k = kdf16(len_key, &[b"auth_len"]);
            Some(if security == SEC_CHACHA20 {
                AeadCipher::chacha20_poly1305(&chacha_key(&k))?
            } else {
                AeadCipher::aes128_gcm(&k)?
            })
        } else {
            None
        };
        Ok(BodyWriter {
            chunk_stream,
            plain: cipher.is_none() && !chunk_stream,
            mask: if option & OPT_CHUNK_MASKING != 0 {
                Some(ShakeMask::new(iv))
            } else {
                None
            },
            padding: option & OPT_GLOBAL_PADDING != 0 && cipher.is_some(),
            auth_len,
            cipher,
            len_cipher,
            nonce: ChunkNonce::new(iv),
            len_nonce: ChunkNonce::new(len_iv),
        })
    }

    fn mask_next(&mut self) -> u16 {
        self.mask.as_mut().map(|m| m.next16()).unwrap_or(0)
    }

    pub async fn write_chunk<S: AsyncWrite + Unpin>(
        &mut self,
        stream: &mut S,
        data: &[u8],
    ) -> io::Result<()> {
        if self.plain {
            return stream.write_all(data).await;
        }
        if self.chunk_stream && self.cipher.is_none() {
            let mask = self.mask_next();
            let size = data.len() as u16;
            let mut head = Vec::with_capacity(2);
            head.extend_from_slice(&(size ^ mask).to_be_bytes());
            stream.write_all(&head).await?;
            return stream.write_all(data).await;
        }

        // 顺序有讲究：xray 先取填充，再取 size 掩码。
        let pad = if self.padding {
            (self.mask_next() % 64) as usize
        } else {
            0
        };
        let mask = if self.auth_len { 0 } else { self.mask_next() };
        let cipher = self.cipher.as_ref().expect("aead writer without cipher");
        let overhead = cipher.overhead;
        let total = data.len() + overhead + pad;
        let nonce = self.nonce.next();
        let body = cipher.aead.seal(&nonce, data, &[])?;

        let mut out = Vec::with_capacity(2 + body.len() + pad);
        match &self.len_cipher {
            Some(lc) => {
                let ln = self.len_nonce.next();
                let sealed = lc.seal(&ln, &((total - overhead) as u16).to_be_bytes(), &[])?;
                out.extend_from_slice(&sealed);
            }
            None => {
                out.extend_from_slice(&((total as u16) ^ mask).to_be_bytes());
            }
        }
        out.extend_from_slice(&body);
        for _ in 0..pad {
            out.push(rand::random());
        }
        stream.write_all(&out).await
    }
}

/// [`BodyWriter`] 的读取侧对应实现。
pub struct BodyReader {
    chunk_stream: bool,
    plain: bool,
    mask: Option<ShakeMask>,
    padding: bool,
    auth_len: bool,
    cipher: Option<SecCipher>,
    len_cipher: Option<AeadCipher>,
    nonce: ChunkNonce,
    len_nonce: ChunkNonce,
    done: bool,
}

impl BodyReader {
    pub fn new(security: u8, key: &[u8; 16], iv: &[u8; 16], option: u8) -> io::Result<Self> {
        Self::new_with_len(security, key, iv, key, iv, option)
    }

    /// 见 [`BodyWriter::new_with_len`]：响应读取方用请求的
    /// body key/IV 处理认证长度，解密 body 则用
    /// 响应密钥。
    pub fn new_with_len(
        security: u8,
        key: &[u8; 16],
        iv: &[u8; 16],
        len_key: &[u8; 16],
        len_iv: &[u8; 16],
        option: u8,
    ) -> io::Result<Self> {
        let w = BodyWriter::new_with_len(security, key, iv, len_key, len_iv, option)?;
        Ok(BodyReader {
            chunk_stream: w.chunk_stream,
            plain: w.plain,
            mask: w.mask,
            padding: w.padding,
            auth_len: w.auth_len,
            cipher: w.cipher,
            len_cipher: w.len_cipher,
            nonce: ChunkNonce::new(iv),
            len_nonce: ChunkNonce::new(len_iv),
            done: false,
        })
    }

    fn mask_next(&mut self) -> u16 {
        self.mask.as_mut().map(|m| m.next16()).unwrap_or(0)
    }

    /// 读取一块到 `out`。走到干净的结束标记时返回 `Ok(false)`。
    pub async fn read_chunk<S: AsyncRead + Unpin>(
        &mut self,
        stream: &mut S,
        out: &mut Vec<u8>,
    ) -> io::Result<bool> {
        if self.done {
            return Ok(false);
        }
        if self.plain {
            let mut buf = vec![0u8; 16 * 1024];
            let n = stream.read(&mut buf).await?;
            if n == 0 {
                self.done = true;
                return Ok(false);
            }
            out.extend_from_slice(&buf[..n]);
            return Ok(true);
        }

        let overhead = self.cipher.as_ref().map(|c| c.overhead).unwrap_or(0);
        // 填充先于 size 掩码从 SHAKE 流中消费
        let pad = if self.padding {
            (self.mask_next() % 64) as usize
        } else {
            0
        };
        let size = if let Some(lc) = &self.len_cipher {
            let mut head = [0u8; 18];
            stream.read_exact(&mut head).await?;
            let ln = self.len_nonce.next();
            let plain = lc.open(&ln, &head, &[])?;
            u16::from_be_bytes([plain[0], plain[1]]) as usize + overhead
        } else {
            let mut head = [0u8; 2];
            stream.read_exact(&mut head).await?;
            let mask = self.mask_next();
            (u16::from_be_bytes(head) ^ mask) as usize
        };

        if size == overhead + pad {
            self.done = true;
            return Ok(false);
        }
        if size < overhead + pad || size > 16384 {
            return Err(invalid("chunk size"));
        }
        let mut raw = vec![0u8; size];
        let mut got = 0usize;
        while got < size {
            let n = stream.read(&mut raw[got..]).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "vmess: body eof",
                ));
            }
            got += n;
        }
        let payload = &raw[..size - pad];
        let body = match &self.cipher {
            Some(c) => {
                let nonce = self.nonce.next();
                c.aead
                    .open(&nonce, payload, &[])
                    .map_err(|_| invalid("open"))?
            }
            None => payload.to_vec(),
        };
        out.extend_from_slice(&body);
        Ok(true)
    }
}

/// 客户端会话的请求 option 字节。`AuthenticatedLength` 来自
/// 用户的 `experiments` 字符串，对应官方 `TestsEnabled`。
pub fn body_option(security: u8, experiments: Option<&str>) -> u8 {
    let mut option = OPT_CHUNK_STREAM | OPT_CHUNK_MASKING;
    if security != SEC_NONE {
        option |= OPT_GLOBAL_PADDING;
    }
    if experiments
        .map(|e| e.contains("AuthenticatedLength"))
        .unwrap_or(false)
    {
        option |= OPT_AUTH_LEN;
    }
    option
}

/// 客户端握手：写出请求头并返回会话密钥。
pub async fn client_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    cmd_key: &[u8; 16],
    host: &str,
    port: u16,
    security: u8,
    option: u8,
    command: u8,
) -> io::Result<SessionKeys> {
    let body_key: [u8; 16] = rand::random();
    let body_iv: [u8; 16] = rand::random();
    let response_header: u8 = rand::random();
    let header = RequestHeader {
        body_key,
        body_iv,
        response_header,
        option,
        security,
        command,
        host: host.to_string(),
        port,
    };
    let sealed = seal_request_header(cmd_key, &header);
    stream.write_all(&sealed).await?;
    stream.flush().await?;
    let (response_body_key, response_body_iv) = response_keys(&body_key, &body_iv);
    Ok(SessionKeys {
        cmd_key: *cmd_key,
        body_key,
        body_iv,
        response_header,
        response_body_key,
        response_body_iv,
    })
}

/// 读取并校验封装后的响应头。
pub async fn read_response_header<S: AsyncRead + Unpin>(
    stream: &mut S,
    keys: &SessionKeys,
) -> io::Result<()> {
    let mut len_cipher = [0u8; 18];
    stream.read_exact(&mut len_cipher).await?;
    let len_plain_key = kdf16(&keys.response_body_key, &[K_RESP_LEN_KEY]);
    let len_iv = kdf(&keys.response_body_iv, &[K_RESP_LEN_IV]);
    let len_aead = AeadCipher::aes128_gcm(&len_plain_key)?;
    let plain_len = len_aead.open(&len_iv[..12], &len_cipher, &[])?;
    let want = u16::from_be_bytes([plain_len[0], plain_len[1]]) as usize;
    let mut payload = vec![0u8; want + 16];
    stream.read_exact(&mut payload).await?;
    let key = kdf16(&keys.response_body_key, &[K_RESP_KEY]);
    let iv = kdf(&keys.response_body_iv, &[K_RESP_IV]);
    let aead = AeadCipher::aes128_gcm(&key)?;
    let plain = aead.open(&iv[..12], &payload, &[])?;
    if plain.first() != Some(&keys.response_header) {
        return Err(invalid("response header mismatch"));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 测试
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 16] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f,
    ];

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn kdf_matches_go_vectors() {
        assert_eq!(
            hex(&kdf16(&KEY, &[K_AUTH_ID])),
            "9fa4289c41650861a45b34aeab3879fe"
        );
        assert_eq!(
            hex(&kdf16(&KEY, &[K_HDR_KEY, b"aaaaaaaaaaaaaaaa", b"bbbbbbbb"])),
            "bb5f8fc509713bda5197a450b9601048"
        );
        assert_eq!(
            hex(&kdf(&KEY, &[K_HDR_IV, b"aaaaaaaaaaaaaaaa", b"bbbbbbbb"])[..12]),
            "e5c5bd86a3527cca9fae564f"
        );
    }

    #[test]
    fn auth_id_round_trips() {
        let mut uuid = [0u8; 16];
        uuid.iter_mut().enumerate().for_each(|(i, b)| *b = i as u8);
        let key = cmd_key(&uuid);
        let id = create_auth_id(&key, 1_700_000_000);
        let (t, _) = decode_auth_id(&key, &id).expect("decodes");
        assert_eq!(t, 1_700_000_000);
    }

    #[tokio::test]
    async fn batch421_open_header_maps_aead_and_eof_texts() {
        use tokio::io::AsyncWriteExt as _;
        // 读不满长度段（18 字节）→ `unexpected EOF`（官方 `AEAD read failed, drain skipped` 的内层）。
        let (mut a, mut b) = tokio::io::duplex(64);
        a.write_all(&[0u8; 5]).await.unwrap();
        drop(a);
        let err = match open_request_header(&mut b, &KEY, &[7u8; 16]).await {
            Err(e) => e,
            Ok(_) => panic!("短首包应当失败"),
        };
        assert_eq!(err.to_string(), AEAD_UNEXPECTED_EOF);
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);

        // 长度段密文是垃圾 → GCM 认证失败（官方 `AEAD read failed` 的内层）。
        let (mut a, mut b) = tokio::io::duplex(128);
        a.write_all(&[0x5au8; 18]).await.unwrap();
        a.write_all(&[0x11u8; 8]).await.unwrap();
        drop(a);
        let err = match open_request_header(&mut b, &KEY, &[7u8; 16]).await {
            Err(e) => e,
            Ok(_) => panic!("垃圾长度段应当失败"),
        };
        assert_eq!(err.to_string(), AEAD_READ_FAILED);
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn authenticated_length_option_flags() {
        let key = [3u8; 16];
        let iv = [4u8; 16];
        let opt = body_option(SEC_AES128_GCM, Some("AuthenticatedLength"));
        assert_ne!(opt & OPT_AUTH_LEN, 0);
        assert_ne!(opt & OPT_CHUNK_STREAM, 0);
        assert_ne!(opt & OPT_CHUNK_MASKING, 0);
        assert_ne!(opt & OPT_GLOBAL_PADDING, 0);
        let w = BodyWriter::new(SEC_AES128_GCM, &key, &iv, opt).expect("writer");
        assert!(w.auth_len && w.len_cipher.is_some());
        // AEAD 长度密钥必须与 body 密钥的派生方式不同。
        let r = BodyReader::new(SEC_AES128_GCM, &key, &iv, opt).expect("reader");
        assert!(r.auth_len);
        // 其它实验项不应把长度路径打开。
        let plain_opt = body_option(SEC_AES128_GCM, Some("NoTerminationSignal"));
        assert_eq!(plain_opt & OPT_AUTH_LEN, 0);
        assert!(
            !BodyWriter::new(SEC_AES128_GCM, &key, &iv, plain_opt)
                .unwrap()
                .auth_len
        );
        // security 为 `none` 时该位仍会被通告（官方由账号决定），
        // 但两侧都会退回普通长度路径，因为
        // AEAD 长度加密只对 AEAD 类 security 接通。
        let none_opt = body_option(SEC_NONE, Some("AuthenticatedLength"));
        assert_ne!(none_opt & OPT_AUTH_LEN, 0);
        assert!(
            !BodyWriter::new(SEC_NONE, &key, &iv, none_opt)
                .unwrap()
                .auth_len
        );
    }

    #[test]
    fn request_header_round_trips() {
        let mut uuid = [0xffu8; 16];
        uuid[0] = 1;
        let key = cmd_key(&uuid);
        let header = RequestHeader {
            body_key: [7u8; 16],
            body_iv: [9u8; 16],
            response_header: 0x5a,
            option: OPT_CHUNK_STREAM | OPT_CHUNK_MASKING,
            security: SEC_AES128_GCM,
            command: CMD_TCP,
            host: "example.com".into(),
            port: 443,
        };
        let sealed = seal_request_header(&key, &header);
        let auth_id: [u8; 16] = sealed[..16].try_into().unwrap();
        assert!(decode_auth_id(&key, &auth_id).unwrap().0 > 0);

        // 用异步路径相同的底层原语同步重开一次。
        let len_cipher = &sealed[16..34];
        let nonce: [u8; 8] = sealed[34..42].try_into().unwrap();
        let len_key = kdf16(&key, &[K_HDR_LEN_KEY, &auth_id, &nonce]);
        let len_iv = kdf(&key, &[K_HDR_LEN_IV, &auth_id, &nonce]);
        let len_aead = AeadCipher::aes128_gcm(&len_key).unwrap();
        let plain_len = len_aead.open(&len_iv[..12], len_cipher, &auth_id).unwrap();
        let len = u16::from_be_bytes([plain_len[0], plain_len[1]]) as usize;
        let payload = &sealed[42..42 + len + 16];
        let hkey = kdf16(&key, &[K_HDR_KEY, &auth_id, &nonce]);
        let hiv = kdf(&key, &[K_HDR_IV, &auth_id, &nonce]);
        let aead = AeadCipher::aes128_gcm(&hkey).unwrap();
        let plain = aead.open(&hiv[..12], payload, &auth_id).unwrap();
        let parsed = parse_request_plaintext(&plain).expect("parses");
        assert_eq!(parsed.host, "example.com");
        assert_eq!(parsed.port, 443);
        assert_eq!(parsed.body_key, [7u8; 16]);
        assert_eq!(parsed.security, SEC_AES128_GCM);
    }

    #[test]
    fn response_header_matches_go() {
        let bk = [3u8; 16];
        let biv = [4u8; 16];
        let (k, iv) = response_keys(&bk, &biv);
        eprintln!("lenKey {}", hex(&kdf16(&k, &[K_RESP_LEN_KEY])));
        eprintln!("lenIV  {}", hex(&kdf(&iv, &[K_RESP_LEN_IV])[..12]));
        eprintln!("pKey   {}", hex(&kdf16(&k, &[K_RESP_KEY])));
        eprintln!("pIV    {}", hex(&kdf(&iv, &[K_RESP_IV])[..12]));
        let sealed = seal_response_header(&bk, &biv, 0x11, 0x0d);
        eprintln!("hdr    {}", hex(&sealed));
        assert_eq!(
            hex(&sealed),
            "faae2d3bbbc144a292a5e70794df227a02bded15c546c9871d4ac02ec183c66f8f4510fd2110"
        );
    }

    #[test]
    fn response_header_round_trips() {
        let bk = [3u8; 16];
        let biv = [4u8; 16];
        let sealed = seal_response_header(&bk, &biv, 0x11, 0);
        let plain = open_response_header(&bk, &biv, &sealed[..18], &sealed[18..]).unwrap();
        assert_eq!(plain[..2], [0x11, 0x00]);
    }

    #[test]
    fn crc32_ieee_standard_vectors() {
        // CRC-32/ISO-HDLC 标准校验向量 "123456789" → 0xCBF43926
        assert_eq!(crc32_ieee(b"123456789"), 0xcbf4_3926);
        assert_eq!(crc32_ieee(b""), 0x0000_0000);
        // 单字节已知值
        assert_eq!(crc32_ieee(b"a"), 0xe8b7_be43);
    }

    #[test]
    fn fnv1a32_standard_vectors() {
        // FNV-1a 32 位已知向量
        assert_eq!(fnv1a32(b""), 0x811c_9dc5);
        assert_eq!(fnv1a32(b"a"), 0xe40c_292c);
        assert_eq!(fnv1a32(b"foobar"), 0xbf9c_f968);
    }

    #[test]
    fn write_read_addr_v4_v6_domain() {
        // IPv4：端口大端 + atyp=1 + 4 字节
        let mut out = Vec::new();
        write_addr(&mut out, "192.168.1.1", 443);
        assert_eq!(&out[..2], &[0x01, 0xbb]);
        assert_eq!(out[2], 1);
        assert_eq!(&out[3..7], &[192, 168, 1, 1]);
        let (host, port, consumed) = read_addr(&out).expect("v4");
        assert_eq!((host.as_str(), port, consumed), ("192.168.1.1", 443, 7));

        // IPv6：atyp=3 + 16 字节
        let mut out6 = Vec::new();
        write_addr(&mut out6, "2001:db8::1", 80);
        assert_eq!(out6[2], 3);
        assert_eq!(out6.len(), 19);
        let (host6, port6, consumed6) = read_addr(&out6).expect("v6");
        assert_eq!((host6.as_str(), port6, consumed6), ("2001:db8::1", 80, 19));

        // 域名：atyp=2 + 长度前缀 + 字节
        let mut outd = Vec::new();
        write_addr(&mut outd, "example.com", 8080);
        assert_eq!(&outd[..2], &[0x1f, 0x90]);
        assert_eq!(outd[2], 2);
        assert_eq!(outd[3], 11);
        assert_eq!(&outd[4..], b"example.com");
        let (hostd, portd, consumedd) = read_addr(&outd).expect("domain");
        assert_eq!(
            (hostd.as_str(), portd, consumedd),
            ("example.com", 8080, 15)
        );
    }

    #[test]
    fn read_addr_rejects_malformed() {
        // 不足 3 字节
        assert!(read_addr(&[0x00, 0x50]).is_none());
        // 未知 atyp
        assert!(read_addr(&[0x00, 0x50, 0x09]).is_none());
        // v4 声明 atyp=1 但不足 4 字节
        assert!(read_addr(&[0x00, 0x50, 0x01, 1, 2]).is_none());
        // v6 声明 atyp=3 但不足 16 字节
        assert!(read_addr(&[0x00, 0x50, 0x03, 0, 0]).is_none());
        // 域名长度前缀声明 10 但实际不足
        assert!(read_addr(&[0x00, 0x50, 0x02, 10, b'a', b'b']).is_none());
        // 域名 atyp=2 后缺长度字节
        assert!(read_addr(&[0x00, 0x50, 0x02]).is_none());
    }

    #[test]
    fn chunk_nonce_counts_big_endian_and_wraps() {
        let iv = [0xAAu8; 16];
        let mut nonce = ChunkNonce::new(&iv);
        let n0 = nonce.next();
        assert_eq!(&n0[..2], &[0x00, 0x00]);
        assert_eq!(&n0[2..12], &[0xAA; 10]);
        let n1 = nonce.next();
        assert_eq!(&n1[..2], &[0x00, 0x01]);
        // 计数到 65535 后回绕到 0
        let mut wrap = ChunkNonce::new(&iv);
        wrap.count = u16::MAX;
        let nw = wrap.next();
        assert_eq!(&nw[..2], &[0xFF, 0xFF]);
        let nback = wrap.next();
        assert_eq!(&nback[..2], &[0x00, 0x00]);
    }

    #[test]
    fn chacha_key_is_double_md5() {
        let body_key = [0x11u8; 16];
        let key = chacha_key(&body_key);
        use md5::Digest as _;
        let first = md5::Md5::digest(body_key);
        let second = md5::Md5::digest(first);
        assert_eq!(&key[..16], &first[..]);
        assert_eq!(&key[16..], &second[..]);
        assert_eq!(key.len(), 32);
    }

    #[test]
    fn aes128_ecb_matches_nist_fips197_vector_and_roundtrips() {
        // FIPS-197 Appendix B 标准向量（AES-128 ECB）。
        let key: [u8; 16] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let plain: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let expected_ct: [u8; 16] = [
            0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4,
            0xc5, 0x5a,
        ];
        let ct = aes128_ecb_encrypt(&key, &plain);
        assert_eq!(ct, expected_ct);
        // 解密还原明文。
        assert_eq!(aes128_ecb_decrypt(&key, &ct), plain);
        // 错误密钥解不出原明文（密文不同）。
        let wrong_key = [0xffu8; 16];
        assert_ne!(aes128_ecb_encrypt(&wrong_key, &plain), ct);
    }
}
