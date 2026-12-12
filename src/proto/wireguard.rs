//! WireGuard（`Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`）握手与数据报文封装。
//!
//! 逐段对齐 `wireguard-go/device/noise-protocol.go` + `noise-helpers.go` + `cookie.go`：
//! - HASH = BLAKE2s-256，MAC1 = keyed BLAKE2s-256 截 16 字节，KDF = HMAC-BLAKE2s 上的 HKDF；
//! - 密钥交换 = X25519（全零共享密钥视为非法公钥）；
//! - 对称加密 = ChaCha20-Poly1305（12 字节 nonce，握手用全零，数据包低 8 字节为 LE 计数器）。
//!
//! 本模块只做协议层（报文进/出），不含 socket 与 netstack —— 那是 `wireguard_out` 的事。

use blake2::digest::{consts::U16, Mac};
use blake2::{Blake2s256, Blake2sMac};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use std::sync::OnceLock;
use x25519_dalek::{PublicKey, StaticSecret};

pub const CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
pub const IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";
pub const LABEL_MAC1: &[u8] = b"mac1----";

pub const TYPE_INITIATION: u32 = 1;
pub const TYPE_RESPONSE: u32 = 2;
pub const TYPE_COOKIE: u32 = 3;
pub const TYPE_TRANSPORT: u32 = 4;

pub const INITIATION_SIZE: usize = 148;
pub const RESPONSE_SIZE: usize = 92;
pub const TRANSPORT_HEADER: usize = 16;
pub const MAC1_OFF_TAIL: usize = 32; // mac1 + mac2 at the end of handshake messages

const ZERO_NONCE: [u8; 12] = [0u8; 12];

fn initial() -> &'static ([u8; 32], [u8; 32]) {
    static INIT: OnceLock<([u8; 32], [u8; 32])> = OnceLock::new();
    INIT.get_or_init(|| {
        let chain = blake2s(CONSTRUCTION);
        let hash = blake2s(&[chain.as_slice(), IDENTIFIER].concat());
        (chain, hash)
    })
}

pub fn blake2s(data: &[u8]) -> [u8; 32] {
    let mut h = <Blake2s256 as blake2::Digest>::new();
    blake2::Digest::update(&mut h, data);
    blake2::Digest::finalize(h).into()
}

fn keyed_blake2s_128(key: &[u8; 32], data: &[u8]) -> [u8; 16] {
    let mut mac = <Blake2sMac<U16> as Mac>::new_from_slice(key).expect("32-byte key");
    Mac::update(&mut mac, data);
    mac.finalize().into_bytes().into()
}

/// HMAC-BLAKE2s（块长 64 字节）。官方的 `HMAC1/HMAC2` 就是这个构造；
/// `hmac` crate 不接受 BLAKE2s 的 `Lazy` buffer 种类，所以手写等价实现。
fn hmac(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut k = if key.len() > BLOCK {
        blake2s(key).to_vec()
    } else {
        key.to_vec()
    };
    k.resize(BLOCK, 0);
    let ipad: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
    let opad: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
    let inner = blake2s(&[ipad.as_slice(), data].concat());
    blake2s(&[opad.as_slice(), inner.as_slice()].concat())
}

pub fn kdf1(key: &[u8; 32], input: &[u8]) -> [u8; 32] {
    let prk = hmac(key, input);
    hmac(&prk, &[0x01])
}

pub fn kdf2(key: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32]) {
    let prk = hmac(key, input);
    let t0 = hmac(&prk, &[0x01]);
    let t1 = hmac(&prk, &[t0.as_slice(), &[0x02]].concat());
    (t0, t1)
}

pub fn kdf3(key: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let prk = hmac(key, input);
    let t0 = hmac(&prk, &[0x01]);
    let t1 = hmac(&prk, &[t0.as_slice(), &[0x02]].concat());
    let t2 = hmac(&prk, &[t1.as_slice(), &[0x03]].concat());
    (t0, t1, t2)
}

fn mix_hash(h: &[u8; 32], data: &[u8]) -> [u8; 32] {
    blake2s(&[h.as_slice(), data].concat())
}

fn aead_seal(key: &[u8; 32], plaintext: &[u8], ad: &[u8]) -> Vec<u8> {
    ChaCha20Poly1305::new(Key::from_slice(key))
        .encrypt(
            Nonce::from_slice(&ZERO_NONCE),
            chacha20poly1305::aead::Payload {
                msg: plaintext,
                aad: ad,
            },
        )
        .expect("chacha20poly1305 seal")
}

fn aead_open(key: &[u8; 32], ciphertext: &[u8], ad: &[u8]) -> Option<Vec<u8>> {
    ChaCha20Poly1305::new(Key::from_slice(key))
        .decrypt(
            Nonce::from_slice(&ZERO_NONCE),
            chacha20poly1305::aead::Payload {
                msg: ciphertext,
                aad: ad,
            },
        )
        .ok()
}

/// 生成并 clamp 一个私钥（`sk[0] &= 248; sk[31] = (sk[31] & 127) | 64`）。
pub fn generate_private() -> [u8; 32] {
    use rand::RngCore as _;
    let mut sk = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut sk);
    clamp(&mut sk);
    sk
}

fn clamp(sk: &mut [u8; 32]) {
    sk[0] &= 248;
    sk[31] = (sk[31] & 127) | 64;
}

pub fn public_of(sk: &[u8; 32]) -> [u8; 32] {
    PublicKey::from(&StaticSecret::from(*sk)).to_bytes()
}

fn dh(sk: &[u8; 32], pk: &[u8; 32]) -> Option<[u8; 32]> {
    let ss = StaticSecret::from(*sk)
        .diffie_hellman(&PublicKey::from(*pk))
        .to_bytes();
    if ss.iter().all(|b| *b == 0) {
        None // 官方 `errInvalidPublicKey`
    } else {
        Some(ss)
    }
}

/// TAI64N 时间戳（12 字节）：`0x400000000000000a + unix` 秒 + 纳秒去掉低 24 位。
fn tai64n_now() -> [u8; 12] {
    let d = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let secs = 0x4000_0000_0000_000au64 + d.as_secs();
    let nano = d.subsec_nanos() & !0x00ff_ffff;
    let mut out = [0u8; 12];
    out[..8].copy_from_slice(&secs.to_be_bytes());
    out[8..].copy_from_slice(&nano.to_be_bytes());
    out
}

/// mac1 的 key：`BLAKE2s("mac1----" || 对端静态公钥)`。
fn mac1_key(peer_public: &[u8; 32]) -> [u8; 32] {
    blake2s(&[LABEL_MAC1, peer_public.as_slice()].concat())
}

fn set_macs(msg: &mut [u8], peer_public: &[u8; 32]) {
    let smac1 = msg.len() - MAC1_OFF_TAIL;
    let key = mac1_key(peer_public);
    let mac1 = keyed_blake2s_128(&key, &msg[..smac1]);
    msg[smac1..smac1 + 16].copy_from_slice(&mac1);
    // mac2 留零：没有收到 Cookie Reply 时官方也发全零 mac2。
}

fn check_mac1(msg: &[u8], own_public: &[u8; 32]) -> bool {
    if msg.len() < MAC1_OFF_TAIL {
        return false;
    }
    let smac1 = msg.len() - MAC1_OFF_TAIL;
    let key = mac1_key(own_public);
    keyed_blake2s_128(&key, &msg[..smac1]) == msg[smac1..smac1 + 16]
}

/// 一条已建立的对称会话：`send`/`recv` 两把 AEAD 密钥 + 双向索引。
pub struct Keypair {
    send: ChaCha20Poly1305,
    recv: ChaCha20Poly1305,
    /// 报文要打到的对端索引（发）。
    pub remote_index: u32,
    /// 本端索引（收）。
    pub local_index: u32,
    send_counter: u64,
    /// 记录已收到的最大计数器，重放直接丢弃（官方 `replayFilter` 的简化）。
    highest_recv: u64,
    seen_any: bool,
}

impl Keypair {
    pub fn seal(&mut self, payload: &[u8]) -> Vec<u8> {
        let mut msg = Vec::with_capacity(TRANSPORT_HEADER + payload.len() + 16);
        msg.extend_from_slice(&TYPE_TRANSPORT.to_le_bytes());
        msg.extend_from_slice(&self.remote_index.to_le_bytes());
        msg.extend_from_slice(&self.send_counter.to_le_bytes());
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&self.send_counter.to_le_bytes());
        let ct = self
            .send
            .encrypt(
                Nonce::from_slice(&nonce),
                chacha20poly1305::aead::Payload {
                    msg: payload,
                    aad: &[],
                },
            )
            .expect("chacha20poly1305 seal");
        msg.extend_from_slice(&ct);
        self.send_counter += 1;
        msg
    }

    /// 校验类型/索引并解密，返回（计数器，明文）。
    pub fn open(&mut self, msg: &[u8]) -> Option<(u64, Vec<u8>)> {
        if msg.len() < TRANSPORT_HEADER + 16 {
            return None;
        }
        // 只查首字节类型：reserved 三字节（WARP 等可能非零）不参与判断。
        if msg[0] as u32 != TYPE_TRANSPORT {
            return None;
        }
        let receiver = u32::from_le_bytes([msg[4], msg[5], msg[6], msg[7]]) as usize;
        if receiver != self.local_index as usize {
            return None;
        }
        let counter = u64::from_le_bytes([
            msg[8], msg[9], msg[10], msg[11], msg[12], msg[13], msg[14], msg[15],
        ]);
        if self.seen_any && counter <= self.highest_recv.saturating_sub(64) {
            return None; // 官方窗口的保守等价：太旧的直接丢
        }
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&counter.to_le_bytes());
        let pt = self
            .recv
            .decrypt(
                Nonce::from_slice(&nonce),
                chacha20poly1305::aead::Payload {
                    msg: &msg[TRANSPORT_HEADER..],
                    aad: &[],
                },
            )
            .ok()?;
        if counter > self.highest_recv || !self.seen_any {
            self.highest_recv = counter;
        }
        self.seen_any = true;
        Some((counter, pt))
    }
}

fn derive_keypair(
    chain: &[u8; 32],
    initiator: bool,
    local_index: u32,
    remote_index: u32,
) -> Keypair {
    let (t0, t1) = kdf2(chain, &[]);
    let (send_key, recv_key) = if initiator { (t0, t1) } else { (t1, t0) };
    Keypair {
        send: ChaCha20Poly1305::new(Key::from_slice(&send_key)),
        recv: ChaCha20Poly1305::new(Key::from_slice(&recv_key)),
        remote_index,
        local_index,
        send_counter: 0,
        highest_recv: 0,
        seen_any: false,
    }
}

/// 发起方（客户端）。`psk` 缺省为 32 字节全零（官方 `preSharedKey` 不填即如此）。
pub struct Initiator {
    static_sk: [u8; 32],
    static_pub: [u8; 32],
    peer_pub: [u8; 32],
    psk: [u8; 32],
    local_index: u32,
    eph_sk: [u8; 32],
    eph_pub: [u8; 32],
    hash: [u8; 32],
    chain: [u8; 32],
    peer_index: u32,
    /// 握手头 `type(1) + reserved(3)` 里的保留位。WARP 用它做流量扰动，默认全零。
    reserved: [u8; 3],
}

impl Initiator {
    pub fn new(
        static_sk: [u8; 32],
        peer_pub: [u8; 32],
        psk: Option<[u8; 32]>,
        local_index: u32,
    ) -> Self {
        let mut sk = static_sk;
        clamp(&mut sk);
        Initiator {
            static_sk: sk,
            static_pub: public_of(&sk),
            peer_pub,
            psk: psk.unwrap_or([0u8; 32]),
            local_index,
            eph_sk: [0u8; 32],
            eph_pub: [0u8; 32],
            hash: [0u8; 32],
            chain: [0u8; 32],
            peer_index: 0,
            reserved: [0u8; 3],
        }
    }

    /// 覆盖握手头的保留位（WARP 的 `reserved`；默认 `[0, 0, 0]`）。
    pub fn set_reserved(&mut self, reserved: [u8; 3]) {
        self.reserved = reserved;
    }

    pub fn create_initiation(&mut self) -> Vec<u8> {
        let (chain0, hash0) = initial();
        self.chain = *chain0;
        self.hash = mix_hash(hash0, &self.peer_pub);
        self.eph_sk = generate_private();
        self.eph_pub = public_of(&self.eph_sk);
        self.chain = kdf1(&self.chain, &self.eph_pub);
        self.hash = mix_hash(&self.hash, &self.eph_pub);

        // 用临时私钥与对端静态公钥做 DH，加密自己的静态公钥
        let ss = dh(&self.eph_sk, &self.peer_pub).expect("valid peer key");
        let (chain, key) = kdf2(&self.chain, &ss);
        self.chain = chain;
        let static_ct = aead_seal(&key, &self.static_pub, &self.hash);
        self.hash = mix_hash(&self.hash, &static_ct);

        // 静态-静态 DH，加密 TAI64N 时间戳
        let ss = dh(&self.static_sk, &self.peer_pub).expect("valid peer key");
        let (chain, key) = kdf2(&self.chain, &ss);
        self.chain = chain;
        let ts = tai64n_now();
        let ts_ct = aead_seal(&key, &ts, &self.hash);
        self.hash = mix_hash(&self.hash, &ts_ct);

        let mut msg = Vec::with_capacity(INITIATION_SIZE);
        // 消息头是 `type(1) + reserved(3)`；WARP 会把保留位填成固定三元组。
        msg.push(TYPE_INITIATION as u8);
        msg.extend_from_slice(&self.reserved);
        msg.extend_from_slice(&self.local_index.to_le_bytes());
        msg.extend_from_slice(&self.eph_pub);
        msg.extend_from_slice(&static_ct);
        msg.extend_from_slice(&ts_ct);
        msg.extend_from_slice(&[0u8; 32]); // mac1 + mac2
        set_macs(&mut msg, &self.peer_pub);
        msg
    }

    pub fn consume_response(&mut self, msg: &[u8]) -> Option<Keypair> {
        if msg.len() != RESPONSE_SIZE || msg[0] as u32 != TYPE_RESPONSE {
            return None;
        }
        let receiver = u32::from_le_bytes([msg[8], msg[9], msg[10], msg[11]]);
        if receiver != self.local_index {
            return None;
        }
        let eph2 = &msg[12..44];
        let empty = &msg[44..60];

        let hash = mix_hash(&self.hash, eph2);
        let chain = kdf1(&self.chain, eph2);
        let mut eph2_pub = [0u8; 32];
        eph2_pub.copy_from_slice(eph2);
        let ss = dh(&self.eph_sk, &eph2_pub)?;
        let chain = kdf1(&chain, &ss);
        let ss = dh(&self.static_sk, &eph2_pub)?;
        let chain = kdf1(&chain, &ss);
        let (chain, tau, key) = kdf3(&chain, &self.psk);
        let hash = mix_hash(&hash, &tau);
        aead_open(&key, empty, &hash)?;
        // 回应报文的发送方索引（`msg[4..8]`）才是对端索引；`msg[8..12]` 是回指自己的 receiver 字段
        self.peer_index = u32::from_le_bytes([msg[4], msg[5], msg[6], msg[7]]);
        Some(derive_keypair(
            &chain,
            true,
            self.local_index,
            self.peer_index,
        ))
    }
}

/// 应答方（服务端）。
pub struct Responder {
    static_sk: [u8; 32],
    static_pub: [u8; 32],
    psk: [u8; 32],
    local_index: u32,
    eph_sk: [u8; 32],
    eph_pub: [u8; 32],
    hash: [u8; 32],
    chain: [u8; 32],
    peer_static: [u8; 32],
    peer_eph: [u8; 32],
    peer_index: u32,
    last_timestamp: [u8; 12],
}

impl Responder {
    pub fn new(static_sk: [u8; 32], psk: Option<[u8; 32]>, local_index: u32) -> Self {
        let mut sk = static_sk;
        clamp(&mut sk);
        Responder {
            static_sk: sk,
            static_pub: public_of(&sk),
            psk: psk.unwrap_or([0u8; 32]),
            local_index,
            eph_sk: [0u8; 32],
            eph_pub: [0u8; 32],
            hash: [0u8; 32],
            chain: [0u8; 32],
            peer_static: [0u8; 32],
            peer_eph: [0u8; 32],
            peer_index: 0,
            last_timestamp: [0u8; 12],
        }
    }

    /// 校验 mac1 与密文，返回发起方索引。`allowed_peers` 限定可接入的静态公钥。
    pub fn consume_initiation(&mut self, msg: &[u8], allowed_peers: &[[u8; 32]]) -> Option<u32> {
        if msg.len() != INITIATION_SIZE || msg[0] as u32 != TYPE_INITIATION {
            return None;
        }
        if !check_mac1(msg, &self.static_pub) {
            return None;
        }
        let (_, hash0) = initial();
        let hash = mix_hash(hash0, &self.static_pub);
        let eph = &msg[8..40];
        let hash = mix_hash(&hash, eph);
        let mut eph_pub = [0u8; 32];
        eph_pub.copy_from_slice(eph);
        let (chain0, _) = initial();
        let chain = kdf1(chain0, &eph_pub);

        let ss = dh(&self.static_sk, &eph_pub)?;
        let (chain, key) = kdf2(&chain, &ss);
        let static_pt = aead_open(&key, &msg[40..88], &hash)?;
        let hash = mix_hash(&hash, &msg[40..88]);
        let peer_pub: [u8; 32] = static_pt.try_into().ok()?;
        if !allowed_peers.is_empty() && !allowed_peers.iter().any(|p| p == &peer_pub) {
            return None;
        }

        let ss = dh(&self.static_sk, &peer_pub)?;
        let (chain, key) = kdf2(&chain, &ss);
        let ts = aead_open(&key, &msg[88..116], &hash)?;
        let ts: [u8; 12] = ts.try_into().ok()?;
        if ts <= self.last_timestamp {
            return None; // 重放
        }
        self.last_timestamp = ts;

        self.hash = mix_hash(&hash, &msg[88..116]);
        self.chain = chain;
        self.peer_static = peer_pub;
        self.peer_eph = eph_pub;
        self.peer_index = u32::from_le_bytes([msg[4], msg[5], msg[6], msg[7]]);
        Some(self.peer_index)
    }

    /// 服务端多 peer 场景：`consume_initiation` 还原出对端静态公钥后，
    /// 再按该公钥查到的 peer 配置回填 PSK（`create_response` 会用到）。
    pub fn set_psk(&mut self, psk: [u8; 32]) {
        self.psk = psk;
    }

    /// `consume_initiation` 成功后还原出的对端静态公钥，用于查 peer 配置。
    pub fn peer_static(&self) -> [u8; 32] {
        self.peer_static
    }

    pub fn create_response(&mut self) -> Vec<u8> {
        self.eph_sk = generate_private();
        self.eph_pub = public_of(&self.eph_sk);
        self.hash = mix_hash(&self.hash, &self.eph_pub);
        self.chain = kdf1(&self.chain, &self.eph_pub);

        let ss = dh(&self.eph_sk, &self.peer_eph).expect("valid peer eph");
        self.chain = kdf1(&self.chain, &ss);
        let ss = dh(&self.eph_sk, &self.peer_static).expect("valid peer static");
        self.chain = kdf1(&self.chain, &ss);

        let (chain, tau, key) = kdf3(&self.chain, &self.psk);
        self.chain = chain;
        self.hash = mix_hash(&self.hash, &tau);
        let empty = aead_seal(&key, &[], &self.hash);
        self.hash = mix_hash(&self.hash, &empty);

        let mut msg = Vec::with_capacity(RESPONSE_SIZE);
        msg.extend_from_slice(&TYPE_RESPONSE.to_le_bytes());
        msg.extend_from_slice(&self.local_index.to_le_bytes());
        msg.extend_from_slice(&self.peer_index.to_le_bytes());
        msg.extend_from_slice(&self.eph_pub);
        msg.extend_from_slice(&empty);
        msg.extend_from_slice(&[0u8; 32]);
        set_macs(&mut msg, &self.peer_static);
        msg
    }

    pub fn take_keypair(&self) -> Keypair {
        derive_keypair(&self.chain, false, self.local_index, self.peer_index)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn handshake() -> (Keypair, Keypair) {
        let a_sk = generate_private();
        let b_sk = generate_private();
        let a_pub = public_of(&a_sk);
        let b_pub = public_of(&b_sk);
        let psk = [7u8; 32];

        let mut ini = Initiator::new(a_sk, b_pub, Some(psk), 0x1111_1111);
        let msg1 = ini.create_initiation();
        assert_eq!(msg1.len(), INITIATION_SIZE);
        assert_eq!(&msg1[..4], &[1u8, 0, 0, 0]);

        let mut resp = Responder::new(b_sk, Some(psk), 0x2222_2222);
        let sender = resp
            .consume_initiation(&msg1, &[a_pub])
            .expect("initiation accepted");
        assert_eq!(sender, 0x1111_1111);

        let msg2 = resp.create_response();
        assert_eq!(msg2.len(), RESPONSE_SIZE);
        let kp_a = ini.consume_response(&msg2).expect("response accepted");
        let kp_b = resp.take_keypair();
        (kp_a, kp_b)
    }

    /// WARP 的 `reserved` 只改消息头 `[1..4]`，不参与 Noise 哈希；MAC1 覆盖它。
    #[test]
    fn reserved_fills_handshake_header_and_keeps_mac_valid() {
        let a_sk = generate_private();
        let b_sk = generate_private();
        let b_pub = public_of(&b_sk);
        let mut ini = Initiator::new(a_sk, b_pub, None, 0x1234_5678);
        ini.set_reserved([0x23, 0x4a, 0xbe]);
        let msg = ini.create_initiation();
        assert_eq!(msg.len(), INITIATION_SIZE);
        assert_eq!(&msg[..4], &[1u8, 0x23, 0x4a, 0xbe]);
        assert!(check_mac1(&msg, &b_pub));

        // 默认（不调用 set_reserved）仍然是全零，和官方客户端一致。
        let mut plain = Initiator::new(a_sk, b_pub, None, 0x1234_5678);
        let msg = plain.create_initiation();
        assert_eq!(&msg[..4], &[1u8, 0, 0, 0]);
    }

    /// 接收侧必须忽略 reserved 三字节、只按首字节类型分流，否则 WARP（reserved 非零）
    /// 的应答 / 传输包会被静默丢弃，握手永不完成。response / transport 不校验 mac1 且
    /// AEAD 不覆盖 reserved，直接篡改 [1..4] 即可模拟对端填了 reserved。
    #[test]
    fn receive_side_ignores_reserved_bytes() {
        // initiation：通过 API 设 reserved，保证 mac1 仍正确；应答方必须接受。
        let a_sk = generate_private();
        let b_sk = generate_private();
        let a_pub = public_of(&a_sk);
        let b_pub = public_of(&b_sk);
        let mut ini = Initiator::new(a_sk, b_pub, None, 0x1111_1111);
        ini.set_reserved([0x23, 0x4a, 0xbe]);
        let msg1 = ini.create_initiation();
        let mut resp = Responder::new(b_sk, None, 0x2222_2222);
        assert_eq!(
            resp.consume_initiation(&msg1, &[a_pub]),
            Some(0x1111_1111),
            "receive 侧不应因 reserved 非零丢弃 initiation"
        );

        // response：正常握手生成后把 reserved 改成非零，发起方仍应接受。
        let a_sk2 = generate_private();
        let b_sk2 = generate_private();
        let a_pub2 = public_of(&a_sk2);
        let b_pub2 = public_of(&b_sk2);
        let mut ini2 = Initiator::new(a_sk2, b_pub2, None, 1);
        let m1 = ini2.create_initiation();
        let mut resp2 = Responder::new(b_sk2, None, 2);
        resp2
            .consume_initiation(&m1, &[a_pub2])
            .expect("normal initiation");
        let mut m2 = resp2.create_response();
        m2[1..4].copy_from_slice(&[0x55, 0x66, 0x77]);
        assert!(
            ini2.consume_response(&m2).is_some(),
            "receive 侧不应因 reserved 非零丢弃 response"
        );

        // transport：封包后篡改 reserved，对端 open 仍应解密成功。
        let (mut kp_a, mut kp_b) = handshake();
        let mut pkt = kp_a.seal(b"warp-reserved");
        pkt[1..4].copy_from_slice(&[0x99, 0xaa, 0xbb]);
        let (_ctr, pt) = kp_b.open(&pkt).expect("open 不应因 reserved 非零失败");
        assert_eq!(pt, b"warp-reserved");
    }

    #[test]
    fn handshake_and_data_roundtrip() {
        let (mut a, mut b) = handshake();
        let data = b"hello wireguard";
        let pkt = a.seal(data);
        assert_eq!(
            u32::from_le_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]),
            TYPE_TRANSPORT
        );
        let (ctr, pt) = b.open(&pkt).expect("b decrypts");
        assert_eq!(ctr, 0);
        assert_eq!(pt, data);

        // 反向：b 发、a 收
        let pkt = b.seal(b"pong");
        let (_c, pt) = a.open(&pkt).expect("a decrypts");
        assert_eq!(pt, b"pong");
    }

    #[test]
    fn wrong_static_key_is_rejected_by_static_dh() {
        let a_sk = generate_private();
        let b_sk = generate_private();
        let b_pub = public_of(&b_sk);
        // 发起方以为对端是 b，但应答方持有另一把私钥 → 静态密文解不开
        let mut ini = Initiator::new(a_sk, b_pub, None, 7);
        let msg1 = ini.create_initiation();
        let mut other = Responder::new(generate_private(), None, 9);
        assert!(other.consume_initiation(&msg1, &[]).is_none());
    }

    #[test]
    fn mac1_is_bound_to_peer_public_key() {
        let a_sk = generate_private();
        let b_sk = generate_private();
        let b_pub = public_of(&b_sk);
        let mut ini = Initiator::new(a_sk, b_pub, None, 7);
        let msg1 = ini.create_initiation();
        // 用 b 的公钥验 mac1 必须通过，用别的公钥必须失败
        assert!(check_mac1(&msg1, &b_pub));
        let other = public_of(&generate_private());
        assert!(!check_mac1(&msg1, &other));
    }

    #[test]
    fn psk_mismatch_breaks_response() {
        let a_sk = generate_private();
        let b_sk = generate_private();
        let b_pub = public_of(&b_sk);
        let a_pub = public_of(&a_sk);
        let mut ini = Initiator::new(a_sk, b_pub, Some([1u8; 32]), 1);
        let msg1 = ini.create_initiation();
        let mut resp = Responder::new(b_sk, Some([2u8; 32]), 2);
        assert!(resp.consume_initiation(&msg1, &[a_pub]).is_some());
        let msg2 = resp.create_response();
        assert!(
            ini.consume_response(&msg2).is_none(),
            "psk 不同必须认证失败"
        );
    }

    // ---- 以下为「与官方 wireguard-go 互测」的钩子，默认跳过 ----
    // 跑法：先 `cd testenv/wg_interop && go build -o /tmp/wg_go_peer .`
    //      再 `WG_GO_PEER=/tmp/wg_go_peer cargo test wg_interop_go -- --ignored --nocapture`

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{:02x}", b)).collect()
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
            .collect()
    }

    fn csum(b: &[u8]) -> u16 {
        let mut sum: u32 = 0;
        for c in b.chunks(2) {
            sum += if c.len() == 2 {
                (c[0] as u32) << 8 | c[1] as u32
            } else {
                (c[0] as u32) << 8
            };
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    /// 构造 10.0.0.2 -> 10.0.0.1 的 ICMP echo request（校验和正确）。
    fn icmp_echo_request() -> Vec<u8> {
        let mut pkt = vec![0u8; 28];
        pkt[0] = 0x45;
        pkt[1] = 0;
        pkt[2..4].copy_from_slice(&28u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 1;
        pkt[12..16].copy_from_slice(&[10, 0, 0, 2]);
        pkt[16..20].copy_from_slice(&[10, 0, 0, 1]);
        let hdr = csum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&hdr.to_be_bytes());
        pkt[20] = 8;
        pkt[20..22].copy_from_slice(&[8, 0]);
        pkt[24..26].copy_from_slice(&0x1234u16.to_be_bytes());
        pkt[26..28].copy_from_slice(&1u16.to_be_bytes());
        let ic = csum(&pkt[20..]);
        pkt[22..24].copy_from_slice(&ic.to_be_bytes());
        pkt
    }

    #[test]
    #[ignore]
    fn wg_interop_go() {
        use std::io::{BufRead, BufReader};
        use std::process::{Command, Stdio};

        let go_bin = std::env::var("WG_GO_PEER").unwrap_or_else(|_| "/tmp/wg_go_peer".to_string());
        let sk = generate_private();
        let our_pub = public_of(&sk);

        let sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        sock.set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        let our_port = sock.local_addr().unwrap().port();

        let mut child = Command::new(&go_bin)
            .arg(format!("-peer={}", hex(&our_pub)))
            .arg(format!("-addr=127.0.0.1:{}", our_port))
            .arg("-port=0")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn go peer");

        let mut out = BufReader::new(child.stdout.take().unwrap());
        let mut go_pub: Option<[u8; 32]> = None;
        let mut go_port: Option<u16> = None;
        let mut line = String::new();
        while go_pub.is_none() || go_port.is_none() {
            line.clear();
            assert!(out.read_line(&mut line).unwrap() > 0, "go peer 退出过早");
            let t = line.trim();
            if let Some(v) = t.strip_prefix("PUB ") {
                let b = unhex(v);
                go_pub = Some(b.try_into().unwrap());
            } else if let Some(v) = t.strip_prefix("READY ") {
                go_port = Some(v.parse().unwrap());
            }
        }
        let go_pub = go_pub.unwrap();
        let go_port = go_port.unwrap();
        let go_addr = format!("127.0.0.1:{}", go_port);

        let mut ini = Initiator::new(sk, go_pub, None, 0x0a0b_0c0d);
        let msg1 = ini.create_initiation();
        sock.send_to(&msg1, &go_addr).expect("send initiation");

        let mut buf = vec![0u8; 2048];
        let n = sock
            .recv(&mut buf)
            .expect("wireguard-go 没有回应 handshake response");
        let response = buf[..n].to_vec();
        let mut kp = ini
            .consume_response(&response)
            .expect("官方 response 验证失败");

        // 发一个合法的 IPv4 ICMP echo request；wireguard-go 会校验内层源地址必须落在 allowed_ip
        let ping = icmp_echo_request();
        let pkt = kp.seal(&ping);
        sock.send_to(&pkt, &go_addr).expect("send transport");

        let n = sock.recv(&mut buf).expect("wireguard-go 没有回 transport");
        let reply = buf[..n].to_vec();
        let (_ctr, pt) = kp.open(&reply).expect("官方 transport 解密失败");
        assert!(pt.len() >= 28, "回包太短: {}", pt.len());
        assert_eq!(pt[0] >> 4, 4, "回包不是 IPv4");
        assert_eq!(pt[9], 1, "回包不是 ICMP");
        assert_eq!(pt[20], 0, "回包不是 echo reply");
        assert_eq!(&pt[12..16], &[10, 0, 0, 1], "回包源地址不对");
        assert_eq!(&pt[16..20], &[10, 0, 0, 2], "回包目的地址不对");
        assert_eq!(
            &pt[24..28],
            &[0x12, 0x34, 0x00, 0x01],
            "echo id/seq 未原样带回"
        );

        let _ = child.kill();
        // 收掉子进程，避免测试结束后留下僵尸（clippy::zombie_processes）。
        let _ = child.wait();
        println!("interop OK: 握手 + 双向 transport 均通过官方 wireguard-go");
    }

    #[test]
    fn replaying_initiation_is_rejected() {
        let a_sk = generate_private();
        let b_sk = generate_private();
        let b_pub = public_of(&b_sk);
        let a_pub = public_of(&a_sk);
        let mut ini = Initiator::new(a_sk, b_pub, None, 3);
        let msg1 = ini.create_initiation();
        let mut resp = Responder::new(b_sk, None, 4);
        assert!(resp.consume_initiation(&msg1, &[a_pub]).is_some());
        assert!(
            resp.consume_initiation(&msg1, &[a_pub]).is_none(),
            "同一时间戳必须拒绝"
        );
    }

    #[test]
    fn blake2s_and_keyed_mac_primitives() {
        // blake2s：32 字节、确定性、输入敏感。
        let empty = blake2s(b"");
        assert_eq!(empty.len(), 32);
        assert_eq!(blake2s(b""), empty);
        assert_ne!(blake2s(b"a"), empty);
        assert_ne!(blake2s(b"a"), blake2s(b"b"));

        // keyed_blake2s_128：16 字节、key/data 敏感。
        let key = [7u8; 32];
        let m1 = keyed_blake2s_128(&key, b"abc");
        assert_eq!(m1.len(), 16);
        assert_eq!(keyed_blake2s_128(&key, b"abc"), m1);
        assert_ne!(keyed_blake2s_128(&key, b"abd"), m1);
        assert_ne!(keyed_blake2s_128(&[8u8; 32], b"abc"), m1);
    }

    #[test]
    fn hmac_and_kdf_chain_properties() {
        let key = [1u8; 32];
        let h1 = hmac(&key, b"input");
        assert_eq!(h1.len(), 32);
        assert_eq!(hmac(&key, b"input"), h1);
        assert_ne!(hmac(&key, b"other"), h1);

        // 长 key（>64 字节）走 blake2s 压缩分支，仍确定且 32 字节。
        let long_key = [9u8; 100];
        assert_eq!(hmac(&long_key, b"x"), hmac(&long_key, b"x"));
        assert_eq!(hmac(&long_key, b"x").len(), 32);

        // kdf1 单输出、确定性、输入敏感。
        assert_eq!(kdf1(&key, b"in").len(), 32);
        assert_eq!(kdf1(&key, b"in"), kdf1(&key, b"in"));
        assert_ne!(kdf1(&key, b"in"), kdf1(&key, b"out"));

        // kdf2 两分量、kdf3 三分量，HKDF 链分量互不相同。
        let (t0, t1) = kdf2(&key, b"in");
        assert_ne!(t0, t1);
        let (u0, u1, u2) = kdf3(&key, b"in");
        assert_ne!(u0, u1);
        assert_ne!(u1, u2);
        assert_ne!(u0, u2);
        assert_eq!(kdf3(&key, b"in"), (u0, u1, u2));

        // mix_hash 等价于 blake2s(h || data)。
        let h = [3u8; 32];
        assert_eq!(mix_hash(&h, b"d"), blake2s(&[h.as_slice(), b"d"].concat()));
    }

    #[test]
    fn aead_seal_open_roundtrip_and_auth() {
        let key = [0xABu8; 32];
        let ad = b"associated-data";
        for pt in [b"" as &[u8], b"hello", &[0u8; 100]] {
            let ct = aead_seal(&key, pt, ad);
            assert!(ct.len() >= pt.len() + 16); // 密文 = 明文 + 16 字节 tag
            let opened = aead_open(&key, &ct, ad).expect("正确密钥与 AD 应解开");
            assert_eq!(opened, pt);
        }

        let ct = aead_seal(&key, b"secret", ad);
        assert!(aead_open(&[0xCDu8; 32], &ct, ad).is_none()); // 错误密钥
        assert!(aead_open(&key, &ct, b"wrong-ad").is_none()); // 错误 AD
        let mut bad = ct.clone();
        bad[0] ^= 0x01;
        assert!(aead_open(&key, &bad, ad).is_none()); // 篡改密文
        assert!(aead_open(&key, &ct[..ct.len() - 1], ad).is_none()); // 截断 tag
    }

    #[test]
    fn clamp_generate_and_x25519_dh() {
        // clamp 位约束：首字节低 3 位清零、末字节最高位清零且 0x40 置位。
        let mut sk = [0u8; 32];
        sk[0] = 0xFF;
        sk[31] = 0x80;
        clamp(&mut sk);
        assert_eq!(sk[0], 0xF8);
        assert_eq!(sk[31], 0x40);
        // 幂等。
        let mut again = sk;
        clamp(&mut again);
        assert_eq!(again, sk);

        // generate_private 长度 32、满足 clamp 约束、两次不同。
        let a = generate_private();
        let b = generate_private();
        assert_eq!(a.len(), 32);
        assert_eq!(a[0] & 0x07, 0);
        assert_eq!(a[31] & 0x80, 0);
        assert_eq!(a[31] & 0x40, 0x40);
        assert_ne!(a, b);

        // X25519 ECDH 双方共享密钥一致。
        let a_sk = generate_private();
        let b_sk = generate_private();
        let a_pk = public_of(&a_sk);
        let b_pk = public_of(&b_sk);
        let dh_ab = dh(&a_sk, &b_pk).expect("正常公钥产生非零共享密钥");
        let dh_ba = dh(&b_sk, &a_pk).expect("正常公钥产生非零共享密钥");
        assert_eq!(dh_ab, dh_ba);
        assert_eq!(public_of(&a_sk), a_pk); // public_of 确定性

        // 全零公钥视为非法，dh 返回 None。
        assert!(dh(&a_sk, &[0u8; 32]).is_none());
    }

    #[test]
    fn tai64n_timestamp_shape() {
        let t = tai64n_now();
        assert_eq!(t.len(), 12);
        // 秒段基准 0x4000_0000_0000_000a，当前 unix 秒不影响最高字节 0x40。
        assert_eq!(t[0], 0x40);
        // 纳秒低 24 位被清零。
        let nano = u32::from_be_bytes(t[8..12].try_into().unwrap());
        assert_eq!(nano & 0x00ff_ffff, 0);
    }
}
