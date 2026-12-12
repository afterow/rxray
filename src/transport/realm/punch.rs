//! 打洞包：`salt(8) | magic(8) "HYRLMv1\0" | type(1) | nonce(16) | padding(0..1024)`，
//! 其中 magic 之后的部分与 `SHA-256(obfsKey ‖ salt)` 循环异或（官方 `punch.go`）。

use rand::RngCore;
use sha2::{Digest, Sha256};

const MAX_PUNCH_PADDING: usize = 1024;
const PUNCH_SALT_LEN: usize = 8;
const PUNCH_HEADER_LEN: usize = 8 + 1 + 16; // magic + type + nonce = 25
const PUNCH_MIN_WIRE_LEN: usize = PUNCH_SALT_LEN + PUNCH_HEADER_LEN;
const PUNCH_MAX_WIRE_LEN: usize = PUNCH_MIN_WIRE_LEN + MAX_PUNCH_PADDING;

/// 官方 `PunchNonceSize` / `PunchObfsKeySize`。
pub const PUNCH_NONCE_SIZE: usize = 16;
pub const PUNCH_OBFS_KEY_SIZE: usize = 32;

const PUNCH_MAGIC: [u8; 8] = [b'H', b'Y', b'R', b'L', b'M', b'v', b'1', 0];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PunchPacketType {
    Hello = 0x01,
    Ack = 0x02,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PunchPacket {
    pub ty: PunchPacketType,
    pub padding_length: usize,
}

/// 官方 `PunchMetadata`：`nonce`/`obfs` 是 hex 字符串（前者 16 字节、后者 32 字节）。
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PunchMetadata {
    pub nonce: [u8; PUNCH_NONCE_SIZE],
    pub obfs: [u8; PUNCH_OBFS_KEY_SIZE],
}

impl PunchMetadata {
    pub fn new_random() -> Self {
        let mut nonce = [0u8; PUNCH_NONCE_SIZE];
        let mut obfs = [0u8; PUNCH_OBFS_KEY_SIZE];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        rand::rngs::OsRng.fill_bytes(&mut obfs);
        Self { nonce, obfs }
    }

    pub fn nonce_hex(&self) -> String {
        hex::encode(self.nonce)
    }

    pub fn obfs_hex(&self) -> String {
        hex::encode(self.obfs)
    }

    /// 从 JSON 里的 `nonce`/`obfs` hex 字符串还原，错误文案对齐官方。
    pub fn from_hex(nonce: &str, obfs: &str) -> Result<Self, String> {
        let nonce = decode_hex_size("nonce", nonce, PUNCH_NONCE_SIZE)?;
        let obfs = decode_hex_size("obfs", obfs, PUNCH_OBFS_KEY_SIZE)?;
        let mut n = [0u8; PUNCH_NONCE_SIZE];
        n.copy_from_slice(&nonce);
        let mut o = [0u8; PUNCH_OBFS_KEY_SIZE];
        o.copy_from_slice(&obfs);
        Ok(Self { nonce: n, obfs: o })
    }
}

fn decode_hex_size(name: &str, value: &str, size: usize) -> Result<Vec<u8>, String> {
    let b = hex::decode(value).map_err(|_| format!("invalid punch packet: invalid {name}"))?;
    if b.len() != size {
        return Err(format!("invalid punch packet: invalid {name} length"));
    }
    Ok(b)
}

/// 官方 `EncodePunchPacket`：随机 padding + 随机 salt，再对 magic 之后的部分异或。
pub fn encode_packet(ty: PunchPacketType, meta: &PunchMetadata) -> Result<Vec<u8>, String> {
    let mut rng = rand::rngs::OsRng;
    let padding_length = (rng.next_u32() as usize) % (MAX_PUNCH_PADDING + 1);

    let mut plain = vec![0u8; PUNCH_HEADER_LEN + padding_length];
    plain[..8].copy_from_slice(&PUNCH_MAGIC);
    plain[8] = ty as u8;
    plain[9..PUNCH_HEADER_LEN].copy_from_slice(&meta.nonce);
    if padding_length > 0 {
        rng.fill_bytes(&mut plain[PUNCH_HEADER_LEN..]);
    }

    let mut packet = vec![0u8; PUNCH_SALT_LEN + plain.len()];
    rng.fill_bytes(&mut packet[..PUNCH_SALT_LEN]);
    packet[PUNCH_SALT_LEN..].copy_from_slice(&plain);
    let salt: [u8; PUNCH_SALT_LEN] = packet[..PUNCH_SALT_LEN].try_into().unwrap();
    xor_punch_packet(&mut packet[PUNCH_SALT_LEN..], &meta.obfs, &salt);
    Ok(packet)
}

/// 官方 `DecodePunchPacket`：长度边界 → 解异或 → 校验 magic/type/nonce。
pub fn decode_packet(packet: &[u8], meta: &PunchMetadata) -> Result<PunchPacket, String> {
    if packet.len() < PUNCH_MIN_WIRE_LEN {
        return Err("invalid punch packet: packet too short".to_string());
    }
    if packet.len() > PUNCH_MAX_WIRE_LEN {
        return Err("invalid punch packet: packet too long".to_string());
    }
    let salt: [u8; PUNCH_SALT_LEN] = packet[..PUNCH_SALT_LEN].try_into().unwrap();
    let mut plain = packet[PUNCH_SALT_LEN..].to_vec();
    xor_punch_packet(&mut plain, &meta.obfs, &salt);
    if plain[..8] != PUNCH_MAGIC {
        return Err("invalid punch packet: bad magic".to_string());
    }
    let ty = match plain[8] {
        0x01 => PunchPacketType::Hello,
        0x02 => PunchPacketType::Ack,
        _ => return Err("invalid punch packet: unknown packet type".to_string()),
    };
    if plain[9..PUNCH_HEADER_LEN] != meta.nonce {
        return Err("invalid punch packet: nonce mismatch".to_string());
    }
    Ok(PunchPacket {
        ty,
        padding_length: plain.len() - PUNCH_HEADER_LEN,
    })
}

/// `mask = SHA256(obfsKey ‖ salt)`，`packet[i] ^= mask[i % 32]`（从 0 起，逐字节）。
fn xor_punch_packet(packet: &mut [u8], obfs_key: &[u8], salt: &[u8]) {
    let mut h = Sha256::new();
    h.update(obfs_key);
    h.update(salt);
    let mask = h.finalize();
    for (i, b) in packet.iter_mut().enumerate() {
        *b ^= mask[i % 32];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta() -> PunchMetadata {
        PunchMetadata::from_hex(
            "000102030405060708090a0b0c0d0e0f",
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        )
        .unwrap()
    }

    #[test]
    fn wire_length_bounds() {
        let m = meta();
        for ty in [PunchPacketType::Hello, PunchPacketType::Ack] {
            for _ in 0..8 {
                let p = encode_packet(ty, &m).unwrap();
                assert!(p.len() >= PUNCH_MIN_WIRE_LEN);
                assert!(p.len() <= PUNCH_MAX_WIRE_LEN);
                let d = decode_packet(&p, &m).unwrap();
                assert_eq!(d.ty, ty);
                assert_eq!(d.padding_length, p.len() - PUNCH_MIN_WIRE_LEN);
            }
        }
        // 太短 / 太长
        assert_eq!(
            decode_packet(&[0u8; PUNCH_MIN_WIRE_LEN - 1], &m)
                .err()
                .unwrap(),
            "invalid punch packet: packet too short"
        );
        assert_eq!(
            decode_packet(&vec![0u8; PUNCH_MAX_WIRE_LEN + 1], &m)
                .err()
                .unwrap(),
            "invalid punch packet: packet too long"
        );
    }

    #[test]
    fn decode_rejects_bad_magic_and_nonce() {
        let m = meta();
        let mut p = encode_packet(PunchPacketType::Hello, &m).unwrap();
        // 翻转 plain 的第一个字节（salt 之后）→ magic 错
        p[PUNCH_SALT_LEN] ^= 0xff;
        assert_eq!(
            decode_packet(&p, &m).err().unwrap(),
            "invalid punch packet: bad magic"
        );

        // 换一把 obfs key：解出来 magic 与 nonce 都不对（先判 magic）
        let other = PunchMetadata::from_hex(
            "000102030405060708090a0b0c0d0e0f",
            "ff0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        )
        .unwrap();
        let p = encode_packet(PunchPacketType::Hello, &m).unwrap();
        assert!(decode_packet(&p, &other).is_err());
    }

    #[test]
    fn metadata_hex_errors() {
        assert_eq!(
            PunchMetadata::from_hex("zz", "00").err().unwrap(),
            "invalid punch packet: invalid nonce"
        );
        assert_eq!(
            PunchMetadata::from_hex("00", "00").err().unwrap(),
            "invalid punch packet: invalid nonce length"
        );
    }

    #[test]
    fn obfs_mask_is_sha256_of_key_and_salt() {
        let m = meta();
        let p = encode_packet(PunchPacketType::Ack, &m).unwrap();
        let salt: [u8; 8] = p[..8].try_into().unwrap();
        let mut h = Sha256::new();
        h.update(m.obfs);
        h.update(salt);
        let mask = h.finalize();
        let mut plain = p[8..].to_vec();
        for (i, b) in plain.iter_mut().enumerate() {
            *b ^= mask[i % 32];
        }
        assert_eq!(&plain[..8], &PUNCH_MAGIC);
        assert_eq!(plain[8], PunchPacketType::Ack as u8);
        assert_eq!(&plain[9..25], &m.nonce);
    }

    #[test]
    fn wire_constants_match_official_layout() {
        assert_eq!(PUNCH_SALT_LEN, 8);
        assert_eq!(PUNCH_NONCE_SIZE, 16);
        assert_eq!(PUNCH_OBFS_KEY_SIZE, 32);
        assert_eq!(PUNCH_HEADER_LEN, 25);
        assert_eq!(PUNCH_MIN_WIRE_LEN, 33);
        assert_eq!(PUNCH_MAX_WIRE_LEN, 1057);
    }

    #[test]
    fn metadata_random_and_hex_accessors() {
        let a = PunchMetadata::new_random();
        let b = PunchMetadata::new_random();
        assert_eq!(a.nonce.len(), PUNCH_NONCE_SIZE);
        assert_eq!(a.obfs.len(), PUNCH_OBFS_KEY_SIZE);
        assert_ne!(a.nonce, b.nonce);
        assert_ne!(a.obfs, b.obfs);
        let m = meta();
        assert_eq!(m.nonce_hex(), "000102030405060708090a0b0c0d0e0f");
        assert_eq!(
            m.obfs_hex(),
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
        );
    }

    #[test]
    fn from_hex_roundtrip_uppercase_and_validation() {
        let m = meta();
        let back =
            PunchMetadata::from_hex(&m.nonce_hex().to_uppercase(), &m.obfs_hex().to_uppercase())
                .unwrap();
        assert_eq!(back, m);
        // obfs 长度不符。
        assert_eq!(
            PunchMetadata::from_hex("000102030405060708090a0b0c0d0e0f", "00").unwrap_err(),
            "invalid punch packet: invalid obfs length"
        );
        // obfs 非法 hex。
        assert_eq!(
            PunchMetadata::from_hex("000102030405060708090a0b0c0d0e0f", "zz").unwrap_err(),
            "invalid punch packet: invalid obfs"
        );
        // 空 nonce 长度不符。
        assert_eq!(
            PunchMetadata::from_hex("", &m.obfs_hex()).unwrap_err(),
            "invalid punch packet: invalid nonce length"
        );
    }

    /// 用固定 salt/nonce/obfs 手工封包，便于构造异常类型与边界 padding。
    fn seal(ty: u8, nonce: &[u8; 16], obfs: &[u8; 32], salt: &[u8; 8], padding: &[u8]) -> Vec<u8> {
        let mut plain = vec![0u8; PUNCH_HEADER_LEN + padding.len()];
        plain[..8].copy_from_slice(&PUNCH_MAGIC);
        plain[8] = ty;
        plain[9..PUNCH_HEADER_LEN].copy_from_slice(nonce);
        if !padding.is_empty() {
            plain[PUNCH_HEADER_LEN..].copy_from_slice(padding);
        }
        xor_punch_packet(&mut plain, obfs, salt);
        let mut out = salt.to_vec();
        out.extend_from_slice(&plain);
        out
    }

    #[test]
    fn decode_unknown_type_and_nonce_mismatch() {
        let m = meta();
        // 合法 magic/nonce 但类型字节为 0x03。
        let p = seal(0x03, &m.nonce, &m.obfs, &[0xABu8; 8], &[]);
        assert_eq!(
            decode_packet(&p, &m).unwrap_err(),
            "invalid punch packet: unknown packet type"
        );
        // 翻转 nonce 区密文字节 → 解出 nonce 不符（magic/type 仍合法）。
        let mut p = encode_packet(PunchPacketType::Hello, &m).unwrap();
        p[PUNCH_SALT_LEN + 9] ^= 0x01;
        assert_eq!(
            decode_packet(&p, &m).unwrap_err(),
            "invalid punch packet: nonce mismatch"
        );
    }

    #[test]
    fn decode_accepts_min_and_max_padding() {
        let m = meta();
        let salt = [0x11u8; 8];
        let min_p = seal(0x01, &m.nonce, &m.obfs, &salt, &[]);
        assert_eq!(min_p.len(), PUNCH_MIN_WIRE_LEN);
        let d = decode_packet(&min_p, &m).unwrap();
        assert_eq!(d.ty, PunchPacketType::Hello);
        assert_eq!(d.padding_length, 0);

        let pad = vec![0xCDu8; MAX_PUNCH_PADDING];
        let max_p = seal(0x02, &m.nonce, &m.obfs, &salt, &pad);
        assert_eq!(max_p.len(), PUNCH_MAX_WIRE_LEN);
        let d = decode_packet(&max_p, &m).unwrap();
        assert_eq!(d.ty, PunchPacketType::Ack);
        assert_eq!(d.padding_length, MAX_PUNCH_PADDING);
    }

    #[test]
    fn xor_punch_packet_is_self_inverse_and_mask_matches_sha256() {
        let key = [7u8; 32];
        let salt = [9u8; 8];
        let mut buf = b"hello punch world!!".to_vec();
        let orig = buf.clone();
        xor_punch_packet(&mut buf, &key, &salt);
        assert_ne!(buf, orig);
        xor_punch_packet(&mut buf, &key, &salt);
        assert_eq!(buf, orig);

        let mut h = Sha256::new();
        h.update(key);
        h.update(salt);
        let mask = h.finalize();
        let mut one = [0u8; 1];
        xor_punch_packet(&mut one, &key, &salt);
        assert_eq!(one[0], mask[0]);
    }
}
