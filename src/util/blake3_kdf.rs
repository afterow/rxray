//! BLAKE3 的 `derive_key` 原语（KDF 模式）。
//!
//! 官方 VLESS Encryption 用 `blake3.DeriveKey(k, ctx, material)` 派生每条记录的
//! AEAD 密钥，而 `ctx` 是**二进制**（5 字节记录头、1120 字节 PFS 公钥、32 字节
//! ticket……）。Rust 的 `blake3` crate 只暴露 `&str` 版本的 `derive_key`，
//! 无法承载这些非文本 context，所以这里按 BLAKE3 规范自己实现一次性哈希：
//!
//! * `hash_root(input, key, flags)`：任意长度输入的树哈希，输出 32 字节 root。
//! * `derive_key_raw(context, material)`：context 先按 `DERIVE_KEY_CONTEXT` 模式
//!   哈希成 32 字节上下文密钥，再以 `DERIVE_KEY_MATERIAL` 模式哈希 material。
//!
//! 正确性由单测钉住：对任意 **ASCII** context，本实现的结果必须与
//! `blake3::derive_key(context, material)` 逐字节相同（ASCII 能走 crate 的 `&str`
//! 分支），因此二进制 context 的路径也随之一致。
const IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

const CHUNK_LEN: usize = 1024;
const BLOCK_LEN: usize = 64;

const CHUNK_START: u32 = 1 << 0;
const CHUNK_END: u32 = 1 << 1;
const PARENT: u32 = 1 << 2;
const ROOT: u32 = 1 << 3;
const KEYED_HASH: u32 = 1 << 4;
const DERIVE_KEY_CONTEXT: u32 = 1 << 5;
const DERIVE_KEY_MATERIAL: u32 = 1 << 6;

const MSG_PERMUTATION: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

#[inline(always)]
fn g(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(mx);
    state[d] = (state[d] ^ state[a]).rotate_right(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(12);
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(my);
    state[d] = (state[d] ^ state[a]).rotate_right(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(7);
}

#[inline(always)]
fn round(state: &mut [u32; 16], m: &[u32; 16]) {
    g(state, 0, 4, 8, 12, m[0], m[1]);
    g(state, 1, 5, 9, 13, m[2], m[3]);
    g(state, 2, 6, 10, 14, m[4], m[5]);
    g(state, 3, 7, 11, 15, m[6], m[7]);
    g(state, 0, 5, 10, 15, m[8], m[9]);
    g(state, 1, 6, 11, 12, m[10], m[11]);
    g(state, 2, 7, 8, 13, m[12], m[13]);
    g(state, 3, 4, 9, 14, m[14], m[15]);
}

fn compress(
    cv: &[u32; 8],
    block: &[u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
) -> [u32; 16] {
    let mut state = [
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        IV[0],
        IV[1],
        IV[2],
        IV[3],
        counter as u32,
        (counter >> 32) as u32,
        block_len,
        flags,
    ];
    let mut m = *block;
    for r in 0..7 {
        round(&mut state, &m);
        if r < 6 {
            let mut next = [0u32; 16];
            for i in 0..16 {
                next[i] = m[MSG_PERMUTATION[i]];
            }
            m = next;
        }
    }
    let mut out = [0u32; 16];
    for i in 0..8 {
        out[i] = state[i] ^ state[i + 8];
        out[i + 8] = state[i + 8] ^ cv[i];
    }
    out
}

fn words_from_block(bytes: &[u8]) -> [u32; 16] {
    let mut w = [0u32; 16];
    for (i, slot) in w.iter_mut().enumerate() {
        let at = i * 4;
        let mut v = [0u8; 4];
        if at + 4 <= bytes.len() {
            v.copy_from_slice(&bytes[at..at + 4]);
        } else if at < bytes.len() {
            let n = bytes.len() - at;
            v[..n].copy_from_slice(&bytes[at..at + n]);
        }
        *slot = u32::from_le_bytes(v);
    }
    w
}

fn chunk_cv(data: &[u8], counter: u64, key: &[u32; 8], flags: u32, root: bool) -> [u32; 8] {
    let mut cv = *key;
    let len = data.len();
    let mut pos = 0usize;
    let mut first = true;
    loop {
        let end = (pos + BLOCK_LEN).min(len);
        let block = &data[pos.min(len)..end];
        let mut fl = flags;
        if first {
            fl |= CHUNK_START;
        }
        let last = end >= len;
        if last {
            fl |= CHUNK_END;
            if root {
                fl |= ROOT;
            }
        }
        let out = compress(
            &cv,
            &words_from_block(block),
            counter,
            block.len() as u32,
            fl,
        );
        cv.copy_from_slice(&out[..8]);
        first = false;
        pos = end;
        if last {
            break;
        }
    }
    cv
}

fn parent_out(
    left: &[u32; 8],
    right: &[u32; 8],
    key: &[u32; 8],
    flags: u32,
    root: bool,
) -> [u32; 16] {
    let mut block = [0u32; 16];
    block[..8].copy_from_slice(left);
    block[8..].copy_from_slice(right);
    let mut fl = flags | PARENT;
    if root {
        fl |= ROOT;
    }
    compress(key, &block, 0, 64, fl)
}

/// 单棵树：`input` 的 root 32 字节（`root_words` 的前 8 个字转 LE 字节）。
fn hash_root_words(input: &[u8], key: &[u32; 8], flags: u32) -> [u32; 16] {
    if input.len() <= CHUNK_LEN {
        // 单 chunk：最后一个 block 直接带 ROOT。
        let mut cv = *key;
        let len = input.len();
        let mut pos = 0usize;
        let mut first = true;
        loop {
            let end = (pos + BLOCK_LEN).min(len);
            let block = &input[pos.min(len)..end];
            let mut fl = flags;
            if first {
                fl |= CHUNK_START;
            }
            let last = end >= len;
            if last {
                fl |= CHUNK_END | ROOT;
            }
            let out = compress(&cv, &words_from_block(block), 0, block.len() as u32, fl);
            if last {
                return out;
            }
            cv.copy_from_slice(&out[..8]);
            first = false;
            pos = end;
        }
    }
    let left_len = left_subtree_len(input.len() as u64) as usize;
    let lcv = subtree_cv(&input[..left_len], 0, key, flags);
    let rcv = subtree_cv(
        &input[left_len..],
        (left_len / CHUNK_LEN) as u64,
        key,
        flags,
    );
    parent_out(&lcv, &rcv, key, flags, true)
}

fn subtree_cv(input: &[u8], counter_base: u64, key: &[u32; 8], flags: u32) -> [u32; 8] {
    if input.len() <= CHUNK_LEN {
        return chunk_cv(input, counter_base, key, flags, false);
    }
    let left_len = left_subtree_len(input.len() as u64) as usize;
    let lcv = subtree_cv(&input[..left_len], counter_base, key, flags);
    let rcv = subtree_cv(
        &input[left_len..],
        counter_base + (left_len / CHUNK_LEN) as u64,
        key,
        flags,
    );
    let out = parent_out(&lcv, &rcv, key, flags, false);
    let mut cv = [0u32; 8];
    cv.copy_from_slice(&out[..8]);
    cv
}

/// 最大左子树长度（字节）：最接近「至少留下一个 chunk」的 2 的幂块数。
fn left_subtree_len(input_len: u64) -> u64 {
    debug_assert!(input_len > CHUNK_LEN as u64);
    let chunks = (input_len - 1) / CHUNK_LEN as u64;
    // 取 ≤ chunks 的最大 2 的幂
    let mut l = 1u64;
    while l * 2 <= chunks {
        l *= 2;
    }
    l * CHUNK_LEN as u64
}

fn out_bytes(out: &[u32; 16]) -> [u8; 32] {
    let mut b = [0u8; 32];
    for i in 0..8 {
        b[i * 4..i * 4 + 4].copy_from_slice(&out[i].to_le_bytes());
    }
    b
}

/// 普通 BLAKE3 哈希（`blake3.Sum256` 等价）。
pub fn hash32(data: &[u8]) -> [u8; 32] {
    out_bytes(&hash_root_words(data, &IV, 0))
}

fn key_words(key: &[u8; 32]) -> [u32; 8] {
    let mut w = [0u32; 8];
    for i in 0..8 {
        let mut v = [0u8; 4];
        v.copy_from_slice(&key[i * 4..i * 4 + 4]);
        w[i] = u32::from_le_bytes(v);
    }
    w
}

/// `blake3.DeriveKey(k, ctx, material)`：`ctx` 可为任意字节。
pub fn derive_key_raw(context: &[u8], material: &[u8]) -> [u8; 32] {
    let ctx_key = out_bytes(&hash_root_words(context, &IV, DERIVE_KEY_CONTEXT));
    let out = hash_root_words(material, &key_words(&ctx_key), DERIVE_KEY_MATERIAL);
    out_bytes(&out)
}

/// 兼容 crate 的 `KEYED_HASH` 用法（本模块内用于自检）。
#[allow(dead_code)]
fn keyed_hash(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    out_bytes(&hash_root_words(data, &key_words(key), KEYED_HASH))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn as_ascii(bytes: &[u8]) -> &str {
        std::str::from_utf8(bytes).expect("test context must be ASCII")
    }

    #[test]
    fn hash32_matches_blake3_crate() {
        for len in [
            0usize, 1, 2, 63, 64, 65, 127, 1023, 1024, 1025, 2048, 2049, 3072, 4096, 5120, 6144,
            7168, 8000, 8192, 9000,
        ] {
            let data: Vec<u8> = (0..len).map(|i| (i * 7 + 3) as u8).collect();
            assert_eq!(hash32(&data), *blake3::hash(&data).as_bytes(), "len={len}");
            let key = [7u8; 32];
            assert_eq!(
                keyed_hash(&key, &data),
                *blake3::keyed_hash(&key, &data).as_bytes(),
                "keyed len={len}"
            );
        }
    }

    #[test]
    fn derive_key_raw_matches_crate_for_ascii_contexts() {
        let aaa = [b'a'; 200];
        let contexts: [&[u8]; 6] = [
            b"VLESS",
            b"",
            b"x",
            b"context-1234567890",
            b"aaaaaaaa",
            &aaa,
        ];
        for ctx in contexts {
            for len in [0usize, 1, 32, 64, 1024, 1120, 8000] {
                let material: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(11)).collect();
                assert_eq!(
                    derive_key_raw(ctx, &material),
                    blake3::derive_key(as_ascii(ctx), &material),
                    "ctx={ctx:?} len={len}"
                );
            }
        }
    }

    #[test]
    fn derive_key_raw_is_binary_safe() {
        // 二进制 context 只需与自身可复现，且不 panic。
        let ctx = [0x17u8, 3, 3, 0, 0x11, 0xff, 0x00];
        let a = derive_key_raw(&ctx, b"payload");
        let b = derive_key_raw(&ctx, b"payload");
        assert_eq!(a, b);
        assert_ne!(
            a,
            derive_key_raw(&[0x17u8, 3, 3, 0, 0x11, 0xff, 0x01], b"payload")
        );
    }

    #[test]
    fn left_subtree_len_picks_largest_power_of_two_chunks() {
        // 仅在 > CHUNK_LEN 时调用（debug_assert），锁定 BLAKE3 树的左子树切分。
        assert_eq!(left_subtree_len(1025), 1024);
        assert_eq!(left_subtree_len(2048), 1024);
        assert_eq!(left_subtree_len(2049), 2048);
        assert_eq!(left_subtree_len(3072), 2048);
        assert_eq!(left_subtree_len(3073), 2048);
        assert_eq!(left_subtree_len(4096), 2048);
        assert_eq!(left_subtree_len(4097), 4096);
        assert_eq!(left_subtree_len(8192), 4096);
        assert_eq!(left_subtree_len(8193), 8192);
        assert_eq!(left_subtree_len(16384), 8192);
    }

    #[test]
    fn word_layout_helpers_use_little_endian() {
        assert_eq!(words_from_block(&[]), [0u32; 16]);
        let w = words_from_block(&[1, 2, 3, 4]);
        assert_eq!(w[0], 0x0403_0201);
        assert_eq!(w[1], 0);
        let partial = words_from_block(&[0xff, 0, 0]);
        assert_eq!(partial[0], 0xff);
        let block64: Vec<u8> = (0..64).collect();
        let w64 = words_from_block(&block64);
        assert_eq!(w64[15], u32::from_le_bytes([60, 61, 62, 63]));

        let mut out = [0u32; 16];
        out[0] = 0x0102_0304;
        out[7] = 0xdead_beef;
        let b = out_bytes(&out);
        assert_eq!(&b[0..4], &[4, 3, 2, 1]);
        assert_eq!(&b[28..32], &[0xef, 0xbe, 0xad, 0xde]);

        let key: [u8; 32] = (0..32).collect::<Vec<u8>>().try_into().unwrap();
        let kw = key_words(&key);
        assert_eq!(kw[0], 0x0302_0100);
        assert_eq!(kw[7], 0x1f1e_1d1c);
    }

    #[test]
    fn derive_key_raw_sensitivity_and_length() {
        let k1 = derive_key_raw(b"ctx", b"m1");
        let k2 = derive_key_raw(b"ctx", b"m2");
        let k3 = derive_key_raw(b"ctx2", b"m1");
        assert_eq!(k1.len(), 32);
        assert_ne!(k1, k2);
        assert_ne!(k1, k3);
        // 同输入可复现。
        assert_eq!(k1, derive_key_raw(b"ctx", b"m1"));
    }
}
