//! xray `xPadding` 语义（`transport/internet/splithttp/xpadding.go`）。
//!
//! 填充长度在 `tokenish` 下按 HPACK/QPACK「Huffman 编码后」的字节长度
//! 校验，`repeat-x` 下按原始长度校验。下面的 Huffman 位长
//! 表来自 RFC 7541 附录 B（QPACK 用的是同一张表）。

pub const HUFF_BITS: [u8; 256] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28,
    28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5,
    5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, 15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6,
    6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22,
    23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22,
    21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20,
    22, 22, 22, 23, 22, 22, 23, 26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19,
    21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22,
    22, 25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
];

/// `s` 的 Huffman 编码后字节长度（对应 Go 的 `hpack.HuffmanEncodeLength`）。
pub fn huffman_len(s: &str) -> usize {
    let bits: usize = s.bytes().map(|b| HUFF_BITS[b as usize] as usize).sum();
    bits.div_ceil(8)
}

const CHARSET_BASE62: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const AVG_HUFFMAN_BYTES_PER_CHAR: f64 = 0.8;
const TOLERANCE: i32 = 2;

fn rand_string(n: usize) -> String {
    use rand::Rng;
    let mut rng = rand::thread_rng();
    (0..n)
        .map(|_| CHARSET_BASE62[rng.gen_range(0..CHARSET_BASE62.len())] as char)
        .collect()
}

/// `GenerateTokenishPaddingBase62`：增删 base62 字符串，
/// 直到其 Huffman 编码长度落在 `target` 的 ±2 字节内。
pub fn tokenish_padding(target: usize) -> String {
    let n = (((target as f64) / AVG_HUFFMAN_BYTES_PER_CHAR).ceil() as usize).max(1);
    let mut s = rand_string(n);
    let mut adjust = b'X';
    for _ in 0..150 {
        let cur = huffman_len(&s) as i32;
        let diff = cur - target as i32;
        if diff.abs() <= TOLERANCE {
            return s;
        }
        if diff < 0 {
            s.push(adjust as char);
            adjust = if adjust == b'X' { b'Z' } else { b'X' };
        } else {
            if s.len() <= 1 {
                return s;
            }
            s.pop();
        }
    }
    s
}

pub fn generate(method: &str, len: usize) -> String {
    if len == 0 {
        return String::new();
    }
    match method {
        "tokenish" => {
            let v = tokenish_padding(len);
            if v.is_empty() {
                "X".repeat(len)
            } else {
                v
            }
        }
        // `repeat-x` 及其它未知类型。
        _ => "X".repeat(len),
    }
}

pub fn is_valid(value: &str, from: i32, to: i32, method: &str) -> bool {
    if value.is_empty() {
        return false;
    }
    let n = match method {
        "tokenish" => huffman_len(value) as i32,
        _ => value.len() as i32,
    };
    let (f, t) = if method == "tokenish" {
        ((from - TOLERANCE).max(0), to + TOLERANCE)
    } else {
        (from, to)
    };
    n >= f && n <= t
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn huffman_len_matches_go() {
        // 'X' 在 RFC 7541 附录 B 中是 8 位码，所以 13 个字符仍是 13 字节。
        assert_eq!(huffman_len("XXXXXXXXXXXXX"), 13);
        // '0' 是 5 位 -> 16 个字符 80 位 -> 10 字节。
        assert_eq!(huffman_len("0000000000000000"), 10);
        assert_eq!(huffman_len(""), 0);
    }

    #[test]
    fn tokenish_hits_target() {
        for target in [100usize, 300, 700, 1000] {
            let v = tokenish_padding(target);
            let d = huffman_len(&v) as i32 - target as i32;
            assert!(d.abs() <= 2, "target {target} got {v:?}");
        }
    }

    #[test]
    fn repeat_x_validates_length() {
        assert!(is_valid(&"X".repeat(300), 100, 1000, "repeat-x"));
        assert!(!is_valid(&"X".repeat(50), 100, 1000, "repeat-x"));
        assert!(!is_valid("", 100, 1000, "repeat-x"));
    }

    #[test]
    fn huffman_len_single_and_partial_bytes() {
        // 'X' 8 位 → 1 字节；'0' 5 位 → 1 字节；两个 '0' 10 位向上取整 2 字节。
        assert_eq!(huffman_len("X"), 1);
        assert_eq!(huffman_len("0"), 1);
        assert_eq!(huffman_len("XX"), 2);
        assert_eq!(huffman_len("00"), 2);
        // 纯 ASCII 空格（6 位）单字符仍占 1 字节。
        assert_eq!(huffman_len(" "), 1);
    }

    #[test]
    fn rand_string_uses_base62_charset() {
        let s = rand_string(40);
        assert_eq!(s.len(), 40);
        assert!(s.chars().all(|c| CHARSET_BASE62.contains(&(c as u8))));
    }

    #[test]
    fn generate_zero_and_method_dispatch() {
        // len=0 一律空串。
        assert_eq!(generate("tokenish", 0), "");
        assert_eq!(generate("repeat-x", 0), "");
        assert_eq!(generate("anything", 0), "");
        // repeat-x 与未知方法都是精确 X 填充。
        assert_eq!(generate("repeat-x", 5), "XXXXX");
        assert_eq!(generate("unknown", 7), "XXXXXXX");
        // tokenish 非空（内部随机命中或兜底）。
        assert!(!generate("tokenish", 50).is_empty());
    }

    #[test]
    fn is_valid_tokenish_tolerance_and_lower_clamp() {
        // tokenish 在 [from-2, to+2] 内，下界夹到 0。
        assert!(is_valid(&"X".repeat(12), 10, 20, "tokenish"));
        assert!(!is_valid(&"X".repeat(5), 10, 20, "tokenish"));
        assert!(!is_valid(&"X".repeat(25), 10, 20, "tokenish"));
        // from=to=10 → 有效区间 [8,12]。
        assert!(is_valid(&"X".repeat(8), 10, 10, "tokenish"));
        assert!(is_valid(&"X".repeat(12), 10, 10, "tokenish"));
        assert!(!is_valid(&"X".repeat(13), 10, 10, "tokenish"));
        // from=0 时下界钳为 0，单字符合法。
        assert!(is_valid("X", 0, 5, "tokenish"));
        // 空值始终非法。
        assert!(!is_valid("", 0, 5, "tokenish"));
    }

    #[test]
    fn is_valid_repeat_x_exact_bounds_and_unknown_method() {
        // repeat-x 不加容差，边界精确。
        assert!(is_valid(&"X".repeat(100), 100, 100, "repeat-x"));
        assert!(!is_valid(&"X".repeat(99), 100, 100, "repeat-x"));
        assert!(!is_valid(&"X".repeat(101), 100, 100, "repeat-x"));
        // 未知方法按原始长度（repeat-x 语义）校验。
        assert!(is_valid("abc", 1, 3, "some-other"));
        assert!(!is_valid("abcd", 1, 3, "some-other"));
    }
}
