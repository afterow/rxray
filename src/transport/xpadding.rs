//! Xray `xPadding` semantics (`transport/internet/splithttp/xpadding.go`).
//!
//! Padding length is validated on the HPACK/QPACK *Huffman-encoded* byte length
//! for `tokenish`, and on the raw length for `repeat-x`. The Huffman bit-length
//! table below is RFC 7541 Appendix B (same table QPACK uses).

pub const HUFF_BITS: [u8; 256] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28,
    28, 28, 28, 28, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 28,
    6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6,
    5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10,
    13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6,
    15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5,
    6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28,
    20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23, 23, 23, 24, 23,
    24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24,
    22, 21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23,
    21, 21, 22, 21, 23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23,
    26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25,
    19, 21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27,
    20, 24, 20, 21, 22, 21, 21, 23, 22, 22, 25, 25, 24, 24, 26, 23,
    26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
];

/// Huffman-encoded byte length of `s` (Go's `hpack.HuffmanEncodeLength`).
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

/// `GenerateTokenishPaddingBase62`: grow/shrink a base62 string until its
/// Huffman-encoded length is within ±2 bytes of `target`.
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
        // `repeat-x` and anything unknown.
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
        // 'X' is an 8-bit code in RFC 7541 Appendix B, so 13 chars stay 13 bytes.
        assert_eq!(huffman_len("XXXXXXXXXXXXX"), 13);
        // '0' is 5 bits -> 16 chars give 80 bits -> 10 bytes.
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
}
