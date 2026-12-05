//! 官方 `xdns/domain.go`：把载荷 base32 编到域名标签里。

use super::dns::{Name, TYPE_A, TYPE_AAAA, TYPE_CNAME, TYPE_TXT};

const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// 官方 `base32Encoding.DecodedLen`（`NoPadding`）。
pub fn decoded_len(n: usize) -> usize {
    n / 8 * 5 + n % 8 * 5 / 8
}

/// 官方 `base32Encoding.EncodedLen`（`NoPadding`）。
pub fn encoded_len(n: usize) -> usize {
    n / 5 * 8 + (n % 5 * 8).div_ceil(5)
}

/// `base32.StdEncoding.WithPadding(NoPadding).Encode`：输出大写字母。
pub fn base32_encode(src: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(encoded_len(src.len()));
    let mut buf = 0u32;
    let mut bits = 0u32;
    for &b in src {
        buf = (buf << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((buf >> bits) & 0x1F) as usize]);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((buf << (5 - bits)) & 0x1F) as usize]);
    }
    out
}

/// `base32.StdEncoding.WithPadding(NoPadding).Decode`：输入必须大写（调用方先 `ToUpper`）。
pub fn base32_decode(src: &[u8]) -> Result<Vec<u8>, ()> {
    let mut out = Vec::with_capacity(decoded_len(src.len()));
    let mut buf = 0u32;
    let mut bits = 0u32;
    for &c in src {
        let v = match c {
            b'A'..=b'Z' => (c - b'A') as u32,
            b'2'..=b'7' => (c - b'2' + 26) as u32,
            _ => return Err(()),
        };
        buf = (buf << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    Ok(out)
}

pub fn to_lower(b: &mut [u8]) {
    for c in b.iter_mut() {
        if c.is_ascii_uppercase() {
            *c += b'a' - b'A';
        }
    }
}

pub fn to_upper(b: &mut [u8]) {
    for c in b.iter_mut() {
        if c.is_ascii_lowercase() {
            *c -= b'a' - b'A';
        }
    }
}

/// 官方 `TypeMap`：查询类型 → 载荷首字节的低 2 位。
pub fn type_map(t: u16) -> Option<u8> {
    Some(match t {
        TYPE_A => 0,
        TYPE_CNAME => 1,
        TYPE_TXT => 2,
        TYPE_AAAA => 3,
        _ => return None,
    })
}

/// 官方 `TypeMap_`：低 2 位 → 查询类型。
pub fn type_map_rev(v: u8) -> u16 {
    match v & 3 {
        0 => TYPE_A,
        1 => TYPE_CNAME,
        2 => TYPE_TXT,
        _ => TYPE_AAAA,
    }
}

#[derive(Clone, Debug)]
pub struct Domain {
    name: Name,
    pub len_limit: i32,
    pub label_limit: i32,
    pub types: Vec<u16>,
    pub edns0: u16,
    pub cap: usize,
    pub len_max: usize,
}

impl Domain {
    /// 官方 `NewDomain`，含全部配置期校验与 `cap`/`lenMax` 推导。
    pub fn new(
        domain: &str,
        len_limit: i32,
        label_limit: i32,
        types: Vec<u16>,
        edns0: u16,
    ) -> Result<Self, String> {
        if domain.contains("..") {
            return Err("invalid domain".to_string());
        }
        if !(0..=255).contains(&len_limit) {
            return Err("lenLimit < 0 || lenLimit > 255".to_string());
        }
        if !(0..=63).contains(&label_limit) {
            return Err("labelLimit < 0 || labelLimit > 63".to_string());
        }
        if types.is_empty() {
            return Err("empty types".to_string());
        }
        for t in &types {
            if !matches!(*t, TYPE_A | TYPE_CNAME | TYPE_TXT | TYPE_AAAA) {
                return Err("unknown types".to_string());
            }
        }
        if edns0 != 0 && !(512..=4096).contains(&edns0) {
            return Err("edns0 != 0 && (edns0 < 512 || edns0 > 4096)".to_string());
        }
        // 官方先 `idna.ToASCII` 只是校验/规整，`NewName` 用的是原始域名 + "."。
        let ascii = idna::domain_to_ascii(domain).map_err(|_| "idna error".to_string())?;
        let ascii = ascii.trim_matches('.').to_string();
        let _ = ascii;
        let name = Name::new(&format!("{domain}."))?;

        if len_limit < name.len() as i32 + 1 {
            return Err("lenLimit < int(name.Length)+1".to_string());
        }
        let n = (len_limit - name.len() as i32 - 1) / (label_limit + 1);
        let left = (len_limit - name.len() as i32 - 1) % (label_limit + 1);
        let mut total = (n * label_limit) as usize;
        if left > 1 {
            total += (left - 1) as usize;
        }
        let cap = decoded_len(total);
        if cap < 17 {
            return Err("cap < 17".to_string());
        }
        let total = encoded_len(cap);
        let mut len_max = name.len() + 1 + total + total / label_limit as usize;
        if !total.is_multiple_of(label_limit as usize) {
            len_max += 1;
        }
        Ok(Self {
            name,
            len_limit,
            label_limit,
            types,
            edns0,
            cap,
            len_max,
        })
    }

    /// 官方 `Show()`：`fmt.Sprint(name, cap)`，`Sprint` 对 Stringer 会插一个空格。
    pub fn show(&self) -> String {
        format!("{} {}", self.name.display(), self.cap)
    }

    /// 官方 `IsDomain`：问题名长度必须更长，且尾部（大小写不敏感）等于本域名。
    pub fn is_domain(&self, name: &Name) -> bool {
        if self.name.len() >= name.len() {
            return false;
        }
        let a = self.name.data();
        let b = name.data();
        let mut i = self.name.len();
        let mut j = name.len();
        while i > 0 {
            i -= 1;
            j -= 1;
            let ca = a[i];
            let cb = b[j];
            let la = if ca.is_ascii_uppercase() { ca + 32 } else { ca };
            let lb = if cb.is_ascii_uppercase() { cb + 32 } else { cb };
            if la != lb {
                return false;
            }
        }
        true
    }

    pub fn has_type(&self, qtype: u16) -> bool {
        self.types.contains(&qtype)
    }

    /// 官方 `Encode`：载荷 → base32（小写）→ 按 `labelLimit` 切块 → 拼上本域名。
    pub fn encode(&self, data: &[u8]) -> Name {
        let mut encoded = base32_encode(data);
        to_lower(&mut encoded[..encoded_len(data.len())]);
        let mut text = Vec::new();
        let mut rest = &encoded[..encoded_len(data.len())];
        while !rest.is_empty() {
            let size = rest.len().min(self.label_limit as usize);
            text.extend_from_slice(&rest[..size]);
            text.push(b'.');
            rest = &rest[size..];
        }
        text.extend_from_slice(self.name.data());
        Name::from_text(text)
    }

    /// 官方 `Decode`：剥掉域名后缀、收集字符、转大写、base32 解出载荷。
    pub fn decode(&self, name: &Name) -> Vec<u8> {
        if !self.is_domain(name) {
            return Vec::new();
        }
        let b2 = &name.data()[..name.len() - self.name.len()];
        let mut b1 = Vec::with_capacity(b2.len());
        for &c in b2 {
            if c != b'.' {
                b1.push(c);
            }
        }
        to_upper(&mut b1);
        base32_decode(&b1).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_matches_go_lengths() {
        assert_eq!(decoded_len(236), 147);
        assert_eq!(decoded_len(235), 146);
        assert_eq!(encoded_len(147), 236);
        assert_eq!(base32_encode(b""), b"".to_vec());
        assert_eq!(base32_encode(b"f"), b"MY".to_vec());
        assert_eq!(base32_encode(b"fo"), b"MZXQ".to_vec());
        let e = base32_encode(b"hello");
        assert_eq!(base32_decode(&e).unwrap(), b"hello");
    }

    #[test]
    fn new_domain_matches_official_cap() {
        // 官方 -test 实测：a.example.com. → 147；b.test.org.（lenLimit 200、labelLimit 50）→ 115
        let d = Domain::new("a.example.com", 255, 63, vec![1, 5, 16, 28], 0).unwrap();
        assert_eq!(d.cap, 147);
        assert_eq!(d.show(), "a.example.com. 147");
        let d = Domain::new("b.test.org", 200, 50, vec![1, 5, 16, 28], 0).unwrap();
        assert_eq!(d.cap, 115);
        assert_eq!(d.name.len(), 11);
        assert_eq!(
            d.len_max,
            11 + 1 + encoded_len(115) + encoded_len(115) / 50 + 1
        );
    }

    #[test]
    fn new_domain_rejects_like_official() {
        for (name, len, label, types, edns, err) in [
            ("a..b", 255, 63, vec![1], 0, "invalid domain"),
            ("a.b", 300, 63, vec![1], 0, "lenLimit < 0 || lenLimit > 255"),
            (
                "a.b",
                255,
                80,
                vec![1],
                0,
                "labelLimit < 0 || labelLimit > 63",
            ),
            ("a.b", 255, 63, vec![], 0, "empty types"),
            ("a.b", 255, 63, vec![2], 0, "unknown types"),
            (
                "a.b",
                255,
                63,
                vec![1],
                100,
                "edns0 != 0 && (edns0 < 512 || edns0 > 4096)",
            ),
            ("a.b", 4, 63, vec![1], 0, "lenLimit < int(name.Length)+1"),
        ] {
            assert_eq!(
                Domain::new(name, len, label, types, edns).unwrap_err(),
                err,
                "{name}"
            );
        }
    }

    #[test]
    fn encode_decode_round_trip() {
        let d = Domain::new("a.example.com", 255, 63, vec![1], 0).unwrap();
        for len in [1usize, 3, 40, 147] {
            let data: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(3)).collect();
            let name = d.encode(&data);
            assert!(d.is_domain(&name));
            assert!(name.len() <= 254);
            assert_eq!(d.decode(&name), data, "len {len}");
        }
        // 大小写不敏感
        let upper = Name::from_text(d.encode(b"abc").data().to_ascii_uppercase());
        // 注意 `.` 会被 to_ascii_uppercase 保留
        assert!(d.is_domain(&upper));
        assert_eq!(d.decode(&upper), b"abc");
        // 非本域名
        assert!(!d.is_domain(&Name::new("other.com.").unwrap()));
    }
}
