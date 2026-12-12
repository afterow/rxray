//! Go `netip.ParseAddr` 的复刻：xicmp 的配置期唯一校验就是它，官方连错误文案
//! 都原样透传（`Xicmp.Build` 直接 `return nil, err`），所以这里逐字对齐 Go
//! 的解析分支与 `strconv.Quote` 的引号口径。
//!
//! 覆盖的错误文案：`unable to parse IP`、`missing IPv6 address`、IPv4 的
//! `IPv4 address too short` / `too long` / `must have at least one digit` /
//! `has octet with leading zero` / `value >255`、IPv6 的各条，以及统一的
//! `(at "...")` 后缀。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Go `strconv.Quote` 的近似实现（ASCII 精确；非 ASCII 按 `\u` 转义）。
pub fn go_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{7}' => out.push_str("\\a"),
            '\u{8}' => out.push_str("\\b"),
            '\u{b}' => out.push_str("\\v"),
            '\u{c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 || (c as u32) == 0x7f => {
                out.push_str(&format!("\\x{:02x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn fail(inp: &str, msg: &str, at: Option<&str>) -> String {
    match at {
        Some(a) => format!("ParseAddr({}): {} (at {})", go_quote(inp), msg, go_quote(a)),
        None => format!("ParseAddr({}): {}", go_quote(inp), msg),
    }
}

/// Go `netip.ParseAddr`：成功返回地址（IPv6 的 zone 被丢弃）。
pub fn parse_addr(s: &str) -> Result<IpAddr, String> {
    for (i, b) in s.bytes().enumerate() {
        match b {
            b'.' => return parse_ipv4(s).map(|v4| IpAddr::V4(Ipv4Addr::from(v4))),
            b':' => return parse_ipv6(s).map(|v6| IpAddr::V6(Ipv6Addr::from(v6))),
            b'%' => return Err(fail(s, "missing IPv6 address", None)),
            _ => {
                let _ = i;
            }
        }
    }
    Err(fail(s, "unable to parse IP", None))
}

fn parse_ipv4(inp: &str) -> Result<[u8; 4], String> {
    let mut fields = [0u8; 4];
    parse_ipv4_fields(inp, 0, inp.len(), &mut fields)?;
    Ok(fields)
}

fn parse_ipv4_fields(
    inp: &str,
    off: usize,
    end: usize,
    fields: &mut [u8; 4],
) -> Result<(), String> {
    let s = &inp[off..end];
    let bytes = s.as_bytes();
    let mut val: u32 = 0;
    let mut pos = 0usize;
    let mut dig_len = 0usize;
    for i in 0..bytes.len() {
        let c = bytes[i];
        if c.is_ascii_digit() {
            if dig_len == 1 && val == 0 {
                return Err(fail(inp, "IPv4 field has octet with leading zero", None));
            }
            val = val * 10 + (c - b'0') as u32;
            dig_len += 1;
            if val > 255 {
                return Err(fail(inp, "IPv4 field has value >255", None));
            }
        } else if c == b'.' {
            if i == 0 || i + 1 == bytes.len() || bytes[i - 1] == b'.' {
                return Err(fail(
                    inp,
                    "IPv4 field must have at least one digit",
                    Some(&s[i..]),
                ));
            }
            if pos == 3 {
                return Err(fail(inp, "IPv4 address too long", None));
            }
            fields[pos] = val as u8;
            pos += 1;
            val = 0;
            dig_len = 0;
        } else {
            return Err(fail(inp, "unexpected character", Some(&s[i..])));
        }
    }
    if pos < 3 {
        return Err(fail(inp, "IPv4 address too short", None));
    }
    fields[3] = val as u8;
    Ok(())
}

fn parse_ipv6(inp: &str) -> Result<[u8; 16], String> {
    let mut body = inp;
    let mut zone: Option<&str> = None;
    if let Some(i) = inp.find('%') {
        body = &inp[..i];
        let z = &inp[i + 1..];
        if z.is_empty() {
            return Err(fail(inp, "zone must be a non-empty string", None));
        }
        zone = Some(z);
    }
    let _ = zone;

    let mut ip = [0u8; 16];
    let mut ellipsis: i32 = -1;
    let mut s = body;
    if s.len() >= 2 && s.as_bytes()[0] == b':' && s.as_bytes()[1] == b':' {
        ellipsis = 0;
        s = &s[2..];
        if s.is_empty() {
            return Ok(ip);
        }
    }

    let mut i = 0usize;
    while i < 16 {
        let mut off = 0usize;
        let mut acc: u32 = 0;
        while off < s.len() {
            let c = s.as_bytes()[off];
            if c.is_ascii_digit() {
                acc = (acc << 4) + (c - b'0') as u32;
            } else if (b'a'..=b'f').contains(&c) {
                acc = (acc << 4) + (c - b'a' + 10) as u32;
            } else if (b'A'..=b'F').contains(&c) {
                acc = (acc << 4) + (c - b'A' + 10) as u32;
            } else {
                break;
            }
            if off > 3 {
                return Err(fail(inp, "each group must have 4 or less digits", Some(s)));
            }
            if acc > 0xffff {
                return Err(fail(inp, "IPv6 field has value >=2^16", Some(s)));
            }
            off += 1;
        }
        if off == 0 {
            return Err(fail(
                inp,
                "each colon-separated field must have at least one digit",
                Some(s),
            ));
        }

        // 末尾的嵌入式 IPv4。
        if off < s.len() && s.as_bytes()[off] == b'.' {
            if ellipsis < 0 && i != 12 {
                return Err(fail(
                    inp,
                    "embedded IPv4 address must replace the final 2 fields of the address",
                    Some(s),
                ));
            }
            if i + 4 > 16 {
                return Err(fail(
                    inp,
                    "too many hex fields to fit an embedded IPv4 at the end of the address",
                    Some(s),
                ));
            }
            let mut end = inp.len();
            if let Some(z) = zone {
                end -= z.len() + 1;
            }
            let start = end - s.len();
            let mut fields = [0u8; 4];
            parse_ipv4_fields(inp, start, end, &mut fields)?;
            ip[i..i + 4].copy_from_slice(&fields);
            s = "";
            i += 4;
            break;
        }

        ip[i] = (acc >> 8) as u8;
        ip[i + 1] = acc as u8;
        i += 2;
        s = &s[off..];
        if s.is_empty() {
            break;
        }
        if s.as_bytes()[0] != b':' {
            return Err(fail(inp, "unexpected character, want colon", Some(s)));
        } else if s.len() == 1 {
            return Err(fail(
                inp,
                "colon must be followed by more characters",
                Some(s),
            ));
        }
        s = &s[1..];
        if s.as_bytes()[0] == b':' {
            if ellipsis >= 0 {
                return Err(fail(inp, "multiple :: in address", Some(s)));
            }
            ellipsis = i as i32;
            s = &s[1..];
            if s.is_empty() {
                break;
            }
        }
    }

    if !s.is_empty() {
        return Err(fail(inp, "trailing garbage after address", Some(s)));
    }
    if i < 16 {
        if ellipsis < 0 {
            return Err(fail(inp, "address string too short", None));
        }
        let n = 16 - i;
        let ell = ellipsis as usize;
        for j in (ell..i).rev() {
            ip[j + n] = ip[j];
        }
        ip[ell..ell + n].fill(0);
    } else if ellipsis >= 0 {
        return Err(fail(
            inp,
            "the :: must expand to at least one field of zeros",
            None,
        ));
    }
    Ok(ip)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 这些期望值全部来自官方二进制 `xray run -test`（Xray 26.11.9）的真值。
    #[test]
    fn matches_official_error_texts() {
        assert_eq!(
            parse_addr("1.2.3").unwrap_err(),
            "ParseAddr(\"1.2.3\"): IPv4 address too short"
        );
        assert_eq!(
            parse_addr("").unwrap_err(),
            "ParseAddr(\"\"): unable to parse IP"
        );
        assert_eq!(
            parse_addr(" 1.2.3.4").unwrap_err(),
            "ParseAddr(\" 1.2.3.4\"): unexpected character (at \" 1.2.3.4\")"
        );
        assert!(parse_addr("1.2.3.4").is_ok());
        assert!(parse_addr("::1").is_ok());
        assert!(parse_addr("2001:db8::1").is_ok());
        assert!(parse_addr("::ffff:1.2.3.4").unwrap().is_ipv6());
    }

    #[test]
    fn ipv4_edge_cases() {
        assert_eq!(
            parse_addr("1.2.3.4.5").unwrap_err(),
            "ParseAddr(\"1.2.3.4.5\"): IPv4 address too long"
        );
        assert_eq!(
            parse_addr("01.2.3.4").unwrap_err(),
            "ParseAddr(\"01.2.3.4\"): IPv4 field has octet with leading zero"
        );
        assert_eq!(
            parse_addr("1.2.3.256").unwrap_err(),
            "ParseAddr(\"1.2.3.256\"): IPv4 field has value >255"
        );
        assert_eq!(
            parse_addr("1..2.3").unwrap_err(),
            "ParseAddr(\"1..2.3\"): IPv4 field must have at least one digit (at \".2.3\")"
        );
    }

    #[test]
    fn ipv6_edge_cases() {
        assert_eq!(
            parse_addr(":::").unwrap_err(),
            "ParseAddr(\":::\"): each colon-separated field must have at least one digit (at \":\")"
        );
        assert_eq!(
            parse_addr("1:2").unwrap_err(),
            "ParseAddr(\"1:2\"): address string too short"
        );
        assert!(parse_addr("fe80::1%eth0").is_ok());
        assert_eq!(
            parse_addr("::1%").unwrap_err(),
            "ParseAddr(\"::1%\"): zone must be a non-empty string"
        );
        assert_eq!(
            parse_addr("::1::2").unwrap_err(),
            "ParseAddr(\"::1::2\"): multiple :: in address (at \":2\")"
        );
    }

    #[test]
    fn go_quote_escapes_special_and_keeps_utf8() {
        // 引号、反斜杠、具名控制转义。
        assert_eq!(go_quote("a\"b\\c\n\r\t\x07"), r#""a\"b\\c\n\r\t\a""#);
        // 无具名转义的控制字节走 \xNN。
        assert_eq!(go_quote("x\x00\x1f\x7f"), r#""x\x00\x1f\x7f""#);
        // 可打印 ASCII 与合法 UTF-8 原样输出。
        assert_eq!(go_quote("abc 123"), r#""abc 123""#);
        assert_eq!(go_quote("中文"), r#""中文""#);
    }

    #[test]
    fn parse_addr_ipv4_success_and_dotted_errors() {
        for ok in ["1.2.3.4", "0.0.0.0", "255.255.255.255", "127.0.0.1"] {
            assert!(parse_addr(ok).is_ok(), "{ok} 应解析成功");
        }
        // 开头点 / 末尾点：字段缺数字。
        assert_eq!(
            parse_addr(".1.2.3").unwrap_err(),
            "ParseAddr(\".1.2.3\"): IPv4 field must have at least one digit (at \".1.2.3\")"
        );
        assert_eq!(
            parse_addr("1.2.3.").unwrap_err(),
            "ParseAddr(\"1.2.3.\"): IPv4 field must have at least one digit (at \".\")"
        );
        // 非数字字符。
        assert_eq!(
            parse_addr("1.2.3.x").unwrap_err(),
            "ParseAddr(\"1.2.3.x\"): unexpected character (at \"x\")"
        );
        // IPv4 串里带 zone 不被 IPv4 解析接受。
        assert_eq!(
            parse_addr("1.2.3.4%eth0").unwrap_err(),
            "ParseAddr(\"1.2.3.4%eth0\"): unexpected character (at \"%eth0\")"
        );
    }

    #[test]
    fn parse_addr_ipv6_success_forms_and_zone() {
        for ok in [
            "::",
            "::1",
            "2001:db8::1",
            "2001:db8:0:0:0:0:0:1",
            "fe80::1",
            "::ffff:1.2.3.4",
            "::1.2.3.4",
            "1:2:3:4:5:6:1.2.3.4",
        ] {
            assert!(parse_addr(ok).is_ok(), "{ok} 应解析成功");
        }
        // zone 被丢弃：返回的 V6 地址不含 %eth0。
        let addr = parse_addr("fe80::1%eth0").unwrap();
        assert_eq!(addr, "fe80::1".parse::<IpAddr>().unwrap());
        assert!(addr.is_ipv6());
        // IPv4-mapped 形态仍是 IPv6。
        assert!(parse_addr("::ffff:1.2.3.4").unwrap().is_ipv6());
    }

    #[test]
    fn parse_addr_ipv6_error_matrix() {
        // 9 个 hex 组：填满 16 字节后仍有残留。
        assert_eq!(
            parse_addr("1:2:3:4:5:6:7:8:9").unwrap_err(),
            "ParseAddr(\"1:2:3:4:5:6:7:8:9\"): trailing garbage after address (at \"9\")"
        );
        // 单组超过 4 个 hex 数字。
        assert_eq!(
            parse_addr("12345::").unwrap_err(),
            "ParseAddr(\"12345::\"): each group must have 4 or less digits (at \"12345::\")"
        );
        // 嵌入式 IPv4 位置不对（未替换最后两个字段）。
        assert_eq!(
            parse_addr("1:2:3:4:5:1.2.3.4").unwrap_err(),
            "ParseAddr(\"1:2:3:4:5:1.2.3.4\"): embedded IPv4 address must replace the final 2 fields of the address (at \"1.2.3.4\")"
        );
        // 冒号后缺字符。
        assert_eq!(
            parse_addr("1:").unwrap_err(),
            "ParseAddr(\"1:\"): colon must be followed by more characters (at \":\")"
        );
        assert_eq!(
            parse_addr("1:2:").unwrap_err(),
            "ParseAddr(\"1:2:\"): colon must be followed by more characters (at \":\")"
        );
        // 多个 ::。
        assert_eq!(
            parse_addr("1::2::3").unwrap_err(),
            "ParseAddr(\"1::2::3\"): multiple :: in address (at \":3\")"
        );
    }

    #[test]
    fn parse_addr_dispatch_misc() {
        // 无点无冒号无百分号 → 无法识别。
        assert_eq!(
            parse_addr("abc").unwrap_err(),
            "ParseAddr(\"abc\"): unable to parse IP"
        );
        // 单独的 % 走 IPv6 缺地址分支。
        assert_eq!(
            parse_addr("%").unwrap_err(),
            "ParseAddr(\"%\"): missing IPv6 address"
        );
        // 空串与纯空白。
        assert_eq!(
            parse_addr("").unwrap_err(),
            "ParseAddr(\"\"): unable to parse IP"
        );
        assert!(parse_addr(" ").is_err());
    }
}
