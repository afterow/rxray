//! 复刻 Go `time.ParseDuration` 的解析与报错文案。
//!
//! 官方 `infra/conf/cfgcommon/duration.Duration` 的 `UnmarshalJSON` 对字符串直接调
//! `time.ParseDuration`，错误串原样进配置加载链；对非字符串返回 `invalid duration: <%v>`。
//! 所以这里逐字对齐三类错误：
//!   `time: invalid duration "..."`
//!   `time: missing unit in duration "..."`
//!   `time: unknown unit "u" in duration "..."`

use serde_json::Value;

fn quote(s: &str) -> String {
    // Go 的 %q：双引号包裹，内部转义用反斜杠转义常见字符。duration 原文一般只有
    // 可见 ASCII，这里把引号、反斜杠与控制字符按 Go 规则转义。
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\x{:02x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn unit_map(u: &str) -> Option<u64> {
    Some(match u {
        "ns" => 1,
        "us" | "\u{00b5}s" | "\u{03bc}s" => 1_000,
        "ms" => 1_000_000,
        "s" => 1_000_000_000,
        "m" => 60 * 1_000_000_000,
        "h" => 3_600 * 1_000_000_000,
        _ => return None,
    })
}

/// Go `leadingInt`：返回 (值, 剩余)；溢出时 Err。
fn leading_int(s: &str) -> Result<(u64, &str), ()> {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut x: u64 = 0;
    while i < bytes.len() {
        let c = bytes[i];
        if !c.is_ascii_digit() {
            break;
        }
        let d = c - b'0';
        x = match x.checked_mul(10).and_then(|v| v.checked_add(d as u64)) {
            Some(v) => v,
            None => return Err(()),
        };
        i += 1;
    }
    Ok((x, &s[i..]))
}

/// Go `leadingFraction`：返回 (小数值 f, scale, 剩余)。溢出时 f 截断。
fn leading_fraction(s: &str) -> (u64, f64, &str) {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut f: u64 = 0;
    let mut scale: f64 = 1.0;
    let mut overflow = false;
    while i < bytes.len() {
        let c = bytes[i];
        if !c.is_ascii_digit() {
            break;
        }
        if overflow {
            i += 1;
            continue;
        }
        if f > u64::MAX / 10 {
            overflow = true;
            i += 1;
            continue;
        }
        let d = (c - b'0') as u64;
        let n = f * 10;
        if n > u64::MAX - d {
            overflow = true;
            i += 1;
            continue;
        }
        f = n + d;
        scale *= 10.0;
        i += 1;
    }
    (f, scale, &s[i..])
}

/// 复刻 Go `time.ParseDuration`，返回纳秒。错误串与 Go 逐字一致。
pub fn parse_duration(orig: &str) -> Result<i64, String> {
    let invalid = || format!("time: invalid duration {}", quote(orig));
    let mut s = orig;
    let mut neg = false;
    if !s.is_empty() {
        let first = s.as_bytes()[0];
        if first == b'-' || first == b'+' {
            neg = first == b'-';
            s = &s[1..];
        }
    }
    if s == "0" {
        return Ok(0);
    }
    if s.is_empty() {
        return Err(invalid());
    }
    let mut d: u64 = 0;
    while !s.is_empty() {
        let bytes = s.as_bytes();
        let c = bytes[0];
        if !(c == b'.' || c.is_ascii_digit()) {
            return Err(invalid());
        }
        let (v, rest) = leading_int(s).map_err(|_| invalid())?;
        let pre = rest.len() != s.len();
        let mut s2 = rest;
        let mut f: u64 = 0;
        let mut scale: f64 = 1.0;
        let mut post = false;
        if !s2.is_empty() && s2.as_bytes()[0] == b'.' {
            s2 = &s2[1..];
            let pl = s2.len();
            let (ff, ss, rest2) = leading_fraction(s2);
            f = ff;
            scale = ss;
            s2 = rest2;
            post = pl != s2.len();
        }
        if !pre && !post {
            return Err(invalid());
        }
        let mut i = 0usize;
        let b2 = s2.as_bytes();
        while i < b2.len() {
            let ch = b2[i];
            // 单位只含 ASCII 字母与 µ/μ 等多字节字符（高位字节）；遇到数字、
            // 小数点、空白或其它标点即视为单位结束，剩余部分回到主循环判定，
            // 避免把尾部空白吞进单位而误报 unknown unit（对齐 Go leadingUnit）。
            if ch.is_ascii_alphabetic() || ch >= 0x80 {
                i += 1;
            } else {
                break;
            }
        }
        if i == 0 {
            return Err(format!("time: missing unit in duration {}", quote(orig)));
        }
        let u = &s2[..i];
        s = &s2[i..];
        let unit = match unit_map(u) {
            Some(x) => x,
            None => {
                return Err(format!(
                    "time: unknown unit {} in duration {}",
                    quote(u),
                    quote(orig)
                ))
            }
        };
        if v > (1u64 << 63) / unit {
            return Err(invalid());
        }
        let mut vv = v.wrapping_mul(unit);
        if f > 0 {
            vv = vv.wrapping_add((f as f64 * (unit as f64 / scale)) as u64);
            if vv > (1u64 << 63) {
                return Err(invalid());
            }
        }
        d = d.wrapping_add(vv);
        if d > (1u64 << 63) {
            return Err(invalid());
        }
    }
    if neg {
        return Ok(-(d as i64));
    }
    if d > (1u64 << 63) - 1 {
        return Err(invalid());
    }
    Ok(d as i64)
}

/// Go `fmt` 对 `interface{}` 的 `%v` 渲染（官方 `invalid duration: %v` 用这个）。
/// JSON 解出来的类型只有 nil / bool / float64 / string / []any / map[string]any。
pub fn format_value(v: &Value) -> String {
    match v {
        Value::Null => "<nil>".to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => {
            // Go 把 JSON 数字解成 float64；%v 打印最短表示，整数不带小数点。
            if let Some(i) = n.as_i64() {
                if n.to_string()
                    .parse::<f64>()
                    .map(|f| f == i as f64)
                    .unwrap_or(false)
                {
                    return i.to_string();
                }
            }
            if let Some(f) = n.as_f64() {
                if f.is_finite() && f.fract() == 0.0 && f.abs() < 1e15 {
                    return format!("{}", f as i64);
                }
                return format_go_float(f);
            }
            n.to_string()
        }
        Value::String(s) => s.clone(),
        Value::Array(items) => {
            let inner: Vec<String> = items.iter().map(format_value).collect();
            format!("[{}]", inner.join(" "))
        }
        Value::Object(map) => {
            // Go map 打印按键排序（fmt 对 map 值按 key 排序输出）。
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let inner: Vec<String> = keys
                .into_iter()
                .map(|k| format!("{}:{}", k, format_value(&map[k])))
                .collect();
            format!("map[{}]", inner.join(" "))
        }
    }
}

fn format_go_float(f: f64) -> String {
    // Go %v 用 %g 风格；这里覆盖常见量级即可。
    let s = format!("{}", f);
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_go_durations() {
        assert_eq!(parse_duration("0").unwrap(), 0);
        assert_eq!(parse_duration("30s").unwrap(), 30_000_000_000);
        assert_eq!(parse_duration("1h30m").unwrap(), 5_400_000_000_000);
        assert_eq!(parse_duration("1.5s").unwrap(), 1_500_000_000);
        assert_eq!(parse_duration("-30s").unwrap(), -30_000_000_000);
        assert_eq!(parse_duration("0s").unwrap(), 0);
    }

    #[test]
    fn matches_go_errors() {
        assert_eq!(
            parse_duration(""),
            Err("time: invalid duration \"\"".to_string())
        );
        assert_eq!(
            parse_duration("30x"),
            Err("time: unknown unit \"x\" in duration \"30x\"".to_string())
        );
        assert_eq!(
            parse_duration("30"),
            Err("time: missing unit in duration \"30\"".to_string())
        );
        assert_eq!(
            parse_duration("-1"),
            Err("time: missing unit in duration \"-1\"".to_string())
        );
        assert_eq!(
            parse_duration("10000000h"),
            Err("time: invalid duration \"10000000h\"".to_string())
        );
        assert_eq!(
            parse_duration(" 30s"),
            Err("time: invalid duration \" 30s\"".to_string())
        );
        assert_eq!(
            parse_duration("30s5"),
            Err("time: missing unit in duration \"30s5\"".to_string())
        );
        // Go 对 `1..5s`：小数位后没有数字但整数位有，接着在单位扫描处撞上 `.` → missing unit。
        assert_eq!(
            parse_duration("1..5s"),
            Err("time: missing unit in duration \"1..5s\"".to_string())
        );
        assert_eq!(
            parse_duration(".s"),
            Err("time: invalid duration \".s\"".to_string())
        );
    }

    #[test]
    fn formats_values_like_go() {
        assert_eq!(format_value(&serde_json::json!(0)), "0");
        assert_eq!(format_value(&serde_json::json!(5)), "5");
        assert_eq!(format_value(&serde_json::json!(1.5)), "1.5");
        assert_eq!(format_value(&serde_json::json!(true)), "true");
        assert_eq!(format_value(&Value::Null), "<nil>");
        assert_eq!(format_value(&serde_json::json!([1, 2])), "[1 2]");
        assert_eq!(format_value(&serde_json::json!({"a": 1})), "map[a:1]");
    }

    #[test]
    fn parses_all_units() {
        assert_eq!(parse_duration("1ns").unwrap(), 1);
        assert_eq!(parse_duration("1us").unwrap(), 1_000);
        assert_eq!(parse_duration("1µs").unwrap(), 1_000); // U+00B5
        assert_eq!(parse_duration("1μs").unwrap(), 1_000); // U+03BC
        assert_eq!(parse_duration("1ms").unwrap(), 1_000_000);
        assert_eq!(parse_duration("1s").unwrap(), 1_000_000_000);
        assert_eq!(parse_duration("1m").unwrap(), 60_000_000_000);
        assert_eq!(parse_duration("1h").unwrap(), 3_600_000_000_000);
    }

    #[test]
    fn parses_combined_segments() {
        assert_eq!(parse_duration("1m30s").unwrap(), 90_000_000_000);
        assert_eq!(parse_duration("2h3m4s").unwrap(), 7_384_000_000_000);
        assert_eq!(parse_duration("100ms200us").unwrap(), 100_200_000);
        assert_eq!(parse_duration("1h30m").unwrap(), 5_400_000_000_000);
    }

    #[test]
    fn parses_fractional_and_signs() {
        assert_eq!(parse_duration("0.5s").unwrap(), 500_000_000);
        assert_eq!(parse_duration("1.25m").unwrap(), 75_000_000_000);
        assert_eq!(parse_duration(".5s").unwrap(), 500_000_000);
        assert_eq!(parse_duration("+30s").unwrap(), 30_000_000_000);
        assert_eq!(parse_duration("-1.5s").unwrap(), -1_500_000_000);
        // "-0" 去符号后命中 "0" 快路径，返回 0。
        assert_eq!(parse_duration("-0").unwrap(), 0);
    }

    #[test]
    fn errors_unknown_unit_and_missing_unit() {
        assert_eq!(
            parse_duration("30abc"),
            Err("time: unknown unit \"abc\" in duration \"30abc\"".to_string())
        );
        assert_eq!(
            parse_duration("30s10x"),
            Err("time: unknown unit \"x\" in duration \"30s10x\"".to_string())
        );
        // 单位大小写敏感：S 不是合法单位。
        assert_eq!(
            parse_duration("30S"),
            Err("time: unknown unit \"S\" in duration \"30S\"".to_string())
        );
        // 第二段缺单位。
        assert_eq!(
            parse_duration("1h30"),
            Err("time: missing unit in duration \"1h30\"".to_string())
        );
        // 纯单位没有数字。
        assert_eq!(
            parse_duration("ns"),
            Err("time: invalid duration \"ns\"".to_string())
        );
    }

    #[test]
    fn errors_overflow_and_whitespace() {
        // 前导整数溢出 u64。
        assert!(parse_duration("99999999999999999999999s").is_err());
        // 单位换算后超过 i64 上限。
        assert!(parse_duration("999999999999h").is_err());
        // 尾部空白非法。
        assert_eq!(
            parse_duration("30s "),
            Err("time: invalid duration \"30s \"".to_string())
        );
    }

    #[test]
    fn quote_escapes_special_chars_in_errors() {
        // 单位扫描收紧后，引号/反斜杠/换行都在单位起始处终止，走 missing unit，
        // 但原始串仍经 quote 转义后进入错误文案。
        assert_eq!(
            parse_duration("30\"").unwrap_err(),
            r#"time: missing unit in duration "30\"""#
        );
        assert_eq!(
            parse_duration("30\\").unwrap_err(),
            r#"time: missing unit in duration "30\\""#
        );
        assert_eq!(
            parse_duration("30\n").unwrap_err(),
            "time: missing unit in duration \"30\\n\""
        );
    }

    #[test]
    fn format_value_collections_and_scalars() {
        assert_eq!(format_value(&serde_json::json!("hello")), "hello");
        assert_eq!(format_value(&serde_json::json!(false)), "false");
        assert_eq!(format_value(&serde_json::json!(-5)), "-5");
        assert_eq!(format_value(&serde_json::json!([[1, 2]])), "[[1 2]]");
        // map 按键排序输出。
        assert_eq!(
            format_value(&serde_json::json!({"b": 1, "a": 2})),
            "map[a:2 b:1]"
        );
        assert_eq!(format_value(&serde_json::json!({"a": "x"})), "map[a:x]");
    }
}

#[cfg(test)]
mod duration_helpers_gap_tests {
    use super::*;

    #[test]
    fn dh_unit_map_known_and_unknown() {
        assert_eq!(unit_map("ns"), Some(1));
        assert_eq!(unit_map("us"), Some(1_000));
        assert_eq!(unit_map("\u{00b5}s"), Some(1_000));
        assert_eq!(unit_map("\u{03bc}s"), Some(1_000));
        assert_eq!(unit_map("ms"), Some(1_000_000));
        assert_eq!(unit_map("s"), Some(1_000_000_000));
        assert_eq!(unit_map("m"), Some(60 * 1_000_000_000));
        assert_eq!(unit_map("h"), Some(3_600 * 1_000_000_000));
        // 大小写敏感、空串与未知单位返回 None。
        assert_eq!(unit_map("S"), None);
        assert_eq!(unit_map("d"), None);
        assert_eq!(unit_map(""), None);
    }

    #[test]
    fn dh_leading_int_consumes_digits_and_overflows() {
        assert_eq!(leading_int("123abc"), Ok((123, "abc")));
        assert_eq!(leading_int("42"), Ok((42, "")));
        assert_eq!(leading_int("007"), Ok((7, "")));
        assert_eq!(leading_int(""), Ok((0, "")));
        // 无前导数字时不消费。
        assert_eq!(leading_int("abc"), Ok((0, "abc")));
        // 超出 u64 溢出返回 Err。
        assert!(leading_int("99999999999999999999999").is_err());
    }

    #[test]
    fn dh_leading_fraction_scale_and_overflow() {
        assert_eq!(leading_fraction("5"), (5, 10.0, ""));
        assert_eq!(leading_fraction("50"), (50, 100.0, ""));
        assert_eq!(leading_fraction("123"), (123, 1000.0, ""));
        assert_eq!(leading_fraction("50ms"), (50, 100.0, "ms"));
        assert_eq!(leading_fraction(""), (0, 1.0, ""));
        assert_eq!(leading_fraction("abc"), (0, 1.0, "abc"));
        // 超长数字不 panic，全部消费。
        let long = "9".repeat(40);
        let (_f, _scale, rest) = leading_fraction(&long);
        assert_eq!(rest, "");
    }
}
