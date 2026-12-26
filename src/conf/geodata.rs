//! 官方 `infra/conf/geodata.go` 的 Build 期校验：`cron`、`assets[].url` 与 `.dat` 迁移提示。
//!
//! 只有走 `Config.Build` 的路径（`-test`、`run`）才会执行这些校验；
//! `-dump` 只把 Value 原样回显，既报错也不打提示（实测官方同此）。
//!
//! 文案来源（逐字实测官方 26.11.9）：
//! - `failed to build geodata configuration > infra/conf: invalid geodata cron > <robfig err>`
//! - `failed to build geodata configuration > infra/conf: invalid geodata asset url: <url> > <url.ParseRequestURI|scheme 错误>`

use serde_json::Value;

use crate::app::log;
use crate::conf::configfmt::get_ci;

const PREFIX: &str = "infra/conf: failed to build geodata configuration > ";

/// 复刻 `GeodataConfig.Build`：`cron` → `outbound`（不校验）→ `assets` 逐个 build。
///
/// 命中 `.dat` 迁移时顺带登记一条弃用告警（官方在 Build 里打，早于 `Configuration OK.`）。
pub(crate) fn build_error(value: &Value) -> Option<String> {
    let root = value.as_object()?;
    let geodata = get_ci(root, "geodata")?;
    let obj = geodata.as_object()?;

    if let Some(cron) = get_ci(obj, "cron").filter(|v| !v.is_null()) {
        // 非字符串的 cron 在解码期就报 `cannot unmarshal … into … geodata.cron`，
        // 这里只处理字符串。
        if let Some(text) = cron.as_str() {
            if let Some(detail) = cron_error(text) {
                return Some(format!(
                    "{PREFIX}infra/conf: invalid geodata cron > {detail}"
                ));
            }
        }
    }

    let assets = get_ci(obj, "assets").filter(|v| !v.is_null())?;
    let list = assets.as_array()?;
    for item in list {
        let Some(asset) = item.as_object() else {
            continue;
        };
        let url = get_ci(asset, "url").and_then(|v| v.as_str()).unwrap_or("");
        if let Some(detail) = url_error(url) {
            return Some(format!(
                "{PREFIX}infra/conf: invalid geodata asset url: {url} > {detail}"
            ));
        }
        if let Some(target) = migrate_target(url) {
            log::deprecated_feature_before_removal(url, &target);
        }
    }
    None
}

/// `migrateGeodataURL`：只对 XTLS 官方规则仓库的 `.dat` 追加 `.gz`。
pub(crate) fn migrate_target(url: &str) -> Option<String> {
    let lower = url.to_ascii_lowercase();
    if lower.ends_with(".dat")
        && (lower.starts_with("https://github.com/xtls/xray-rules-dat/")
            || lower.starts_with("https://raw.githubusercontent.com/xtls/xray-rules-dat/"))
    {
        return Some(format!("{url}.gz"));
    }
    None
}

/// `GeodataAssetConfig.validateHTTPS`：先 `url.ParseRequestURI`，再要求 scheme 为 https 且 host 非空。
pub(crate) fn url_error(url: &str) -> Option<String> {
    if let Some(e) = request_uri_error(url) {
        return Some(e);
    }
    let (scheme, rest) = split_scheme(url);
    let host = authority(rest);
    if !scheme.eq_ignore_ascii_case("https") || host.is_empty() {
        return Some("scheme must be https".to_string());
    }
    None
}

/// `url.ParseRequestURI` 的报错分支（只覆盖 geodata 实际会碰到的形态）。
fn request_uri_error(url: &str) -> Option<String> {
    if url.chars().any(|c| (c as u32) < 0x20 || c as u32 == 0x7f) {
        return Some(format!(
            "parse {url:?}: net/url: invalid control character in URL"
        ));
    }
    if url.is_empty() {
        return Some("parse \"\": empty url".to_string());
    }
    let (scheme, rest) = split_scheme(url);
    if !rest.starts_with('/') && scheme.is_empty() {
        return Some(format!("parse {url:?}: invalid URI for request"));
    }
    // 有 authority 时逐个字符查 host（官方只在这几个字符上报错）。
    if rest.starts_with("//") {
        let host = authority(rest);
        if let Some(bad) = host.chars().find(|c| {
            matches!(
                c,
                ' ' | '<' | '>' | '"' | '{' | '}' | '|' | '\\' | '^' | '`'
            )
        }) {
            // Go 的 `%q` 作用于字符串，输出 `" "` 而不是 Rust 字符的 `' '`。
            return Some(format!(
                "parse {url:?}: invalid character {:?} in host name",
                bad.to_string()
            ));
        }
    }
    None
}

/// 拆出 `scheme`（小写化前的原文）与 `scheme:` 之后的部分。无 scheme 时返回 `("", 原文)`。
fn split_scheme(url: &str) -> (&str, &str) {
    let mut chars = url.char_indices();
    match chars.next() {
        Some((_, c)) if c.is_ascii_alphabetic() => {}
        _ => return ("", url),
    }
    for (i, c) in chars {
        if c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.') {
            continue;
        }
        if c == ':' {
            return (&url[..i], &url[i + 1..]);
        }
        return ("", url);
    }
    ("", url)
}

/// `scheme:` 之后的 authority 段（`//` 与第一个 `/?#` 之间）。
fn authority(rest: &str) -> &str {
    let Some(after) = rest.strip_prefix("//") else {
        return "";
    };
    match after.find(['/', '?', '#']) {
        Some(i) => &after[..i],
        None => after,
    }
}

/// robfig/cron `ParseStandard` 的报错文案（不含外层 `infra/conf:` 前缀）。
pub(crate) fn cron_error(spec: &str) -> Option<String> {
    if spec.is_empty() {
        return Some("empty spec string".to_string());
    }
    if spec.starts_with('@') {
        return descriptor_error(spec);
    }
    let fields: Vec<&str> = spec.split_whitespace().collect();
    if fields.len() != 5 {
        return Some(format!(
            "expected exactly 5 fields, found {}: [{}]",
            fields.len(),
            spec
        ));
    }
    // ParseStandard 的字段顺序是 minute hour dom month dow。
    let bounds = [
        (0u64, 59u64, false),
        (0, 23, false),
        (1, 31, false),
        (1, 12, true),
        (0, 6, true),
    ];
    for (field, (min, max, names)) in fields.iter().zip(bounds) {
        if let Some(e) = field_error(field, min, max, names) {
            return Some(e);
        }
    }
    None
}

const MONTHS: [(&str, u64); 12] = [
    ("jan", 1),
    ("feb", 2),
    ("mar", 3),
    ("apr", 4),
    ("may", 5),
    ("jun", 6),
    ("jul", 7),
    ("aug", 8),
    ("sep", 9),
    ("oct", 10),
    ("nov", 11),
    ("dec", 12),
];

const DAYS: [(&str, u64); 7] = [
    ("sun", 0),
    ("mon", 1),
    ("tue", 2),
    ("wed", 3),
    ("thu", 4),
    ("fri", 5),
    ("sat", 6),
];

fn parse_name(expr: &str, names: bool) -> Option<u64> {
    if !names {
        return None;
    }
    let lower = expr.to_ascii_lowercase();
    MONTHS
        .iter()
        .chain(DAYS.iter())
        .find(|(n, _)| *n == lower)
        .map(|(_, v)| *v)
}

/// `mustParseInt`：`strconv.Atoi` 的报错文案逐字复刻。
fn parse_uint(expr: &str) -> Result<u64, String> {
    match expr.parse::<i64>() {
        Ok(n) if n < 0 => Err(format!("negative number ({n}) not allowed: {expr}")),
        Ok(n) => Ok(n as u64),
        Err(_) => Err(format!(
            "failed to parse int from {expr}: strconv.Atoi: parsing {expr:?}: invalid syntax"
        )),
    }
}

fn parse_int_or_name(expr: &str, names: bool) -> Result<u64, String> {
    if let Some(v) = parse_name(expr, names) {
        return Ok(v);
    }
    parse_uint(expr)
}

fn field_error(expr: &str, min: u64, max: u64, names: bool) -> Option<String> {
    let parts: Vec<&str> = expr.split('/').collect();
    if parts.len() > 2 {
        return Some(format!("too many slashes: {expr}"));
    }
    let low_high: Vec<&str> = parts[0].split('-').collect();
    let single = low_high.len() == 1;
    let star = low_high[0] == "*" || low_high[0] == "?";
    let (start, mut end) = if star {
        (min, max)
    } else {
        let start = match parse_int_or_name(low_high[0], names) {
            Ok(v) => v,
            Err(e) => return Some(e),
        };
        let end = if low_high.len() == 1 {
            start
        } else if low_high.len() == 2 {
            match parse_int_or_name(low_high[1], names) {
                Ok(v) => v,
                Err(e) => return Some(e),
            }
        } else {
            return Some(format!("too many hyphens: {expr}"));
        };
        (start, end)
    };
    let step = if parts.len() == 2 {
        let step = match parse_uint(parts[1]) {
            Ok(v) => v,
            Err(e) => return Some(e),
        };
        // robfig 的 `N/step` 等价于 `N-max/step`。
        if single && !star {
            end = max;
        }
        step
    } else {
        1
    };
    if start < min {
        return Some(format!(
            "beginning of range ({start}) below minimum ({min}): {expr}"
        ));
    }
    if end > max {
        return Some(format!(
            "end of range ({end}) above maximum ({max}): {expr}"
        ));
    }
    if start > end {
        return Some(format!(
            "beginning of range ({start}) beyond end of range ({end}): {expr}"
        ));
    }
    if step == 0 {
        return Some(format!("step of range should be a positive number: {expr}"));
    }
    None
}

fn descriptor_error(spec: &str) -> Option<String> {
    match spec {
        "@yearly" | "@annually" | "@monthly" | "@weekly" | "@daily" | "@midnight" | "@hourly" => {
            None
        }
        _ => match spec.strip_prefix("@every ") {
            Some(rest) => {
                duration_error(rest).map(|e| format!("failed to parse duration {spec}: {e}"))
            }
            None => Some(format!("unrecognized descriptor: {spec}")),
        },
    }
}

/// `time.ParseDuration` 的报错文案。
fn duration_error(text: &str) -> Option<String> {
    let orig = text;
    let mut s = text;
    if let Some(first) = s.chars().next() {
        if first == '-' || first == '+' {
            s = &s[1..];
        }
    }
    if s == "0" {
        return None;
    }
    if s.is_empty() {
        return Some(format!("time: invalid duration {orig:?}"));
    }
    let bytes: Vec<char> = s.chars().collect();
    let mut i = 0usize;
    while i < bytes.len() {
        let start = i;
        if !(bytes[i].is_ascii_digit() || bytes[i] == '.') {
            return Some(format!("time: invalid duration {orig:?}"));
        }
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        let pre = i != start;
        let mut post = false;
        if i < bytes.len() && bytes[i] == '.' {
            i += 1;
            let frac_start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            post = i != frac_start;
        }
        if !pre && !post {
            return Some(format!("time: invalid duration {orig:?}"));
        }
        let unit_start = i;
        while i < bytes.len() && !(bytes[i] == '.' || bytes[i].is_ascii_digit()) {
            i += 1;
        }
        if unit_start == i {
            return Some(format!("time: missing unit in duration {orig:?}"));
        }
        let unit: String = bytes[unit_start..i].iter().collect();
        if !matches!(
            unit.as_str(),
            "ns" | "us" | "µs" | "μs" | "ms" | "s" | "m" | "h"
        ) {
            return Some(format!("time: unknown unit {unit:?} in duration {orig:?}"));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn build_err(v: Value) -> Option<String> {
        build_error(&v)
    }

    #[test]
    fn cron_matches_robfig_texts() {
        assert_eq!(
            cron_error("bad cron").unwrap(),
            "expected exactly 5 fields, found 2: [bad cron]"
        );
        assert_eq!(
            cron_error("0 3 * * * *").unwrap(),
            "expected exactly 5 fields, found 6: [0 3 * * * *]"
        );
        assert_eq!(
            cron_error("* * * * 60").unwrap(),
            "end of range (60) above maximum (6): 60"
        );
        assert_eq!(
            cron_error("a * * * *").unwrap(),
            "failed to parse int from a: strconv.Atoi: parsing \"a\": invalid syntax"
        );
        assert_eq!(
            cron_error("*/0 * * * *").unwrap(),
            "step of range should be a positive number: */0"
        );
        assert_eq!(
            cron_error("1-2-3 * * * *").unwrap(),
            "too many hyphens: 1-2-3"
        );
        assert_eq!(
            cron_error("@every bad").unwrap(),
            "failed to parse duration @every bad: time: invalid duration \"bad\""
        );
        assert_eq!(cron_error("@bad").unwrap(), "unrecognized descriptor: @bad");
        assert_eq!(
            cron_error("0 3 * * 0-7").unwrap(),
            "end of range (7) above maximum (6): 0-7"
        );
    }

    #[test]
    fn cron_accepts_official_valid_specs() {
        for spec in [
            "0 3 * * *",
            "  0 3 * * *  ",
            "@daily",
            "@every 1h",
            "0 3 * * MON-FRI",
            "*/5 * * * *",
            "0 0 1 JAN *",
        ] {
            assert_eq!(cron_error(spec), None, "{spec:?} 应通过");
        }
    }

    #[test]
    fn url_errors_match_go() {
        assert_eq!(url_error(""), Some("parse \"\": empty url".to_string()));
        assert_eq!(
            url_error("abc"),
            Some("parse \"abc\": invalid URI for request".to_string())
        );
        assert_eq!(
            url_error("./x.dat"),
            Some("parse \"./x.dat\": invalid URI for request".to_string())
        );
        assert_eq!(
            url_error("https://a b.com/x"),
            Some("parse \"https://a b.com/x\": invalid character \" \" in host name".to_string())
        );
        assert_eq!(
            url_error("http://a.com/x.dat"),
            Some("scheme must be https".to_string())
        );
        assert_eq!(
            url_error("ftp://a.com/x"),
            Some("scheme must be https".to_string())
        );
        assert_eq!(
            url_error("https://"),
            Some("scheme must be https".to_string())
        );
        assert_eq!(
            url_error("https:///x"),
            Some("scheme must be https".to_string())
        );
        assert_eq!(
            url_error("/x.dat"),
            Some("scheme must be https".to_string())
        );
    }

    #[test]
    fn url_accepts_official_valid_urls() {
        for url in [
            "https://a.com/x.dat",
            "HTTPS://A.COM/x.dat",
            "https://a.com/x y",
            "https://1.2.3.4:8443/geoip.dat.gz",
        ] {
            assert_eq!(url_error(url), None, "{url:?} 应通过");
        }
    }

    #[test]
    fn build_error_chains_and_order() {
        // cron 先于 assets，也先于 inbounds/outbounds（官方 Build 段顺序）。
        assert_eq!(
            build_err(json!({"geodata": {"cron": "bad", "assets": [{"url": ""}]}})).unwrap(),
            "infra/conf: failed to build geodata configuration > infra/conf: invalid geodata cron > expected exactly 5 fields, found 1: [bad]"
        );
        assert_eq!(
            build_err(json!({"geodata": {"assets": [{"url": ""}]}})).unwrap(),
            "infra/conf: failed to build geodata configuration > infra/conf: invalid geodata asset url:  > parse \"\": empty url"
        );
    }

    #[test]
    fn build_error_none_for_ok_and_absent() {
        assert_eq!(build_err(json!({})), None);
        assert_eq!(build_err(json!({"geodata": null})), None);
        assert_eq!(
            build_err(json!({"geodata": {"cron": "0 3 * * *", "outbound": "direct"}})),
            None
        );
    }

    #[test]
    fn build_error_case_insensitive_keys() {
        assert!(build_err(json!({"GEODATA": {"CRON": "bad"}})).is_some());
    }

    #[test]
    fn migrate_only_official_repos() {
        assert_eq!(
            migrate_target("https://github.com/xtls/xray-rules-dat/geoip.dat").unwrap(),
            "https://github.com/xtls/xray-rules-dat/geoip.dat.gz"
        );
        assert_eq!(migrate_target("https://example.com/geoip.dat"), None);
        assert_eq!(
            migrate_target("https://github.com/xtls/xray-rules-dat/geoip.dat.gz"),
            None
        );
    }
}
