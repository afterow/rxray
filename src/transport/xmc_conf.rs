//! `finalmask.tcp.xmc` 的配置期校验（照抄官方 `infra/conf/transport_finalmask.go` 的
//! `XMC.Build` 与 `XMCProfile.Build`）：profile 正则、UUID 解析、textures 完整性、
//! password 派生 RSA。`-test` 期就会做完整派生，与官方一致。

use crate::util::lockok::LockOk;
use std::sync::{Arc, Mutex, OnceLock};

use crate::transport::hdr_custom_conf::json_kind_word;
use crate::xmc_crypto::RsaKey;
use crate::xmc_stream::{LoginProfile, XmcConfig};

/// Google `uuid.Parse` 的错误文案（长度/格式两类）。
pub fn parse_uuid(s: &str) -> Result<[u8; 16], String> {
    let body = match s.len() {
        36 => s,
        32 => {
            return parse_uuid_hex(s);
        }
        38 => {
            if !(s.starts_with('{') && s.ends_with('}')) {
                return Err("invalid UUID format".into());
            }
            &s[1..37]
        }
        45 => {
            if !s[..9].eq_ignore_ascii_case("urn:uuid:") {
                return Err(format!("invalid urn prefix: {:?}", &s[..9]));
            }
            &s[9..]
        }
        other => return Err(format!("invalid UUID length: {other}")),
    };
    let b = body.as_bytes();
    if b[8] != b'-' || b[13] != b'-' || b[18] != b'-' || b[23] != b'-' {
        return Err("invalid UUID format".into());
    }
    let mut hex = String::with_capacity(32);
    for (i, c) in b.iter().enumerate() {
        if i == 8 || i == 13 || i == 18 || i == 23 {
            continue;
        }
        hex.push(*c as char);
    }
    parse_uuid_hex(&hex)
}

fn parse_uuid_hex(s: &str) -> Result<[u8; 16], String> {
    if s.len() != 32 {
        return Err(format!("invalid UUID length: {}", s.len()));
    }
    let mut out = [0u8; 16];
    let bytes = s.as_bytes();
    for i in 0..16 {
        let hi = hex_val(bytes[i * 2]).ok_or_else(|| "invalid UUID format".to_string())?;
        let lo = hex_val(bytes[i * 2 + 1]).ok_or_else(|| "invalid UUID format".to_string())?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

fn valid_username(name: &str) -> bool {
    let bytes = name.as_bytes();
    (3..=16).contains(&bytes.len())
        && bytes
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || *c == b'_')
}

fn get_str(settings: &serde_json::Value, key: &str) -> String {
    settings
        .get(key)
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string()
}

/// 派生密钥按 password 缓存：1024-bit 素数搜索大约几十毫秒，不能每建连都跑一遍。
fn cached_key(password: &str) -> Result<Arc<RsaKey>, String> {
    static CACHE: OnceLock<Mutex<std::collections::HashMap<String, Arc<RsaKey>>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(std::collections::HashMap::new()));
    if let Some(k) = cache.lock_ok().get(password) {
        return Ok(k.clone());
    }
    let key =
        Arc::new(RsaKey::derive(password).map_err(|e| format!("derive minecraft rsa key: {e}"))?);
    cache
        .lock()
        .unwrap()
        .insert(password.to_string(), key.clone());
    Ok(key)
}

/// 解析 `finalmask.tcp` 里的 `xmc` settings（官方 `XMC.Build`）。
pub fn from_settings(settings: Option<&serde_json::Value>) -> Result<XmcConfig, String> {
    let empty = serde_json::json!({});
    let settings = settings.unwrap_or(&empty);

    // 官方先整体 `json.Unmarshal` settings，`password` 非字符串在这里就报类型错。
    if let Some(pw) = settings.get("password") {
        if !pw.is_null() && !pw.is_string() {
            let kind = match pw {
                serde_json::Value::Bool(_) => "bool",
                serde_json::Value::Number(_) => "number",
                serde_json::Value::Array(_) => "array",
                serde_json::Value::Object(_) => "object",
                _ => "null",
            };
            return Err(format!(
                "json: cannot unmarshal {kind} into Go struct field XMC.password of type string"
            ));
        }
    }
    let profiles = match settings.get("profiles") {
        None | Some(serde_json::Value::Null) => Vec::new(),
        Some(serde_json::Value::Array(list)) => {
            // 官方 `profiles []LoginProfile`：元素与字段的类型错都在 `encoding/json` 解码期报。
            for (i, p) in list.iter().enumerate() {
                let Some(obj) = p.as_object() else {
                    // `profiles []XMCProfile` 是值切片：`null` 元素解成零值结构，不报错，
                    // 交给后面的 username 校验（官方 `invalid minecraft profile username: ""`）。
                    if p.is_null() {
                        continue;
                    }
                    return Err(format!(
                        "json: cannot unmarshal {} into XMC.profiles.{i} of type conf.XMCProfile",
                        json_kind_word(p)
                    ));
                };
                for (k, v) in obj {
                    if !matches!(
                        k.as_str(),
                        "username" | "uuid" | "texturesValue" | "texturesSignature"
                    ) {
                        continue;
                    }
                    if v.is_null() || v.is_string() {
                        continue;
                    }
                    return Err(format!(
                        "json: cannot unmarshal {} into Go struct field XMC.profiles.{i}.{k} of type string",
                        json_kind_word(v)
                    ));
                }
            }
            list.clone()
        }
        Some(other) => {
            return Err(format!(
                "json: cannot unmarshal {} into Go struct field XMC.profiles of type []conf.XMCProfile",
                json_kind_word(other)
            ));
        }
    };
    if profiles.is_empty() {
        return Err("minecraft profiles are required".into());
    }
    let password = get_str(settings, "password");
    if password.is_empty() {
        return Err("empty password".into());
    }
    let key = cached_key(&password)?;
    let mut parsed = Vec::with_capacity(profiles.len());
    for (i, p) in profiles.iter().enumerate() {
        let username = get_str(p, "username");
        if !valid_username(&username) {
            return Err(format!(
                "build minecraft profile {i}: invalid minecraft profile username: {username:?}"
            ));
        }
        let uuid_str = get_str(p, "uuid");
        let uuid = parse_uuid(&uuid_str).map_err(|e| {
            format!("build minecraft profile {i}: invalid minecraft profile UUID: {e}")
        })?;
        let textures_value = get_str(p, "texturesValue");
        let textures_signature = get_str(p, "texturesSignature");
        if textures_value.is_empty() || textures_signature.is_empty() {
            return Err(format!(
                "build minecraft profile {i}: incomplete minecraft profile textures"
            ));
        }
        parsed.push(LoginProfile {
            username,
            uuid,
            textures_value,
            textures_signature,
        });
    }

    // `protocolVersion`：0 / 缺省 = 最新一行；类型错按 `encoding/json` 报；未知值构建期拒绝。
    let protocol_number = match settings.get("protocolVersion") {
        None | Some(serde_json::Value::Null) => 0u32,
        Some(serde_json::Value::Number(n)) => {
            let raw = n.as_u64().filter(|v| *v <= u32::MAX as u64).ok_or_else(|| {
                format!(
                    "json: cannot unmarshal number {n} into Go struct field XMC.protocolVersion of type uint32"
                )
            })?;
            raw as u32
        }
        Some(other) => {
            return Err(format!(
                "json: cannot unmarshal {} into Go struct field XMC.protocolVersion of type uint32",
                json_kind_word(other)
            ));
        }
    };
    crate::xmc_protocol::validate_protocol_version(protocol_number)?;

    Ok(XmcConfig {
        password,
        hostname: get_str(settings, "hostname"),
        profiles: parsed,
        key,
        protocol: crate::xmc_protocol::resolve_protocol_version(protocol_number),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(json: &str) -> serde_json::Value {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn uuid_parsing_matches_go_errors() {
        assert!(parse_uuid("00000000-0000-4000-8000-000000000001").is_ok());
        assert!(parse_uuid("00000000000040008000000000000001").is_ok());
        assert_eq!(parse_uuid("abc").unwrap_err(), "invalid UUID length: 3");
        assert_eq!(
            parse_uuid("00000000x0000-4000-8000-000000000001").unwrap_err(),
            "invalid UUID format"
        );
    }

    #[test]
    fn protocol_version_validation_matches_official() {
        let base = r#""password":"x","profiles":[{"username":"steve","uuid":"123e4567-e89b-12d3-a456-426614174000","texturesValue":"a","texturesSignature":"b"}]"#;
        // 0 / 缺省 = 最新一行（777，26.3）。
        for extra in ["", r#","protocolVersion":0"#, r#","protocolVersion":777"#] {
            let body = format!("{{{base}{extra}}}");
            let cfg = from_settings(Some(&settings(&body))).unwrap();
            assert_eq!(cfg.protocol.number, 777, "extra={extra}");
            assert!(cfg.protocol.login_finished_session_id);
        }
        // 775（26.1）没有 session id。
        let cfg = from_settings(Some(&settings(&format!(
            "{{{base},\"protocolVersion\":775}}"
        ))))
        .unwrap();
        assert_eq!(cfg.protocol.number, 775);
        assert!(!cfg.protocol.login_finished_session_id);
        // 表外版本在构建期拒绝。
        assert_eq!(
            from_settings(Some(&settings(&format!(
                "{{{base},\"protocolVersion\":700}}"
            ))))
            .unwrap_err(),
            "unsupported protocol version 700 (supported: 767 (1.21.1) to 777 (26.3))"
        );
        // 类型错走 encoding/json 文案。
        assert_eq!(
            from_settings(Some(&settings(&format!(
                "{{{base},\"protocolVersion\":\"777\"}}"
            ))))
            .unwrap_err(),
            "json: cannot unmarshal string into Go struct field XMC.protocolVersion of type uint32"
        );
    }

    #[test]
    fn build_errors_match_official() {
        assert_eq!(
            from_settings(Some(&settings(r#"{"password":"x"}"#))).unwrap_err(),
            "minecraft profiles are required"
        );
        assert_eq!(
            from_settings(Some(&settings(
                r#"{"profiles":[{"username":"ab","uuid":"00000000-0000-4000-8000-000000000001","texturesValue":"v","texturesSignature":"s"}]}"#
            )))
            .unwrap_err(),
            "empty password"
        );
        let err = from_settings(Some(&settings(
            r#"{"password":"p","profiles":[{"username":"ab","uuid":"00000000000040008000000000000001","texturesValue":"v","texturesSignature":"s"}]}"#,
        )))
        .unwrap_err();
        assert_eq!(
            err,
            "build minecraft profile 0: invalid minecraft profile username: \"ab\""
        );
        let err = from_settings(Some(&settings(
            r#"{"password":"p","profiles":[{"username":"good_user","uuid":"abc","texturesValue":"v","texturesSignature":"s"}]}"#,
        )))
        .unwrap_err();
        assert_eq!(
            err,
            "build minecraft profile 0: invalid minecraft profile UUID: invalid UUID length: 3"
        );
        let err = from_settings(Some(&settings(
            r#"{"password":"p","profiles":[{"username":"good_user","uuid":"00000000-0000-4000-8000-000000000001","texturesValue":"","texturesSignature":"s"}]}"#,
        )))
        .unwrap_err();
        assert_eq!(
            err,
            "build minecraft profile 0: incomplete minecraft profile textures"
        );
    }

    #[test]
    fn null_profile_element_decodes_to_zero_value() {
        // 官方 `Profiles []XMCProfile` 是值切片，`null` 元素解成零值结构体，
        // 不会报 `cannot unmarshal null`，而是在 Build 阶段撞到空 username。
        let err =
            from_settings(Some(&settings(r#"{"password":"p","profiles":[null]}"#))).unwrap_err();
        assert_eq!(
            err,
            "build minecraft profile 0: invalid minecraft profile username: \"\""
        );
        // 非 null 的非对象元素仍然报类型错。
        let err = from_settings(Some(&settings(r#"{"password":"p","profiles":[1]}"#))).unwrap_err();
        assert_eq!(
            err,
            "json: cannot unmarshal number into XMC.profiles.0 of type conf.XMCProfile"
        );
    }

    #[test]
    fn ok_config_builds_and_reuses_key() {
        let json = r#"{"password":"sekret-xmc","hostname":"example.com","profiles":[{"username":"Steve_01","uuid":"00000000-0000-4000-8000-000000000001","texturesValue":"v","texturesSignature":"s"}]}"#;
        let a = from_settings(Some(&settings(json))).unwrap();
        let b = from_settings(Some(&settings(json))).unwrap();
        assert!(Arc::ptr_eq(&a.key, &b.key), "derived key must be cached");
        assert_eq!(a.profiles[0].username, "Steve_01");
        assert_eq!(a.hostname, "example.com");
    }

    #[test]
    fn parse_uuid_forms_and_error_branches() {
        // 花括号包裹（38）。
        assert!(parse_uuid("{00000000-0000-4000-8000-000000000001}").is_ok());
        // URN 前缀（45）。
        assert!(parse_uuid("urn:uuid:00000000-0000-4000-8000-000000000001").is_ok());
        // 大写十六进制。
        let upper = parse_uuid("00000000-0000-4000-8000-00000000000A").unwrap();
        assert_eq!(upper[15], 0x0A);
        // 长度类错误。
        assert_eq!(parse_uuid("").unwrap_err(), "invalid UUID length: 0");
        assert_eq!(
            parse_uuid("00000000-0000-4000-8000-000000000001x").unwrap_err(),
            "invalid UUID length: 37"
        );
        // 38 长度但缺花括号。
        assert_eq!(
            parse_uuid("00000000-0000-4000-8000-000000000001!!").unwrap_err(),
            "invalid UUID format"
        );
        // URN 前缀不符。
        assert_eq!(
            parse_uuid("xrn:uuid:00000000-0000-4000-8000-000000000001").unwrap_err(),
            "invalid urn prefix: \"xrn:uuid:\""
        );
        // 第 4 个连字符位置错误。
        let mut bad_dash = "00000000-0000-4000-8000-000000000001".to_string();
        bad_dash.replace_range(23..24, "x");
        assert_eq!(parse_uuid(&bad_dash).unwrap_err(), "invalid UUID format");
    }

    #[test]
    fn parse_uuid_hex_and_hex_val() {
        let raw = parse_uuid_hex("00000000000040008000000000000001").unwrap();
        assert_eq!(raw[6], 0x40);
        assert_eq!(raw[8], 0x80);
        assert_eq!(raw[15], 0x01);
        assert_eq!(parse_uuid_hex("abc").unwrap_err(), "invalid UUID length: 3");
        assert_eq!(
            parse_uuid_hex("g0000000000040008000000000000001").unwrap_err(),
            "invalid UUID format"
        );
        assert_eq!(hex_val(b'0'), Some(0));
        assert_eq!(hex_val(b'9'), Some(9));
        assert_eq!(hex_val(b'a'), Some(10));
        assert_eq!(hex_val(b'f'), Some(15));
        assert_eq!(hex_val(b'A'), Some(10));
        assert_eq!(hex_val(b'F'), Some(15));
        assert_eq!(hex_val(b'g'), None);
        assert_eq!(hex_val(b' '), None);
    }

    #[test]
    fn valid_username_rules() {
        assert!(valid_username("abc"));
        assert!(valid_username("Steve_01"));
        assert!(valid_username(&"a".repeat(16)));
        assert!(!valid_username("ab")); // 短于 3
        assert!(!valid_username(&"a".repeat(17))); // 长于 16
        assert!(!valid_username("a-b"));
        assert!(!valid_username("a.b"));
        assert!(!valid_username("a b"));
        assert!(!valid_username("用户abc"));
        assert!(!valid_username(""));
    }

    #[test]
    fn get_str_falls_back_to_empty() {
        let v = settings(r#"{"a":"x","n":1,"b":true,"o":{"k":1},"arr":[1],"z":null}"#);
        assert_eq!(get_str(&v, "a"), "x");
        assert_eq!(get_str(&v, "missing"), "");
        assert_eq!(get_str(&v, "n"), "");
        assert_eq!(get_str(&v, "b"), "");
        assert_eq!(get_str(&v, "o"), "");
        assert_eq!(get_str(&v, "arr"), "");
        assert_eq!(get_str(&v, "z"), "");
    }

    #[test]
    fn from_settings_validation_matrix() {
        let valid_profile = r#"{"username":"good_user","uuid":"00000000-0000-4000-8000-000000000001","texturesValue":"v","texturesSignature":"s"}"#;
        // None 与非数组/空数组 profiles 都报缺 profiles。
        assert_eq!(
            from_settings(None).unwrap_err(),
            "minecraft profiles are required"
        );
        // `profiles` 非数组属解码期错误（官方 `[]LoginProfile`）。
        assert_eq!(
            from_settings(Some(&settings(r#"{"profiles":{}}"#))).unwrap_err(),
            "json: cannot unmarshal object into Go struct field XMC.profiles of type []conf.XMCProfile"
        );
        assert_eq!(
            from_settings(Some(&settings(r#"{"profiles":[]}"#))).unwrap_err(),
            "minecraft profiles are required"
        );
        // 显式空密码。
        let empty_pw = r#"{"password":"","profiles":[__VP__]}"#.replace("__VP__", valid_profile);
        assert_eq!(
            from_settings(Some(&settings(&empty_pw))).unwrap_err(),
            "empty password"
        );
        // 错误下标定位到第 2 个 profile。
        let second_bad = r#"{"password":"p","profiles":[__VP__,{"username":"ab","uuid":"00000000-0000-4000-8000-000000000002","texturesValue":"v","texturesSignature":"s"}]}"#
            .replace("__VP__", valid_profile);
        assert_eq!(
            from_settings(Some(&settings(&second_bad))).unwrap_err(),
            "build minecraft profile 1: invalid minecraft profile username: \"ab\""
        );
        // 缺 texturesSignature。
        let no_sig = r#"{"password":"p","profiles":[{"username":"good_user","uuid":"00000000-0000-4000-8000-000000000001","texturesValue":"v","texturesSignature":""}]}"#;
        assert_eq!(
            from_settings(Some(&settings(no_sig))).unwrap_err(),
            "build minecraft profile 0: incomplete minecraft profile textures"
        );
        // 无 hostname 时默认空串；多 profile 保持顺序。
        let two = r#"{"password":"p","profiles":[
                {"username":"Steve_01","uuid":"00000000-0000-4000-8000-000000000001","texturesValue":"v","texturesSignature":"s"},
                {"username":"Alex_02","uuid":"00000000-0000-4000-8000-000000000002","texturesValue":"w","texturesSignature":"t"}
            ]}"#;
        let cfg = from_settings(Some(&settings(two))).unwrap();
        assert_eq!(cfg.hostname, "");
        assert_eq!(cfg.profiles.len(), 2);
        assert_eq!(cfg.profiles[0].username, "Steve_01");
        assert_eq!(cfg.profiles[1].username, "Alex_02");
        assert_eq!(cfg.profiles[1].textures_value, "w");
    }
}
