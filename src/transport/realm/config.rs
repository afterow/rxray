//! `realm` 的配置期解析与校验：逐字复刻官方 `infra/conf.Realm.Build`。
//!
//! 官方流程：`url.Parse(c.Url)` → scheme 映射（`realm`→https、`realm+http`→http）→
//! `u.Hostname()` 非空 → `u.Port()`（空则 443/80）→ token = `url.PathUnescape(u.User.String())`
//! 非空 → id = `url.PathUnescape(TrimPrefix(u.EscapedPath(), "/"))` 非空 →
//! `stunServers` 非空且逐个 `net.SplitHostPort` → 可选 `tlsConfig.Build()`。

use serde_json::Value;

/// 官方 proto `PortMapping`（`enabled` / `timeout` / `lifetime`，后者单位秒）。
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct PortMappingCfg {
    pub enabled: bool,
    pub timeout: i64,
    pub lifetime: i64,
}

/// 官方 proto `realm.Config`（`Build` 的产物）。
#[derive(Clone, Debug)]
pub struct RealmCfg {
    pub scheme: String,
    pub host: String,
    pub port: String,
    pub token: String,
    pub id: String,
    pub stun_servers: Vec<String>,
    /// 原样保留（运行期才用）；配置期只做 `tlsConfig.Build()` 的合法性校验。
    pub tls_config: Option<Value>,
    /// 官方 `strings.ToLower(c.IPMode)`。
    pub ip_mode: String,
    pub port_mapping: Option<PortMappingCfg>,
}

/// 官方 `Realm.Build`。`settings` 是配置期链校验传进来的整个 mask 对象
/// （`{"type":"realm","settings":{…}}`），先剥内层。
pub fn from_settings(settings: Option<&Value>) -> Result<RealmCfg, String> {
    let mut v = settings
        .cloned()
        .unwrap_or(Value::Object(Default::default()));
    if let Some(inner) = v.get("settings") {
        if inner.is_object() {
            v = inner.clone();
        }
    }
    let obj = v.as_object().ok_or_else(|| {
        "json: cannot unmarshal array into Go value of type conf.Realm".to_string()
    })?;

    let url = opt_string(obj, "url", "Realm.url")?.unwrap_or_default();
    let stun_servers =
        opt_string_list(obj, "stunServers", "Realm.stunServers")?.unwrap_or_default();
    let tls_config = obj.get("tlsConfig").filter(|x| !x.is_null()).cloned();
    let ip_mode = opt_string(obj, "ipMode", "Realm.ipMode")?.unwrap_or_default();
    let port_mapping = parse_port_mapping(obj.get("portMapping"))?;

    let u = parse_url(&url)?;

    let scheme = match u.scheme.as_str() {
        "realm" => "https".to_string(),
        "realm+http" => "http".to_string(),
        _ => {
            // 官方 `errors.New("invalid scheme", u.Scheme)`：xray 的 errors.New 用
            // `fmt.Sprint` 拼接（**无**空格），实测输出 `invalid schemehttps`。
            return Err(format!("infra/conf: invalid scheme{}", u.scheme));
        }
    };

    let host = u.host.clone();
    if host.is_empty() {
        return Err("infra/conf: invalid host".to_string());
    }

    let port = if u.port.is_empty() {
        if scheme == "http" {
            "80".to_string()
        } else {
            "443".to_string()
        }
    } else {
        u.port.clone()
    };

    let token = path_unescape(&u.user)?;
    if token.is_empty() {
        return Err("infra/conf: invalid token".to_string());
    }

    let escaped = u.escaped_path.clone();
    let id = path_unescape(escaped.trim_start_matches('/'))?;
    if id.is_empty() {
        return Err("infra/conf: invalid id".to_string());
    }

    if stun_servers.is_empty() {
        return Err("infra/conf: empty stunServers".to_string());
    }
    for s in stun_servers.iter() {
        split_host_port(s)?;
    }

    if let Some(tc) = tls_config.as_ref() {
        // 官方 `c.TlsConfig.Build()`：非法证书文件/字段类型等在此报错。
        // rxray 复用 streamSettings 的 TLS 配置解析器；错误原文由它给出。
        if !tc.is_object() {
            return Err("json: cannot unmarshal value into Go struct field Realm.tlsConfig of type conf.TLSConfig".to_string());
        }
        validate_tls_config(tc)?;
    }

    Ok(RealmCfg {
        scheme,
        host,
        port,
        token,
        id,
        stun_servers,
        tls_config,
        ip_mode: ip_mode.to_lowercase(),
        port_mapping,
    })
}

fn opt_string(
    obj: &serde_json::Map<String, Value>,
    key: &str,
    gofield: &str,
) -> Result<Option<String>, String> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(other) => Err(format!(
            "json: cannot unmarshal {} into Go struct field {gofield} of type string",
            json_kind(other)
        )),
    }
}

fn opt_string_list(
    obj: &serde_json::Map<String, Value>,
    key: &str,
    gofield: &str,
) -> Result<Option<Vec<String>>, String> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for (i, it) in items.iter().enumerate() {
                match it {
                    Value::String(s) => out.push(s.clone()),
                    other => {
                        return Err(format!(
                            "json: cannot unmarshal {} into {gofield}.{i} of type string",
                            json_kind(other)
                        ))
                    }
                }
            }
            Ok(Some(out))
        }
        Some(other) => Err(format!(
            "json: cannot unmarshal {} into Go struct field {gofield} of type []string",
            json_kind(other)
        )),
    }
}

fn parse_port_mapping(v: Option<&Value>) -> Result<Option<PortMappingCfg>, String> {
    let Some(v) = v else { return Ok(None) };
    if v.is_null() {
        return Ok(None);
    }
    let obj = v.as_object().ok_or_else(|| {
        "json: cannot unmarshal value into Go struct field Realm.portMapping of type realm.PortMapping"
            .to_string()
    })?;
    let mut pm = PortMappingCfg::default();
    if let Some(x) = obj.get("enabled") {
        pm.enabled = x.as_bool().ok_or_else(|| {
            format!(
                "json: cannot unmarshal {} into Go struct field PortMapping.enabled of type bool",
                json_kind(x)
            )
        })?;
    }
    pm.timeout = parse_int64(obj.get("timeout"), "timeout")?;
    pm.lifetime = parse_int64(obj.get("lifetime"), "lifetime")?;
    Ok(Some(pm))
}

fn parse_int64(v: Option<&Value>, key: &str) -> Result<i64, String> {
    match v {
        None | Some(Value::Null) => Ok(0),
        Some(Value::Number(n)) => n.as_i64().ok_or_else(|| {
            format!(
                "json: cannot unmarshal number {} into Go struct field PortMapping.{key} of type int64",
                n
            )
        }),
        Some(other) => Err(format!(
            "json: cannot unmarshal {} into Go struct field PortMapping.{key} of type int64",
            json_kind(other)
        )),
    }
}

/// 官方 `conf.TLSConfig.Build()`（`infra/conf/transport_security.go`）：逐字段做
/// Go json 反序列化的类型校验，再按 `Build` 的顺序校验 allowInsecure / fingerprint /
/// pcs / vcn / alpn(fromMitm) / ECH，最后对 `certificates[]` 调 `TLSCertConfig.Build()`。
/// 后者**只读文件字节**（不解析 PEM、不验配对；配对失败在运行期只是 warning）。
fn validate_tls_config(tc: &Value) -> Result<(), String> {
    let obj = tc.as_object().ok_or_else(|| {
        format!(
            "json: cannot unmarshal {} into Go struct field Realm.tlsConfig of type conf.TLSConfig",
            json_kind(tc)
        )
    })?;

    let field_err = |key: &str, ty: &str, v: &Value| -> String {
        format!(
            "json: cannot unmarshal {} into Go struct field Realm.tlsConfig.{key} of type {ty}",
            json_kind(v)
        )
    };
    let as_bool = |key: &str| -> Result<bool, String> {
        match obj.get(key) {
            None | Some(Value::Null) => Ok(false),
            Some(Value::Bool(b)) => Ok(*b),
            Some(other) => Err(field_err(key, "bool", other)),
        }
    };
    let as_str = |key: &str| -> Result<String, String> {
        match obj.get(key) {
            None | Some(Value::Null) => Ok(String::new()),
            Some(Value::String(s)) => Ok(s.clone()),
            Some(other) => Err(field_err(key, "string", other)),
        }
    };

    // 1) 类型校验：Go 先整树 unmarshal，任何一个字段类型不对都先报这个。
    let mut allow_insecure = false;
    for key in [
        "allowInsecure",
        "enableSessionResumption",
        "disableSystemRoot",
        "rejectUnknownSni",
        "useSystemCA",
    ] {
        let v = as_bool(key)?;
        if key == "allowInsecure" {
            allow_insecure = v;
        }
    }
    let mut texts = Vec::new();
    for key in [
        "serverName",
        "minVersion",
        "maxVersion",
        "cipherSuites",
        "fingerprint",
        "masterKeyLog",
        "pinnedPeerCertSha256",
        "verifyPeerCertByName",
        "echServerKeys",
        "echConfigList",
    ] {
        texts.push((key, as_str(key)?));
    }
    // `StringList` 是自定义 unmarshal：只接受字符串数组（或单字符串）。
    let mut alpn_values: Vec<String> = Vec::new();
    for key in ["alpn", "curvePreferences"] {
        match obj.get(key) {
            None | Some(Value::Null) => {}
            Some(Value::Array(items)) => {
                for it in items {
                    match it {
                        Value::String(s) => {
                            if key == "alpn" {
                                alpn_values.push(s.clone());
                            }
                        }
                        other => {
                            return Err(format!(
                                "infra/conf: unknown format of a string list: {}",
                                serde_json::to_string(other).unwrap_or_default()
                            ))
                        }
                    }
                }
            }
            Some(Value::String(s)) => {
                if key == "alpn" {
                    alpn_values.push(s.clone());
                }
            }
            Some(other) => {
                return Err(format!(
                    "infra/conf: unknown format of a string list: {}",
                    serde_json::to_string(other).unwrap_or_default()
                ))
            }
        }
    }
    // certificates：[]*conf.TLSCertConfig
    let certs = match obj.get("certificates") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => {
            let mut out = Vec::new();
            for (idx, item) in items.iter().enumerate() {
                let co = item.as_object().ok_or_else(|| {
                    format!(
                        "json: cannot unmarshal {} into Realm.tlsConfig.certificates.{idx} of type conf.TLSCertConfig",
                        json_kind(item)
                    )
                })?;
                let mut fields = std::collections::HashMap::new();
                for key in ["certificateFile", "keyFile", "usage"] {
                    match co.get(key) {
                        None | Some(Value::Null) => {}
                        Some(Value::String(s)) => {
                            fields.insert(key.to_string(), s.clone());
                        }
                        Some(other) => {
                            return Err(format!(
                                "json: cannot unmarshal {} into Go struct field Realm.tlsConfig.certificates.{idx}.{key} of type string",
                                json_kind(other)
                            ))
                        }
                    }
                }
                out.push(fields);
            }
            out
        }
        Some(other) => {
            return Err(format!(
                "json: cannot unmarshal {} into Go struct field Realm.tlsConfig.certificates of type []*conf.TLSCertConfig",
                json_kind(other)
            ))
        }
    };
    if let Some(other) = obj.get("echSockopt").filter(|v| !v.is_null()) {
        if !other.is_object() {
            return Err(field_err("echSockopt", "conf.SocketConfig", other));
        }
    }

    // 2) Build 期校验（顺序与官方一致）。
    if allow_insecure {
        return Err(crate::peer_verify::REMOVED_ALLOW_INSECURE.to_string());
    }
    let fingerprint = texts
        .iter()
        .find(|(k, _)| *k == "fingerprint")
        .map(|(_, v)| v.to_lowercase())
        .unwrap_or_default();
    if !fingerprint.is_empty()
        && fingerprint != "unsafe"
        && !crate::confpb::known_fingerprint(&fingerprint)
    {
        return Err(format!(
            "infra/conf: unknown \"fingerprint\": {fingerprint}"
        ));
    }
    let pcs = texts
        .iter()
        .find(|(k, _)| *k == "pinnedPeerCertSha256")
        .map(|(_, v)| v.clone())
        .unwrap_or_default();
    for item in pcs.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let decoded = crate::peer_verify::decode_hex_go(&item.replace(':', ""))?;
        if decoded.len() != 32 {
            return Err(format!(
                "infra/conf: incorrect pinnedPeerCertSha256 length: {item}"
            ));
        }
    }
    // alpn 里带 fromMitm 时只允许一个元素。
    if alpn_values.len() > 1 && alpn_values.iter().any(|p| p.to_lowercase() == "frommitm") {
        return Err(
            "infra/conf: only one element is allowed in \"alpn\" when using \"fromMitm\" in it"
                .to_string(),
        );
    }
    let ech_keys = texts
        .iter()
        .find(|(k, _)| *k == "echServerKeys")
        .map(|(_, v)| v.clone())
        .unwrap_or_default();
    if !ech_keys.is_empty() {
        use base64::Engine;
        if base64::engine::general_purpose::STANDARD
            .decode(&ech_keys)
            .is_err()
        {
            return Err(format!("infra/conf: invalid ECH Config{ech_keys}"));
        }
    }

    // 3) certificates[] 的 TLSCertConfig.Build：只读文件字节。
    for fields in certs {
        let cert_file = fields.get("certificateFile").cloned().unwrap_or_default();
        if cert_file.is_empty() {
            return Err(
                "infra/conf: failed to parse certificate > infra/conf: both file and bytes are empty."
                    .to_string(),
            );
        }
        read_cert_file(&cert_file)
            .map_err(|e| format!("infra/conf: failed to parse certificate > {e}"))?;
        let key_file = fields.get("keyFile").cloned().unwrap_or_default();
        if !key_file.is_empty() {
            read_cert_file(&key_file)
                .map_err(|e| format!("infra/conf: failed to parse key > {e}"))?;
        }
    }
    Ok(())
}

/// 官方 `filesystem.ReadCert`：绝对路径直接用，相对路径按 `xray.location.cert`
/// （缺省为可执行文件目录）拼接。错误文案复刻 Go `os.Open`。
fn read_cert_file(file: &str) -> Result<Vec<u8>, String> {
    let path = if std::path::Path::new(file).is_absolute() {
        std::path::PathBuf::from(file)
    } else {
        let dir = std::env::var("XRAY_LOCATION_CERT")
            .ok()
            .filter(|s| !s.is_empty())
            .or_else(|| {
                std::env::current_exe()
                    .ok()
                    .and_then(|p| p.parent().map(|p| p.to_string_lossy().into_owned()))
            })
            .unwrap_or_default();
        std::path::Path::new(&dir).join(file)
    };
    std::fs::read(&path).map_err(|e| {
        let shown = path.to_string_lossy();
        match e.raw_os_error() {
            Some(2) => format!("open {shown}: no such file or directory"),
            Some(13) => format!("open {shown}: permission denied"),
            Some(21) => format!("open {shown}: is a directory"),
            _ => format!("open {shown}: {}", e.to_string().to_lowercase()),
        }
    })
}

fn json_kind(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// Go `url.Parse` 的可观测产物（只保留 `Realm.Build` 用到的字段）。
#[derive(Clone, Debug, Default)]
pub struct GoUrl {
    pub scheme: String,
    /// userinfo 已解码后的整串（`user:pass` 形式；官方再对它做一次 `PathUnescape`）。
    pub user: String,
    /// `u.Hostname()`：去掉 IPv6 方括号。
    pub host: String,
    /// `u.Port()`：已校验为纯数字，否则 parse 阶段就报错。
    pub port: String,
    /// `u.EscapedPath()`：未解码的路径。
    pub escaped_path: String,
}

/// 复刻 Go `url.Parse`（含 `parse "<raw>": <reason>` 的错误前缀）。
pub fn parse_url(raw: &str) -> Result<GoUrl, String> {
    parse_url_inner(raw).map_err(|e| format!("parse \"{raw}\": {e}"))
}

fn parse_url_inner(raw: &str) -> Result<GoUrl, String> {
    let mut out = GoUrl::default();

    // scheme：`:` 之前。若该段内出现 `?`/`#`，Go 报 first path segment cannot contain colon。
    let mut rest = raw;
    if let Some(pos) = raw.find(':') {
        let cand = &raw[..pos];
        if cand.contains('?') || cand.contains('#') {
            return Err("first path segment in URL cannot contain colon".to_string());
        }
        if !cand.is_empty() && valid_scheme(cand) {
            out.scheme = cand.to_ascii_lowercase();
            rest = &raw[pos + 1..];
        }
    }

    let mut path = rest;
    if let Some(after) = rest.strip_prefix("//") {
        let end = after.find(['/', '?', '#']).unwrap_or(after.len());
        let authority = &after[..end];
        path = &after[end..];

        // userinfo：最后一个 `@` 之前。
        let (userinfo, hostport) = match authority.rfind('@') {
            Some(i) => (Some(&authority[..i]), &authority[i + 1..]),
            None => (None, authority),
        };
        if let Some(ui) = userinfo {
            out.user = unescape_userinfo(ui)?;
        }
        let (host, port) = split_host_port_url(hostport)?;
        out.host = host;
        out.port = port;
    } else if rest.starts_with('/') {
        path = rest;
    }

    // 去掉 query / fragment（`EscapedPath` 不含它们）。
    let path = match path.find(['?', '#']) {
        Some(i) => &path[..i],
        None => path,
    };
    if let Some(p) = path.strip_prefix('/') {
        // Go 的 `EscapedPath` 对 path 做 `encodePath` 规范化；本实现按原样保留。
        out.escaped_path = format!("/{p}");
    } else {
        out.escaped_path = path.to_string();
    }
    // Go parse 阶段会对 path 做一次 unescape 以填充 u.Path（失败即报错）。
    path_unescape(path)?;
    Ok(out)
}

fn valid_scheme(s: &str) -> bool {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

/// userinfo 解码：`user[:password]`，两段各自 `PathUnescape`。
fn unescape_userinfo(s: &str) -> Result<String, String> {
    match s.find(':') {
        Some(i) => {
            let user = path_unescape(&s[..i])?;
            let pass = path_unescape(&s[i + 1..])?;
            Ok(format!("{user}:{pass}"))
        }
        None => path_unescape(s),
    }
}

/// Go `parseHost`：`[v6]:port` / `host:port` / `host`；端口必须是纯数字。
fn split_host_port_url(hostport: &str) -> Result<(String, String), String> {
    if let Some(rest) = hostport.strip_prefix('[') {
        let Some(close) = rest.find(']') else {
            return Err("missing ']' in host".to_string());
        };
        let host = &rest[..close];
        let after = &rest[close + 1..];
        let port = after.strip_prefix(':').unwrap_or_default();
        if !port.is_empty() && !port.chars().all(|c| c.is_ascii_digit()) {
            return Err(format!("invalid port \":{port}\" after host"));
        }
        return Ok((host.to_string(), port.to_string()));
    }
    match hostport.rfind(':') {
        Some(i) => {
            let host = &hostport[..i];
            let port = &hostport[i + 1..];
            if !port.is_empty() && !port.chars().all(|c| c.is_ascii_digit()) {
                return Err(format!("invalid port \":{port}\" after host"));
            }
            if host.contains(':') {
                return Err("too many colons in address".to_string());
            }
            Ok((host.to_string(), port.to_string()))
        }
        None => Ok((hostport.to_string(), String::new())),
    }
}

/// Go `net.SplitHostPort` 的错误文案（配置期 `stunServers` 校验用）。
pub fn split_host_port(s: &str) -> Result<(String, String), String> {
    if s.is_empty() {
        return Err("missing port in address".to_string());
    }
    if let Some(rest) = s.strip_prefix('[') {
        let Some(close) = rest.find(']') else {
            return Err(format!("missing ']' in address {s}"));
        };
        let host = &rest[..close];
        if close + 1 >= rest.len() {
            return Err(format!("missing port in address {s}"));
        }
        let port = &rest[close + 2..];
        return Ok((host.to_string(), port.to_string()));
    }
    match s.rfind(':') {
        Some(i) => {
            let host = &s[..i];
            let port = &s[i + 1..];
            if host.contains(':') {
                return Err(format!("address {s}: too many colons in address"));
            }
            Ok((host.to_string(), port.to_string()))
        }
        None => Err(format!("address {s}: missing port in address")),
    }
}

/// Go `url.PathUnescape`：`%XX` 解码；非法转义报 `invalid URL escape "%xx"`。
pub fn path_unescape(s: &str) -> Result<String, String> {
    if !s.contains('%') {
        return Ok(s.to_string());
    }
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(format!("invalid URL escape \"{}\"", &s[i..]));
            }
            let hi = hex_val(bytes[i + 1]);
            let lo = hex_val(bytes[i + 2]);
            match (hi, lo) {
                (Some(h), Some(l)) => {
                    out.push(char::from(h << 4 | l));
                    i += 3;
                }
                _ => {
                    return Err(format!(
                        "invalid URL escape \"{}\"",
                        &s[i..i + 3.min(bytes.len() - i)]
                    ));
                }
            }
        } else {
            out.push(char::from(bytes[i]));
            i += 1;
        }
    }
    Ok(out)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(json: Value) -> Result<RealmCfg, String> {
        from_settings(Some(&json))
    }

    fn first_err(cases: &[(&str, Value)], expect: &str) {
        let (name, j) = &cases[0];
        let err = cfg(j.clone()).map(|_| ()).unwrap_err();
        assert_eq!(err, expect, "{name}");
    }

    /// 官方 `conf.TLSConfig.Build()` 的错误文案（批次 74 / 9-93）。
    #[test]
    fn tls_config_validation_matches_official() {
        let base = |tls: serde_json::Value| {
            serde_json::json!({
                "url": "realm://tok@example.com/myid",
                "stunServers": ["stun.example.com:3478"],
                "tlsConfig": tls
            })
        };
        let err = |tls: serde_json::Value| cfg(base(tls)).map(|_| ()).unwrap_err();

        assert_eq!(
            err(serde_json::json!({"allowInsecure": true})),
            crate::peer_verify::REMOVED_ALLOW_INSECURE
        );
        assert_eq!(
            err(serde_json::json!({"pinnedPeerCertSha256": "zz"})),
            "encoding/hex: invalid byte: U+007A 'z'"
        );
        assert_eq!(
            err(serde_json::json!({"pinnedPeerCertSha256": "abc"})),
            "encoding/hex: odd length hex string"
        );
        assert_eq!(
            err(serde_json::json!({"pinnedPeerCertSha256": "abcd"})),
            "infra/conf: incorrect pinnedPeerCertSha256 length: abcd"
        );
        assert_eq!(
            err(serde_json::json!({"fingerprint": "BogusFP"})),
            "infra/conf: unknown \"fingerprint\": bogusfp"
        );
        assert_eq!(
            err(serde_json::json!({"echServerKeys": "!!"})),
            "infra/conf: invalid ECH Config!!"
        );
        assert_eq!(
            err(serde_json::json!({"alpn": ["fromMitm", "fromMitm"]})),
            "infra/conf: only one element is allowed in \"alpn\" when using \"fromMitm\" in it"
        );
        assert_eq!(
            err(serde_json::json!({"serverName": 1})),
            "json: cannot unmarshal number into Go struct field Realm.tlsConfig.serverName of type string"
        );
        assert_eq!(
            err(serde_json::json!({"pinnedPeerCertSha256": 123})),
            "json: cannot unmarshal number into Go struct field Realm.tlsConfig.pinnedPeerCertSha256 of type string"
        );
        assert_eq!(
            err(serde_json::json!({"certificates": "nope"})),
            "json: cannot unmarshal string into Go struct field Realm.tlsConfig.certificates of type []*conf.TLSCertConfig"
        );
        assert_eq!(
            err(serde_json::json!({"certificates": ["abc"]})),
            "json: cannot unmarshal string into Realm.tlsConfig.certificates.0 of type conf.TLSCertConfig"
        );
        assert_eq!(
            err(serde_json::json!({"certificates": [{"usage": 5}]})),
            "json: cannot unmarshal number into Go struct field Realm.tlsConfig.certificates.0.usage of type string"
        );
        assert_eq!(
            err(serde_json::json!({"certificates": [{}]})),
            "infra/conf: failed to parse certificate > infra/conf: both file and bytes are empty."
        );
        assert_eq!(
            err(serde_json::json!({"certificates": [{"certificateFile": "/tmp/rxray-nope-cert.pem"}]})),
            "infra/conf: failed to parse certificate > open /tmp/rxray-nope-cert.pem: no such file or directory"
        );

        // 合法 / 无差异项：空 pin、字符串形式 alpn、未知字段、乱码证书内容都不报错
        // （官方 Build 只读字节，PEM 解析在运行期，失败只是 warning）。
        for ok in [
            serde_json::json!({}),
            serde_json::json!({"pinnedPeerCertSha256": ""}),
            serde_json::json!({"alpn": "h2"}),
            serde_json::json!({"bogusKey": 1}),
            serde_json::json!({"fingerprint": "chrome"}),
        ] {
            assert!(cfg(base(ok.clone())).is_ok(), "{ok}");
        }
    }

    /// 证书内容不被解析：任意字节只要文件存在就放行。
    #[test]
    fn tls_config_cert_bytes_are_not_parsed() {
        let dir = std::env::temp_dir().join("rxray-realm-garbage");
        std::fs::create_dir_all(&dir).unwrap();
        let cert = dir.join("g.pem");
        std::fs::write(&cert, b"garbage\n").unwrap();
        let key = dir.join("g.key");
        std::fs::write(&key, b"garbage\n").unwrap();
        cfg(serde_json::json!({
            "url": "realm://tok@example.com/myid",
            "stunServers": ["stun.example.com:3478"],
            "tlsConfig": {"certificates": [{
                "certificateFile": cert.to_string_lossy(),
                "keyFile": key.to_string_lossy()
            }]}
        }))
        .unwrap();
    }

    #[test]
    fn url_scheme_and_default_port() {
        let c = cfg(serde_json::json!({
            "url": "realm://tok@example.com/myid",
            "stunServers": ["stun.example.com:3478"]
        }))
        .unwrap();
        assert_eq!(c.scheme, "https");
        assert_eq!(c.host, "example.com");
        assert_eq!(c.port, "443");
        assert_eq!(c.token, "tok");
        assert_eq!(c.id, "myid");

        let c = cfg(serde_json::json!({
            "url": "realm+http://tok@127.0.0.1/myid",
            "stunServers": ["127.0.0.1:3478"]
        }))
        .unwrap();
        assert_eq!(c.scheme, "http");
        assert_eq!(c.port, "80");
    }

    #[test]
    fn url_ipv6_host_and_explicit_port() {
        let c = cfg(serde_json::json!({
            "url": "realm://tok@[::1]:9000/myid",
            "stunServers": ["[::1]:3478"],
            "ipMode": "V4"
        }))
        .unwrap();
        assert_eq!(c.host, "::1");
        assert_eq!(c.port, "9000");
        assert_eq!(c.ip_mode, "v4");
    }

    #[test]
    fn url_errors_match_go() {
        // 官方实测文案（批次45 采样）：
        assert_eq!(
            cfg(serde_json::json!({"url": "https://tok@127.0.0.1/myid", "stunServers": ["127.0.0.1:3478"]}))
                .err()
                .unwrap(),
            "infra/conf: invalid schemehttps"
        );
        assert_eq!(
            cfg(serde_json::json!({"url": "realm://tok@/myid", "stunServers": ["127.0.0.1:3478"]}))
                .err()
                .unwrap(),
            "infra/conf: invalid host"
        );
        assert_eq!(
            cfg(serde_json::json!({"url": "realm://127.0.0.1/myid", "stunServers": ["127.0.0.1:3478"]}))
                .err()
                .unwrap(),
            "infra/conf: invalid token"
        );
        assert_eq!(
            cfg(serde_json::json!({"url": "realm://tok@127.0.0.1/", "stunServers": ["127.0.0.1:3478"]}))
                .err()
                .unwrap(),
            "infra/conf: invalid id"
        );
        assert_eq!(
            cfg(serde_json::json!({"url": "realm://to%zzk@127.0.0.1/myid", "stunServers": ["127.0.0.1:3478"]}))
                .err()
                .unwrap(),
            "parse \"realm://to%zzk@127.0.0.1/myid\": invalid URL escape \"%zz\""
        );
    }

    #[test]
    fn stun_servers_validation() {
        assert_eq!(
            cfg(serde_json::json!({"url": "realm://tok@127.0.0.1/myid"}))
                .err()
                .unwrap(),
            "infra/conf: empty stunServers"
        );
        assert_eq!(
            cfg(
                serde_json::json!({"url": "realm://tok@127.0.0.1/myid", "stunServers": ["1.2.3.4"]})
            )
            .err()
            .unwrap(),
            "address 1.2.3.4: missing port in address"
        );
        // 官方 `SplitHostPort` 只校验「能不能切开」，端口不是数字也放行。
        assert!(
            cfg(serde_json::json!({"url": "realm://tok@127.0.0.1/myid", "stunServers": ["127.0.0.1:abc"]}))
                .is_ok()
        );
        // 端口在 URL 里则必须是数字（parse 阶段就拦）。
        assert_eq!(
            cfg(serde_json::json!({"url": "realm://tok@127.0.0.1:abc/myid", "stunServers": ["127.0.0.1:3478"]}))
                .err()
                .unwrap(),
            "parse \"realm://tok@127.0.0.1:abc/myid\": invalid port \":abc\" after host"
        );
    }

    #[test]
    fn port_mapping_and_wrong_types() {
        let c = cfg(serde_json::json!({
            "url": "realm://tok@127.0.0.1/myid",
            "stunServers": ["127.0.0.1:3478"],
            "portMapping": {"enabled": true, "timeout": 3, "lifetime": 60}
        }))
        .unwrap();
        let pm = c.port_mapping.unwrap();
        assert!(pm.enabled);
        assert_eq!(pm.timeout, 3);
        assert_eq!(pm.lifetime, 60);

        first_err(
            &[(
                "url-number",
                serde_json::json!({"url": 1, "stunServers": ["127.0.0.1:3478"]}),
            )],
            "json: cannot unmarshal number into Go struct field Realm.url of type string",
        );
        assert_eq!(
            cfg(serde_json::json!({"url": "realm://tok@127.0.0.1/myid", "stunServers": "127.0.0.1:3478"}))
                .err()
                .unwrap(),
            "json: cannot unmarshal string into Go struct field Realm.stunServers of type []string"
        );
        assert_eq!(
            cfg(serde_json::json!({"url": "realm://tok@127.0.0.1/myid", "stunServers": [1]}))
                .err()
                .unwrap(),
            "json: cannot unmarshal number into Realm.stunServers.0 of type string"
        );
    }

    #[test]
    fn settings_drill_down() {
        // 配置期链校验传进来的是整个 mask 对象，必须剥内层才生效。
        let inner = serde_json::json!({
            "type": "realm",
            "settings": {"url": "realm://tok@127.0.0.1/myid", "stunServers": ["127.0.0.1:3478"]}
        });
        assert!(from_settings(Some(&inner)).is_ok());
    }

    #[test]
    fn path_unescape_decodes_percent_sequences_and_rejects_bad_escapes() {
        // 无百分号直通；大小写 hex 都接受。
        assert_eq!(path_unescape("abc").unwrap(), "abc");
        assert_eq!(path_unescape("%41%20%62").unwrap(), "A b");
        // 实现按字节 char::from 拼接（非 UTF-8 解码），三字节序列落成三个 Latin-1 字符。
        assert_eq!(path_unescape("%e4%b8%ad").unwrap(), "ä¸\u{ad}");
        // 末尾截断：只有一个 hex 位，错误片段保留到串尾。
        assert_eq!(
            path_unescape("a%2").err().unwrap(),
            "invalid URL escape \"%2\""
        );
        // 非法 hex 位：只截取当前三字节转义。
        assert_eq!(
            path_unescape("a%zzb").err().unwrap(),
            "invalid URL escape \"%zz\""
        );
    }

    #[test]
    fn split_host_port_matches_go_error_text_and_ipv6() {
        // 空串与无端口都报 missing port。
        assert_eq!(
            split_host_port("").err().unwrap(),
            "missing port in address"
        );
        assert_eq!(
            split_host_port("1.2.3.4").err().unwrap(),
            "address 1.2.3.4: missing port in address"
        );
        // 普通 host:port 成功，端口非数字也放行（Go 只切分）。
        assert_eq!(
            split_host_port("127.0.0.1:3478").unwrap(),
            ("127.0.0.1".to_string(), "3478".to_string())
        );
        assert_eq!(
            split_host_port("127.0.0.1:abc").unwrap(),
            ("127.0.0.1".to_string(), "abc".to_string())
        );
        // IPv6 方括号形式：缺右括号、缺端口、正常都覆盖。
        assert_eq!(
            split_host_port("[::1:3478").err().unwrap(),
            "missing ']' in address [::1:3478"
        );
        assert_eq!(
            split_host_port("[::1]").err().unwrap(),
            "missing port in address [::1]"
        );
        assert_eq!(
            split_host_port("[::1]:3478").unwrap(),
            ("::1".to_string(), "3478".to_string())
        );
        // 裸 IPv6 含多个冒号报 too many colons。
        assert_eq!(
            split_host_port("::1:3478").err().unwrap(),
            "address ::1:3478: too many colons in address"
        );
    }

    #[test]
    fn unescape_userinfo_decodes_user_and_password_separately() {
        // 无冒号：整段按 path 解码。
        assert_eq!(unescape_userinfo("tok%41").unwrap(), "tokA");
        // 字面冒号分隔 user:pass，两段各自解码。
        assert_eq!(
            unescape_userinfo("alice%40x:pa%20ss").unwrap(),
            "alice@x:pa ss"
        );
        // 编码后的冒号 %3A 不是分隔符，仍属于 user 段。
        assert_eq!(unescape_userinfo("alice%3Abob:pw").unwrap(), "alice:bob:pw");
        // 任一段非法转义都报错。
        assert!(unescape_userinfo("to%zzk:pw").is_err());
        assert!(unescape_userinfo("user:pa%zz").is_err());
    }

    #[test]
    fn opt_string_reads_string_or_rejects_type() {
        let obj = serde_json::json!({"name": "alice"})
            .as_object()
            .unwrap()
            .clone();
        assert_eq!(
            opt_string(&obj, "name", "F.Name").unwrap(),
            Some("alice".to_string())
        );
        // 缺键与 null 都为 None。
        let empty = serde_json::Map::new();
        assert_eq!(opt_string(&empty, "missing", "F.Name").unwrap(), None);
        let null_obj = serde_json::json!({"name": null})
            .as_object()
            .unwrap()
            .clone();
        assert_eq!(opt_string(&null_obj, "name", "F.Name").unwrap(), None);
        // 非字符串类型报错并带 Go 字段名。
        let num = serde_json::json!({"name": 123})
            .as_object()
            .unwrap()
            .clone();
        let err = opt_string(&num, "name", "F.Name").unwrap_err();
        assert!(
            err.contains("cannot unmarshal number into Go struct field F.Name of type string"),
            "{}",
            err
        );
        let arr = serde_json::json!({"name": []}).as_object().unwrap().clone();
        assert!(opt_string(&arr, "name", "F.Name")
            .unwrap_err()
            .contains("array"));
    }

    #[test]
    fn opt_string_list_reads_array_or_rejects() {
        let obj = serde_json::json!({"tags": ["a", "b"]})
            .as_object()
            .unwrap()
            .clone();
        assert_eq!(
            opt_string_list(&obj, "tags", "F.Tags").unwrap(),
            Some(vec!["a".to_string(), "b".to_string()])
        );
        // 空数组与缺键。
        let empty_arr = serde_json::json!({"tags": []}).as_object().unwrap().clone();
        assert_eq!(
            opt_string_list(&empty_arr, "tags", "F.Tags").unwrap(),
            Some(vec![])
        );
        let empty = serde_json::Map::new();
        assert_eq!(opt_string_list(&empty, "tags", "F.Tags").unwrap(), None);
        // 数组内非字符串带索引。
        let bad_item = serde_json::json!({"tags": ["a", 1]})
            .as_object()
            .unwrap()
            .clone();
        let err = opt_string_list(&bad_item, "tags", "F.Tags").unwrap_err();
        assert!(err.contains("F.Tags.1 of type string"), "{}", err);
        // 非数组类型报 []string。
        let scalar = serde_json::json!({"tags": "x"})
            .as_object()
            .unwrap()
            .clone();
        let err = opt_string_list(&scalar, "tags", "F.Tags").unwrap_err();
        assert!(err.contains("of type []string"), "{}", err);
    }

    #[test]
    fn parse_int64_handles_null_number_and_bad_type() {
        assert_eq!(parse_int64(None, "timeout").unwrap(), 0);
        assert_eq!(parse_int64(Some(&Value::Null), "timeout").unwrap(), 0);
        assert_eq!(
            parse_int64(Some(&serde_json::json!(42)), "timeout").unwrap(),
            42
        );
        assert_eq!(
            parse_int64(Some(&serde_json::json!(-7)), "timeout").unwrap(),
            -7
        );
        // 浮点无法转 i64。
        let err = parse_int64(Some(&serde_json::json!(1.5)), "timeout").unwrap_err();
        assert!(err.contains("number 1.5"), "{}", err);
        // 非数字类型。
        let err = parse_int64(Some(&serde_json::json!("x")), "timeout").unwrap_err();
        assert!(
            err.contains("string") && err.contains("PortMapping.timeout"),
            "{}",
            err
        );
        let err = parse_int64(Some(&serde_json::json!(true)), "timeout").unwrap_err();
        assert!(err.contains("bool"), "{}", err);
    }

    #[test]
    fn json_kind_names_all_value_variants() {
        assert_eq!(json_kind(&Value::Null), "null");
        assert_eq!(json_kind(&serde_json::json!(true)), "bool");
        assert_eq!(json_kind(&serde_json::json!(1)), "number");
        assert_eq!(json_kind(&serde_json::json!("x")), "string");
        assert_eq!(json_kind(&serde_json::json!([])), "array");
        assert_eq!(json_kind(&serde_json::json!({})), "object");
    }

    #[test]
    fn valid_scheme_requires_letter_start_and_safe_chars() {
        assert!(valid_scheme("http"));
        assert!(valid_scheme("https"));
        assert!(valid_scheme("a+b.c-d"));
        assert!(valid_scheme("a1"));
        assert!(!valid_scheme(""));
        assert!(!valid_scheme("1http"));
        assert!(!valid_scheme("-a"));
        assert!(!valid_scheme("http!"));
        assert!(!valid_scheme("http://x"));
    }

    #[test]
    fn hex_val_maps_nibbles() {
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
    fn parse_port_mapping_defaults_and_fields() {
        // None / null → None。
        assert!(parse_port_mapping(None).unwrap().is_none());
        assert!(parse_port_mapping(Some(&Value::Null)).unwrap().is_none());
        // 非对象报错。
        let err = parse_port_mapping(Some(&serde_json::json!(5))).unwrap_err();
        assert!(err.contains("Realm.portMapping"), "{}", err);
        // 空对象取默认值（enabled=false，timeout/lifetime=0）。
        let pm = parse_port_mapping(Some(&serde_json::json!({})))
            .unwrap()
            .unwrap();
        assert!(!pm.enabled);
        assert_eq!(pm.timeout, 0);
        assert_eq!(pm.lifetime, 0);
        // 完整字段。
        let pm = parse_port_mapping(Some(
            &serde_json::json!({"enabled": true, "timeout": 10, "lifetime": 20}),
        ))
        .unwrap()
        .unwrap();
        assert!(pm.enabled);
        assert_eq!(pm.timeout, 10);
        assert_eq!(pm.lifetime, 20);
        // enabled 非 bool。
        let err = parse_port_mapping(Some(&serde_json::json!({"enabled": "yes"}))).unwrap_err();
        assert!(err.contains("PortMapping.enabled of type bool"), "{}", err);
        // timeout 非数字。
        let err = parse_port_mapping(Some(&serde_json::json!({"timeout": "x"}))).unwrap_err();
        assert!(err.contains("PortMapping.timeout of type int64"), "{}", err);
    }
}

#[cfg(test)]
mod url_parse_gap_tests {
    use super::*;

    #[test]
    fn parse_url_full_fields_and_normalization() {
        let u = parse_url("https://user:pass@example.com:8443/path/to?x=1#frag").unwrap();
        assert_eq!(u.scheme, "https");
        assert_eq!(u.user, "user:pass");
        assert_eq!(u.host, "example.com");
        assert_eq!(u.port, "8443");
        assert_eq!(u.escaped_path, "/path/to");

        // scheme 大小写归一，host 保留原样（Go url.Parse 不强制小写），query/fragment 剥离。
        let u = parse_url("HTTP://Example.COM/Path?a=b#f").unwrap();
        assert_eq!(u.scheme, "http");
        assert_eq!(u.host, "Example.COM");
        assert_eq!(u.escaped_path, "/Path");
    }

    #[test]
    fn parse_url_authority_and_path_shapes() {
        // 无 scheme 但有 //authority。
        let u = parse_url("//example.com:8080/path").unwrap();
        assert_eq!(u.scheme, "");
        assert_eq!(u.host, "example.com");
        assert_eq!(u.port, "8080");
        assert_eq!(u.escaped_path, "/path");

        // 无 authority 的绝对路径。
        let u = parse_url("/a/b").unwrap();
        assert_eq!(u.host, "");
        assert_eq!(u.escaped_path, "/a/b");

        // 相对路径不加前导斜杠。
        let u = parse_url("a/b").unwrap();
        assert_eq!(u.escaped_path, "a/b");

        // 空串得到默认值。
        let u = parse_url("").unwrap();
        assert_eq!(u.escaped_path, "");
        assert_eq!(u.host, "");
    }

    #[test]
    fn parse_url_userinfo_and_ipv6() {
        // 无密码 userinfo。
        let u = parse_url("https://user@host/p").unwrap();
        assert_eq!(u.user, "user");

        // user/pass 分别百分号解码后用冒号拼回。
        let u = parse_url("https://us%40er:p%40ss@host/").unwrap();
        assert_eq!(u.user, "us@er:p@ss");

        // IPv6 带端口与不带端口。
        let u = parse_url("http://[2001:db8::1]:8080/p").unwrap();
        assert_eq!(u.host, "2001:db8::1");
        assert_eq!(u.port, "8080");
        let u = parse_url("http://[2001:db8::1]/p").unwrap();
        assert_eq!(u.host, "2001:db8::1");
        assert_eq!(u.port, "");
    }

    #[test]
    fn parse_url_error_wrapping() {
        // scheme 段内含 ?/# 触发 first path segment 报错。
        let e = parse_url("http?x://host").unwrap_err();
        assert!(
            e.contains("first path segment in URL cannot contain colon"),
            "{}",
            e
        );
        let e = parse_url("http#x://host").unwrap_err();
        assert!(
            e.contains("first path segment in URL cannot contain colon"),
            "{}",
            e
        );

        // 非数字端口。
        let e = parse_url("http://host:abc/").unwrap_err();
        assert!(e.contains("invalid port \":abc\" after host"), "{}", e);

        // IPv6 缺右括号。
        let e = parse_url("http://[2001:db8::1/p").unwrap_err();
        assert!(e.contains("missing ']' in host"), "{}", e);

        // 非 bracket 的多冒号主机（端口为纯数字时才走到 too many colons）。
        let e = parse_url("http://2001:db8::1:80/p").unwrap_err();
        assert!(e.contains("too many colons in address"), "{}", e);

        // path 非法/截断转义。
        let e = parse_url("http://host/%zz").unwrap_err();
        assert!(e.contains("invalid URL escape \"%zz\""), "{}", e);
        let e = parse_url("http://host/%2").unwrap_err();
        assert!(e.contains("invalid URL escape \"%2\""), "{}", e);

        // 错误带 parse 前缀。
        let e = parse_url("http://host:abc/").unwrap_err();
        assert!(e.starts_with("parse \"http://host:abc/\": "), "{}", e);
    }

    #[test]
    fn split_host_port_url_variants() {
        assert_eq!(
            split_host_port_url("[::1]:443").unwrap(),
            ("::1".to_string(), "443".to_string())
        );
        assert_eq!(
            split_host_port_url("[::1]").unwrap(),
            ("::1".to_string(), String::new())
        );
        assert_eq!(
            split_host_port_url("1.2.3.4:80").unwrap(),
            ("1.2.3.4".to_string(), "80".to_string())
        );
        assert_eq!(
            split_host_port_url("1.2.3.4").unwrap(),
            ("1.2.3.4".to_string(), String::new())
        );

        assert!(split_host_port_url("host:abc").is_err());
        assert!(split_host_port_url("[::1").is_err());
        // 端口合法但主机含多个冒号。
        assert!(split_host_port_url("a:b:80").is_err());
    }
}
