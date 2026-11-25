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
    let mut v = settings.cloned().unwrap_or(Value::Object(Default::default()));
    if let Some(inner) = v.get("settings") {
        if inner.is_object() {
            v = inner.clone();
        }
    }
    let obj = v.as_object().ok_or_else(|| {
        "json: cannot unmarshal array into Go value of type conf.Realm".to_string()
    })?;

    let url = opt_string(obj, "url", "Realm.url")?.unwrap_or_default();
    let stun_servers = opt_string_list(obj, "stunServers", "Realm.stunServers")?.unwrap_or_default();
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
        if scheme == "http" { "80".to_string() } else { "443".to_string() }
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

/// 官方 `TLSConfig.Build()` 在配置期会读证书文件并解析。这里只做「文件可读 +
/// PEM 能解析」这一层：realm 的 tlsConfig 用法与 mux/transport 一致，但报错文案属于
/// TLS 层（本批不做逐字对齐，见 KNOWN-DIFF #38）。
fn validate_tls_config(tc: &Value) -> Result<(), String> {
    let obj = tc
        .as_object()
        .ok_or_else(|| "json: cannot unmarshal value into Go struct field Realm.tlsConfig of type conf.TLSConfig".to_string())?;
    if let Some(certs) = obj.get("certificates") {
        if !certs.is_null() {
            let arr = certs.as_array().ok_or_else(|| {
                "json: cannot unmarshal value into Go struct field TLSConfig.certificates of type []*Certificate".to_string()
            })?;
            for c in arr {
                let co = c.as_object().ok_or_else(|| {
                    "json: cannot unmarshal value into Go struct field Certificate.certificate of type string".to_string()
                })?;
                for key in ["certificateFile", "keyFile"] {
                    if let Some(f) = co.get(key) {
                        let path = f.as_str().ok_or_else(|| {
                            format!("json: cannot unmarshal {} into Go struct field Certificate.{key} of type string", json_kind(f))
                        })?;
                        if path.is_empty() {
                            continue;
                        }
                        let body = std::fs::read(path)
                            .map_err(|e| format!("failed to load certificate: {e}"))?;
                        if key == "certificateFile" {
                            rustls_pemfile::certs(&mut std::io::Cursor::new(body))
                                .next()
                                .transpose()
                                .map_err(|e| format!("failed to load certificate: {e}"))?
                                .ok_or_else(|| "failed to load certificate: no PEM certificate found".to_string())?;
                        } else {
                            rustls_pemfile::private_key(&mut std::io::Cursor::new(body))
                                .map_err(|e| format!("failed to load key: {e}"))?
                                .ok_or_else(|| "failed to load key: no PEM private key found".to_string())?;
                        }
                    }
                }
            }
        }
    }
    Ok(())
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
        let end = after
            .find(['/', '?', '#'])
            .unwrap_or(after.len());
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
        let port = match after.strip_prefix(':') {
            Some(p) => p,
            None => "",
        };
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
                    return Err(format!("invalid URL escape \"{}\"", &s[i..i + 3.min(bytes.len() - i)]));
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
            cfg(serde_json::json!({"url": "realm://tok@127.0.0.1/myid", "stunServers": ["1.2.3.4"]}))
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
}
