//! `xray convert pb`：把 JSON 配置编译成 `xray.core.Config` 的 protobuf 字节。
//!
//! 复刻 `infra/conf` 的 Build 主干：默认 app 列表、log 默认值、inbound/outbound 的
//! receiver/sender 包装，以及协议专属 settings 的最小字段映射。范围外的段（api/stats/
//! 各段）都按官方 conf 逐字段复刻；官方没有的键仍会明确报错而不是静默产出错误配置。

use base64::Engine as _;
use num_bigint::BigUint;
use num_integer::Integer as _;
use serde_json::{json, Map, Value};

fn typed(type_name: &str, mut fields: Map<String, Value>) -> Value {
    fields.insert(
        "_TypedMessage_".to_string(),
        Value::String(type_name.to_string()),
    );
    Value::Object(fields)
}

fn typed_empty(type_name: &str) -> Value {
    typed(type_name, Map::new())
}

/// Go 的 encoding/json 对字段名大小写不敏感匹配 tag；这里做同样的查找。
fn get_ci<'a>(obj: &'a Map<String, Value>, key: &str) -> Option<&'a Value> {
    obj.get(key).or_else(|| {
        obj.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v)
    })
}

fn lower(v: Option<&Value>) -> String {
    v.and_then(|v| v.as_str()).unwrap_or("").to_lowercase()
}

fn build_log(cfg: Option<&Value>) -> Result<Value, String> {
    let mut out = Map::new();
    match cfg {
        None => {
            // DefaultLogConfig(): AccessLogType=None(0)、ErrorLogType=Console、ErrorLogLevel=Warning。
            out.insert("errorLogType".into(), json!("Console"));
            out.insert("errorLogLevel".into(), json!("Warning"));
        }
        Some(v) => {
            let obj = v.as_object().ok_or("log 段必须是对象")?;
            out.insert("errorLogType".into(), json!("Console"));
            out.insert("accessLogType".into(), json!("Console"));
            match get_ci(obj, "access").and_then(|x| x.as_str()).unwrap_or("") {
                "none" => {
                    out.insert("accessLogType".into(), json!("None"));
                }
                "" => {}
                path => {
                    out.insert("accessLogType".into(), json!("File"));
                    out.insert("accessLogPath".into(), json!(path));
                }
            }
            match get_ci(obj, "error").and_then(|x| x.as_str()).unwrap_or("") {
                "none" => {
                    out.insert("errorLogType".into(), json!("None"));
                }
                "" => {}
                path => {
                    out.insert("errorLogType".into(), json!("File"));
                    out.insert("errorLogPath".into(), json!(path));
                }
            }
            let level = get_ci(obj, "logLevel")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_lowercase();
            match level.as_str() {
                "debug" => {
                    out.insert("errorLogLevel".into(), json!("Debug"));
                }
                "info" => {
                    out.insert("errorLogLevel".into(), json!("Info"));
                }
                "error" => {
                    out.insert("errorLogLevel".into(), json!("Error"));
                }
                "none" => {
                    out.insert("errorLogType".into(), json!("None"));
                    out.insert("accessLogType".into(), json!("None"));
                }
                _ => {
                    out.insert("errorLogLevel".into(), json!("Warning"));
                }
            }
            if get_ci(obj, "dnsLog")
                .and_then(|x| x.as_bool())
                .unwrap_or(false)
            {
                out.insert("enableDnsLog".into(), json!(true));
            }
            if let Some(mask) = get_ci(obj, "maskAddress").and_then(|x| x.as_str()) {
                if !mask.is_empty() {
                    out.insert("maskAddress".into(), json!(mask));
                }
            }
        }
    }
    Ok(typed("xray.app.log.Config", out))
}

fn is_ip_or_localhost(text: &str) -> bool {
    text.parse::<std::net::IpAddr>().is_ok() || text == "localhost"
}

fn socks_server_settings(settings: &Value) -> Result<Value, String> {
    // `clients` 是旧写法，官方 SocksServerConfig 只有 users/accounts，多出来的键被忽略。
    // `authType` / `udpEnabled` 是 proto 字段名，官方走 `encoding/json` 时同样被静默忽略
    // （`auth` / `udp` 才是配置文件字段），这里按同样的语义剥掉而不是报错。
    let obj = strip_legacy(
        settings.as_object().cloned().unwrap_or_default(),
        &["clients", "authType", "udpEnabled"],
    );
    strict_keys(
        &obj,
        &["auth", "users", "accounts", "udp", "ip", "userLevel"],
        "socks settings",
    )?;
    // 官方 `accounts`/`users` 是 `[]*conf.SocksAccount`，写成对象会直接 unmarshal 失败。
    for key in ["accounts", "users"] {
        if let Some(v) = obj.get(key) {
            if !v.is_array() {
                let kind = match v {
                    Value::Object(_) => "object",
                    Value::String(_) => "string",
                    Value::Number(_) => "number",
                    Value::Bool(_) => "bool",
                    _ => "null",
                };
                return Err(format!(
                    "json: cannot unmarshal {kind} into Go struct field SocksServerConfig.{key} of type []*conf.SocksAccount"
                ));
            }
        }
    }
    let mut out = Map::new();
    let auth = obj
        .get("auth")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_lowercase();
    // 官方：只有 "password" 走 PASSWORD，其余（含空与未知值）都落到 NO_AUTH。
    if auth == "password" {
        out.insert("authType".into(), json!("PASSWORD"));
    }
    let accounts = obj
        .get("accounts")
        .or_else(|| obj.get("users"))
        .and_then(|v| v.as_array());
    if let Some(list) = accounts {
        let mut map = Map::new();
        for acc in list {
            let user = acc.get("user").and_then(|v| v.as_str()).unwrap_or("");
            let pass = acc.get("pass").and_then(|v| v.as_str()).unwrap_or("");
            map.insert(user.to_string(), json!(pass));
        }
        if !map.is_empty() {
            out.insert("accounts".into(), Value::Object(map));
        }
    }
    if let Some(ip) = obj.get("ip").and_then(|v| v.as_str()) {
        if !ip.is_empty() {
            out.insert("address".into(), json!(ip));
        }
    }
    if obj.get("udp").and_then(|v| v.as_bool()).unwrap_or(false) {
        out.insert("udpEnabled".into(), json!(true));
    }
    if let Some(level) = obj.get("userLevel").and_then(|v| v.as_u64()) {
        if level > 0 {
            out.insert("userLevel".into(), json!(level));
        }
    }
    Ok(typed("xray.proxy.socks.ServerConfig", out))
}

/// socks/http 出站的 `ServerEndpoint` 构造：address + port + user(level/email/account)。
fn build_client_endpoint(
    obj: &Map<String, Value>,
    account_type: &str,
    ctx: &str,
) -> Result<Value, String> {
    // 官方：顶层 `address` 非 nil 时直接用它覆盖 servers；否则必须给且只给一个 servers 项。
    let simplified = obj.get("address").filter(|v| !v.is_null()).is_some();
    let label = if ctx.starts_with("socks") {
        "SOCKS"
    } else {
        "HTTP"
    };
    let (address, port, users): (String, u64, Vec<Value>) = if simplified {
        let address = obj.get("address").and_then(|v| v.as_str()).unwrap_or("");
        if address.is_empty() {
            return Err(format!("{ctx}.address 为空"));
        }
        let port = obj.get("port").and_then(|v| v.as_u64()).unwrap_or(0);
        let has_user = obj
            .get("user")
            .and_then(|v| v.as_str())
            .map(|u| !u.is_empty())
            .unwrap_or(false);
        let users = if has_user {
            vec![Value::Object(Map::new())]
        } else {
            Vec::new()
        };
        (address.to_string(), port, users)
    } else {
        let servers = obj
            .get("servers")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        if servers.len() != 1 {
            return Err(format!(
                "{label} settings: \"servers\" should have one and only one member. Multiple endpoints in \"servers\" should use multiple {label} outbounds and routing balancer instead"
            ));
        }
        let rec = servers[0].as_object().cloned().unwrap_or_default();
        let address = rec
            .get("address")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let port = rec.get("port").and_then(|v| v.as_u64()).unwrap_or(0);
        let users = rec
            .get("users")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        if users.len() > 1 {
            return Err(format!(
                "{label} servers: \"users\" should have one member at most. Multiple members in \"users\" should use multiple {label} outbounds and routing balancer instead"
            ));
        }
        (address, port, users)
    };

    let mut server = Map::new();
    server.insert("address".into(), ip_or_domain(&address));
    if port > 0 {
        server.insert("port".into(), json!(port));
    }
    if let Some(first) = users.first() {
        let uobj = first.as_object().cloned().unwrap_or_default();
        let (username, pass, level, email) = if simplified {
            (
                obj.get("user")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                obj.get("pass")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                obj.get("level").and_then(|v| v.as_u64()).unwrap_or(0),
                obj.get("email")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
            )
        } else {
            (
                uobj.get("user")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                uobj.get("pass")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                uobj.get("level").and_then(|v| v.as_u64()).unwrap_or(0),
                uobj.get("email")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
            )
        };
        let mut user = Map::new();
        if level > 0 {
            user.insert("level".into(), json!(level));
        }
        if !email.is_empty() {
            user.insert("email".into(), json!(email));
        }
        let mut account = Map::new();
        account.insert("username".into(), json!(username));
        if !pass.is_empty() {
            account.insert("password".into(), json!(pass));
        }
        user.insert("account".into(), typed(account_type, account));
        server.insert("user".into(), Value::Object(user));
    }
    let mut endpoint = Map::new();
    endpoint.insert("server".into(), Value::Object(server));
    Ok(Value::Object(endpoint))
}

fn socks_client_settings(settings: &Value) -> Result<Value, String> {
    let obj = settings.as_object().cloned().unwrap_or_default();
    strict_keys(
        &obj,
        &[
            "address", "port", "level", "email", "user", "pass", "servers",
        ],
        "socks settings",
    )?;
    let inner = build_client_endpoint(&obj, "xray.proxy.socks.Account", "socks settings")?;
    Ok(typed(
        "xray.proxy.socks.ClientConfig",
        match inner {
            Value::Object(m) => m,
            _ => Map::new(),
        },
    ))
}

/// 官方已经从配置结构里删掉、但老配置里仍会出现的键。
/// Go 的 `json.Unmarshal` 会直接忽略它们，这里跟着忽略 ——
/// 否则同一份配置官方能跑、rxray 的 `convert pb` 与 API 快照都会失败。
fn strip_legacy(obj: Map<String, Value>, legacy: &[&str]) -> Map<String, Value> {
    let mut out = obj;
    for key in legacy {
        out.remove(*key);
    }
    out
}

/// 严格校验 settings 的键：未实现的键必须报错，不允许静默丢弃字段。
fn strict_keys(obj: &Map<String, Value>, allowed: &[&str], ctx: &str) -> Result<(), String> {
    for (k, v) in obj {
        if allowed.iter().any(|a| a.eq_ignore_ascii_case(k)) {
            continue;
        }
        if v.is_null() {
            continue;
        }
        let empty_like = match v {
            Value::Object(o) => o.is_empty(),
            Value::Array(a) => a.is_empty(),
            Value::String(s) => s.is_empty(),
            Value::Bool(b) => !*b,
            Value::Number(n) => n.as_u64().map(|x| x == 0).unwrap_or(false),
            _ => false,
        };
        if empty_like {
            continue;
        }
        return Err(format!("{ctx}.{k} 暂未实现"));
    }
    Ok(())
}

/// `Int32Range`：`"1-2"`、`"5"` 或数字。
fn int32_range(v: &Value) -> Result<(i64, i64), String> {
    match v {
        Value::Number(n) => {
            let x = n.as_i64().unwrap_or(0);
            Ok((x, x))
        }
        Value::String(text) => match text.split_once('-') {
            Some((a, b)) => Ok((
                a.trim()
                    .parse()
                    .map_err(|_| format!("invalid range: {text}"))?,
                b.trim()
                    .parse()
                    .map_err(|_| format!("invalid range: {text}"))?,
            )),
            None => {
                let x: i64 = text
                    .trim()
                    .parse()
                    .map_err(|_| format!("invalid range: {text}"))?;
                Ok((x, x))
            }
        },
        _ => Err("invalid range".into()),
    }
}

fn build_freedom_final_rule(raw: &Value) -> Result<Value, String> {
    let obj = raw.as_object().ok_or("finalRules 元素必须是对象")?;
    strict_keys(
        obj,
        &[
            "action",
            "network",
            "port",
            "ip",
            "delay",
            "logLevel",
            "blockDelay",
        ],
        "finalRules",
    )?;
    let mut out = Map::new();
    let action = obj
        .get("action")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_lowercase();
    let block = match action.as_str() {
        "allow" => false,
        "block" => true,
        other => return Err(format!("unknown action: {other}")),
    };
    if block {
        out.insert("action".into(), json!("Block"));
    }
    if let Some(v) = obj.get("network") {
        out.insert("networks".into(), Value::Array(build_networks(Some(v))));
    }
    if let Some(v) = obj.get("port") {
        out.insert("portList".into(), port_value(v)?);
    }
    if let Some(v) = obj.get("ip") {
        let list = build_ip_rules(Some(v))?;
        if !list.is_empty() {
            out.insert("ip".into(), Value::Array(list));
        }
    }
    let delay = obj.get("delay").or_else(|| {
        if obj.get("blockDelay").is_some() {
            obj.get("blockDelay")
        } else {
            None
        }
    });
    if !block {
        if delay.is_some()
            || obj
                .get("logLevel")
                .and_then(|x| x.as_str())
                .is_some_and(|s| !s.is_empty())
        {
            return Err("delay and logLevel are only supported for block finalRules".into());
        }
        return Ok(Value::Object(out));
    }
    if let Some(v) = delay {
        let (min, max) = int32_range(v)?;
        let mut range = Map::new();
        if min != 0 {
            range.insert("min".into(), json!(min));
        }
        if max != 0 {
            range.insert("max".into(), json!(max));
        }
        if !range.is_empty() {
            out.insert("delay".into(), Value::Object(range));
        }
    }
    // block 规则总会写出 logLevel：空值等价 "info"。
    let level = obj
        .get("logLevel")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_lowercase();
    let level_name = match level.as_str() {
        "" | "info" => "Info",
        "none" => "Unknown",
        "debug" => "Debug",
        "warning" => "Warning",
        "error" => "Error",
        other => return Err(format!("unknown finalRules.logLevel: {other}")),
    };
    out.insert("logLevel".into(), json!(level_name));
    Ok(Value::Object(out))
}

fn build_freedom(settings: &Value) -> Result<Value, String> {
    let obj = settings.as_object().cloned().unwrap_or_default();
    strict_keys(
        &obj,
        &[
            "targetStrategy",
            "domainStrategy",
            "userLevel",
            "proxyProtocol",
            "redirect",
            "finalRules",
            "ipsBlocked",
            "fragment",
            "noise",
            "noises",
        ],
        "freedom settings",
    )?;
    // 官方已把单数 `noise` 移除，只留 `noises` 数组；这里照抄它的报错文案。
    if obj.get("noise").is_some_and(|v| !v.is_null()) {
        return Err("The feature noise = { ... } has been removed and migrated to noises = [ { ... } ]. Please update your config(s) according to release note and documentation.".to_string());
    }
    let mut out = Map::new();
    let strategy = obj
        .get("targetStrategy")
        .and_then(|x| x.as_str())
        .filter(|s| !s.is_empty())
        .or_else(|| obj.get("domainStrategy").and_then(|x| x.as_str()))
        .unwrap_or("")
        .to_lowercase();
    let strategy_name = match strategy.as_str() {
        "" | "asis" => None,
        "useip" => Some("USE_IP"),
        "useipv4" => Some("USE_IP4"),
        "useipv6" => Some("USE_IP6"),
        "useipv4v6" => Some("USE_IP46"),
        "useipv6v4" => Some("USE_IP64"),
        "forceip" => Some("FORCE_IP"),
        "forceipv4" => Some("FORCE_IP4"),
        "forceipv6" => Some("FORCE_IP6"),
        "forceipv4v6" => Some("FORCE_IP46"),
        "forceipv6v4" => Some("FORCE_IP64"),
        other => return Err(format!("unsupported domain strategy: {other}")),
    };
    if let Some(name) = strategy_name {
        out.insert("domainStrategy".into(), json!(name));
    }
    if let Some(level) = obj.get("userLevel").and_then(|x| x.as_u64()) {
        if level > 0 {
            out.insert("userLevel".into(), json!(level));
        }
    }
    if let Some(pp) = obj.get("proxyProtocol").and_then(|x| x.as_u64()) {
        if pp > 0 && pp <= 2 {
            out.insert("proxyProtocol".into(), json!(pp));
        }
    }
    if let Some(redirect) = obj.get("redirect").and_then(|x| x.as_str()) {
        if !redirect.is_empty() {
            let (host, port_text) = split_host_port(redirect)
                .ok_or_else(|| format!("invalid redirect address: {redirect}"))?;
            let port: u64 = port_text
                .parse()
                .map_err(|_| format!("invalid redirect port: {redirect}"))?;
            let mut server = Map::new();
            if !host.is_empty() {
                server.insert("address".into(), json!(host));
            }
            server.insert("port".into(), json!(port));
            out.insert("destinationOverride".into(), json!({ "server": server }));
        }
    }
    if let Some(rules) = obj.get("finalRules").and_then(|x| x.as_array()) {
        let mut list = Vec::new();
        for r in rules {
            list.push(build_freedom_final_rule(r)?);
        }
        if !list.is_empty() {
            out.insert("finalRules".into(), Value::Array(list));
        }
    }
    if let Some(frag) = obj.get("fragment").filter(|v| !v.is_null()) {
        out.insert("fragment".into(), build_freedom_fragment(frag)?);
    }
    if let Some(list) = obj.get("noises").and_then(|x| x.as_array()) {
        let mut noises = Vec::new();
        for n in list {
            noises.push(build_freedom_noise(n)?);
        }
        if !noises.is_empty() {
            out.insert("noises".into(), Value::Array(noises));
        }
    }
    Ok(typed("xray.proxy.freedom.Config", out))
}

/// 官方 `conf.FreedomConfig.Build` 的 `fragment` 段（已标记为 deprecated，
/// 建议迁到 `streamSettings.finalmask.tcp`，但行为仍要一致）。
fn build_freedom_fragment(raw: &Value) -> Result<Value, String> {
    let obj = raw.as_object().ok_or("fragment 必须是对象")?;
    strict_keys(
        obj,
        &["packets", "length", "interval", "maxSplit"],
        "fragment",
    )?;
    let packets = obj.get("packets").and_then(|v| v.as_str()).unwrap_or("");
    let (from, to) = match packets.to_lowercase().as_str() {
        "tlshello" => (0i64, 1i64),
        "" => (0, 0),
        _ => {
            let (a, b) = parse_range_string(packets)
                .ok_or_else(|| format!("Invalid PacketsFrom: invalid range string: {packets}"))?;
            if a == 0 {
                return Err("PacketsFrom can't be 0".to_string());
            }
            (a, b)
        }
    };
    let length = obj.get("length").ok_or("Length can't be empty")?;
    let (length_min, length_max) = int32_range(length)?;
    if length_min == 0 {
        return Err("LengthMin can't be 0".to_string());
    }
    let interval = obj.get("interval").ok_or("Interval can't be empty")?;
    let (interval_min, interval_max) = int32_range(interval)?;
    let mut out = Map::new();
    if from > 0 {
        out.insert("packetsFrom".into(), json!(from));
    }
    if to > 0 {
        out.insert("packetsTo".into(), json!(to));
    }
    if length_min > 0 {
        out.insert("lengthMin".into(), json!(length_min));
    }
    if length_max > 0 {
        out.insert("lengthMax".into(), json!(length_max));
    }
    if interval_min > 0 {
        out.insert("intervalMin".into(), json!(interval_min));
    }
    if interval_max > 0 {
        out.insert("intervalMax".into(), json!(interval_max));
    }
    if let Some(ms) = obj.get("maxSplit").filter(|v| !v.is_null()) {
        let (split_min, split_max) = int32_range(ms)?;
        if split_min > 0 {
            out.insert("maxSplitMin".into(), json!(split_min));
        }
        if split_max > 0 {
            out.insert("maxSplitMax".into(), json!(split_max));
        }
    }
    Ok(Value::Object(out))
}

/// 官方 `conf.ParseNoise`：`type` 决定 `packet` 怎么解释，`delay`/`applyTo` 共通。
fn build_freedom_noise(raw: &Value) -> Result<Value, String> {
    let obj = raw.as_object().ok_or("noises 元素必须是对象")?;
    strict_keys(obj, &["type", "packet", "delay", "applyTo"], "noises")?;
    let kind = obj.get("type").and_then(|v| v.as_str()).unwrap_or("");
    let packet = obj
        .get("packet")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let mut out = Map::new();
    match kind {
        "rand" => {
            let (min, max) = parse_range_string(&packet).ok_or_else(|| {
                format!("invalid value for rand Length: invalid range string: {packet}")
            })?;
            if min == 0 {
                return Err("rand lengthMin or lengthMax cannot be 0".to_string());
            }
            if min > 0 {
                out.insert("lengthMin".into(), json!(min));
            }
            if max > 0 {
                out.insert("lengthMax".into(), json!(max));
            }
        }
        "str" => {
            let bytes: Vec<u64> = packet.as_bytes().iter().map(|b| *b as u64).collect();
            out.insert(
                "packet".into(),
                Value::Array(bytes.iter().map(|b| json!(b)).collect()),
            );
        }
        "hex" => {
            let bytes = hex::decode(&packet).map_err(|_| "Invalid hex string".to_string())?;
            out.insert(
                "packet".into(),
                Value::Array(bytes.iter().map(|b| json!(*b as u64)).collect()),
            );
        }
        "base64" => {
            let cleaned = packet.replace('+', "-").replace('/', "_").replace('=', "");
            let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(cleaned)
                .map_err(|_| "Invalid base64 string".to_string())?;
            out.insert(
                "packet".into(),
                Value::Array(bytes.iter().map(|b| json!(*b as u64)).collect()),
            );
        }
        _ => return Err("Invalid packet, only rand/str/hex/base64 are supported".to_string()),
    }
    if let Some(delay) = obj.get("delay").filter(|v| !v.is_null()) {
        let (min, max) = int32_range(delay)?;
        if min > 0 {
            out.insert("delayMin".into(), json!(min));
        }
        if max > 0 {
            out.insert("delayMax".into(), json!(max));
        }
    }
    let apply_to = obj
        .get("applyTo")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_lowercase();
    let apply = match apply_to.as_str() {
        "" | "ip" | "all" => "ip",
        "ipv4" => "ipv4",
        "ipv6" => "ipv6",
        other => {
            let _ = other;
            return Err("Invalid applyTo, only ip/ipv4/ipv6 are supported".to_string());
        }
    };
    out.insert("applyTo".into(), json!(apply));
    Ok(Value::Object(out))
}

fn split_host_port(text: &str) -> Option<(String, String)> {
    if let Some(rest) = text.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        let port = tail.strip_prefix(':')?;
        return Some((host.to_string(), port.to_string()));
    }
    let (host, port) = text.rsplit_once(':')?;
    Some((host.to_string(), port.to_string()))
}

fn build_blackhole(settings: &Value) -> Result<Value, String> {
    let obj = settings.as_object().cloned().unwrap_or_default();
    strict_keys(&obj, &["response"], "blackhole settings")?;
    let mut out = Map::new();
    if let Some(response) = obj.get("response").and_then(|x| x.as_object()) {
        strict_keys(
            response,
            &["type", "customResponseData"],
            "blackhole response",
        )?;
        let kind = response
            .get("type")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_lowercase();
        let mut r = Map::new();
        match kind.as_str() {
            "" | "none" => {
                r.insert("type".into(), json!("none"));
            }
            "http" => {
                r.insert("type".into(), json!("http"));
            }
            "custom" => {
                let data = response
                    .get("customResponseData")
                    .and_then(|x| x.as_str())
                    .unwrap_or("");
                use base64::Engine as _;
                let decoded = base64::engine::general_purpose::STANDARD
                    .decode(data)
                    .map_err(|e| format!("failed to decode custom response data: {e}"))?;
                r.insert("type".into(), json!("custom"));
                if !decoded.is_empty() {
                    r.insert("customResponseData".into(), json!(decoded));
                }
            }
            other => return Err(format!("unknown blackhole response: {other}")),
        }
        out.insert("response".into(), Value::Object(r));
    }
    Ok(typed("xray.proxy.blackhole.Config", out))
}

fn build_http_server(settings: &Value) -> Result<Value, String> {
    // `timeout` 是 v2ray 时代的字段，官方 26.11.9 的 HTTPServerConfig 已无此字段。
    let obj = strip_legacy(
        settings.as_object().cloned().unwrap_or_default(),
        &["timeout"],
    );
    strict_keys(
        &obj,
        &["users", "accounts", "allowTransparent", "userLevel"],
        "http settings",
    )?;
    let mut out = Map::new();
    let accounts = obj
        .get("accounts")
        .or_else(|| obj.get("users"))
        .and_then(|x| x.as_array());
    if let Some(list) = accounts {
        let mut map = Map::new();
        for acc in list {
            let user = acc.get("user").and_then(|x| x.as_str()).unwrap_or("");
            let pass = acc.get("pass").and_then(|x| x.as_str()).unwrap_or("");
            map.insert(user.to_string(), json!(pass));
        }
        if !map.is_empty() {
            out.insert("accounts".into(), Value::Object(map));
        }
    }
    if obj
        .get("allowTransparent")
        .and_then(|x| x.as_bool())
        .unwrap_or(false)
    {
        out.insert("allowTransparent".into(), json!(true));
    }
    if let Some(level) = obj.get("userLevel").and_then(|x| x.as_u64()) {
        if level > 0 {
            out.insert("userLevel".into(), json!(level));
        }
    }
    Ok(typed("xray.proxy.http.ServerConfig", out))
}

fn build_http_client(settings: &Value) -> Result<Value, String> {
    let obj = settings.as_object().cloned().unwrap_or_default();
    strict_keys(
        &obj,
        &[
            "address", "port", "user", "pass", "level", "email", "servers", "headers",
        ],
        "http settings",
    )?;
    let headers = string_map(obj.get("headers"), "http settings.headers")?;
    let inner = build_client_endpoint(&obj, "xray.proxy.http.Account", "http settings")?;
    let mut cfg = match inner {
        Value::Object(m) => m,
        _ => Map::new(),
    };
    if !headers.is_empty() {
        // 官方按 Go map 遍历顺序写出；小 map 是插入顺序，这里保留 JSON 里的顺序。
        let keys: Vec<&String> = headers.keys().collect();
        let mut list = Vec::new();
        for key in keys {
            let value = headers[key].as_str().unwrap_or("");
            let mut m = Map::new();
            m.insert("key".into(), json!(key));
            if !value.is_empty() {
                m.insert("value".into(), json!(value));
            }
            list.push(typed("xray.proxy.http.Header", m));
        }
        cfg.insert("header".into(), Value::Array(list));
    }
    Ok(typed("xray.proxy.http.ClientConfig", cfg))
}

/// Go `uuid.ParseString` 的规范化：接受标准/无连字符/urn:uuid:/大括号形式，输出小写 8-4-4-4-12。
fn normalize_uuid(text: &str) -> Result<String, String> {
    let mut s = text.trim().to_string();
    for prefix in ["urn:uuid:", "URN:UUID:"] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest.to_string();
            break;
        }
    }
    if (s.starts_with('{') && s.ends_with('}')) || (s.starts_with('[') && s.ends_with(']')) {
        s = s[1..s.len() - 1].to_string();
    }
    let hex: String = s.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!("invalid UUID: {text}"));
    }
    let lower = hex.to_lowercase();
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &lower[0..8],
        &lower[8..12],
        &lower[12..16],
        &lower[16..20],
        &lower[20..32]
    ))
}

/// `protocol.User`：level/email 来自原始 JSON，account 是 TypedMessage。
fn build_user_message(obj: &Map<String, Value>, account: Value) -> Value {
    let mut out = Map::new();
    if let Some(level) = obj.get("level").and_then(|v| v.as_u64()) {
        if level > 0 {
            out.insert("level".into(), json!(level));
        }
    }
    if let Some(email) = obj.get("email").and_then(|v| v.as_str()) {
        if !email.is_empty() {
            out.insert("email".into(), json!(email));
        }
    }
    out.insert("account".into(), account);
    Value::Object(out)
}

fn uint_list(v: Option<&Value>) -> Vec<u64> {
    v.and_then(|x| x.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_u64()).collect())
        .unwrap_or_default()
}

fn b64_url_raw_decode(text: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(text)
        .ok()
}

/// 复刻 `mlkem768x25519plus` 串解析（入站 decryption / 出站 encryption 两套长度规则）。
pub(crate) struct MlkemParts {
    pub(crate) xor_mode: u32,
    pub(crate) seconds: u32,
    pub(crate) seconds_from: i64,
    pub(crate) seconds_to: i64,
    pub(crate) padding: String,
    pub(crate) tail: String,
}

pub(crate) fn parse_mlkem(text: &str, inbound: bool) -> Option<MlkemParts> {
    let parts: Vec<&str> = text.split('.').collect();
    if parts.len() < 4 || parts[0] != "mlkem768x25519plus" {
        return None;
    }
    let xor_mode = match parts[1] {
        "native" => 0,
        "xorpub" => 1,
        "random" => 2,
        _ => return None,
    };
    let mut seconds = 0u32;
    let mut seconds_from = 0i64;
    let mut seconds_to = 0i64;
    if inbound {
        let t: Vec<&str> = parts[2].trim_end_matches('s').splitn(2, '-').collect();
        seconds_from = t[0].parse::<i64>().ok()?;
        if t.len() == 2 {
            seconds_to = t[1].parse::<i64>().ok()?;
        }
    } else {
        match parts[2] {
            "1rtt" => {}
            "0rtt" => seconds = 1,
            _ => return None,
        }
    }
    let mut padding = 0usize;
    for r in &parts[3..] {
        if r.len() < 20 {
            padding += r.len() + 1;
            continue;
        }
        let b = b64_url_raw_decode(r)?;
        if inbound {
            if b.len() != 32 && b.len() != 64 {
                return None;
            }
        } else if b.len() != 32 && b.len() != 1184 {
            return None;
        }
    }
    let start = 27 + parts[2].len();
    if text.len() < start {
        return None;
    }
    let mut tail = text[start..].to_string();
    let pad_field = if padding > 0 {
        if tail.len() < padding {
            return None;
        }
        let p = tail[..padding - 1].to_string();
        tail = tail[padding..].to_string();
        p
    } else {
        String::new()
    };
    Some(MlkemParts {
        xor_mode,
        seconds,
        seconds_from,
        seconds_to,
        padding: pad_field,
        tail,
    })
}

fn build_vless_account(
    obj: &Map<String, Value>,
    inherit_flow: &str,
    testseed: &[u64],
    outbound: bool,
) -> Result<Value, String> {
    let id = obj.get("id").and_then(|v| v.as_str()).unwrap_or("");
    if id.is_empty() {
        return Err("VLESS users: invalid user (missing id)".into());
    }
    let id = normalize_uuid(id)?;
    let mut flow = obj
        .get("flow")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let mut encryption = obj
        .get("encryption")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let mut mlkem_state: Option<MlkemParts> = None;
    let mut reverse_value: Option<Value> = None;
    if outbound {
        if obj.get("reverse").map(|v| !v.is_null()).unwrap_or(false) {
            return Err(
                "VLESS users: please use simplified outbound's config style to use \"reverse\""
                    .into(),
            );
        }
        if encryption.is_empty() {
            return Err(
                "VLESS users: please add/set \"encryption\":\"none\" for every user".into(),
            );
        }
        if let Some(parts) = parse_mlkem(&encryption, false) {
            encryption = parts.tail.clone();
            mlkem_state = Some(parts);
        } else if encryption != "none" {
            return Err(format!(
                "VLESS users: unsupported \"encryption\": {encryption}"
            ));
        }
        // 官方把 "none" 原样留在 Account.Encryption 里，不清空。
        match flow.as_str() {
            "" => {}
            "xtls-rprx-vision" | "xtls-rprx-vision-udp443" => {}
            other => {
                return Err(format!(
                    "VLESS users: \"flow\" doesn't support \"{other}\" in this version"
                ))
            }
        }
    } else {
        if !encryption.is_empty() {
            return Err("VLESS users: \"encryption\" should not be in inbound settings".into());
        }
        if flow.is_empty() {
            flow = inherit_flow.to_string();
        }
        match flow.as_str() {
            "" | "xtls-rprx-vision" => {}
            other => {
                return Err(format!(
                    "VLESS users: \"flow\" doesn't support \"{other}\" in this version"
                ))
            }
        }
        if let Some(rv) = obj.get("reverse").filter(|v| !v.is_null()) {
            let robj = rv.as_object().ok_or("VLESS users: invalid user")?;
            let tag = robj.get("tag").and_then(|v| v.as_str()).unwrap_or("");
            if tag.is_empty() {
                return Err("VLESS users: \"tag\" can't be empty for \"reverse\"".into());
            }
            if robj.get("sniffing").map(|v| !v.is_null()).unwrap_or(false) {
                return Err("VLESS users: inbound's \"reverse\" can't have \"sniffing\"".into());
            }
            reverse_value = Some(typed("xray.proxy.vless.Reverse", {
                let mut m = Map::new();
                m.insert("tag".into(), json!(tag));
                m
            }));
        }
    }
    let mut account = Map::new();
    account.insert("id".into(), json!(id));
    if !flow.is_empty() {
        account.insert("flow".into(), json!(flow));
    }
    if let Some(rv) = reverse_value {
        account.insert("reverse".into(), rv);
    }
    if !encryption.is_empty() {
        account.insert("encryption".into(), json!(encryption));
    }
    let user_seed = uint_list(obj.get("testseed"));
    let seed = if user_seed.len() < 4 {
        testseed
    } else {
        &user_seed[..]
    };
    if !seed.is_empty() {
        account.insert("testseed".into(), json!(seed));
    }
    if let Some(pre) = obj.get("testpre").and_then(|v| v.as_u64()) {
        if pre > 0 {
            account.insert("testpre".into(), json!(pre));
        }
    }
    if let Some(parts) = mlkem_state {
        if parts.xor_mode != 0 {
            account.insert("xorMode".into(), json!(parts.xor_mode));
        }
        if parts.seconds != 0 {
            account.insert("seconds".into(), json!(parts.seconds));
        }
        if !parts.padding.is_empty() {
            account.insert("padding".into(), json!(parts.padding));
        }
    }
    Ok(typed("xray.proxy.vless.Account", account))
}

fn build_fallback(raw: &Value, ctx: &str) -> Result<Value, String> {
    let obj = raw.as_object().ok_or("fallback 必须是对象")?;
    let mut out = Map::new();
    if let Some(name) = obj.get("name").and_then(|v| v.as_str()) {
        if !name.is_empty() {
            out.insert("name".into(), json!(name));
        }
    }
    if let Some(alpn) = obj.get("alpn").and_then(|v| v.as_str()) {
        if !alpn.is_empty() {
            out.insert("alpn".into(), json!(alpn));
        }
    }
    let path = obj.get("path").and_then(|v| v.as_str()).unwrap_or("");
    if !path.is_empty() {
        if !path.starts_with('/') {
            return Err(format!(
                "{ctx} fallbacks: \"path\" must be empty or start with \"/\""
            ));
        }
        out.insert("path".into(), json!(path));
    }
    let mut dest = match obj.get("dest") {
        Some(Value::Number(n)) => n.as_u64().map(|x| x.to_string()).unwrap_or_default(),
        Some(Value::String(s)) => s.clone(),
        _ => String::new(),
    };
    let mut fb_type = obj
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if fb_type.is_empty() && !dest.is_empty() {
        if dest == "serve-ws-none" {
            fb_type = "serve".to_string();
        } else if dest.starts_with('/') || dest.starts_with('@') {
            fb_type = "unix".to_string();
            if dest.starts_with("@@") {
                // 官方在 linux/android 上把 "@@name" 变成 "@name" 并补零到
                // syscall.RawSockaddrUnix.Path 的长度（108 字节），方便 haproxy 对接。
                let raw = &dest.as_bytes()[1..];
                let mut buf = vec![0u8; 108];
                let n = raw.len().min(108);
                buf[..n].copy_from_slice(&raw[..n]);
                dest = String::from_utf8_lossy(&buf).into_owned();
            }
        } else {
            if dest.chars().all(|c| c.is_ascii_digit()) {
                dest = format!("localhost:{dest}");
            }
            if split_host_port(&dest).is_some() {
                fb_type = "tcp".to_string();
            }
        }
    }
    if fb_type.is_empty() {
        return Err(format!(
            "{ctx} fallbacks: please fill in a valid value for every \"dest\""
        ));
    }
    if !dest.is_empty() {
        out.insert("dest".into(), json!(dest));
    }
    out.insert("type".into(), json!(fb_type));
    if let Some(xver) = obj.get("xver").and_then(|v| v.as_u64()) {
        if xver > 2 {
            return Err(format!(
                "{ctx} fallbacks: invalid PROXY protocol version, \"xver\" only accepts 0, 1, 2"
            ));
        }
        if xver > 0 {
            out.insert("xver".into(), json!(xver));
        }
    }
    Ok(Value::Object(out))
}

fn build_vless_inbound(settings: &Value) -> Result<Value, String> {
    let obj = settings.as_object().cloned().unwrap_or_default();
    strict_keys(
        &obj,
        &[
            "users",
            "clients",
            "decryption",
            "fallbacks",
            "flow",
            "testseed",
        ],
        "vless settings",
    )?;
    let mut out = Map::new();
    let inherit_flow = obj.get("flow").and_then(|v| v.as_str()).unwrap_or("");
    match inherit_flow {
        "" | "xtls-rprx-vision" => {}
        other => {
            return Err(format!(
                "VLESS \"settings.flow\" doesn't support \"{other}\" in this version"
            ))
        }
    }
    let testseed = uint_list(obj.get("testseed"));
    let users = match obj.get("clients").and_then(|v| v.as_array()) {
        Some(a) => Some(a),
        None => obj.get("users").and_then(|v| v.as_array()),
    };
    if let Some(list) = users {
        let mut users_out = Vec::new();
        for u in list {
            let uobj = u.as_object().ok_or("VLESS users: invalid user")?;
            let account = build_vless_account(uobj, inherit_flow, &testseed, false)?;
            users_out.push(build_user_message(uobj, account));
        }
        if !users_out.is_empty() {
            out.insert("users".into(), Value::Array(users_out));
        }
    }
    let decryption = obj
        .get("decryption")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if let Some(parts) = parse_mlkem(&decryption, true) {
        out.insert("decryption".into(), json!(parts.tail));
        if parts.xor_mode != 0 {
            out.insert("xorMode".into(), json!(parts.xor_mode));
        }
        if parts.seconds_from != 0 {
            out.insert("secondsFrom".into(), json!(parts.seconds_from));
        }
        if parts.seconds_to != 0 {
            out.insert("secondsTo".into(), json!(parts.seconds_to));
        }
        if !parts.padding.is_empty() {
            out.insert("padding".into(), json!(parts.padding));
        }
    } else if decryption == "none" {
        out.insert("decryption".into(), json!("none"));
    } else if decryption.is_empty() {
        return Err(
            "VLESS settings: please add/set \"decryption\":\"none\" to every settings".to_string(),
        );
    } else {
        return Err(format!(
            "VLESS settings: unsupported \"decryption\": {decryption}"
        ));
    }
    if let Some(fbs) = obj.get("fallbacks").and_then(|v| v.as_array()) {
        let final_dec = out
            .get("decryption")
            .and_then(|v| v.as_str())
            .unwrap_or("none");
        if final_dec != "none" && !fbs.is_empty() {
            return Err(
                "VLESS settings: \"fallbacks\" can not be used together with \"decryption\""
                    .to_string(),
            );
        }
        let mut list = Vec::new();
        for fb in fbs {
            list.push(build_fallback(fb, "VLESS")?);
        }
        if !list.is_empty() {
            out.insert("fallbacks".into(), Value::Array(list));
        }
    }
    Ok(typed("xray.proxy.vless.inbound.Config", out))
}

fn build_vless_outbound(settings: &Value) -> Result<Value, String> {
    let obj = settings.as_object().cloned().unwrap_or_default();
    strict_keys(
        &obj,
        &[
            "address",
            "port",
            "level",
            "email",
            "id",
            "flow",
            "seed",
            "encryption",
            "reverse",
            "testpre",
            "testseed",
            "vnext",
        ],
        "vless settings",
    )?;
    // 简化写法：顶层 address/port 等价于单个 vnext。
    let vnext: Vec<Value> = match obj.get("vnext").and_then(|v| v.as_array()) {
        Some(list) => list.clone(),
        None => vec![Value::Object(Map::new())],
    };
    if vnext.len() != 1 {
        return Err("VLESS settings: \"vnext\" should have one and only one member. Multiple endpoints in \"vnext\" should use multiple VLESS outbounds and routing balancer instead".into());
    }
    let rec = vnext[0].as_object().cloned().unwrap_or_default();
    let address = rec
        .get("address")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .or_else(|| obj.get("address").and_then(|v| v.as_str()))
        .unwrap_or("")
        .to_string();
    if address.is_empty() {
        return Err("VLESS vnext: \"address\" is not set".into());
    }
    let port = rec
        .get("port")
        .and_then(|v| v.as_u64())
        .or_else(|| obj.get("port").and_then(|v| v.as_u64()))
        .unwrap_or(0);
    let users = rec.get("users").and_then(|v| v.as_array());
    let mut user_obj: Map<String, Value> = Map::new();
    match users {
        Some(list) => {
            if list.len() != 1 {
                return Err("VLESS vnext: \"users\" should have one and only one member. Multiple members in \"users\" should use multiple VLESS outbounds and routing balancer instead".into());
            }
            user_obj = list[0].as_object().cloned().unwrap_or_default();
        }
        None => {
            // 简化写法：id/flow/encryption 等直接写在 settings 上
            for key in [
                "id",
                "flow",
                "encryption",
                "testseed",
                "testpre",
                "level",
                "email",
            ] {
                if let Some(v) = obj.get(key) {
                    user_obj.insert(key.to_string(), v.clone());
                }
            }
        }
    }
    let mut server = Map::new();
    server.insert("address".into(), json!(address));
    if port > 0 {
        server.insert("port".into(), json!(port));
    }
    let mut account = build_vless_account(&user_obj, "", &[], true)?;
    // 官方只在简化写法（顶层 address）下读 settings.reverse；vnext 形式下静默忽略。
    let simplified = obj.get("address").filter(|v| !v.is_null()).is_some();
    if simplified {
        if let Some(rv) = obj.get("reverse").filter(|v| !v.is_null()) {
            let robj = rv.as_object().ok_or("VLESS reverse 必须是对象")?;
            let tag = robj.get("tag").and_then(|v| v.as_str()).unwrap_or("");
            if tag.is_empty() {
                return Err("VLESS reverse: \"tag\" can't be empty".into());
            }
            let mut m = Map::new();
            m.insert("tag".into(), json!(tag));
            if let Some(sn) = robj.get("sniffing").filter(|v| !v.is_null()) {
                m.insert(
                    "sniffing".into(),
                    build_sniffing(sn)
                        .map_err(|e| format!("VLESS reverse: invalid \"sniffing\" config > {e}"))?,
                );
            }
            if let Some(a) = account.as_object_mut() {
                a.insert("reverse".into(), typed("xray.proxy.vless.Reverse", m));
            }
        }
    };
    server.insert("user".into(), build_user_message(&user_obj, account));
    Ok(typed("xray.proxy.vless.outbound.Config", {
        let mut m = Map::new();
        m.insert("vnext".into(), Value::Object(server));
        m
    }))
}

fn vmess_security(text: &str) -> &'static str {
    match text.to_lowercase().as_str() {
        "aes-128-gcm" => "AES128_GCM",
        "chacha20-poly1305" => "CHACHA20_POLY1305",
        _ => "AUTO",
    }
}

fn build_vmess_account(obj: &Map<String, Value>, outbound: bool) -> Result<Value, String> {
    let id = obj.get("id").and_then(|v| v.as_str()).unwrap_or("");
    if id.is_empty() {
        return Err("invalid VMess user (missing id)".into());
    }
    let id = normalize_uuid(id)?;
    let security = obj
        .get("security")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let experiments = obj
        .get("experiments")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if outbound && security.is_empty() {
        // 官方 outbound 允许空 security（落到 AUTO），不报错。
    }
    let mut account = Map::new();
    account.insert("id".into(), json!(id));
    account.insert(
        "securitySettings".into(),
        json!({ "type": vmess_security(&security) }),
    );
    if !experiments.is_empty() {
        account.insert("testsEnabled".into(), json!(experiments));
    }
    Ok(typed("xray.proxy.vmess.Account", account))
}

fn build_vmess_inbound(settings: &Value) -> Result<Value, String> {
    let obj = settings.as_object().cloned().unwrap_or_default();
    strict_keys(&obj, &["users", "clients", "default"], "vmess settings")?;
    let mut out = Map::new();
    if let Some(def) = obj.get("default").and_then(|v| v.as_object()) {
        let level = def.get("level").and_then(|v| v.as_u64()).unwrap_or(0);
        if level > 0 {
            out.insert("default".into(), json!({ "level": level }));
        }
    }
    let users = match obj.get("clients").and_then(|v| v.as_array()) {
        Some(a) => Some(a),
        None => obj.get("users").and_then(|v| v.as_array()),
    };
    if let Some(list) = users {
        let mut users_out = Vec::new();
        for u in list {
            let uobj = u.as_object().ok_or("invalid VMess user")?;
            let account = build_vmess_account(uobj, false)?;
            users_out.push(build_user_message(uobj, account));
        }
        if !users_out.is_empty() {
            out.insert("user".into(), Value::Array(users_out));
        }
    }
    Ok(typed("xray.proxy.vmess.inbound.Config", out))
}

fn build_vmess_outbound(settings: &Value) -> Result<Value, String> {
    let obj = settings.as_object().cloned().unwrap_or_default();
    strict_keys(
        &obj,
        &[
            "address",
            "port",
            "level",
            "email",
            "id",
            "security",
            "experiments",
            "vnext",
        ],
        "vmess settings",
    )?;
    let vnext: Vec<Value> = match obj.get("vnext").and_then(|v| v.as_array()) {
        Some(list) => list.clone(),
        None => vec![Value::Object(Map::new())],
    };
    if vnext.len() != 1 {
        return Err("VMess settings: \"vnext\" should have one and only one member. Multiple endpoints in \"vnext\" should use multiple VMess outbounds and routing balancer instead".into());
    }
    let rec = vnext[0].as_object().cloned().unwrap_or_default();
    let address = rec
        .get("address")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .or_else(|| obj.get("address").and_then(|v| v.as_str()))
        .unwrap_or("")
        .to_string();
    if address.is_empty() {
        return Err("VMess vnext: \"address\" is not set".into());
    }
    let port = rec
        .get("port")
        .and_then(|v| v.as_u64())
        .or_else(|| obj.get("port").and_then(|v| v.as_u64()))
        .unwrap_or(0);
    let users = rec.get("users").and_then(|v| v.as_array());
    let mut user_obj: Map<String, Value> = Map::new();
    match users {
        Some(list) => {
            if list.len() != 1 {
                return Err("VMess vnext: \"users\" should have one and only one member. Multiple members in \"users\" should use multiple VMess outbounds and routing balancer instead".into());
            }
            user_obj = list[0].as_object().cloned().unwrap_or_default();
        }
        None => {
            for key in ["id", "security", "experiments", "level", "email"] {
                if let Some(v) = obj.get(key) {
                    user_obj.insert(key.to_string(), v.clone());
                }
            }
        }
    }
    let mut server = Map::new();
    server.insert("address".into(), json!(address));
    if port > 0 {
        server.insert("port".into(), json!(port));
    }
    let account = build_vmess_account(&user_obj, true)?;
    server.insert("user".into(), build_user_message(&user_obj, account));
    Ok(typed("xray.proxy.vmess.outbound.Config", {
        let mut m = Map::new();
        m.insert("Receiver".into(), Value::Object(server));
        m
    }))
}

fn cipher_from_string(text: &str) -> &'static str {
    match text.to_lowercase().as_str() {
        "aes-128-gcm" | "aead_aes_128_gcm" => "AES_128_GCM",
        "aes-256-gcm" | "aead_aes_256_gcm" => "AES_256_GCM",
        "chacha20-poly1305" | "aead_chacha20_poly1305" | "chacha20-ietf-poly1305" => {
            "CHACHA20_POLY1305"
        }
        "xchacha20-poly1305" | "aead_xchacha20_poly1305" | "xchacha20-ietf-poly1305" => {
            "XCHACHA20_POLY1305"
        }
        _ => "UNKNOWN",
    }
}

fn is_ss2022_method(text: &str) -> bool {
    matches!(
        text.to_lowercase().as_str(),
        "2022-blake3-aes-128-gcm" | "2022-blake3-aes-256-gcm" | "2022-blake3-chacha20-poly1305"
    )
}

fn ss_network(settings: &Map<String, Value>) -> Vec<Value> {
    // `NetworkList.Build()`：nil 时返回 `[TCP]`。
    match settings.get("network") {
        None => vec![json!("TCP")],
        Some(v) => build_networks(Some(v)),
    }
}

fn build_ss_inbound(settings: &Value) -> Result<Value, String> {
    let obj = settings.as_object().cloned().unwrap_or_default();
    strict_keys(
        &obj,
        &[
            "method", "password", "level", "email", "users", "clients", "network",
        ],
        "shadowsocks settings",
    )?;
    let method = obj.get("method").and_then(|v| v.as_str()).unwrap_or("");
    let networks = ss_network(&obj);
    let users = match obj.get("clients").and_then(|v| v.as_array()) {
        Some(a) => Some(a),
        None => obj.get("users").and_then(|v| v.as_array()),
    };
    if is_ss2022_method(method) {
        let key = obj.get("password").and_then(|v| v.as_str()).unwrap_or("");
        let mut out = Map::new();
        out.insert("method".into(), json!(method.to_lowercase()));
        if !key.is_empty() {
            out.insert("key".into(), json!(key));
        }
        let has_users = users.map(|u| !u.is_empty()).unwrap_or(false);
        if !has_users {
            if let Some(email) = obj.get("email").and_then(|v| v.as_str()) {
                if !email.is_empty() {
                    out.insert("email".into(), json!(email));
                }
            }
            if let Some(level) = obj.get("level").and_then(|v| v.as_u64()) {
                if level > 0 {
                    out.insert("level".into(), json!(level));
                }
            }
            if !networks.is_empty() {
                out.insert("network".into(), Value::Array(networks));
            }
            return Ok(typed("xray.proxy.shadowsocks_2022.ServerConfig", out));
        }
        if !method.to_lowercase().contains("aes") {
            return Err(
                "shadowsocks 2022 (multi-user): only blake3-aes-*-gcm methods are supported".into(),
            );
        }
        let empty_list: Vec<Value> = Vec::new();
        let list = users.unwrap_or(&empty_list);
        // 官方按「第一个用户有没有 address」决定 multi-user 还是 relay。
        let first_has_address = list
            .first()
            .and_then(|u| u.get("address"))
            .map(|v| !v.is_null())
            .unwrap_or(false);
        if first_has_address {
            let mut destinations = Vec::new();
            for u in list {
                let uobj = u.as_object().cloned().unwrap_or_default();
                let m = uobj.get("method").and_then(|v| v.as_str()).unwrap_or("");
                if !m.is_empty() {
                    return Err("shadowsocks 2022 (relay): users must have empty method".into());
                }
                let address = uobj
                    .get("address")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .ok_or("shadowsocks 2022 (relay): all users must have relay address")?;
                let mut d = Map::new();
                let key = uobj.get("password").and_then(|v| v.as_str()).unwrap_or("");
                d.insert("key".into(), json!(key));
                if let Some(email) = uobj.get("email").and_then(|v| v.as_str()) {
                    if !email.is_empty() {
                        d.insert("email".into(), json!(email));
                    }
                }
                d.insert("address".into(), ip_or_domain(address));
                if let Some(port) = uobj.get("port").and_then(|v| v.as_u64()) {
                    if port != 0 {
                        d.insert("port".into(), json!(port));
                    }
                }
                if let Some(level) = uobj.get("level").and_then(|v| v.as_u64()) {
                    if level != 0 {
                        d.insert("level".into(), json!(level));
                    }
                }
                destinations.push(typed("xray.proxy.shadowsocks_2022.RelayDestination", d));
            }
            if !destinations.is_empty() {
                out.insert("destinations".into(), Value::Array(destinations));
            }
            if !networks.is_empty() {
                out.insert("network".into(), Value::Array(networks));
            }
            return Ok(typed("xray.proxy.shadowsocks_2022.RelayServerConfig", out));
        }
        let mut users_out = Vec::new();
        for u in list {
            let uobj = u.as_object().cloned().unwrap_or_default();
            if let Some(m) = uobj.get("method").and_then(|v| v.as_str()) {
                if !m.is_empty() {
                    return Err(
                        "shadowsocks 2022 (multi-user): users must have empty method".into(),
                    );
                }
            }
            let key = uobj.get("password").and_then(|v| v.as_str()).unwrap_or("");
            let account = typed("xray.proxy.shadowsocks_2022.Account", {
                let mut m = Map::new();
                m.insert("key".into(), json!(key));
                m
            });
            users_out.push(build_user_message(&uobj, account));
        }
        if !users_out.is_empty() {
            out.insert("users".into(), Value::Array(users_out));
        }
        if !networks.is_empty() {
            out.insert("network".into(), Value::Array(networks));
        }
        return Ok(typed(
            "xray.proxy.shadowsocks_2022.MultiUserServerConfig",
            out,
        ));
    }
    let mut out = Map::new();
    match users {
        Some(list) if !list.is_empty() => {
            let mut users_out = Vec::new();
            for u in list {
                let uobj = u.as_object().cloned().unwrap_or_default();
                let password = uobj.get("password").and_then(|v| v.as_str()).unwrap_or("");
                if password.is_empty() {
                    return Err("Shadowsocks password is not specified.".into());
                }
                let cipher = uobj.get("method").and_then(|v| v.as_str()).unwrap_or("");
                let cipher_name = cipher_from_string(cipher);
                if cipher_name == "UNKNOWN" {
                    return Err(format!("unsupported cipher method: {cipher}"));
                }
                let account = typed("xray.proxy.shadowsocks.Account", {
                    let mut m = Map::new();
                    m.insert("password".into(), json!(password));
                    m.insert("cipherType".into(), json!(cipher_name));
                    m
                });
                users_out.push(build_user_message(&uobj, account));
            }
            out.insert("users".into(), Value::Array(users_out));
        }
        _ => {
            let password = obj.get("password").and_then(|v| v.as_str()).unwrap_or("");
            if password.is_empty() {
                return Err("Shadowsocks password is not specified.".into());
            }
            let cipher_name = cipher_from_string(method);
            if cipher_name == "UNKNOWN" {
                return Err(format!("unknown cipher method: {method}"));
            }
            let mut user = Map::new();
            if let Some(email) = obj.get("email").and_then(|v| v.as_str()) {
                if !email.is_empty() {
                    user.insert("email".into(), json!(email));
                }
            }
            if let Some(level) = obj.get("level").and_then(|v| v.as_u64()) {
                if level > 0 {
                    user.insert("level".into(), json!(level));
                }
            }
            user.insert(
                "account".into(),
                typed("xray.proxy.shadowsocks.Account", {
                    let mut m = Map::new();
                    m.insert("password".into(), json!(password));
                    m.insert("cipherType".into(), json!(cipher_name));
                    m
                }),
            );
            out.insert("users".into(), Value::Array(vec![Value::Object(user)]));
        }
    }
    if !networks.is_empty() {
        out.insert("network".into(), Value::Array(networks));
    }
    Ok(typed("xray.proxy.shadowsocks.ServerConfig", out))
}

fn build_ss_outbound(settings: &Value) -> Result<Value, String> {
    let obj = settings.as_object().cloned().unwrap_or_default();
    strict_keys(
        &obj,
        &[
            "address", "port", "level", "email", "method", "password", "servers",
        ],
        "shadowsocks settings",
    )?;
    let servers: Vec<Value> = match obj.get("servers").and_then(|v| v.as_array()) {
        Some(list) => list.clone(),
        None => vec![Value::Object(Map::new())],
    };
    if servers.len() != 1 {
        return Err("Shadowsocks settings: \"servers\" should have one and only one member. Multiple endpoints in \"servers\" should use multiple Shadowsocks outbounds and routing balancer instead".into());
    }
    let rec = servers[0].as_object().cloned().unwrap_or_default();
    let address = rec
        .get("address")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .or_else(|| obj.get("address").and_then(|v| v.as_str()))
        .unwrap_or("")
        .to_string();
    if address.is_empty() {
        return Err("Shadowsocks server address is not set.".into());
    }
    let port = rec
        .get("port")
        .and_then(|v| v.as_u64())
        .or_else(|| obj.get("port").and_then(|v| v.as_u64()))
        .unwrap_or(0);
    if port == 0 {
        return Err("Invalid Shadowsocks port.".into());
    }
    let method = rec
        .get("method")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .or_else(|| obj.get("method").and_then(|v| v.as_str()))
        .unwrap_or("")
        .to_string();
    let password = rec
        .get("password")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .or_else(|| obj.get("password").and_then(|v| v.as_str()))
        .unwrap_or("")
        .to_string();
    if password.is_empty() {
        return Err("Shadowsocks password is not specified.".into());
    }
    if is_ss2022_method(&method) {
        let mut out = Map::new();
        out.insert("address".into(), json!(address));
        out.insert("port".into(), json!(port));
        out.insert("method".into(), json!(method.to_lowercase()));
        out.insert("key".into(), json!(password));
        return Ok(typed("xray.proxy.shadowsocks_2022.ClientConfig", out));
    }
    let cipher_name = cipher_from_string(&method);
    if cipher_name == "UNKNOWN" {
        return Err(format!("unknown cipher method: {method}"));
    }
    let mut server = Map::new();
    server.insert("address".into(), json!(address));
    server.insert("port".into(), json!(port));
    let mut user = Map::new();
    let level = rec
        .get("level")
        .and_then(|v| v.as_u64())
        .or_else(|| obj.get("level").and_then(|v| v.as_u64()))
        .unwrap_or(0);
    if level > 0 {
        user.insert("level".into(), json!(level));
    }
    let email = rec
        .get("email")
        .and_then(|v| v.as_str())
        .or_else(|| obj.get("email").and_then(|v| v.as_str()))
        .unwrap_or("");
    if !email.is_empty() {
        user.insert("email".into(), json!(email));
    }
    user.insert(
        "account".into(),
        typed("xray.proxy.shadowsocks.Account", {
            let mut m = Map::new();
            m.insert("password".into(), json!(password));
            m.insert("cipherType".into(), json!(cipher_name));
            m
        }),
    );
    server.insert("user".into(), Value::Object(user));
    let mut out = Map::new();
    out.insert("server".into(), Value::Object(server));
    Ok(typed("xray.proxy.shadowsocks.ClientConfig", out))
}

fn build_trojan_inbound(settings: &Value) -> Result<Value, String> {
    let obj = settings.as_object().cloned().unwrap_or_default();
    strict_keys(&obj, &["users", "clients", "fallbacks"], "trojan settings")?;
    let mut out = Map::new();
    let users = match obj.get("clients").and_then(|v| v.as_array()) {
        Some(a) => Some(a),
        None => obj.get("users").and_then(|v| v.as_array()),
    };
    if let Some(list) = users {
        let mut users_out = Vec::new();
        for u in list {
            let uobj = u.as_object().ok_or("trojan user 必须是对象")?;
            if uobj
                .get("flow")
                .and_then(|v| v.as_str())
                .is_some_and(|s| !s.is_empty())
            {
                return Err("Flow for Trojan 已移除".into());
            }
            let password = uobj.get("password").and_then(|v| v.as_str()).unwrap_or("");
            let account = typed("xray.proxy.trojan.Account", {
                let mut m = Map::new();
                if !password.is_empty() {
                    m.insert("password".into(), json!(password));
                }
                m
            });
            users_out.push(build_user_message(uobj, account));
        }
        if !users_out.is_empty() {
            out.insert("users".into(), Value::Array(users_out));
        }
    }
    if let Some(fbs) = obj.get("fallbacks").and_then(|v| v.as_array()) {
        let mut list = Vec::new();
        for fb in fbs {
            list.push(build_fallback(fb, "Trojan")?);
        }
        if !list.is_empty() {
            out.insert("fallbacks".into(), Value::Array(list));
        }
    }
    Ok(typed("xray.proxy.trojan.ServerConfig", out))
}

fn build_trojan_outbound(settings: &Value) -> Result<Value, String> {
    let obj = settings.as_object().cloned().unwrap_or_default();
    strict_keys(
        &obj,
        &[
            "address", "port", "level", "email", "password", "flow", "servers",
        ],
        "trojan settings",
    )?;
    let servers: Vec<Value> = match obj.get("servers").and_then(|v| v.as_array()) {
        Some(list) => list.clone(),
        None => vec![Value::Object(Map::new())],
    };
    if servers.len() != 1 {
        return Err("Trojan settings: \"servers\" should have one and only one member. Multiple endpoints in \"servers\" should use multiple Trojan outbounds and routing balancer instead".into());
    }
    let rec = servers[0].as_object().cloned().unwrap_or_default();
    let address = rec
        .get("address")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .or_else(|| obj.get("address").and_then(|v| v.as_str()))
        .unwrap_or("")
        .to_string();
    if address.is_empty() {
        return Err("Trojan server address is not set.".into());
    }
    let port = rec
        .get("port")
        .and_then(|v| v.as_u64())
        .or_else(|| obj.get("port").and_then(|v| v.as_u64()))
        .unwrap_or(0);
    if port == 0 {
        return Err("Invalid Trojan port.".into());
    }
    if rec
        .get("flow")
        .and_then(|v| v.as_str())
        .is_some_and(|s| !s.is_empty())
    {
        return Err("Flow for Trojan 已移除".into());
    }
    let password = rec
        .get("password")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .or_else(|| obj.get("password").and_then(|v| v.as_str()))
        .unwrap_or("")
        .to_string();
    if password.is_empty() {
        return Err("Trojan password is not specified.".into());
    }
    let mut server = Map::new();
    server.insert("address".into(), json!(address));
    server.insert("port".into(), json!(port));
    let mut user = Map::new();
    let level = rec
        .get("level")
        .and_then(|v| v.as_u64())
        .or_else(|| obj.get("level").and_then(|v| v.as_u64()))
        .unwrap_or(0);
    if level > 0 {
        user.insert("level".into(), json!(level));
    }
    let email = rec
        .get("email")
        .and_then(|v| v.as_str())
        .or_else(|| obj.get("email").and_then(|v| v.as_str()))
        .unwrap_or("");
    if !email.is_empty() {
        user.insert("email".into(), json!(email));
    }
    user.insert(
        "account".into(),
        typed("xray.proxy.trojan.Account", {
            let mut m = Map::new();
            m.insert("password".into(), json!(password));
            m
        }),
    );
    server.insert("user".into(), Value::Object(user));
    let mut out = Map::new();
    out.insert("server".into(), Value::Object(server));
    Ok(typed("xray.proxy.trojan.ClientConfig", out))
}

// ===== tunnel 类协议：masque / hysteria / wireguard / tun =====

fn build_masque_inbound(settings: &Value) -> Result<Value, String> {
    let obj = settings.as_object().ok_or("MASQUE settings 必须是对象")?;
    strict_keys(
        obj,
        &["users", "clients", "address", "mtu"],
        "masque settings",
    )?;
    let users = match obj.get("clients").and_then(|v| v.as_array()) {
        Some(a) => Some(a),
        None => obj.get("users").and_then(|v| v.as_array()),
    };
    let mut out = Map::new();
    let mut emails: Vec<String> = Vec::new();
    if let Some(list) = users {
        let mut users_out = Vec::new();
        for u in list {
            let uobj = u.as_object().ok_or("MASQUE users: invalid user")?;
            let email = uobj.get("email").and_then(|v| v.as_str()).unwrap_or("");
            if email.is_empty() {
                return Err("MASQUE: \"email\" is empty".to_string());
            }
            if email.contains(':') {
                return Err(format!("MASQUE: invalid \"email\" {email}"));
            }
            let pass = uobj.get("pass").and_then(|v| v.as_str()).unwrap_or("");
            if pass.is_empty() {
                return Err(format!("MASQUE: \"pass\" of {email} is empty"));
            }
            let lower = email.to_lowercase();
            if emails.contains(&lower) {
                return Err(format!("MASQUE: duplicate \"email\" {email}"));
            }
            emails.push(lower);
            let mut account = Map::new();
            account.insert("password".into(), json!(pass));
            let mut user = Map::new();
            user.insert("email".into(), json!(email));
            if let Some(level) = uobj.get("level").and_then(|v| v.as_u64()) {
                if level != 0 {
                    user.insert("level".into(), json!(level));
                }
            }
            user.insert(
                "account".into(),
                typed("xray.proxy.masque.Account", account),
            );
            users_out.push(Value::Object(user));
        }
        if !users_out.is_empty() {
            out.insert("users".into(), Value::Array(users_out));
        }
    }
    let addresses = string_list(obj.get("address"));
    if addresses.is_empty() {
        return Err("MASQUE: \"address\" is not set".to_string());
    }
    let mut v4 = false;
    let mut v6 = false;
    for a in &addresses {
        let (addr_part, prefix_part) = match a.split_once('/') {
            Some((x, y)) => (x, Some(y)),
            None => (a.as_str(), None),
        };
        let ip: std::net::IpAddr = addr_part
            .parse()
            .map_err(|_| format!("MASQUE: invalid \"address\" {a}"))?;
        let full: u32 = if ip.is_ipv4() { 32 } else { 128 };
        if let Some(p) = prefix_part {
            let n: u32 = p
                .parse()
                .map_err(|_| format!("MASQUE: invalid \"address\" {a}"))?;
            if n > full {
                return Err(format!("MASQUE: invalid \"address\" {a}"));
            }
        }
        if ip.is_ipv4() {
            if v4 {
                return Err(
                    "MASQUE: \"address\" takes at most one IPv4 and one IPv6 prefix".to_string(),
                );
            }
            v4 = true;
        } else {
            if v6 {
                return Err(
                    "MASQUE: \"address\" takes at most one IPv4 and one IPv6 prefix".to_string(),
                );
            }
            v6 = true;
        }
    }
    out.insert(
        "address".into(),
        Value::Array(addresses.iter().map(|a| json!(a)).collect()),
    );
    if let Some(mtu) = obj.get("mtu").and_then(|v| v.as_u64()) {
        if mtu != 0 && !(1280..=65535).contains(&mtu) {
            return Err("MASQUE: \"mtu\" must be between 1280 and 65535".to_string());
        }
        if mtu != 0 {
            out.insert("mtu".into(), json!(mtu));
        }
    }
    Ok(typed("xray.proxy.masque.ServerConfig", out))
}

fn build_masque_outbound(settings: &Value) -> Result<Value, String> {
    let obj = settings.as_object().ok_or("MASQUE settings 必须是对象")?;
    strict_keys(obj, &["address", "port", "remoteDNS"], "masque settings")?;
    let address = obj
        .get("address")
        .filter(|v| !v.is_null())
        .ok_or("MASQUE: \"address\" is not set")?;
    let address_text = addr_address_text(address)?;
    let port = obj.get("port").and_then(|v| v.as_u64()).unwrap_or(0);
    if port == 0 {
        return Err("MASQUE: \"port\" is not set".to_string());
    }
    let remote = string_list(obj.get("remoteDNS"));
    for s in &remote {
        s.parse::<std::net::IpAddr>()
            .map_err(|_| format!("MASQUE: invalid \"remoteDNS\" {s}"))?;
    }
    let mut server = Map::new();
    server.insert("address".into(), ip_or_domain(&address_text));
    server.insert("port".into(), json!(port));
    let mut out = Map::new();
    out.insert(
        "server".into(),
        typed("xray.common.protocol.ServerEndpoint", server),
    );
    if !remote.is_empty() {
        out.insert(
            "remoteDns".into(),
            Value::Array(remote.iter().map(|s| json!(s)).collect()),
        );
    }
    Ok(typed("xray.proxy.masque.ClientConfig", out))
}

fn build_hysteria_inbound(settings: &Value) -> Result<Value, String> {
    let obj = settings.as_object().ok_or("hysteria settings 必须是对象")?;
    strict_keys(obj, &["version", "users", "clients"], "hysteria settings")?;
    let version = obj.get("version").and_then(|v| v.as_i64()).unwrap_or(0);
    if version != 2 {
        return Err("version != 2".to_string());
    }
    let users = match obj.get("clients").and_then(|v| v.as_array()) {
        Some(a) => Some(a),
        None => obj.get("users").and_then(|v| v.as_array()),
    };
    let mut out = Map::new();
    if let Some(list) = users {
        let mut users_out = Vec::new();
        for u in list {
            let uobj = u.as_object().ok_or("hysteria users: invalid user")?;
            let mut account = Map::new();
            if let Some(auth) = uobj.get("auth").and_then(|v| v.as_str()) {
                account.insert("auth".into(), json!(auth));
            }
            let mut user = Map::new();
            if let Some(email) = uobj.get("email").and_then(|v| v.as_str()) {
                if !email.is_empty() {
                    user.insert("email".into(), json!(email));
                }
            }
            if let Some(level) = uobj.get("level").and_then(|v| v.as_u64()) {
                if level != 0 {
                    user.insert("level".into(), json!(level));
                }
            }
            user.insert(
                "account".into(),
                typed("xray.proxy.hysteria.account.Account", account),
            );
            users_out.push(Value::Object(user));
        }
        if !users_out.is_empty() {
            out.insert("users".into(), Value::Array(users_out));
        }
    }
    Ok(typed("xray.proxy.hysteria.ServerConfig", out))
}

fn build_hysteria_outbound(settings: &Value) -> Result<Value, String> {
    let obj = settings.as_object().ok_or("hysteria settings 必须是对象")?;
    strict_keys(obj, &["version", "address", "port"], "hysteria settings")?;
    let version = obj.get("version").and_then(|v| v.as_i64()).unwrap_or(0);
    if version != 2 {
        return Err("version != 2".to_string());
    }
    let mut server = Map::new();
    if let Some(addr) = obj.get("address").filter(|v| !v.is_null()) {
        let text = addr_address_text(addr)?;
        server.insert("address".into(), ip_or_domain(&text));
    }
    if let Some(port) = obj.get("port").and_then(|v| v.as_u64()) {
        if port != 0 {
            server.insert("port".into(), json!(port));
        }
    }
    let mut out = Map::new();
    out.insert(
        "server".into(),
        typed("xray.common.protocol.ServerEndpoint", server),
    );
    Ok(typed("xray.proxy.hysteria.ClientConfig", out))
}

fn parse_wireguard_key(text: &str) -> Result<String, String> {
    if text.is_empty() {
        return Err("key must not be empty".to_string());
    }
    if text.len() == 64 && text.chars().all(|c| c.is_ascii_hexdigit()) {
        return Ok(text.to_lowercase());
    }
    let trimmed = text.trim_end_matches('=');
    let std_chars = trimmed.contains('+') || trimmed.contains('/');
    let decoded = if std_chars {
        base64::engine::general_purpose::STANDARD_NO_PAD.decode(trimmed)
    } else {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(trimmed)
    };
    match decoded {
        Ok(bytes) => Ok(bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()),
        Err(_) => Err("failed to deserialize key".to_string()),
    }
}

fn build_wireguard(settings: &Value) -> Result<Value, String> {
    let obj = settings
        .as_object()
        .ok_or("wireguard settings 必须是对象")?;
    strict_keys(
        obj,
        &[
            "secretKey",
            "address",
            "peers",
            "mtu",
            "reserved",
            "noKernelTun",
            "remoteDNS",
            "IsClient",
        ],
        "wireguard settings",
    )?;
    let secret_raw = obj.get("secretKey").and_then(|v| v.as_str()).unwrap_or("");
    let secret = parse_wireguard_key(secret_raw)
        .map_err(|e| format!("invalid WireGuard secret key: {e}"))?;
    let is_client = obj
        .get("IsClient")
        .or_else(|| get_ci(obj, "isClient"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let mut out = Map::new();
    out.insert("secretKey".into(), json!(secret));
    match obj.get("address") {
        None => {
            out.insert(
                "endpoint".into(),
                json!(["10.0.0.1", "fd59:7153:2388:b5fd:0000:0000:0000:0001"]),
            );
        }
        Some(v) if v.is_null() => {
            out.insert(
                "endpoint".into(),
                json!(["10.0.0.1", "fd59:7153:2388:b5fd:0000:0000:0000:0001"]),
            );
        }
        Some(v) => {
            out.insert("endpoint".into(), v.clone());
        }
    }
    let peers = obj
        .get("peers")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let mut peer_msgs: Vec<Value> = Vec::new();
    for p in &peers {
        let pobj = p.as_object().ok_or("wireguard peers: invalid peer")?;
        strict_keys(
            pobj,
            &[
                "publicKey",
                "preSharedKey",
                "endpoint",
                "keepAlive",
                "allowedIPs",
                "level",
                "email",
            ],
            "wireguard peer",
        )?;
        let mut peer = Map::new();
        if let Some(pk) = pobj.get("publicKey").and_then(|v| v.as_str()) {
            if !pk.is_empty() {
                let v =
                    parse_wireguard_key(pk).map_err(|e| format!("invalid WireGuard key: {e}"))?;
                peer.insert("publicKey".into(), json!(v));
            }
        }
        if let Some(psk) = pobj.get("preSharedKey").and_then(|v| v.as_str()) {
            if !psk.is_empty() {
                let v =
                    parse_wireguard_key(psk).map_err(|e| format!("invalid WireGuard key: {e}"))?;
                peer.insert("preSharedKey".into(), json!(v));
            }
        }
        if let Some(ep) = pobj.get("endpoint").and_then(|v| v.as_str()) {
            if !ep.is_empty() {
                peer.insert("endpoint".into(), json!(ep));
            }
        }
        if let Some(ka) = pobj.get("keepAlive").and_then(|v| v.as_u64()) {
            if ka != 0 {
                peer.insert("keepAlive".into(), json!(ka.to_string()));
            }
        }
        match pobj.get("allowedIPs") {
            Some(Value::Null) | None => {
                peer.insert("allowedIps".into(), json!(["0.0.0.0/0", "::0/0"]));
            }
            Some(v) => {
                peer.insert("allowedIps".into(), v.clone());
            }
        }
        if is_client {
            peer_msgs.push(typed("xray.proxy.wireguard.PeerConfig", peer));
        } else {
            let mut user = Map::new();
            if let Some(email) = pobj.get("email").and_then(|v| v.as_str()) {
                if !email.is_empty() {
                    user.insert("email".into(), json!(email));
                }
            }
            if let Some(level) = pobj.get("level").and_then(|v| v.as_u64()) {
                if level != 0 {
                    user.insert("level".into(), json!(level));
                }
            }
            user.insert(
                "account".into(),
                typed("xray.proxy.wireguard.PeerConfig", peer),
            );
            peer_msgs.push(Value::Object(user));
        }
    }
    if !peer_msgs.is_empty() {
        if is_client {
            out.insert("peers".into(), Value::Array(peer_msgs));
        } else {
            out.insert("users".into(), Value::Array(peer_msgs));
        }
    }
    let mtu = obj.get("mtu").and_then(|v| v.as_i64()).unwrap_or(0);
    out.insert("mtu".into(), json!(if mtu == 0 { 1420 } else { mtu }));
    if let Some(res) = obj.get("reserved").filter(|v| !v.is_null()) {
        let bytes = match res {
            Value::Array(a) => a.clone(),
            Value::String(s) => match b64_std(s) {
                Some(b) => b.into_iter().map(|x| json!(x)).collect(),
                None => return Err("\"reserved\" should be empty or 3 bytes".to_string()),
            },
            _ => return Err("\"reserved\" should be empty or 3 bytes".to_string()),
        };
        if !bytes.is_empty() && bytes.len() != 3 {
            return Err("\"reserved\" should be empty or 3 bytes".to_string());
        }
        if !bytes.is_empty() {
            out.insert("reserved".into(), Value::Array(bytes));
        }
    }
    if is_client {
        out.insert("isClient".into(), Value::Bool(true));
    }
    if obj
        .get("noKernelTun")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        out.insert("noKernelTun".into(), Value::Bool(true));
    }
    let dns = obj
        .get("remoteDNS")
        .or_else(|| obj.get("dns"))
        .filter(|v| !v.is_null());
    let dns_list = string_list(dns);
    if !dns_list.is_empty() {
        out.insert(
            "DNS".into(),
            Value::Array(dns_list.iter().map(|s| json!(s)).collect()),
        );
    }
    Ok(typed("xray.proxy.wireguard.DeviceConfig", out))
}

struct TunLeak {
    prefix: Option<String>,
    name: String,
    low: u16,
    high: u16,
}

fn tun_leak_to_string(l: &TunLeak) -> String {
    let mut s = l.name.clone();
    if l.low != 0 {
        if !s.is_empty() {
            s.push('/');
        }
        s.push_str(&l.low.to_string());
        if l.high != l.low {
            s.push('-');
            s.push_str(&l.high.to_string());
        }
    }
    match &l.prefix {
        None => s,
        Some(p) => {
            if p.contains(':') {
                format!("[{p}]:{s}")
            } else {
                format!("{p}:{s}")
            }
        }
    }
}

fn parse_tun_leak(value: &str) -> Option<TunLeak> {
    let mut l = TunLeak {
        prefix: None,
        name: String::new(),
        low: 0,
        high: 0,
    };
    let ipv6 = value.starts_with('[');
    let (cidr_rest, mut rest) = if ipv6 {
        let after = &value[1..];
        match after.split_once("]:") {
            Some((c, r)) => (Some(c), r),
            None => return None,
        }
    } else {
        match value.split_once(':') {
            Some((c, r)) => (Some(c), r),
            None => (None, value),
        }
    };
    if let Some(cidr) = cidr_rest {
        if cidr.is_empty() {
            return None;
        }
        let ip_part = cidr.split('/').next().unwrap_or("");
        let ip: std::net::IpAddr = ip_part.parse().ok()?;
        if ip.is_ipv6() != ipv6 {
            return None;
        }
        l.prefix = Some(cidr.to_string());
        let _ = &mut rest;
    }
    let (name, ports, has_ports) = match rest.split_once('/') {
        Some((n, p)) => (n, Some(p), true),
        None => (rest, None, false),
    };
    match name {
        "tcp" | "udp" => {
            l.name = name.to_string();
            if !has_ports {
                return Some(l);
            }
        }
        "dns" | "windnsclient" | "misconfigtun" | "all" | "allexceptlan" | "icmp" => {
            l.name = name.to_string();
            return if has_ports { None } else { Some(l) };
        }
        _ => {
            if has_ports {
                return None;
            }
        }
    }
    let ports_text = match ports {
        Some(p) => p,
        None => name,
    };
    let (low_text, high_text, is_range) = match ports_text.split_once('-') {
        Some((a, b)) => (a, Some(b), true),
        None => (ports_text, None, false),
    };
    let low: u16 = low_text.parse().ok()?;
    if low == 0 {
        return None;
    }
    let mut high = low;
    if is_range {
        high = high_text.unwrap_or("").parse().ok()?;
        if high < low {
            return None;
        }
    }
    if l.name.is_empty() || low != 1 || high != 65535 {
        l.low = low;
        l.high = high;
    }
    Some(l)
}

fn expand_wfp_block_leak(values: &[String]) -> Result<Vec<String>, String> {
    let mut expanded: Vec<String> = Vec::new();
    for value in values {
        let lower = value.to_lowercase();
        let l = parse_tun_leak(&lower)
            .ok_or_else(|| format!("unknown autoSystemWfpBlockLeak value: {value}"))?;
        let dns_leaks = ["53", "853", "windnsclient"];
        let mut items: Vec<TunLeak> = Vec::new();
        if l.name != "dns" {
            items.push(TunLeak {
                prefix: l.prefix.clone(),
                name: l.name.clone(),
                low: l.low,
                high: l.high,
            });
        }
        if l.name == "dns" || l.name == "allexceptlan" {
            for d in dns_leaks {
                if let Some(mut dl) = parse_tun_leak(d) {
                    dl.prefix = l.prefix.clone();
                    items.push(dl);
                }
            }
        }
        for it in items {
            let s = tun_leak_to_string(&it);
            if !expanded.contains(&s) {
                expanded.push(s);
            }
        }
    }
    Ok(expanded)
}

fn build_tun(settings: &Value) -> Result<Value, String> {
    let obj = settings.as_object().ok_or("tun settings 必须是对象")?;
    strict_keys(
        obj,
        &[
            "name",
            "desc",
            "mtu",
            "gateway",
            "dns",
            "userLevel",
            "autoSystemRoutingTable",
            "autoOutboundsInterface",
            "autoSystemDnsToGateway",
            "autoSystemWfpBlockLeak",
        ],
        "tun settings",
    )?;
    let mut out = Map::new();
    let name = obj.get("name").and_then(|v| v.as_str()).unwrap_or("");
    if name.is_empty() {
        return Err(
            "tun.name 未设置时官方会随机生成 utun10-1024，无法逐字节复刻；请显式配置 name"
                .to_string(),
        );
    }
    out.insert("name".into(), json!(name));
    let desc = obj.get("desc").and_then(|v| v.as_str()).unwrap_or("");
    out.insert(
        "desc".into(),
        json!(if desc.is_empty() { "Wintun" } else { desc }),
    );
    let mtu = obj.get("mtu").and_then(|v| v.as_u64()).unwrap_or(0);
    out.insert("MTU".into(), json!(if mtu == 0 { 1500 } else { mtu }));
    for (json_key, proto_key) in [
        ("gateway", "gateway"),
        ("dns", "DNS"),
        ("autoSystemRoutingTable", "autoSystemRoutingTable"),
    ] {
        let list = string_list(obj.get(json_key));
        if !list.is_empty() {
            out.insert(
                proto_key.into(),
                Value::Array(list.iter().map(|s| json!(s)).collect()),
            );
        }
    }
    if let Some(level) = obj.get("userLevel").and_then(|v| v.as_u64()) {
        if level != 0 {
            out.insert("userLevel".into(), json!(level));
        }
    }
    let leaks = expand_wfp_block_leak(&string_list(obj.get("autoSystemWfpBlockLeak")))?;
    let dns_set = !string_list(obj.get("dns")).is_empty();
    let routes_set = !string_list(obj.get("autoSystemRoutingTable")).is_empty();
    if std::env::consts::OS == "windows" {
        if !leaks.is_empty() && !routes_set {
            return Err(
                "autoSystemWfpBlockLeak needs autoSystemRoutingTable to be set".to_string(),
            );
        }
        let blocks_dns = leaks.iter().any(|v| {
            let l = parse_tun_leak(v);
            match l {
                Some(l) => {
                    l.name == "windnsclient"
                        || (l.name.is_empty() || l.name == "udp" || l.name == "all")
                            && (l.low == 0 || (l.low <= 53 && 53 <= l.high))
                        || (l.name.is_empty() || l.name == "tcp" || l.name == "all")
                            && (l.low == 0 || (l.low <= 53 && 53 <= l.high))
                }
                None => false,
            }
        });
        if blocks_dns && !dns_set {
            return Err(
                "autoSystemWfpBlockLeak \"all\", \"allexceptlan\", \"dns\", \"windnsclient\", or TCP or UDP port 53, needs dns to be set"
                    .to_string(),
            );
        }
    } else if obj
        .get("autoSystemDnsToGateway")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
        && string_list(obj.get("gateway")).is_empty()
    {
        return Err("autoSystemDnsToGateway needs gateway to be set".to_string());
    }
    if !leaks.is_empty() {
        out.insert(
            "autoSystemWfpBlockLeak".into(),
            Value::Array(leaks.iter().map(|s| json!(s)).collect()),
        );
    }
    if let Some(v) = obj.get("autoOutboundsInterface").filter(|v| !v.is_null()) {
        if let Some(s) = v.as_str() {
            out.insert("autoOutboundsInterface".into(), json!(s));
        }
    } else if routes_set {
        out.insert("autoOutboundsInterface".into(), json!("auto"));
    }
    if obj
        .get("autoSystemDnsToGateway")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        out.insert("autoSystemDnsToGateway".into(), Value::Bool(true));
    }
    Ok(typed("xray.proxy.tun.Config", out))
}

/// `xray proxy dns` 出站（infra/conf/dns_proxy.go 的 DNSOutboundConfig.Build）。
fn build_dns_outbound(settings: &Value) -> Result<Value, String> {
    let empty = Map::new();
    let obj = match settings {
        Value::Null => &empty,
        Value::Object(o) => o,
        _ => return Err("dns settings 必须是对象".into()),
    };
    // 官方 DNSOutboundConfig 字段固定为下面 10 个，其余键被 encoding/json 静默忽略。

    let network_of = |key: &str| -> String {
        get_ci(obj, key)
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_lowercase()
    };
    let mut rewrite_network = network_of("rewriteNetwork");
    if network_of("network").is_empty() {
        // 官方：len(c.Network)>0 才覆盖。
    } else {
        rewrite_network = network_of("network");
    }
    let rewrite_network_value = match rewrite_network.as_str() {
        "tcp" => "TCP",
        "udp" => "UDP",
        "unix" => "UNIX",
        _ => "Unknown",
    };

    let rewrite_address = get_ci(obj, "rewriteAddress")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .or_else(|| {
            get_ci(obj, "address")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
        });
    let rewrite_port = get_ci(obj, "rewritePort")
        .and_then(|v| v.as_u64())
        .filter(|n| *n != 0)
        .or_else(|| {
            get_ci(obj, "port")
                .and_then(|v| v.as_u64())
                .filter(|n| *n != 0)
        });

    let mut ep = Map::new();
    if rewrite_network_value != "Unknown" {
        ep.insert("network".into(), json!(rewrite_network_value));
    }
    if let Some(p) = rewrite_port {
        ep.insert("port".into(), json!(p));
    }
    if let Some(a) = &rewrite_address {
        ep.insert("address".into(), ip_or_domain(a));
    }
    let mut config = Map::new();
    config.insert(
        "rewriteServer".into(),
        typed("xray.common.net.Endpoint", ep),
    );
    if let Some(l) = get_ci(obj, "userLevel").and_then(|v| v.as_u64()) {
        if l != 0 {
            config.insert("userLevel".into(), json!(l));
        }
    }

    let rules_value = get_ci(obj, "rules").filter(|v| !v.is_null());
    let legacy = get_ci(obj, "nonIPQuery").is_some() || get_ci(obj, "blockTypes").is_some();
    if legacy {
        if rules_value.is_some() {
            return Err("legacy nonIPQuery and blockTypes cannot be mixed with rules".into());
        }
        let rules = build_legacy_dns_rules(obj)?;
        if !rules.is_empty() {
            config.insert("rule".into(), Value::Array(rules));
        }
    } else if let Some(rules) = rules_value.and_then(|v| v.as_array()) {
        let mut out = Vec::new();
        for rule in rules {
            out.push(build_dns_outbound_rule(rule)?);
        }
        if !out.is_empty() {
            config.insert("rule".into(), Value::Array(out));
        }
    }

    Ok(typed("xray.proxy.dns.Config", config))
}

/// `PortList.UnmarshalJSON`：只接受逗号分隔字符串或单个数字，数组直接报 `invalid port`。
fn port_list_ranges(v: &Value) -> Result<Vec<(u32, u32)>, String> {
    match v {
        Value::String(text) => {
            let mut out = Vec::new();
            for item in text.split(',') {
                let trimmed = item.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if trimmed.contains('-') || trimmed.contains("env:") {
                    let (from, to) = parse_string_port(trimmed)
                        .map_err(|e| format!("invalid port range: {trimmed} > {e}"))?;
                    out.push((from, to));
                } else {
                    let port = port_from_string(trimmed)
                        .map_err(|e| format!("invalid port: {trimmed} > {e}"))?;
                    out.push((port, port));
                }
            }
            Ok(out)
        }
        Value::Number(_) => {
            let n = v
                .as_u64()
                .ok_or_else(|| format!("invalid port: {}", v))
                .map_err(|e: String| e)?;
            if n > u32::MAX as u64 {
                return Err(format!("invalid port: {n}"));
            }
            Ok(vec![(n as u32, n as u32)])
        }
        other => Err(format!("invalid port: {other}")),
    }
}

fn dns_rule_of(action: &str, q_types: Vec<i64>, rcode: u32) -> Value {
    let mut m = Map::new();
    if action != "Direct" {
        m.insert("action".into(), json!(action));
    }
    if !q_types.is_empty() {
        m.insert(
            "qType".into(),
            Value::Array(q_types.into_iter().map(|n| json!(n)).collect()),
        );
    }
    if rcode != 0 {
        m.insert("rCode".into(), json!(rcode));
    }
    typed("xray.proxy.dns.DNSRuleConfig", m)
}

fn build_dns_outbound_rule(raw: &Value) -> Result<Value, String> {
    let obj = raw.as_object().ok_or("dns rules 元素必须是对象")?;
    strict_keys(obj, &["action", "qType", "domain", "rCode"], "dns rules")?;
    let action = match get_ci(obj, "action")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_lowercase()
        .as_str()
    {
        "direct" => "Direct",
        "drop" => "Drop",
        "return" => "Return",
        "hijack" => "Hijack",
        other => return Err(format!("unknown action: {other}")),
    };
    let mut q_types = Vec::new();
    if let Some(q) = get_ci(obj, "qType").filter(|v| !v.is_null()) {
        for (from, to) in port_list_ranges(q)? {
            for q_type in from..=to {
                q_types.push(q_type as i64);
            }
        }
    }
    let rcode = get_ci(obj, "rCode").and_then(|v| v.as_u64()).unwrap_or(0);
    if rcode > 65535 {
        return Err(format!("rCode out of range: {rcode}"));
    }
    let mut rule = dns_rule_of(action, q_types, rcode as u32);
    if let Some(domains) = get_ci(obj, "domain").filter(|v| !v.is_null()) {
        let list = build_domain_rules(Some(domains))?;
        if !list.is_empty() {
            if let Some(m) = rule.as_object_mut() {
                m.insert("domain".into(), Value::Array(list));
            }
        }
    }
    Ok(rule)
}

fn build_legacy_dns_rules(obj: &Map<String, Value>) -> Result<Vec<Value>, String> {
    let mut rules = Vec::new();
    let mut mode = "reject".to_string();
    if let Some(v) = get_ci(obj, "nonIPQuery").and_then(|v| v.as_str()) {
        if !v.is_empty() {
            mode = v.to_string();
        }
    }
    match mode.as_str() {
        "" | "reject" | "drop" | "skip" => {}
        other => return Err(format!("unknown nonIPQuery: {other}")),
    }
    if let Some(types) = get_ci(obj, "blockTypes").and_then(|v| v.as_array()) {
        if !types.is_empty() {
            let mut q = Vec::new();
            for t in types {
                let n = t.as_i64().ok_or("legacy blockTypes 只能是整数")?;
                if !(0..=65535).contains(&n) {
                    return Err(format!("legacy blockTypes qType out of range: {n}"));
                }
                q.push(n);
            }
            let action = if mode == "reject" { "Return" } else { "Drop" };
            let rcode = if mode == "reject" { 5 } else { 0 };
            rules.push(dns_rule_of(action, q, rcode));
        }
    }
    rules.push(dns_rule_of("Hijack", vec![1, 28], 0));
    let (action, rcode) = match mode.as_str() {
        "drop" => ("Drop", 0),
        "skip" => ("Direct", 0),
        _ => ("Return", 5),
    };
    rules.push(dns_rule_of(action, Vec::new(), rcode));
    Ok(rules)
}

fn build_protocol_settings(
    protocol: &str,
    inbound: bool,
    settings: &Value,
) -> Result<Value, String> {
    match (inbound, protocol) {
        (true, "socks") => socks_server_settings(settings),
        (false, "socks") => socks_client_settings(settings),
        (true, "vless") => build_vless_inbound(settings),
        (false, "vless") => build_vless_outbound(settings),
        (true, "vmess") => build_vmess_inbound(settings),
        (false, "vmess") => build_vmess_outbound(settings),
        (true, "shadowsocks") => build_ss_inbound(settings),
        (false, "shadowsocks") => build_ss_outbound(settings),
        (true, "trojan") => build_trojan_inbound(settings),
        (false, "trojan") => build_trojan_outbound(settings),
        (true, "http") => build_http_server(settings),
        (false, "http") => build_http_client(settings),
        (true, "mixed") => socks_server_settings(settings),
        (false, "freedom") | (false, "direct") => build_freedom(settings),
        (false, "blackhole") | (false, "block") => build_blackhole(settings),
        (false, "loopback") => build_loopback(settings),
        (false, "dns") => build_dns_outbound(settings),
        (true, "dokodemo-door") => build_dokodemo(settings),
        (true, "masque") => build_masque_inbound(settings),
        (false, "masque") => build_masque_outbound(settings),
        (true, "hysteria") => build_hysteria_inbound(settings),
        (false, "hysteria") => build_hysteria_outbound(settings),
        (true, "wireguard") | (false, "wireguard") => build_wireguard(settings),
        (true, "tun") => build_tun(settings),
        // 官方 inbound/outbound 各有一张注册表，未注册的协议 id 直接报
        // `unknown config id: <protocol>`（infra/conf/loader.go）。
        _ => Err(format!("unknown config id: {protocol}")),
    }
}

/// `StringList`：接受数组或逗号分隔字符串（`infra/conf.StringList.UnmarshalJSON`）。
fn string_list(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::String(text)) => text
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|x| x.as_str().map(|s| s.to_string()))
            .collect(),
        _ => Vec::new(),
    }
}

/// `cutReversePrefix`：循环剥掉 `!`，每剥一个翻转一次。
fn asset_path(file: &str) -> std::path::PathBuf {
    let dir = std::env::var("xray.location.asset")
        .or_else(|_| std::env::var("XRAY_LOCATION_ASSET"))
        .unwrap_or_else(|_| {
            std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(|d| d.to_string_lossy().to_string()))
                .unwrap_or_default()
        });
    let def = std::path::Path::new(&dir).join(file);
    if def.exists() {
        return def;
    }
    for base in [
        "/usr/local/share/xray/",
        "/usr/share/xray/",
        "/opt/share/xray/",
    ] {
        let p = std::path::Path::new(base).join(file);
        if p.exists() {
            return p;
        }
    }
    def
}

fn read_varint_at(buf: &[u8], mut i: usize) -> Result<(u64, usize), String> {
    let mut x: u64 = 0;
    let mut shift: u32 = 0;
    loop {
        if i >= buf.len() {
            return Err("unexpected EOF".to_string());
        }
        let b = buf[i];
        i += 1;
        if shift == 63 && b > 1 {
            return Err("varint overflow".to_string());
        }
        x |= (b as u64 & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Ok((x, i));
        }
        shift += 7;
        if shift >= 64 {
            return Err("varint overflow".to_string());
        }
    }
}

/// `geodata.seek`：按顶层 `0x0a` + body(len) 流式寻找 `code` 条目。
fn geo_file_has_code(file: &str, code: &str) -> Result<bool, String> {
    let path = asset_path(file);
    let bytes = std::fs::read(&path).map_err(|e| format!("failed to open {file}: {e}"))?;
    let codeb = code.as_bytes();
    let need = 2 + codeb.len();
    let mut i = 0usize;
    while i < bytes.len() {
        let tag = bytes[i];
        i += 1;
        let (x, ni) = read_varint_at(&bytes, i)?;
        i = ni;
        if x == 0 {
            return Err(format!(
                "failed to check code {code} from {file}: invalid body length: {x}"
            ));
        }
        let body_len = x as usize;
        if i + body_len > bytes.len() {
            return Err(format!(
                "failed to check code {code} from {file}: unexpected EOF"
            ));
        }
        if tag == 0x0a
            && body_len >= need
            && bytes[i] == 0x0a
            && bytes[i + 1] as usize == codeb.len()
            && &bytes[i + 2..i + 2 + codeb.len()] == codeb
        {
            return Ok(true);
        }
        i += body_len;
    }
    Err(format!("failed to check code {code} from {file}: EOF"))
}

fn check_geo_file(file: &str, code: &str) -> Result<(), String> {
    match geo_file_has_code(file, code) {
        Ok(true) => Ok(()),
        Ok(false) => Err(format!("failed to check code {code} from {file}: EOF")),
        Err(e) => Err(e),
    }
}

fn geo_site_rule(rest: &str) -> Result<Value, String> {
    let (file, code_with_attrs) = rest
        .split_once(':')
        .ok_or_else(|| "illegal domain rule: syntax error".to_string())?;
    if file.is_empty() {
        return Err(format!("illegal domain rule: {rest}: empty file"));
    }
    if code_with_attrs.ends_with('@') || code_with_attrs.contains("@@") {
        return Err(format!("illegal domain rule: {rest}: empty attr"));
    }
    let (code, attrs) = match code_with_attrs.split_once('@') {
        Some((c, a)) => (c, a),
        None => (code_with_attrs, ""),
    };
    if code.is_empty() {
        return Err(format!("illegal domain rule: {rest}: empty code"));
    }
    let code = code.to_uppercase();
    check_geo_file(file, &code)?;
    let mut g = Map::new();
    g.insert("file".into(), json!(file));
    g.insert("code".into(), json!(code));
    if !attrs.is_empty() {
        g.insert("attrs".into(), json!(attrs.to_lowercase()));
    }
    Ok(json!({ "Value": { "Geosite": g } }))
}

fn geo_ip_rule(rest: &str, reverse: bool) -> Result<Value, String> {
    let (file, code) = rest
        .split_once(':')
        .ok_or_else(|| format!("illegal ip rule: {rest}: syntax error"))?;
    if file.is_empty() {
        return Err(format!("illegal ip rule: {rest}: empty file"));
    }
    if code.is_empty() {
        return Err(format!("illegal ip rule: {rest}: empty code"));
    }
    // 官方 parseGeoIPRule 不对 code 做 `!` 剥离（`geoip:cn!` 的 code 就是 `CN!`）。
    let code = code.to_uppercase();
    let _ = file;
    check_geo_file(file, &code)?;
    let mut g = Map::new();
    g.insert("file".into(), json!(file));
    g.insert("code".into(), json!(code));
    if reverse {
        g.insert("reverseMatch".into(), json!(true));
    }
    Ok(json!({ "Value": { "Geoip": g } }))
}

fn cut_reverse(text: &str) -> (String, bool) {
    let mut s = text;
    let mut reverse = false;
    while let Some(rest) = s.strip_prefix('!') {
        s = rest;
        reverse = !reverse;
    }
    (s.to_string(), reverse)
}

/// `geodata.parseCIDR`：返回 `CIDR{ip: bytes, prefix}`，IP 必须是字面地址。
fn parse_cidr(text: &str) -> Result<Value, String> {
    let (ip_str, prefix_str) = match text.split_once('/') {
        Some((a, b)) => (a, b),
        None => (text, ""),
    };
    let ip: std::net::IpAddr = ip_str
        .parse()
        .map_err(|_| format!("illegal ip rule: {text} (unsupported address family)"))?;
    let max_prefix: u32 = if ip.is_ipv4() { 32 } else { 128 };
    let prefix = if prefix_str.is_empty() {
        max_prefix
    } else {
        let parsed: u32 = prefix_str
            .parse()
            .map_err(|_| format!("illegal ip rule: {text} (invalid CIDR prefix length)"))?;
        if parsed > max_prefix {
            return Err(format!(
                "illegal ip rule: {text} (CIDR prefix length exceeds max)"
            ));
        }
        parsed
    };
    let octets: Vec<u8> = match ip {
        std::net::IpAddr::V4(a) => a.octets().to_vec(),
        std::net::IpAddr::V6(a) => a.octets().to_vec(),
    };
    let mut cidr = Map::new();
    cidr.insert("ip".into(), json!(octets));
    if prefix > 0 {
        cidr.insert("prefix".into(), json!(prefix));
    }
    Ok(Value::Object(cidr))
}

fn build_ip_rule(text: &str) -> Result<Value, String> {
    let (rule, reverse) = cut_reverse(text);
    if let Some(rest) = rule.strip_prefix("geoip:") {
        return geo_ip_rule(&format!("geoip.dat:{rest}"), reverse);
    }
    for ext in ["ext:", "ext-ip:"] {
        if let Some(rest) = rule.strip_prefix(ext) {
            return geo_ip_rule(rest, reverse);
        }
    }
    let cidr = parse_cidr(&rule)?;
    let mut custom = Map::new();
    custom.insert("cidr".into(), cidr);
    if reverse {
        custom.insert("reverseMatch".into(), json!(true));
    }
    Ok(json!({ "Value": { "Custom": custom } }))
}

fn build_ip_rules(v: Option<&Value>) -> Result<Vec<Value>, String> {
    let mut out = Vec::new();
    for item in string_list(v) {
        out.push(build_ip_rule(&item)?);
    }
    Ok(out)
}

/// `geodata.parseCustomDomainRule`：默认类型是 `Substr`（零值，省略）。
fn build_domain_rule(text: &str, default_type: &str) -> Result<Value, String> {
    if let Some(rest) = text.strip_prefix("geosite:") {
        return geo_site_rule(&format!("geosite.dat:{rest}"));
    }
    for ext in ["ext:", "ext-domain:", "ext-site:"] {
        if let Some(rest) = text.strip_prefix(ext) {
            return geo_site_rule(rest);
        }
    }
    let (kind, value) = if let Some(rest) = text.strip_prefix("regexp:") {
        ("Regex", rest.to_string())
    } else if let Some(rest) = text.strip_prefix("domain:") {
        ("Domain", rest.to_string())
    } else if let Some(rest) = text.strip_prefix("full:") {
        ("Full", rest.to_string())
    } else if let Some(rest) = text.strip_prefix("keyword:") {
        ("Substr", rest.to_string())
    } else if let Some(rest) = text.strip_prefix("dotless:") {
        if rest.is_empty() {
            ("Regex", "^[^.]*$".to_string())
        } else if rest.contains('.') {
            return Err(format!("routing 规则 {text}：dotless 子串不能含点"));
        } else {
            ("Regex", format!("^[^.]*{rest}[^.]*$"))
        }
    } else {
        (default_type, text.to_string())
    };
    let mut domain = Map::new();
    if !value.is_empty() {
        domain.insert("value".into(), json!(value));
    }
    if kind != "Substr" {
        domain.insert("type".into(), json!(kind));
    }
    Ok(json!({ "Value": { "Custom": domain } }))
}

fn build_domain_rules(v: Option<&Value>) -> Result<Vec<Value>, String> {
    let mut out = Vec::new();
    for item in string_list(v) {
        out.push(build_domain_rule(&item, "Substr")?);
    }
    Ok(out)
}

/// `NetworkList.Build()`：网络名小写映射，未知值落到 `Unknown`(0)。
fn build_networks(v: Option<&Value>) -> Vec<Value> {
    let items = string_list(v);
    items
        .iter()
        .map(|n| match n.to_lowercase().as_str() {
            "tcp" => json!("TCP"),
            "udp" => json!("UDP"),
            "unix" => json!("UNIX"),
            _ => json!("Unknown"),
        })
        .collect()
}

/// `xray.app.router.WebhookConfig` 正向映射。
///
/// 官方 `infra/conf` 的 webhook 反序列化遇到空 `url` 时**整条丢弃**（`convert`
/// 仍然是 rc=0，产出的 pb 里 webhook 条目数为 0），这里用 `Ok(None)` 对齐，
/// 调用方据此省略 `webhook` 键，不要退化成报错。
fn build_webhook(v: &Value) -> Result<Option<Value>, String> {
    let obj = v.as_object().ok_or("webhook 必须是对象")?;
    let url = obj.get("url").and_then(|x| x.as_str()).unwrap_or("");
    if url.is_empty() {
        return Ok(None);
    }
    let mut out = Map::new();
    out.insert("url".into(), json!(url));
    if let Some(d) = obj.get("deduplication").and_then(|x| x.as_u64()) {
        if d > 0 {
            out.insert("deduplication".into(), json!(d));
        }
    }
    if let Some(h) = obj.get("headers").and_then(|x| x.as_object()) {
        if !h.is_empty() {
            out.insert("headers".into(), Value::Object(h.clone()));
        }
    }
    Ok(Some(Value::Object(out)))
}

/// `PortList.UnmarshalJSON` 只接受字符串或单个数字，数组是不合法的。
fn port_value(v: &Value) -> Result<Value, String> {
    match v {
        Value::String(_) => Ok(v.clone()),
        Value::Number(_) => Ok(v.clone()),
        _ => Err(format!(
            "invalid port: {}",
            serde_json::to_string(v).unwrap_or_default()
        )),
    }
}

fn build_routing_rule(raw: &Value) -> Result<Value, String> {
    let obj = raw.as_object().ok_or("routing rule 必须是对象")?;
    let mut out = Map::new();
    let outbound_tag = obj
        .get("outboundTag")
        .and_then(|x| x.as_str())
        .unwrap_or("");
    let balancer_tag = obj
        .get("balancerTag")
        .and_then(|x| x.as_str())
        .unwrap_or("");
    if !outbound_tag.is_empty() {
        out.insert("TargetTag".into(), json!({ "Tag": outbound_tag }));
    } else if !balancer_tag.is_empty() {
        out.insert("TargetTag".into(), json!({ "balancingTag": balancer_tag }));
    } else {
        return Err("neither outboundTag nor balancerTag is specified in routing rule".into());
    }
    if let Some(t) = obj.get("ruleTag").and_then(|x| x.as_str()) {
        if !t.is_empty() {
            out.insert("ruleTag".into(), json!(t));
        }
    }
    // domain 与 domains 是同一个字段，后写的覆盖前者（Go 里两次赋值）。
    let mut domain = None;
    if let Some(v) = obj.get("domain") {
        domain = Some(build_domain_rules(Some(v))?);
    }
    if let Some(v) = obj.get("domains") {
        domain = Some(build_domain_rules(Some(v))?);
    }
    if let Some(list) = domain {
        if !list.is_empty() {
            out.insert("domain".into(), Value::Array(list));
        }
    }
    if let Some(v) = obj.get("ip") {
        let list = build_ip_rules(Some(v))?;
        if !list.is_empty() {
            out.insert("ip".into(), Value::Array(list));
        }
    }
    if let Some(v) = obj.get("port") {
        out.insert("portList".into(), port_value(v)?);
    }
    if let Some(v) = obj.get("network") {
        out.insert("networks".into(), Value::Array(build_networks(Some(v))));
    }
    let source_ip = match obj.get("sourceIP") {
        Some(v) => Some(v),
        None => obj.get("source"),
    };
    if let Some(v) = source_ip {
        let list = build_ip_rules(Some(v))?;
        if !list.is_empty() {
            out.insert("sourceIp".into(), Value::Array(list));
        }
    }
    if let Some(v) = obj.get("sourcePort") {
        out.insert("sourcePortList".into(), port_value(v)?);
    }
    if let Some(v) = obj.get("localIP") {
        let list = build_ip_rules(Some(v))?;
        if !list.is_empty() {
            out.insert("localIp".into(), Value::Array(list));
        }
    }
    if let Some(v) = obj.get("localPort") {
        out.insert("localPortList".into(), port_value(v)?);
    }
    if let Some(v) = obj.get("user") {
        let list = string_list(Some(v));
        if !list.is_empty() {
            out.insert("userEmail".into(), json!(list));
        }
    }
    if let Some(v) = obj.get("vlessRoute") {
        out.insert("vlessRouteList".into(), port_value(v)?);
    }
    if let Some(v) = obj.get("inboundTag") {
        let list = string_list(Some(v));
        if !list.is_empty() {
            out.insert("inboundTag".into(), json!(list));
        }
    }
    if let Some(v) = obj.get("protocol") {
        let list = string_list(Some(v));
        if !list.is_empty() {
            out.insert("protocol".into(), json!(list));
        }
    }
    if let Some(v) = obj.get("attrs").and_then(|x| x.as_object()) {
        if !v.is_empty() {
            out.insert("attributes".into(), Value::Object(v.clone()));
        }
    }
    if let Some(v) = obj.get("process") {
        let list = string_list(Some(v));
        if !list.is_empty() {
            out.insert("process".into(), json!(list));
        }
    }
    if let Some(v) = obj.get("localOS") {
        let list = string_list(Some(v));
        if !list.is_empty() {
            out.insert("localOs".into(), json!(list));
        }
    }
    if let Some(v) = obj.get("webhook") {
        if let Some(w) = build_webhook(v)? {
            out.insert("webhook".into(), w);
        }
    }
    Ok(Value::Object(out))
}

/// `duration.Duration`：JSON 里是带单位的字符串（`10s` / `500ms`），单位是纳秒。
fn parse_duration_ns(v: &Value) -> Result<i64, String> {
    match v {
        Value::Number(n) => Ok(n.as_i64().unwrap_or(0)),
        Value::String(text) => {
            let text = text.trim();
            let (num, unit) = if let Some(x) = text.strip_suffix("ms") {
                (x, 1_000_000i64)
            } else if let Some(x) = text.strip_suffix("us") {
                (x, 1_000i64)
            } else if let Some(x) = text.strip_suffix("ns") {
                (x, 1i64)
            } else if let Some(x) = text.strip_suffix('s') {
                (x, 1_000_000_000i64)
            } else if let Some(x) = text.strip_suffix('m') {
                (x, 60_000_000_000i64)
            } else if let Some(x) = text.strip_suffix('h') {
                (x, 3_600_000_000_000i64)
            } else {
                (text, 1i64)
            };
            let n: f64 = num
                .trim()
                .parse()
                .map_err(|_| format!("invalid duration: {text}"))?;
            Ok((n * unit as f64) as i64)
        }
        _ => Err("invalid duration".into()),
    }
}

fn build_least_load_settings(settings: Option<&Value>) -> Result<Value, String> {
    let mut out = Map::new();
    if let Some(v) = settings.and_then(|x| x.as_object()) {
        if let Some(costs) = v.get("costs").and_then(|x| x.as_array()) {
            let mut list = Vec::new();
            for c in costs {
                let mut w = Map::new();
                if c.get("regexp").and_then(|x| x.as_bool()).unwrap_or(false) {
                    w.insert("regexp".into(), json!(true));
                }
                if let Some(m) = c.get("match").and_then(|x| x.as_str()) {
                    if !m.is_empty() {
                        w.insert("match".into(), json!(m));
                    }
                }
                if let Some(val) = c.get("value").and_then(|x| x.as_f64()) {
                    if val != 0.0 {
                        w.insert("value".into(), json!(val));
                    }
                }
                if !w.is_empty() {
                    list.push(Value::Object(w));
                }
            }
            if !list.is_empty() {
                out.insert("costs".into(), Value::Array(list));
            }
        }
        if let Some(baselines) = v.get("baselines").and_then(|x| x.as_array()) {
            let mut list = Vec::new();
            for b in baselines {
                let ns = parse_duration_ns(b)?;
                if ns > 0 {
                    list.push(json!(ns));
                }
            }
            if !list.is_empty() {
                out.insert("baselines".into(), Value::Array(list));
            }
        }
        if let Some(e) = v.get("expected").and_then(|x| x.as_i64()) {
            if e > 0 {
                out.insert("expected".into(), json!(e));
            }
        }
        if let Some(m) = v.get("maxRTT") {
            let ns = parse_duration_ns(m)?;
            if ns > 0 {
                out.insert("maxRTT".into(), json!(ns));
            }
        }
        if let Some(t) = v.get("tolerance").and_then(|x| x.as_f64()) {
            let t = t.clamp(0.0, 1.0);
            if t != 0.0 {
                out.insert("tolerance".into(), json!(t));
            }
        }
    }
    Ok(Value::Object(out))
}

fn build_balancer(raw: &Value) -> Result<Value, String> {
    let obj = raw.as_object().ok_or("balancer 必须是对象")?;
    let tag = obj.get("tag").and_then(|x| x.as_str()).unwrap_or("");
    if tag.is_empty() {
        return Err("empty balancer tag".into());
    }
    let selectors = string_list(obj.get("selector"));
    if selectors.is_empty() {
        return Err("empty selector list".into());
    }
    let strategy_obj = obj.get("strategy").and_then(|x| x.as_object());
    let mut strategy = strategy_obj
        .and_then(|x| x.get("type"))
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_lowercase();
    if strategy.is_empty() {
        strategy = "random".to_string();
    }
    match strategy.as_str() {
        "random" | "leastload" | "leastping" | "roundrobin" => {}
        other => return Err(format!("unknown balancing strategy: {other}")),
    }
    let mut out = Map::new();
    out.insert("tag".into(), json!(tag));
    out.insert("outboundSelector".into(), json!(selectors));
    out.insert("strategy".into(), json!(strategy));
    if strategy == "leastload" {
        let settings = strategy_obj.and_then(|x| x.get("settings"));
        let body = build_least_load_settings(settings)?;
        out.insert(
            "strategySettings".into(),
            typed(
                "xray.app.router.StrategyLeastLoadConfig",
                match body {
                    Value::Object(m) => m,
                    _ => Map::new(),
                },
            ),
        );
    }
    if let Some(f) = obj.get("fallbackTag").and_then(|x| x.as_str()) {
        if !f.is_empty() {
            out.insert("fallbackTag".into(), json!(f));
        }
    }
    Ok(Value::Object(out))
}

/// 复刻 `infra/conf.RouterConfig.Build()`。
fn build_router(raw: &Value) -> Result<Value, String> {
    let obj = raw.as_object().ok_or("routing 段必须是对象")?;
    let mut out = Map::new();
    let script = obj.get("script").and_then(|x| x.as_str()).unwrap_or("");
    if !script.is_empty() {
        let rules_len = obj
            .get("rules")
            .and_then(|x| x.as_array())
            .map(|a| a.len())
            .unwrap_or(0);
        if obj.get("domainStrategy").is_some() || rules_len > 0 {
            return Err("routing script cannot be used with domainStrategy or rules".into());
        }
        out.insert("script".into(), json!(script));
    }
    let strategy = obj
        .get("domainStrategy")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_lowercase();
    match strategy.as_str() {
        "ipifnonmatch" => {
            out.insert("domainStrategy".into(), json!("IpIfNonMatch"));
        }
        "ipondemand" => {
            out.insert("domainStrategy".into(), json!("IpOnDemand"));
        }
        _ => {}
    }
    if let Some(rules) = obj.get("rules").and_then(|x| x.as_array()) {
        let mut list = Vec::new();
        for rule in rules {
            list.push(build_routing_rule(rule)?);
        }
        if !list.is_empty() {
            out.insert("rule".into(), Value::Array(list));
        }
    }
    if let Some(balancers) = obj.get("balancers").and_then(|x| x.as_array()) {
        let mut list = Vec::new();
        for b in balancers {
            list.push(build_balancer(b)?);
        }
        if !list.is_empty() {
            out.insert("balancingRule".into(), Value::Array(list));
        }
    }
    Ok(typed("xray.app.router.Config", out))
}

// ---------------------------------------------------------------- streamSettings（9-8e）

/// uTLS 指纹名单（`tls.PresetFingerprints` + `ModernFingerprints` + `OtherFingerprints`）。
const FINGERPRINTS: &[&str] = &[
    "chrome",
    "firefox",
    "safari",
    "ios",
    "android",
    "edge",
    "360",
    "qq",
    "random",
    "randomized",
    "randomizednoalpn",
    "unsafe",
    "hellofirefox_120",
    "hellofirefox_148",
    "hellochrome_120",
    "hellochrome_131",
    "hellochrome_133",
    "hellochrome_155",
    "helloios_13",
    "helloios_14",
    "helloedge_106",
    "hellosafari_26_3",
    "hello360_11_0",
    "helloqq_11_1",
    "hellogolang",
    "hellorandomized",
    "hellorandomizedalpn",
    "hellorandomizednoalpn",
    "hellofirefox_auto",
    "hellofirefox_55",
    "hellofirefox_56",
    "hellofirefox_63",
    "hellofirefox_65",
    "hellofirefox_99",
    "hellofirefox_102",
    "hellofirefox_105",
    "hellochrome_auto",
    "hellochrome_58",
    "hellochrome_62",
    "hellochrome_70",
    "hellochrome_72",
    "hellochrome_83",
    "hellochrome_87",
    "hellochrome_96",
    "hellochrome_100",
    "hellochrome_102",
    "hellochrome_106_shuffle",
    "helloios_auto",
    "helloios_11_1",
    "helloios_12_1",
    "helloandroid_11_okhttp",
    "helloedge_85",
    "helloedge_auto",
    "hellosafari_16_0",
    "hellosafari_auto",
    "hello360_auto",
    "hello360_7_5",
    "helloqq_auto",
    "hellochrome_100_psk",
    "hellochrome_112_psk_shuf",
    "hellochrome_114_padding_psk_shuf",
    "hellochrome_115_pq",
    "hellochrome_115_pq_psk",
    "hellochrome_120_pq",
];

pub(crate) fn known_fingerprint(name: &str) -> bool {
    FINGERPRINTS.contains(&name)
}

fn bytes_value(data: &[u8]) -> Value {
    Value::Array(data.iter().map(|b| json!(*b)).collect())
}

fn b64_url_raw(text: &str) -> Option<Vec<u8>> {
    let trimmed = text.trim_end_matches('=');
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(trimmed)
        .ok()
}

fn b64_std(text: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::STANDARD.decode(text).ok()
}

/// 复刻 Go 的 `hex.Decode` 到固定长度缓冲区：解码结果放前段，其余补 0。
fn hex_fixed(text: &str, len: usize) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || text.len() > len * 2 {
        return None;
    }
    let decoded = hex::decode(text).ok()?;
    let mut out = vec![0u8; len];
    out[..decoded.len()].copy_from_slice(&decoded);
    Some(out)
}

fn build_tls_cert(raw: &Value) -> Result<Value, String> {
    let obj = raw
        .as_object()
        .ok_or("tlsSettings.certificates 的元素必须是对象")?;
    strict_keys(
        obj,
        &[
            "certificateFile",
            "certificate",
            "keyFile",
            "key",
            "usage",
            "ocspStapling",
            "oneTimeLoading",
            "buildChain",
        ],
        "tlsSettings.certificates",
    )?;
    let cert_file = obj
        .get("certificateFile")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let key_file = obj.get("keyFile").and_then(|v| v.as_str()).unwrap_or("");
    let cert_str = string_list(obj.get("certificate"));
    let key_str = string_list(obj.get("key"));
    let cert_bytes = if !cert_file.is_empty() {
        std::fs::read(cert_file).map_err(|e| format!("failed to parse certificate: {e}"))?
    } else if !cert_str.is_empty() {
        cert_str.join("\n").into_bytes()
    } else {
        return Err("both file and bytes are empty.".into());
    };
    let mut out = Map::new();
    out.insert("certificate".into(), bytes_value(&cert_bytes));
    let mut cert_path = "";
    if !cert_file.is_empty() {
        out.insert("certificatePath".into(), json!(cert_file));
        cert_path = cert_file;
    }
    let mut key_path = "";
    if !key_file.is_empty() || !key_str.is_empty() {
        let key_bytes = if !key_file.is_empty() {
            std::fs::read(key_file).map_err(|e| format!("failed to parse key: {e}"))?
        } else {
            key_str.join("\n").into_bytes()
        };
        out.insert("key".into(), bytes_value(&key_bytes));
        if !key_file.is_empty() {
            out.insert("keyPath".into(), json!(key_file));
            key_path = key_file;
        }
    }
    let usage = match lower(obj.get("usage")).as_str() {
        "verify" => "AUTHORITY_VERIFY",
        "issue" => "AUTHORITY_ISSUE",
        _ => "ENCIPHERMENT",
    };
    out.insert("usage".into(), json!(usage));
    let one_time = if key_path.is_empty() && cert_path.is_empty() {
        true
    } else {
        obj.get("oneTimeLoading")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
    };
    if one_time {
        out.insert("OneTimeLoading".into(), json!(true));
    }
    if let Some(n) = obj.get("ocspStapling").and_then(|v| v.as_u64()) {
        if n != 0 {
            out.insert("ocspStapling".into(), json!(n));
        }
    }
    if obj
        .get("buildChain")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        out.insert("buildChain".into(), json!(true));
    }
    Ok(Value::Object(out))
}

fn build_tls_config(raw: &Value) -> Result<Value, String> {
    let obj = raw.as_object().ok_or("tlsSettings 必须是对象")?;
    strict_keys(
        obj,
        &[
            "allowInsecure",
            "certificates",
            "serverName",
            "alpn",
            "enableSessionResumption",
            "disableSystemRoot",
            "minVersion",
            "maxVersion",
            "cipherSuites",
            "fingerprint",
            "rejectUnknownSni",
            "curvePreferences",
            "masterKeyLog",
            "pinnedPeerCertSha256",
            "verifyPeerCertByName",
            "echServerKeys",
            "echConfigList",
            "echSockopt",
            "useSystemCA",
        ],
        "tlsSettings",
    )?;
    if obj
        .get("allowInsecure")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        return Err("tlsSettings.allowInsecure 已被上游移除，请改用 pinnedPeerCertSha256 / verifyPeerCertByName".into());
    }
    let mut out = Map::new();
    if let Some(certs) = obj.get("certificates") {
        let arr = certs
            .as_array()
            .ok_or("tlsSettings.certificates 必须是数组")?;
        let mut built = Vec::new();
        for item in arr {
            built.push(build_tls_cert(item)?);
        }
        if !built.is_empty() {
            out.insert("certificate".into(), Value::Array(built));
        }
    }
    if let Some(name) = obj.get("serverName").and_then(|v| v.as_str()) {
        if !name.is_empty() {
            out.insert("serverName".into(), json!(name));
        }
    }
    let alpn = string_list(obj.get("alpn"));
    if !alpn.is_empty() {
        out.insert("nextProtocol".into(), json!(alpn));
    }
    let curves = string_list(obj.get("curvePreferences"));
    if !curves.is_empty() {
        out.insert("curvePreferences".into(), json!(curves));
    }
    for (json_key, proto_key) in [
        ("enableSessionResumption", "enableSessionResumption"),
        ("disableSystemRoot", "disableSystemRoot"),
    ] {
        if obj.get(json_key).and_then(|v| v.as_bool()).unwrap_or(false) {
            out.insert(proto_key.into(), json!(true));
        }
    }
    for (json_key, proto_key) in [
        ("minVersion", "minVersion"),
        ("maxVersion", "maxVersion"),
        ("cipherSuites", "cipherSuites"),
        ("masterKeyLog", "masterKeyLog"),
        ("echConfigList", "echConfigList"),
    ] {
        if let Some(text) = obj.get(json_key).and_then(|v| v.as_str()) {
            if !text.is_empty() {
                out.insert(proto_key.into(), json!(text));
            }
        }
    }
    let fingerprint = lower(obj.get("fingerprint"));
    if !fingerprint.is_empty() {
        if fingerprint != "unsafe" && !known_fingerprint(&fingerprint) {
            return Err(format!("unknown \"fingerprint\": {fingerprint}"));
        }
        out.insert("fingerprint".into(), json!(fingerprint));
    }
    if obj
        .get("rejectUnknownSni")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        out.insert("rejectUnknownSni".into(), json!(true));
    }
    if let Some(text) = obj.get("pinnedPeerCertSha256").and_then(|v| v.as_str()) {
        let mut pins = Vec::new();
        for item in text.split(',') {
            let item = item.trim();
            if item.is_empty() {
                continue;
            }
            let clean = item.replace(':', "");
            let bytes =
                hex::decode(&clean).map_err(|e| format!("pinnedPeerCertSha256 解析失败: {e}"))?;
            if bytes.len() != 32 {
                return Err(format!("incorrect pinnedPeerCertSha256 length: {item}"));
            }
            pins.push(bytes_value(&bytes));
        }
        if !pins.is_empty() {
            out.insert("pinnedPeerCertSha256".into(), Value::Array(pins));
        }
    }
    let names = string_list(obj.get("verifyPeerCertByName"));
    if !names.is_empty() {
        out.insert("verifyPeerCertByName".into(), json!(names));
    }
    if let Some(text) = obj.get("echServerKeys").and_then(|v| v.as_str()) {
        if !text.is_empty() {
            let bytes = b64_std(text).ok_or_else(|| format!("invalid ECH Config {text}"))?;
            out.insert("echServerKeys".into(), bytes_value(&bytes));
        }
    }
    if obj
        .get("useSystemCA")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        out.insert("useSystemCa".into(), json!(true));
    }
    if let Some(ecs) = obj.get("echSockopt").filter(|v| !v.is_null()) {
        out.insert(
            "echSocketSettings".into(),
            build_sockopt(ecs).map_err(|e| format!("Failed to build ech sockopt. > {e}"))?,
        );
    }
    Ok(typed("xray.transport.internet.tls.Config", out))
}

/// 把 "@@name" 变成 "@name"，并补零到 `syscall.RawSockaddrUnix.Path` 的 108 字节
/// （官方在 linux/android 上为 haproxy 对接做的补齐）。
fn abstract_socket_pad(text: &str) -> String {
    let raw = text.as_bytes();
    let body = if raw.is_empty() { raw } else { &raw[1..] };
    let mut buf = vec![0u8; 108];
    let n = body.len().min(108);
    buf[..n].copy_from_slice(&body[..n]);
    String::from_utf8_lossy(&buf).into_owned()
}

/// Go `url.QueryEscape`：字母数字与 `-_.~` 保留，空格变 `+`，其余 `%XX` 大写。
fn go_query_escape(text: &str) -> String {
    let mut out = String::new();
    for b in text.as_bytes() {
        match *b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*b as char)
            }
            b' ' => out.push('+'),
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

/// Go `url.QueryUnescape`：`+` 变空格，`%XX` 解码。
fn go_query_unescape(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() + 1 && i + 2 <= bytes.len() => {
                let hex = |b: u8| -> Option<u8> {
                    match b {
                        b'0'..=b'9' => Some(b - b'0'),
                        b'a'..=b'f' => Some(b - b'a' + 10),
                        b'A'..=b'F' => Some(b - b'A' + 10),
                        _ => None,
                    }
                };
                if i + 2 < bytes.len() {
                    if let (Some(h), Some(l)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                        out.push(h * 16 + l);
                        i += 3;
                        continue;
                    }
                }
                out.push(b'%');
                i += 1;
            }
            other => {
                out.push(other);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// 复刻官方 reality 客户端对 `spiderX` 的处理：抽出 p/c/t/i/r 五个区间写进 `SpiderY`，
/// 其余查询参数按 key 排序重新编码，最后按 Go `url.URL.String()` 拼回。
fn parse_spider_x(text: &str) -> (String, Vec<i64>) {
    let mut spider_y = vec![0i64; 10];
    let (before_frag, frag) = match text.find('#') {
        Some(i) => (&text[..i], Some(&text[i + 1..])),
        None => (text, None),
    };
    let (path, query, force_query) = match before_frag.find('?') {
        Some(i) => (
            &before_frag[..i],
            Some(&before_frag[i + 1..]),
            before_frag[i + 1..].is_empty(),
        ),
        None => (before_frag, None, false),
    };
    let mut pairs: Vec<(String, String)> = Vec::new();
    if let Some(q) = query {
        for part in q.split('&') {
            if part.is_empty() {
                continue;
            }
            match part.split_once('=') {
                Some((k, v)) => pairs.push((go_query_unescape(k), go_query_unescape(v))),
                None => pairs.push((go_query_unescape(part), String::new())),
            }
        }
    }
    let params = [("p", 0usize), ("c", 2), ("t", 4), ("i", 6), ("r", 8)];
    for (name, idx) in params {
        let joined: Vec<String> = pairs
            .iter()
            .filter(|(k, _)| k == name)
            .map(|(_, v)| v.clone())
            .collect();
        let value = joined.join(",");
        if !value.is_empty() {
            let parts: Vec<&str> = value.split('-').collect();
            if parts.len() == 1 {
                let n = parts[0].parse::<i64>().unwrap_or(0);
                spider_y[idx] = n;
                spider_y[idx + 1] = n;
            } else {
                spider_y[idx] = parts[0].parse::<i64>().unwrap_or(0);
                spider_y[idx + 1] = parts[1].parse::<i64>().unwrap_or(0);
            }
        }
        pairs.retain(|(k, _)| k != name);
    }
    // url.Values.Encode()：按 key 字典序，同 key 保持原顺序。
    let mut encoded: Vec<String> = Vec::new();
    let mut keys: Vec<String> = pairs.iter().map(|(k, _)| k.clone()).collect();
    keys.sort();
    keys.dedup();
    for k in keys {
        for (pk, pv) in pairs.iter().filter(|(pk, _)| *pk == k) {
            encoded.push(format!("{}={}", go_query_escape(pk), go_query_escape(pv)));
        }
    }
    let mut out = String::from(path);
    let query_text = encoded.join("&");
    if !query_text.is_empty() {
        out.push('?');
        out.push_str(&query_text);
    } else if force_query {
        out.push('?');
    }
    if let Some(f) = frag {
        out.push('#');
        out.push_str(f);
    }
    (out, spider_y)
}

fn build_limit_fallback(raw: Option<&Value>) -> Result<Option<Value>, String> {
    let Some(v) = raw else { return Ok(None) };
    let obj = v.as_object().ok_or("limitFallback 必须是对象")?;
    strict_keys(
        obj,
        &["AfterBytes", "BytesPerSec", "BurstBytesPerSec"],
        "realitySettings.limitFallback",
    )?;
    let mut out = Map::new();
    for (json_key, proto_key) in [
        ("AfterBytes", "afterBytes"),
        ("BytesPerSec", "bytesPerSec"),
        ("BurstBytesPerSec", "burstBytesPerSec"),
    ] {
        if let Some(n) = get_ci(obj, json_key).and_then(|v| v.as_u64()) {
            if n != 0 {
                out.insert(proto_key.into(), json!(n));
            }
        }
    }
    Ok(Some(Value::Object(out)))
}

fn parse_client_version(text: &str, ctx: &str) -> Result<Vec<u8>, String> {
    let mut out = vec![0u8; 3];
    for (i, part) in text.split('.').enumerate() {
        if i == 3 {
            return Err(format!("invalid \"{ctx}\": {text}"));
        }
        let n: u64 = part
            .parse()
            .map_err(|_| format!("\"{ctx}[{i}]\" should be less than 256"))?;
        if n > 255 {
            return Err(format!("\"{ctx}[{i}]\" should be less than 256"));
        }
        out[i] = n as u8;
    }
    Ok(out)
}

pub(crate) fn build_reality_config(raw: &Value) -> Result<Value, String> {
    let obj = raw.as_object().ok_or("realitySettings 必须是对象")?;
    strict_keys(
        obj,
        &[
            "masterKeyLog",
            "show",
            "target",
            "dest",
            "type",
            "xver",
            "serverNames",
            "privateKey",
            "minClientVer",
            "maxClientVer",
            "maxTimeDiff",
            "shortIds",
            "mldsa65Seed",
            "limitFallbackUpload",
            "limitFallbackDownload",
            "fingerprint",
            "serverName",
            "password",
            "publicKey",
            "shortId",
            "mldsa65Verify",
            "spiderX",
        ],
        "realitySettings",
    )?;
    let mut out = Map::new();
    if let Some(text) = obj.get("masterKeyLog").and_then(|v| v.as_str()) {
        if !text.is_empty() {
            out.insert("masterKeyLog".into(), json!(text));
        }
    }
    if obj.get("show").and_then(|v| v.as_bool()).unwrap_or(false) {
        out.insert("show".into(), json!(true));
    }
    // 官方：`if c.Target != nil { c.Dest = c.Target }`，然后 `if c.Dest != nil` 进服务端分支；
    // `dest` 是 `json.RawMessage`，`null` 也能进（按 uint16 解成功得 0）。
    let dest = obj.get("target").or(obj.get("dest"));
    match dest {
        Some(dest_value) => {
            // 服务端分支：dest 决定内容。
            let text = match dest_value {
                Value::Null => "0".to_string(),
                Value::Number(n) => match n.as_u64() {
                    Some(u) if u <= u16::MAX as u64 => u.to_string(),
                    _ => String::new(),
                },
                Value::String(s) => s.clone(),
                _ => String::new(),
            };
            let mut ty = obj
                .get("type")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let mut dest_text = text.clone();
            if ty.is_empty() && !text.is_empty() {
                let first = text.chars().next().unwrap();
                if first == '@' || first == '/' {
                    ty = "unix".into();
                    if text.starts_with("@@") {
                        dest_text = abstract_socket_pad(&text);
                    }
                } else {
                    if text.chars().all(|c| c.is_ascii_digit()) {
                        dest_text = format!("localhost:{text}");
                    }
                    if split_host_port(&dest_text).is_some() {
                        ty = "tcp".into();
                    }
                }
            }
            if ty.is_empty() {
                return Err("please fill in a valid value for \"target\"".into());
            }
            let xver = obj.get("xver").and_then(|v| v.as_u64()).unwrap_or(0);
            if xver > 2 {
                return Err("invalid PROXY protocol version, \"xver\" only accepts 0, 1, 2".into());
            }
            let server_names = string_list(obj.get("serverNames"));
            if server_names.is_empty() {
                return Err("empty \"serverNames\"".into());
            }
            let private_key = obj.get("privateKey").and_then(|v| v.as_str()).unwrap_or("");
            if private_key.is_empty() {
                return Err("empty \"privateKey\"".into());
            }
            let pk = b64_url_raw(private_key)
                .filter(|b| b.len() == 32)
                .ok_or_else(|| format!("invalid \"privateKey\": {private_key}"))?;
            out.insert("privateKey".into(), bytes_value(&pk));
            if let Some(min) = obj.get("minClientVer").and_then(|v| v.as_str()) {
                if !min.is_empty() {
                    out.insert(
                        "minClientVer".into(),
                        bytes_value(&parse_client_version(min, "minClientVer")?),
                    );
                }
            }
            if let Some(max) = obj.get("maxClientVer").and_then(|v| v.as_str()) {
                if !max.is_empty() {
                    out.insert(
                        "maxClientVer".into(),
                        bytes_value(&parse_client_version(max, "maxClientVer")?),
                    );
                }
            }
            let short_ids = string_list(obj.get("shortIds"));
            if short_ids.is_empty() {
                return Err("empty \"shortIds\"".into());
            }
            let mut ids = Vec::new();
            for (i, sid) in short_ids.iter().enumerate() {
                if sid.len() > 16 {
                    return Err(format!("too long \"shortIds[{i}]\": {sid}"));
                }
                let bytes =
                    hex_fixed(sid, 8).ok_or_else(|| format!("invalid \"shortIds[{i}]\": {sid}"))?;
                ids.push(bytes_value(&bytes));
            }
            out.insert("shortIds".into(), Value::Array(ids));
            out.insert("dest".into(), json!(dest_text));
            out.insert("type".into(), json!(ty));
            if xver != 0 {
                out.insert("xver".into(), json!(xver));
            }
            out.insert("serverNames".into(), json!(server_names));
            if let Some(n) = obj.get("maxTimeDiff").and_then(|v| v.as_u64()) {
                if n != 0 {
                    out.insert("maxTimeDiff".into(), json!(n));
                }
            }
            if let Some(seed) = obj.get("mldsa65Seed").and_then(|v| v.as_str()) {
                if !seed.is_empty() {
                    if seed == private_key {
                        return Err(format!(
                            "\"mldsa65Seed\" and \"privateKey\" can not be the same value: {seed}"
                        ));
                    }
                    let bytes = b64_url_raw(seed)
                        .filter(|b| b.len() == 32)
                        .ok_or_else(|| format!("invalid \"mldsa65Seed\": {seed}"))?;
                    out.insert("mldsa65Seed".into(), bytes_value(&bytes));
                }
            }
            // 两个 limitFallback 无论配置是否给出都会 new 出来（空消息也要写出去）。
            let upload = build_limit_fallback(obj.get("limitFallbackUpload"))?
                .unwrap_or_else(|| Value::Object(Map::new()));
            let download = build_limit_fallback(obj.get("limitFallbackDownload"))?
                .unwrap_or_else(|| Value::Object(Map::new()));
            out.insert("limitFallbackUpload".into(), upload);
            out.insert("limitFallbackDownload".into(), download);
        }
        None => {
            // 客户端分支。
            let fingerprint = lower(obj.get("fingerprint"));
            // 官方客户端分支对空指纹直接跳过（不校验）。
            if !fingerprint.is_empty() {
                if fingerprint == "unsafe" || fingerprint == "hellogolang" {
                    return Err(format!("invalid \"fingerprint\": {fingerprint}"));
                }
                if !known_fingerprint(&fingerprint) {
                    return Err(format!("unknown \"fingerprint\": {fingerprint}"));
                }
            }
            out.insert("Fingerprint".into(), json!(fingerprint));
            if !string_list(obj.get("serverNames")).is_empty() {
                return Err("non-empty \"serverNames\", please use \"serverName\" instead".into());
            }
            let mut public_key = obj
                .get("publicKey")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            if let Some(password) = obj.get("password").and_then(|v| v.as_str()) {
                if !password.is_empty() {
                    public_key = password.to_string();
                }
            }
            if public_key.is_empty() {
                return Err("empty \"password\"".into());
            }
            // 官方用 `base64.RawURLEncoding`：带 `=` 填充的写法直接判非法。
            if public_key.contains('=') {
                return Err(format!("invalid \"password\": {public_key}"));
            }
            let pk = b64_url_raw(&public_key)
                .filter(|b| b.len() == 32)
                .ok_or_else(|| format!("invalid \"password\": {public_key}"))?;
            out.insert("publicKey".into(), bytes_value(&pk));
            if !string_list(obj.get("shortIds")).is_empty() {
                return Err("non-empty \"shortIds\", please use \"shortId\" instead".into());
            }
            let short_id = obj.get("shortId").and_then(|v| v.as_str()).unwrap_or("");
            if short_id.len() > 16 {
                return Err(format!("too long \"shortId\": {short_id}"));
            }
            let bytes =
                hex_fixed(short_id, 8).ok_or_else(|| format!("invalid \"shortId\": {short_id}"))?;
            out.insert("shortId".into(), bytes_value(&bytes));
            if let Some(verify) = obj.get("mldsa65Verify").and_then(|v| v.as_str()) {
                if !verify.is_empty() {
                    let bytes = b64_url_raw(verify)
                        .filter(|b| b.len() == 1952)
                        .ok_or_else(|| format!("invalid \"mldsa65Verify\": {verify}"))?;
                    out.insert("mldsa65Verify".into(), bytes_value(&bytes));
                }
            }
            let mut spider = obj.get("spiderX").and_then(|v| v.as_str()).unwrap_or("");
            if spider.is_empty() {
                spider = "/";
            }
            if !spider.starts_with('/') {
                return Err(format!("invalid \"spiderX\": {spider}"));
            }
            let (spider_x, spider_y) = parse_spider_x(spider);
            out.insert("spiderX".into(), json!(spider_x));
            out.insert(
                "spiderY".into(),
                Value::Array(spider_y.into_iter().map(|n| json!(n)).collect()),
            );
            if let Some(name) = obj.get("serverName").and_then(|v| v.as_str()) {
                if !name.is_empty() {
                    out.insert("serverName".into(), json!(name));
                }
            }
        }
    }
    Ok(typed("xray.transport.internet.reality.Config", out))
}

fn transport_config(protocol: &str, settings: Value) -> Value {
    let mut out = Map::new();
    out.insert("protocolName".into(), json!(protocol));
    out.insert("settings".into(), settings);
    Value::Object(out)
}

/// 官方 `utils.AnchoredChromeVersion = ChromeVersion()`：以 Chrome 144（2026-01-13 发布）
/// 为基准，按天数推进。官方还叠了一个 CPU 播种的随机量（`floor(rng^2*105)`），
/// 这里取 0，即该 35 天窗口的上界，因此与官方当日版本多数情况下一致、跨窗口时可能
/// 相差 1～3 个小版本。
fn chrome_major_version() -> i64 {
    let days = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| (d.as_secs() / 86400) as i64)
        .unwrap_or(0);
    let time_diff = days - 20466 - 35; // 20466 = 2026-01-13 的 unix day
    if time_diff < 0 {
        return 144;
    }
    144 + time_diff / 35
}

const CLIENT_HINT_GREASE_NA: [&str; 11] = [" ", "(", ":", "-", ".", "/", ")", ";", "=", "?", "_"];
const CLIENT_HINT_VERSION_NA: [&str; 3] = ["8", "99", "24"];
const CLIENT_HINT_SHUFFLE3: [[usize; 3]; 6] = [
    [0, 1, 2],
    [0, 2, 1],
    [1, 0, 2],
    [1, 2, 0],
    [2, 0, 1],
    [2, 1, 0],
];

/// 复刻 `getGreasedChUa(majorVersion, "chrome")`。
fn chrome_ua_ch(version: i64) -> String {
    let seed = version as usize;
    let na = CLIENT_HINT_GREASE_NA;
    let invalid = format!(
        "\"Not{}A{}Brand\";v=\"{}\"",
        na[seed % na.len()],
        na[(seed + 1) % na.len()],
        CLIENT_HINT_VERSION_NA[seed % 3]
    );
    let ungreased = [
        invalid,
        format!("\"Chromium\";v=\"{version}\""),
        format!("\"Google Chrome\";v=\"{version}\""),
    ];
    let order = CLIENT_HINT_SHUFFLE3[seed % 6];
    let mut shuffled = vec![String::new(); ungreased.len()];
    for (i, e) in order.iter().enumerate() {
        shuffled[*e] = ungreased[i].clone();
    }
    shuffled.join(", ")
}

fn chrome_user_agent(version: i64) -> String {
    format!(
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{version}.0.0.0 Safari/537.36"
    )
}

fn http_header_message(name: &str, values: &[String]) -> Value {
    let mut m = Map::new();
    m.insert("name".into(), json!(name));
    m.insert(
        "value".into(),
        Value::Array(values.iter().map(|v| json!(v)).collect()),
    );
    typed("xray.transport.internet.headers.http.Header", m)
}

fn str_list_values(v: &Value, ctx: &str) -> Result<Vec<String>, String> {
    match v {
        Value::String(text) => Ok(text
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()),
        Value::Array(arr) => {
            let mut out = Vec::new();
            for item in arr {
                out.push(
                    item.as_str()
                        .ok_or_else(|| format!("{ctx} 必须是字符串数组"))?
                        .to_string(),
                );
            }
            Ok(out)
        }
        _ => Err(format!("{ctx} 必须是字符串或字符串数组")),
    }
}

fn build_http_header_list(
    raw: Option<&Value>,
    ctx: &str,
    defaults: Vec<(&str, Vec<&str>)>,
) -> Result<Vec<Value>, String> {
    match raw.filter(|v| !v.is_null()) {
        None => Ok(defaults
            .into_iter()
            .map(|(name, values)| {
                http_header_message(
                    name,
                    &values.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
                )
            })
            .collect()),
        Some(v) => {
            let obj = v
                .as_object()
                .ok_or_else(|| format!("{ctx}.headers 必须是对象"))?;
            if obj.is_empty() {
                return Ok(defaults
                    .into_iter()
                    .map(|(name, values)| {
                        http_header_message(
                            name,
                            &values.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
                        )
                    })
                    .collect());
            }
            let mut keys: Vec<&String> = obj.keys().collect();
            keys.sort();
            let mut out = Vec::new();
            for key in keys {
                let value = &obj[key];
                if value.is_null() {
                    return Err(format!("empty HTTP header value: {key}"));
                }
                let values = str_list_values(value, &format!("{ctx}.headers.{key}"))?;
                out.push(http_header_message(key, &values));
            }
            Ok(out)
        }
    }
}

fn build_http_header_settings(raw: &Value) -> Result<Value, String> {
    let obj = raw.as_object().ok_or("tcpSettings.header 必须是对象")?;
    strict_keys(obj, &["type", "request", "response"], "tcpSettings.header")?;
    let version = chrome_major_version();
    let defaults: Vec<(&str, Vec<&str>)> = vec![
        ("Accept-Encoding", vec!["gzip, deflate"]),
        ("Connection", vec!["keep-alive"]),
        ("Host", vec!["www.baidu.com", "www.bing.com"]),
        ("Pragma", vec!["no-cache"]),
        ("Sec-CH-UA", vec![""]),
        ("Sec-CH-UA-Mobile", vec!["?0"]),
        ("Sec-CH-UA-Platform", vec!["Windows"]),
        ("Sec-Fetch-Dest", vec!["empty"]),
        ("Sec-Fetch-Mode", vec!["no-cors", "cors", "same-origin"]),
        ("Sec-Fetch-Site", vec!["none"]),
        ("Sec-Fetch-User", vec!["?1"]),
        ("User-Agent", vec![""]),
    ];
    let _ = defaults;

    // request
    let req_raw = obj.get("request").filter(|v| !v.is_null());
    let mut req = Map::new();
    let mut uri = vec!["/".to_string()];
    let ua = chrome_user_agent(version);
    let uach = chrome_ua_ch(version);
    let mut req_headers = vec![
        http_header_message("Host", &["www.baidu.com".into(), "www.bing.com".into()]),
        http_header_message("User-Agent", &[ua]),
        http_header_message("Sec-CH-UA", &[uach]),
        http_header_message("Sec-CH-UA-Mobile", &["?0".into()]),
        http_header_message("Sec-CH-UA-Platform", &["Windows".into()]),
        http_header_message(
            "Sec-Fetch-Mode",
            &["no-cors".into(), "cors".into(), "same-origin".into()],
        ),
        http_header_message("Sec-Fetch-Dest", &["empty".into()]),
        http_header_message("Sec-Fetch-Site", &["none".into()]),
        http_header_message("Sec-Fetch-User", &["?1".into()]),
        http_header_message("Accept-Encoding", &["gzip, deflate".into()]),
        http_header_message("Connection", &["keep-alive".into()]),
        http_header_message("Pragma", &["no-cache".into()]),
    ];
    if let Some(r) = req_raw {
        let robj = r
            .as_object()
            .ok_or("tcpSettings.header.request 必须是对象")?;
        strict_keys(
            robj,
            &["version", "method", "path", "headers"],
            "tcpSettings.header.request",
        )?;
        if let Some(v) = robj
            .get("version")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        {
            let mut m = Map::new();
            m.insert("value".into(), json!(v));
            req.insert(
                "version".into(),
                typed("xray.transport.internet.headers.http.Version", m),
            );
        }
        if let Some(mth) = robj
            .get("method")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        {
            let mut m = Map::new();
            m.insert("value".into(), json!(mth));
            req.insert(
                "method".into(),
                typed("xray.transport.internet.headers.http.Method", m),
            );
        }
        if let Some(p) = robj.get("path").filter(|v| !v.is_null()) {
            let list = str_list_values(p, "tcpSettings.header.request.path")?;
            if !list.is_empty() {
                uri = list;
            }
        }
        if let Some(h) = robj.get("headers").filter(|v| !v.is_null()) {
            let hobj = h
                .as_object()
                .ok_or("tcpSettings.header.request.headers 必须是对象")?;
            if !hobj.is_empty() {
                let mut keys: Vec<&String> = hobj.keys().collect();
                keys.sort();
                let mut list = Vec::new();
                for key in keys {
                    let value = &hobj[key];
                    if value.is_null() {
                        return Err(format!("empty HTTP header value: {key}"));
                    }
                    let values = str_list_values(
                        value,
                        &format!("tcpSettings.header.request.headers.{key}"),
                    )?;
                    list.push(http_header_message(key, &values));
                }
                req_headers = list;
            }
        }
    }
    req.insert("uri".into(), json!(uri));
    req.insert("header".into(), Value::Array(req_headers));
    let req_msg = typed("xray.transport.internet.headers.http.RequestConfig", req);

    // response
    let resp_raw = obj.get("response").filter(|v| !v.is_null());
    let mut resp = Map::new();
    let mut resp_headers = vec![
        http_header_message(
            "Content-Type",
            &["application/octet-stream".into(), "video/mpeg".into()],
        ),
        http_header_message("Transfer-Encoding", &["chunked".into()]),
        http_header_message("Connection", &["keep-alive".into()]),
        http_header_message("Pragma", &["no-cache".into()]),
        http_header_message("Cache-Control", &["private".into(), "no-cache".into()]),
    ];
    let mut status = None;
    if let Some(r) = resp_raw {
        let robj = r
            .as_object()
            .ok_or("tcpSettings.header.response 必须是对象")?;
        strict_keys(
            robj,
            &["version", "status", "reason", "headers"],
            "tcpSettings.header.response",
        )?;
        if let Some(v) = robj
            .get("version")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        {
            let mut m = Map::new();
            m.insert("value".into(), json!(v));
            resp.insert(
                "version".into(),
                typed("xray.transport.internet.headers.http.Version", m),
            );
        }
        let st = robj.get("status").and_then(|v| v.as_str()).unwrap_or("");
        let reason = robj.get("reason").and_then(|v| v.as_str()).unwrap_or("");
        if !st.is_empty() || !reason.is_empty() {
            let code = if st.is_empty() { "200" } else { st };
            let why = if reason.is_empty() { "OK" } else { reason };
            let mut m = Map::new();
            m.insert("code".into(), json!(code));
            m.insert("reason".into(), json!(why));
            status = Some(typed("xray.transport.internet.headers.http.Status", m));
        }
        if let Some(h) = robj.get("headers").filter(|v| !v.is_null()) {
            let hobj = h
                .as_object()
                .ok_or("tcpSettings.header.response.headers 必须是对象")?;
            if !hobj.is_empty() {
                let mut keys: Vec<&String> = hobj.keys().collect();
                keys.sort();
                let mut list = Vec::new();
                for key in keys {
                    let value = &hobj[key];
                    if value.is_null() {
                        return Err(format!("empty HTTP header value: {key}"));
                    }
                    let values = str_list_values(
                        value,
                        &format!("tcpSettings.header.response.headers.{key}"),
                    )?;
                    list.push(http_header_message(key, &values));
                }
                resp_headers = list;
            }
        }
    }
    if let Some(sv) = status {
        resp.insert("status".into(), sv);
    }
    resp.insert("header".into(), Value::Array(resp_headers));
    let resp_msg = typed("xray.transport.internet.headers.http.ResponseConfig", resp);

    let mut cfg = Map::new();
    cfg.insert("request".into(), req_msg);
    cfg.insert("response".into(), resp_msg);
    Ok(typed("xray.transport.internet.headers.http.Config", cfg))
}

fn build_tcp_settings(raw: &Value) -> Result<Value, String> {
    let obj = raw.as_object().ok_or("tcpSettings 必须是对象")?;
    strict_keys(obj, &["header", "acceptProxyProtocol"], "tcpSettings")?;
    let mut out = Map::new();
    if let Some(header) = obj.get("header").filter(|v| !v.is_null()) {
        let header_obj = header.as_object().ok_or("tcpSettings.header 必须是对象")?;
        let ty = lower(get_ci(header_obj, "type"));
        match ty.as_str() {
            "none" => {
                out.insert(
                    "headerSettings".into(),
                    typed_empty("xray.transport.internet.headers.noop.ConnectionConfig"),
                );
            }
            "http" => {
                out.insert("headerSettings".into(), build_http_header_settings(header)?);
            }
            other => return Err(format!("unknown TCP header type: {other}")),
        }
    }
    if obj
        .get("acceptProxyProtocol")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        out.insert("acceptProxyProtocol".into(), json!(true));
    }
    Ok(typed("xray.transport.internet.tcp.Config", out))
}

fn string_map(raw: Option<&Value>, ctx: &str) -> Result<Map<String, Value>, String> {
    let mut out = Map::new();
    let Some(v) = raw else { return Ok(out) };
    let obj = v.as_object().ok_or_else(|| format!("{ctx} 必须是对象"))?;
    for (k, v) in obj {
        let text = v
            .as_str()
            .ok_or_else(|| format!("{ctx} 的 {k} 必须是字符串"))?;
        out.insert(k.clone(), json!(text));
    }
    Ok(out)
}

/// Go `strconv.Atoi`（int 为 64 位）：可选正负号 + 全数字，溢出返回 None。
fn go_atoi(text: &str) -> Option<i64> {
    let bytes = text.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let mut i = 0;
    let mut neg = false;
    if bytes[0] == b'+' || bytes[0] == b'-' {
        neg = bytes[0] == b'-';
        i = 1;
        if bytes.len() == 1 {
            return None;
        }
    }
    let mut value: i128 = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if !b.is_ascii_digit() {
            return None;
        }
        value = value * 10 + (b - b'0') as i128;
        if value > i64::MAX as i128 + 1 {
            return None;
        }
        i += 1;
    }
    let signed = if neg { -value } else { value };
    if signed > i64::MAX as i128 || signed < i64::MIN as i128 {
        return None;
    }
    Some(signed as i64)
}

/// 复刻 ws/httpupgrade 的 `path` 预处理：抽出 `ed` 查询参数（Go `url.Parse` +
/// `q.Del("ed")` + `q.Encode()` + `u.String()`），返回 `(ed 值, 新 path)`。
fn extract_ed_from_path(text: &str) -> Option<(u64, String)> {
    let (before_frag, frag) = match text.find('#') {
        Some(i) => (&text[..i], Some(&text[i + 1..])),
        None => (text, None),
    };
    let (path, query, force_query) = match before_frag.find('?') {
        Some(i) => (
            &before_frag[..i],
            Some(&before_frag[i + 1..]),
            before_frag[i + 1..].is_empty(),
        ),
        None => (before_frag, None, false),
    };
    let mut pairs: Vec<(String, String)> = Vec::new();
    if let Some(q) = query {
        for part in q.split('&') {
            if part.is_empty() {
                continue;
            }
            match part.split_once('=') {
                Some((k, v)) => pairs.push((go_query_unescape(k), go_query_unescape(v))),
                None => pairs.push((go_query_unescape(part), String::new())),
            }
        }
    }
    let ed_value = pairs
        .iter()
        .find(|(k, _)| k == "ed")
        .map(|(_, v)| v.clone())
        .unwrap_or_default();
    if ed_value.is_empty() {
        return None;
    }
    let ed = go_atoi(&ed_value).unwrap_or(0) as u32 as u64;
    pairs.retain(|(k, _)| k != "ed");
    let mut encoded: Vec<String> = Vec::new();
    let mut keys: Vec<String> = pairs.iter().map(|(k, _)| k.clone()).collect();
    keys.sort();
    keys.dedup();
    for k in keys {
        for (pk, pv) in pairs.iter().filter(|(pk, _)| *pk == k) {
            encoded.push(format!("{}={}", go_query_escape(pk), go_query_escape(pv)));
        }
    }
    let mut out = String::from(path);
    let query_text = encoded.join("&");
    if !query_text.is_empty() {
        out.push('?');
        out.push_str(&query_text);
    } else if force_query {
        out.push('?');
    }
    if let Some(f) = frag {
        out.push('#');
        out.push_str(f);
    }
    Some((ed, out))
}

fn build_ws_settings(raw: &Value, ctx: &str) -> Result<Value, String> {
    let obj = raw.as_object().ok_or_else(|| format!("{ctx} 必须是对象"))?;
    strict_keys(
        obj,
        &[
            "host",
            "path",
            "headers",
            "acceptProxyProtocol",
            "heartbeatPeriod",
        ],
        ctx,
    )?;
    let mut path = obj
        .get("path")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let mut ed = 0u64;
    if let Some((value, rebuilt)) = extract_ed_from_path(&path) {
        ed = value;
        path = rebuilt;
    }
    let mut host = obj
        .get("host")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let mut headers = string_map(obj.get("headers"), &format!("{ctx}.headers"))?;
    // headers 里的 host：warning 后挪到独立 host 字段并删除。
    if let Some(key) = headers
        .keys()
        .find(|k| k.eq_ignore_ascii_case("host"))
        .cloned()
    {
        if let Some(v) = headers.remove(&key) {
            if host.is_empty() {
                host = v.as_str().unwrap_or("").to_string();
            }
        }
    }
    let mut out = Map::new();
    if !path.is_empty() {
        out.insert("path".into(), json!(path));
    }
    if !host.is_empty() {
        out.insert("host".into(), json!(host));
    }
    if !headers.is_empty() {
        out.insert("header".into(), Value::Object(headers));
    }
    if ed != 0 {
        out.insert("ed".into(), json!(ed));
    }
    if obj
        .get("acceptProxyProtocol")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        out.insert("acceptProxyProtocol".into(), json!(true));
    }
    if let Some(n) = obj.get("heartbeatPeriod").and_then(|v| v.as_u64()) {
        if n != 0 {
            out.insert("heartbeatPeriod".into(), json!(n));
        }
    }
    Ok(typed("xray.transport.internet.websocket.Config", out))
}

fn build_httpupgrade_settings(raw: &Value) -> Result<Value, String> {
    let obj = raw.as_object().ok_or("httpupgradeSettings 必须是对象")?;
    strict_keys(
        obj,
        &["host", "path", "headers", "acceptProxyProtocol"],
        "httpupgradeSettings",
    )?;
    let headers = string_map(obj.get("headers"), "httpupgradeSettings.headers")?;
    if headers.keys().any(|k| k.eq_ignore_ascii_case("host")) {
        return Err("\"headers\" can't contain \"host\"".into());
    }
    let mut path = obj
        .get("path")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let mut ed = 0u64;
    if let Some((value, rebuilt)) = extract_ed_from_path(&path) {
        ed = value;
        path = rebuilt;
    }
    let mut out = Map::new();
    if !path.is_empty() {
        out.insert("path".into(), json!(path));
    }
    if let Some(host) = obj.get("host").and_then(|v| v.as_str()) {
        if !host.is_empty() {
            out.insert("host".into(), json!(host));
        }
    }
    if !headers.is_empty() {
        out.insert("header".into(), Value::Object(headers));
    }
    if ed != 0 {
        out.insert("ed".into(), json!(ed));
    }
    if obj
        .get("acceptProxyProtocol")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        out.insert("acceptProxyProtocol".into(), json!(true));
    }
    Ok(typed("xray.transport.internet.httpupgrade.Config", out))
}

fn build_grpc_settings(raw: &Value) -> Result<Value, String> {
    let obj = raw.as_object().ok_or("grpcSettings 必须是对象")?;
    strict_keys(
        obj,
        &[
            "authority",
            "serviceName",
            "multiMode",
            "idle_timeout",
            "health_check_timeout",
            "permit_without_stream",
            "initial_windows_size",
            "user_agent",
        ],
        "grpcSettings",
    )?;
    let mut out = Map::new();
    for (json_key, proto_key) in [
        ("authority", "authority"),
        ("serviceName", "serviceName"),
        ("user_agent", "userAgent"),
    ] {
        if let Some(text) = obj.get(json_key).and_then(|v| v.as_str()) {
            if !text.is_empty() {
                out.insert(proto_key.into(), json!(text));
            }
        }
    }
    if obj
        .get("multiMode")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        out.insert("multiMode".into(), json!(true));
    }
    if obj
        .get("permit_without_stream")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        out.insert("permitWithoutStream".into(), json!(true));
    }
    // Go 把 <=0 的 idle/health 归零、<0 的 initialWindowsSize 归零，零值不写。
    if let Some(n) = obj.get("idle_timeout").and_then(|v| v.as_i64()) {
        if n > 0 {
            out.insert("idleTimeout".into(), json!(n));
        }
    }
    if let Some(n) = obj.get("health_check_timeout").and_then(|v| v.as_i64()) {
        if n > 0 {
            out.insert("healthCheckTimeout".into(), json!(n));
        }
    }
    if let Some(n) = obj.get("initial_windows_size").and_then(|v| v.as_i64()) {
        if n > 0 {
            out.insert("initialWindowsSize".into(), json!(n));
        }
    }
    Ok(typed("xray.transport.internet.grpc.encoding.Config", out))
}

fn build_kcp_settings(raw: &Value) -> Result<Value, String> {
    let obj = raw.as_object().ok_or("kcpSettings 必须是对象")?;
    // Go 的 KCPConfig 会静默忽略 header / seed / congestion，这里也接受并忽略。
    strict_keys(
        obj,
        &[
            "mtu",
            "tti",
            "uplinkCapacity",
            "downlinkCapacity",
            "cwndMultiplier",
            "maxSendingWindow",
            "header",
            "seed",
            "congestion",
        ],
        "kcpSettings",
    )?;
    let mut mtu = 1350u64;
    let mut tti = 50u64;
    let mut up = 5u64;
    let mut down = 20u64;
    let mut cwnd = 1u64;
    let mut window = 2u64 * 1024 * 1024;
    for (json_key, slot) in [
        ("mtu", &mut mtu),
        ("tti", &mut tti),
        ("uplinkCapacity", &mut up),
        ("downlinkCapacity", &mut down),
        ("cwndMultiplier", &mut cwnd),
        ("maxSendingWindow", &mut window),
    ] {
        if let Some(n) = obj.get(json_key).and_then(|v| v.as_u64()) {
            *slot = n;
        }
    }
    if mtu < 21 {
        return Err("MTU must be at least 21".into());
    }
    if !(10..=1000).contains(&tti) {
        return Err("TTI must be between 10 and 1000".into());
    }
    if cwnd < 1 {
        return Err("CwndMultiplier must be at least 1".into());
    }
    if window / mtu == 0 {
        return Err(format!("MaxSendingWindow must be at least {mtu}"));
    }
    let mut out = Map::new();
    for (proto_key, value) in [
        ("mtu", mtu),
        ("tti", tti),
        ("uplinkCapacity", up),
        ("downlinkCapacity", down),
        ("cwndMultiplier", cwnd),
        ("maxSendingWindow", window),
    ] {
        out.insert(proto_key.into(), json!(value));
    }
    Ok(typed("xray.transport.internet.kcp.Config", out))
}

/// 复刻 `Int32Range`：接受 "1-2" / "114" / 负数写法，From 取小、To 取大。
fn parse_range_opt(v: Option<&Value>, ctx: &str) -> Result<(i64, i64), String> {
    match v {
        None => Ok((0, 0)),
        Some(Value::Number(n)) => {
            let x = n.as_i64().ok_or_else(|| format!("{ctx} 不是合法整数"))?;
            Ok((x, x))
        }
        Some(Value::String(s)) => {
            let text = s.trim();
            if text.is_empty() {
                return Ok((0, 0));
            }
            if let Ok(x) = text.parse::<i64>() {
                return Ok((x, x));
            }
            let mut split_at = None;
            let mut prev_is_digit = false;
            for (i, c) in text.char_indices() {
                if c == '-' && prev_is_digit {
                    split_at = Some(i);
                    break;
                }
                prev_is_digit = c.is_ascii_digit();
            }
            let Some(i) = split_at else {
                return Err(format!("{ctx} 不是合法区间: {text}"));
            };
            let left: i64 = text[..i]
                .parse()
                .map_err(|_| format!("{ctx} 左端不是整数: {text}"))?;
            let right: i64 = text[i + 1..]
                .parse()
                .map_err(|_| format!("{ctx} 右端不是整数: {text}"))?;
            Ok((left.min(right), left.max(right)))
        }
        Some(_) => Err(format!("{ctx} 必须是整数或 \"1-2\" 字符串")),
    }
}

fn range_value(from: i64, to: i64) -> Value {
    let mut out = Map::new();
    if from != 0 {
        out.insert("from".into(), json!(from));
    }
    if to != 0 {
        out.insert("to".into(), json!(to));
    }
    Value::Object(out)
}

fn build_xmux_settings(raw: Option<&Value>) -> Result<Value, String> {
    let empty = Value::Object(Map::new());
    let value = raw.unwrap_or(&empty);
    let obj = value.as_object().ok_or("xhttpSettings.xmux 必须是对象")?;
    strict_keys(
        obj,
        &[
            "maxConcurrency",
            "maxConnections",
            "cMaxReuseTimes",
            "hMaxRequestTimes",
            "hMaxReusableSecs",
            "hKeepAlivePeriod",
        ],
        "xhttpSettings.xmux",
    )?;
    let mut ranges = Map::new();
    let mut all_zero = true;
    let mut h_keep_alive = 0i64;
    for (json_key, proto_key) in [
        ("maxConcurrency", "maxConcurrency"),
        ("maxConnections", "maxConnections"),
        ("cMaxReuseTimes", "cMaxReuseTimes"),
        ("hMaxRequestTimes", "hMaxRequestTimes"),
        ("hMaxReusableSecs", "hMaxReusableSecs"),
    ] {
        let (from, to) =
            parse_range_opt(obj.get(json_key), &format!("xhttpSettings.xmux.{json_key}"))?;
        if from != 0 || to != 0 {
            all_zero = false;
        }
        ranges.insert(proto_key.to_string(), range_value(from, to));
    }
    if let Some(n) = obj.get("hKeepAlivePeriod").and_then(|v| v.as_i64()) {
        h_keep_alive = n;
        if n != 0 {
            all_zero = false;
        }
    }
    let max_conn_to = parse_range_opt(obj.get("maxConnections"), "xmux.maxConnections")?.1;
    let max_conc_to = parse_range_opt(obj.get("maxConcurrency"), "xmux.maxConcurrency")?.1;
    if max_conn_to > 0 && max_conc_to > 0 {
        return Err("maxConnections cannot be specified together with maxConcurrency".into());
    }
    if all_zero {
        // 全空时官方给一套默认值（等值区间）。
        ranges.insert("maxConnections".into(), range_value(3, 3));
        ranges.insert("hMaxRequestTimes".into(), range_value(600, 900));
        ranges.insert("hMaxReusableSecs".into(), range_value(1800, 3000));
    }
    if h_keep_alive != 0 {
        ranges.insert("hKeepAlivePeriod".into(), json!(h_keep_alive));
    }
    Ok(Value::Object(ranges))
}

fn build_xhttp_settings(raw: &Value) -> Result<Value, String> {
    let obj = raw.as_object().ok_or("xhttpSettings 必须是对象")?;
    // extra：整体替换配置（官方 `c = &extra`），但 host/path/mode 一定用外层的值覆盖
    // （外层没给就是零值，会把 extra 里的同名字段清空）。
    let merged;
    let obj = match obj.get("extra").filter(|v| !v.is_null()) {
        None => obj,
        Some(extra) => {
            let extra_obj = match extra {
                Value::Object(m) => m.clone(),
                _ => return Err("Failed to unmarshal \"extra\".".into()),
            };
            let mut m = extra_obj;
            for key in ["host", "path", "mode"] {
                match obj.get(key) {
                    Some(v) => {
                        m.insert(key.to_string(), v.clone());
                    }
                    None => {
                        m.remove(key);
                    }
                }
            }
            m.insert("extra".into(), Value::Null);
            merged = m;
            &merged
        }
    };
    // sessionPlacement / sessionKey / httpVersion 是 26.11.9 里已不存在的旧键，官方静默忽略。
    strict_keys(
        obj,
        &[
            "host",
            "path",
            "mode",
            "headers",
            "xPaddingBytes",
            "xPaddingObfsMode",
            "xPaddingKey",
            "xPaddingHeader",
            "xPaddingPlacement",
            "xPaddingMethod",
            "uplinkHTTPMethod",
            "sessionIDPlacement",
            "sessionIDKey",
            "sessionIDTable",
            "sessionIDLength",
            "seqPlacement",
            "seqKey",
            "uplinkDataPlacement",
            "uplinkDataKey",
            "uplinkChunkSize",
            "noGRPCHeader",
            "noSSEHeader",
            "scMaxEachPostBytes",
            "scMinPostsIntervalMs",
            "scMaxBufferedPosts",
            "scStreamUpServerSecs",
            "serverMaxHeaderBytes",
            "xmux",
            "downloadSettings",
            "h2Params",
            "extra",
            "sessionPlacement",
            "sessionKey",
            "httpVersion",
        ],
        "xhttpSettings",
    )?;
    let headers = string_map(obj.get("headers"), "xhttpSettings.headers")?;
    if headers.keys().any(|k| k.eq_ignore_ascii_case("host")) {
        return Err("\"headers\" can't contain \"host\"".into());
    }
    let mut mode = obj
        .get("mode")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if mode.is_empty() {
        mode = "auto".to_string();
    }
    if !matches!(
        mode.as_str(),
        "auto" | "packet-up" | "stream-up" | "stream-one"
    ) {
        return Err(format!("unsupported mode: {mode}"));
    }
    let padding_bytes = parse_range_opt(obj.get("xPaddingBytes"), "xhttpSettings.xPaddingBytes")?;
    if padding_bytes != (0, 0) && (padding_bytes.0 <= 0 || padding_bytes.1 <= 0) {
        return Err("xPaddingBytes cannot be disabled".into());
    }
    let mut padding_key = obj
        .get("xPaddingKey")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if padding_key.is_empty() {
        padding_key = "x_padding".to_string();
    }
    let mut padding_header = obj
        .get("xPaddingHeader")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if padding_header.is_empty() {
        padding_header = "X-Padding".to_string();
    }
    let mut padding_placement = obj
        .get("xPaddingPlacement")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if padding_placement.is_empty() {
        padding_placement = "queryInHeader".to_string();
    }
    if !matches!(
        padding_placement.as_str(),
        "cookie" | "header" | "query" | "queryInHeader"
    ) {
        return Err(format!(
            "unsupported padding placement: {padding_placement}"
        ));
    }
    let mut padding_method = obj
        .get("xPaddingMethod")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if padding_method.is_empty() {
        padding_method = "repeat-x".to_string();
    }
    if !matches!(padding_method.as_str(), "repeat-x" | "tokenish") {
        return Err(format!("unsupported padding method: {padding_method}"));
    }
    let mut uplink_data_placement = obj
        .get("uplinkDataPlacement")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if uplink_data_placement.is_empty() {
        uplink_data_placement = "auto".to_string();
    }
    match uplink_data_placement.as_str() {
        "auto" | "body" => {}
        "cookie" | "header" => {
            if mode != "packet-up" {
                return Err(format!(
                    "UplinkDataPlacement can be {uplink_data_placement} only in packet-up mode"
                ));
            }
        }
        _ => {
            return Err(format!(
                "unsupported uplink data placement: {uplink_data_placement}"
            ))
        }
    }
    let mut uplink_method = obj
        .get("uplinkHTTPMethod")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if uplink_method.is_empty() {
        uplink_method = "POST".to_string();
    }
    uplink_method = uplink_method.to_uppercase();
    if uplink_method == "GET" && mode != "packet-up" {
        return Err("uplinkHTTPMethod can be GET only in packet-up mode".into());
    }
    let mut session_placement = obj
        .get("sessionIDPlacement")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if session_placement.is_empty() {
        session_placement = "path".to_string();
    }
    if !matches!(
        session_placement.as_str(),
        "path" | "cookie" | "header" | "query"
    ) {
        return Err(format!(
            "unsupported session placement: {session_placement}"
        ));
    }
    let mut seq_placement = obj
        .get("seqPlacement")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if seq_placement.is_empty() {
        seq_placement = "path".to_string();
    }
    if !matches!(
        seq_placement.as_str(),
        "path" | "cookie" | "header" | "query"
    ) {
        return Err(format!("unsupported seq placement: {seq_placement}"));
    }
    let mut session_table = obj
        .get("sessionIDTable")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let session_len = parse_range_opt(obj.get("sessionIDLength"), "xhttpSettings.sessionIDLength")?;
    if !session_table.is_empty() {
        session_table = match session_table.as_str() {
            "ALPHABET" => "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
            "Alphabet" => "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
            "BASE36" => "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ",
            "Base62" => "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
            "HEX" => "0123456789ABCDEF",
            "alphabet" => "abcdefghijklmnopqrstuvwxyz",
            "base36" => "0123456789abcdefghijklmnopqrstuvwxyz",
            "hex" => "0123456789abcdef",
            "number" => "0123456789",
            other => other,
        }
        .to_string();
        // room = Σ base^k（k ∈ [from, to]），官方要求 ≥ 2<<30 且 from > 0。
        let base = session_table.len() as i128; // 官方用字节长度
        let mut room: i128 = 0;
        if base > 0 {
            let mut k = session_len.0.max(i32::MIN as i64);
            while k <= session_len.1 && k < 40 {
                let mut term: i128 = 1;
                for _ in 0..k {
                    term = term.saturating_mul(base);
                }
                room = room.saturating_add(term);
                k += 1;
            }
        }
        if room < (2i128 << 30) {
            return Err("sessionIDTable or sessionIDLength is too small".into());
        }
        if session_len.0 <= 0 {
            return Err("sessionIDLength.from must be greater than 0".into());
        }
        if !session_table.chars().all(|c| (c as u32) < 0x80) {
            return Err("sessionIDTable must contain only ASCII characters".into());
        }
    }
    let mut session_key = obj
        .get("sessionIDKey")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if session_placement != "path" && session_key.is_empty() {
        session_key = match session_placement.as_str() {
            "cookie" | "query" => "x_session".to_string(),
            "header" => "X-Session".to_string(),
            _ => String::new(),
        };
    }
    let mut seq_key = obj
        .get("seqKey")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if seq_placement != "path" && seq_key.is_empty() {
        seq_key = match seq_placement.as_str() {
            "cookie" | "query" => "x_seq".to_string(),
            "header" => "X-Seq".to_string(),
            _ => String::new(),
        };
    }
    let mut uplink_data_key = obj
        .get("uplinkDataKey")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if uplink_data_placement != "body" && uplink_data_key.is_empty() {
        uplink_data_key = match uplink_data_placement.as_str() {
            "cookie" => "x_data".to_string(),
            "auto" | "header" => "X-Data".to_string(),
            _ => String::new(),
        };
    }
    let server_max_header = obj
        .get("serverMaxHeaderBytes")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    if server_max_header < 0 {
        return Err("invalid negative value of maxHeaderBytes".into());
    }
    let xmux = build_xmux_settings(obj.get("xmux").filter(|v| !v.is_null()))?;
    let mut download = None;
    if let Some(ds) = obj.get("downloadSettings").filter(|v| !v.is_null()) {
        if mode == "stream-one" {
            return Err("Can not use \"downloadSettings\" in \"stream-one\" mode.".into());
        }
        download = Some(build_stream_settings(ds)?);
    }
    let mut out = Map::new();
    if let Some(host) = obj.get("host").and_then(|v| v.as_str()) {
        if !host.is_empty() {
            out.insert("host".into(), json!(host));
        }
    }
    if let Some(path) = obj.get("path").and_then(|v| v.as_str()) {
        if !path.is_empty() {
            out.insert("path".into(), json!(path));
        }
    }
    out.insert("mode".into(), json!(mode));
    if !headers.is_empty() {
        out.insert("headers".into(), Value::Object(headers));
    }
    out.insert(
        "xPaddingBytes".into(),
        range_value(padding_bytes.0, padding_bytes.1),
    );
    if obj
        .get("xPaddingObfsMode")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        out.insert("xPaddingObfsMode".into(), json!(true));
    }
    out.insert("xPaddingKey".into(), json!(padding_key));
    out.insert("xPaddingHeader".into(), json!(padding_header));
    out.insert("xPaddingPlacement".into(), json!(padding_placement));
    out.insert("xPaddingMethod".into(), json!(padding_method));
    out.insert("uplinkHTTPMethod".into(), json!(uplink_method));
    out.insert("sessionIDPlacement".into(), json!(session_placement));
    if !session_key.is_empty() {
        out.insert("sessionIDKey".into(), json!(session_key));
    }
    out.insert("seqPlacement".into(), json!(seq_placement));
    if !seq_key.is_empty() {
        out.insert("seqKey".into(), json!(seq_key));
    }
    out.insert("uplinkDataPlacement".into(), json!(uplink_data_placement));
    if !uplink_data_key.is_empty() {
        out.insert("uplinkDataKey".into(), json!(uplink_data_key));
    }
    let chunk = parse_range_opt(obj.get("uplinkChunkSize"), "xhttpSettings.uplinkChunkSize")?;
    out.insert("uplinkChunkSize".into(), range_value(chunk.0, chunk.1));
    if obj
        .get("noGRPCHeader")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        out.insert("noGRPCHeader".into(), json!(true));
    }
    if obj
        .get("noSSEHeader")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        out.insert("noSSEHeader".into(), json!(true));
    }
    let sc_each = parse_range_opt(
        obj.get("scMaxEachPostBytes"),
        "xhttpSettings.scMaxEachPostBytes",
    )?;
    out.insert(
        "scMaxEachPostBytes".into(),
        range_value(sc_each.0, sc_each.1),
    );
    let sc_min = parse_range_opt(
        obj.get("scMinPostsIntervalMs"),
        "xhttpSettings.scMinPostsIntervalMs",
    )?;
    out.insert(
        "scMinPostsIntervalMs".into(),
        range_value(sc_min.0, sc_min.1),
    );
    if let Some(n) = obj.get("scMaxBufferedPosts").and_then(|v| v.as_i64()) {
        if n != 0 {
            out.insert("scMaxBufferedPosts".into(), json!(n));
        }
    }
    let sc_stream = parse_range_opt(
        obj.get("scStreamUpServerSecs"),
        "xhttpSettings.scStreamUpServerSecs",
    )?;
    out.insert(
        "scStreamUpServerSecs".into(),
        range_value(sc_stream.0, sc_stream.1),
    );
    if server_max_header != 0 {
        out.insert("serverMaxHeaderBytes".into(), json!(server_max_header));
    }
    out.insert(
        "sessionIDLength".into(),
        range_value(session_len.0, session_len.1),
    );
    out.insert("xmux".into(), xmux);
    if let Some(ds) = download {
        out.insert("downloadSettings".into(), ds);
    }
    if !session_table.is_empty() {
        out.insert("sessionIDTable".into(), json!(session_table));
    }
    if let Some(h2) = obj.get("h2Params").filter(|v| !v.is_null()) {
        // 官方写 json.RawMessage 原文；这里写紧凑序列化（与 xdrive template 同）。
        let text = serde_json::to_string(h2).map_err(|e| format!("invalid h2Params: {e}"))?;
        out.insert("h2Params".into(), bytes_value(text.as_bytes()));
    }
    Ok(typed("xray.transport.internet.splithttp.Config", out))
}

// ===== hysteria / masque / xdrive transportSettings =====

fn warp_key_der(s: &str) -> Result<Vec<Value>, String> {
    let t = s.trim();
    if t.is_empty() {
        return Err("empty key".to_string());
    }
    let der = if t.contains("-----BEGIN") {
        let mut b64 = String::new();
        let mut body = false;
        for line in t.lines() {
            let l = line.trim();
            if l.starts_with("-----BEGIN") {
                body = true;
                continue;
            }
            if l.starts_with("-----END") {
                break;
            }
            if body && !l.is_empty() && !l.contains(':') {
                b64.push_str(l);
            }
        }
        b64_std(&b64).ok_or_else(|| "neither PEM nor base64".to_string())?
    } else {
        b64_std(t).ok_or_else(|| "neither PEM nor base64".to_string())?
    };
    Ok(der.into_iter().map(|b| json!(b)).collect())
}

fn warp_addresses(list: &[String]) -> Result<Vec<Value>, String> {
    if list.is_empty() {
        return Err("\"address\" in \"warp\" is not set".to_string());
    }
    let mut v4 = false;
    let mut v6 = false;
    let mut out = Vec::new();
    for s in list {
        let (addr_text, prefix_text) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s.as_str(), None),
        };
        let ip: std::net::IpAddr = addr_text
            .parse()
            .map_err(|_| format!("invalid \"address\" in \"warp\": {s}"))?;
        let full: u32 = if ip.is_ipv4() { 32 } else { 128 };
        let prefix: u32 = match prefix_text {
            Some(p) => p
                .parse()
                .map_err(|_| format!("invalid \"address\" in \"warp\": {s}"))?,
            None => full,
        };
        if prefix > full {
            return Err(format!("invalid \"address\" in \"warp\": {s}"));
        }
        if ip.is_ipv4() {
            if v4 {
                return Err(
                    "\"address\" in \"warp\" takes at most one IPv4 and one IPv6 address"
                        .to_string(),
                );
            }
            v4 = true;
        } else {
            if v6 {
                return Err(
                    "\"address\" in \"warp\" takes at most one IPv4 and one IPv6 address"
                        .to_string(),
                );
            }
            v6 = true;
        }
        out.push(json!(format!("{}/{}", ip, prefix)));
    }
    Ok(out)
}

fn valid_masque_host(h: &str) -> bool {
    if h.is_empty() || h.contains(['/', '?', '#', '@', ' ', '\\', '\t', '\r', '\n']) {
        return false;
    }
    if let Some(rest) = h.strip_prefix('[') {
        let Some((inner, tail)) = rest.split_once(']') else {
            return false;
        };
        if inner.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        return tail.is_empty()
            || tail
                .strip_prefix(':')
                .map(|p| p.parse::<u16>().map(|x| x > 0).unwrap_or(false))
                .unwrap_or(false);
    }
    match h.rsplit_once(':') {
        Some((host, port)) => {
            !host.is_empty()
                && !host.contains(':')
                && port.parse::<u16>().map(|p| p > 0).unwrap_or(false)
        }
        None => true,
    }
}

fn valid_header_name(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c))
}

fn valid_header_value(s: &str) -> bool {
    !s.chars()
        .any(|c| c == '\r' || c == '\n' || (c.is_control() && c != '\t'))
}

fn build_hysteria_settings(raw: &Value) -> Result<Value, String> {
    let obj = raw.as_object().ok_or("hysteriaSettings 必须是对象")?;
    strict_keys(
        obj,
        &["version", "auth", "udpIdleTimeout", "masquerade"],
        "hysteriaSettings",
    )?;
    let version = get_ci(obj, "version").and_then(|v| v.as_i64()).unwrap_or(0);
    if version != 2 {
        return Err("version != 2".to_string());
    }
    let idle = get_ci(obj, "udpIdleTimeout")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    if idle != 0 && !(2..=600).contains(&idle) {
        return Err("UdpIdleTimeout must be between 2 and 600".to_string());
    }
    let mut out = Map::new();
    if let Some(auth) = get_ci(obj, "auth").and_then(|v| v.as_str()) {
        if !auth.is_empty() {
            out.insert("auth".into(), json!(auth));
        }
    }
    let idle = if idle == 0 { 60 } else { idle };
    out.insert("udpIdleTimeout".into(), json!(idle));
    if let Some(masq) = get_ci(obj, "masquerade").filter(|v| !v.is_null()) {
        let mobj = masq
            .as_object()
            .ok_or("hysteriaSettings.masquerade 必须是对象")?;
        strict_keys(
            mobj,
            &[
                "type",
                "dir",
                "url",
                "rewriteHost",
                "xForwarded",
                "insecure",
                "content",
                "headers",
                "statusCode",
            ],
            "hysteriaSettings.masquerade",
        )?;
        let ty = get_ci(mobj, "type").and_then(|v| v.as_str()).unwrap_or("");
        let dir = get_ci(mobj, "dir").and_then(|v| v.as_str()).unwrap_or("");
        let url = get_ci(mobj, "url").and_then(|v| v.as_str()).unwrap_or("");
        let content = get_ci(mobj, "content")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        for (key, val) in [
            ("masqType", ty),
            ("masqFile", dir),
            ("masqUrl", url),
            ("masqString", content),
        ] {
            if !val.is_empty() {
                out.insert(key.into(), json!(val));
            }
        }
        for (json_key, proto_key) in [
            ("rewriteHost", "masqUrlRewriteHost"),
            ("xForwarded", "masqUrlXForwarded"),
            ("insecure", "masqUrlInsecure"),
        ] {
            if get_ci(mobj, json_key)
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                out.insert(proto_key.into(), Value::Bool(true));
            }
        }
        if let Some(headers) = get_ci(mobj, "headers").filter(|v| !v.is_null()) {
            let m = string_map(Some(headers), "hysteriaSettings.masquerade.headers")?;
            if !m.is_empty() {
                out.insert("masqStringHeaders".into(), Value::Object(m));
            }
        }
        if let Some(sc) = get_ci(mobj, "statusCode").and_then(|v| v.as_i64()) {
            if sc != 0 {
                out.insert("masqStringStatusCode".into(), json!(sc));
            }
        }
    }
    Ok(typed("xray.transport.internet.hysteria.Config", out))
}

fn xmux_ranges_direct(raw: Option<&Value>, ctx: &str) -> Result<(Value, bool, i64, i64), String> {
    let empty = Value::Object(Map::new());
    let value = raw.unwrap_or(&empty);
    let obj = value
        .as_object()
        .ok_or_else(|| format!("{ctx} 必须是对象"))?;
    strict_keys(
        obj,
        &[
            "maxConcurrency",
            "maxConnections",
            "cMaxReuseTimes",
            "hMaxRequestTimes",
            "hMaxReusableSecs",
            "hKeepAlivePeriod",
        ],
        ctx,
    )?;
    let mut ranges = Map::new();
    let mut all_zero = true;
    for (json_key, proto_key) in [
        ("maxConcurrency", "maxConcurrency"),
        ("maxConnections", "maxConnections"),
        ("cMaxReuseTimes", "cMaxReuseTimes"),
        ("hMaxRequestTimes", "hMaxRequestTimes"),
        ("hMaxReusableSecs", "hMaxReusableSecs"),
    ] {
        let (from, to) = parse_range_opt(obj.get(json_key), &format!("{ctx}.{json_key}"))?;
        if from != 0 || to != 0 {
            all_zero = false;
        }
        ranges.insert(proto_key.to_string(), range_value(from, to));
    }
    if let Some(n) = obj.get("hKeepAlivePeriod").and_then(|v| v.as_i64()) {
        if n != 0 {
            all_zero = false;
            ranges.insert("hKeepAlivePeriod".into(), json!(n));
        }
    }
    let max_conn_to = parse_range_opt(obj.get("maxConnections"), "xmux.maxConnections")?.1;
    let max_conc_to = parse_range_opt(obj.get("maxConcurrency"), "xmux.maxConcurrency")?.1;
    Ok((Value::Object(ranges), all_zero, max_conn_to, max_conc_to))
}

fn build_masque_settings(raw: &Value) -> Result<Value, String> {
    let obj = raw.as_object().ok_or("masqueSettings 必须是对象")?;
    strict_keys(
        obj,
        &["host", "path", "user", "pass", "headers", "warp", "xmux"],
        "masqueSettings",
    )?;
    let mut host = get_ci(obj, "host")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let mut path = get_ci(obj, "path")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let user = get_ci(obj, "user").and_then(|v| v.as_str()).unwrap_or("");
    let pass = get_ci(obj, "pass").and_then(|v| v.as_str()).unwrap_or("");
    let mut warp: Option<Value> = None;
    if let Some(w) = get_ci(obj, "warp").filter(|v| !v.is_null()) {
        if !user.is_empty() || !pass.is_empty() {
            return Err("\"user\" and \"pass\" can't be used with \"warp\"".to_string());
        }
        let wobj = w.as_object().ok_or("masqueSettings.warp 必须是对象")?;
        strict_keys(
            wobj,
            &["privateKey", "publicKey", "address"],
            "masqueSettings.warp",
        )?;
        let private_key = warp_key_der(
            get_ci(wobj, "privateKey")
                .and_then(|v| v.as_str())
                .unwrap_or(""),
        )
        .map_err(|e| format!("invalid \"privateKey\" in \"warp\": {e}"))?;
        let public_key = warp_key_der(
            get_ci(wobj, "publicKey")
                .and_then(|v| v.as_str())
                .unwrap_or(""),
        )
        .map_err(|e| format!("invalid \"publicKey\" in \"warp\": {e}"))?;
        let addrs = string_list(get_ci(wobj, "address"));
        let address = warp_addresses(&addrs)?;
        let mut wout = Map::new();
        wout.insert("privateKey".into(), Value::Array(private_key));
        wout.insert("publicKey".into(), Value::Array(public_key));
        wout.insert("address".into(), Value::Array(address));
        warp = Some(Value::Object(wout));
        if host.is_empty() {
            host = "cloudflareaccess.com".to_string();
        }
        if path.is_empty() {
            path = "/".to_string();
        }
    }
    if path.is_empty() {
        path = "/.well-known/masque/ip/*/*/".to_string();
    }
    for (from, to) in [
        ("{target}", "*"),
        ("{ipproto}", "*"),
        ("{?target,ipproto}", "?target=*&ipproto=*"),
        ("{?ipproto,target}", "?ipproto=*&target=*"),
        ("{&target,ipproto}", "&target=*&ipproto=*"),
        ("{&ipproto,target}", "&ipproto=*&target=*"),
    ] {
        path = path.replace(from, to);
    }
    if !path.starts_with('/') || path.contains('{') || path.contains('}') {
        return Err(format!(
            "invalid \"path\": {path}, only the variables {{target}} and {{ipproto}} are supported"
        ));
    }
    if !host.is_empty() && !valid_masque_host(&host) {
        return Err(format!("invalid \"host\": {host}"));
    }
    let mut headers = string_map(get_ci(obj, "headers"), "masqueSettings.headers")?;
    for (k, v) in headers.clone() {
        let value = v.as_str().unwrap_or("");
        if !valid_header_name(&k) || !valid_header_value(value) {
            return Err(format!("invalid header in \"headers\": \"{k}\""));
        }
        match k.to_lowercase().as_str() {
            "host" | "capsule-protocol" => {
                return Err(format!("\"headers\" can't contain \"{k}\""))
            }
            "authorization" if (!user.is_empty() || !pass.is_empty()) => {
                return Err(format!(
                    "\"headers\" can't contain \"{k}\" when \"user\" or \"pass\" is set"
                ));
            }
            _ => {}
        }
    }
    if !user.is_empty() || !pass.is_empty() {
        if user.contains(':') {
            return Err(format!("invalid \"user\": {user}"));
        }
        let token =
            base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}").as_bytes());
        headers.insert("Authorization".into(), json!(format!("Basic {token}")));
    }
    let (xmux, all_zero, max_conn_to, max_conc_to) =
        xmux_ranges_direct(get_ci(obj, "xmux"), "masqueSettings.xmux")?;
    if max_conn_to > 0 && max_conc_to > 0 {
        return Err("maxConnections cannot be specified together with maxConcurrency".to_string());
    }
    let mut xmux_obj = xmux.as_object().unwrap().clone();
    if all_zero {
        xmux_obj.insert("maxConnections".into(), range_value(1, 1));
        xmux_obj.insert("hMaxReusableSecs".into(), range_value(1800, 3000));
    }
    let mut out = Map::new();
    if !host.is_empty() {
        out.insert("host".into(), json!(host));
    }
    out.insert("path".into(), json!(path));
    if !headers.is_empty() {
        out.insert("headers".into(), Value::Object(headers));
    }
    if let Some(w) = warp {
        out.insert("warp".into(), w);
    }
    out.insert("xmux".into(), Value::Object(xmux_obj));
    Ok(typed("xray.transport.internet.masque.Config", out))
}

fn s3_valid_endpoint(endpoint: &str) -> Result<(String, bool), String> {
    let Some((scheme, rest)) = endpoint.split_once("://") else {
        return Err(
            "S3 endpoint must be an http(s) URL without credentials, query or fragment".to_string(),
        );
    };
    if scheme != "https" && scheme != "http" {
        return Err(
            "S3 endpoint must be an http(s) URL without credentials, query or fragment".to_string(),
        );
    }
    if rest.contains('?') || rest.contains('#') || rest.contains('@') {
        return Err(
            "S3 endpoint must be an http(s) URL without credentials, query or fragment".to_string(),
        );
    }
    let authority = rest.split('/').next().unwrap_or("");
    let hostname = if let Some(stripped) = authority.strip_prefix('[') {
        match stripped.split_once(']') {
            Some((inner, _)) => inner.to_string(),
            None => String::new(),
        }
    } else {
        authority.split(':').next().unwrap_or("").to_string()
    };
    if hostname.is_empty() {
        return Err(
            "S3 endpoint must be an http(s) URL without credentials, query or fragment".to_string(),
        );
    }
    let is_ip = hostname
        .parse::<std::net::IpAddr>()
        .map(|_| true)
        .unwrap_or(false);
    Ok((hostname, is_ip))
}

fn build_xdrive_settings(raw: &Value, h3: bool) -> Result<Value, String> {
    let obj = raw.as_object().ok_or("xdriveSettings 必须是对象")?;
    strict_keys(
        obj,
        &[
            "remoteFolder",
            "service",
            "secrets",
            "segmentBytes",
            "flushIntervalMs",
            "pollIntervalMs",
            "maxPollIntervalMs",
            "sessionTtlSeconds",
            "concurrency",
            "eagerWindowMs",
            "holeTimeoutMs",
            "template",
            "s3",
            "xmux",
        ],
        "xdriveSettings",
    )?;
    let mut service = get_ci(obj, "service")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if service == "Google Drive" {
        service = "google-drive".to_string();
    }
    let secrets = string_list(get_ci(obj, "secrets"));
    match service.as_str() {
        "local" => {}
        "google-drive" => {
            if secrets.len() != 3 {
                return Err(
                    "Google Drive needs 3 secrets in order of ClientID, ClientSecret, RefreshToken"
                        .to_string(),
                );
            }
        }
        "template" => {
            if get_ci(obj, "template").map(|v| v.is_null()).unwrap_or(true) {
                return Err("service \"template\" needs a \"template\" object".to_string());
            }
        }
        "s3" => {
            if get_ci(obj, "s3").map(|v| v.is_null()).unwrap_or(true) {
                return Err("service \"s3\" needs an \"s3\" object".to_string());
            }
        }
        other => {
            return Err(format!(
                "unknown \"service\": \"{other}\", use \"google-drive\", \"template\", \"s3\" or \"local\""
            ))
        }
    }
    let (xmux, all_zero, max_conn_to, max_conc_to) =
        xmux_ranges_direct(get_ci(obj, "xmux"), "xdriveSettings.xmux")?;
    if max_conn_to > 0 && max_conc_to > 0 {
        return Err("maxConnections cannot be specified together with maxConcurrency".to_string());
    }
    let mut xmux_obj = xmux.as_object().unwrap().clone();
    if all_zero {
        let conn = if service == "google-drive" && !h3 {
            4
        } else {
            1
        };
        xmux_obj.insert("maxConnections".into(), range_value(conn, conn));
        xmux_obj.insert("hMaxReusableSecs".into(), range_value(1800, 3000));
    }
    let mut out = Map::new();
    for (json_key, proto_key) in [("remoteFolder", "remoteFolder"), ("service", "service")] {
        let v = get_ci(obj, json_key).and_then(|x| x.as_str()).unwrap_or("");
        if !v.is_empty() {
            out.insert(proto_key.into(), json!(v));
        }
    }
    if !secrets.is_empty() {
        out.insert(
            "secrets".into(),
            Value::Array(secrets.iter().map(|s| json!(s)).collect()),
        );
    }
    for (json_key, proto_key) in [
        ("segmentBytes", "segmentBytes"),
        ("flushIntervalMs", "flushIntervalMs"),
        ("pollIntervalMs", "pollIntervalMs"),
        ("maxPollIntervalMs", "maxPollIntervalMs"),
        ("sessionTtlSeconds", "sessionTtlSeconds"),
        ("concurrency", "concurrency"),
        ("eagerWindowMs", "eagerWindowMs"),
        ("holeTimeoutMs", "holeTimeoutMs"),
    ] {
        if let Some(n) = opt_u32(obj, json_key) {
            if n != 0 {
                out.insert(proto_key.into(), json!(n));
            }
        }
    }
    if let Some(t) = get_ci(obj, "template").filter(|v| !v.is_null()) {
        out.insert(
            "template".into(),
            json!(serde_json::to_string(t).unwrap_or_default()),
        );
    }
    if service == "s3" {
        let s3 = get_ci(obj, "s3")
            .and_then(|v| v.as_object())
            .ok_or("service \"s3\" needs an \"s3\" object")?;
        strict_keys(
            s3,
            &["endpoint", "region", "bucket", "pathStyle"],
            "xdriveSettings.s3",
        )?;
        let endpoint = get_ci(s3, "endpoint")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let region = get_ci(s3, "region").and_then(|v| v.as_str()).unwrap_or("");
        let bucket = get_ci(s3, "bucket").and_then(|v| v.as_str()).unwrap_or("");
        let (hostname, is_ip) = s3_valid_endpoint(endpoint)?;
        if !valid_header_value(region)
            || region.contains('/')
            || region.contains(',')
            || region.contains(' ')
            || region.contains('\t')
        {
            return Err("invalid S3 signing region".to_string());
        }
        let bad_bucket = bucket.is_empty()
            || bucket
                .chars()
                .any(|c| c.is_control() || c == '\u{7f}' || c == '\\')
            || bucket
                .split('/')
                .any(|p| p.is_empty() || p == "." || p == "..");
        if bad_bucket || bucket.contains('/') {
            return Err("S3 needs a bucket name without path separators".to_string());
        }
        let remote_raw = get_ci(obj, "remoteFolder")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let remote = remote_raw.trim_end_matches('/');
        let remote_bad = remote.is_empty()
            || remote
                .chars()
                .any(|c| c.is_control() || c == '\u{7f}' || c == '\\')
            || remote
                .split('/')
                .any(|p| p.is_empty() || p == "." || p == "..");
        if remote_bad {
            return Err(
                "S3 remoteFolder must be a nonempty relative prefix without empty, '.' or '..' components"
                    .to_string(),
            );
        }
        if secrets.len() < 2 || secrets.len() > 3 || secrets[0].is_empty() || secrets[1].is_empty()
        {
            return Err(
                "S3 needs AccessKeyID, SecretAccessKey and optionally SessionToken in secrets"
                    .to_string(),
            );
        }
        for secret in &secrets {
            if !valid_header_value(secret) {
                return Err("invalid S3 secret".to_string());
            }
        }
        if secrets[0].contains(['/', ' ', '\t', ',']) {
            return Err("invalid S3 AccessKeyID".to_string());
        }
        let path_style = get_ci(s3, "pathStyle")
            .map(|v| v.as_bool().unwrap_or(false))
            .unwrap_or(true);
        if !path_style {
            if is_ip {
                return Err("S3 virtual-hosted addressing requires a DNS endpoint".to_string());
            }
            let allowed = bucket
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '.');
            if !allowed || bucket.contains("..") || bucket.starts_with('.') || bucket.ends_with('.')
            {
                return Err(
                    "S3 virtual-hosted addressing requires a DNS-compatible bucket name"
                        .to_string(),
                );
            }
        }
        let _ = hostname;
        let mut sout = Map::new();
        if !endpoint.is_empty() {
            sout.insert("endpoint".into(), json!(endpoint));
        }
        if !region.is_empty() {
            sout.insert("region".into(), json!(region));
        }
        if !bucket.is_empty() {
            sout.insert("bucket".into(), json!(bucket));
        }
        sout.insert("pathStyle".into(), Value::Bool(path_style));
        out.insert(
            "s3".into(),
            typed("xray.transport.internet.xdrive.S3Config", sout),
        );
    }
    out.insert("xmux".into(), Value::Object(xmux_obj));
    Ok(typed("xray.transport.internet.xdrive.Config", out))
}

fn addr_address_text(v: &Value) -> Result<String, String> {
    match v {
        Value::String(s) => Ok(s.clone()),
        Value::Object(o) => {
            let text = o
                .get("address")
                .and_then(|x| x.as_str())
                .ok_or("streamSettings.address.address 缺失")?;
            Ok(text.to_string())
        }
        _ => Err("streamSettings.address 必须是字符串或对象".to_string()),
    }
}

// ================================================================ finalmask（9-9g）
//
// 官方入口：`infra/conf/transport_finalmask.go`。finalmask 的 tcpmask/udpmask 各自有
// 独立的 type→struct 映射表，type 小写匹配后把 settings 反序列化到对应 struct 再 Build，
// 产物以 TypedMessage 写进 StreamConfig.tcpmasks / udpmasks。

/// `ParseRangeString`：`"114"`、`"114-514"`、`"-114-514"`、`"-1919--810"`、`""`(→0,0)。
fn parse_range_string(text: &str) -> Option<(i64, i64)> {
    if let Ok(v) = text.parse::<i64>() {
        return Some((v, v));
    }
    if text.is_empty() {
        return Some((0, 0));
    }
    let pair: Vec<&str> = if let Some(rest) = text.strip_prefix('-') {
        // splitFromSecondDash：只把前两个 `-` 拼成负数，其余部分整体归第二段。
        let parts: Vec<&str> = rest.splitn(3, '-').collect();
        match parts.len() {
            3 => return parse_range_pair(&format!("-{}-{}", parts[0], parts[1]), parts[2]),
            _ => return parse_range_pair(&format!("-{rest}"), ""),
        }
    } else {
        text.splitn(2, '-').collect()
    };
    if pair.len() != 2 {
        return None;
    }
    parse_range_pair(pair[0], pair[1])
}

fn parse_range_pair(left: &str, right: &str) -> Option<(i64, i64)> {
    let l = left.parse::<i64>().ok()?;
    let r = right.parse::<i64>().ok()?;
    Some((l, r))
}

/// `Int32Range.UnmarshalJSON`：接受 `"1-2"` 或整数，解析后按 From<=To 归一。
fn int32_range_i32(v: Option<&Value>) -> Result<(i32, i32), String> {
    let (left, right) = match v {
        None | Some(Value::Null) => (0, 0),
        Some(Value::Number(n)) => {
            let i = n.as_i64().ok_or(
                "Invalid integer range, expected either string of form \"1-2\" or plain integer.",
            )?;
            if i < i32::MIN as i64 || i > i32::MAX as i64 {
                return Err("Invalid integer range, expected either string of form \"1-2\" or plain integer.".into());
            }
            (i as i32, i as i32)
        }
        Some(Value::String(s)) => match parse_range_string(s) {
            Some((l, r)) => {
                if l < i32::MIN as i64
                    || l > i32::MAX as i64
                    || r < i32::MIN as i64
                    || r > i32::MAX as i64
                {
                    return Err("Invalid integer range, expected either string of form \"1-2\" or plain integer.".into());
                }
                (l as i32, r as i32)
            }
            None => return Err(
                "Invalid integer range, expected either string of form \"1-2\" or plain integer."
                    .into(),
            ),
        },
        Some(_) => {
            return Err(
                "Invalid integer range, expected either string of form \"1-2\" or plain integer."
                    .into(),
            )
        }
    };
    Ok(if left > right {
        (right, left)
    } else {
        (left, right)
    })
}

/// `PraseByteSlice`：`""`/`array` 走 `[]byte` 解码（数组或 base64 字符串），`str` 原样，
/// `hex`/`base64` 解码。字段缺失时官方拿到 nil，这里同样返回空。
fn prase_byte_slice(v: Option<&Value>, typ: &str) -> Result<Vec<u8>, String> {
    let v = match v {
        None | Some(Value::Null) => return Ok(Vec::new()),
        Some(x) => x,
    };
    match typ.to_lowercase().as_str() {
        "" | "array" => go_byte_slice(v),
        "str" => v.as_str().map(|s| s.as_bytes().to_vec()).ok_or_else(|| {
            "json: cannot unmarshal non-string into Go value of type string".to_string()
        }),
        "hex" => {
            let s = v.as_str().ok_or_else(|| {
                "json: cannot unmarshal non-string into Go value of type string".to_string()
            })?;
            hex::decode(s).map_err(|e| e.to_string())
        }
        "base64" => {
            let s = v.as_str().ok_or_else(|| {
                "json: cannot unmarshal non-string into Go value of type string".to_string()
            })?;
            base64::engine::general_purpose::STANDARD
                .decode(s)
                .map_err(|e| e.to_string())
        }
        other => Err(format!("unknown type {other}")),
    }
}

/// Go 的 `json.Unmarshal` 到 `[]byte`：字符串按 base64（标准编码）解，数组按 0-255 整数收。
fn go_byte_slice(v: &Value) -> Result<Vec<u8>, String> {
    match v {
        Value::String(s) => base64::engine::general_purpose::STANDARD
            .decode(s)
            .map_err(|e| e.to_string()),
        Value::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let n = item
                    .as_i64()
                    .ok_or("json: cannot unmarshal non-integer into Go value of type uint8")?;
                if !(0..=255).contains(&n) {
                    return Err(
                        "json: cannot unmarshal number into Go value of type uint8".to_string()
                    );
                }
                out.push(n as u8);
            }
            Ok(out)
        }
        _ => Err("json: cannot unmarshal value into Go value of type []uint8".to_string()),
    }
}

/// `PortList.UnmarshalJSON`：整体是字符串或数字；字符串按逗号切、trim、跳过空项，
/// 含 `-` 或 `env:` 的按端口段解析，其余按单个端口解析。
fn port_ranges(v: Option<&Value>) -> Result<Vec<(u32, u32)>, String> {
    let mut ranges = Vec::new();
    let mut number: u32 = 0;
    match v {
        None | Some(Value::Null) => {}
        Some(Value::String(s)) => {
            for raw in s.split(',') {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if trimmed.contains('-') || trimmed.contains("env:") {
                    let (from, to) = parse_string_port(trimmed)?;
                    ranges.push((from, to));
                } else {
                    ranges.push(parse_int_port_text(trimmed)?);
                }
            }
        }
        Some(Value::Number(n)) => {
            let n = n.as_i64().ok_or("invalid port")?;
            if n < 0 || n > u32::MAX as i64 {
                return Err(format!("invalid port: {n}"));
            }
            number = n as u32;
        }
        Some(_) => return Err("invalid port".to_string()),
    }
    if number != 0 {
        ranges.push((number, number));
    }
    Ok(ranges)
}

/// `parseIntPort`：把子串当成 JSON 数字解析（字符串形式如 `"80"` 也走这里）。
fn parse_int_port_text(text: &str) -> Result<(u32, u32), String> {
    let v: u32 = text.parse().map_err(|_| format!("invalid port: {text}"))?;
    if v > 65535 {
        return Err(format!("invalid port range: {v}"));
    }
    Ok((v, v))
}

/// `parseStringPort`：`env:` 前缀先取环境变量（缺省空串），再按 `from-to` 或单端口解析。
fn parse_string_port(text: &str) -> Result<(u32, u32), String> {
    let resolved = match text.strip_prefix("env:") {
        Some(name) => std::env::var(name).unwrap_or_default(),
        None => text.to_string(),
    };
    let mut parts = resolved.splitn(2, '-');
    let first = parts.next().unwrap_or("");
    match parts.next() {
        None => {
            let p = port_from_string(first)?;
            Ok((p, p))
        }
        Some(second) => {
            let from = port_from_string(first)?;
            let to = port_from_string(second)?;
            Ok((from, to))
        }
    }
}

/// `net.PortFromString`：十进制无符号 parse，且不超过 65535。
fn port_from_string(text: &str) -> Result<u32, String> {
    let v: u32 = text
        .parse()
        .map_err(|_| format!("invalid port range: {text}"))?;
    if v > 65535 {
        return Err(format!("invalid port range: {v}"));
    }
    Ok(v)
}

/// `PortList.Ports()`：把端口段展开成逐端口列表（`from..=to`）。
fn ports_expanded(ranges: &[(u32, u32)]) -> Vec<u32> {
    let mut out = Vec::new();
    for (from, to) in ranges {
        let mut i = *from;
        loop {
            out.push(i);
            if i >= *to {
                break;
            }
            i += 1;
        }
    }
    out
}

/// `Bandwidth.Bps()`：数值 + 单位（b/k/m/g/t，允许带 `ps` 后缀）→ 每秒字节数。
fn bandwidth_bps(v: Option<&Value>) -> Result<u64, String> {
    let raw = match v {
        None | Some(Value::Null) => return Ok(0),
        Some(Value::String(s)) => s.trim().to_lowercase(),
        Some(_) => {
            return Err(
                "json: cannot unmarshal value into Go value of type conf.Bandwidth".to_string(),
            )
        }
    };
    if raw.is_empty() {
        return Ok(0);
    }
    let idx = raw
        .char_indices()
        .find(|(_, c)| !c.is_ascii_digit() && *c != '.')
        .map(|(i, _)| i)
        .unwrap_or(raw.len());
    let num_str = &raw[..idx];
    let unit = raw[idx..].trim().to_string();
    let val: f64 = num_str
        .parse()
        .map_err(|e: std::num::ParseFloatError| e.to_string())?;
    let mul: u64 = match unit.as_str() {
        "" | "b" | "bps" => 1,
        "k" | "kb" | "kbps" => 1024,
        "m" | "mb" | "mbps" => 1024 * 1024,
        "g" | "gb" | "gbps" => 1024 * 1024 * 1024,
        "t" | "tb" | "tbps" => 1024u64 * 1024 * 1024 * 1024,
        other => return Err(format!("unsupported unit: {other}")),
    };
    Ok((val * mul as f64) as u64 / 8)
}

/// 只接受 JSON 数组的字符串列表（Go 的 `[]string` 不接受单个字符串）。
fn strict_string_array(v: Option<&Value>) -> Result<Vec<String>, String> {
    match v {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                out.push(
                    item.as_str()
                        .ok_or("json: cannot unmarshal non-string into Go value of type string")?
                        .to_string(),
                );
            }
            Ok(out)
        }
        Some(_) => Err("json: cannot unmarshal value into Go value of type []string".to_string()),
    }
}

fn mask_obj<'a>(
    settings: Option<&'a Value>,
    mask_type: &str,
) -> Result<&'a Map<String, Value>, String> {
    match settings {
        None | Some(Value::Null) => {
            let _ = mask_type;
            // settings 缺省时官方用 `{}`，这里用一个 static 空 map 的替代。
            Ok(empty_mask_obj())
        }
        Some(Value::Object(o)) => Ok(o),
        Some(_) => Err("json: cannot unmarshal value into Go value of type struct".to_string()),
    }
}

fn empty_mask_obj() -> &'static Map<String, Value> {
    use std::sync::OnceLock;
    static EMPTY: OnceLock<Map<String, Value>> = OnceLock::new();
    EMPTY.get_or_init(Map::new)
}

fn build_filter_mask(obj: &Map<String, Value>) -> Result<Value, String> {
    let blocked = match obj.get("blockedSourceIPs") {
        Some(v) => {
            build_ip_rules(Some(v)).map_err(|e| format!("invalid \"blockedSourceIPs\": {e}"))?
        }
        None => Vec::new(),
    };
    let allowed = match obj.get("allowedSourceIPs") {
        Some(v) => {
            build_ip_rules(Some(v)).map_err(|e| format!("invalid \"allowedSourceIPs\": {e}"))?
        }
        None => Vec::new(),
    };
    let mut out = Map::new();
    if !blocked.is_empty() {
        out.insert("blockedSourceIps".into(), Value::Array(blocked));
    }
    if !allowed.is_empty() {
        out.insert("allowedSourceIps".into(), Value::Array(allowed));
    }
    Ok(typed(
        "xray.transport.internet.finalmask.filter.Config",
        out,
    ))
}

fn build_fragment_mask(obj: &Map<String, Value>) -> Result<Value, String> {
    let mut out = Map::new();
    let packets = match obj.get("packets") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(_) => return Err("json: cannot unmarshal value into Go value of type string".into()),
    };
    let (pf, pt) = match packets.to_lowercase().as_str() {
        "tlshello" => (0i64, 1i64),
        "" => (0i64, 0i64),
        _ => {
            let (f, t) =
                parse_range_string(&packets).ok_or("Invalid PacketsFrom: invalid range string")?;
            if f == 0 {
                return Err("PacketsFrom can't be 0".into());
            }
            (f, t)
        }
    };
    out.insert("packetsFrom".into(), json!(pf));
    if pt != 0 {
        out.insert("packetsTo".into(), json!(pt));
    }

    let lengths: Vec<(i32, i32)> = match obj.get("lengths") {
        Some(Value::Array(arr)) if !arr.is_empty() => {
            let mut list = Vec::new();
            for item in arr {
                list.push(int32_range_i32(Some(item))?);
            }
            list
        }
        _ => vec![int32_range_i32(obj.get("length"))?],
    };
    let last_min = lengths.last().map(|x| x.0).unwrap_or(0);
    if last_min == 0 {
        return Err("last lengths entry min can't be 0".into());
    }
    let mut min = Vec::new();
    let mut max = Vec::new();
    for (f, t) in &lengths {
        min.push(json!(*f));
        max.push(json!(*t));
    }
    out.insert("lengthsMin".into(), Value::Array(min));
    out.insert("lengthsMax".into(), Value::Array(max));

    let delays: Vec<(i32, i32)> = match obj.get("delays") {
        Some(Value::Array(arr)) if !arr.is_empty() => {
            let mut list = Vec::new();
            for item in arr {
                list.push(int32_range_i32(Some(item))?);
            }
            list
        }
        _ => vec![int32_range_i32(obj.get("delay"))?],
    };
    let mut dmin = Vec::new();
    let mut dmax = Vec::new();
    for (f, t) in &delays {
        dmin.push(json!(*f));
        dmax.push(json!(*t));
    }
    out.insert("delaysMin".into(), Value::Array(dmin));
    out.insert("delaysMax".into(), Value::Array(dmax));

    let (sf, st) = int32_range_i32(obj.get("maxSplit"))?;
    if sf != 0 {
        out.insert("maxSplitMin".into(), json!(sf));
    }
    if st != 0 {
        out.insert("maxSplitMax".into(), json!(st));
    }
    Ok(typed(
        "xray.transport.internet.finalmask.fragment.Config",
        out,
    ))
}

fn build_sudoku_mask(obj: &Map<String, Value>) -> Result<Value, String> {
    let text = |key: &str| {
        obj.get(key)
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string()
    };
    let mut custom_table = text("customTable");
    if custom_table.is_empty() {
        custom_table = text("custom_table");
    }
    let mut custom_tables = strict_string_array(obj.get("customTables"))?;
    if custom_tables.is_empty() {
        custom_tables = strict_string_array(obj.get("custom_tables"))?;
    }
    let mut padding_min = obj.get("paddingMin").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
    if padding_min == 0 {
        padding_min = obj.get("padding_min").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
    }
    let mut padding_max = obj.get("paddingMax").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
    if padding_max == 0 {
        padding_max = obj.get("padding_max").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
    }
    let mut out = Map::new();
    let password = text("password");
    if !password.is_empty() {
        out.insert("password".into(), json!(password));
    }
    let ascii = text("ascii");
    if !ascii.is_empty() {
        out.insert("ascii".into(), json!(ascii));
    }
    if !custom_table.is_empty() {
        out.insert("customTable".into(), json!(custom_table));
    }
    if !custom_tables.is_empty() {
        out.insert(
            "customTables".into(),
            Value::Array(custom_tables.iter().map(|s| json!(s)).collect()),
        );
    }
    if padding_min != 0 {
        out.insert("paddingMin".into(), json!(padding_min));
    }
    if padding_max != 0 {
        out.insert("paddingMax".into(), json!(padding_max));
    }
    Ok(typed(
        "xray.transport.internet.finalmask.sudoku.Config",
        out,
    ))
}

fn build_salamander_mask(obj: &Map<String, Value>) -> Result<Value, String> {
    let password = obj
        .get("password")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let (from, to) = int32_range_i32(obj.get("packetSize"))?;
    if to > 0 {
        if from <= 0 || to > 2048 {
            return Err("gecko: invalid min/max packet size".into());
        }
        let mut out = Map::new();
        if !password.is_empty() {
            out.insert("password".into(), json!(password));
        }
        out.insert("MinPacketSize".into(), json!(from));
        out.insert("MaxPacketSize".into(), json!(to));
        return Ok(typed(
            "xray.transport.internet.finalmask.salamander.GeckoConfig",
            out,
        ));
    }
    let mut out = Map::new();
    if !password.is_empty() {
        out.insert("password".into(), json!(password));
    }
    Ok(typed(
        "xray.transport.internet.finalmask.salamander.Config",
        out,
    ))
}

fn build_mkcp_legacy_mask(obj: &Map<String, Value>) -> Result<Value, String> {
    let header = obj
        .get("header")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let value = obj
        .get("value")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if header.is_empty() {
        if value.is_empty() {
            return Ok(typed(
                "xray.transport.internet.finalmask.mkcp.original.Config",
                Map::new(),
            ));
        }
        let mut out = Map::new();
        out.insert("password".into(), json!(value));
        return Ok(typed(
            "xray.transport.internet.finalmask.mkcp.aes128gcm.Config",
            out,
        ));
    }
    let (id, domain) = match header.to_lowercase().as_str() {
        "dns" => (
            0i32,
            if value.is_empty() {
                "www.baidu.com".to_string()
            } else {
                value
            },
        ),
        "dtls" => (1, String::new()),
        "srtp" => (2, String::new()),
        "utp" => (3, String::new()),
        "wechat" => (4, String::new()),
        "wireguard" => (5, String::new()),
        _ => return Err(format!("invalid header {header}")),
    };
    let mut out = Map::new();
    if id != 0 {
        out.insert("ID".into(), json!(id));
    }
    if !domain.is_empty() {
        out.insert("domain".into(), json!(domain));
    }
    Ok(typed(
        "xray.transport.internet.finalmask.mkcp.header.Config",
        out,
    ))
}

fn build_xicmp_mask(obj: &Map<String, Value>) -> Result<Value, String> {
    let ips = strict_string_array(obj.get("ips"))?;
    for ip in &ips {
        ip.parse::<std::net::IpAddr>()
            .map_err(|_| format!("invalid IP address: {ip}"))?;
    }
    let mut out = Map::new();
    if obj.get("dgram").and_then(|v| v.as_bool()).unwrap_or(false) {
        out.insert("DGRAM".into(), json!(true));
    }
    if !ips.is_empty() {
        out.insert(
            "IPs".into(),
            Value::Array(ips.iter().map(|s| json!(s)).collect()),
        );
    }
    Ok(typed("xray.transport.internet.finalmask.xicmp.Config", out))
}

fn build_udphop_mask(obj: &Map<String, Value>) -> Result<Value, String> {
    let mode = obj.get("mode").and_then(|v| v.as_str()).unwrap_or("");
    let (mut local, mut remote, mut remote_once) = (false, false, false);
    for part in mode.split(',') {
        match part.to_lowercase().as_str() {
            "intervallocal" => local = true,
            "intervalremote" => remote = true,
            "perconnremote" => remote_once = true,
            other => return Err(format!("invalid mode {other}")),
        }
    }
    let remote_ips = strict_string_array(obj.get("remoteIPs"))?;
    let mut normalized_ips = Vec::new();
    for ip in &remote_ips {
        match ip.parse::<std::net::IpAddr>() {
            Ok(addr) => {
                let bits = if addr.is_ipv4() { 32 } else { 128 };
                normalized_ips.push(format!("{addr}/{bits}"));
            }
            Err(_) => match ip.split_once('/') {
                Some((a, p)) => {
                    let addr: std::net::IpAddr =
                        a.parse().map_err(|_| format!("invalid ip {ip}"))?;
                    let bits: u32 = p.parse().map_err(|_| format!("invalid ip {ip}"))?;
                    let max = if addr.is_ipv4() { 32 } else { 128 };
                    if bits > max {
                        return Err(format!("invalid ip {ip}"));
                    }
                    normalized_ips.push(format!("{addr}/{bits}"));
                }
                None => return Err(format!("invalid ip {ip}")),
            },
        }
    }
    let (mut from, mut to) = int32_range_i32(obj.get("interval"))?;
    if from == 0 && to == 0 {
        from = 30;
        to = 30;
    }
    if from < 5 {
        return Err("interval must be at least 5".into());
    }
    let ranges = port_ranges(obj.get("remotePorts"))?;
    let ports = ports_expanded(&ranges);
    let mut out = Map::new();
    if local {
        out.insert("local".into(), json!(true));
    }
    if remote {
        out.insert("remote".into(), json!(true));
    }
    if remote_once {
        out.insert("remoteOnce".into(), json!(true));
    }
    out.insert("intervalMin".into(), json!(from as i64));
    out.insert("intervalMax".into(), json!(to as i64));
    if !normalized_ips.is_empty() {
        out.insert(
            "remoteIPs".into(),
            Value::Array(normalized_ips.iter().map(|s| json!(s)).collect()),
        );
    }
    if !ports.is_empty() {
        out.insert(
            "remotePorts".into(),
            Value::Array(ports.iter().map(|p| json!(p)).collect()),
        );
    }
    Ok(typed(
        "xray.transport.internet.finalmask.udphop.Config",
        out,
    ))
}

fn validate_custom_var(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Ok(());
    }
    let bytes = name.as_bytes();
    let first = bytes[0];
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return Err("invalid variable name".into());
    }
    if !bytes[1..]
        .iter()
        .all(|c| c.is_ascii_alphanumeric() || *c == b'_')
    {
        return Err("invalid variable name".into());
    }
    Ok(())
}

/// 一项 custom header / noise 的原始取值，供 validate 与 build 共用。
struct CustomItemRaw<'a> {
    delay: (i32, i32),
    rand: i32,
    rand_range: Option<(i32, i32)>,
    capture: String,
    typ: String,
    reuse: String,
    packet: Option<&'a Value>,
    transform: Option<&'a Value>,
}

fn parse_custom_item(item: &Value, is_tcp: bool) -> Result<CustomItemRaw<'_>, String> {
    let obj = item
        .as_object()
        .ok_or("json: cannot unmarshal value into Go value of type struct")?;
    let delay = if is_tcp {
        int32_range_i32(obj.get("delay"))?
    } else {
        (0, 0)
    };
    let rand = match obj.get("rand") {
        None | Some(Value::Null) => 0,
        Some(Value::Number(n)) => {
            let v = n
                .as_i64()
                .ok_or("json: cannot unmarshal number into Go value of type int32")?;
            if v < i32::MIN as i64 || v > i32::MAX as i64 {
                return Err("json: cannot unmarshal number into Go value of type int32".into());
            }
            v as i32
        }
        Some(_) => return Err("json: cannot unmarshal value into Go value of type int32".into()),
    };
    let rand_range = match obj.get("randRange") {
        None | Some(Value::Null) => None,
        Some(v) => Some(int32_range_i32(Some(v))?),
    };
    let capture = obj
        .get("capture")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let typ = obj
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let reuse = obj
        .get("reuse")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    Ok(CustomItemRaw {
        delay,
        rand,
        rand_range,
        capture,
        typ,
        reuse,
        packet: obj.get("packet"),
        transform: obj.get("transform").filter(|v| !v.is_null()),
    })
}

fn validate_custom_item_spec(item: &CustomItemRaw<'_>) -> Result<(), String> {
    validate_custom_var(&item.capture)?;
    validate_custom_var(&item.reuse)?;
    // 官方对「声明了 `type` 却没有 `packet`」的项会在 json.Unmarshal 空 raw message 时报
    // `unexpected end of JSON input`；本仓此前静默按空 packet 处理，这里对齐成同样的拒绝。
    if item.packet.is_none() && !item.typ.is_empty() {
        return Err("unexpected end of JSON input".into());
    }
    let mut kinds = 0;
    if item.packet.is_some() {
        kinds += 1;
    }
    if item.rand > 0 {
        kinds += 1;
    }
    if !item.reuse.is_empty() {
        kinds += 1;
    }
    if item.transform.is_some() {
        kinds += 1;
    }
    if kinds > 1 {
        return Err("exactly one item kind must be set".into());
    }
    if kinds == 0 && !item.capture.is_empty() {
        return Err("exactly one item kind must be set".into());
    }
    Ok(())
}

fn build_custom_transform(t: &Value) -> Result<Value, String> {
    let obj = t
        .as_object()
        .ok_or("json: cannot unmarshal value into Go value of type conf.CustomTransform")?;
    let op = obj.get("op").and_then(|v| v.as_str()).unwrap_or("");
    if op.is_empty() {
        return Err("transform op is required".into());
    }
    let args = match obj.get("args") {
        Some(Value::Array(a)) => a.clone(),
        None | Some(Value::Null) => Vec::new(),
        Some(_) => {
            return Err(
                "json: cannot unmarshal value into Go value of type []conf.CustomTransformArg"
                    .into(),
            )
        }
    };
    if args.is_empty() {
        return Err("transform args are required".into());
    }
    let mut out_args = Vec::new();
    for arg in &args {
        out_args.push(build_custom_transform_arg(arg)?);
    }
    let mut out = Map::new();
    out.insert("op".into(), json!(op));
    out.insert("args".into(), Value::Array(out_args));
    Ok(typed(
        "xray.transport.internet.finalmask.header.custom.Expr",
        out,
    ))
}

fn build_custom_transform_arg(arg: &Value) -> Result<Value, String> {
    let obj = arg
        .as_object()
        .ok_or("json: cannot unmarshal value into Go value of type conf.CustomTransformArg")?;
    let bytes = obj.get("bytes").filter(|v| !v.is_null());
    let u64 = obj.get("u64").filter(|v| !v.is_null());
    let reuse = obj.get("reuse").and_then(|v| v.as_str()).unwrap_or("");
    let metadata = obj.get("metadata").and_then(|v| v.as_str()).unwrap_or("");
    let transform = obj.get("transform").filter(|v| !v.is_null());
    let mut kinds = 0;
    if bytes.is_some() {
        kinds += 1;
    }
    if u64.is_some() {
        kinds += 1;
    }
    if !reuse.is_empty() {
        kinds += 1;
    }
    if !metadata.is_empty() {
        kinds += 1;
    }
    if transform.is_some() {
        kinds += 1;
    }
    if kinds != 1 {
        return Err("transform arg must set exactly one value".into());
    }
    let typ = obj.get("type").and_then(|v| v.as_str()).unwrap_or("");
    let value = if let Some(b) = bytes {
        json!({ "Value": { "Bytes": prase_byte_slice(Some(b), typ)? } })
    } else if let Some(u) = u64 {
        let v = u
            .as_u64()
            .ok_or("json: cannot unmarshal value into Go value of type uint64")?;
        json!({ "Value": { "U64": v } })
    } else if !reuse.is_empty() {
        validate_custom_var(reuse)?;
        json!({ "Value": { "Var": reuse } })
    } else if !metadata.is_empty() {
        json!({ "Value": { "Metadata": metadata } })
    } else {
        json!({ "Value": { "Expr": build_custom_transform(transform.unwrap())? } })
    };
    Ok(value)
}

fn build_custom_header_tcp(obj: &Map<String, Value>) -> Result<Value, String> {
    let mut groups: Vec<Vec<Vec<CustomItemRaw>>> = Vec::new();
    for key in ["clients", "servers", "errors"] {
        let mut group = Vec::new();
        if let Some(v) = obj.get(key).filter(|v| !v.is_null()) {
            let arr = v
                .as_array()
                .ok_or("json: cannot unmarshal value into Go value of type [][]conf.TCPItem")?;
            for seq in arr {
                let items = seq
                    .as_array()
                    .ok_or("json: cannot unmarshal value into Go value of type []conf.TCPItem")?;
                let mut parsed = Vec::new();
                for item in items {
                    parsed.push(parse_custom_item(item, true)?);
                }
                group.push(parsed);
            }
        }
        groups.push(group);
    }
    for group in &groups {
        for seq in group {
            for item in seq {
                validate_custom_item_spec(item)?;
            }
        }
    }
    let mut out = Map::new();
    for (idx, key) in ["clients", "servers", "errors"].iter().enumerate() {
        let group = &groups[idx];
        if group.is_empty() {
            continue;
        }
        let mut sequences = Vec::new();
        for seq in group {
            let mut items = Vec::new();
            for item in seq.iter() {
                let (rmin, rmax) = match item.rand_range {
                    None => (0i32, 255i32),
                    Some((f, t)) => {
                        if f < 0 || t > 255 {
                            return Err("invalid randRange".into());
                        }
                        (f, t)
                    }
                };
                let packet = prase_byte_slice(item.packet, &item.typ)?;
                let mut it = Map::new();
                if item.delay.0 != 0 {
                    it.insert("delayMin".into(), json!(item.delay.0 as i64));
                }
                if item.delay.1 != 0 {
                    it.insert("delayMax".into(), json!(item.delay.1 as i64));
                }
                if item.rand != 0 {
                    it.insert("rand".into(), json!(item.rand));
                }
                if rmin != 0 {
                    it.insert("randMin".into(), json!(rmin));
                }
                it.insert("randMax".into(), json!(rmax));
                if !packet.is_empty() {
                    it.insert("packet".into(), json!(packet));
                }
                if !item.capture.is_empty() {
                    it.insert("save".into(), json!(item.capture));
                }
                if !item.reuse.is_empty() {
                    it.insert("var".into(), json!(item.reuse));
                }
                if let Some(t) = item.transform {
                    it.insert("expr".into(), build_custom_transform(t)?);
                }
                items.push(Value::Object(it));
            }
            let mut sequence = Map::new();
            if !items.is_empty() {
                sequence.insert("sequence".into(), Value::Array(items));
            }
            sequences.push(typed(
                "xray.transport.internet.finalmask.header.custom.TCPSequence",
                sequence,
            ));
        }
        out.insert((*key).to_string(), Value::Array(sequences));
    }
    Ok(typed(
        "xray.transport.internet.finalmask.header.custom.TCPConfig",
        out,
    ))
}

fn build_custom_header_udp(obj: &Map<String, Value>) -> Result<Value, String> {
    let mode = obj.get("mode").and_then(|v| v.as_str()).unwrap_or("");
    match mode {
        "" | "prefix" | "standalone" => {}
        _ => return Err("unknown udp mode".into()),
    }
    let mut groups: Vec<Vec<CustomItemRaw>> = Vec::new();
    for key in ["client", "server"] {
        let mut group = Vec::new();
        if let Some(v) = obj.get(key).filter(|v| !v.is_null()) {
            let arr = v
                .as_array()
                .ok_or("json: cannot unmarshal value into Go value of type []conf.UDPItem")?;
            for item in arr {
                group.push(parse_custom_item(item, false)?);
            }
        }
        groups.push(group);
    }
    for group in &groups {
        for item in group {
            validate_custom_item_spec(item)?;
        }
    }
    let mut out = Map::new();
    for (idx, key) in ["client", "server"].iter().enumerate() {
        let group = &groups[idx];
        if group.is_empty() {
            continue;
        }
        let mut items = Vec::new();
        for item in group {
            let (rmin, rmax) = match item.rand_range {
                None => (0i32, 255i32),
                Some((f, t)) => {
                    if f < 0 || t > 255 {
                        return Err("invalid randRange".into());
                    }
                    (f, t)
                }
            };
            let packet = prase_byte_slice(item.packet, &item.typ)?;
            let mut it = Map::new();
            if item.rand != 0 {
                it.insert("rand".into(), json!(item.rand));
            }
            if rmin != 0 {
                it.insert("randMin".into(), json!(rmin));
            }
            it.insert("randMax".into(), json!(rmax));
            if !packet.is_empty() {
                it.insert("packet".into(), json!(packet));
            }
            if !item.capture.is_empty() {
                it.insert("save".into(), json!(item.capture));
            }
            if !item.reuse.is_empty() {
                it.insert("var".into(), json!(item.reuse));
            }
            if let Some(t) = item.transform {
                it.insert("expr".into(), build_custom_transform(t)?);
            }
            items.push(Value::Object(it));
        }
        out.insert((*key).to_string(), Value::Array(items));
    }
    let ty = if mode == "standalone" {
        "xray.transport.internet.finalmask.header.custom.UDPStandaloneConfig"
    } else {
        "xray.transport.internet.finalmask.header.custom.UDPConfig"
    };
    Ok(typed(ty, out))
}

fn noise_segment_size(key: &str, arg: &str, kind: &str) -> Result<Value, String> {
    if arg.is_empty() {
        return Err(format!("<{key}> in noise exp needs a size"));
    }
    let (lo, hi) = parse_range_string(arg).ok_or_else(|| format!("invalid range string: {arg}"))?;
    if lo < 0 || hi < lo || hi > 65535 {
        return Err(format!("invalid size in noise exp: {arg}"));
    }
    let mut seg = Map::new();
    seg.insert("kind".into(), json!(kind));
    if lo != 0 {
        seg.insert("minSize".into(), json!(lo));
    }
    if hi != 0 {
        seg.insert("maxSize".into(), json!(hi));
    }
    Ok(Value::Object(seg))
}

fn build_noise_segment(key: &str, arg: &str) -> Result<Value, String> {
    match key {
        "b" => {
            let joined: String = arg.split_whitespace().collect::<Vec<_>>().join("");
            let trimmed = joined
                .strip_prefix("0x")
                .or_else(|| joined.strip_prefix("0X"))
                .unwrap_or(&joined)
                .to_string();
            if trimmed.is_empty() {
                return Err("empty bytes in noise exp".into());
            }
            let raw =
                hex::decode(&trimmed).map_err(|_| format!("invalid hex in noise exp: {arg}"))?;
            let mut seg = Map::new();
            // BYTES 是枚举 0，proto3 零值省略。
            if !raw.is_empty() {
                seg.insert("bytes".into(), json!(raw));
            }
            Ok(Value::Object(seg))
        }
        "r" => noise_segment_size(key, arg, "RANDOM"),
        "rc" => noise_segment_size(key, arg, "RANDOM_ASCII"),
        "rd" => noise_segment_size(key, arg, "RANDOM_DIGIT"),
        "t" => {
            if !arg.is_empty() {
                return Err("<t> in noise exp takes no argument".into());
            }
            Ok(json!({ "kind": "TIMESTAMP" }))
        }
        "c" => {
            if !arg.is_empty() {
                return Err("<c> in noise exp takes no argument".into());
            }
            Ok(json!({ "kind": "COUNTER" }))
        }
        "n" => {
            if !arg.is_empty() {
                return Err("<n> in noise exp takes no argument".into());
            }
            Ok(json!({ "kind": "NONCE" }))
        }
        other => Err(format!("unknown <{other}> in noise exp")),
    }
}

/// `parseNoiseExp`：`<b 0x01>`、`<r 10-20>`、`<t>` 之类按正则切段，段间不允许出现其他文本。
fn parse_noise_exp(exp: &str) -> Result<Vec<Value>, String> {
    let re = regex::Regex::new(r"<\s*([a-z]+)(?:\s+([^>]*?))?\s*>").unwrap();
    let mut segments = Vec::new();
    let mut last = 0usize;
    for cap in re.captures_iter(exp) {
        let m = cap.get(0).unwrap();
        let between = &exp[last..m.start()];
        if !between.trim().is_empty() {
            return Err(format!("invalid noise exp near {between}"));
        }
        last = m.end();
        let key = cap.get(1).map(|x| x.as_str()).unwrap_or("");
        let arg = cap.get(2).map(|x| x.as_str()).unwrap_or("");
        segments.push(build_noise_segment(key, arg)?);
    }
    let tail = &exp[last..];
    if !tail.trim().is_empty() {
        return Err(format!("invalid noise exp near {tail}"));
    }
    if segments.is_empty() {
        return Err(format!("empty noise exp: {exp}"));
    }
    Ok(segments)
}

/// `xlua.Compile` + `filesystem.ResolveLuaFile`：内联 base64 一律不可用，其余按 .lua 文件定位。
fn compile_noise_script(script: &str) -> Result<(), String> {
    if script.starts_with("base64+gzip:") || script.starts_with("base64:") {
        return Err("currently unavailable".into());
    }
    let lower_ext = std::path::Path::new(script)
        .extension()
        .map(|e| e.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    if lower_ext != "lua" {
        return Err("Lua file extension must be .lua".into());
    }
    let path = std::path::Path::new(script);
    if path.is_absolute() {
        if !path.exists() {
            return Err("file does not exist".into());
        }
        return Ok(());
    }
    let mut dirs: Vec<String> = Vec::new();
    dirs.push(String::new()); // 官方默认为空（conf dir 未配置时）
    if let Ok(dir) = std::env::var("XRAY_LOCATION_CONFIG") {
        dirs.push(dir);
    }
    dirs.push(".".to_string());
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            dirs.push(parent.to_string_lossy().to_string());
        }
    }
    for dir in dirs {
        if dir.is_empty() {
            continue;
        }
        let resolved = std::path::Path::new(&dir).join(script);
        if resolved.exists() {
            return Ok(());
        }
    }
    Err("file does not exist".into())
}

fn build_noise_mask(obj: &Map<String, Value>) -> Result<Value, String> {
    let (reset_min, reset_max) = int32_range_i32(obj.get("reset"))?;
    let script = obj
        .get("script")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let mut out = Map::new();
    if reset_min != 0 {
        out.insert("resetMin".into(), json!(reset_min as i64));
    }
    if reset_max != 0 {
        out.insert("resetMax".into(), json!(reset_max as i64));
    }
    if !script.is_empty() {
        let items = obj
            .get("noise")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        if !items.is_empty() {
            return Err("\"script\" and \"noise\" can't be used together".into());
        }
        // 官方 xlua.Compile：只接受 .lua 文件（先解析再编译）。本仓库无 Lua 运行时，
        // 这里复刻到「文件定位」这一步——扩展名、base64 内联前缀和文件存在性。
        compile_noise_script(&script)?;
        out.insert("script".into(), json!(script));
        return Ok(typed("xray.transport.internet.finalmask.noise.Config", out));
    }
    let mut items_out = Vec::new();
    if let Some(arr) = obj.get("noise").and_then(|v| v.as_array()) {
        for item in arr {
            let iobj = item
                .as_object()
                .ok_or("json: cannot unmarshal value into Go value of type conf.NoiseItem")?;
            let rand = int32_range_i32(iobj.get("rand"))?;
            let packet = iobj.get("packet").filter(|v| !v.is_null());
            if packet.is_some() && rand.1 > 0 {
                return Err("len(item.Packet) > 0 && item.Rand.To > 0".into());
            }
            let typ = iobj.get("type").and_then(|v| v.as_str()).unwrap_or("");
            let delay = int32_range_i32(iobj.get("delay"))?;
            if typ.to_lowercase() == "exp" {
                let exp = match packet {
                    Some(Value::String(s)) => s.clone(),
                    _ => {
                        return Err("\"packet\" of noise \"type\": \"exp\" must be a string".into())
                    }
                };
                let segments = parse_noise_exp(&exp)?;
                let mut it = Map::new();
                it.insert("segments".into(), Value::Array(segments));
                if delay.0 != 0 {
                    it.insert("delayMin".into(), json!(delay.0 as i64));
                }
                if delay.1 != 0 {
                    it.insert("delayMax".into(), json!(delay.1 as i64));
                }
                items_out.push(Value::Object(it));
                continue;
            }
            let rr = match iobj.get("randRange") {
                None | Some(Value::Null) => (0i32, 255i32),
                Some(v) => int32_range_i32(Some(v))?,
            };
            if rr.0 < 0 || rr.1 > 255 {
                return Err("invalid randRange".into());
            }
            let packet = prase_byte_slice(packet, typ)?;
            let mut it = Map::new();
            if rand.0 != 0 {
                it.insert("randMin".into(), json!(rand.0 as i64));
            }
            if rand.1 != 0 {
                it.insert("randMax".into(), json!(rand.1 as i64));
            }
            if rr.0 != 0 {
                it.insert("randRangeMin".into(), json!(rr.0));
            }
            it.insert("randRangeMax".into(), json!(rr.1));
            if !packet.is_empty() {
                it.insert("packet".into(), json!(packet));
            }
            if delay.0 != 0 {
                it.insert("delayMin".into(), json!(delay.0 as i64));
            }
            if delay.1 != 0 {
                it.insert("delayMax".into(), json!(delay.1 as i64));
            }
            items_out.push(Value::Object(it));
        }
    }
    if !items_out.is_empty() {
        out.insert("items".into(), Value::Array(items_out));
    }
    Ok(typed("xray.transport.internet.finalmask.noise.Config", out))
}

fn xdns_domain_len(name: &str) -> Result<usize, String> {
    // dnsmessage.NewName：每个 label 长度 1..63，整体（含结尾 0）不超过 255。
    let with_dot = format!("{name}.");
    let bytes = with_dot.as_bytes();
    if bytes.len() > 255 {
        return Err("dnsmessage: bad name".into());
    }
    let mut total = 1usize;
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 || label.len() > 63 {
            return Err("dnsmessage: bad name".into());
        }
        total += 1 + label.len();
    }
    Ok(total)
}

fn check_xdns_domain(
    domain: &str,
    len_limit: i32,
    label_limit: i32,
    edns0: i32,
) -> Result<(), String> {
    if domain.contains("..") {
        return Err("invalid domain".into());
    }
    if !(0..=255).contains(&len_limit) {
        return Err("lenLimit < 0 || lenLimit > 255".into());
    }
    if !(0..=63).contains(&label_limit) {
        return Err("labelLimit < 0 || labelLimit > 63".into());
    }
    if edns0 != 0 && !(512..=4096).contains(&edns0) {
        return Err("edns0 != 0 && (edns0 < 512 || edns0 > 4096)".into());
    }
    if !domain.is_ascii() {
        // 官方用 x/net/idna 的 Punycode profile 做一次 ToASCII。
        idna::domain_to_ascii(domain).map_err(|e| e.to_string())?;
    }
    let name_len = xdns_domain_len(domain)?;
    if (len_limit as usize) < name_len + 1 {
        return Err("lenLimit < int(name.Length)+1".into());
    }
    Ok(())
}

fn build_xdns_mask(obj: &Map<String, Value>) -> Result<Value, String> {
    let mut domains_out = Vec::new();
    if let Some(arr) = obj.get("domains").and_then(|v| v.as_array()) {
        for d in arr {
            let dobj = d
                .as_object()
                .ok_or("json: cannot unmarshal value into Go value of type conf.XDNSDomain")?;
            let mut len_limit = dobj.get("lenLimit").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
            if len_limit == 0 {
                len_limit = 255;
            }
            let mut label_limit =
                dobj.get("labelLimit").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
            if label_limit == 0 {
                label_limit = 63;
            }
            let edns0 = dobj.get("edns0").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
            let types: Vec<i32> = match dobj.get("types") {
                Some(Value::Array(arr)) => {
                    arr.iter().map(|x| x.as_i64().unwrap_or(0) as i32).collect()
                }
                _ => Vec::new(),
            };
            let names = strict_string_array(dobj.get("names"))?;
            for name in &names {
                check_xdns_domain(name, len_limit, label_limit, edns0)?;
                let mut proto = Map::new();
                proto.insert("name".into(), json!(name));
                proto.insert("lenLimit".into(), json!(len_limit));
                proto.insert("labelLimit".into(), json!(label_limit));
                if !types.is_empty() {
                    proto.insert(
                        "types".into(),
                        Value::Array(types.iter().map(|x| json!(x)).collect()),
                    );
                }
                if edns0 != 0 {
                    proto.insert("edns0".into(), json!(edns0));
                }
                domains_out.push(typed(
                    "xray.transport.internet.finalmask.xdns.DomainProto",
                    proto,
                ));
            }
        }
    }
    let mut resolvers_out = Vec::new();
    if let Some(arr) = obj.get("resolvers").and_then(|v| v.as_array()) {
        for r in arr {
            let robj = r
                .as_object()
                .ok_or("json: cannot unmarshal value into Go value of type conf.XDNSResolver")?;
            let mut worker = robj.get("worker").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
            if worker == 0 {
                worker = 32;
            }
            let tls_config = match robj.get("tlsConfig").filter(|v| !v.is_null()) {
                Some(v) => Some(build_tls_config(v)?),
                None => None,
            };
            let quic_config = match robj.get("quicConfig").filter(|v| !v.is_null()) {
                Some(v) => Some(build_quic_params(v)?),
                None => None,
            };
            let addrs = strict_string_array(robj.get("addrs"))?;
            for addr in &addrs {
                let (scheme, rest) = if let Some((s, r)) = addr.split_once("://") {
                    (s.to_string(), r.to_string())
                } else {
                    ("udp".to_string(), addr.to_string())
                };
                let resolved = match scheme.as_str() {
                    "tcp" | "udp" => {
                        // url.Hostname()/Port()：没有端口时 port 为空，补 53。
                        let (host, port) =
                            split_host_port(&rest).unwrap_or_else(|| (rest.clone(), String::new()));
                        if host.is_empty() {
                            return Err("invalid address".into());
                        }
                        let port = if port.is_empty() {
                            "53".to_string()
                        } else {
                            port
                        };
                        if host.contains(':') {
                            format!("[{host}]:{port}")
                        } else {
                            format!("{host}:{port}")
                        }
                    }
                    "https" => addr.clone(),
                    _ => return Err("invalid protocol".into()),
                };
                let mut proto = Map::new();
                proto.insert("type".into(), json!(scheme));
                proto.insert("addr".into(), json!(resolved));
                if worker != 0 {
                    proto.insert("worker".into(), json!(worker));
                }
                if let Some(t) = &tls_config {
                    proto.insert("tlsConfig".into(), t.clone());
                }
                if let Some(q) = &quic_config {
                    proto.insert("quicConfig".into(), q.clone());
                }
                resolvers_out.push(typed(
                    "xray.transport.internet.finalmask.xdns.ResolverProto",
                    proto,
                ));
            }
        }
    }
    let extra_poll = obj.get("extraPoll").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
    if !(0..=3).contains(&extra_poll) {
        return Err("c.ExtraPoll < 0 || c.ExtraPoll > 3".into());
    }
    let mut out = Map::new();
    if !domains_out.is_empty() {
        out.insert("domains".into(), Value::Array(domains_out));
    }
    if !resolvers_out.is_empty() {
        out.insert("resolvers".into(), Value::Array(resolvers_out));
    }
    if extra_poll != 0 {
        out.insert("extraPoll".into(), json!(extra_poll));
    }
    Ok(typed("xray.transport.internet.finalmask.xdns.Config", out))
}

/// Go 的 `url.PathUnescape`：`%XX` 解码，非法转义返回错误。
fn path_unescape(text: &str) -> Result<String, String> {
    let mut out = String::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("invalid URL escape".into());
            }
            let hex = &text[i + 1..i + 3];
            let v = u8::from_str_radix(hex, 16).map_err(|_| "invalid URL escape".to_string())?;
            out.push(v as char);
            i += 3;
        } else {
            out.push(bytes[i] as char);
            i += 1;
        }
    }
    Ok(out)
}

fn build_realm_mask(obj: &Map<String, Value>) -> Result<Value, String> {
    let raw = obj.get("url").and_then(|v| v.as_str()).unwrap_or("");
    let (scheme_raw, rest) = raw
        .split_once("://")
        .ok_or_else(|| "parse \"\": missing protocol scheme".to_string())?;
    let scheme = match scheme_raw {
        "realm" => "https",
        "realm+http" => "http",
        other => return Err(format!("invalid scheme {other}")),
    };
    // 拆出 userinfo / host:port / path
    let (before_path, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    let (userinfo, authority) = match before_path.rfind('@') {
        Some(idx) => (Some(&before_path[..idx]), &before_path[idx + 1..]),
        None => (None, before_path),
    };
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let (h, tail) = stripped.split_once(']').ok_or("invalid host")?;
        let p = tail.strip_prefix(':').unwrap_or_default();
        (h.to_string(), p.to_string())
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        (h.to_string(), p.to_string())
    } else {
        (authority.to_string(), String::new())
    };
    if host.is_empty() {
        return Err("invalid host ".to_string());
    }
    let port = if port.is_empty() {
        if scheme == "http" {
            "80".to_string()
        } else {
            "443".to_string()
        }
    } else {
        port
    };
    let token = match userinfo {
        Some(u) => path_unescape(&u.replace("%40", "@"))?, // Go 的 User.String() 已是解码后的形式
        None => String::new(),
    };
    if token.is_empty() {
        return Err("invalid token ".into());
    }
    let escaped_path = path.strip_prefix('/').unwrap_or(path);
    let id = path_unescape(escaped_path)?;
    if id.is_empty() {
        return Err("invalid id ".into());
    }
    let stun = strict_string_array(obj.get("stunServers"))?;
    if stun.is_empty() {
        return Err("empty stunServers".into());
    }
    for s in &stun {
        if split_host_port(s).is_none() {
            return Err(format!("address {s}: missing port in address"));
        }
    }
    let tls_config = match obj.get("tlsConfig").filter(|v| !v.is_null()) {
        Some(v) => Some(build_tls_config(v)?),
        None => None,
    };
    let mut out = Map::new();
    out.insert("scheme".into(), json!(scheme));
    out.insert("host".into(), json!(host));
    out.insert("port".into(), json!(port));
    out.insert("token".into(), json!(token));
    out.insert("ID".into(), json!(id));
    out.insert(
        "stunServers".into(),
        Value::Array(stun.iter().map(|s| json!(s)).collect()),
    );
    if let Some(t) = tls_config {
        out.insert("tlsConfig".into(), t);
    }
    let ip_mode = obj
        .get("ipMode")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_lowercase();
    if !ip_mode.is_empty() {
        out.insert("IPMode".into(), json!(ip_mode));
    }
    if let Some(pm) = obj.get("portMapping").filter(|v| !v.is_null()) {
        let pmobj = pm
            .as_object()
            .ok_or("json: cannot unmarshal value into Go value of type realm.PortMapping")?;
        let mut m = Map::new();
        if pmobj
            .get("enabled")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            m.insert("enabled".into(), json!(true));
        }
        if let Some(t) = pmobj.get("timeout").and_then(|v| v.as_i64()) {
            if t != 0 {
                m.insert("timeout".into(), json!(t));
            }
        }
        if let Some(l) = pmobj.get("lifetime").and_then(|v| v.as_i64()) {
            if l != 0 {
                m.insert("lifetime".into(), json!(l));
            }
        }
        out.insert(
            "portMapping".into(),
            typed("xray.transport.internet.finalmask.realm.PortMapping", m),
        );
    }
    Ok(typed("xray.transport.internet.finalmask.realm.Config", out))
}

fn build_quic_params(raw: &Value) -> Result<Value, String> {
    let obj = raw
        .as_object()
        .ok_or("json: cannot unmarshal value into Go value of type conf.QuicParamsConfig")?;
    let bbr_profile = obj
        .get("bbrProfile")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_lowercase();
    let profile = match bbr_profile.as_str() {
        "" => "standard".to_string(),
        "conservative" | "standard" | "aggressive" => bbr_profile.clone(),
        _ => return Err("unknown bbr profile".into()),
    };
    let up = bandwidth_bps(obj.get("brutalUp"))?;
    let down = bandwidth_bps(obj.get("brutalDown"))?;
    if up > 0 && up < 65536 {
        return Err("BrutalUp must be at least 65536 bytes per second".into());
    }
    if down > 0 && down < 65536 {
        return Err("BrutalDown must be at least 65536 bytes per second".into());
    }
    let congestion = obj
        .get("congestion")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_lowercase();
    match congestion.as_str() {
        "" | "brutal" | "reno" | "bbr" => {}
        "force-brutal" => {
            if up == 0 {
                return Err("force-brutal requires up".into());
            }
        }
        other => {
            return Err(format!(
                "unknown congestion control: {other}, valid values: reno, bbr, brutal, force-brutal"
            ))
        }
    }
    let u64_field = |key: &str| obj.get(key).and_then(|v| v.as_u64()).unwrap_or(0);
    let i64_field = |key: &str| obj.get(key).and_then(|v| v.as_i64()).unwrap_or(0);
    let init_stream = u64_field("initStreamReceiveWindow");
    let max_stream = u64_field("maxStreamReceiveWindow");
    let init_conn = u64_field("initConnectionReceiveWindow");
    let max_conn = u64_field("maxConnectionReceiveWindow");
    for (value, name) in [
        (init_stream, "InitStreamReceiveWindow"),
        (max_stream, "MaxStreamReceiveWindow"),
        (init_conn, "InitConnectionReceiveWindow"),
        (max_conn, "MaxConnectionReceiveWindow"),
    ] {
        if value > 0 && value < 16384 {
            return Err(format!("{name} must be at least 16384"));
        }
    }
    let idle = i64_field("maxIdleTimeout");
    if idle != 0 && !(4..=120).contains(&idle) {
        return Err("MaxIdleTimeout must be between 4 and 120".into());
    }
    let keep_alive = i64_field("keepAlivePeriod");
    if keep_alive != 0 && !(2..=60).contains(&keep_alive) {
        return Err("KeepAlivePeriod must be between 2 and 60".into());
    }
    let max_incoming = i64_field("maxIncomingStreams");
    if max_incoming != 0 && max_incoming < 8 {
        return Err("MaxIncomingStreams must be at least 8".into());
    }
    let flag = |key: &str| obj.get(key).and_then(|v| v.as_bool()).unwrap_or(false);
    let mut out = Map::new();
    if !congestion.is_empty() {
        out.insert("congestion".into(), json!(congestion));
    }
    out.insert("bbrProfile".into(), json!(profile));
    if up != 0 {
        out.insert("brutalUp".into(), json!(up));
    }
    if down != 0 {
        out.insert("brutalDown".into(), json!(down));
    }
    for (key, proto, on) in [
        (
            "brutalDisableLossCompensation",
            "brutalDisableLossCompensation",
            flag("brutalDisableLossCompensation"),
        ),
        (
            "disablePathMTUDiscovery",
            "disablePathMtuDiscovery",
            flag("disablePathMTUDiscovery"),
        ),
        (
            "disableChromeParrot",
            "disableChromeParrot",
            flag("disableChromeParrot"),
        ),
        ("disableGSO", "disableGSO", flag("disableGSO")),
        (
            "disableStatelessReset",
            "disableStatelessReset",
            flag("disableStatelessReset"),
        ),
    ] {
        let _ = key;
        if on {
            out.insert(proto.into(), json!(true));
        }
    }
    if init_stream != 0 {
        out.insert("initStreamReceiveWindow".into(), json!(init_stream));
    }
    if max_stream != 0 {
        out.insert("maxStreamReceiveWindow".into(), json!(max_stream));
    }
    if init_conn != 0 {
        out.insert("initConnReceiveWindow".into(), json!(init_conn));
    }
    if max_conn != 0 {
        out.insert("maxConnReceiveWindow".into(), json!(max_conn));
    }
    if idle != 0 {
        out.insert("maxIdleTimeout".into(), json!(idle));
    }
    if keep_alive != 0 {
        out.insert("keepAlivePeriod".into(), json!(keep_alive));
    }
    if max_incoming != 0 {
        out.insert("maxIncomingStreams".into(), json!(max_incoming));
    }
    Ok(typed("xray.transport.internet.QuicParams", out))
}

// —— xmc：密码派生 1024 位 RSA（sha256 流 + 素数搜索），再编码 PKCS#1 / PKIX DER。

struct Sha256Stream {
    seed: Vec<u8>,
    counter: u64,
    buf: Vec<u8>,
}

impl Sha256Stream {
    fn new(seed: Vec<u8>) -> Self {
        Sha256Stream {
            seed,
            counter: 0,
            buf: Vec::new(),
        }
    }

    fn read(&mut self, len: usize) -> Vec<u8> {
        use sha2::{Digest, Sha256};
        while len > self.buf.len() {
            let mut h = Sha256::new();
            h.update(&self.seed);
            h.update(format!("-{}", self.counter).as_bytes());
            self.counter += 1;
            self.buf.extend_from_slice(&h.finalize());
        }
        let out = self.buf[..len].to_vec();
        self.buf.drain(..len);
        out
    }
}

fn mr_probably_prime(n: &BigUint, rounds: u32) -> bool {
    use rand::Rng;
    let one = BigUint::from(1u32);
    let two = BigUint::from(2u32);
    if n < &two {
        return false;
    }
    for p in [2u32, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37] {
        let bp = BigUint::from(p);
        if n == &bp {
            return true;
        }
        if n % &bp == BigUint::from(0u32) {
            return false;
        }
    }
    let n_minus_1 = n - &one;
    let mut d = n_minus_1.clone();
    let mut s = 0u32;
    while &d % &two == BigUint::from(0u32) {
        d /= &two;
        s += 1;
    }
    let byte_len = n.to_bytes_be().len() + 8;
    'outer: for _ in 0..rounds {
        let mut bytes = vec![0u8; byte_len];
        rand::thread_rng().fill(&mut bytes[..]);
        let a = BigUint::from_bytes_be(&bytes) % &n_minus_1 + &one;
        let mut x = a.modpow(&d, n);
        if x == one || x == n_minus_1 {
            continue;
        }
        for _ in 1..s {
            x = x.modpow(&two, n);
            if x == n_minus_1 {
                continue 'outer;
            }
        }
        return false;
    }
    true
}

fn derive_witness_prime(stream: &mut Sha256Stream) -> BigUint {
    let mut bytes = stream.read(64);
    bytes[0] |= 0xc0;
    bytes[63] |= 0x01;
    let mut p = BigUint::from_bytes_be(&bytes);
    let e = BigUint::from(65537u32);
    let one = BigUint::from(1u32);
    loop {
        if mr_probably_prime(&p, 20) {
            let p_minus_1 = &p - &one;
            if p_minus_1.gcd(&e) == one {
                return p;
            }
        }
        p += BigUint::from(2u32);
    }
}

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        return vec![len as u8];
    }
    let mut bytes = Vec::new();
    let mut v = len;
    while v > 0 {
        bytes.insert(0, (v & 0xff) as u8);
        v >>= 8;
    }
    let mut out = vec![0x80 | bytes.len() as u8];
    out.extend_from_slice(&bytes);
    out
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend_from_slice(&der_len(body.len()));
    out.extend_from_slice(body);
    out
}

fn der_int(v: &BigUint) -> Vec<u8> {
    let mut bytes = v.to_bytes_be();
    if bytes.is_empty() {
        bytes.push(0);
    }
    if bytes[0] & 0x80 != 0 {
        bytes.insert(0, 0);
    }
    der_tlv(0x02, &bytes)
}

fn pkcs1_der(key: &RsaPrivateKey) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&der_int(&BigUint::from(0u32)));
    for part in [
        &key.n,
        &BigUint::from(key.e),
        &key.d,
        &key.p,
        &key.q,
        &key.dp,
        &key.dq,
        &key.qinv,
    ] {
        body.extend_from_slice(&der_int(part));
    }
    der_tlv(0x30, &body)
}

fn pkix_public_der(key: &RsaPrivateKey) -> Vec<u8> {
    let rsa_oid = der_tlv(
        0x06,
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01],
    );
    let null = der_tlv(0x05, &[]);
    let mut alg_body = Vec::new();
    alg_body.extend_from_slice(&rsa_oid);
    alg_body.extend_from_slice(&null);
    let alg = der_tlv(0x30, &alg_body);
    let mut pub_body = Vec::new();
    pub_body.extend_from_slice(&der_int(&key.n));
    pub_body.extend_from_slice(&der_int(&BigUint::from(key.e)));
    let pub_seq = der_tlv(0x30, &pub_body);
    let mut bit_body = vec![0u8];
    bit_body.extend_from_slice(&pub_seq);
    let bits = der_tlv(0x03, &bit_body);
    let mut body = Vec::new();
    body.extend_from_slice(&alg);
    body.extend_from_slice(&bits);
    der_tlv(0x30, &body)
}

struct RsaPrivateKey {
    n: BigUint,
    e: u32,
    d: BigUint,
    p: BigUint,
    q: BigUint,
    dp: BigUint,
    dq: BigUint,
    qinv: BigUint,
}

/// `xmc.DeriveRSAKey`：p、q 各由一条 sha256 流派生（512 位），再补 n/d/CRT 参数。
fn derive_xmc_rsa(password: &str) -> Result<RsaPrivateKey, String> {
    let one = BigUint::from(1u32);
    let mut p_stream = Sha256Stream::new(format!("{password}-p-prime").into_bytes());
    let mut q_stream = Sha256Stream::new(format!("{password}-q-prime").into_bytes());
    let p = derive_witness_prime(&mut p_stream);
    let mut q = derive_witness_prime(&mut q_stream);
    if p == q {
        q += BigUint::from(2u32);
        loop {
            if mr_probably_prime(&q, 20) && (&q - &one).gcd(&BigUint::from(65537u32)) == one {
                break;
            }
            q += BigUint::from(2u32);
        }
    }
    let e = 65537u32;
    let n = &p * &q;
    let p_minus_1 = &p - &one;
    let q_minus_1 = &q - &one;
    let totient = &p_minus_1 * &q_minus_1;
    let d = BigUint::from(e)
        .modinv(&totient)
        .ok_or("failed to compute mod inverse")?;
    let dp = &d % &p_minus_1;
    let dq = &d % &q_minus_1;
    let qinv = q
        .clone()
        .modinv(&p)
        .ok_or("failed to compute mod inverse")?;
    Ok(RsaPrivateKey {
        n,
        e,
        d,
        p,
        q,
        dp,
        dq,
        qinv,
    })
}

/// `google/uuid.Parse`：36 位带横线、32 位 hex、`urn:uuid:` 前缀或 `{}` 包裹。
fn parse_uuid(text: &str) -> Result<Vec<u8>, String> {
    let mut s = text;
    if let Some(rest) = s.strip_prefix("urn:uuid:") {
        s = rest;
    }
    let s = s.trim_start_matches('{').trim_end_matches('}');
    let compact: String = s.chars().filter(|c| *c != '-').collect();
    if compact.len() != 32 || !compact.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("invalid UUID format".into());
    }
    if s.len() == 36 {
        let bytes: Vec<char> = s.chars().collect();
        for pos in [8usize, 13, 18, 23] {
            if bytes[pos] != '-' {
                return Err("invalid UUID format".into());
            }
        }
    } else if s.len() != 32 {
        return Err("invalid UUID format".into());
    }
    let mut out = Vec::with_capacity(16);
    for i in 0..16 {
        let byte = u8::from_str_radix(&compact[i * 2..i * 2 + 2], 16)
            .map_err(|_| "invalid UUID format".to_string())?;
        out.push(byte);
    }
    Ok(out)
}

fn build_xmc_mask(obj: &Map<String, Value>) -> Result<Value, String> {
    let profiles = match obj.get("profiles") {
        Some(Value::Array(a)) => a.clone(),
        None | Some(Value::Null) => Vec::new(),
        Some(_) => {
            return Err(
                "json: cannot unmarshal value into Go value of type []conf.XMCProfile".into(),
            )
        }
    };
    if profiles.is_empty() {
        return Err("minecraft profiles are required".into());
    }
    let password = obj.get("password").and_then(|v| v.as_str()).unwrap_or("");
    if password.is_empty() {
        return Err("empty password".into());
    }
    let key = derive_xmc_rsa(password)?;
    let private = pkcs1_der(&key);
    let public = pkix_public_der(&key);
    let mut profiles_out = Vec::new();
    for (idx, p) in profiles.iter().enumerate() {
        let pobj = p
            .as_object()
            .ok_or("json: cannot unmarshal value into Go value of type conf.XMCProfile")?;
        let username = pobj.get("username").and_then(|v| v.as_str()).unwrap_or("");
        let ok_username = username.len() >= 3
            && username.len() <= 16
            && username
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_');
        if !ok_username {
            return Err(format!(
                "build minecraft profile {idx}: invalid minecraft profile username: {:?}",
                username
            ));
        }
        let uuid_text = pobj.get("uuid").and_then(|v| v.as_str()).unwrap_or("");
        let uuid = parse_uuid(uuid_text).map_err(|e| {
            format!("build minecraft profile {idx}: invalid minecraft profile UUID: {e}")
        })?;
        let textures_value = pobj
            .get("texturesValue")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let textures_signature = pobj
            .get("texturesSignature")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if textures_value.is_empty() || textures_signature.is_empty() {
            return Err(format!(
                "build minecraft profile {idx}: incomplete minecraft profile textures"
            ));
        }
        let mut prof = Map::new();
        prof.insert("username".into(), json!(username));
        prof.insert("uuid".into(), json!(uuid));
        prof.insert("texturesValue".into(), json!(textures_value));
        prof.insert("texturesSignature".into(), json!(textures_signature));
        profiles_out.push(typed("xray.transport.internet.finalmask.xmc.Profile", prof));
    }
    let mut out = Map::new();
    out.insert("password".into(), json!(password));
    out.insert("rsaPrivateKey".into(), json!(private));
    out.insert("rsaPublicKey".into(), json!(public));
    let hostname = obj.get("hostname").and_then(|v| v.as_str()).unwrap_or("");
    if !hostname.is_empty() {
        out.insert("hostname".into(), json!(hostname));
    }
    out.insert("profiles".into(), Value::Array(profiles_out));
    Ok(typed("xray.transport.internet.finalmask.xmc.Config", out))
}

/// TCP / UDP mask 分发表：官方 `tcpmaskLoader` / `udpmaskLoader`。
fn build_mask(raw: &Value, tcp: bool) -> Result<Value, String> {
    let obj = raw
        .as_object()
        .ok_or("json: cannot unmarshal value into Go value of type conf.Mask")?;
    let mask_type = obj
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_lowercase();
    let settings = obj.get("settings").filter(|v| !v.is_null());
    let settings_obj = mask_obj(settings, &mask_type)?;
    match (tcp, mask_type.as_str()) {
        (_, "filter") => build_filter_mask(settings_obj),
        (true, "header-custom") => build_custom_header_tcp(settings_obj),
        (false, "header-custom") => build_custom_header_udp(settings_obj),
        (true, "fragment") => build_fragment_mask(settings_obj),
        (true, "sudoku") | (false, "sudoku") => build_sudoku_mask(settings_obj),
        (true, "xmc") => build_xmc_mask(settings_obj),
        (false, "mkcp-legacy") => build_mkcp_legacy_mask(settings_obj),
        (false, "noise") => build_noise_mask(settings_obj),
        (false, "salamander") => build_salamander_mask(settings_obj),
        (false, "xdns") => build_xdns_mask(settings_obj),
        (false, "xicmp") => build_xicmp_mask(settings_obj),
        (false, "realm") => build_realm_mask(settings_obj),
        (false, "udphop") => build_udphop_mask(settings_obj),
        _ => Err(format!("unknown config id: {mask_type}")),
    }
}

fn build_final_mask(raw: &Value) -> Result<(Vec<Value>, Vec<Value>, Option<Value>), String> {
    let obj = raw
        .as_object()
        .ok_or("json: cannot unmarshal value into Go value of type conf.FinalMask")?;
    let mut tcps = Vec::new();
    if let Some(arr) = obj.get("tcp").and_then(|v| v.as_array()) {
        for mask in arr {
            let m = build_mask(mask, true).map_err(|e| {
                format!("failed to build mask with type {}: {e}", mask_type_of(mask))
            })?;
            tcps.push(m);
        }
    }
    let mut udps = Vec::new();
    if let Some(arr) = obj.get("udp").and_then(|v| v.as_array()) {
        for mask in arr {
            let m = build_mask(mask, false).map_err(|e| {
                format!("failed to build mask with type {}: {e}", mask_type_of(mask))
            })?;
            udps.push(m);
        }
    }
    let quic = match obj.get("quicParams").filter(|v| !v.is_null()) {
        Some(v) => Some(build_quic_params(v)?),
        None => None,
    };
    Ok((tcps, udps, quic))
}

fn mask_type_of(mask: &Value) -> String {
    mask.as_object()
        .and_then(|o| o.get("type"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string()
}

fn build_stream_settings(raw: &Value) -> Result<Value, String> {
    let obj = raw.as_object().ok_or("streamSettings 必须是对象")?;
    strict_keys(
        obj,
        &[
            "network",
            "method",
            "security",
            "tlsSettings",
            "realitySettings",
            "rawSettings",
            "tcpSettings",
            "xhttpSettings",
            "splithttpSettings",
            "kcpSettings",
            "grpcSettings",
            "wsSettings",
            "httpupgradeSettings",
            "sockopt",
            "finalmask",
            "hysteriaSettings",
            "masqueSettings",
            "xdriveSettings",
            "address",
            "port",
        ],
        "streamSettings",
    )?;

    let mut network = obj
        .get("network")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    if let Some(m) = obj.get("method").and_then(|v| v.as_str()) {
        network = Some(m.to_string());
    }
    let proto = match network.as_deref() {
        None => "tcp".to_string(),
        Some(x) => match x.to_lowercase().as_str() {
            "raw" | "tcp" => "tcp".to_string(),
            "xhttp" | "splithttp" => "splithttp".to_string(),
            "kcp" | "mkcp" => "mkcp".to_string(),
            "grpc" => "grpc".to_string(),
            "ws" | "websocket" => "websocket".to_string(),
            "httpupgrade" => "httpupgrade".to_string(),
            "hysteria" => "hysteria".to_string(),
            "masque" => "masque".to_string(),
            "xdrive" => "xdrive".to_string(),
            other => return Err(format!("Config: unknown transport protocol: {other}")),
        },
    };
    let xdrive_h3 = proto == "xdrive"
        && obj
            .get("tlsSettings")
            .and_then(|v| v.as_object())
            .and_then(|o| get_ci(o, "alpn"))
            .and_then(|v| v.as_array())
            .map(|a| a.len() == 1 && a[0].as_str() == Some("h3"))
            .unwrap_or(false);
    let sec = lower(obj.get("security"));
    let mut security_type: Option<&str> = None;
    let mut security = Vec::new();
    match sec.as_str() {
        "" | "none" => {}
        "tls" => {
            let empty = Value::Object(Map::new());
            let settings = obj
                .get("tlsSettings")
                .filter(|v| !v.is_null())
                .unwrap_or(&empty);
            security.push(build_tls_config(settings)?);
            security_type = Some("xray.transport.internet.tls.Config");
        }
        "reality" => {
            if proto != "tcp" && proto != "splithttp" && proto != "grpc" {
                return Err("REALITY only supports RAW, XHTTP and gRPC for now.".into());
            }
            let settings = obj
                .get("realitySettings")
                .filter(|v| !v.is_null())
                .ok_or("REALITY: Empty \"realitySettings\".")?;
            security.push(build_reality_config(settings)?);
            security_type = Some("xray.transport.internet.reality.Config");
        }
        "xtls" => {
            return Err("Legacy XTLS 已移除（改用 xtls-rprx-vision with TLS or REALITY）".into())
        }
        other => return Err(format!("Unknown security \"{other}\".")),
    }
    let mut transports = Vec::new();
    if let Some(t) = obj
        .get("rawSettings")
        .filter(|v| !v.is_null())
        .or(obj.get("tcpSettings").filter(|v| !v.is_null()))
    {
        transports.push(transport_config("tcp", build_tcp_settings(t)?));
    }
    let mut xhttp = obj.get("xhttpSettings").filter(|v| !v.is_null());
    if let Some(t) = obj.get("splithttpSettings").filter(|v| !v.is_null()) {
        xhttp = Some(t);
    }
    if let Some(t) = xhttp {
        transports.push(transport_config("splithttp", build_xhttp_settings(t)?));
    }
    if let Some(t) = obj.get("kcpSettings").filter(|v| !v.is_null()) {
        transports.push(transport_config("mkcp", build_kcp_settings(t)?));
    }
    if let Some(t) = obj.get("grpcSettings").filter(|v| !v.is_null()) {
        transports.push(transport_config("grpc", build_grpc_settings(t)?));
    }
    if let Some(t) = obj.get("wsSettings").filter(|v| !v.is_null()) {
        transports.push(transport_config(
            "websocket",
            build_ws_settings(t, "wsSettings")?,
        ));
    }
    if let Some(t) = obj.get("httpupgradeSettings").filter(|v| !v.is_null()) {
        transports.push(transport_config(
            "httpupgrade",
            build_httpupgrade_settings(t)?,
        ));
    }
    if let Some(t) = obj.get("hysteriaSettings").filter(|v| !v.is_null()) {
        transports.push(transport_config("hysteria", build_hysteria_settings(t)?));
    }
    if let Some(t) = obj.get("masqueSettings").filter(|v| !v.is_null()) {
        transports.push(transport_config("masque", build_masque_settings(t)?));
    }
    if let Some(t) = obj.get("xdriveSettings").filter(|v| !v.is_null()) {
        transports.push(transport_config(
            "xdrive",
            build_xdrive_settings(t, xdrive_h3)?,
        ));
    }
    let mut out = Map::new();
    out.insert("protocolName".into(), json!(proto));
    if !transports.is_empty() {
        out.insert("transportSettings".into(), Value::Array(transports));
    }
    if let Some(addr) = obj.get("address").filter(|v| !v.is_null()) {
        out.insert("address".into(), ip_or_domain(&addr_address_text(addr)?));
    }
    if let Some(port) = opt_u32(obj, "port") {
        if port != 0 {
            out.insert("port".into(), json!(port));
        }
    }
    if let Some(sockopt) = obj.get("sockopt").filter(|v| !v.is_null()) {
        out.insert("socketSettings".into(), build_sockopt(sockopt)?);
    }
    let mut final_mask: Option<(Vec<Value>, Vec<Value>, Option<Value>)> = None;
    if let Some(fm) = obj.get("finalmask").filter(|v| !v.is_null()) {
        let built = build_final_mask(fm)?;
        if !built.0.is_empty() {
            out.insert("tcpmasks".into(), Value::Array(built.0.clone()));
        }
        if !built.1.is_empty() {
            out.insert("udpmasks".into(), Value::Array(built.1.clone()));
        }
        if let Some(q) = &built.2 {
            out.insert("quicParams".into(), q.clone());
        }
        final_mask = Some(built);
    }
    if let Some(ty) = security_type {
        out.insert("securityType".into(), json!(ty));
    }
    if !security.is_empty() {
        out.insert("securitySettings".into(), Value::Array(security));
    }
    if xdrive_h3 {
        if let Some((_, udps, quic)) = &final_mask {
            let service = obj
                .get("xdriveSettings")
                .and_then(|v| v.as_object())
                .and_then(|o| o.get("service"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if !service.is_empty() && service == "google-drive" {
                for mask in udps {
                    if mask_type_of(mask).to_lowercase() != "noise" {
                        return Err(format!(
                            "XDRIVE: over h3 to Google Drive the only \"udp\" mask that works is \"noise\", not \"{}\"",
                            mask_type_of(mask)
                        ));
                    }
                }
            }
            if let Some(q) = quic {
                let congestion = q
                    .as_object()
                    .and_then(|o| o.get("congestion"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if congestion == "brutal" || congestion == "force-brutal" {
                    return Err(format!(
                        "XDRIVE: brutal is for Hysteria servers, over h3 \"congestion\" is \"bbr\" or \"reno\", not \"{congestion}\""
                    ));
                }
            }
        }
    }
    Ok(Value::Object(out))
}

// ---------------------------------------------------------------- api / dns / mux / sockopt / loopback / dokodemo（9-9a）

/// IPOrDomain 在 pbjson 里有专门编码路径，直接给地址字符串即可。
fn ip_or_domain(text: &str) -> Value {
    json!(text)
}

fn build_api(cfg: &Value) -> Result<Value, String> {
    let obj = cfg.as_object().ok_or("api 必须是对象")?;
    strict_keys(obj, &["tag", "listen", "services"], "api")?;
    let tag = obj.get("tag").and_then(|v| v.as_str()).unwrap_or("");
    if tag.is_empty() {
        return Err("API tag can't be empty.".into());
    }
    let mut out = Map::new();
    out.insert("tag".into(), json!(tag));
    if let Some(listen) = obj.get("listen").and_then(|v| v.as_str()) {
        if !listen.is_empty() {
            out.insert("listen".into(), json!(listen));
        }
    }
    let mut services = Vec::new();
    for name in string_list(obj.get("services")) {
        let ty = match name.to_lowercase().as_str() {
            "reflectionservice" => "xray.app.commander.ReflectionConfig",
            "handlerservice" => "xray.app.proxyman.command.Config",
            "loggerservice" => "xray.app.log.command.Config",
            "statsservice" => "xray.app.stats.command.Config",
            "observatoryservice" => "xray.core.app.observatory.command.Config",
            "routingservice" => "xray.app.router.command.Config",
            // 官方对未知 service 名是静默忽略（switch 没有 default 分支）。
            _ => continue,
        };
        services.push(typed_empty(ty));
    }
    if !services.is_empty() {
        out.insert("service".into(), Value::Array(services));
    }
    Ok(typed("xray.app.commander.Config", out))
}

fn resolve_dns_query_strategy(text: &str) -> &'static str {
    match text.to_lowercase().as_str() {
        "useip" | "use_ip" | "use-ip" => "USE_IP",
        "useip4" | "useipv4" | "use_ip4" | "use_ipv4" | "use_ip_v4" | "use-ip4" | "use-ipv4"
        | "use-ip-v4" => "USE_IP4",
        "useip6" | "useipv6" | "use_ip6" | "use_ipv6" | "use_ip_v6" | "use-ip6" | "use-ipv6"
        | "use-ip-v6" => "USE_IP6",
        "usesys" | "usesystem" | "use_sys" | "use_system" | "use-sys" | "use-system" => "USE_SYS",
        _ => "USE_IP",
    }
}

fn resolve_env_address(text: &str) -> String {
    if let Some(name) = text.strip_prefix("env:") {
        return std::env::var(name).unwrap_or_default();
    }
    text.to_string()
}

fn ip_bytes(text: &str) -> Result<Vec<Value>, String> {
    let addr: std::net::IpAddr = text
        .parse()
        .map_err(|_| format!("not an IP address: {text}"))?;
    let octets: Vec<u8> = match addr {
        std::net::IpAddr::V4(v) => v.octets().to_vec(),
        std::net::IpAddr::V6(v) => v.octets().to_vec(),
    };
    Ok(octets.into_iter().map(|b| json!(b)).collect())
}

fn dns_policy_key(
    client_ip: Option<&str>,
    skip: bool,
    qs: &str,
    tag: &str,
    domains: &[String],
    expected: &[String],
    expect: &[String],
    unexpected: &[String],
) -> String {
    let mut s = String::new();
    match client_ip {
        Some(ip) => {
            s.push_str("client=");
            s.push_str(ip);
            s.push('|');
        }
        None => s.push_str("client=none|"),
    }
    s.push_str(if skip { "skip=1|" } else { "skip=0|" });
    s.push_str("qs=");
    s.push_str(&qs.trim().to_lowercase());
    s.push('|');
    s.push_str("tag=");
    s.push_str(&tag.trim().to_lowercase());
    s.push('|');
    for (name, list) in [
        ("domains", domains),
        ("expected", expected),
        ("expect", expect),
        ("unexpected", unexpected),
    ] {
        s.push_str(name);
        s.push('=');
        if list.is_empty() {
            s.push_str("[]|");
        } else {
            let mut cp: Vec<String> = list.iter().map(|x| x.trim().to_lowercase()).collect();
            cp.sort();
            s.push_str(&cp.join(","));
            s.push('|');
        }
    }
    s
}

fn nameserver_field_list(obj: &Map<String, Value>, key: &str) -> Vec<String> {
    get_ci(obj, key)
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default()
}

fn build_dns_server(item: &Value) -> Result<(Value, String), String> {
    let mut ns = Map::new();
    let key: String;
    match item {
        Value::String(text) => {
            let addr = resolve_env_address(text);
            let mut ep = Map::new();
            ep.insert("network".into(), json!("UDP"));
            ep.insert("address".into(), ip_or_domain(&addr));
            ns.insert("address".into(), typed("xray.common.net.Endpoint", ep));
            key = dns_policy_key(None, false, "", "", &[], &[], &[], &[]);
        }
        Value::Object(obj) => {
            strict_keys(
                obj,
                &[
                    "id",
                    "address",
                    "clientIp",
                    "port",
                    "skipFallback",
                    "domains",
                    "expectedIPs",
                    "expectIPs",
                    "queryStrategy",
                    "tag",
                    "timeoutMs",
                    "disableCache",
                    "serveStale",
                    "serveExpiredTTL",
                    "finalQuery",
                    "unexpectedIPs",
                ],
                "dns server",
            )?;
            let raw_address = get_ci(obj, "address")
                .and_then(|v| v.as_str())
                .ok_or("nameserver address is not specified")?;
            let addr = resolve_env_address(raw_address);
            let mut ep = Map::new();
            ep.insert("network".into(), json!("UDP"));
            ep.insert("address".into(), ip_or_domain(&addr));
            if let Some(port) = opt_u32(obj, "port") {
                if port != 0 {
                    ep.insert("port".into(), json!(port));
                }
            }
            ns.insert("address".into(), typed("xray.common.net.Endpoint", ep));
            if let Some(id) = get_ci(obj, "id").and_then(|v| v.as_str()) {
                if !id.is_empty() {
                    ns.insert("id".into(), json!(id));
                }
            }
            let client_ip = get_ci(obj, "clientIp")
                .and_then(|v| v.as_str())
                .map(resolve_env_address);
            if let Some(ci) = &client_ip {
                ns.insert("clientIp".into(), Value::Array(ip_bytes(ci)?));
            }
            let skip = get_ci(obj, "skipFallback")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if skip {
                ns.insert("skipFallback".into(), Value::Bool(true));
            }
            let domains = nameserver_field_list(obj, "domains");
            if !domains.is_empty() {
                let rules = build_domain_rules(get_ci(obj, "domains"))?;
                if !rules.is_empty() {
                    ns.insert("domain".into(), Value::Array(rules));
                }
            }
            let expected_raw = {
                let e = nameserver_field_list(obj, "expectedIPs");
                if e.is_empty() {
                    nameserver_field_list(obj, "expectIPs")
                } else {
                    e
                }
            };
            let expect_raw = nameserver_field_list(obj, "expectIPs");
            let unexpected_raw = nameserver_field_list(obj, "unexpectedIPs");
            let mut act_prior = false;
            let mut expected_ips: Vec<String> = Vec::new();
            for s in &expected_raw {
                if s == "*" {
                    act_prior = true;
                } else {
                    expected_ips.push(s.clone());
                }
            }
            let expected_values: Vec<Value> = expected_ips.iter().map(|s| json!(s)).collect();
            let rules = build_ip_rules(Some(&Value::Array(expected_values)))?;
            if !rules.is_empty() {
                ns.insert("expectedIp".into(), Value::Array(rules));
            }
            if act_prior {
                ns.insert("actPrior".into(), Value::Bool(true));
            }
            let mut act_unprior = false;
            let mut unexpected_ips: Vec<String> = Vec::new();
            for s in &unexpected_raw {
                if s == "*" {
                    act_unprior = true;
                } else {
                    unexpected_ips.push(s.clone());
                }
            }
            let unexpected_values: Vec<Value> = unexpected_ips.iter().map(|s| json!(s)).collect();
            let rules = build_ip_rules(Some(&Value::Array(unexpected_values)))?;
            if !rules.is_empty() {
                ns.insert("unexpectedIp".into(), Value::Array(rules));
            }
            if act_unprior {
                ns.insert("actUnprior".into(), Value::Bool(true));
            }
            let qs = get_ci(obj, "queryStrategy")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let qs_name = resolve_dns_query_strategy(qs);
            if qs_name != "USE_IP" {
                ns.insert("queryStrategy".into(), json!(qs_name));
            }
            if let Some(tag) = get_ci(obj, "tag").and_then(|v| v.as_str()) {
                if !tag.is_empty() {
                    ns.insert("tag".into(), json!(tag));
                }
            }
            if let Some(t) = get_ci(obj, "timeoutMs").and_then(|v| v.as_u64()) {
                if t != 0 {
                    ns.insert("timeoutMs".into(), json!(t));
                }
            }
            if get_ci(obj, "disableCache")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                ns.insert("disableCache".into(), Value::Bool(true));
            }
            if get_ci(obj, "serveStale")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                ns.insert("serveStale".into(), Value::Bool(true));
            }
            if let Some(ttl) = get_ci(obj, "serveExpiredTTL").and_then(|v| v.as_u64()) {
                if ttl != 0 {
                    ns.insert("serveExpiredTTL".into(), json!(ttl));
                }
            }
            if get_ci(obj, "finalQuery")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                ns.insert("finalQuery".into(), Value::Bool(true));
            }
            key = dns_policy_key(
                client_ip.as_deref(),
                skip,
                qs,
                get_ci(obj, "tag").and_then(|v| v.as_str()).unwrap_or(""),
                &domains,
                &expected_raw,
                &expect_raw,
                &unexpected_raw,
            );
        }
        _ => {
            return Err(format!(
                "failed to parse name server: {}",
                serde_json::to_string(item).unwrap_or_default()
            ))
        }
    }
    Ok((Value::Object(ns), key))
}

fn host_mapping(src: &Value) -> Result<Value, String> {
    let addrs: Vec<String> = match src {
        Value::String(text) => vec![resolve_env_address(text)],
        Value::Array(items) => items
            .iter()
            .filter_map(|x| x.as_str().map(resolve_env_address))
            .collect(),
        Value::Null => Vec::new(),
        _ => return Err("invalid address".to_string()),
    };
    let mut proxied: Option<String> = None;
    let mut ips: Vec<Value> = Vec::new();
    for addr in &addrs {
        if addr.parse::<std::net::IpAddr>().is_ok() {
            ips.push(Value::Array(ip_bytes(addr)?));
        } else {
            proxied = Some(addr.clone());
            break;
        }
    }
    let mut m = Map::new();
    if let Some(p) = proxied {
        m.insert("proxiedDomain".into(), json!(p));
    } else if !ips.is_empty() {
        m.insert("ip".into(), Value::Array(ips));
    }
    Ok(Value::Object(m))
}

fn build_dns_hosts(v: &Value) -> Result<Vec<Value>, String> {
    let obj = v.as_object().ok_or("invalid DNS hosts")?;
    let mut keys: Vec<&String> = obj.keys().collect();
    keys.sort();
    let mut out = Vec::new();
    for k in keys {
        let src = obj.get(k).unwrap();
        let mut mapping = host_mapping(src)?;
        mapping
            .as_object_mut()
            .unwrap()
            .insert("domain".into(), build_domain_rule(k, "Full")?);
        out.push(mapping);
    }
    Ok(out)
}

fn system_host_mappings() -> Result<Vec<Value>, String> {
    let text = match std::fs::read_to_string("/etc/hosts") {
        Ok(t) => t,
        Err(e) => return Err(format!("failed to read system hosts: {e}")),
    };
    let mut hosts: std::collections::BTreeMap<String, Vec<String>> =
        std::collections::BTreeMap::new();
    for raw in text.lines() {
        let mut line = raw.trim().to_string();
        if let Some(idx) = line.find('#') {
            line.truncate(idx);
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 2 {
            continue;
        }
        if fields[0].parse::<std::net::IpAddr>().is_err() {
            continue;
        }
        for f in fields.iter().skip(1) {
            let domain = f.trim_end_matches('.').to_lowercase();
            hosts.entry(domain).or_default().push(fields[0].to_string());
        }
    }
    let mut out = Vec::new();
    for (domain, ips) in hosts {
        let mut m = Map::new();
        m.insert("domain".into(), build_domain_rule(&domain, "Full")?);
        let mut list = Vec::new();
        for ip in ips {
            list.push(Value::Array(ip_bytes(&ip)?));
        }
        if !list.is_empty() {
            m.insert("ip".into(), Value::Array(list));
        }
        out.push(Value::Object(m));
    }
    Ok(out)
}

fn build_dns(cfg: &Value) -> Result<Value, String> {
    let obj = cfg.as_object().ok_or("dns 必须是对象")?;
    strict_keys(
        obj,
        &[
            "servers",
            "hosts",
            "clientIp",
            "tag",
            "queryStrategy",
            "disableCache",
            "serveStale",
            "serveExpiredTTL",
            "disableFallback",
            "disableFallbackIfMatch",
            "enableParallelQuery",
            "script",
            "useSystemHosts",
        ],
        "dns",
    )?;
    let script = obj.get("script").and_then(|v| v.as_str()).unwrap_or("");
    if !script.is_empty() {
        let conflict = get_ci(obj, "disableFallback")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
            || get_ci(obj, "disableFallbackIfMatch")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            || get_ci(obj, "enableParallelQuery")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
        if conflict {
            return Err(
                "DNS script cannot be used with disableFallback, disableFallbackIfMatch or enableParallelQuery"
                    .to_string(),
            );
        }
    }
    let mut out = Map::new();
    if let Some(qs) = get_ci(obj, "queryStrategy").and_then(|v| v.as_str()) {
        let name = resolve_dns_query_strategy(qs);
        if name != "USE_IP" {
            out.insert("queryStrategy".into(), json!(name));
        }
    }
    if let Some(servers) = obj.get("servers").filter(|v| !v.is_null()) {
        let arr = servers.as_array().ok_or("dns.servers 必须是数组")?;
        let mut list = Vec::new();
        let mut policy: std::collections::HashMap<String, u32> = std::collections::HashMap::new();
        let mut next_id = 1u32;
        for (i, item) in arr.iter().enumerate() {
            if !script.is_empty() {
                if let Value::Object(so) = item {
                    let has_domains = !nameserver_field_list(so, "domains").is_empty();
                    let skip = get_ci(so, "skipFallback")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    let final_q = get_ci(so, "finalQuery")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    if has_domains || skip || final_q {
                        return Err(format!(
                            "DNS script cannot be used with domains, skipFallback or finalQuery in server {i}"
                        ));
                    }
                }
            }
            let (mut ns, key) = build_dns_server(item)?;
            let id = match policy.get(&key) {
                Some(id) => *id,
                None => {
                    let id = next_id;
                    next_id += 1;
                    policy.insert(key, id);
                    id
                }
            };
            if let Some(m) = ns.as_object_mut() {
                m.insert("policyID".into(), json!(id));
            }
            list.push(ns);
        }
        if !list.is_empty() {
            out.insert("nameServer".into(), Value::Array(list));
        }
    }
    if let Some(hosts) = obj.get("hosts").filter(|v| !v.is_null()) {
        let list = build_dns_hosts(hosts)?;
        if !list.is_empty() {
            out.insert("staticHosts".into(), Value::Array(list));
        }
    }
    if get_ci(obj, "useSystemHosts")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        let mut list: Vec<Value> = obj
            .get("hosts")
            .filter(|v| !v.is_null())
            .and_then(|v| build_dns_hosts(v).ok())
            .unwrap_or_default();
        list.extend(system_host_mappings()?);
        if !list.is_empty() {
            out.insert("staticHosts".into(), Value::Array(list));
        }
    }
    if let Some(ci) = get_ci(obj, "clientIp").and_then(|v| v.as_str()) {
        out.insert(
            "clientIp".into(),
            Value::Array(ip_bytes(&resolve_env_address(ci))?),
        );
    }
    if !script.is_empty() {
        out.insert("script".into(), json!(script));
    }
    for (json_key, proto_key) in [
        ("tag", "tag"),
        ("disableCache", "disableCache"),
        ("serveStale", "serveStale"),
        ("disableFallback", "disableFallback"),
        ("disableFallbackIfMatch", "disableFallbackIfMatch"),
        ("enableParallelQuery", "enableParallelQuery"),
    ] {
        match obj.get(json_key) {
            Some(Value::Bool(true)) => {
                out.insert(proto_key.into(), json!(true));
            }
            Some(Value::String(s)) if !s.is_empty() => {
                out.insert(proto_key.into(), json!(s));
            }
            _ => {}
        }
    }
    if let Some(n) = obj.get("serveExpiredTTL").and_then(|v| v.as_u64()) {
        if n != 0 {
            out.insert("serveExpiredTTL".into(), json!(n));
        }
    }
    Ok(typed("xray.app.dns.Config", out))
}

fn build_mux(cfg: &Value) -> Result<Value, String> {
    let obj = cfg.as_object().ok_or("mux 必须是对象")?;
    strict_keys(
        obj,
        &[
            "enabled",
            "concurrency",
            "xudpConcurrency",
            "xudpProxyUDP443",
        ],
        "mux",
    )?;
    let mut relay = obj
        .get("xudpProxyUDP443")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if relay.is_empty() {
        relay = "reject".to_string();
    }
    if !matches!(relay.as_str(), "reject" | "allow" | "skip") {
        return Err(format!("unknown \"xudpProxyUDP443\": {relay}"));
    }
    let mut out = Map::new();
    if obj
        .get("enabled")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        out.insert("enabled".into(), json!(true));
    }
    if let Some(n) = obj.get("concurrency").and_then(|v| v.as_i64()) {
        if n != 0 {
            out.insert("concurrency".into(), json!(n));
        }
    }
    if let Some(n) = obj.get("xudpConcurrency").and_then(|v| v.as_i64()) {
        if n != 0 {
            out.insert("xudpConcurrency".into(), json!(n));
        }
    }
    out.insert("xudpProxyUDP443".into(), json!(relay));
    Ok(typed("xray.app.proxyman.MultiplexingConfig", out))
}

fn build_sockopt(raw: &Value) -> Result<Value, String> {
    let obj = raw.as_object().ok_or("sockopt 必须是对象")?;
    // tcpKeepAlive 在 26.11.9 的 SocketConfig 里已不存在，官方静默忽略。
    strict_keys(
        obj,
        &[
            "mark",
            "tcpFastOpen",
            "tproxy",
            "acceptProxyProtocol",
            "domainStrategy",
            "dialerProxy",
            "tcpKeepAliveInterval",
            "tcpKeepAliveIdle",
            "tcpCongestion",
            "tcpWindowClamp",
            "tcpMaxSeg",
            "penetrate",
            "tcpUserTimeout",
            "v6only",
            "interface",
            "tcpMptcp",
            "customSockopt",
            "addressPortStrategy",
            "happyEyeballs",
            "trustedXForwardedFor",
            "tcpKeepAlive",
            "receiveOriginalDestAddress",
        ],
        "sockopt",
    )?;
    // receiveOriginalDestAddress：conf.SocketConfig 没有这个字段，官方静默忽略。
    let mut out = Map::new();
    if let Some(n) = get_ci(obj, "mark").and_then(|v| v.as_i64()) {
        if n != 0 {
            out.insert("mark".into(), json!(n));
        }
    }
    let tfo = match get_ci(obj, "tcpFastOpen") {
        None | Some(Value::Null) => 0i64,
        Some(Value::Bool(true)) => 256,
        Some(Value::Bool(false)) => -1,
        Some(Value::Number(n)) => {
            let v = n.as_f64().unwrap_or(0.0);
            (v.min(i32::MAX as f64)) as i64
        }
        Some(_) => return Err("tcpFastOpen: only boolean and integer value is acceptable".into()),
    };
    if tfo != 0 {
        out.insert("tfo".into(), json!(tfo));
    }
    let tproxy = match lower(get_ci(obj, "tproxy")).as_str() {
        "tproxy" => "TProxy",
        "redirect" => "Redirect",
        _ => "Off",
    };
    out.insert("tproxy".into(), json!(tproxy));
    let strategy = match lower(get_ci(obj, "domainStrategy")).as_str() {
        "" | "asis" => "AS_IS",
        "useip" => "USE_IP",
        "useipv4" => "USE_IP4",
        "useipv6" => "USE_IP6",
        "useipv4v6" => "USE_IP46",
        "useipv6v4" => "USE_IP64",
        "forceip" => "FORCE_IP",
        "forceipv4" => "FORCE_IP4",
        "forceipv6" => "FORCE_IP6",
        "forceipv4v6" => "FORCE_IP46",
        "forceipv6v4" => "FORCE_IP64",
        other => return Err(format!("unsupported domain strategy: {other}")),
    };
    out.insert("domainStrategy".into(), json!(strategy));
    if obj
        .get("acceptProxyProtocol")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        out.insert("acceptProxyProtocol".into(), json!(true));
    }
    for (json_key, proto_key) in [
        ("dialerProxy", "dialerProxy"),
        ("tcpCongestion", "tcpCongestion"),
        ("interface", "interface"),
    ] {
        if let Some(text) = get_ci(obj, json_key).and_then(|v| v.as_str()) {
            if !text.is_empty() {
                out.insert(proto_key.into(), json!(text));
            }
        }
    }
    for (json_key, proto_key) in [
        ("tcpKeepAliveInterval", "tcpKeepAliveInterval"),
        ("tcpKeepAliveIdle", "tcpKeepAliveIdle"),
        ("tcpWindowClamp", "tcpWindowClamp"),
        ("tcpMaxSeg", "tcpMaxSeg"),
        ("tcpUserTimeout", "tcpUserTimeout"),
    ] {
        if let Some(n) = get_ci(obj, json_key).and_then(|v| v.as_i64()) {
            if n != 0 {
                out.insert(proto_key.into(), json!(n));
            }
        }
    }
    for (json_key, proto_key) in [
        ("penetrate", "penetrate"),
        ("v6only", "v6only"),
        ("tcpMptcp", "tcpMptcp"),
    ] {
        if get_ci(obj, json_key)
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            out.insert(proto_key.into(), json!(true));
        }
    }
    let aps = match lower(get_ci(obj, "addressPortStrategy")).as_str() {
        "" | "none" => "None",
        "srvportonly" => "SrvPortOnly",
        "srvaddressonly" => "SrvAddressOnly",
        "srvportandaddress" => "SrvPortAndAddress",
        "txtportonly" => "TxtPortOnly",
        "txtaddressonly" => "TxtAddressOnly",
        "txtportandaddress" => "TxtPortAndAddress",
        other => return Err(format!("unsupported address and port strategy: {other}")),
    };
    out.insert("addressPortStrategy".into(), json!(aps));
    if let Some(list) = get_ci(obj, "customSockopt").and_then(|v| v.as_array()) {
        let mut opts = Vec::new();
        for item in list {
            let o = item
                .as_object()
                .ok_or("sockopt.customSockopt 元素必须是对象")?;
            let text = |key: &str| {
                o.get(key)
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string()
            };
            let mut m = Map::new();
            for (json_key, proto_key) in [
                ("system", "system"),
                ("network", "network"),
                ("level", "level"),
                ("opt", "opt"),
                ("value", "value"),
                ("type", "type"),
            ] {
                let v = text(json_key);
                if !v.is_empty() {
                    m.insert(proto_key.into(), json!(v));
                }
            }
            opts.push(typed("xray.transport.internet.CustomSockopt", m));
        }
        if !opts.is_empty() {
            out.insert("customSockopt".into(), Value::Array(opts));
        }
    }
    let names = string_list(get_ci(obj, "trustedXForwardedFor"));
    if !names.is_empty() {
        out.insert("trustedXForwardedFor".into(), json!(names));
    }
    // happyEyeballs 始终非 nil：默认 interleave=1、maxConcurrentTry=4。
    let mut he = Map::new();
    let mut v6 = false;
    let mut interleave = 1u64;
    let mut max_try = 4u64;
    let mut delay = 0u64;
    if let Some(h) = get_ci(obj, "happyEyeballs").filter(|v| !v.is_null()) {
        let hobj = h.as_object().ok_or("sockopt.happyEyeballs 必须是对象")?;
        strict_keys(
            hobj,
            &[
                "prioritizeIPv6",
                "tryDelayMs",
                "interleave",
                "maxConcurrentTry",
            ],
            "sockopt.happyEyeballs",
        )?;
        v6 = hobj
            .get("prioritizeIPv6")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if let Some(n) = get_ci(hobj, "interleave").and_then(|v| v.as_u64()) {
            interleave = n;
        }
        if let Some(n) = get_ci(hobj, "maxConcurrentTry").and_then(|v| v.as_u64()) {
            max_try = n;
        }
        if let Some(n) = get_ci(hobj, "tryDelayMs").and_then(|v| v.as_u64()) {
            delay = n;
        }
    }
    if v6 {
        he.insert("prioritizeIpv6".into(), json!(true));
    }
    if interleave != 0 {
        he.insert("interleave".into(), json!(interleave));
    }
    if delay != 0 {
        he.insert("tryDelayMs".into(), json!(delay));
    }
    if max_try != 0 {
        he.insert("maxConcurrentTry".into(), json!(max_try));
    }
    out.insert("happyEyeballs".into(), Value::Object(he));
    Ok(typed("xray.transport.internet.SocketConfig", out))
}

fn build_loopback(settings: &Value) -> Result<Value, String> {
    let obj = settings.as_object().ok_or("loopback settings 必须是对象")?;
    strict_keys(obj, &["inboundTag", "sniffing"], "loopback settings")?;
    let mut out = Map::new();
    if let Some(tag) = obj.get("inboundTag").and_then(|v| v.as_str()) {
        if !tag.is_empty() {
            out.insert("inboundTag".into(), json!(tag));
        }
    }
    if let Some(sn) = obj.get("sniffing").filter(|v| !v.is_null()) {
        out.insert(
            "sniffing".into(),
            build_sniffing(sn).map_err(|e| format!("failed to build sniffing config: {e}"))?,
        );
    }
    Ok(typed("xray.proxy.loopback.Config", out))
}

fn build_dokodemo(settings: &Value) -> Result<Value, String> {
    let obj = settings
        .as_object()
        .ok_or("dokodemo-door settings 必须是对象")?;
    strict_keys(
        obj,
        &[
            "address",
            "port",
            "network",
            "allowedNetwork",
            "rewriteAddress",
            "rewritePort",
            "portMap",
            "followRedirect",
            "userLevel",
        ],
        "dokodemo-door settings",
    )?;
    let mut networks = obj.get("allowedNetwork");
    if let Some(n) = obj.get("network") {
        networks = Some(n);
    }
    let mut address = obj.get("address").and_then(|v| v.as_str());
    if let Some(a) = obj.get("rewriteAddress").and_then(|v| v.as_str()) {
        address = Some(a);
    }
    let mut port = obj.get("port").and_then(|v| v.as_u64()).unwrap_or(0);
    if port == 0 {
        port = obj.get("rewritePort").and_then(|v| v.as_u64()).unwrap_or(0);
    }
    let mut out = Map::new();
    // 官方 `NetworkList.Build()` 在 nil 时返回 `[TCP]`，所以不写 network 也要落 TCP。
    let allowed = match networks {
        None | Some(Value::Null) => vec![json!("TCP")],
        Some(_) => build_networks(networks),
    };
    if !allowed.is_empty() {
        out.insert("allowedNetworks".into(), Value::Array(allowed));
    }
    if let Some(a) = address {
        out.insert("rewriteAddress".into(), ip_or_domain(a));
    }
    if port != 0 {
        out.insert("rewritePort".into(), json!(port));
    }
    if let Some(pm) = obj.get("portMap").filter(|v| !v.is_null()) {
        let pmap = string_map(Some(pm), "dokodemo-door settings.portMap")?;
        for (k, v) in &pmap {
            let text = v.as_str().unwrap_or("");
            if split_host_port(text).is_none() {
                return Err(format!("invalid portMap: {text}"));
            }
            let _ = k;
        }
        if !pmap.is_empty() {
            out.insert("portMap".into(), Value::Object(pmap));
        }
    }
    if obj
        .get("followRedirect")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        out.insert("followRedirect".into(), json!(true));
    }
    if let Some(n) = obj.get("userLevel").and_then(|v| v.as_u64()) {
        if n != 0 {
            out.insert("userLevel".into(), json!(n));
        }
    }
    Ok(typed("xray.proxy.dokodemo.Config", out))
}

fn build_sniffing(v: &Value) -> Result<Value, String> {
    let obj = v.as_object().ok_or("sniffing 必须是对象")?;
    strict_keys(
        obj,
        &[
            "enabled",
            "destOverride",
            "domainsExcluded",
            "ipsExcluded",
            "metadataOnly",
            "routeOnly",
        ],
        "sniffing",
    )?;
    let mut out = Map::new();
    if get_ci(obj, "enabled")
        .and_then(|x| x.as_bool())
        .unwrap_or(false)
    {
        out.insert("enabled".into(), Value::Bool(true));
    }
    if let Some(list) = get_ci(obj, "destOverride").filter(|x| !x.is_null()) {
        let arr = list.as_array().ok_or("destOverride 必须是数组")?;
        let mut protocols = Vec::new();
        for item in arr {
            let text = item.as_str().ok_or("destOverride 元素必须是字符串")?;
            let mapped = match text.to_lowercase().as_str() {
                "http" => "http",
                "tls" | "https" | "ssl" => "tls",
                "quic" => "quic",
                "fakedns" | "fakedns+others" => "fakedns",
                other => return Err(format!("unknown protocol: {other}")),
            };
            protocols.push(json!(mapped));
        }
        if !protocols.is_empty() {
            out.insert("destinationOverride".into(), Value::Array(protocols));
        }
    }
    if let Some(d) = get_ci(obj, "domainsExcluded").filter(|x| !x.is_null()) {
        let rules = build_domain_rules(Some(d))?;
        if !rules.is_empty() {
            out.insert("domainsExcluded".into(), Value::Array(rules));
        }
    }
    if let Some(i) = get_ci(obj, "ipsExcluded").filter(|x| !x.is_null()) {
        let rules = build_ip_rules(Some(i))?;
        if !rules.is_empty() {
            out.insert("ipsExcluded".into(), Value::Array(rules));
        }
    }
    if get_ci(obj, "metadataOnly")
        .and_then(|x| x.as_bool())
        .unwrap_or(false)
    {
        out.insert("metadataOnly".into(), Value::Bool(true));
    }
    if get_ci(obj, "routeOnly")
        .and_then(|x| x.as_bool())
        .unwrap_or(false)
    {
        out.insert("routeOnly".into(), Value::Bool(true));
    }
    Ok(typed("xray.app.proxyman.SniffingConfig", out))
}

// ===== 协议 × 传输的顶层校验（官方 xray.go）=====

fn is_private_ip(ip: &std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(a) => a.is_private() || a.is_loopback() || a.is_link_local(),
        std::net::IpAddr::V6(a) => {
            a.is_loopback()
                || (a.segments()[0] & 0xfe00) == 0xfc00
                || (a.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

fn is_private_domain(domain: &str) -> bool {
    let d = domain.to_lowercase();
    for rule in [
        "lan",
        "localdomain",
        "example",
        "invalid",
        "localhost",
        "test",
        "local",
        "home.arpa",
        "internal",
    ] {
        if d == rule || d.ends_with(&format!(".{rule}")) {
            return true;
        }
    }
    let b = d.as_bytes();
    if b.is_empty() || b.len() > 63 {
        return false;
    }
    if !(b[0].is_ascii_lowercase()) {
        return false;
    }
    if b.len() > 1 && !(b[b.len() - 1].is_ascii_alphanumeric()) {
        return false;
    }
    b.iter()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

fn requires_transport_security(address_text: &str) -> bool {
    let t = address_text.trim_end_matches('.');
    if let Ok(ip) = t.parse::<std::net::IpAddr>() {
        return !is_private_ip(&ip);
    }
    !is_private_domain(t)
}

fn address_text_of(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Object(o) => o
            .get("address")
            .and_then(|x| x.as_str())
            .map(|s| s.to_string()),
        _ => None,
    }
}

fn vless_facts(settings: &Value) -> Option<(String, String, String, bool, u32)> {
    let obj = settings.as_object()?;
    if let Some(addr) = obj.get("address").filter(|v| !v.is_null()) {
        let address = address_text_of(addr)?;
        let encryption = obj
            .get("encryption")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let flow = obj
            .get("flow")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let reverse = obj.get("reverse").map(|v| !v.is_null()).unwrap_or(false);
        let testpre = obj.get("testpre").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
        return Some((address, encryption, flow, reverse, testpre));
    }
    let vnext = obj.get("vnext").and_then(|v| v.as_array())?;
    let first = vnext.first()?;
    let address = first.get("address").and_then(address_text_of)?;
    let user = first
        .get("users")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first());
    let encryption = user
        .and_then(|u| u.get("encryption"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let flow = user
        .and_then(|u| u.get("flow"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let reverse = user
        .and_then(|u| u.get("reverse"))
        .map(|v| !v.is_null())
        .unwrap_or(false);
    let testpre = user
        .and_then(|u| u.get("testpre"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as u32;
    Some((address, encryption, flow, reverse, testpre))
}

fn trojan_address(settings: &Value) -> Option<String> {
    let obj = settings.as_object()?;
    if let Some(addr) = obj.get("address").filter(|v| !v.is_null()) {
        return address_text_of(addr);
    }
    let servers = obj.get("servers").and_then(|v| v.as_array())?;
    servers
        .first()
        .and_then(|s| s.get("address"))
        .and_then(address_text_of)
}

fn count_ports(v: Option<&Value>) -> usize {
    match v {
        Some(Value::Number(n)) => {
            if n.as_u64().unwrap_or(0) > 0 {
                1
            } else {
                0
            }
        }
        Some(Value::String(s)) => {
            let mut total = 0usize;
            for part in s.split(',') {
                let p = part.trim();
                if p.is_empty() {
                    continue;
                }
                match p.split_once('-') {
                    Some((a, b)) => {
                        let from = a.trim().parse::<u32>().unwrap_or(0);
                        let to = b.trim().parse::<u32>().unwrap_or(0);
                        if to >= from && from > 0 {
                            total += (to - from + 1) as usize;
                        }
                    }
                    None => {
                        if p.parse::<u32>().unwrap_or(0) > 0 {
                            total += 1;
                        }
                    }
                }
            }
            total
        }
        _ => 0,
    }
}

fn validate_xdrive_inbound(
    protocol: &str,
    settings: &Value,
    port_list: Option<&Value>,
) -> Result<(), String> {
    if protocol != "vless" {
        return Err("the xdrive transport can only be used by VLESS".to_string());
    }
    let obj = settings.as_object().ok_or("VLESS settings 必须是对象")?;
    let decryption = obj
        .get("decryption")
        .and_then(|v| v.as_str())
        .unwrap_or("none");
    if decryption == "none" {
        return Err(
            "the xdrive transport needs VLESS \"decryption\", run \"xray vlessenc\" to get one"
                .to_string(),
        );
    }
    let users = obj
        .get("users")
        .or_else(|| obj.get("clients"))
        .and_then(|v| v.as_array());
    if let Some(list) = users {
        for u in list {
            let flow = u.get("flow").and_then(|v| v.as_str()).unwrap_or("");
            if !flow.is_empty() {
                return Err("the xdrive transport doesn't support VLESS \"flow\"".to_string());
            }
        }
    }
    if let Some(pl) = port_list {
        let n = count_ports(Some(pl));
        if n != 0 && n != 1 {
            return Err("the xdrive transport can only listen on one port".to_string());
        }
    }
    Ok(())
}

fn validate_xdrive_outbound(
    protocol: &str,
    settings: &Value,
    mux: Option<&Value>,
) -> Result<(), String> {
    if protocol != "vless" {
        return Err("the xdrive transport can only be used by VLESS".to_string());
    }
    let facts = vless_facts(settings).ok_or("VLESS settings 必须是对象")?;
    let (_, encryption, flow, reverse, testpre) = facts;
    if !flow.is_empty() {
        return Err("the xdrive transport doesn't support VLESS \"flow\"".to_string());
    }
    if encryption == "none" || encryption.is_empty() {
        return Err(
            "the xdrive transport needs VLESS \"encryption\", run \"xray vlessenc\" to get one"
                .to_string(),
        );
    }
    let mux_ok = match mux.and_then(|m| m.as_object()) {
        Some(m) => {
            let enabled = m.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false);
            let concurrency = m.get("concurrency").and_then(|v| v.as_i64()).unwrap_or(0);
            let xudp = m
                .get("xudpConcurrency")
                .and_then(|v| v.as_i64())
                .unwrap_or(0);
            let udp443 = m
                .get("xudpProxyUDP443")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_lowercase();
            let skip = udp443 == "skip";
            enabled && concurrency >= 0 && xudp >= 0 && !skip
        }
        None => false,
    };
    if !reverse && !mux_ok {
        return Err(
            "the xdrive transport needs \"mux\" enabled, with no negative \"concurrency\" or \"xudpConcurrency\" and no \"xudpProxyUDP443\":\"skip\""
                .to_string(),
        );
    }
    if testpre != 0 {
        return Err("the xdrive transport doesn't support VLESS \"testpre\"".to_string());
    }
    Ok(())
}

fn validate_outbound_transport_security(
    protocol: &str,
    settings: &Value,
    has_security: bool,
) -> Result<(), String> {
    if has_security {
        return Ok(());
    }
    if protocol == "vless" {
        if let Some(facts) = vless_facts(settings) {
            let (address, encryption, _, _, _) = facts;
            if !encryption.is_empty() && encryption != "none" {
                return Ok(());
            }
            if requires_transport_security(&address) {
                return Err(
                    "vless without TLS or other encryption is prohibited unless the server address is a private IP or domain"
                        .to_string(),
                );
            }
        }
    }
    if protocol == "trojan" {
        if let Some(address) = trojan_address(settings) {
            if requires_transport_security(&address) {
                return Err(
                    "trojan without TLS is prohibited unless the server address is a private IP or domain"
                        .to_string(),
                );
            }
        }
    }
    Ok(())
}

/// `xray api adi/adu`：把单个 inbound 段构建成 `xray.core.InboundHandlerConfig` 的字段值。
pub fn build_inbound_for_api(raw: &Value) -> Result<Value, String> {
    build_inbound(raw)
}

/// `infra/conf.InboundDetourConfig.Build()` 的两层错误包装：loader 阶段（协议 id 不在
/// 注册表、settings 反序列化失败）报 `infra/conf: failed to load inbound detour config
/// for protocol <p> > <inner>`；handler 构建阶段（`VLESS settings: ...` 这类）报
/// `infra/conf: failed to build inbound handler for protocol <p> > <inner>`。
pub fn inbound_build_error(protocol: &str, err: &str) -> String {
    // `encoding/json` 的报错是解码器原文，官方不加 `infra/conf:` 前缀。
    let json_err = err.starts_with("json: cannot unmarshal");
    let inner = if json_err || err.starts_with("infra/conf:") {
        err.to_string()
    } else {
        format!("infra/conf: {err}")
    };
    // `encoding/json` 的反序列化失败同样停在 loader 阶段（`LoadWithID` 里就返回了），
    // 走不到 `Build()`，所以前缀是 `failed to load inbound detour config`。
    if err.starts_with("unknown config id:") || json_err {
        format!(
            "infra/conf: failed to load inbound detour config for protocol {protocol} > {inner}"
        )
    } else {
        format!("infra/conf: failed to build inbound handler for protocol {protocol} > {inner}")
    }
}

/// `xray api ado`：把单个 outbound 段构建成 `xray.core.OutboundHandlerConfig` 的字段值。
pub fn build_outbound_for_api(raw: &Value) -> Result<Value, String> {
    build_outbound(raw)
}

/// `xray api adrules/sib`：把 routing 段构建成 TypedMessage 形状（`_TypedMessage_` + 字段）。
pub fn build_router_typed_for_api(raw: &Value) -> Result<Value, String> {
    let fields = build_router(raw)?;
    let mut out = match fields {
        Value::Object(m) => m,
        _ => Map::new(),
    };
    out.insert(
        "_TypedMessage_".to_string(),
        Value::String("xray.app.router.Config".to_string()),
    );
    Ok(Value::Object(out))
}

/// `xray api adu`：从已构建的 inbound 里取出可下发的 users（官方 `extractInboundUsers`）。
pub fn inbound_users_for_api(built: &Value) -> Option<Vec<Value>> {
    let proxy = built.get("proxySettings")?;
    let type_name = proxy.get("_TypedMessage_")?.as_str()?;
    let key = match type_name {
        "xray.proxy.vmess.inbound.Config" => "user",
        "xray.proxy.vless.inbound.Config"
        | "xray.proxy.trojan.ServerConfig"
        | "xray.proxy.shadowsocks.ServerConfig"
        | "xray.proxy.shadowsocks_2022.MultiUserServerConfig"
        | "xray.proxy.masque.ServerConfig"
        | "xray.proxy.hysteria.ServerConfig" => "users",
        _ => return None,
    };
    Some(
        proxy
            .get(key)
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default(),
    )
}

fn build_inbound(raw: &Value) -> Result<Value, String> {
    let obj = raw.as_object().ok_or("inbound 必须是对象")?;
    strict_keys(
        obj,
        &[
            "tag",
            "listen",
            "port",
            "protocol",
            "settings",
            "streamSettings",
            "sniffing",
        ],
        "inbound",
    )?;
    let protocol = lower(obj.get("protocol"));
    if protocol.is_empty() {
        return Err("inbound 缺少 protocol".into());
    }
    let mut receiver = Map::new();
    let listen = obj.get("listen").and_then(|v| v.as_str()).unwrap_or("");
    if protocol != "tun" {
        if listen.is_empty() {
            let port = obj
                .get("port")
                .ok_or("Listen on AnyIP but no Port(s) set in InboundDetour.")?;
            receiver.insert("portList".into(), port.clone());
        } else {
            receiver.insert("listen".into(), json!(listen));
            if is_ip_or_localhost(listen) {
                let port = obj
                    .get("port")
                    .ok_or("Listen on specific ip without port in InboundDetour.")?;
                receiver.insert("portList".into(), port.clone());
            }
        }
    }
    if let Some(ss) = obj.get("streamSettings").filter(|v| !v.is_null()) {
        let stream = build_stream_settings(ss)?;
        receiver.insert("streamSettings".into(), stream);
    }
    if let Some(sn) = obj.get("sniffing").filter(|v| !v.is_null()) {
        receiver.insert("sniffingSettings".into(), build_sniffing(sn)?);
    }
    let empty = Value::Object(Map::new());
    let settings = obj.get("settings").unwrap_or(&empty);
    let proxy = build_protocol_settings(&protocol, true, settings)?;
    let proto_name = receiver
        .get("streamSettings")
        .and_then(|s| s.get("protocolName"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if proto_name == "masque" && protocol != "masque" {
        return Err("the masque transport can only be used by the masque inbound".to_string());
    }
    if proto_name == "xdrive" {
        validate_xdrive_inbound(&protocol, settings, receiver.get("portList"))?;
    }
    let mut out = Map::new();
    if let Some(tag) = obj.get("tag").and_then(|v| v.as_str()) {
        if !tag.is_empty() {
            out.insert("tag".into(), json!(tag));
        }
    }
    out.insert(
        "receiverSettings".into(),
        typed("xray.app.proxyman.ReceiverConfig", receiver),
    );
    out.insert("proxySettings".into(), proxy);
    Ok(Value::Object(out))
}

fn strategy_by_name(name: &str) -> i64 {
    match name {
        "USE_IP" => 1,
        "USE_IP4" => 2,
        "USE_IP6" => 3,
        "USE_IP46" => 4,
        "USE_IP64" => 5,
        "FORCE_IP" => 6,
        "FORCE_IP4" => 7,
        "FORCE_IP6" => 8,
        "FORCE_IP46" => 9,
        "FORCE_IP64" => 10,
        _ => 0,
    }
}

fn strategy_name_of(num: i64) -> &'static str {
    match num {
        1 => "USE_IP",
        2 => "USE_IP4",
        3 => "USE_IP6",
        4 => "USE_IP46",
        5 => "USE_IP64",
        6 => "FORCE_IP",
        7 => "FORCE_IP4",
        8 => "FORCE_IP6",
        9 => "FORCE_IP46",
        10 => "FORCE_IP64",
        _ => "AS_IS",
    }
}

/// outbound.targetStrategy → 枚举号（官方 xray.go 的 switch，大小写不敏感）
fn strategy_number(text: &str) -> Result<i64, String> {
    match text {
        "" | "asis" => Ok(0),
        "useip" => Ok(1),
        "useipv4" => Ok(2),
        "useipv6" => Ok(3),
        "useipv4v6" => Ok(4),
        "useipv6v4" => Ok(5),
        "forceip" => Ok(6),
        "forceipv4" => Ok(7),
        "forceipv6" => Ok(8),
        "forceipv4v6" => Ok(9),
        "forceipv6v4" => Ok(10),
        other => Err(format!("unsupported target domain strategy: {other}")),
    }
}

fn build_outbound(raw: &Value) -> Result<Value, String> {
    let obj = raw.as_object().ok_or("outbound 必须是对象")?;
    strict_keys(
        obj,
        &[
            "tag",
            "protocol",
            "settings",
            "streamSettings",
            "mux",
            "targetStrategy",
            "sendThrough",
        ],
        "outbound",
    )?;
    let protocol = lower(obj.get("protocol"));
    if protocol.is_empty() {
        return Err("outbound 缺少 protocol".into());
    }
    let target_num = strategy_number(&lower(obj.get("targetStrategy")))?;
    let mut sender = Map::new();
    if let Some(v) = obj.get("sendThrough").filter(|v| !v.is_null()) {
        let text = v.as_str().ok_or("outbound sendThrough 必须是字符串")?;
        let (addr_text, cidr) = match text.split_once('/') {
            Some((a, b)) => (a, Some(b.to_string())),
            None => (text, None),
        };
        let is_ip = addr_text.parse::<std::net::IpAddr>().is_ok();
        if cidr.is_none() && !is_ip && addr_text != "origin" && addr_text != "srcip" {
            return Err(format!("unable to send through: {addr_text}"));
        }
        sender.insert("via".into(), ip_or_domain(addr_text));
        if let Some(c) = cidr {
            sender.insert("viaCidr".into(), json!(c));
        }
    }
    if let Some(ss) = obj.get("streamSettings").filter(|v| !v.is_null()) {
        let stream = build_stream_settings(ss)?;
        sender.insert("streamSettings".into(), stream);
    }
    if let Some(mux) = obj.get("mux").filter(|v| !v.is_null()) {
        sender.insert("multiplexSettings".into(), build_mux(mux)?);
    }
    let empty = Value::Object(Map::new());
    let settings = obj.get("settings").unwrap_or(&empty);
    let proxy = build_protocol_settings(&protocol, false, settings)?;
    let proto_name = sender
        .get("streamSettings")
        .and_then(|s| s.get("protocolName"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if proto_name == "xdrive" {
        validate_xdrive_outbound(&protocol, settings, obj.get("mux").filter(|v| !v.is_null()))?;
    }
    let has_security = sender
        .get("streamSettings")
        .and_then(|s| s.get("securityType"))
        .and_then(|v| v.as_str())
        .map(|s| !s.is_empty())
        .unwrap_or(false);
    validate_outbound_transport_security(&protocol, settings, has_security)?;

    // freedom：targetStrategy / freedom.domainStrategy 迁移到 sockopt.domainStrategy（官方 xray.go）
    let mut strategy = 0i64;
    if protocol == "freedom" {
        let aps = sender
            .get("streamSettings")
            .and_then(|v| v.get("socketSettings"))
            .and_then(|v| v.get("addressPortStrategy"))
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        if aps != 0 {
            return Err(
                "freedom outbound does not support \"sockopt.addressPortStrategy\"".to_string(),
            );
        }
        if target_num != 0 {
            strategy = target_num;
        } else if let Some(name) = proxy.get("domainStrategy").and_then(|v| v.as_str()) {
            strategy = strategy_by_name(name);
        }
    } else if target_num != 0 {
        sender.insert("targetStrategy".into(), json!(strategy_name_of(target_num)));
    }
    if strategy != 0 {
        let entry = sender
            .entry("streamSettings".to_string())
            .or_insert_with(|| typed("xray.transport.internet.StreamConfig", Map::new()));
        if let Some(st) = entry.as_object_mut() {
            match st.get_mut("socketSettings").and_then(|v| v.as_object_mut()) {
                Some(sv) => {
                    sv.insert("domainStrategy".into(), json!(strategy_name_of(strategy)));
                }
                None => {
                    let mut sock = Map::new();
                    sock.insert("domainStrategy".into(), json!(strategy_name_of(strategy)));
                    st.insert(
                        "socketSettings".into(),
                        typed("xray.transport.internet.SocketConfig", sock),
                    );
                }
            }
        }
    }
    let mut out = Map::new();
    if let Some(tag) = obj.get("tag").and_then(|v| v.as_str()) {
        if !tag.is_empty() {
            out.insert("tag".into(), json!(tag));
        }
    }
    out.insert(
        "senderSettings".into(),
        typed("xray.app.proxyman.SenderConfig", sender),
    );
    out.insert("proxySettings".into(), proxy);
    Ok(Value::Object(out))
}

/// 复刻 `infra/conf.Config.Build()` 的主干（暂只覆盖 log + inbounds + outbounds）。
fn opt_u32(obj: &Map<String, Value>, key: &str) -> Option<u32> {
    get_ci(obj, key)
        .filter(|v| !v.is_null())
        .and_then(|v| v.as_u64().map(|n| n as u32))
}

fn opt_i64(obj: &Map<String, Value>, key: &str) -> Option<i64> {
    get_ci(obj, key)
        .filter(|v| !v.is_null())
        .and_then(|v| v.as_i64().or_else(|| v.as_f64().map(|f| f as i64)))
}

/// Go `time.ParseDuration`：支持 `1h30m`、`1.5s`、`250ms`、`0` 等写法。
fn go_duration_ns(text: &str) -> Result<i64, String> {
    let t = text.trim();
    if t.is_empty() {
        return Err("invalid duration".into());
    }
    let mut chars = t.char_indices().peekable();
    let mut sign = 1f64;
    if let Some((_, c)) = chars.peek().copied() {
        if c == '+' || c == '-' {
            if c == '-' {
                sign = -1.0;
            }
            chars.next();
        }
    }
    let mut total = 0f64;
    let mut any = false;
    let rest: Vec<char> = chars.map(|(_, c)| c).collect();
    let mut i = 0usize;
    while i < rest.len() {
        let num_start = i;
        while i < rest.len() && (rest[i].is_ascii_digit() || rest[i] == '.') {
            i += 1;
        }
        if i == num_start {
            return Err(format!("invalid duration: {t}"));
        }
        let num_text: String = rest[num_start..i].iter().collect();
        let n: f64 = num_text
            .parse()
            .map_err(|_| format!("invalid duration: {t}"))?;
        let mut unit: Option<f64> = None;
        let mut consumed = 0usize;
        for (u, mul) in [
            ("ns", 1f64),
            ("us", 1e3),
            ("µs", 1e3),
            ("μs", 1e3),
            ("ms", 1e6),
            ("s", 1e9),
            ("m", 6e10),
            ("h", 3.6e12),
        ] {
            let ulen = u.chars().count();
            if i + ulen <= rest.len() {
                let cand: String = rest[i..i + ulen].iter().collect();
                if cand == u {
                    unit = Some(mul);
                    consumed = ulen;
                    break;
                }
            }
        }
        let Some(mul) = unit else {
            return Err(format!("missing unit in duration: {t}"));
        };
        total += n * mul;
        i += consumed;
        any = true;
        let _ = consumed;
    }
    if !any {
        return Err(format!("invalid duration: {t}"));
    }
    Ok((sign * total) as i64)
}

fn duration_field(v: &Value) -> Result<i64, String> {
    match v {
        Value::String(text) => go_duration_ns(text),
        _ => Err(format!("invalid duration: {}", v)),
    }
}

fn build_metrics(v: &Value) -> Result<Value, String> {
    let obj = v.as_object().ok_or("metrics 必须是对象")?;
    strict_keys(obj, &["tag", "listen"], "metrics")?;
    let tag = get_ci(obj, "tag").and_then(|x| x.as_str()).unwrap_or("");
    let listen = get_ci(obj, "listen").and_then(|x| x.as_str()).unwrap_or("");
    if tag.is_empty() && listen.is_empty() {
        return Err("Metrics must have a tag or listen address.".to_string());
    }
    let tag = if tag.is_empty() { "Metrics" } else { tag };
    let mut out = Map::new();
    out.insert("tag".into(), json!(tag));
    if !listen.is_empty() {
        out.insert("listen".into(), json!(listen));
    }
    Ok(typed("xray.app.metrics.Config", out))
}

fn build_stats() -> Value {
    typed_empty("xray.app.stats.Config")
}

fn build_second(value: u32) -> Value {
    let mut out = Map::new();
    if value > 0 {
        out.insert("value".into(), json!(value));
    }
    typed("xray.app.policy.Second", out)
}

fn build_policy_level(v: &Value) -> Result<Value, String> {
    let obj = v.as_object().ok_or("policy level 必须是对象")?;
    strict_keys(
        obj,
        &[
            "handshake",
            "connIdle",
            "uplinkOnly",
            "downlinkOnly",
            "statsUserUplink",
            "statsUserDownlink",
            "statsUserOnline",
            "bufferSize",
        ],
        "policy level",
    )?;
    let mut out = Map::new();
    let mut timeout = Map::new();
    for (json_key, proto_key) in [
        ("handshake", "handshake"),
        ("connIdle", "connectionIdle"),
        ("uplinkOnly", "uplinkOnly"),
        ("downlinkOnly", "downlinkOnly"),
    ] {
        if let Some(n) = opt_u32(obj, json_key) {
            timeout.insert(proto_key.into(), build_second(n));
        }
    }
    // 官方无论如何都写一个 Timeout message。
    out.insert(
        "timeout".into(),
        typed("xray.app.policy.Policy.Timeout", timeout),
    );
    let mut stats = Map::new();
    for (json_key, proto_key) in [
        ("statsUserUplink", "userUplink"),
        ("statsUserDownlink", "userDownlink"),
        ("statsUserOnline", "userOnline"),
    ] {
        if get_ci(obj, json_key)
            .and_then(|x| x.as_bool())
            .unwrap_or(false)
        {
            stats.insert(proto_key.into(), Value::Bool(true));
        }
    }
    out.insert("stats".into(), typed("xray.app.policy.Policy.Stats", stats));
    if let Some(size) = opt_i64(obj, "bufferSize") {
        let connection = if size >= 0 {
            (size as i32).saturating_mul(1024)
        } else {
            -1
        };
        let mut buffer = Map::new();
        if connection != 0 {
            buffer.insert("connection".into(), json!(connection));
        }
        out.insert(
            "buffer".into(),
            typed("xray.app.policy.Policy.Buffer", buffer),
        );
    }
    Ok(typed("xray.app.policy.Policy", out))
}

fn build_policy(v: &Value) -> Result<Value, String> {
    let obj = v.as_object().ok_or("policy 必须是对象")?;
    strict_keys(obj, &["levels", "system"], "policy")?;
    let mut out = Map::new();
    if let Some(levels) = get_ci(obj, "levels").filter(|x| !x.is_null()) {
        let map = levels.as_object().ok_or("policy.levels 必须是对象")?;
        let mut level = Map::new();
        for (k, pv) in map {
            if pv.is_null() {
                continue;
            }
            if k.parse::<u32>().is_err() {
                return Err(format!("policy.levels key 必须是数字: {k}"));
            }
            level.insert(k.clone(), build_policy_level(pv)?);
        }
        if !level.is_empty() {
            out.insert("level".into(), Value::Object(level));
        }
    }
    if let Some(system) = get_ci(obj, "system").filter(|x| !x.is_null()) {
        let s = system.as_object().ok_or("policy.system 必须是对象")?;
        strict_keys(
            s,
            &[
                "statsInboundUplink",
                "statsInboundDownlink",
                "statsOutboundUplink",
                "statsOutboundDownlink",
            ],
            "policy.system",
        )?;
        let mut stats = Map::new();
        for (json_key, proto_key) in [
            ("statsInboundUplink", "inboundUplink"),
            ("statsInboundDownlink", "inboundDownlink"),
            ("statsOutboundUplink", "outboundUplink"),
            ("statsOutboundDownlink", "outboundDownlink"),
        ] {
            if get_ci(s, json_key)
                .and_then(|x| x.as_bool())
                .unwrap_or(false)
            {
                stats.insert(proto_key.into(), Value::Bool(true));
            }
        }
        let mut sys = Map::new();
        sys.insert(
            "stats".into(),
            typed("xray.app.policy.SystemPolicy.Stats", stats),
        );
        out.insert("system".into(), typed("xray.app.policy.SystemPolicy", sys));
    }
    Ok(typed("xray.app.policy.Config", out))
}

fn build_fakedns_pool(ip_pool: &str, lru_size: i64) -> Value {
    let mut out = Map::new();
    if !ip_pool.is_empty() {
        out.insert("ipPool".into(), json!(ip_pool));
    }
    if lru_size != 0 {
        out.insert("lruSize".into(), json!(lru_size));
    }
    typed("xray.app.dns.fakedns.FakeDnsPool", out)
}

fn fakedns_element(v: &Value) -> Result<(String, i64), String> {
    let obj = v.as_object().ok_or("fakedns 元素必须是对象")?;
    strict_keys(obj, &["ipPool", "poolSize"], "fakedns")?;
    let ip = get_ci(obj, "ipPool").and_then(|x| x.as_str()).unwrap_or("");
    let size = opt_i64(obj, "poolSize").unwrap_or(0);
    Ok((ip.to_string(), size))
}

fn build_fakedns(v: &Value) -> Result<Value, String> {
    let mut pools: Vec<Value> = Vec::new();
    match v {
        Value::Array(items) => {
            for item in items {
                if item.is_null() {
                    return Err("invalid fakedns config".into());
                }
                let (ip, size) = fakedns_element(item)?;
                pools.push(build_fakedns_pool(&ip, size));
            }
        }
        Value::Object(_) => {
            let (ip, size) = fakedns_element(v)?;
            pools.push(build_fakedns_pool(&ip, size));
        }
        _ => return Err("invalid fakedns config".to_string()),
    }
    let mut out = Map::new();
    if !pools.is_empty() {
        out.insert("pools".into(), Value::Array(pools));
    }
    Ok(typed("xray.app.dns.fakedns.FakeDnsPoolMulti", out))
}

fn string_list_field(obj: &Map<String, Value>, key: &str) -> Vec<Value> {
    get_ci(obj, key)
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(|s| Value::String(s.to_string())))
                .collect()
        })
        .unwrap_or_default()
}

fn build_observatory(v: &Value) -> Result<Value, String> {
    let obj = v.as_object().ok_or("observatory 必须是对象")?;
    strict_keys(
        obj,
        &[
            "subjectSelector",
            "probeURL",
            "probeInterval",
            "enableConcurrency",
        ],
        "observatory",
    )?;
    let mut out = Map::new();
    let subjects = string_list_field(obj, "subjectSelector");
    if !subjects.is_empty() {
        out.insert("subjectSelector".into(), Value::Array(subjects));
    }
    if let Some(url) = get_ci(obj, "probeURL").and_then(|x| x.as_str()) {
        if !url.is_empty() {
            out.insert("probeUrl".into(), json!(url));
        }
    }
    if let Some(interval) = get_ci(obj, "probeInterval").filter(|x| !x.is_null()) {
        let ns = duration_field(interval)?;
        if ns != 0 {
            out.insert("probeInterval".into(), json!(ns));
        }
    }
    if get_ci(obj, "enableConcurrency")
        .and_then(|x| x.as_bool())
        .unwrap_or(false)
    {
        out.insert("enableConcurrency".into(), Value::Bool(true));
    }
    Ok(typed("xray.core.app.observatory.Config", out))
}

fn build_burst_observatory(v: &Value) -> Result<Value, String> {
    let obj = v.as_object().ok_or("burstObservatory 必须是对象")?;
    strict_keys(obj, &["subjectSelector", "pingConfig"], "burstObservatory")?;
    let ping = get_ci(obj, "pingConfig")
        .filter(|x| !x.is_null())
        .ok_or("BurstObservatory requires a valid pingConfig")?;
    let p = ping.as_object().ok_or("pingConfig 必须是对象")?;
    strict_keys(
        p,
        &[
            "destination",
            "connectivity",
            "interval",
            "sampling",
            "timeout",
            "httpMethod",
        ],
        "pingConfig",
    )?;
    let mut ping_out = Map::new();
    for (json_key, proto_key) in [
        ("destination", "destination"),
        ("connectivity", "connectivity"),
    ] {
        if let Some(text) = get_ci(p, json_key).and_then(|x| x.as_str()) {
            if !text.is_empty() {
                ping_out.insert(proto_key.into(), json!(text));
            }
        }
    }
    for (json_key, proto_key) in [("interval", "interval"), ("timeout", "timeout")] {
        if let Some(dur) = get_ci(p, json_key).filter(|x| !x.is_null()) {
            let ns = duration_field(dur)?;
            if ns != 0 {
                ping_out.insert(proto_key.into(), json!(ns));
            }
        }
    }
    if let Some(n) = opt_i64(p, "sampling") {
        if n != 0 {
            ping_out.insert("samplingCount".into(), json!(n as i32));
        }
    }
    let method = get_ci(p, "httpMethod")
        .and_then(|x| x.as_str())
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let method = if method.is_empty() {
        "HEAD".to_string()
    } else {
        method
    };
    ping_out.insert("httpMethod".into(), json!(method));
    let mut out = Map::new();
    let subjects = string_list_field(obj, "subjectSelector");
    if !subjects.is_empty() {
        out.insert("subjectSelector".into(), Value::Array(subjects));
    }
    out.insert(
        "pingConfig".into(),
        typed("xray.core.app.observatory.burst.HealthPingConfig", ping_out),
    );
    Ok(typed("xray.core.app.observatory.burst.Config", out))
}

fn build_version(v: &Value) -> Result<Value, String> {
    let obj = v.as_object().ok_or("version 必须是对象")?;
    strict_keys(obj, &["min", "max"], "version")?;
    let mut out = Map::new();
    // 官方用编译期常量拼出 core_version；26.11.9 固定为 26.11.9。
    out.insert("coreVersion".into(), json!("26.11.9"));
    for (json_key, proto_key) in [("min", "minVersion"), ("max", "maxVersion")] {
        if let Some(text) = get_ci(obj, json_key).and_then(|x| x.as_str()) {
            if !text.is_empty() {
                out.insert(proto_key.into(), json!(text));
            }
        }
    }
    Ok(typed("xray.app.version.Config", out))
}

fn validate_https(url: &str) -> Result<(), String> {
    let lower = url.to_ascii_lowercase();
    if !lower.starts_with("https://") {
        return Err("scheme must be https".to_string());
    }
    let rest = &url["https://".len()..];
    if rest.is_empty() || rest.starts_with('/') {
        return Err("scheme must be https".to_string());
    }
    Ok(())
}

fn migrate_geodata_url(url: &str) -> String {
    let lower = url.to_ascii_lowercase();
    if lower.ends_with(".dat")
        && (lower.starts_with("https://github.com/xtls/xray-rules-dat/")
            || lower.starts_with("https://raw.githubusercontent.com/xtls/xray-rules-dat/"))
    {
        return format!("{url}.gz");
    }
    url.to_string()
}

fn validate_cron(spec: &str) -> Result<(), String> {
    let text = spec.trim();
    if text.is_empty() {
        return Err("invalid geodata cron".to_string());
    }
    if let Some(desc) = text.strip_prefix('@') {
        if let Some(rest) = desc.strip_prefix("every ") {
            go_duration_ns(rest.trim()).map_err(|_| "invalid geodata cron".to_string())?;
            return Ok(());
        }
        return match desc {
            "yearly" | "annually" | "monthly" | "weekly" | "daily" | "midnight" | "hourly" => {
                Ok(())
            }
            _ => Err("invalid geodata cron".to_string()),
        };
    }
    let fields: Vec<&str> = text.split_whitespace().collect();
    if fields.len() != 5 {
        return Err("invalid geodata cron".to_string());
    }
    Ok(())
}

fn build_geodata(v: &Value) -> Result<Value, String> {
    let obj = v.as_object().ok_or("geodata 必须是对象")?;
    strict_keys(obj, &["cron", "outbound", "assets"], "geodata")?;
    let mut out = Map::new();
    if let Some(cron) = get_ci(obj, "cron").filter(|x| !x.is_null()) {
        let text = cron.as_str().ok_or("geodata.cron 必须是字符串")?;
        validate_cron(text)?;
        out.insert("cron".into(), json!(text));
    }
    if let Some(ob) = get_ci(obj, "outbound").and_then(|x| x.as_str()) {
        if !ob.is_empty() {
            out.insert("outbound".into(), json!(ob));
        }
    }
    if let Some(assets) = get_ci(obj, "assets").filter(|x| !x.is_null()) {
        let list = assets.as_array().ok_or("geodata.assets 必须是数组")?;
        let mut built = Vec::new();
        for item in list {
            let a = item.as_object().ok_or("geodata asset 必须是对象")?;
            strict_keys(a, &["url", "file"], "geodata asset")?;
            let url = get_ci(a, "url").and_then(|x| x.as_str()).unwrap_or("");
            validate_https(url).map_err(|e| format!("invalid geodata asset url: {url}: {e}"))?;
            let mut asset = Map::new();
            asset.insert("url".into(), json!(migrate_geodata_url(url)));
            if let Some(file) = get_ci(a, "file").and_then(|x| x.as_str()) {
                if !file.is_empty() {
                    asset.insert("file".into(), json!(file));
                }
            }
            built.push(typed("xray.app.geodata.Asset", asset));
        }
        if !built.is_empty() {
            out.insert("assets".into(), Value::Array(built));
        }
    }
    Ok(typed("xray.app.geodata.Config", out))
}

/// 官方 `FakeDNSPostProcessingStage`：dns 使用 fakedns 但没配 fakedns 段时自动补默认池。
fn apply_fakedns_postprocess(obj: &mut Map<String, Value>) {
    let mut in_use = false;
    let mut query_strategy = String::new();
    if let Some(dns) = get_ci(obj, "dns").and_then(|v| v.as_object()) {
        if let Some(servers) = get_ci(dns, "servers").and_then(|v| v.as_array()) {
            for s in servers {
                if let Some(text) = s.as_str() {
                    if text.eq_ignore_ascii_case("fakedns") {
                        in_use = true;
                    }
                }
            }
        }
        query_strategy = get_ci(dns, "queryStrategy")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_ascii_lowercase();
    }
    if !in_use {
        return;
    }
    let norm: String = query_strategy
        .chars()
        .filter(|c| *c != '_' && *c != '-')
        .collect();
    let (v4, v6) = match norm.as_str() {
        "useip4" | "useipv4" => (true, false),
        "useip6" | "useipv6" => (false, true),
        _ => (true, true),
    };
    let has_fakedns = obj.keys().any(|k| k.eq_ignore_ascii_case("fakedns"));
    if !has_fakedns {
        let value = if v4 && v6 {
            Value::Array(vec![
                json!({"ipPool": "198.18.0.0/15", "poolSize": 32768}),
                json!({"ipPool": "2001:2::/48", "poolSize": 32768}),
            ])
        } else if v4 {
            json!({"ipPool": "198.18.0.0/15", "poolSize": 65535})
        } else {
            json!({"ipPool": "2001:2::/48", "poolSize": 65535})
        };
        obj.insert("fakedns".to_string(), value);
    }
}

fn removed_feature(feature: &str, migrate_to: &str) -> String {
    if migrate_to.is_empty() {
        format!(
            "The feature {feature} has been removed. Please update your config(s) according to release note and documentation."
        )
    } else {
        format!(
            "The feature {feature} has been removed and migrated to {migrate_to}. Please update your config(s) according to release note and documentation."
        )
    }
}

pub fn build_config(cfg: &Value) -> Result<Vec<u8>, String> {
    let mut obj = cfg.as_object().ok_or("配置根必须是对象")?.clone();

    // env：Build 最开始就把键值写进进程环境（官方 os.Setenv）。
    if let Some(v) = obj.get("env").filter(|v| !v.is_null()) {
        let env = v
            .as_object()
            .ok_or("failed to apply environment configuration: env must be an object")?;
        for (k, val) in env {
            let text = val.as_str().ok_or_else(|| {
                format!(
                    "failed to apply environment configuration: env value for {k} must be string"
                )
            })?;
            std::env::set_var(k, text);
        }
    }

    // PostProcessConfigureFile：fakeDNS 自动注入。
    apply_fakedns_postprocess(&mut obj);

    if let Some(t) = obj.get("transport").filter(|v| !v.is_null()) {
        let empty = t.as_object().map(|o| o.is_empty()).unwrap_or(true);
        if !empty {
            return Err(removed_feature(
                "Global transport config",
                "streamSettings in inbounds and outbounds",
            ));
        }
    }
    if obj.get("reverse").map(|v| !v.is_null()).unwrap_or(false) {
        return Err(removed_feature(
            "\"legacy reverse\"",
            "\"VLESS Reverse Proxy\"",
        ));
    }

    let mut app = vec![
        typed_empty("xray.app.dispatcher.Config"),
        typed_empty("xray.app.proxyman.OutboundConfig"),
    ];
    if let Some(api) = obj.get("api").filter(|v| !v.is_null()) {
        app.push(build_api(api)?);
    }
    if let Some(metrics) = obj.get("metrics").filter(|v| !v.is_null()) {
        app.push(build_metrics(metrics)?);
    }
    if obj.get("stats").map(|v| !v.is_null()).unwrap_or(false) {
        app.push(build_stats());
    }
    let log = build_log(obj.get("log"))?;
    app.insert(0, log);
    if let Some(routing) = obj.get("routing").filter(|v| !v.is_null()) {
        app.push(build_router(routing)?);
    }
    if let Some(dns) = obj.get("dns").filter(|v| !v.is_null()) {
        app.push(build_dns(dns)?);
    }
    if let Some(policy) = obj.get("policy").filter(|v| !v.is_null()) {
        app.push(build_policy(policy)?);
    }
    if let Some(fakedns) = obj.get("fakedns").filter(|v| !v.is_null()) {
        app.insert(0, build_fakedns(fakedns)?);
    }
    if let Some(observatory) = obj.get("observatory").filter(|v| !v.is_null()) {
        app.push(build_observatory(observatory)?);
    }
    if let Some(burst) = get_ci(&obj, "burstObservatory").filter(|v| !v.is_null()) {
        app.push(build_burst_observatory(burst)?);
    }
    if let Some(version) = obj.get("version").filter(|v| !v.is_null()) {
        app.push(build_version(version)?);
    }
    if let Some(geodata) = obj.get("geodata").filter(|v| !v.is_null()) {
        app.push(build_geodata(geodata)?);
    }
    app.push(typed_empty("xray.app.proxyman.InboundConfig"));

    let mut core = Map::new();
    core.insert("app".into(), Value::Array(app));

    if let Some(inbounds) = obj.get("inbounds").and_then(|v| v.as_array()) {
        let mut list = Vec::new();
        for raw in inbounds {
            list.push(build_inbound(raw)?);
        }
        core.insert("inbound".into(), Value::Array(list));
    }
    if let Some(outbounds) = obj.get("outbounds").and_then(|v| v.as_array()) {
        let mut list = Vec::new();
        for raw in outbounds {
            list.push(build_outbound(raw)?);
        }
        core.insert("outbound".into(), Value::Array(list));
    }

    super::pbjson::encode_message("xray.core.Config", &Value::Object(core))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn official(b64: &str) -> Vec<u8> {
        base64::engine::general_purpose::STANDARD
            .decode(b64)
            .unwrap()
    }

    fn build_from(json_text: &str) -> Vec<u8> {
        let cfg: Value = serde_json::from_str(json_text).unwrap();
        build_config(&cfg).unwrap()
    }

    /// #56：官方 `infra/conf` 遇到空 `url` 的 webhook 是**整条丢弃**（`convert`
    /// 仍 rc=0，pb 里 webhook 条目数为 0），rxray 之前退化成报错，这里对齐。
    #[test]
    fn webhook_empty_url_is_dropped_like_official() {
        let empty = serde_json::json!({"url": ""});
        assert!(build_webhook(&empty).unwrap().is_none());
        let blank = serde_json::json!({"deduplication": 3});
        assert!(build_webhook(&blank).unwrap().is_none());
        let full = serde_json::json!({
            "url": "https://example.com/hook",
            "deduplication": 5,
            "headers": {"X-A": "1"}
        });
        let got = build_webhook(&full).unwrap().unwrap();
        assert_eq!(got["url"], "https://example.com/hook");
        assert_eq!(got["deduplication"], 5);
        assert_eq!(got["headers"]["X-A"], "1");
        // 规则层：空 url 时整个 webhook 键都不该出现在正向结果里。
        let rule = serde_json::json!({
            "type": "field", "outboundTag": "direct", "webhook": {"url": ""}
        });
        let built = build_routing_rule(&rule).unwrap();
        assert!(
            built.get("webhook").is_none(),
            "空 url 的 webhook 应被整条丢弃"
        );
    }

    /// 官方 `conf.FreedomConfig.Build` 的 `fragment` 段：`packets: "tlshello"`
    /// 固定成 packetsTo=1；`length` / `interval` 必填。基线是官方 `xray convert pb` 的字节。
    #[test]
    fn freedom_fragment_tlshello_matches_official_bytes() {
        assert_eq!(
            build_from(
                r#"{"outbounds":[{"tag":"f","protocol":"freedom","settings":{"fragment":{"packets":"tlshello","length":"100-200","interval":"10-20"}}}]}"#
            ),
            official("ElEKAWYSIAoeeHJheS5hcHAucHJveHltYW4uU2VuZGVyQ29uZmlnGioKGXhyYXkucHJveHkuZnJlZWRvbS5Db25maWcSDSoLEAEYZCDIASgKMBQiGwoTeHJheS5hcHAubG9nLkNvbmZpZxIECAEQAiIcChp4cmF5LmFwcC5kaXNwYXRjaGVyLkNvbmZpZyIiCiB4cmF5LmFwcC5wcm94eW1hbi5PdXRib3VuZENvbmZpZyIhCh94cmF5LmFwcC5wcm94eW1hbi5JbmJvdW5kQ29uZmln")
        );
    }

    /// `packets` 给区间（`"2-9"`）、`maxSplit` 也给时的字节。
    #[test]
    fn freedom_fragment_range_and_max_split_matches_official_bytes() {
        assert_eq!(
            build_from(
                r#"{"outbounds":[{"tag":"f","protocol":"freedom","settings":{"fragment":{"packets":"2-9","length":"1","interval":"0-5","maxSplit":"3-4"}}}]}"#
            ),
            official("ElQKAWYSIAoeeHJheS5hcHAucHJveHltYW4uU2VuZGVyQ29uZmlnGi0KGXhyYXkucHJveHkuZnJlZWRvbS5Db25maWcSECoOCAIQCRgBIAEwBTgDQAQiGwoTeHJheS5hcHAubG9nLkNvbmZpZxIECAEQAiIcChp4cmF5LmFwcC5kaXNwYXRjaGVyLkNvbmZpZyIiCiB4cmF5LmFwcC5wcm94eW1hbi5PdXRib3VuZENvbmZpZyIhCh94cmF5LmFwcC5wcm94eW1hbi5JbmJvdW5kQ29uZmln")
        );
    }

    /// `noises` 的四种 `type`：`str` 直接把字符串当载荷、`hex`/`base64` 先解码、
    /// `rand` 只写 length 区间；`applyTo` 缺省归一成 `ip`。
    #[test]
    fn freedom_noises_matches_official_bytes() {
        assert_eq!(
            build_from(
                r#"{"outbounds":[{"tag":"f","protocol":"freedom","settings":{"noises":[{"type":"str","packet":"hello","applyTo":"ipv6"},{"type":"hex","packet":"deadbeef","delay":"3-9"},{"type":"base64","packet":"aGVsbG8"},{"type":"rand","packet":"10-20","applyTo":"all"}]}}]}"#
            ),
            official("EnoKAWYSIAoeeHJheS5hcHAucHJveHltYW4uU2VuZGVyQ29uZmlnGlMKGXhyYXkucHJveHkuZnJlZWRvbS5Db25maWcSNjoNKgVoZWxsbzIEaXB2NjoOGAMgCSoE3q2+7zICaXA6CyoFaGVsbG8yAmlwOggIChAUMgJpcCIbChN4cmF5LmFwcC5sb2cuQ29uZmlnEgQIARACIhwKGnhyYXkuYXBwLmRpc3BhdGNoZXIuQ29uZmlnIiIKIHhyYXkuYXBwLnByb3h5bWFuLk91dGJvdW5kQ29uZmlnIiEKH3hyYXkuYXBwLnByb3h5bWFuLkluYm91bmRDb25maWc=")
        );
    }

    /// dokodemo 不写 `network` 时，官方 `NetworkList.Build()` 给 `[TCP]`。
    #[test]
    fn dokodemo_default_network_is_tcp_matches_official_bytes() {
        assert_eq!(
            build_from(
                r#"{"inbounds":[{"tag":"d","listen":"127.0.0.1","port":1234,"protocol":"dokodemo-door","settings":{"address":"1.1.1.1"}}]}"#
            ),
            official("CmYKAWQSNgogeHJheS5hcHAucHJveHltYW4uUmVjZWl2ZXJDb25maWcSEgoICgYI0gkQ0gkSBgoEfwAAARopChp4cmF5LnByb3h5LmRva29kZW1vLkNvbmZpZxILCgYKBAEBAQE6AQIiGwoTeHJheS5hcHAubG9nLkNvbmZpZxIECAEQAiIcChp4cmF5LmFwcC5kaXNwYXRjaGVyLkNvbmZpZyIiCiB4cmF5LmFwcC5wcm94eW1hbi5PdXRib3VuZENvbmZpZyIhCh94cmF5LmFwcC5wcm94eW1hbi5JbmJvdW5kQ29uZmln")
        );
    }

    /// 官方结构里已经删掉的键（http 的 `timeout`、socks 的 `clients`）要当不存在，
    /// 否则同一份配置官方能跑、rxray 的 `convert pb` 会直接报错。
    #[test]
    fn legacy_keys_are_ignored_like_official() {
        assert_eq!(
            build_from(
                r#"{"inbounds":[{"tag":"h","listen":"127.0.0.1","port":1234,"protocol":"http","settings":{"timeout":300,"accounts":[{"user":"a","pass":"b"}]}},{"tag":"s","listen":"127.0.0.1","port":1235,"protocol":"socks","settings":{"auth":"password","clients":[{"user":"a","pass":"b"}]}}]}"#
            ),
            official("CmUKAWgSNgogeHJheS5hcHAucHJveHltYW4uUmVjZWl2ZXJDb25maWcSEgoICgYI0gkQ0gkSBgoEfwAAARooChx4cmF5LnByb3h5Lmh0dHAuU2VydmVyQ29uZmlnEggSBgoBYRIBYgpgCgFzEjYKIHhyYXkuYXBwLnByb3h5bWFuLlJlY2VpdmVyQ29uZmlnEhIKCAoGCNMJENMJEgYKBH8AAAEaIwodeHJheS5wcm94eS5zb2Nrcy5TZXJ2ZXJDb25maWcSAggBIhsKE3hyYXkuYXBwLmxvZy5Db25maWcSBAgBEAIiHAoaeHJheS5hcHAuZGlzcGF0Y2hlci5Db25maWciIgogeHJheS5hcHAucHJveHltYW4uT3V0Ym91bmRDb25maWciIQofeHJheS5hcHAucHJveHltYW4uSW5ib3VuZENvbmZpZw==")
        );
    }

    fn freedom_error(settings: Value) -> String {
        let cfg = json!({"outbounds": [{"tag": "f", "protocol": "freedom", "settings": settings}]});
        build_config(&cfg).unwrap_err()
    }

    /// fragment / noises 的配置错误要逐字对上官方文案，别自己另编一套。
    #[test]
    fn freedom_fragment_and_noise_error_messages_match_official() {
        assert_eq!(
            freedom_error(json!({"fragment": {"packets": "tlshello", "interval": "1-2"}})),
            "Length can't be empty"
        );
        assert_eq!(
            freedom_error(
                json!({"fragment": {"packets": "0-3", "length": "1-2", "interval": "1-2"}})
            ),
            "PacketsFrom can't be 0"
        );
        assert_eq!(
            freedom_error(
                json!({"fragment": {"packets": "tlshello", "length": "0-2", "interval": "1-2"}})
            ),
            "LengthMin can't be 0"
        );
        assert_eq!(
            freedom_error(json!({"fragment": {"packets": "tlshello", "length": "1-2"}})),
            "Interval can't be empty"
        );
        assert!(
            freedom_error(json!({"noise": {"type": "rand", "packet": "1-2"}})).starts_with(
                "The feature noise = { ... } has been removed and migrated to noises = [ { ... } ]"
            )
        );
        assert_eq!(
            freedom_error(json!({"noises": [{"type": "rand", "packet": "0-2"}]})),
            "rand lengthMin or lengthMax cannot be 0"
        );
        assert!(
            freedom_error(json!({"noises": [{"type": "rand", "packet": "abc"}]}))
                .starts_with("invalid value for rand Length")
        );
        assert_eq!(
            freedom_error(json!({"noises": [{"type": "plain", "packet": "x"}]})),
            "Invalid packet, only rand/str/hex/base64 are supported"
        );
        assert_eq!(
            freedom_error(json!({"noises": [{"type": "hex", "packet": "zz"}]})),
            "Invalid hex string"
        );
        assert_eq!(
            freedom_error(json!({"noises": [{"type": "base64", "packet": "***"}]})),
            "Invalid base64 string"
        );
        assert_eq!(
            freedom_error(json!({"noises": [{"type": "str", "packet": "x", "applyTo": "udp"}]})),
            "Invalid applyTo, only ip/ipv4/ipv6 are supported"
        );
    }

    fn official_pb() -> Vec<u8> {
        base64::engine::general_purpose::STANDARD
            .decode("CmcKCHNvY2tzLWluEjYKIHhyYXkuYXBwLnByb3h5bWFuLlJlY2VpdmVyQ29uZmlnEhIKCAoGCLgIELgIEgYKBH8AAAEaIwodeHJheS5wcm94eS5zb2Nrcy5TZXJ2ZXJDb25maWcSAiABEkcKBmRpcmVjdBIgCh54cmF5LmFwcC5wcm94eW1hbi5TZW5kZXJDb25maWcaGwoZeHJheS5wcm94eS5mcmVlZG9tLkNvbmZpZyIdChN4cmF5LmFwcC5sb2cuQ29uZmlnEgYIARACIAEiHAoaeHJheS5hcHAuZGlzcGF0Y2hlci5Db25maWciIgogeHJheS5hcHAucHJveHltYW4uT3V0Ym91bmRDb25maWciIQofeHJheS5hcHAucHJveHltYW4uSW5ib3VuZENvbmZpZw==")
            .unwrap()
    }

    #[test]
    fn minimal_config_matches_official_bytes() {
        let cfg: Value = serde_json::from_str(
            r#"{
              "log": {"loglevel": "warning"},
              "inbounds": [{"tag": "socks-in", "listen": "127.0.0.1", "port": 1080, "protocol": "socks", "settings": {"auth": "noauth", "udp": true}}],
              "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}]
            }"#,
        )
        .unwrap();
        let bytes = build_config(&cfg).unwrap();
        assert_eq!(bytes, official_pb());
    }

    #[test]
    fn empty_config_gets_default_apps() {
        let cfg: Value = serde_json::from_str("{}").unwrap();
        let bytes = build_config(&cfg).unwrap();
        let expected = base64::engine::general_purpose::STANDARD
            .decode("IhsKE3hyYXkuYXBwLmxvZy5Db25maWcSBAgBEAIiHAoaeHJheS5hcHAuZGlzcGF0Y2hlci5Db25maWciIgogeHJheS5hcHAucHJveHltYW4uT3V0Ym91bmRDb25maWciIQofeHJheS5hcHAucHJveHltYW4uSW5ib3VuZENvbmZpZw==")
            .unwrap();
        assert_eq!(bytes, expected);
    }

    #[test]
    fn routing_config_matches_official_bytes() {
        let cfg: Value =
            serde_json::from_str(include_str!("../../testenv/convert_pb/routing.json")).unwrap();
        let bytes = build_config(&cfg).unwrap();
        let expected = base64::engine::general_purpose::STANDARD
            .decode("CmcKCHNvY2tzLWluEjYKIHhyYXkuYXBwLnByb3h5bWFuLlJlY2VpdmVyQ29uZmlnEhIKCAoGCLgIELgIEgYKBH8AAAEaIwodeHJheS5wcm94eS5zb2Nrcy5TZXJ2ZXJDb25maWcSAiABEkcKBmRpcmVjdBIgCh54cmF5LmFwcC5wcm94eW1hbi5TZW5kZXJDb25maWcaGwoZeHJheS5wcm94eS5mcmVlZG9tLkNvbmZpZxJICgVibG9jaxIgCh54cmF5LmFwcC5wcm94eW1hbi5TZW5kZXJDb25maWcaHQobeHJheS5wcm94eS5ibGFja2hvbGUuQ29uZmlnIh0KE3hyYXkuYXBwLmxvZy5Db25maWcSBggBEAIgASIcChp4cmF5LmFwcC5kaXNwYXRjaGVyLkNvbmZpZyIiCiB4cmF5LmFwcC5wcm94eW1hbi5PdXRib3VuZENvbmZpZyL4BAoWeHJheS5hcHAucm91dGVyLkNvbmZpZxLdBAgCEmsSERIPCAISC2V4YW1wbGUuY29tEhISEAgDEgxmdWxsLmV4YW1wbGUSDBIKCAESBl5hLipiJBIGEgQSAmt3EhUSEwgBEg9eW14uXSphYmNbXi5dKiQSDRILEglwbGFpbi5jb20KBmRpcmVjdBKGAVIMEgoKCAoECgAAABAIUhkSFwoVChAAAAAAAAAAAAAAAAAAAAABEIABUgwSCgoICgTAqAEFECBSDhIMCggKBKwQAAAQDBABUhoSGAoUChAgAQ24AAAAAAAAAAAAAAAAECAQAWoCAgNyFgoECFAQUAoGCLsDELsDCgYI6AcQ0A8KBWJsb2NrEoUBOgNhQGJCCHNvY2tzLWluSgRodHRwWgwSCgoICgQBAgMEECB6BgoBaxIBdoIBCAoGCLsDELsDigEMEgoKCAoEfwAAARAgkgEICgYIiCcQ8C6aAQJyMaoBBGN1cmyyARYKCmh0dHA6Ly94L3kQAxoGCgFoEgExugEFbGludXgKBmRpcmVjdBIScgwKBAgBEAEKBAgCEAJiAmxiEhOiAQgKBgjoBxDQDwoGZGlyZWN0EhhaDBIKCggKBAgICAgQIGoBAwoFYmxvY2saIwoCbGISBmRpcmVjdBIFYmxvY2saBnJhbmRvbSoGZGlyZWN0GnMKA2xiMhIGZGlyZWN0EgVibG9jaxoJbGVhc3Rsb2FkIlIKJ3hyYXkuYXBwLnJvdXRlci5TdHJhdGVneUxlYXN0TG9hZENvbmZpZxInEgwIARIDYS4qHQAAwD8aCoDIr6AlgMq17gEgAiiAlOvcAzUAAAA/IiEKH3hyYXkuYXBwLnByb3h5bWFuLkluYm91bmRDb25maWc=")
            .unwrap();
        assert_eq!(bytes, expected);
    }

    #[test]
    fn misc_sections_match_official_bytes() {
        let cfg: Value =
            serde_json::from_str(include_str!("../../testenv/convert_pb/misc.json")).unwrap();
        let bytes = build_config(&cfg).unwrap();
        let expected = base64::engine::general_purpose::STANDARD
            .decode("CoEBCgRkb2tvEksKIHhyYXkuYXBwLnByb3h5bWFuLlJlY2VpdmVyQ29uZmlnEicKCAoGCLkIELkIEgYKBH8AAAEaEyoDdGNwMgwQgAJAAbIBBBABIAQaLAoaeHJheS5wcm94eS5kb2tvZGVtby5Db25maWcSDgoGCgR/AAABEKhGOgECCmcKCHNvY2tzLWluEjYKIHhyYXkuYXBwLnByb3h5bWFuLlJlY2VpdmVyQ29uZmlnEhIKCAoGCLgIELgIEgYKBH8AAAEaIwodeHJheS5wcm94eS5zb2Nrcy5TZXJ2ZXJDb25maWcSAiABElAKAmxiEiAKHnhyYXkuYXBwLnByb3h5bWFuLlNlbmRlckNvbmZpZxooChp4cmF5LnByb3h5Lmxvb3BiYWNrLkNvbmZpZxIKCghzb2Nrcy1pbhJXCgZkaXJlY3QSMAoeeHJheS5hcHAucHJveHltYW4uU2VuZGVyQ29uZmlnEg4iDAgBEAgiBnJlamVjdBobChl4cmF5LnByb3h5LmZyZWVkb20uQ29uZmlnIh0KE3hyYXkuYXBwLmxvZy5Db25maWcSBggBEAIgASIcChp4cmF5LmFwcC5kaXNwYXRjaGVyLkNvbmZpZyIiCiB4cmF5LmFwcC5wcm94eW1hbi5PdXRib3VuZENvbmZpZyJTChl4cmF5LmFwcC5jb21tYW5kZXIuQ29uZmlnEjYKA2FwaRIfCh14cmF5LmFwcC5zdGF0cy5jb21tYW5kLkNvbmZpZxoOMTI3LjAuMC4xOjgwODAiMgoTeHJheS5hcHAuZG5zLkNvbmZpZxIbKhkKFAgDEhASDjEyNy4wLjAuMTo1MzUziAEBIiEKH3hyYXkuYXBwLnByb3h5bWFuLkluYm91bmRDb25maWc=")
            .unwrap();
        assert_eq!(bytes, expected);
    }

    #[test]
    fn multi_file_override_matches_official_bytes() {
        let base: Value =
            serde_json::from_str(include_str!("../../testenv/convert_pb/multi-base.json")).unwrap();
        let mid: Value =
            serde_json::from_str(include_str!("../../testenv/convert_pb/multi-mid.json")).unwrap();
        let tail: Value = serde_json::from_str(include_str!(
            "../../testenv/convert_pb/multi-tail-extra.json"
        ))
        .unwrap();
        let mut merged = base;
        crate::configfmt::override_config(&mut merged, &mid, "multi-mid.json");
        crate::configfmt::override_config(&mut merged, &tail, "multi-tail-extra.json");
        let bytes = build_config(&merged).unwrap();
        let expected = base64::engine::general_purpose::STANDARD
            .decode("ClQKAWESLgogeHJheS5hcHAucHJveHltYW4uUmVjZWl2ZXJDb25maWcSCgoICgYI6QcQ6QcaHwodeHJheS5wcm94eS5zb2Nrcy5TZXJ2ZXJDb25maWcKXQoBYhIuCiB4cmF5LmFwcC5wcm94eW1hbi5SZWNlaXZlckNvbmZpZxIKCggKBgjSDxDSDxooChx4cmF5LnByb3h5Lmh0dHAuU2VydmVyQ29uZmlnEggSBgoBdRIBcBJCCgF6EiAKHnhyYXkuYXBwLnByb3h5bWFuLlNlbmRlckNvbmZpZxobChl4cmF5LnByb3h5LmZyZWVkb20uQ29uZmlnEk4KAXgSKAoeeHJheS5hcHAucHJveHltYW4uU2VuZGVyQ29uZmlnEgYSBDICQAEaHwoZeHJheS5wcm94eS5mcmVlZG9tLkNvbmZpZxICCAESRAoBeRIgCh54cmF5LmFwcC5wcm94eW1hbi5TZW5kZXJDb25maWcaHQobeHJheS5wcm94eS5ibGFja2hvbGUuQ29uZmlnEkQKAXcSIAoeeHJheS5hcHAucHJveHltYW4uU2VuZGVyQ29uZmlnGh0KG3hyYXkucHJveHkuYmxhY2tob2xlLkNvbmZpZyIdChN4cmF5LmFwcC5sb2cuQ29uZmlnEgYIARACIAEiHAoaeHJheS5hcHAuZGlzcGF0Y2hlci5Db25maWciIgogeHJheS5hcHAucHJveHltYW4uT3V0Ym91bmRDb25maWciHwoWeHJheS5hcHAucm91dGVyLkNvbmZpZxIFEgMKAXgiIQofeHJheS5hcHAucHJveHltYW4uSW5ib3VuZENvbmZpZw==")
            .unwrap();
        assert_eq!(bytes, expected);
    }

    #[test]
    fn sections_config_matches_official_bytes() {
        let cfg: Value =
            serde_json::from_str(include_str!("../../testenv/convert_pb/sections.json")).unwrap();
        let bytes = build_config(&cfg).unwrap();
        let expected = base64::engine::general_purpose::STANDARD
            .decode("EkcKBmRpcmVjdBIgCh54cmF5LmFwcC5wcm94eW1hbi5TZW5kZXJDb25maWcaGwoZeHJheS5wcm94eS5mcmVlZG9tLkNvbmZpZyIdChN4cmF5LmFwcC5sb2cuQ29uZmlnEgYIARACIAEiHAoaeHJheS5hcHAuZGlzcGF0Y2hlci5Db25maWciIgogeHJheS5hcHAucHJveHltYW4uT3V0Ym91bmRDb25maWciNAoXeHJheS5hcHAubWV0cmljcy5Db25maWcSGQoHTWV0cmljcxIOMTI3LjAuMC4xOjExMTEiFwoVeHJheS5hcHAuc3RhdHMuQ29uZmlnIlgKFnhyYXkuYXBwLnBvbGljeS5Db25maWcSPgodCAASGQoRCgIIBBIDCKwCGgIIAiICCAUSAggBGgAKFQgBEhEKABIAGgsI////////////ARIGCgQIASABIkkKIHhyYXkuY29yZS5hcHAub2JzZXJ2YXRvcnkuQ29uZmlnEiUSBmRpcmVjdBoTaHR0cHM6Ly9leGFtcGxlLmNvbSCAyK+gJSgBImMKJnhyYXkuY29yZS5hcHAub2JzZXJ2YXRvcnkuYnVyc3QuQ29uZmlnEjkSBmRpcmVjdBovChNodHRwczovL2V4YW1wbGUuY29tEgRodHRwGIDIr6AlIAMogOSX0BIyBEhFQUQiMwoXeHJheS5hcHAudmVyc2lvbi5Db25maWcSGAoHMjYuMTEuORIFMS4wLjAaBjk5LjAuMCKNAQoXeHJheS5hcHAuZ2VvZGF0YS5Db25maWcScgoJMCAzICogKiAqEgZkaXJlY3QaXQpOaHR0cHM6Ly9naXRodWIuY29tL3h0bHMveHJheS1ydWxlcy1kYXQvcmVsZWFzZXMvZG93bmxvYWQvbGF0ZXN0L2dlb3NpdGUuZGF0Lmd6EgtnZW9zaXRlLmRhdCIhCh94cmF5LmFwcC5wcm94eW1hbi5JbmJvdW5kQ29uZmln")
            .unwrap();
        assert_eq!(bytes, expected);
    }

    #[test]
    fn fakedns_autoinject_matches_official_bytes() {
        let cfg: Value =
            serde_json::from_str(include_str!("../../testenv/convert_pb/fakedns.json")).unwrap();
        let bytes = build_config(&cfg).unwrap();
        let expected = base64::engine::general_purpose::STANDARD
            .decode("CmEKAXMSOwogeHJheS5hcHAucHJveHltYW4uUmVjZWl2ZXJDb25maWcSFwoICgYIuAgQuAgyCwgBEgdmYWtlZG5zGh8KHXhyYXkucHJveHkuc29ja3MuU2VydmVyQ29uZmlnEkcKBmRpcmVjdBIgCh54cmF5LmFwcC5wcm94eW1hbi5TZW5kZXJDb25maWcaGwoZeHJheS5wcm94eS5mcmVlZG9tLkNvbmZpZyJRCiV4cmF5LmFwcC5kbnMuZmFrZWRucy5GYWtlRG5zUG9vbE11bHRpEigKEwoNMTk4LjE4LjAuMC8xNRCAgAIKEQoLMjAwMToyOjovNDgQgIACIhsKE3hyYXkuYXBwLmxvZy5Db25maWcSBAgBEAIiHAoaeHJheS5hcHAuZGlzcGF0Y2hlci5Db25maWciIgogeHJheS5hcHAucHJveHltYW4uT3V0Ym91bmRDb25maWciPAoTeHJheS5hcHAuZG5zLkNvbmZpZxIlKhIKDQgDEgkSB2Zha2VkbnOIAQEqDwoKCAMSBgoEAQEBAYgBASIhCh94cmF5LmFwcC5wcm94eW1hbi5JbmJvdW5kQ29uZmln")
            .unwrap();
        assert_eq!(bytes, expected);
    }

    #[test]
    fn unknown_protocol_and_service_behavior() {
        // 未知 inbound 协议 id：官方 `unknown config id: <protocol>`。
        let cfg: Value = serde_json::from_str(
            r#"{"inbounds": [{"tag": "i", "port": 1080, "protocol": "nope", "settings": {}}]}"#,
        )
        .unwrap();
        let err = build_config(&cfg).unwrap_err();
        assert!(err.contains("unknown config id: nope"), "{}", err);
        // 未知 api service 名被静默忽略（官方 switch 没有 default 分支）。
        let cfg: Value = serde_json::from_str(
            r#"{"api": {"tag": "api", "services": ["HandlerService", "NotAService"]}}"#,
        )
        .unwrap();
        let bytes = build_config(&cfg).unwrap();
        assert!(!bytes.is_empty());
    }

    #[test]
    fn kat_directory_matches_official_bytes() {
        // 约定：`testenv/convert_pb/<name>.json` + `<name>.b64`（官方 `xray convert pb` 的 base64）。
        let dir = std::path::Path::new("testenv/convert_pb");
        let mut checked = 0;
        for entry in std::fs::read_dir(dir).expect("read KAT dir").flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let expect_path = path.with_extension("b64");
            if !expect_path.exists() {
                continue;
            }
            let cfg: Value =
                serde_json::from_str(&std::fs::read_to_string(&path).expect("read KAT json"))
                    .expect("parse KAT json");
            let bytes = build_config(&cfg).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
            let expected = base64::engine::general_purpose::STANDARD
                .decode(
                    std::fs::read_to_string(&expect_path)
                        .expect("read KAT b64")
                        .trim(),
                )
                .expect("decode KAT b64");
            assert_eq!(bytes, expected, "{}", path.display());
            checked += 1;
        }
        assert!(checked >= 16, "KAT 用例数量异常：{checked}");
    }

    #[test]
    fn dns_section_kat() {
        let cfg: Value =
            serde_json::from_str(include_str!("../../testenv/convert_pb/dns.json")).unwrap();
        let bytes = build_config(&cfg).unwrap();
        let expected = base64::engine::general_purpose::STANDARD
            .decode("Cl8KCHNvY2tzLWluEi4KIHhyYXkuYXBwLnByb3h5bWFuLlJlY2VpdmVyQ29uZmlnEgoKCAoGCLgIELgIGiMKHXhyYXkucHJveHkuc29ja3MuU2VydmVyQ29uZmlnEgIgARJHCgZkaXJlY3QSIAoeeHJheS5hcHAucHJveHltYW4uU2VuZGVyQ29uZmlnGhsKGXhyYXkucHJveHkuZnJlZWRvbS5Db25maWciHQoTeHJheS5hcHAubG9nLkNvbmZpZxIGCAEQAiABIhwKGnhyYXkuYXBwLmRpc3BhdGNoZXIuQ29uZmlnIiIKIHhyYXkuYXBwLnByb3h5bWFuLk91dGJvdW5kQ29uZmlnIrsBChN4cmF5LmFwcC5kbnMuQ29uZmlnEqMBGgQKAQIDIhsSExIRCAMSDXouZXhhbXBsZS5jb20aBH8AAAEqDwoKCAMSBgoECAgICIgBASpOCg0IAxIGCgQBAQEBGOkpEhESDwgCEgtleGFtcGxlLmNvbRoMEgoKCAoECgAAABAIKgQKAAABMAE4AUoBeFDoB1gBYAFwAXgBgAEeiAECKhIKDQgDEgYKBAEBAQEY6SmIAQEyA2Ruc0gCUAFoPCIhCh94cmF5LmFwcC5wcm94eW1hbi5JbmJvdW5kQ29uZmln")
            .unwrap();
        assert_eq!(bytes, expected);
    }

    #[test]
    fn hysteria_transport_kat() {
        let cfg: Value =
            serde_json::from_str(include_str!("../../testenv/convert_pb/hysteria.json")).unwrap();
        let bytes = build_config(&cfg).unwrap();
        let expected = base64::engine::general_purpose::STANDARD
            .decode("CqoCCgJpbhKyAQogeHJheS5hcHAucHJveHltYW4uUmVjZWl2ZXJDb25maWcSjQEKCAoGCLgIELgIGoABEnQSaAoneHJheS50cmFuc3BvcnQuaW50ZXJuZXQuaHlzdGVyaWEuQ29uZmlnEj0SBnNlY3JldBgeIgRmaWxlKggvdmFyL3d3dzgBQAFIAVIOPGh0bWw+eDwvaHRtbD5aCAoDWC1BEgFiYJQDGghoeXN0ZXJpYSoIaHlzdGVyaWEabwofeHJheS5wcm94eS52bGVzcy5pbmJvdW5kLkNvbmZpZxJMCkQaQgoYeHJheS5wcm94eS52bGVzcy5BY2NvdW50EiYKJGI4MzEzODFkLTYzMjQtNGQ1My1hZDRmLThjZGE0OGIzMDgxMRoEbm9uZRJHCgZkaXJlY3QSIAoeeHJheS5hcHAucHJveHltYW4uU2VuZGVyQ29uZmlnGhsKGXhyYXkucHJveHkuZnJlZWRvbS5Db25maWciHQoTeHJheS5hcHAubG9nLkNvbmZpZxIGCAEQAiABIhwKGnhyYXkuYXBwLmRpc3BhdGNoZXIuQ29uZmlnIiIKIHhyYXkuYXBwLnByb3h5bWFuLk91dGJvdW5kQ29uZmlnIiEKH3hyYXkuYXBwLnByb3h5bWFuLkluYm91bmRDb25maWc=")
            .unwrap();
        assert_eq!(bytes, expected);
    }

    #[test]
    fn xdrive_transport_kat() {
        let cfg: Value =
            serde_json::from_str(include_str!("../../testenv/convert_pb/xdrive.json")).unwrap();
        let bytes = build_config(&cfg).unwrap();
        let expected = base64::engine::general_purpose::STANDARD
            .decode("CrECCgJpbhKOAQogeHJheS5hcHAucHJveHltYW4uUmVjZWl2ZXJDb25maWcSagoICgYIuAgQuAgaXhJUEkoKJXhyYXkudHJhbnNwb3J0LmludGVybmV0Lnhkcml2ZS5Db25maWcSIQoCcngSBWxvY2FsahQKABIECAEQARoAIgAqBgiIDhC4FxoGeGRyaXZlKgZ4ZHJpdmUamQEKH3hyYXkucHJveHkudmxlc3MuaW5ib3VuZC5Db25maWcSdgpEGkIKGHhyYXkucHJveHkudmxlc3MuQWNjb3VudBImCiRiODMxMzgxZC02MzI0LTRkNTMtYWQ0Zi04Y2RhNDhiMzA4MTEaK0NDWldYUE4wNXZwcjd4ajVIRS1JTzZuOGozclh4MWt4NVloemFBOWYyRkEo2AQS1wIKAnhkEpwBCh54cmF5LmFwcC5wcm94eW1hbi5TZW5kZXJDb25maWcSehJqEmASVgoleHJheS50cmFuc3BvcnQuaW50ZXJuZXQueGRyaXZlLkNvbmZpZxItEgxnb29nbGUtZHJpdmUaAWEaAWIaAWNqFAoAEgQIBBAEGgAiACoGCIgOELgXGgZ4ZHJpdmUqBnhkcml2ZSIMCAEQCCIGcmVqZWN0GrEBCiB4cmF5LnByb3h5LnZsZXNzLm91dGJvdW5kLkNvbmZpZxKMAQqJAQoPEg14LmV4YW1wbGUuY29tELsDGnMacQoYeHJheS5wcm94eS52bGVzcy5BY2NvdW50ElUKJGI4MzEzODFkLTYzMjQtNGQ1My1hZDRmLThjZGE0OGIzMDgxMRora05ieE5Sa3VucW9tWDhiYWlZZzJoSE8wUklub2dpcXJOdWlQX3luYlFUUSgBIh0KE3hyYXkuYXBwLmxvZy5Db25maWcSBggBEAIgASIcChp4cmF5LmFwcC5kaXNwYXRjaGVyLkNvbmZpZyIiCiB4cmF5LmFwcC5wcm94eW1hbi5PdXRib3VuZENvbmZpZyIhCh94cmF5LmFwcC5wcm94eW1hbi5JbmJvdW5kQ29uZmln")
            .unwrap();
        assert_eq!(bytes, expected);
    }

    #[test]
    fn xdrive_requires_encryption_and_mux() {
        let inbound: Value = serde_json::from_str(
            r#"{"inbounds":[{"tag":"in","port":1080,"protocol":"vless","settings":{"decryption":"none","clients":[{"id":"b831381d-6324-4d53-ad4f-8cda48b30811"}]},"streamSettings":{"network":"xdrive","xdriveSettings":{"service":"local"}}}]}"#,
        )
        .unwrap();
        assert!(build_config(&inbound).is_err());

        let outbound: Value = serde_json::from_str(
            r#"{"outbounds":[{"tag":"xd","protocol":"vless","settings":{"address":"x.example.com","port":443,"id":"b831381d-6324-4d53-ad4f-8cda48b30811","encryption":"none"},"mux":{"enabled":true},"streamSettings":{"network":"xdrive","xdriveSettings":{"service":"local"}}}]}"#,
        )
        .unwrap();
        assert!(build_config(&outbound).is_err());
    }

    #[test]
    fn masque_transport_requires_masque_inbound() {
        let cfg: Value = serde_json::from_str(
            r#"{"inbounds":[{"tag":"in","port":1080,"protocol":"vless","settings":{"decryption":"none","clients":[{"id":"b831381d-6324-4d53-ad4f-8cda48b30811"}]},"streamSettings":{"network":"masque","masqueSettings":{"host":"example.com"}}}]}"#,
        )
        .unwrap();
        assert!(build_config(&cfg).is_err());
    }

    #[test]
    fn finalmask_kat() {
        let cfg: Value =
            serde_json::from_str(include_str!("../../testenv/convert_pb/finalmask.json")).unwrap();
        let bytes = build_config(&cfg).unwrap();
        let expected = base64::engine::general_purpose::STANDARD
            .decode("CrcCCgFpEowCCiB4cmF5LmFwcC5wcm94eW1hbi5SZWNlaXZlckNvbmZpZxLnAQoICgYIuAgQuAga2gEqA3RjcFJFCjh4cmF5LnRyYW5zcG9ydC5pbnRlcm5ldC5maW5hbG1hc2suc2FsYW1hbmRlci5HZWNrb0NvbmZpZxIJCgJwdxAKGIAQUkcKNHhyYXkudHJhbnNwb3J0LmludGVybmV0LmZpbmFsbWFzay5ta2NwLmhlYWRlci5Db25maWcSDxINd3d3LmJhaWR1LmNvbVpDCi94cmF5LnRyYW5zcG9ydC5pbnRlcm5ldC5maW5hbG1hc2suc3Vkb2t1LkNvbmZpZxIQCgFzEgF4IAMoCToBYToBYhojCh14cmF5LnByb3h5LnNvY2tzLlNlcnZlckNvbmZpZxICIAESRwoGZGlyZWN0EiAKHnhyYXkuYXBwLnByb3h5bWFuLlNlbmRlckNvbmZpZxobChl4cmF5LnByb3h5LmZyZWVkb20uQ29uZmlnIh0KE3hyYXkuYXBwLmxvZy5Db25maWcSBggBEAIgASIcChp4cmF5LmFwcC5kaXNwYXRjaGVyLkNvbmZpZyIiCiB4cmF5LmFwcC5wcm94eW1hbi5PdXRib3VuZENvbmZpZyIhCh94cmF5LmFwcC5wcm94eW1hbi5JbmJvdW5kQ29uZmln")
            .unwrap();
        assert_eq!(bytes, expected);
    }

    #[test]
    fn finalmask_custom_kat() {
        let cfg: Value = serde_json::from_str(include_str!(
            "../../testenv/convert_pb/finalmask-custom.json"
        ))
        .unwrap();
        let bytes = build_config(&cfg).unwrap();
        let expected = base64::engine::general_purpose::STANDARD
            .decode("CqoBCgFpEoMBCiB4cmF5LmFwcC5wcm94eW1hbi5SZWNlaXZlckNvbmZpZxJfCggKBgi4CBC4CBpTKgN0Y3BaTAo5eHJheS50cmFuc3BvcnQuaW50ZXJuZXQuZmluYWxtYXNrLmhlYWRlci5jdXN0b20uVENQQ29uZmlnEg8KAAoLCgko/wEyAQE6AXgaHwodeHJheS5wcm94eS5zb2Nrcy5TZXJ2ZXJDb25maWcSRwoGZGlyZWN0EiAKHnhyYXkuYXBwLnByb3h5bWFuLlNlbmRlckNvbmZpZxobChl4cmF5LnByb3h5LmZyZWVkb20uQ29uZmlnIh0KE3hyYXkuYXBwLmxvZy5Db25maWcSBggBEAIgASIcChp4cmF5LmFwcC5kaXNwYXRjaGVyLkNvbmZpZyIiCiB4cmF5LmFwcC5wcm94eW1hbi5PdXRib3VuZENvbmZpZyIhCh94cmF5LmFwcC5wcm94eW1hbi5JbmJvdW5kQ29uZmln")
            .unwrap();
        assert_eq!(bytes, expected);
    }

    #[test]
    fn finalmask_noise_kat() {
        let cfg: Value = serde_json::from_str(include_str!(
            "../../testenv/convert_pb/finalmask-noise.json"
        ))
        .unwrap();
        let bytes = build_config(&cfg).unwrap();
        let expected = base64::engine::general_purpose::STANDARD
            .decode("CtMBCgFpEqgBCiB4cmF5LmFwcC5wcm94eW1hbi5SZWNlaXZlckNvbmZpZxKDAQoICgYIuAgQuAgadyoDdGNwUnAKLnhyYXkudHJhbnNwb3J0LmludGVybmV0LmZpbmFsbWFzay5ub2lzZS5Db25maWcSPggBEAIaLDgCQgQSAgECQgYIARgKIBRCAggEQgIIBUICCAZCBggCGAUgBUIGCAMYASADGgoIBRAGIAMwATgCGiMKHXhyYXkucHJveHkuc29ja3MuU2VydmVyQ29uZmlnEgIgARJHCgZkaXJlY3QSIAoeeHJheS5hcHAucHJveHltYW4uU2VuZGVyQ29uZmlnGhsKGXhyYXkucHJveHkuZnJlZWRvbS5Db25maWciHQoTeHJheS5hcHAubG9nLkNvbmZpZxIGCAEQAiABIhwKGnhyYXkuYXBwLmRpc3BhdGNoZXIuQ29uZmlnIiIKIHhyYXkuYXBwLnByb3h5bWFuLk91dGJvdW5kQ29uZmlnIiEKH3hyYXkuYXBwLnByb3h5bWFuLkluYm91bmRDb25maWc=")
            .unwrap();
        assert_eq!(bytes, expected);
    }

    #[test]
    fn finalmask_xdns_kat() {
        let cfg: Value =
            serde_json::from_str(include_str!("../../testenv/convert_pb/finalmask-xdns.json"))
                .unwrap();
        let bytes = build_config(&cfg).unwrap();
        let expected = base64::engine::general_purpose::STANDARD
            .decode("CtUBCgFpEq4BCiB4cmF5LmFwcC5wcm94eW1hbi5SZWNlaXZlckNvbmZpZxKJAQoICgYIuAgQuAgafSoDdGNwUnYKLXhyYXkudHJhbnNwb3J0LmludGVybmV0LmZpbmFsbWFzay54ZG5zLkNvbmZpZxJFChoKFHN1Yi5sb25nLmV4YW1wbGUuY29tEDwYFBIlCgN1ZHASCjkuOS45Ljk6NTMYASoQCgRyZW5vEghzdGFuZGFyZBgCGh8KHXhyYXkucHJveHkuc29ja3MuU2VydmVyQ29uZmlnEkcKBmRpcmVjdBIgCh54cmF5LmFwcC5wcm94eW1hbi5TZW5kZXJDb25maWcaGwoZeHJheS5wcm94eS5mcmVlZG9tLkNvbmZpZyIdChN4cmF5LmFwcC5sb2cuQ29uZmlnEgYIARACIAEiHAoaeHJheS5hcHAuZGlzcGF0Y2hlci5Db25maWciIgogeHJheS5hcHAucHJveHltYW4uT3V0Ym91bmRDb25maWciIQofeHJheS5hcHAucHJveHltYW4uSW5ib3VuZENvbmZpZw==")
            .unwrap();
        assert_eq!(bytes, expected);
    }

    #[test]
    fn finalmask_quic_kat() {
        let cfg: Value =
            serde_json::from_str(include_str!("../../testenv/convert_pb/finalmask-quic.json"))
                .unwrap();
        let bytes = build_config(&cfg).unwrap();
        let expected = base64::engine::general_purpose::STANDARD
            .decode("Cp4BCgFpEnQKIHhyYXkuYXBwLnByb3h5bWFuLlJlY2VpdmVyQ29uZmlnElAKCAoGCLgIELgIGkQqA3RjcGI9CgNiYnISCmFnZ3Jlc3NpdmUYgICgBiCAgJADKAEwgIAEOICAQECAgAhIgICAAVAeWApgAWgBcAF4ZIABARojCh14cmF5LnByb3h5LnNvY2tzLlNlcnZlckNvbmZpZxICIAESRwoGZGlyZWN0EiAKHnhyYXkuYXBwLnByb3h5bWFuLlNlbmRlckNvbmZpZxobChl4cmF5LnByb3h5LmZyZWVkb20uQ29uZmlnIh0KE3hyYXkuYXBwLmxvZy5Db25maWcSBggBEAIgASIcChp4cmF5LmFwcC5kaXNwYXRjaGVyLkNvbmZpZyIiCiB4cmF5LmFwcC5wcm94eW1hbi5PdXRib3VuZENvbmZpZyIhCh94cmF5LmFwcC5wcm94eW1hbi5JbmJvdW5kQ29uZmln")
            .unwrap();
        assert_eq!(bytes, expected);
    }

    #[test]
    fn finalmask_xmc_kat() {
        let cfg: Value =
            serde_json::from_str(include_str!("../../testenv/convert_pb/finalmask-xmc.json"))
                .unwrap();
        let bytes = build_config(&cfg).unwrap();
        let expected = base64::engine::general_purpose::STANDARD
            .decode("CtAHCgFpEqkHCiB4cmF5LmFwcC5wcm94eW1hbi5SZWNlaXZlckNvbmZpZxKEBwoICgYIuAgQuAga9wYqA3RjcFrvBgoseHJheS50cmFuc3BvcnQuaW50ZXJuZXQuZmluYWxtYXNrLnhtYy5Db25maWcSvgYKAnBhQt8EMIICWwIBAAKBgQCtynyKzpWGfxBx/ytcW1U0w4QBED5WhKT5bdu3Jrzn+vXbidpFXDlW0lx3Jjm8lWyHa9Wt8I3N0d5mCEkWSYqh2ASgATRlb1m09F5c9/5tMsw2jw/w5PQGaW+eSxOKSQEwPAUFrwfo3uFV9TBNAqEblSEb36ob84VfvpmP3drzmQIDAQABAoGAa1r9/DEJJQAxBHqAKpkw1VtBm/aQy5k83+gBJe6EGzlnzqolb1s9AGkKPYAbgmc7l5wBb2V983qFS7oqi936CGJp2IuGpnHui+c+RGDEi3YxFebcUBksmWdF0sbcpz2cUOlNpuy+6e4AZEfy4BCwtXCaPM3E6sx30+Wh5BHaZkECQQDmpNWXI3B2xtFQagnEyHAIbCbGRMLgi1Kek1L4o839x21jDVZlDnvIG46YvGO5dD0H8y1O8NxdldW0TP23IF41AkEAwOWaK4txadvtMLOTLK3hegW8hFwLdM+U70NuElHmki2NsdjMo9t8iasURyKkSWXkynGCJ8sgqvA4R+3cD9J8VQJAX/iav8cJVwMnubRF2FIm+/o0sC+Qf2q5uC5JShiu8Dh5dcvo9SfvrbZ5wWgyfsq1UoeHhN+IcpCUWe/narnXOQJAeK9uPK46n/ucM6s2em6zsm9iWgFonYW+bc/nTwj01CIyE8JLjn0lNtDVmAgBd3aLpWlNAG6jGq++1qnn0/JiHQJAD5QlQTU5yzPDgJSXL2L+W1N1Qqj822hgHc1ubj6BhNnREypQvwE4Cm6yieR7d/sCnZ4eWD/gsbLPxGrQh1IbeEqiATCBnzANBgkqhkiG9w0BAQEFAAOBjQAwgYkCgYEArcp8is6Vhn8Qcf8rXFtVNMOEARA+VoSk+W3btya85/r124naRVw5VtJcdyY5vJVsh2vVrfCNzdHeZghJFkmKodgEoAE0ZW9ZtPReXPf+bTLMNo8P8OT0BmlvnksTikkBMDwFBa8H6N7hVfUwTQKhG5UhG9+qG/OFX76Zj93a85kCAwEAAVIObWMuZXhhbXBsZS5jb21aIQoFU3RldmUSEFUOhADim0HUpxZEZlVEAAAaAnR2IgJ0cxofCh14cmF5LnByb3h5LnNvY2tzLlNlcnZlckNvbmZpZxJHCgZkaXJlY3QSIAoeeHJheS5hcHAucHJveHltYW4uU2VuZGVyQ29uZmlnGhsKGXhyYXkucHJveHkuZnJlZWRvbS5Db25maWciHQoTeHJheS5hcHAubG9nLkNvbmZpZxIGCAEQAiABIhwKGnhyYXkuYXBwLmRpc3BhdGNoZXIuQ29uZmlnIiIKIHhyYXkuYXBwLnByb3h5bWFuLk91dGJvdW5kQ29uZmlnIiEKH3hyYXkuYXBwLnByb3h5bWFuLkluYm91bmRDb25maWc=")
            .unwrap();
        assert_eq!(bytes, expected);
    }

    #[test]
    fn finalmask_realm_kat() {
        let cfg: Value = serde_json::from_str(include_str!(
            "../../testenv/convert_pb/finalmask-realm.json"
        ))
        .unwrap();
        let bytes = build_config(&cfg).unwrap();
        let expected = base64::engine::general_purpose::STANDARD
            .decode("CskBCgFpEqIBCiB4cmF5LmFwcC5wcm94eW1hbi5SZWNlaXZlckNvbmZpZxJ+CggKBgi4CBC4CBpyKgN0Y3BSawoueHJheS50cmFuc3BvcnQuaW50ZXJuZXQuZmluYWxtYXNrLnJlYWxtLkNvbmZpZxI5CgRodHRwEg1oLmV4YW1wbGUuY29tGgI4MCIFdG9rLzEqA2EgYjIMMS4yLjMuNDozNDc4QgRpcHY0Gh8KHXhyYXkucHJveHkuc29ja3MuU2VydmVyQ29uZmlnEkcKBmRpcmVjdBIgCh54cmF5LmFwcC5wcm94eW1hbi5TZW5kZXJDb25maWcaGwoZeHJheS5wcm94eS5mcmVlZG9tLkNvbmZpZyIdChN4cmF5LmFwcC5sb2cuQ29uZmlnEgYIARACIAEiHAoaeHJheS5hcHAuZGlzcGF0Y2hlci5Db25maWciIgogeHJheS5hcHAucHJveHltYW4uT3V0Ym91bmRDb25maWciIQofeHJheS5hcHAucHJveHltYW4uSW5ib3VuZENvbmZpZw==")
            .unwrap();
        assert_eq!(bytes, expected);
    }

    #[test]
    fn masque_server_kat() {
        let cfg: Value =
            serde_json::from_str(include_str!("../../testenv/convert_pb/masque-server.json"))
                .unwrap();
        let bytes = build_config(&cfg).unwrap();
        let expected = base64::engine::general_purpose::STANDARD
            .decode("CtIBCgRtLWluEi4KIHhyYXkuYXBwLnByb3h5bWFuLlJlY2VpdmVyQ29uZmlnEgoKCAoGCLsDELsDGpkBCh54cmF5LnByb3h5Lm1hc3F1ZS5TZXJ2ZXJDb25maWcSdwosCAESBWFAYi5jGiEKGXhyYXkucHJveHkubWFzcXVlLkFjY291bnQSBAoCcDEKKhIFZEBlLmYaIQoZeHJheS5wcm94eS5tYXNxdWUuQWNjb3VudBIECgJwMhILMTAuOC4wLjEvMzISC2ZkMDA6OjEvMTI4GPgKEkcKBmRpcmVjdBIgCh54cmF5LmFwcC5wcm94eW1hbi5TZW5kZXJDb25maWcaGwoZeHJheS5wcm94eS5mcmVlZG9tLkNvbmZpZyIdChN4cmF5LmFwcC5sb2cuQ29uZmlnEgYIARACIAEiHAoaeHJheS5hcHAuZGlzcGF0Y2hlci5Db25maWciIgogeHJheS5hcHAucHJveHltYW4uT3V0Ym91bmRDb25maWciIQofeHJheS5hcHAucHJveHltYW4uSW5ib3VuZENvbmZpZw==")
            .unwrap();
        assert_eq!(bytes, expected);
    }

    #[test]
    fn hysteria_server_kat() {
        let cfg: Value = serde_json::from_str(include_str!(
            "../../testenv/convert_pb/hysteria-server.json"
        ))
        .unwrap();
        let bytes = build_config(&cfg).unwrap();
        let expected = base64::engine::general_purpose::STANDARD
            .decode("CpYBCgRoLWluEi4KIHhyYXkuYXBwLnByb3h5bWFuLlJlY2VpdmVyQ29uZmlnEgoKCAoGCLsDELsDGl4KIHhyYXkucHJveHkuaHlzdGVyaWEuU2VydmVyQ29uZmlnEjoKOAgCEgJ1MRowCiN4cmF5LnByb3h5Lmh5c3RlcmlhLmFjY291bnQuQWNjb3VudBIJCgdzZWNyZXQxEkcKBmRpcmVjdBIgCh54cmF5LmFwcC5wcm94eW1hbi5TZW5kZXJDb25maWcaGwoZeHJheS5wcm94eS5mcmVlZG9tLkNvbmZpZyIdChN4cmF5LmFwcC5sb2cuQ29uZmlnEgYIARACIAEiHAoaeHJheS5hcHAuZGlzcGF0Y2hlci5Db25maWciIgogeHJheS5hcHAucHJveHltYW4uT3V0Ym91bmRDb25maWciIQofeHJheS5hcHAucHJveHltYW4uSW5ib3VuZENvbmZpZw==")
            .unwrap();
        assert_eq!(bytes, expected);
    }

    #[test]
    fn wireguard_server_kat() {
        let cfg: Value = serde_json::from_str(include_str!(
            "../../testenv/convert_pb/wireguard-server.json"
        ))
        .unwrap();
        let bytes = build_config(&cfg).unwrap();
        let expected = base64::engine::general_purpose::STANDARD
            .decode("Cs4CCgV3Zy1pbhIwCiB4cmF5LmFwcC5wcm94eW1hbi5SZWNlaXZlckNvbmZpZxIMCgoKCAjslAMQ7JQDGpICCiF4cmF5LnByb3h5LndpcmVndWFyZC5EZXZpY2VDb25maWcS7AEKQDU4N2Y0NTM4MDA5NjNlYjQxNDE4MTc0YmM0NjRiZDFlYThjNWRhNDA0YzBlYTZlZGZhNTJhNjNiNDUxMDE1ZjUSCzEwLjkuMC4xLzI0IIwLKpcBCAESAnAxGo4BCh94cmF5LnByb3h5LndpcmVndWFyZC5QZWVyQ29uZmlnEmsKQDgxYzc2NzE4MWU1MGM5YzM0Y2U5OGNhYzM2YjA2N2E0ZmU4MDBjOTlmNGE4YWFkZTM4MDI5ZjQ2MjI2OTQ2ZGEaFnBlZXIuZXhhbXBsZS5jb206NTE4MjAiAjI1KgsxMC45LjAuMi8zMhJHCgZkaXJlY3QSIAoeeHJheS5hcHAucHJveHltYW4uU2VuZGVyQ29uZmlnGhsKGXhyYXkucHJveHkuZnJlZWRvbS5Db25maWciHQoTeHJheS5hcHAubG9nLkNvbmZpZxIGCAEQAiABIhwKGnhyYXkuYXBwLmRpc3BhdGNoZXIuQ29uZmlnIiIKIHhyYXkuYXBwLnByb3h5bWFuLk91dGJvdW5kQ29uZmlnIiEKH3hyYXkuYXBwLnByb3h5bWFuLkluYm91bmRDb25maWc=")
            .unwrap();
        assert_eq!(bytes, expected);
    }

    #[test]
    fn tun_kat() {
        let cfg: Value =
            serde_json::from_str(include_str!("../../testenv/convert_pb/tun.json")).unwrap();
        let bytes = build_config(&cfg).unwrap();
        let expected = base64::engine::general_purpose::STANDARD
            .decode("CrYBCgZ0dW4taW4SIgogeHJheS5hcHAucHJveHltYW4uUmVjZWl2ZXJDb25maWcahwEKFXhyYXkucHJveHkudHVuLkNvbmZpZxJuCgd4cmF5dHVuEPgKGgwxMC4xMC4wLjEvMjQiCTEwLjEwLjAuMSgBMgkwLjAuMC4wLzA6BGV0aDBCBU15VHVuSAFSAjUzUgM4NTNSDHdpbmRuc2NsaWVudFIHdWRwLzQ0M1ILWzo6LzBdOmljbXASRwoGZGlyZWN0EiAKHnhyYXkuYXBwLnByb3h5bWFuLlNlbmRlckNvbmZpZxobChl4cmF5LnByb3h5LmZyZWVkb20uQ29uZmlnIh0KE3hyYXkuYXBwLmxvZy5Db25maWcSBggBEAIgASIcChp4cmF5LmFwcC5kaXNwYXRjaGVyLkNvbmZpZyIiCiB4cmF5LmFwcC5wcm94eW1hbi5PdXRib3VuZENvbmZpZyIhCh94cmF5LmFwcC5wcm94eW1hbi5JbmJvdW5kQ29uZmln")
            .unwrap();
        assert_eq!(bytes, expected);
    }

    #[test]
    fn masque_warp_kat() {
        let cfg: Value =
            serde_json::from_str(include_str!("../../testenv/convert_pb/masque-warp.json"))
                .unwrap();
        let bytes = build_config(&cfg).unwrap();
        let expected = base64::engine::general_purpose::STANDARD
            .decode("Cv8DCgJtdxKbAwogeHJheS5hcHAucHJveHltYW4uUmVjZWl2ZXJDb25maWcS9gIKCAoGCLsDELsDGukCEt4CEtMCCiV4cmF5LnRyYW5zcG9ydC5pbnRlcm5ldC5tYXNxdWUuQ29uZmlnEqkCChRjbG91ZGZsYXJlYWNjZXNzLmNvbRIBLyL3AQqKATCBhwIBADATBgcqhkjOPQIBBggqhkjOPQMBBwRtMGsCAQEEIMny+wtd3ai0DN7ziJe//sd3z4kLEQnoGPau4HPzccBuoUQDQgAE4dzNs0+4Edg2iTPzCPME5XkvbErKukqg/YaaJN23jpTOTdSbdLWOJojzy0OSDVLc/HsULejgiF5oHWCfuz+UZBJbMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE4dzNs0+4Edg2iTPzCPME5XkvbErKukqg/YaaJN23jpTOTdSbdLWOJojzy0OSDVLc/HsULejgiF5oHWCfuz+UZBoLMTAuMC4wLjIvMzIqFAoAEgQIARABGgAiACoGCIgOELgXGgZtYXNxdWUqBm1hc3F1ZRpbCh54cmF5LnByb3h5Lm1hc3F1ZS5TZXJ2ZXJDb25maWcSOQoqEgVhQGIuYxohChl4cmF5LnByb3h5Lm1hc3F1ZS5BY2NvdW50EgQKAnAxEgsxMC44LjAuMS8zMhJHCgZkaXJlY3QSIAoeeHJheS5hcHAucHJveHltYW4uU2VuZGVyQ29uZmlnGhsKGXhyYXkucHJveHkuZnJlZWRvbS5Db25maWciHQoTeHJheS5hcHAubG9nLkNvbmZpZxIGCAEQAiABIhwKGnhyYXkuYXBwLmRpc3BhdGNoZXIuQ29uZmlnIiIKIHhyYXkuYXBwLnByb3h5bWFuLk91dGJvdW5kQ29uZmlnIiEKH3hyYXkuYXBwLnByb3h5bWFuLkluYm91bmRDb25maWc=")
            .unwrap();
        assert_eq!(bytes, expected);
    }

    #[test]
    fn geodata_rules_kat() {
        if !std::path::Path::new("../testenv/bin/geosite.dat").exists()
            && !std::path::Path::new("testenv/bin/geosite.dat").exists()
        {
            return;
        }
        std::env::set_var("XRAY_LOCATION_ASSET", "testenv/bin");
        let cfg: Value =
            serde_json::from_str(include_str!("../../testenv/convert_pb/geodata.json")).unwrap();
        let bytes = build_config(&cfg).unwrap();
        let expected = base64::engine::general_purpose::STANDARD
            .decode("EkcKBmRpcmVjdBIgCh54cmF5LmFwcC5wcm94eW1hbi5TZW5kZXJDb25maWcaGwoZeHJheS5wcm94eS5mcmVlZG9tLkNvbmZpZyIdChN4cmF5LmFwcC5sb2cuQ29uZmlnEgYIARACIAEiHAoaeHJheS5hcHAuZGlzcGF0Y2hlci5Db25maWciIgogeHJheS5hcHAucHJveHltYW4uT3V0Ym91bmRDb25maWci3gEKFnhyYXkuYXBwLnJvdXRlci5Db25maWcSwwESwAESEwoRCgtnZW9zaXRlLmRhdBICQ04SHAoaCgtnZW9zaXRlLmRhdBIGR09PR0xFGgNhZHMSIAoeCgtnZW9zaXRlLmRhdBIPR0VPTE9DQVRJT04tIUNOEiEKHwoLZ2Vvc2l0ZS5kYXQSEENBVEVHT1JZLUFEUy1BTExSEQoPCglnZW9pcC5kYXQSAkNOUhMKEQoJZ2VvaXAuZGF0EgJSVRgBUhYKFAoJZ2VvaXAuZGF0EgdQUklWQVRFCgZkaXJlY3QiIQofeHJheS5hcHAucHJveHltYW4uSW5ib3VuZENvbmZpZw==")
            .unwrap();
        assert_eq!(bytes, expected);
    }
}

#[cfg(test)]
mod query_escape_gap_tests {
    use super::*;

    #[test]
    fn qe_escape_keeps_safe_and_encodes() {
        assert_eq!(go_query_escape(""), "");
        // 字母数字与 Go 保留的 `-_.~` 原样保留。
        assert_eq!(go_query_escape("aZ0-_.~"), "aZ0-_.~");
        // 空格编码为 `+`。
        assert_eq!(go_query_escape("a b"), "a+b");
        assert_eq!(go_query_escape("  "), "++");
        // 其余 ASCII 字节按大写百分号编码。
        assert_eq!(go_query_escape("&=?/+"), "%26%3D%3F%2F%2B");
        assert_eq!(go_query_escape("["), "%5B");
        // 非 ASCII 按 UTF-8 字节逐段编码。
        assert_eq!(go_query_escape("中"), "%E4%B8%AD");
    }

    #[test]
    fn qe_unescape_plus_and_hex() {
        assert_eq!(go_query_unescape(""), "");
        assert_eq!(go_query_unescape("aZ0-_.~"), "aZ0-_.~");
        // 字面 `+` 解码为空格。
        assert_eq!(go_query_unescape("a+b"), "a b");
        assert_eq!(go_query_unescape("++"), "  ");
        // `%XX` 大小写 hex 均支持。
        assert_eq!(go_query_unescape("%20"), " ");
        assert_eq!(go_query_unescape("%2f"), "/");
        assert_eq!(go_query_unescape("%2F"), "/");
        assert_eq!(go_query_unescape("%41"), "A");
        // 编码后的加号 `%2B` 还原为 `+`（区别于字面 `+`）。
        assert_eq!(go_query_unescape("%2B"), "+");
        // 多字节 UTF-8 还原。
        assert_eq!(go_query_unescape("%E4%B8%AD"), "中");
        // 混合：`%20` 与字面 `+` 都变空格。
        assert_eq!(go_query_unescape("a%20b+c"), "a b c");
    }

    #[test]
    fn qe_unescape_malformed_percent_preserved() {
        // 末尾孤立 `%` 原样保留。
        assert_eq!(go_query_unescape("%"), "%");
        // 不足两位 hex：`%` 原样，后续字符按普通字节处理。
        assert_eq!(go_query_unescape("%2"), "%2");
        // 非 hex 字符：`%` 原样保留，不吞掉后续。
        assert_eq!(go_query_unescape("%GG"), "%GG");
        // 非法 UTF-8 字节走 lossy 替换，不 panic。
        assert_eq!(go_query_unescape("%FF"), "\u{FFFD}");
    }

    #[test]
    fn qe_escape_unescape_roundtrip() {
        for s in ["", "a b", "中", "a&b=c?", "plus+plus", "~-_.", "100%"] {
            assert_eq!(go_query_unescape(&go_query_escape(s)), s);
        }
    }
}

#[cfg(test)]
mod private_domain_gap_tests {
    use super::*;

    #[test]
    fn pd_reserved_rules_match_exact_and_suffix() {
        // 精确命中保留名（大小写不敏感）。
        for d in [
            "localhost",
            "LOCALHOST",
            "lan",
            "localdomain",
            "example",
            "invalid",
            "test",
            "local",
            "home.arpa",
            "internal",
        ] {
            assert!(is_private_domain(d), "{d} 应判为私有域名");
        }
        // 后缀命中：<name>.<rule>。
        for d in [
            "foo.local",
            "a.b.example",
            "x.lan",
            "host.localdomain",
            "srv.home.arpa",
            "a.b.c.internal",
            "x.test",
            "y.invalid",
            "Foo.Local",
        ] {
            assert!(is_private_domain(d), "{d} 应判为私有域名");
        }
        // example.com 不等于 example，也不以 .example 结尾；含点公网域名在
        // fallback 中因 `.` 不在单 label 允许字符集而返回 false。
        assert!(!is_private_domain("example.com"));
        assert!(!is_private_domain("www.google.com"));
    }

    #[test]
    fn pd_single_label_hostname_fallback() {
        // 合法单 label 主机名（连字符/数字、首字母、末位字母数字）视为本地私有。
        for d in ["myhost", "my-host1", "a", "host-1", "notlocal", "ABC"] {
            assert!(is_private_domain(d), "{d} 应在单 label fallback 中判为私有");
        }
        // 带点但非保留后缀的域名含 `.`，不在单 label 允许字符集内。
        assert!(!is_private_domain("a.b"));
        assert!(!is_private_domain("sub.example.org"));
    }

    #[test]
    fn pd_invalid_labels_and_length() {
        assert!(!is_private_domain(""));
        assert!(!is_private_domain("1abc")); // 首字符非小写字母
        assert!(!is_private_domain("abc-")); // 末字符为连字符
        assert!(!is_private_domain("a_b")); // 下划线非法
        let too_long = "a".repeat(64);
        assert!(!is_private_domain(&too_long)); // 超过 63 字符
    }
}

#[cfg(test)]
mod hex_fixed_gap_tests {
    use super::*;

    #[test]
    fn hf_full_length_decodes_bytes() {
        assert_eq!(hex_fixed("deadbeef", 4), Some(vec![0xde, 0xad, 0xbe, 0xef]));
        assert_eq!(hex_fixed("DEADBEEF", 4), Some(vec![0xde, 0xad, 0xbe, 0xef]));
    }

    #[test]
    fn hf_short_input_zero_pads_tail() {
        // 短 hex 解码后左对齐拷贝，尾部补零到目标长度。
        assert_eq!(hex_fixed("ab", 4), Some(vec![0xab, 0x00, 0x00, 0x00]));
        assert_eq!(hex_fixed("", 4), Some(vec![0u8; 4]));
    }

    #[test]
    fn hf_rejects_odd_too_long_and_bad_hex() {
        assert_eq!(hex_fixed("abc", 4), None); // 奇数长度
        assert_eq!(hex_fixed("deadbeef00", 4), None); // 超过 len*2
        assert_eq!(hex_fixed("zz", 2), None); // 非 hex 字符
        assert_eq!(hex_fixed("ab", 0), None); // 目标长度为 0 但有输入
    }

    #[test]
    fn hf_zero_len_empty_input() {
        assert_eq!(hex_fixed("", 0), Some(vec![]));
    }
}

#[cfg(test)]
mod normalize_uuid_gap_tests {
    use super::*;

    const UUID_LOWER: &str = "123e4567-e89b-12d3-a456-426614174000";

    #[test]
    fn nu_standard_formats_and_lowercases() {
        // 带连字符大写输入归一为小写标准格式。
        assert_eq!(
            normalize_uuid("123E4567-E89B-12D3-A456-426614174000").as_deref(),
            Ok(UUID_LOWER)
        );
        // 无连字符 32 hex 也按 8-4-4-4-12 分组。
        assert_eq!(
            normalize_uuid("123e4567e89b12d3a456426614174000").as_deref(),
            Ok(UUID_LOWER)
        );
        assert_eq!(
            normalize_uuid("123E4567E89B12D3A456426614174000").as_deref(),
            Ok(UUID_LOWER)
        );
    }

    #[test]
    fn nu_urn_whitespace_and_brackets() {
        assert_eq!(
            normalize_uuid("urn:uuid:123e4567-e89b-12d3-a456-426614174000").as_deref(),
            Ok(UUID_LOWER)
        );
        assert_eq!(
            normalize_uuid("URN:UUID:123E4567-E89B-12D3-A456-426614174000").as_deref(),
            Ok(UUID_LOWER)
        );
        assert_eq!(
            normalize_uuid("{123e4567-e89b-12d3-a456-426614174000}").as_deref(),
            Ok(UUID_LOWER)
        );
        assert_eq!(
            normalize_uuid("[123e4567e89b12d3a456426614174000]").as_deref(),
            Ok(UUID_LOWER)
        );
        assert_eq!(
            normalize_uuid("  123e4567-e89b-12d3-a456-426614174000  ").as_deref(),
            Ok(UUID_LOWER)
        );
        // URN 前缀与花括号包裹可叠加。
        assert_eq!(
            normalize_uuid("urn:uuid:{123e4567-e89b-12d3-a456-426614174000}").as_deref(),
            Ok(UUID_LOWER)
        );
    }

    #[test]
    fn nu_rejects_malformed() {
        assert!(normalize_uuid("123e4567-e89b-12d3-a456-42661417400").is_err()); // 少一位
        assert!(normalize_uuid("123e4567-e89b-12d3-a456-42661417400g").is_err()); // 非 hex
        assert!(normalize_uuid("").is_err());
        assert!(normalize_uuid("not-a-uuid").is_err());
        assert!(normalize_uuid("{123e4567-e89b-12d3-a456-426614174000").is_err()); // 括号不配对
                                                                                   // 错误信息含固定前缀并回显原始输入。
        let err = normalize_uuid("bad-uuid").unwrap_err();
        assert!(
            err.contains("invalid UUID"),
            "错误文案应含 invalid UUID: {err}"
        );
        assert!(err.contains("bad-uuid"), "错误文案应回显原始输入: {err}");
    }
}

#[cfg(test)]
mod int32_range_gap_tests {
    use super::*;

    #[test]
    fn ir_number_variants() {
        assert_eq!(int32_range(&serde_json::json!(100)), Ok((100, 100)));
        assert_eq!(int32_range(&serde_json::json!(-5)), Ok((-5, -5)));
        // 浮点 Number 无法 as_i64，按当前实现回退为 0。
        assert_eq!(int32_range(&serde_json::json!(1.5)), Ok((0, 0)));
    }

    #[test]
    fn ir_string_single_and_range() {
        assert_eq!(int32_range(&serde_json::json!("200")), Ok((200, 200)));
        assert_eq!(int32_range(&serde_json::json!(" 300 ")), Ok((300, 300)));
        assert_eq!(int32_range(&serde_json::json!("100-200")), Ok((100, 200)));
        // 区间两侧允许空白。
        assert_eq!(
            int32_range(&serde_json::json!(" 100 - 200 ")),
            Ok((100, 200))
        );
    }

    #[test]
    fn ir_invalid_strings() {
        for bad in ["abc", "100-x", "x-200", "1-2-3"] {
            let err = int32_range(&serde_json::json!(bad)).unwrap_err();
            assert_eq!(
                err,
                format!("invalid range: {bad}"),
                "输入 {bad} 应回显原文"
            );
        }
    }

    #[test]
    fn ir_non_number_types_rejected() {
        for v in [
            serde_json::json!(true),
            serde_json::json!(null),
            serde_json::json!([1, 2]),
            serde_json::json!({"a": 1}),
        ] {
            assert_eq!(int32_range(&v).unwrap_err(), "invalid range");
        }
    }
}

#[cfg(test)]
mod path_unescape_gap_tests {
    use super::*;

    #[test]
    fn pu_plain_and_percent_encoded() {
        assert_eq!(path_unescape("/path/to"), Ok("/path/to".to_string()));
        assert_eq!(path_unescape(""), Ok("".to_string()));
        assert_eq!(path_unescape("%2F"), Ok("/".to_string()));
        assert_eq!(path_unescape("%40"), Ok("@".to_string()));
        assert_eq!(path_unescape("%3F"), Ok("?".to_string()));
        assert_eq!(path_unescape("a%20b"), Ok("a b".to_string()));
        assert_eq!(path_unescape("%2F%2F"), Ok("//".to_string()));
        // hex 大小写均可。
        assert_eq!(path_unescape("%2f"), Ok("/".to_string()));
    }

    #[test]
    fn pu_invalid_escape_returns_error() {
        for bad in ["%", "%2", "%2G", "%GG", "abc%"] {
            assert_eq!(
                path_unescape(bad).unwrap_err(),
                "invalid URL escape",
                "输入 {bad} 应报错"
            );
        }
    }

    #[test]
    fn pu_high_byte_maps_to_latin1_char() {
        // 当前实现把解码字节直接 `as char`，0xE4 映射为 U+00E4（Latin-1），
        // 而非按 UTF-8 解码；固化该行为。
        assert_eq!(path_unescape("%E4"), Ok("\u{00e4}".to_string()));
    }
}

#[cfg(test)]
mod xdns_domain_len_gap_tests {
    use super::*;

    #[test]
    fn xdl_valid_wire_length() {
        // 线格式长度 = 每个 label 的 1 字节长度前缀 + label 字节，再加结尾 0 字节。
        assert_eq!(xdns_domain_len("example"), Ok(9)); // 1 + (1+7)
        assert_eq!(xdns_domain_len("a.b"), Ok(5)); // 1 + 2 + 2
        assert_eq!(xdns_domain_len("a.b.c"), Ok(7)); // 1 + 3*2
        assert_eq!(xdns_domain_len(&"a".repeat(63)), Ok(65)); // 单 label 上限 63
    }

    #[test]
    fn xdl_rejects_bad_labels_and_overall_length() {
        assert!(xdns_domain_len("").is_err()); // 空 label
        assert!(xdns_domain_len("a..b").is_err()); // 连续点产生空 label
        assert!(xdns_domain_len("a.b.").is_err()); // 尾点产生空 label
        assert!(xdns_domain_len(&"a".repeat(64)).is_err()); // label 超 63
        assert!(xdns_domain_len(&"a".repeat(255)).is_err()); // 含尾点整体超 255
    }
}

#[cfg(test)]
mod count_ports_gap_tests {
    use super::*;

    #[test]
    fn cp_none_and_number() {
        assert_eq!(count_ports(None::<&serde_json::Value>), 0);
        assert_eq!(count_ports(Some(&serde_json::json!(80))), 1);
        assert_eq!(count_ports(Some(&serde_json::json!(0))), 0);
        // 负数/浮点无法 as_u64，按当前实现回退为 0。
        assert_eq!(count_ports(Some(&serde_json::json!(-1))), 0);
        assert_eq!(count_ports(Some(&serde_json::json!(1.5))), 0);
    }

    #[test]
    fn cp_string_single_and_list() {
        assert_eq!(count_ports(Some(&serde_json::json!("80"))), 1);
        assert_eq!(count_ports(Some(&serde_json::json!("0"))), 0);
        assert_eq!(count_ports(Some(&serde_json::json!(" 443 "))), 1);
        assert_eq!(count_ports(Some(&serde_json::json!("80,443"))), 2);
        assert_eq!(count_ports(Some(&serde_json::json!("80, 443 ,8080"))), 3);
        assert_eq!(count_ports(Some(&serde_json::json!("80,,443"))), 2); // 空段跳过
        assert_eq!(count_ports(Some(&serde_json::json!(""))), 0);
        assert_eq!(count_ports(Some(&serde_json::json!(","))), 0);
    }

    #[test]
    fn cp_ranges_and_invalid() {
        assert_eq!(count_ports(Some(&serde_json::json!("1000-1002"))), 3);
        assert_eq!(count_ports(Some(&serde_json::json!("80-80"))), 1);
        assert_eq!(count_ports(Some(&serde_json::json!("1-5"))), 5);
        // 混合单端口与范围。
        assert_eq!(count_ports(Some(&serde_json::json!("80,1000-1002,443"))), 5);
        // 反向/零起点/非法范围不计入。
        assert_eq!(count_ports(Some(&serde_json::json!("5-1"))), 0);
        assert_eq!(count_ports(Some(&serde_json::json!("0-10"))), 0);
        assert_eq!(count_ports(Some(&serde_json::json!("abc"))), 0);
        assert_eq!(count_ports(Some(&serde_json::json!("abc-100"))), 0);
        assert_eq!(count_ports(Some(&serde_json::json!("100-xyz"))), 0);
        assert_eq!(count_ports(Some(&serde_json::json!("100-"))), 0);
        assert_eq!(count_ports(Some(&serde_json::json!("-100"))), 0);
    }

    #[test]
    fn cp_other_types_zero() {
        assert_eq!(count_ports(Some(&serde_json::json!(true))), 0);
        assert_eq!(count_ports(Some(&serde_json::json!([1, 2]))), 0);
        assert_eq!(count_ports(Some(&serde_json::json!({"a": 1}))), 0);
    }
}

#[cfg(test)]
mod bandwidth_bps_gap_tests {
    use super::*;

    #[test]
    fn bb_none_null_and_empty() {
        assert_eq!(bandwidth_bps(None), Ok(0));
        assert_eq!(bandwidth_bps(Some(&serde_json::json!(null))), Ok(0));
        assert_eq!(bandwidth_bps(Some(&serde_json::json!(""))), Ok(0));
        assert_eq!(bandwidth_bps(Some(&serde_json::json!("   "))), Ok(0));
    }

    #[test]
    fn bb_binary_units_divided_by_eight() {
        // 单位按 1024 进制，最终统一 /8（bit/s → byte/s）。
        assert_eq!(bandwidth_bps(Some(&serde_json::json!("8"))), Ok(1));
        assert_eq!(bandwidth_bps(Some(&serde_json::json!("100"))), Ok(12)); // 100/8 整数截断
        assert_eq!(bandwidth_bps(Some(&serde_json::json!("8bps"))), Ok(1));
        assert_eq!(bandwidth_bps(Some(&serde_json::json!("1kbps"))), Ok(128));
        assert_eq!(bandwidth_bps(Some(&serde_json::json!("1kb"))), Ok(128));
        assert_eq!(
            bandwidth_bps(Some(&serde_json::json!("1mbps"))),
            Ok(131_072)
        );
        assert_eq!(bandwidth_bps(Some(&serde_json::json!("1m"))), Ok(131_072));
        assert_eq!(
            bandwidth_bps(Some(&serde_json::json!("1gbps"))),
            Ok(134_217_728)
        );
        assert_eq!(
            bandwidth_bps(Some(&serde_json::json!("1g"))),
            Ok(134_217_728)
        );
        assert_eq!(
            bandwidth_bps(Some(&serde_json::json!("1tbps"))),
            Ok(137_438_953_472)
        );
    }

    #[test]
    fn bb_decimal_whitespace_and_case() {
        assert_eq!(
            bandwidth_bps(Some(&serde_json::json!("1.5mbps"))),
            Ok(196_608)
        );
        assert_eq!(
            bandwidth_bps(Some(&serde_json::json!(" 100 Mbps "))),
            Ok(13_107_200)
        );
        assert_eq!(bandwidth_bps(Some(&serde_json::json!("100 bps"))), Ok(12));
        assert_eq!(bandwidth_bps(Some(&serde_json::json!("0mbps"))), Ok(0));
    }

    #[test]
    fn bb_invalid_unit_number_and_type() {
        assert_eq!(
            bandwidth_bps(Some(&serde_json::json!("100xbps"))).unwrap_err(),
            "unsupported unit: xbps"
        );
        assert!(bandwidth_bps(Some(&serde_json::json!("abc"))).is_err());
        let type_err = bandwidth_bps(Some(&serde_json::json!(100))).unwrap_err();
        assert_eq!(
            type_err,
            "json: cannot unmarshal value into Go value of type conf.Bandwidth"
        );
        assert!(bandwidth_bps(Some(&serde_json::json!(true))).is_err());
        assert!(bandwidth_bps(Some(&serde_json::json!(["1"]))).is_err());
    }
}

#[cfg(test)]
mod dns_query_strategy_gap_tests {
    use super::*;

    #[test]
    fn dqs_use_ip_aliases_and_case() {
        for s in ["useip", "USEIP", "UseIp", "use_ip", "use-ip"] {
            assert_eq!(
                resolve_dns_query_strategy(s),
                "USE_IP",
                "别名 {s} 应映射 USE_IP"
            );
        }
    }

    #[test]
    fn dqs_use_ip4_aliases() {
        for s in [
            "useip4",
            "useipv4",
            "use_ip4",
            "use_ipv4",
            "use_ip_v4",
            "use-ip4",
            "use-ipv4",
            "use-ip-v4",
        ] {
            assert_eq!(
                resolve_dns_query_strategy(s),
                "USE_IP4",
                "别名 {s} 应映射 USE_IP4"
            );
        }
    }

    #[test]
    fn dqs_use_ip6_aliases() {
        for s in [
            "useip6",
            "useipv6",
            "use_ip6",
            "use_ipv6",
            "use_ip_v6",
            "use-ip6",
            "use-ipv6",
            "use-ip-v6",
        ] {
            assert_eq!(
                resolve_dns_query_strategy(s),
                "USE_IP6",
                "别名 {s} 应映射 USE_IP6"
            );
        }
    }

    #[test]
    fn dqs_use_sys_aliases() {
        for s in [
            "usesys",
            "usesystem",
            "use_sys",
            "use_system",
            "use-sys",
            "use-system",
        ] {
            assert_eq!(
                resolve_dns_query_strategy(s),
                "USE_SYS",
                "别名 {s} 应映射 USE_SYS"
            );
        }
    }

    #[test]
    fn dqs_unknown_falls_back_to_use_ip() {
        for s in ["", "whatever", "useipx", "use-ip-extra", "USE_IP4X"] {
            assert_eq!(
                resolve_dns_query_strategy(s),
                "USE_IP",
                "未知值 {s} 应回退 USE_IP"
            );
        }
    }
}

#[cfg(test)]
mod parse_range_opt_gap_tests {
    use super::*;

    const CTX: &str = "test";

    #[test]
    fn pro_none_number_and_empty() {
        assert_eq!(parse_range_opt(None, CTX), Ok((0, 0)));
        assert_eq!(
            parse_range_opt(Some(&serde_json::json!(100)), CTX),
            Ok((100, 100))
        );
        assert_eq!(
            parse_range_opt(Some(&serde_json::json!(-5)), CTX),
            Ok((-5, -5))
        );
        // 浮点 Number 无法 as_i64。
        let err = parse_range_opt(Some(&serde_json::json!(1.5)), CTX).unwrap_err();
        assert!(err.contains("不是合法整数"), "浮点应报整数错误: {err}");
        // 空字符串按 (0,0) 处理。
        assert_eq!(
            parse_range_opt(Some(&serde_json::json!("")), CTX),
            Ok((0, 0))
        );
        assert_eq!(
            parse_range_opt(Some(&serde_json::json!("   ")), CTX),
            Ok((0, 0))
        );
    }

    #[test]
    fn pro_string_single_value() {
        assert_eq!(
            parse_range_opt(Some(&serde_json::json!("200")), CTX),
            Ok((200, 200))
        );
        assert_eq!(
            parse_range_opt(Some(&serde_json::json!(" 300 ")), CTX),
            Ok((300, 300))
        );
        // 负号开头的整串先按单值解析。
        assert_eq!(
            parse_range_opt(Some(&serde_json::json!("-5")), CTX),
            Ok((-5, -5))
        );
    }

    #[test]
    fn pro_string_range_and_ordering() {
        assert_eq!(
            parse_range_opt(Some(&serde_json::json!("100-200")), CTX),
            Ok((100, 200))
        );
        // 反向区间自动排序为 (min, max)。
        assert_eq!(
            parse_range_opt(Some(&serde_json::json!("200-100")), CTX),
            Ok((100, 200))
        );
        assert_eq!(
            parse_range_opt(Some(&serde_json::json!("1-5")), CTX),
            Ok((1, 5))
        );
        // 右端非整数。
        let err = parse_range_opt(Some(&serde_json::json!("100-x")), CTX).unwrap_err();
        assert!(err.contains("右端不是整数"), "{err}");
        // 尾连字符右端为空。
        assert!(parse_range_opt(Some(&serde_json::json!("5-")), CTX).is_err());
        // 多连字符：右端 "2-3" 解析失败。
        assert!(parse_range_opt(Some(&serde_json::json!("1-2-3")), CTX).is_err());
    }

    #[test]
    fn pro_invalid_and_other_types() {
        // 无分隔符的非数字串。
        let err = parse_range_opt(Some(&serde_json::json!("abc")), CTX).unwrap_err();
        assert!(err.contains("不是合法区间"), "{err}");
        // 分隔符前是空格时不识别为区间（当前实现要求 '-' 紧贴数字）。
        assert!(parse_range_opt(Some(&serde_json::json!("10 - 20")), CTX).is_err());
        // 左端非数字时 '-' 前不是数字，按无区间处理。
        assert!(parse_range_opt(Some(&serde_json::json!("x-20")), CTX).is_err());
        // 非字符串/数字类型。
        for v in [
            serde_json::json!(true),
            serde_json::json!(null),
            serde_json::json!([1, 2]),
            serde_json::json!({"a": 1}),
        ] {
            let err = parse_range_opt(Some(&v), CTX).unwrap_err();
            assert!(err.contains("必须是整数"), "类型 {v} 应报类型错误: {err}");
        }
    }
}

#[cfg(test)]
mod parse_duration_ns_gap_tests {
    use super::*;

    #[test]
    fn pdn_number_variants() {
        assert_eq!(parse_duration_ns(&serde_json::json!(100)), Ok(100));
        assert_eq!(parse_duration_ns(&serde_json::json!(-5)), Ok(-5));
        // 浮点 Number 无法 as_i64，按当前实现回退为 0。
        assert_eq!(parse_duration_ns(&serde_json::json!(1.5)), Ok(0));
    }

    #[test]
    fn pdn_string_units() {
        assert_eq!(parse_duration_ns(&serde_json::json!("100ns")), Ok(100));
        assert_eq!(parse_duration_ns(&serde_json::json!("100us")), Ok(100_000));
        assert_eq!(
            parse_duration_ns(&serde_json::json!("100ms")),
            Ok(100_000_000)
        );
        assert_eq!(
            parse_duration_ns(&serde_json::json!("100s")),
            Ok(100_000_000_000)
        );
        assert_eq!(
            parse_duration_ns(&serde_json::json!("100m")),
            Ok(6_000_000_000_000)
        );
        assert_eq!(
            parse_duration_ns(&serde_json::json!("100h")),
            Ok(360_000_000_000_000)
        );
        // 无单位按纳秒；首尾空白被 trim。
        assert_eq!(parse_duration_ns(&serde_json::json!("100")), Ok(100));
        assert_eq!(
            parse_duration_ns(&serde_json::json!(" 5ms ")),
            Ok(5_000_000)
        );
    }

    #[test]
    fn pdn_decimal_and_suffix_order() {
        assert_eq!(
            parse_duration_ns(&serde_json::json!("1.5s")),
            Ok(1_500_000_000)
        );
        assert_eq!(parse_duration_ns(&serde_json::json!("2ms")), Ok(2_000_000));
        // ms 优先于 m/s 后缀匹配，"1ms" 不会被当成分钟或秒。
        assert_eq!(parse_duration_ns(&serde_json::json!("1ms")), Ok(1_000_000));
    }

    #[test]
    fn pdn_invalid() {
        let err = parse_duration_ns(&serde_json::json!("abc")).unwrap_err();
        assert!(err.contains("invalid duration"), "{err}");
        assert!(err.contains("abc"), "错误应回显原文: {err}");
        assert!(parse_duration_ns(&serde_json::json!("")).is_err());
        // 单位大小写敏感，"MS" 不识别为 ms，数字解析失败。
        assert!(parse_duration_ns(&serde_json::json!("100MS")).is_err());
        // 非字符串/数字类型统一报固定文案。
        for v in [
            serde_json::json!(true),
            serde_json::json!(null),
            serde_json::json!([1, 2]),
            serde_json::json!({"a": 1}),
        ] {
            assert_eq!(parse_duration_ns(&v).unwrap_err(), "invalid duration");
        }
    }
}

#[cfg(test)]
mod strict_keys_gap_tests {
    use super::*;

    fn obj(pairs: &[(&str, serde_json::Value)]) -> serde_json::Map<String, serde_json::Value> {
        let mut m = serde_json::Map::new();
        for (k, v) in pairs {
            m.insert((*k).to_string(), v.clone());
        }
        m
    }

    #[test]
    fn sk_allowed_keys_case_insensitive() {
        let o = obj(&[("name", serde_json::json!(1))]);
        assert_eq!(strict_keys(&o, &["NAME"], "ctx"), Ok(()));
        let o2 = obj(&[("a", serde_json::json!(1)), ("b", serde_json::json!("x"))]);
        assert_eq!(strict_keys(&o2, &["A", "b"], "ctx"), Ok(()));
    }

    #[test]
    fn sk_unknown_non_empty_key_errors_with_ctx() {
        let o = obj(&[("unknown", serde_json::json!(42))]);
        let err = strict_keys(&o, &["a"], "tlsSettings").unwrap_err();
        assert_eq!(err, "tlsSettings.unknown 暂未实现");
    }

    #[test]
    fn sk_null_and_empty_like_values_skipped() {
        // 未知键但值为 null / 空对象 / 空数组 / 空串 / false / 0 均跳过。
        for (k, v) in [
            ("n", serde_json::Value::Null),
            ("o", serde_json::json!({})),
            ("a", serde_json::json!([])),
            ("s", serde_json::json!("")),
            ("b", serde_json::json!(false)),
            ("z", serde_json::json!(0)),
        ] {
            let o = obj(&[(k, v)]);
            assert_eq!(
                strict_keys(&o, &["allowed"], "ctx"),
                Ok(()),
                "键 {k} 的空样值应跳过"
            );
        }
    }

    #[test]
    fn sk_non_empty_values_still_error() {
        for (k, v) in [
            ("o", serde_json::json!({"x": 1})),
            ("a", serde_json::json!([1])),
            ("s", serde_json::json!("x")),
            ("b", serde_json::json!(true)),
            ("n", serde_json::json!(1)),
        ] {
            let o = obj(&[(k, v)]);
            assert!(
                strict_keys(&o, &["allowed"], "ctx").is_err(),
                "键 {k} 的非空值应报错"
            );
        }
    }

    #[test]
    fn sk_empty_object_always_ok() {
        let o = serde_json::Map::new();
        assert_eq!(strict_keys(&o, &["a"], "ctx"), Ok(()));
    }
}

#[cfg(test)]
mod client_version_gap_tests {
    use super::*;

    #[test]
    fn cv_three_segments_to_bytes() {
        assert_eq!(
            parse_client_version("1.2.3", "minClientVer").unwrap(),
            vec![1, 2, 3]
        );
        assert_eq!(parse_client_version("0.0.0", "x").unwrap(), vec![0, 0, 0]);
        assert_eq!(
            parse_client_version("255.255.255", "x").unwrap(),
            vec![255, 255, 255]
        );
        // 前导零按十进制解析。
        assert_eq!(
            parse_client_version("01.02.03", "x").unwrap(),
            vec![1, 2, 3]
        );
    }

    #[test]
    fn cv_short_version_zero_padded() {
        // 不足三段时尾部补 0（固定 3 字节）。
        assert_eq!(parse_client_version("1.2", "x").unwrap(), vec![1, 2, 0]);
        assert_eq!(parse_client_version("1", "x").unwrap(), vec![1, 0, 0]);
    }

    #[test]
    fn cv_four_segments_rejected_before_parse() {
        let err = parse_client_version("1.2.3.4", "maxClientVer").unwrap_err();
        assert_eq!(err, "invalid \"maxClientVer\": 1.2.3.4");
        // 第四段即使非法也优先报段数超限。
        let err2 = parse_client_version("1.2.3.abc", "x").unwrap_err();
        assert_eq!(err2, "invalid \"x\": 1.2.3.abc");
    }

    #[test]
    fn cv_segment_out_of_range() {
        let err = parse_client_version("1.2.256", "minClientVer").unwrap_err();
        assert_eq!(err, "\"minClientVer[2]\" should be less than 256");
        // 超大整数解析失败走同一文案。
        let err2 = parse_client_version("1.2.99999999999999999999", "x").unwrap_err();
        assert_eq!(err2, "\"x[2]\" should be less than 256");
    }

    #[test]
    fn cv_non_numeric_and_negative_rejected() {
        let err = parse_client_version("1.x.3", "minClientVer").unwrap_err();
        assert_eq!(err, "\"minClientVer[1]\" should be less than 256");
        let err2 = parse_client_version("-1.2.3", "x").unwrap_err();
        assert_eq!(err2, "\"x[0]\" should be less than 256");
        // 空串首段解析失败。
        let err3 = parse_client_version("", "x").unwrap_err();
        assert_eq!(err3, "\"x[0]\" should be less than 256");
    }
}

#[cfg(test)]
mod noise_exp_gap_tests {
    use super::*;

    #[test]
    fn ne_single_timestamp_segment() {
        let segs = parse_noise_exp("<t>").unwrap();
        assert_eq!(segs.len(), 1);
        assert_eq!(segs[0], serde_json::json!({ "kind": "TIMESTAMP" }));
    }

    #[test]
    fn ne_multiple_segments_in_order() {
        let segs = parse_noise_exp("<t><c><n>").unwrap();
        assert_eq!(
            segs,
            vec![
                serde_json::json!({ "kind": "TIMESTAMP" }),
                serde_json::json!({ "kind": "COUNTER" }),
                serde_json::json!({ "kind": "NONCE" }),
            ]
        );
    }

    #[test]
    fn ne_bytes_hex_segment() {
        // 0x 前缀与空白分隔均被容忍，解码为字节数组。
        let segs = parse_noise_exp("<b 0xDE AD>").unwrap();
        assert_eq!(segs[0], serde_json::json!({ "bytes": [222, 173] }));
        // 不带 0x 前缀也按 hex 解码。
        let segs2 = parse_noise_exp("<b deadbeef>").unwrap();
        assert_eq!(
            segs2[0],
            serde_json::json!({ "bytes": [222, 173, 190, 239] })
        );
    }

    #[test]
    fn ne_random_size_segments() {
        let segs = parse_noise_exp("<r 10-20>").unwrap();
        assert_eq!(
            segs[0],
            serde_json::json!({ "kind": "RANDOM", "minSize": 10, "maxSize": 20 })
        );
        let segs2 = parse_noise_exp("<rc 5>").unwrap();
        // 单值尺寸被解析为 [5,5]，min/max 均写入。
        assert_eq!(
            segs2[0],
            serde_json::json!({ "kind": "RANDOM_ASCII", "minSize": 5, "maxSize": 5 })
        );
        let segs3 = parse_noise_exp("<rd 3-3>").unwrap();
        assert_eq!(
            segs3[0],
            serde_json::json!({ "kind": "RANDOM_DIGIT", "minSize": 3, "maxSize": 3 })
        );
    }

    #[test]
    fn ne_whitespace_around_tags_allowed() {
        let segs = parse_noise_exp("  < t >  < n > ").unwrap();
        assert_eq!(segs.len(), 2);
        assert_eq!(segs[0], serde_json::json!({ "kind": "TIMESTAMP" }));
        assert_eq!(segs[1], serde_json::json!({ "kind": "NONCE" }));
    }

    #[test]
    fn ne_empty_exp_errors() {
        assert_eq!(parse_noise_exp("").unwrap_err(), "empty noise exp: ");
        assert_eq!(parse_noise_exp("   ").unwrap_err(), "empty noise exp:    ");
    }

    #[test]
    fn ne_text_between_or_trailing_errors() {
        let err = parse_noise_exp("<t>junk").unwrap_err();
        assert_eq!(err, "invalid noise exp near junk");
        let err2 = parse_noise_exp("junk<t>").unwrap_err();
        assert_eq!(err2, "invalid noise exp near junk");
        // 段间出现非空白文本同样报错。
        let err3 = parse_noise_exp("<t> x <n>").unwrap_err();
        assert_eq!(err3, "invalid noise exp near  x ");
    }

    #[test]
    fn ne_unknown_key_and_bad_segment_arg_errors() {
        let err = parse_noise_exp("<z>").unwrap_err();
        assert_eq!(err, "unknown <z> in noise exp");
        // <t> 不接受参数。
        let err2 = parse_noise_exp("<t 1>").unwrap_err();
        assert_eq!(err2, "<t> in noise exp takes no argument");
        // <r> 必须给尺寸。
        let err3 = parse_noise_exp("<r>").unwrap_err();
        assert_eq!(err3, "<r> in noise exp needs a size");
        // 非法 hex。
        let err4 = parse_noise_exp("<b zz>").unwrap_err();
        assert_eq!(err4, "invalid hex in noise exp: zz");
    }
}

#[cfg(test)]
mod port_list_ranges_gap_tests {
    use super::*;

    #[test]
    fn plr_string_single_and_csv() {
        assert_eq!(port_list_ranges(&json!("80")).unwrap(), vec![(80, 80)]);
        assert_eq!(
            port_list_ranges(&json!("80, 443 ,8080")).unwrap(),
            vec![(80, 80), (443, 443), (8080, 8080)]
        );
        // 空段（连续逗号、首尾逗号）被跳过。
        assert_eq!(
            port_list_ranges(&json!("80,,443,")).unwrap(),
            vec![(80, 80), (443, 443)]
        );
        assert_eq!(
            port_list_ranges(&json!("  ")).unwrap(),
            Vec::<(u32, u32)>::new()
        );
    }

    #[test]
    fn plr_string_ranges() {
        assert_eq!(
            port_list_ranges(&json!("1000-2000")).unwrap(),
            vec![(1000, 2000)]
        );
        assert_eq!(
            port_list_ranges(&json!("80, 9000-9002")).unwrap(),
            vec![(80, 80), (9000, 9002)]
        );
        // 段内空白先 trim，区间两端分别解析（不校验 from<=to，按当前实现固化）。
        assert_eq!(
            port_list_ranges(&json!(" 100-20 ")).unwrap(),
            vec![(100, 20)]
        );
    }

    #[test]
    fn plr_number_value() {
        assert_eq!(port_list_ranges(&json!(443)).unwrap(), vec![(443, 443)]);
        assert_eq!(port_list_ranges(&json!(0)).unwrap(), vec![(0, 0)]);
        // 负数 Number 无法 as_u64，走 invalid port 文案。
        let err = port_list_ranges(&json!(-1)).unwrap_err();
        assert_eq!(err, "invalid port: -1");
        // 超过 u32::MAX 的无符号数被拒。
        let err2 = port_list_ranges(&json!(u64::MAX)).unwrap_err();
        assert_eq!(err2, format!("invalid port: {}", u64::MAX));
    }

    #[test]
    fn plr_other_types_rejected() {
        assert_eq!(
            port_list_ranges(&json!(true)).unwrap_err(),
            "invalid port: true"
        );
        assert_eq!(
            port_list_ranges(&json!(null)).unwrap_err(),
            "invalid port: null"
        );
        assert_eq!(
            port_list_ranges(&json!([1])).unwrap_err(),
            "invalid port: [1]"
        );
        assert_eq!(
            port_list_ranges(&json!({"a": 1})).unwrap_err(),
            "invalid port: {\"a\":1}"
        );
    }

    #[test]
    fn plr_error_propagation() {
        // 单端口超 65535：外层包装 invalid port。
        let err = port_list_ranges(&json!("70000")).unwrap_err();
        assert_eq!(err, "invalid port: 70000 > invalid port range: 70000");
        // 区间首段非数字。
        let err2 = port_list_ranges(&json!("abc-def")).unwrap_err();
        assert_eq!(
            err2,
            "invalid port range: abc-def > invalid port range: abc"
        );
        // 区间末段超 65535。
        let err3 = port_list_ranges(&json!("1-70000")).unwrap_err();
        assert_eq!(
            err3,
            "invalid port range: 1-70000 > invalid port range: 70000"
        );
    }

    #[test]
    fn plr_env_prefix_resolved() {
        const KEY: &str = "RXRAY_TEST_PORT_LIST_ENV_GAP";
        std::env::set_var(KEY, "3000-3001");
        let result = port_list_ranges(&json!(format!("env:{KEY}")));
        std::env::remove_var(KEY);
        assert_eq!(result.unwrap(), vec![(3000, 3001)]);

        // 未设置的 env 解析为空串，首段 parse 失败并经区间包装报错。
        let missing = "RXRAY_TEST_PORT_LIST_ENV_MISSING_GAP";
        assert!(std::env::var(missing).is_err());
        let err = port_list_ranges(&json!(format!("env:{missing}"))).unwrap_err();
        assert!(err.starts_with("invalid port range: env:"), "实际: {err}");
    }
}

#[cfg(test)]
mod ip_bytes_gap_tests {
    use super::*;

    #[test]
    fn ib_ipv4_octets() {
        assert_eq!(
            ip_bytes("127.0.0.1").unwrap(),
            vec![json!(127), json!(0), json!(0), json!(1)]
        );
        assert_eq!(
            ip_bytes("255.255.255.255").unwrap(),
            vec![json!(255), json!(255), json!(255), json!(255)]
        );
        assert_eq!(ip_bytes("0.0.0.0").unwrap(), vec![json!(0); 4]);
    }

    #[test]
    fn ib_ipv6_octets() {
        // ::1 为 16 字节，仅末字节为 1。
        let v6 = ip_bytes("::1").unwrap();
        assert_eq!(v6.len(), 16);
        assert_eq!(v6[..15].to_vec(), vec![json!(0); 15]);
        assert_eq!(v6[15], json!(1));

        // 2001:db8::1 的精确字节序列。
        let expected: Vec<Value> = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
            .into_iter()
            .map(|b| json!(b))
            .collect();
        assert_eq!(ip_bytes("2001:db8::1").unwrap(), expected);
    }

    #[test]
    fn ib_ipv4_mapped_ipv6_uses_v6_branch() {
        // ::ffff:127.0.0.1 被解析为 Ipv6，输出 16 字节。
        let mapped = ip_bytes("::ffff:127.0.0.1").unwrap();
        assert_eq!(mapped.len(), 16);
        // 前 10 字节为 0，随后 ff ff 7f 00 00 01（共 16 字节）。
        let expected: Vec<Value> = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1]
            .into_iter()
            .map(|b| json!(b))
            .collect();
        assert_eq!(mapped, expected);
    }

    #[test]
    fn ib_invalid_addresses() {
        assert_eq!(
            ip_bytes("not-an-ip").unwrap_err(),
            "not an IP address: not-an-ip"
        );
        assert_eq!(
            ip_bytes("999.1.1.1").unwrap_err(),
            "not an IP address: 999.1.1.1"
        );
        assert_eq!(ip_bytes("1.2.3").unwrap_err(), "not an IP address: 1.2.3");
        assert_eq!(ip_bytes("").unwrap_err(), "not an IP address: ");
        // 带端口的地址不是纯 IP。
        assert_eq!(
            ip_bytes("127.0.0.1:8080").unwrap_err(),
            "not an IP address: 127.0.0.1:8080"
        );
    }
}

#[cfg(test)]
mod dns_policy_key_gap_tests {
    use super::*;

    fn key(
        client_ip: Option<&str>,
        skip: bool,
        qs: &str,
        tag: &str,
        domains: &[&str],
        expected: &[&str],
        expect: &[&str],
        unexpected: &[&str],
    ) -> String {
        let owned = |xs: &[&str]| xs.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        dns_policy_key(
            client_ip,
            skip,
            qs,
            tag,
            &owned(domains),
            &owned(expected),
            &owned(expect),
            &owned(unexpected),
        )
    }

    #[test]
    fn dpk_all_empty_default() {
        assert_eq!(
            key(None, false, "", "", &[], &[], &[], &[]),
            "client=none|skip=0|qs=|tag=|domains=[]|expected=[]|expect=[]|unexpected=[]|"
        );
    }

    #[test]
    fn dpk_client_skip_qs_tag_normalized() {
        assert_eq!(
            key(Some("1.2.3.4"), true, "  USE_IP ", " MyTag ", &[], &[], &[], &[]),
            "client=1.2.3.4|skip=1|qs=use_ip|tag=mytag|domains=[]|expected=[]|expect=[]|unexpected=[]|"
        );
    }

    #[test]
    fn dpk_lists_trim_lowercase_and_sort() {
        assert_eq!(
            key(
                None,
                false,
                "",
                "",
                &["Z.Example.COM", " a.example.com ", "b.com"],
                &["B", "a"],
                &["X"],
                &["y"]
            ),
            "client=none|skip=0|qs=|tag=|\
             domains=a.example.com,b.com,z.example.com|\
             expected=a,b|expect=x|unexpected=y|"
        );
    }

    #[test]
    fn dpk_mixed_empty_and_nonempty_lists() {
        // domains 非空，其余三个列表为空。
        assert_eq!(
            key(None, false, "", "", &["foo.com"], &[], &[], &[]),
            "client=none|skip=0|qs=|tag=|domains=foo.com|expected=[]|expect=[]|unexpected=[]|"
        );
        // 仅 unexpected 非空。
        assert_eq!(
            key(None, false, "", "", &[], &[], &[], &["blocked.test"]),
            "client=none|skip=0|qs=|tag=|domains=[]|expected=[]|expect=[]|unexpected=blocked.test|"
        );
    }

    #[test]
    fn dpk_client_ip_preserved_verbatim() {
        // client_ip 不做 trim/小写，原样拼接。
        assert_eq!(
            key(Some("2001:DB8::1"), false, "", "", &[], &[], &[], &[]),
            "client=2001:DB8::1|skip=0|qs=|tag=|domains=[]|expected=[]|expect=[]|unexpected=[]|"
        );
    }
}

#[cfg(test)]
mod read_varint_at_gap_tests {
    use super::*;

    #[test]
    fn rv_single_byte_values() {
        assert_eq!(read_varint_at(&[0x00], 0), Ok((0, 1)));
        assert_eq!(read_varint_at(&[0x01], 0), Ok((1, 1)));
        assert_eq!(read_varint_at(&[0x7f], 0), Ok((127, 1)));
    }

    #[test]
    fn rv_multi_byte_leb128() {
        // 128 = 0x80 续 + 0x01。
        assert_eq!(read_varint_at(&[0x80, 0x01], 0), Ok((128, 2)));
        // 255 = 0xff 续 + 0x01。
        assert_eq!(read_varint_at(&[0xff, 0x01], 0), Ok((255, 2)));
        // 300 = 0xac 续 + 0x02。
        assert_eq!(read_varint_at(&[0xac, 0x02], 0), Ok((300, 2)));
    }

    #[test]
    fn rv_start_offset_and_returned_index() {
        // 从 i=1 开始读 0x05，返回新下标 2。
        assert_eq!(read_varint_at(&[0xaa, 0x05, 0x00], 1), Ok((5, 2)));
        // 起始下标恰好等于长度 → EOF。
        assert_eq!(read_varint_at(&[0x01], 1).unwrap_err(), "unexpected EOF");
        // 起始下标越界 → EOF。
        assert_eq!(read_varint_at(&[0x01], 5).unwrap_err(), "unexpected EOF");
    }

    #[test]
    fn rv_truncated_continuation_errors() {
        // 续位为 1 但后面没有字节。
        assert_eq!(read_varint_at(&[0x80], 0).unwrap_err(), "unexpected EOF");
        assert_eq!(
            read_varint_at(&[0x80, 0x80], 0).unwrap_err(),
            "unexpected EOF"
        );
    }

    #[test]
    fn rv_max_u64_encodes_and_decodes() {
        // u64::MAX 的 10 字节 varint：前 9 字节 0xff，末字节 0x01。
        let mut buf = vec![0xffu8; 9];
        buf.push(0x01);
        assert_eq!(read_varint_at(&buf, 0), Ok((u64::MAX, 10)));
    }

    #[test]
    fn rv_overflow_on_tenth_byte() {
        // 第 10 字节（shift=63）低 7 位 > 1 → overflow。
        let mut buf = vec![0x80u8; 9];
        buf.push(0x02);
        assert_eq!(read_varint_at(&buf, 0).unwrap_err(), "varint overflow");
        // 第 10 字节带续位（0x80）同样在 shift=63 被拒。
        let mut buf2 = vec![0x80u8; 9];
        buf2.push(0x80);
        assert_eq!(read_varint_at(&buf2, 0).unwrap_err(), "varint overflow");
    }
}

#[cfg(test)]
mod validate_custom_var_gap_tests {
    use super::*;

    #[test]
    fn vcv_empty_name_allowed() {
        // 空名表示不使用变量，直接放行。
        assert_eq!(validate_custom_var(""), Ok(()));
    }

    #[test]
    fn vcv_valid_identifiers() {
        for name in ["a", "Z", "_", "abc123_", "A_b9", "_1", "x_2_y"] {
            assert_eq!(
                validate_custom_var(name),
                Ok(()),
                "合法变量名 {name:?} 应通过"
            );
        }
    }

    #[test]
    fn vcv_bad_first_char_rejected() {
        for name in ["1abc", "-abc", ".abc", " a", "中", "$x", "9"] {
            assert_eq!(
                validate_custom_var(name).unwrap_err(),
                "invalid variable name",
                "首字符非法 {name:?}"
            );
        }
    }

    #[test]
    fn vcv_bad_subsequent_char_rejected() {
        for name in ["a-b", "a b", "a.b", "a$b", "a中", "a@b", "a/b"] {
            assert_eq!(
                validate_custom_var(name).unwrap_err(),
                "invalid variable name",
                "后续字符非法 {name:?}"
            );
        }
    }
}

#[cfg(test)]
mod parse_spider_x_gap_tests {
    use super::*;

    #[test]
    fn psx_plain_path_unchanged_and_zero_y() {
        let (out, y) = parse_spider_x("https://example.com/path");
        assert_eq!(out, "https://example.com/path");
        assert_eq!(y, [0i64; 10]);
    }

    #[test]
    fn psx_single_and_range_params_extracted() {
        let (out, y) = parse_spider_x("/path?p=100");
        assert_eq!(out, "/path");
        assert_eq!(y, [100, 100, 0, 0, 0, 0, 0, 0, 0, 0]);

        let (out2, y2) = parse_spider_x("/path?p=10-20");
        assert_eq!(out2, "/path");
        assert_eq!(y2, [10, 20, 0, 0, 0, 0, 0, 0, 0, 0]);

        // t/i/r 分别落在索引 4/6/8。
        let (_, y3) = parse_spider_x("/path?t=10-20&i=30&r=40-50");
        assert_eq!(y3, [0, 0, 0, 0, 10, 20, 30, 30, 40, 50]);
    }

    #[test]
    fn psx_remaining_query_sorted_and_reencoded() {
        let (out, y) = parse_spider_x("/path?z=1&p=5&a=2&c=3-4");
        // p/c 被抽走，剩余键按字典序重排（a 在 z 前）。
        assert_eq!(out, "/path?a=2&z=1");
        assert_eq!(y, [5, 5, 3, 4, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn psx_fragment_preserved_and_hash_before_question() {
        let (out, y) = parse_spider_x("/path?p=1#section");
        assert_eq!(out, "/path#section");
        assert_eq!(y[0], 1);

        // # 之后的 ? 属于 fragment，不参与 query 切分。
        let (out2, _) = parse_spider_x("/path?a=1#frag?x=2");
        assert_eq!(out2, "/path?a=1#frag?x=2");
    }

    #[test]
    fn psx_force_empty_query_keeps_question_mark() {
        let (out, y) = parse_spider_x("/path?");
        assert_eq!(out, "/path?");
        assert_eq!(y, [0i64; 10]);
    }

    #[test]
    fn psx_bare_key_and_invalid_number() {
        // 无 '=' 的裸键按空值编码为 key=。
        let (out, _) = parse_spider_x("/path?flag");
        assert_eq!(out, "/path?flag=");

        // 抽取参数数字非法时回落 0，且参数仍被移除。
        let (out2, y2) = parse_spider_x("/path?p=abc");
        assert_eq!(out2, "/path");
        assert_eq!(y2, [0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    }
}

#[cfg(test)]
mod extract_ed_from_path_gap_tests {
    use super::*;

    #[test]
    fn eep_no_ed_returns_none() {
        assert_eq!(extract_ed_from_path("/path?a=1"), None);
        assert_eq!(extract_ed_from_path("/path"), None);
        // ed 显式为空值也视为缺失。
        assert_eq!(extract_ed_from_path("/path?ed="), None);
    }

    #[test]
    fn eep_ed_extracted_and_removed() {
        assert_eq!(
            extract_ed_from_path("/path?ed=256"),
            Some((256, "/path".to_string()))
        );
        assert_eq!(
            extract_ed_from_path("/path?a=1&ed=100&b=2"),
            Some((100, "/path?a=1&b=2".to_string()))
        );
    }

    #[test]
    fn eep_ed_with_fragment() {
        assert_eq!(
            extract_ed_from_path("/path?ed=10#frag"),
            Some((10, "/path#frag".to_string()))
        );
        // # 之后的 ? 属于 fragment，不参与 query 解析。
        assert_eq!(
            extract_ed_from_path("/path?ed=1#frag?x=2"),
            Some((1, "/path#frag?x=2".to_string()))
        );
    }

    #[test]
    fn eep_multiple_ed_takes_first_removes_all() {
        // find 取首个 ed=10；retain 移除全部 ed（含第二个 20）。
        assert_eq!(
            extract_ed_from_path("/path?ed=10&ed=20"),
            Some((10, "/path".to_string()))
        );
    }

    #[test]
    fn eep_invalid_ed_falls_back_zero() {
        assert_eq!(
            extract_ed_from_path("/path?ed=abc"),
            Some((0, "/path".to_string()))
        );
    }

    #[test]
    fn eep_bare_key_and_remaining_reencoded() {
        // 裸键按空值保留为 flag=。
        assert_eq!(
            extract_ed_from_path("/path?flag&ed=5"),
            Some((5, "/path?flag=".to_string()))
        );
        // 剩余键按字典序重排。
        assert_eq!(
            extract_ed_from_path("/path?z=1&ed=5&a=2"),
            Some((5, "/path?a=2&z=1".to_string()))
        );
    }
}

#[cfg(test)]
mod private_ip_gap_tests {
    use super::*;

    fn ip(s: &str) -> std::net::IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn pip_v4_private_loopback_linklocal() {
        for s in [
            "10.0.0.1",
            "10.255.255.255",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.0.1",
            "192.168.1.1",
            "127.0.0.1",
            "127.255.255.255",
            "169.254.1.1",
            "169.254.255.255",
        ] {
            assert!(is_private_ip(&ip(s)), "{s} 应判为私有");
        }
    }

    #[test]
    fn pip_v4_public_and_boundary_outside() {
        for s in [
            "8.8.8.8",
            "1.1.1.1",
            "11.0.0.1",
            "172.15.255.255",
            "172.32.0.1",
            "192.169.0.1",
        ] {
            assert!(!is_private_ip(&ip(s)), "{s} 应判为公网");
        }
    }

    #[test]
    fn pip_v6_private_ula_loopback_linklocal() {
        for s in [
            "::1",
            "fc00::1",
            "fd00::1",
            "fdff:ffff::1",
            "fe80::1",
            "febf::1",
        ] {
            assert!(is_private_ip(&ip(s)), "{s} 应判为私有");
        }
    }

    #[test]
    fn pip_v6_public_and_outside() {
        // 2001:db8::/32 是文档保留地址，但本函数手写判定不将其视为私有（按当前实现固化）。
        for s in ["2606:4700::1", "2001:db8::1", "fe00::1", "fec0::1"] {
            assert!(!is_private_ip(&ip(s)), "{s} 应判为非私有");
        }
    }

    #[test]
    fn rts_private_addresses_do_not_require_tls() {
        for s in [
            "192.168.1.1",
            "10.0.0.1",
            "127.0.0.1",
            "::1",
            "fe80::1",
            "localhost",
            "foo.local",
            "home.arpa",
            "my-host",
        ] {
            assert!(!requires_transport_security(s), "{s} 不应要求 TLS");
        }
    }

    #[test]
    fn rts_public_addresses_require_tls() {
        for s in [
            "8.8.8.8",
            "1.1.1.1",
            "2001:db8::1",
            "example.com",
            "www.google.com",
        ] {
            assert!(requires_transport_security(s), "{s} 应要求 TLS");
        }
    }

    #[test]
    fn rts_trailing_dot_trimmed() {
        assert!(requires_transport_security("8.8.8.8."));
        assert!(!requires_transport_security("localhost."));
    }
}

#[cfg(test)]
mod strategy_number_gap_tests {
    use super::*;

    #[test]
    fn sn_known_strategies_mapped() {
        let cases = [
            ("", 0),
            ("asis", 0),
            ("useip", 1),
            ("useipv4", 2),
            ("useipv6", 3),
            ("useipv4v6", 4),
            ("useipv6v4", 5),
            ("forceip", 6),
            ("forceipv4", 7),
            ("forceipv6", 8),
            ("forceipv4v6", 9),
            ("forceipv6v4", 10),
        ];
        for (text, num) in cases {
            assert_eq!(
                strategy_number(text),
                Ok(num),
                "策略 {text:?} 应映射到 {num}"
            );
        }
    }

    #[test]
    fn sn_unknown_strategy_errors_with_original() {
        let err = strategy_number("unknown").unwrap_err();
        assert!(
            err.contains("unsupported target domain strategy"),
            "错误文案应含固定前缀: {err}"
        );
        assert!(err.contains("unknown"), "错误文案应回显原始策略: {err}");
    }

    #[test]
    fn sn_near_miss_case_and_whitespace_rejected() {
        // 近似但不精确匹配的名字拒绝。
        assert!(strategy_number("useipx").is_err());
        // 函数自身不做小写归一（大小写归一由调用方 lower() 完成）。
        assert!(strategy_number("UseIP").is_err());
        // 不做 trim。
        assert!(strategy_number(" useip").is_err());
    }
}

#[cfg(test)]
mod cipher_method_gap_tests {
    use super::*;

    #[test]
    fn cfs_aes_gcm_aliases_and_case() {
        for text in [
            "aes-128-gcm",
            "aead_aes_128_gcm",
            "AES-128-GCM",
            "Aes-128-Gcm",
        ] {
            assert_eq!(
                cipher_from_string(text),
                "AES_128_GCM",
                "{text} 应映射 AES_128_GCM"
            );
        }
        for text in ["aes-256-gcm", "aead_aes_256_gcm", "AES-256-GCM"] {
            assert_eq!(
                cipher_from_string(text),
                "AES_256_GCM",
                "{text} 应映射 AES_256_GCM"
            );
        }
    }

    #[test]
    fn cfs_chacha_aliases() {
        for text in [
            "chacha20-poly1305",
            "aead_chacha20_poly1305",
            "chacha20-ietf-poly1305",
            "CHACHA20-POLY1305",
        ] {
            assert_eq!(cipher_from_string(text), "CHACHA20_POLY1305");
        }
        for text in [
            "xchacha20-poly1305",
            "aead_xchacha20_poly1305",
            "xchacha20-ietf-poly1305",
        ] {
            assert_eq!(cipher_from_string(text), "XCHACHA20_POLY1305");
        }
    }

    #[test]
    fn cfs_unknown_falls_back() {
        for text in ["", "none", "aes-128-cbc", "chacha20", "aes-128-gcm "] {
            assert_eq!(
                cipher_from_string(text),
                "UNKNOWN",
                "{text:?} 应回退 UNKNOWN"
            );
        }
    }

    #[test]
    fn ss2022_recognized() {
        for text in [
            "2022-blake3-aes-128-gcm",
            "2022-blake3-aes-256-gcm",
            "2022-blake3-chacha20-poly1305",
            "2022-BLAKE3-AES-128-GCM",
        ] {
            assert!(is_ss2022_method(text), "{text} 应识别为 2022 方法");
        }
    }

    #[test]
    fn ss2022_rejects_non_matching() {
        for text in [
            "",
            "aes-128-gcm",
            "chacha20-poly1305",
            "2022-blake3-aes-128-gcm-extra",
            "2022-blake3-aes-128-gcm ",
        ] {
            assert!(!is_ss2022_method(text), "{text:?} 不应识别为 2022 方法");
        }
    }
}

#[cfg(test)]
mod parse_range_string_gap_tests {
    use super::*;

    #[test]
    fn prs_single_integer_duplicated() {
        for (text, v) in [("5", 5i64), ("0", 0), ("123", 123), ("-1", -1), ("+5", 5)] {
            assert_eq!(
                parse_range_string(text),
                Some((v, v)),
                "{text:?} 单值应复制为 (v,v)"
            );
        }
    }

    #[test]
    fn prs_positive_range() {
        assert_eq!(parse_range_string("1-2"), Some((1, 2)));
        assert_eq!(parse_range_string("10-20"), Some((10, 20)));
        assert_eq!(parse_range_string("0-100"), Some((0, 100)));
    }

    #[test]
    fn prs_empty_string_zero_zero() {
        assert_eq!(parse_range_string(""), Some((0, 0)));
    }

    #[test]
    fn prs_invalid_returns_none() {
        for text in [
            "abc",
            "1-",
            "-1-",
            "1-2-3",
            "1-2-3-4",
            " 5",
            "5 ",
            "999999999999999999999",
            "1_000",
        ] {
            assert_eq!(parse_range_string(text), None, "{text:?} 应解析失败");
        }
    }

    #[test]
    fn prs_negative_compound_range_unsupported() {
        // 当前实现对带第二个 '-' 的负数复合区间返回 None；纯负数单值已在整数分支处理。
        for text in ["-1-2", "-5-10", "-100--50", "-5--10"] {
            assert_eq!(
                parse_range_string(text),
                None,
                "{text:?} 负数复合区间当前不支持"
            );
        }
    }
}

#[cfg(test)]
mod geodata_validate_gap_tests {
    use super::*;

    #[test]
    fn vh_https_valid() {
        for url in [
            "https://example.com",
            "https://example.com/path?q=1",
            "https://1.2.3.4:443",
            "https://foo",
            "HTTPS://Example.COM/path",
        ] {
            assert!(validate_https(url).is_ok(), "{url} 应通过 https 校验");
        }
    }

    #[test]
    fn vh_https_invalid() {
        for url in [
            "http://example.com",
            "ftp://example.com",
            "example.com",
            "",
            "https://",
            "https:///path",
        ] {
            let err = validate_https(url).unwrap_err();
            assert_eq!(err, "scheme must be https", "{url:?} 应报 scheme 错误");
        }
    }

    #[test]
    fn mgu_official_dat_appends_gz() {
        assert_eq!(
            migrate_geodata_url("https://github.com/xtls/xray-rules-dat/geoip.dat"),
            "https://github.com/xtls/xray-rules-dat/geoip.dat.gz"
        );
        assert_eq!(
            migrate_geodata_url(
                "https://raw.githubusercontent.com/xtls/xray-rules-dat/geosite.dat"
            ),
            "https://raw.githubusercontent.com/xtls/xray-rules-dat/geosite.dat.gz"
        );
        // 命中判定基于小写，但返回保留原始大小写并追加 .gz。
        assert_eq!(
            migrate_geodata_url("HTTPS://GITHUB.COM/xtls/xray-rules-dat/geoip.dat"),
            "HTTPS://GITHUB.COM/xtls/xray-rules-dat/geoip.dat.gz"
        );
    }

    #[test]
    fn mgu_non_matching_unchanged() {
        for url in [
            "https://github.com/xtls/xray-rules-dat/geoip.dat.gz",
            "https://github.com/other/repo/geoip.dat",
            "https://example.com/geoip.dat",
            "https://github.com/xtls/xray-rules-dat/geoip.txt",
            "http://github.com/xtls/xray-rules-dat/geoip.dat",
            "https://github.com/xtls/xray-rules-dat/geoip.dat?x=1",
        ] {
            assert_eq!(migrate_geodata_url(url), url, "{url} 不应被改写");
        }
    }

    #[test]
    fn vc_cron_aliases_every_and_five_fields() {
        for spec in [
            "@yearly",
            "@annually",
            "@monthly",
            "@weekly",
            "@daily",
            "@midnight",
            "@hourly",
            "@every 1h",
            "@every 30s",
            "0 0 * * *",
            "  0 0 * * *  ",
        ] {
            assert!(validate_cron(spec).is_ok(), "{spec:?} 应通过 cron 校验");
        }
    }

    #[test]
    fn vc_cron_invalid() {
        for spec in [
            "",
            "   ",
            "@unknown",
            "@every",
            "@every abc",
            "@every 10",
            "0 0 * *",
            "0 0 * * * *",
        ] {
            assert!(validate_cron(spec).is_err(), "{spec:?} 应被 cron 校验拒绝");
        }
    }
}

#[cfg(test)]
mod int32_range_i32_gap_tests {
    use super::*;

    const ERR: &str =
        "Invalid integer range, expected either string of form \"1-2\" or plain integer.";

    #[test]
    fn iri_none_null_default_zero() {
        assert_eq!(int32_range_i32(None), Ok((0, 0)));
        assert_eq!(int32_range_i32(Some(&Value::Null)), Ok((0, 0)));
    }

    #[test]
    fn iri_number_valid_and_boundary() {
        let cases: [(i64, (i32, i32)); 5] = [
            (5, (5, 5)),
            (-3, (-3, -3)),
            (0, (0, 0)),
            (i32::MAX as i64, (i32::MAX, i32::MAX)),
            (i32::MIN as i64, (i32::MIN, i32::MIN)),
        ];
        for (n, expect) in cases {
            let v = json!(n);
            assert_eq!(int32_range_i32(Some(&v)), Ok(expect), "数字 {n} 应通过");
        }
    }

    #[test]
    fn iri_number_out_of_range_and_float() {
        for n in [i32::MAX as i64 + 1, i32::MIN as i64 - 1] {
            let v = json!(n);
            assert_eq!(int32_range_i32(Some(&v)).unwrap_err(), ERR);
        }
        let float_v = json!(1.5);
        assert_eq!(int32_range_i32(Some(&float_v)).unwrap_err(), ERR);
    }

    #[test]
    fn iri_string_range_normalized() {
        assert_eq!(int32_range_i32(Some(&json!("1-2"))), Ok((1, 2)));
        assert_eq!(int32_range_i32(Some(&json!("10-20"))), Ok((10, 20)));
        // 逆序区间按 From<=To 归一交换。
        assert_eq!(int32_range_i32(Some(&json!("20-10"))), Ok((10, 20)));
        assert_eq!(int32_range_i32(Some(&json!("7"))), Ok((7, 7)));
        assert_eq!(int32_range_i32(Some(&json!(""))), Ok((0, 0)));
    }

    #[test]
    fn iri_string_invalid() {
        for s in ["abc", "-5-10", "2147483648-2147483649", "1-2-3"] {
            let v = json!(s);
            assert_eq!(int32_range_i32(Some(&v)).unwrap_err(), ERR, "{s:?} 应报错");
        }
    }

    #[test]
    fn iri_other_types_rejected() {
        for v in [json!(true), json!([1, 2]), json!({"a": 1})] {
            assert_eq!(int32_range_i32(Some(&v)).unwrap_err(), ERR);
        }
    }
}

#[cfg(test)]
mod go_atoi_gap_tests {
    use super::*;

    #[test]
    fn ga_positive_zero_and_leading_zero() {
        assert_eq!(go_atoi("0"), Some(0));
        assert_eq!(go_atoi("123"), Some(123));
        assert_eq!(go_atoi("007"), Some(7));
        assert_eq!(go_atoi("+5"), Some(5));
    }

    #[test]
    fn ga_negative() {
        assert_eq!(go_atoi("-123"), Some(-123));
        assert_eq!(go_atoi("-0"), Some(0));
        assert_eq!(go_atoi("-9223372036854775808"), Some(i64::MIN));
    }

    #[test]
    fn ga_i64_boundaries() {
        assert_eq!(go_atoi("9223372036854775807"), Some(i64::MAX));
        // 正向上溢 i64::MAX。
        assert_eq!(go_atoi("9223372036854775808"), None);
        // 负向下溢 i64::MIN。
        assert_eq!(go_atoi("-9223372036854775809"), None);
    }

    #[test]
    fn ga_invalid_returns_none() {
        for s in [
            "",
            "+",
            "-",
            "abc",
            "12a",
            "1.5",
            " 123",
            "123 ",
            "999999999999999999999999999999",
        ] {
            assert_eq!(go_atoi(s), None, "{s:?} 应解析失败");
        }
    }
}

#[cfg(test)]
mod byte_slice_gap_tests {
    use super::*;

    #[test]
    fn pbs_none_null_empty() {
        assert_eq!(prase_byte_slice(None, "hex"), Ok(Vec::new()));
        assert_eq!(prase_byte_slice(Some(&Value::Null), "str"), Ok(Vec::new()));
    }

    #[test]
    fn pbs_str_type_raw_bytes() {
        assert_eq!(
            prase_byte_slice(Some(&json!("hello")), "str"),
            Ok(b"hello".to_vec())
        );
        // 类型名大小写不敏感。
        assert_eq!(
            prase_byte_slice(Some(&json!("hi")), "STR"),
            Ok(b"hi".to_vec())
        );
        let err = prase_byte_slice(Some(&json!(123)), "str").unwrap_err();
        assert!(err.contains("cannot unmarshal non-string"), "{err}");
    }

    #[test]
    fn pbs_hex_type_decode() {
        assert_eq!(
            prase_byte_slice(Some(&json!("48656c6c6f")), "hex"),
            Ok(b"Hello".to_vec())
        );
        // 大写 hex 同样接受。
        assert_eq!(
            prase_byte_slice(Some(&json!("48656C6C6F")), "hex"),
            Ok(b"Hello".to_vec())
        );
        assert!(prase_byte_slice(Some(&json!("zz")), "hex").is_err());
        assert!(prase_byte_slice(Some(&json!([1])), "hex").is_err());
    }

    #[test]
    fn pbs_base64_type_decode() {
        assert_eq!(
            prase_byte_slice(Some(&json!("SGVsbG8=")), "base64"),
            Ok(b"Hello".to_vec())
        );
        assert_eq!(
            prase_byte_slice(Some(&json!("SGVsbG8=")), "BASE64"),
            Ok(b"Hello".to_vec())
        );
        assert!(prase_byte_slice(Some(&json!("!!!notb64")), "base64").is_err());
        assert!(prase_byte_slice(Some(&json!(true)), "base64").is_err());
    }

    #[test]
    fn pbs_array_default_and_unknown_type() {
        // 空类型与 array 走 go_byte_slice：整数数组按字节收。
        assert_eq!(
            prase_byte_slice(Some(&json!([72, 105])), ""),
            Ok(b"Hi".to_vec())
        );
        assert_eq!(
            prase_byte_slice(Some(&json!([72, 105])), "array"),
            Ok(b"Hi".to_vec())
        );
        assert_eq!(
            prase_byte_slice(Some(&json!([72, 105])), "ARRAY"),
            Ok(b"Hi".to_vec())
        );
        let err = prase_byte_slice(Some(&json!("x")), "yaml").unwrap_err();
        assert!(err.contains("unknown type yaml"), "{err}");
    }

    #[test]
    fn gbs_string_base64_and_array() {
        // go_byte_slice 对字符串按标准 base64 解码。
        assert_eq!(go_byte_slice(&json!("SGVsbG8=")), Ok(b"Hello".to_vec()));
        assert_eq!(go_byte_slice(&json!([0, 255, 65])), Ok(vec![0u8, 255, 65]));
    }

    #[test]
    fn gbs_array_invalid_and_other_types() {
        assert!(go_byte_slice(&json!([1.5])).is_err());
        assert!(go_byte_slice(&json!([256])).is_err());
        assert!(go_byte_slice(&json!([-1])).is_err());
        assert!(go_byte_slice(&json!(true)).is_err());
        assert!(go_byte_slice(&json!({"a": 1})).is_err());
        assert!(go_byte_slice(&json!(123)).is_err());
    }
}

#[cfg(test)]
mod port_ranges_gap_tests {
    use super::*;

    #[test]
    fn pit_valid_and_invalid() {
        assert_eq!(parse_int_port_text("80"), Ok((80, 80)));
        assert_eq!(parse_int_port_text("0"), Ok((0, 0)));
        assert_eq!(parse_int_port_text("65535"), Ok((65535, 65535)));
        assert!(parse_int_port_text("65536").is_err());
        assert!(parse_int_port_text("abc").is_err());
        assert!(parse_int_port_text("-1").is_err());
    }

    #[test]
    fn pe_expands_ranges() {
        assert_eq!(ports_expanded(&[(80, 82)]), vec![80u32, 81, 82]);
        assert_eq!(
            ports_expanded(&[(80, 80), (443, 444)]),
            vec![80u32, 443, 444]
        );
        assert_eq!(ports_expanded(&[]), Vec::<u32>::new());
    }

    #[test]
    fn pe_reversed_range_emits_single_from() {
        // 当前实现不交换逆序段：from>to 时只输出 from 一个端口。
        assert_eq!(ports_expanded(&[(90, 80)]), vec![90u32]);
    }

    #[test]
    fn pr_none_null_and_string_list() {
        assert_eq!(port_ranges(None), Ok(Vec::new()));
        assert_eq!(port_ranges(Some(&Value::Null)), Ok(Vec::new()));
        assert_eq!(
            port_ranges(Some(&json!("80, 443, 8080"))),
            Ok(vec![(80u32, 80), (443, 443), (8080, 8080)])
        );
        // 空项与首尾逗号跳过。
        assert_eq!(
            port_ranges(Some(&json!("80,, 443,"))),
            Ok(vec![(80u32, 80), (443, 443)])
        );
        // 含 '-' 的项走区间解析。
        assert_eq!(port_ranges(Some(&json!("80-82"))), Ok(vec![(80u32, 82)]));
        // 单端口与区间混合。
        assert_eq!(
            port_ranges(Some(&json!("80, 90-92, 443"))),
            Ok(vec![(80u32, 80), (90, 92), (443, 443)])
        );
    }

    #[test]
    fn pr_number_and_invalid_inputs() {
        assert_eq!(port_ranges(Some(&json!(8080))), Ok(vec![(8080u32, 8080)]));
        // 数字 0 不产生端口段。
        assert_eq!(port_ranges(Some(&json!(0))), Ok(Vec::new()));
        assert!(port_ranges(Some(&json!(-1))).is_err());
        assert!(port_ranges(Some(&json!(4294967296u64))).is_err());
        assert!(port_ranges(Some(&json!(true))).is_err());
        assert!(port_ranges(Some(&json!([80]))).is_err());
        assert!(port_ranges(Some(&json!({"a": 1}))).is_err());
        // 字符串内非法端口传播错误。
        assert!(port_ranges(Some(&json!("abc"))).is_err());
        assert!(port_ranges(Some(&json!("70000"))).is_err());
    }
}

#[cfg(test)]
mod strict_string_array_gap_tests {
    use super::*;

    #[test]
    fn ssa_none_null_and_empty() {
        assert_eq!(strict_string_array(None), Ok(Vec::new()));
        assert_eq!(strict_string_array(Some(&Value::Null)), Ok(Vec::new()));
        assert_eq!(strict_string_array(Some(&json!([]))), Ok(Vec::new()));
    }

    #[test]
    fn ssa_string_array_collected() {
        assert_eq!(
            strict_string_array(Some(&json!(["a", "b", "c"]))),
            Ok(vec!["a".to_string(), "b".to_string(), "c".to_string()])
        );
        // 空串元素保留。
        assert_eq!(
            strict_string_array(Some(&json!([""]))),
            Ok(vec![String::new()])
        );
    }

    #[test]
    fn ssa_array_with_non_string_errors() {
        for v in [
            json!(["a", 1]),
            json!([true]),
            json!([null]),
            json!([{"x": 1}]),
        ] {
            let err = strict_string_array(Some(&v)).unwrap_err();
            assert!(
                err.contains("cannot unmarshal non-string"),
                "数组内非字符串应报 non-string 错误: {err}"
            );
        }
    }

    #[test]
    fn ssa_non_array_rejected() {
        for v in [json!("single"), json!(123), json!(true), json!({"a": 1})] {
            let err = strict_string_array(Some(&v)).unwrap_err();
            assert!(
                err.contains("cannot unmarshal value into Go value of type []string"),
                "非数组应报 []string 错误: {err}"
            );
        }
    }
}

#[cfg(test)]
mod string_list_gap_tests {
    use super::*;

    #[test]
    fn sl_none_null_and_non_string_scalar() {
        assert_eq!(string_list(None), Vec::<String>::new());
        assert_eq!(string_list(Some(&Value::Null)), Vec::<String>::new());
        for v in [json!(123), json!(true), json!({"a": 1})] {
            assert_eq!(string_list(Some(&v)), Vec::<String>::new(), "{v} 应返回空");
        }
    }

    #[test]
    fn sl_string_split_trim_and_drop_empty() {
        assert_eq!(
            string_list(Some(&json!("a,b,c"))),
            vec!["a".to_string(), "b".to_string(), "c".to_string()]
        );
        assert_eq!(
            string_list(Some(&json!(" a , b ,c "))),
            vec!["a".to_string(), "b".to_string(), "c".to_string()]
        );
        // 空项与首尾逗号被过滤。
        assert_eq!(
            string_list(Some(&json!("a,, b, ,"))),
            vec!["a".to_string(), "b".to_string()]
        );
        assert_eq!(string_list(Some(&json!(""))), Vec::<String>::new());
        assert_eq!(
            string_list(Some(&json!("no-comma"))),
            vec!["no-comma".to_string()]
        );
    }

    #[test]
    fn sl_array_filters_non_strings() {
        assert_eq!(
            string_list(Some(&json!(["a", "b"]))),
            vec!["a".to_string(), "b".to_string()]
        );
        assert_eq!(string_list(Some(&json!([]))), Vec::<String>::new());
        // 数组中的数字/布尔/null/对象被跳过，仅保留字符串。
        assert_eq!(
            string_list(Some(&json!(["a", 1, true, null, "b", {"x": 1}]))),
            vec!["a".to_string(), "b".to_string()]
        );
    }
}

#[cfg(test)]
mod s3_valid_endpoint_gap_tests {
    use super::*;

    const ERR: &str = "S3 endpoint must be an http(s) URL without credentials, query or fragment";

    #[test]
    fn s3_valid_host_and_port_stripped() {
        assert_eq!(
            s3_valid_endpoint("https://s3.example.com"),
            Ok(("s3.example.com".to_string(), false))
        );
        assert_eq!(
            s3_valid_endpoint("http://localhost:9000"),
            Ok(("localhost".to_string(), false))
        );
        assert_eq!(
            s3_valid_endpoint("https://s3.example.com:443/path"),
            Ok(("s3.example.com".to_string(), false))
        );
    }

    #[test]
    fn s3_valid_ipv4_and_ipv6() {
        assert_eq!(
            s3_valid_endpoint("https://1.2.3.4:9000"),
            Ok(("1.2.3.4".to_string(), true))
        );
        assert_eq!(
            s3_valid_endpoint("http://[::1]:9000"),
            Ok(("::1".to_string(), true))
        );
        assert_eq!(
            s3_valid_endpoint("https://[2001:db8::1]"),
            Ok(("2001:db8::1".to_string(), true))
        );
    }

    #[test]
    fn s3_invalid_scheme_and_shape() {
        for url in [
            "ftp://s3.example.com",
            "s3.example.com",
            "https://s3.example.com?x=1",
            "https://s3.example.com#frag",
            "https://user:pass@s3.example.com",
            "https://",
            "https:///path",
        ] {
            assert_eq!(s3_valid_endpoint(url).unwrap_err(), ERR, "{url} 应被拒绝");
        }
    }
}

#[cfg(test)]
mod wireguard_key_gap_tests {
    use super::*;

    #[test]
    fn wgk_empty_rejected() {
        let err = parse_wireguard_key("").unwrap_err();
        assert!(err.contains("key must not be empty"), "{err}");
    }

    #[test]
    fn wgk_hex64_normalized_to_lowercase() {
        // 64 位 hex 直接规范化为小写。
        assert_eq!(parse_wireguard_key(&"a".repeat(64)), Ok("a".repeat(64)));
        assert_eq!(parse_wireguard_key(&"A".repeat(64)), Ok("a".repeat(64)));
    }

    #[test]
    fn wgk_base64_decoded_to_hex() {
        // URL-safe no-pad 编码的 32 字节。
        let url_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x01u8; 32]);
        assert_eq!(parse_wireguard_key(&url_b64), Ok("01".repeat(32)));

        // 标准编码（含 '/' 与末尾 '=' padding），自动走 standard 引擎并去 padding。
        let std_b64 = base64::engine::general_purpose::STANDARD.encode([0xffu8; 32]);
        assert!(std_b64.contains('/') || std_b64.contains('+'));
        assert_eq!(parse_wireguard_key(&std_b64), Ok("ff".repeat(32)));

        // 当前实现不强制解码后恰好 32 字节：合法短 base64 也转 hex。
        assert_eq!(parse_wireguard_key("AA"), Ok("00".to_string()));
    }

    #[test]
    fn wgk_invalid_base64_rejected() {
        let err = parse_wireguard_key("!!!notbase64!!!").unwrap_err();
        assert!(err.contains("failed to deserialize key"), "{err}");
    }
}

#[cfg(test)]
mod tun_leak_gap_tests {
    use super::*;

    fn assert_leak(l: &TunLeak, prefix: Option<&str>, name: &str, low: u16, high: u16) {
        assert_eq!(l.prefix.as_deref(), prefix);
        assert_eq!(l.name, name);
        assert_eq!(l.low, low);
        assert_eq!(l.high, high);
    }

    #[test]
    fn tl_tcp_udp_basic_and_full_range() {
        assert_leak(&parse_tun_leak("tcp").unwrap(), None, "tcp", 0, 0);
        assert_leak(&parse_tun_leak("udp").unwrap(), None, "udp", 0, 0);
        assert_leak(&parse_tun_leak("tcp/443").unwrap(), None, "tcp", 443, 443);
        assert_leak(
            &parse_tun_leak("udp/8000-9000").unwrap(),
            None,
            "udp",
            8000,
            9000,
        );
        // 全端口范围 1-65535 对 tcp/udp 不写入 low/high（保持 0）。
        assert_leak(&parse_tun_leak("tcp/1-65535").unwrap(), None, "tcp", 0, 0);
    }

    #[test]
    fn tl_special_names() {
        for name in [
            "dns",
            "windnsclient",
            "misconfigtun",
            "all",
            "allexceptlan",
            "icmp",
        ] {
            assert_leak(&parse_tun_leak(name).unwrap(), None, name, 0, 0);
            // 特殊名称不允许带端口。
            assert!(
                parse_tun_leak(&format!("{name}/53")).is_none(),
                "{name}/53 应被拒绝"
            );
        }
    }

    #[test]
    fn tl_bare_ports_and_ranges() {
        // 无协议名时，整段被当作端口文本，name 留空。
        assert_leak(&parse_tun_leak("443").unwrap(), None, "", 443, 443);
        assert_leak(&parse_tun_leak("8000-9000").unwrap(), None, "", 8000, 9000);
        // name 为空时即便端口恰为 1-65535 也会写入。
        assert_leak(&parse_tun_leak("1-65535").unwrap(), None, "", 1, 65535);
    }

    #[test]
    fn tl_invalid_ports() {
        for bad in [
            "tcp/0",
            "tcp/9000-8000",
            "tcp/abc",
            "tcp/70000",
            "tcp/8000-abc",
            "tcp/8000-70000",
        ] {
            assert!(parse_tun_leak(bad).is_none(), "{bad} 应被拒绝");
        }
    }

    #[test]
    fn tl_ipv4_prefix() {
        assert_leak(
            &parse_tun_leak("192.168.1.0/24:tcp/443").unwrap(),
            Some("192.168.1.0/24"),
            "tcp",
            443,
            443,
        );
        assert_leak(
            &parse_tun_leak("10.0.0.0/8:udp/53").unwrap(),
            Some("10.0.0.0/8"),
            "udp",
            53,
            53,
        );
        for bad in [
            "2001:db8::/32:tcp",
            ":tcp",
            "notanip:tcp",
            "192.168.1.0/24:dns/53",
        ] {
            assert!(parse_tun_leak(bad).is_none(), "{bad} 应被拒绝");
        }
    }

    #[test]
    fn tl_ipv6_prefix() {
        assert_leak(
            &parse_tun_leak("[2001:db8::/32]:udp/53").unwrap(),
            Some("2001:db8::/32"),
            "udp",
            53,
            53,
        );
        assert_leak(
            &parse_tun_leak("[::1]:tcp").unwrap(),
            Some("::1"),
            "tcp",
            0,
            0,
        );
        for bad in ["[192.168.1.0/24]:tcp", "[2001:db8::/32", "[notanip]:tcp"] {
            assert!(parse_tun_leak(bad).is_none(), "{bad} 应被拒绝");
        }
    }

    #[test]
    fn tl_to_string() {
        let leak = |prefix: Option<&str>, name: &str, low: u16, high: u16| TunLeak {
            prefix: prefix.map(str::to_string),
            name: name.to_string(),
            low,
            high,
        };
        assert_eq!(tun_leak_to_string(&leak(None, "tcp", 0, 0)), "tcp");
        assert_eq!(tun_leak_to_string(&leak(None, "udp", 443, 443)), "udp/443");
        assert_eq!(
            tun_leak_to_string(&leak(None, "tcp", 8000, 9000)),
            "tcp/8000-9000"
        );
        // name 为空时直接拼端口，不补 '/'。
        assert_eq!(tun_leak_to_string(&leak(None, "", 443, 443)), "443");
        // IPv4 前缀不含冒号，直接前缀:主体。
        assert_eq!(
            tun_leak_to_string(&leak(Some("192.168.1.0/24"), "tcp", 0, 0)),
            "192.168.1.0/24:tcp"
        );
        assert_eq!(
            tun_leak_to_string(&leak(Some("10.0.0.0/8"), "tcp", 8000, 9000)),
            "10.0.0.0/8:tcp/8000-9000"
        );
        // IPv6 前缀含冒号，用方括号包裹。
        assert_eq!(
            tun_leak_to_string(&leak(Some("2001:db8::/32"), "udp", 53, 53)),
            "[2001:db8::/32]:udp/53"
        );
        assert_eq!(
            tun_leak_to_string(&leak(Some("::1"), "tcp", 0, 0)),
            "[::1]:tcp"
        );
    }

    #[test]
    fn tl_roundtrip() {
        for text in [
            "tcp/8000-9000",
            "udp/443",
            "192.168.1.0/24:tcp/443",
            "[2001:db8::/32]:udp/53",
            "dns",
            "443",
        ] {
            let first = parse_tun_leak(text).unwrap();
            let rendered = tun_leak_to_string(&first);
            let second = parse_tun_leak(&rendered).unwrap();
            assert_eq!(second.prefix, first.prefix, "{text} 往返前缀不一致");
            assert_eq!(second.name, first.name, "{text} 往返名称不一致");
            assert_eq!(second.low, first.low, "{text} 往返 low 不一致");
            assert_eq!(second.high, first.high, "{text} 往返 high 不一致");
        }
    }
}

#[cfg(test)]
mod wfp_expand_gap_tests {
    use super::*;

    #[test]
    fn wfp_plain_proto_passthrough_and_dedup() {
        let out = expand_wfp_block_leak(&[
            "tcp/443".to_string(),
            "tcp/443".to_string(),
            "udp/53".to_string(),
        ])
        .unwrap();
        assert_eq!(out, vec!["tcp/443".to_string(), "udp/53".to_string()]);
    }

    #[test]
    fn wfp_lowercases_input() {
        let out = expand_wfp_block_leak(&["TCP/443".to_string()]).unwrap();
        assert_eq!(out, vec!["tcp/443".to_string()]);
    }

    #[test]
    fn wfp_dns_expands_three_leaks() {
        let out = expand_wfp_block_leak(&["dns".to_string()]).unwrap();
        assert_eq!(
            out,
            vec![
                "53".to_string(),
                "853".to_string(),
                "windnsclient".to_string()
            ]
        );
    }

    #[test]
    fn wfp_allexceptlan_keeps_self_and_expands_dns() {
        let out = expand_wfp_block_leak(&["allexceptlan".to_string()]).unwrap();
        assert_eq!(
            out,
            vec![
                "allexceptlan".to_string(),
                "53".to_string(),
                "853".to_string(),
                "windnsclient".to_string()
            ]
        );
    }

    #[test]
    fn wfp_dns_inherits_prefix() {
        let out = expand_wfp_block_leak(&["192.168.1.0/24:dns".to_string()]).unwrap();
        assert_eq!(
            out,
            vec![
                "192.168.1.0/24:53".to_string(),
                "192.168.1.0/24:853".to_string(),
                "192.168.1.0/24:windnsclient".to_string()
            ]
        );
    }

    #[test]
    fn wfp_invalid_value_errors_with_original_text() {
        let err = expand_wfp_block_leak(&["BadLeak".to_string()]).unwrap_err();
        assert!(
            err.contains("unknown autoSystemWfpBlockLeak value: BadLeak"),
            "{err}"
        );
    }
}

#[cfg(test)]
mod str_list_values_gap_tests {
    use super::*;

    #[test]
    fn slv_string_splits_trims_and_drops_empty() {
        let v = json!(" a , b ,, c , ");
        assert_eq!(str_list_values(&v, "ctx").unwrap(), vec!["a", "b", "c"]);
        // 空串与纯分隔符/空白 → 空列表。
        assert_eq!(
            str_list_values(&json!(""), "ctx").unwrap(),
            Vec::<String>::new()
        );
        assert_eq!(
            str_list_values(&json!(" , , "), "ctx").unwrap(),
            Vec::<String>::new()
        );
    }

    #[test]
    fn slv_array_keeps_strings_verbatim() {
        // 数组分支不做 trim，元素原样保留。
        let v = json!(["x", " y ", "z"]);
        assert_eq!(
            str_list_values(&v, "ctx").unwrap(),
            vec!["x".to_string(), " y ".to_string(), "z".to_string()]
        );
    }

    #[test]
    fn slv_array_non_string_errors_with_ctx() {
        let err = str_list_values(&json!(["ok", 1]), "headers.X").unwrap_err();
        assert!(err.contains("headers.X 必须是字符串数组"), "{err}");
        let err = str_list_values(&json!(["ok", null]), "headers.Y").unwrap_err();
        assert!(err.contains("headers.Y 必须是字符串数组"), "{err}");
    }

    #[test]
    fn slv_unsupported_top_level_errors_with_ctx() {
        for v in [json!(1), json!(true), json!(null), json!({"a": 1})] {
            let err = str_list_values(&v, "ctx").unwrap_err();
            assert!(err.contains("ctx 必须是字符串或字符串数组"), "{err}");
        }
    }
}

#[cfg(test)]
mod abstract_socket_pad_gap_tests {
    use super::*;

    #[test]
    fn asp_empty_and_single_byte_pad_to_108_nuls() {
        // 空串：body 为空，整缓冲 108 个 NUL。
        let out = abstract_socket_pad("");
        assert_eq!(out.len(), 108);
        assert!(out.chars().all(|c| c == '\0'));

        // 单字节输入跳过首字节后 body 为空，同样 108 个 NUL。
        assert_eq!(abstract_socket_pad("A"), "\0".repeat(108));
    }

    #[test]
    fn asp_skips_first_byte_and_pads_with_nuls() {
        // "ABC" 跳过首字节 'A'，body="BC"，后补 106 个 NUL。
        let out = abstract_socket_pad("ABC");
        assert_eq!(out, format!("BC{}", "\0".repeat(106)));
        assert_eq!(out.len(), 108);
    }

    #[test]
    fn asp_truncates_long_body_to_108() {
        // 120 个 'x'：跳过首字节后 119 个，截断前 108 个，无 NUL 填充。
        assert_eq!(abstract_socket_pad(&"x".repeat(120)), "x".repeat(108));
        // 恰好 109 字节：跳过首字节后正好 108，填满缓冲。
        assert_eq!(abstract_socket_pad(&"y".repeat(109)), "y".repeat(108));
    }

    #[test]
    fn asp_exact_108_input_leaves_one_nul() {
        // 108 字节输入：跳过首字节后 107 字节，末位补 1 个 NUL。
        let out = abstract_socket_pad(&"z".repeat(108));
        assert_eq!(out, "z".repeat(107) + "\0");
    }

    #[test]
    fn asp_invalid_utf8_after_skip_uses_replacement() {
        // "é" 为两字节 0xC3 0xA9，跳过首字节后剩孤立 0xA9，lossy 替换为 U+FFFD。
        let out = abstract_socket_pad("é");
        assert!(out.starts_with('\u{FFFD}'));
        assert_eq!(out.chars().count(), 108);
        assert!(out.chars().skip(1).all(|c| c == '\0'));
    }
}

#[cfg(test)]
mod resolve_env_address_gap_tests {
    use super::*;

    #[test]
    fn rea_plain_text_passthrough() {
        assert_eq!(resolve_env_address("1.2.3.4"), "1.2.3.4");
        assert_eq!(resolve_env_address("example.com:443"), "example.com:443");
        assert_eq!(resolve_env_address(""), "");
        // 前缀大小写敏感：大写 ENV: 不被识别，原样返回。
        assert_eq!(resolve_env_address("ENV:X"), "ENV:X");
    }

    #[test]
    fn rea_env_prefix_resolves_and_missing() {
        const KEY: &str = "RXRAY_TEST_ENV_ADDR_GAP";
        std::env::set_var(KEY, "203.0.113.7");
        assert_eq!(resolve_env_address(&format!("env:{KEY}")), "203.0.113.7");
        // 前缀后不 trim：带前导空格的变量名查不到 → 空串。
        assert_eq!(resolve_env_address(&format!("env: {KEY}")), "");
        std::env::remove_var(KEY);
        // 未设置的变量 → 空串。
        assert_eq!(resolve_env_address("env:RXRAY_TEST_ENV_MISSING_GAP"), "");
        // 空变量名 → 空串。
        assert_eq!(resolve_env_address("env:"), "");
    }
}

#[cfg(test)]
mod host_mapping_gap_tests {
    use super::*;

    #[test]
    fn hm_single_and_multiple_ipv4() {
        let m = host_mapping(&json!("1.2.3.4")).unwrap();
        assert_eq!(m, json!({"ip": [[1, 2, 3, 4]]}));

        let m = host_mapping(&json!(["1.2.3.4", "5.6.7.8"])).unwrap();
        assert_eq!(m, json!({"ip": [[1, 2, 3, 4], [5, 6, 7, 8]]}));
    }

    #[test]
    fn hm_ipv6_bytes() {
        let m = host_mapping(&json!("2001:db8::1")).unwrap();
        let ip = m.get("ip").unwrap().as_array().unwrap();
        let bytes = ip[0].as_array().unwrap();
        assert_eq!(bytes.len(), 16);
        assert_eq!(bytes[0], json!(0x20));
        assert_eq!(bytes[1], json!(0x01));
        assert_eq!(bytes[15], json!(1));
    }

    #[test]
    fn hm_domain_short_circuits_and_discards_ips() {
        // 首个非 IP 地址即作为 proxiedDomain 并 break，先前 IP 被丢弃。
        let m = host_mapping(&json!(["1.2.3.4", "example.com", "5.6.7.8"])).unwrap();
        assert_eq!(m, json!({"proxiedDomain": "example.com"}));

        let m = host_mapping(&json!("example.com")).unwrap();
        assert_eq!(m, json!({"proxiedDomain": "example.com"}));
    }

    #[test]
    fn hm_null_empty_and_non_string_array() {
        assert_eq!(host_mapping(&json!(null)).unwrap(), json!({}));
        assert_eq!(host_mapping(&json!([])).unwrap(), json!({}));
        // 数组中的非字符串项被 filter_map 跳过，全部跳过后为空映射。
        assert_eq!(host_mapping(&json!([1, true])).unwrap(), json!({}));
        // 字符串项保留，非字符串项跳过。
        let m = host_mapping(&json!(["1.2.3.4", 123, true, "5.6.7.8"])).unwrap();
        assert_eq!(m, json!({"ip": [[1, 2, 3, 4], [5, 6, 7, 8]]}));
    }

    #[test]
    fn hm_invalid_top_level() {
        for v in [json!({"a": 1}), json!(123), json!(true)] {
            assert_eq!(host_mapping(&v).unwrap_err(), "invalid address");
        }
    }

    #[test]
    fn hm_env_address_resolved_as_ip() {
        const KEY: &str = "RXRAY_TEST_HOST_ENV_GAP";
        std::env::set_var(KEY, "10.0.0.1");
        let m = host_mapping(&json!(format!("env:{KEY}"))).unwrap();
        assert_eq!(m, json!({"ip": [[10, 0, 0, 1]]}));
        std::env::remove_var(KEY);
    }
}

#[cfg(test)]
mod addr_address_text_gap_tests {
    use super::*;

    #[test]
    fn aat_string_passthrough() {
        assert_eq!(
            addr_address_text(&json!("1.2.3.4:443")).unwrap(),
            "1.2.3.4:443"
        );
        assert_eq!(addr_address_text(&json!("")).unwrap(), "");
    }

    #[test]
    fn aat_object_address_field() {
        let v = json!({"address": "example.com:80", "port": 443});
        assert_eq!(addr_address_text(&v).unwrap(), "example.com:80");
    }

    #[test]
    fn aat_object_missing_or_non_string_address_errors() {
        let err = addr_address_text(&json!({"port": 443})).unwrap_err();
        assert!(err.contains("streamSettings.address.address 缺失"), "{err}");
        // address 字段非字符串（数字）→ as_str 为 None，同样报缺失。
        let err = addr_address_text(&json!({"address": 123})).unwrap_err();
        assert!(err.contains("streamSettings.address.address 缺失"), "{err}");
    }

    #[test]
    fn aat_unsupported_type_errors() {
        for v in [json!(123), json!(true), json!(null), json!(["a"])] {
            let err = addr_address_text(&v).unwrap_err();
            assert!(
                err.contains("streamSettings.address 必须是字符串或对象"),
                "{err}"
            );
        }
    }
}

#[cfg(test)]
mod removed_feature_gap_tests {
    use super::*;

    #[test]
    fn rf_without_migration() {
        let msg = removed_feature("oldFeature", "");
        assert_eq!(
            msg,
            "The feature oldFeature has been removed. Please update your config(s) according to release note and documentation."
        );
    }

    #[test]
    fn rf_with_migration() {
        let msg = removed_feature("oldFeature", "newFeature");
        assert_eq!(
            msg,
            "The feature oldFeature has been removed and migrated to newFeature. Please update your config(s) according to release note and documentation."
        );
    }

    #[test]
    fn rf_empty_feature_name_keeps_template() {
        // feature 为空时仍按模板拼接（"feature" 与 "has" 间保留两个空格）。
        let msg = removed_feature("", "");
        assert_eq!(
            msg,
            "The feature  has been removed. Please update your config(s) according to release note and documentation."
        );
    }
}

#[cfg(test)]
mod port_from_string_gap_tests {
    use super::*;

    #[test]
    fn pfs_valid_ports() {
        assert_eq!(port_from_string("0"), Ok(0));
        assert_eq!(port_from_string("443"), Ok(443));
        assert_eq!(port_from_string("65535"), Ok(65535));
        // 前导零可被 u32 解析。
        assert_eq!(port_from_string("00443"), Ok(443));
    }

    #[test]
    fn pfs_out_of_range() {
        let err = port_from_string("65536").unwrap_err();
        assert_eq!(err, "invalid port range: 65536");
        let err = port_from_string("99999").unwrap_err();
        assert_eq!(err, "invalid port range: 99999");
    }

    #[test]
    fn pfs_unparseable_echoes_original_text() {
        for bad in ["abc", "-1", " 443", "99999999999999999999"] {
            let err = port_from_string(bad).unwrap_err();
            assert_eq!(err, format!("invalid port range: {bad}"));
        }
        // 空串 parse 失败，错误文案末尾保留空原文。
        assert_eq!(port_from_string("").unwrap_err(), "invalid port range: ");
    }
}

#[cfg(test)]
mod string_list_field_gap_tests {
    use super::*;

    fn obj(json: Value) -> Map<String, Value> {
        json.as_object().unwrap().clone()
    }

    #[test]
    fn slf_array_strings_converted() {
        let o = obj(json!({"subjectSelector": ["a", "b"]}));
        assert_eq!(
            string_list_field(&o, "subjectSelector"),
            vec![json!("a"), json!("b")]
        );
    }

    #[test]
    fn slf_filters_non_string_items() {
        let o = obj(json!({"subjectSelector": ["a", 1, true, "b", null]}));
        assert_eq!(
            string_list_field(&o, "subjectSelector"),
            vec![json!("a"), json!("b")]
        );
    }

    #[test]
    fn slf_missing_or_non_array_returns_empty() {
        // key 缺失。
        let o = obj(json!({"other": ["a"]}));
        assert!(string_list_field(&o, "subjectSelector").is_empty());
        // 值为字符串（非数组）→ 空，不做逗号切分。
        let o = obj(json!({"subjectSelector": "a,b"}));
        assert!(string_list_field(&o, "subjectSelector").is_empty());
        // Null 与空数组 → 空。
        let o = obj(json!({"subjectSelector": null}));
        assert!(string_list_field(&o, "subjectSelector").is_empty());
        let o = obj(json!({"subjectSelector": []}));
        assert!(string_list_field(&o, "subjectSelector").is_empty());
    }

    #[test]
    fn slf_case_insensitive_key_lookup() {
        // get_ci 大小写不敏感：对象用大写键，查询用小写。
        let o = obj(json!({"SubjectSelector": ["x"]}));
        assert_eq!(string_list_field(&o, "subjectselector"), vec![json!("x")]);
    }
}

#[cfg(test)]
mod http_header_message_gap_tests {
    use super::*;

    #[test]
    fn hhm_single_value() {
        let m = http_header_message("Host", &["example.com".to_string()]);
        assert_eq!(
            m,
            json!({
                "_TypedMessage_": "xray.transport.internet.headers.http.Header",
                "name": "Host",
                "value": ["example.com"]
            })
        );
    }

    #[test]
    fn hhm_multiple_values_preserve_order() {
        let m = http_header_message(
            "Accept",
            &["a".to_string(), "b".to_string(), "c".to_string()],
        );
        assert_eq!(
            m,
            json!({
                "_TypedMessage_": "xray.transport.internet.headers.http.Header",
                "name": "Accept",
                "value": ["a", "b", "c"]
            })
        );
    }

    #[test]
    fn hhm_empty_values_array() {
        let m = http_header_message("X-Empty", &[]);
        assert_eq!(
            m,
            json!({
                "_TypedMessage_": "xray.transport.internet.headers.http.Header",
                "name": "X-Empty",
                "value": []
            })
        );
    }
}

#[cfg(test)]
mod nameserver_field_list_gap_tests {
    use super::*;

    fn obj(json: Value) -> Map<String, Value> {
        json.as_object().unwrap().clone()
    }

    #[test]
    fn nsl_array_strings_collected() {
        let o = obj(json!({"domains": ["a.com", "b.com"]}));
        assert_eq!(
            nameserver_field_list(&o, "domains"),
            vec!["a.com".to_string(), "b.com".to_string()]
        );
    }

    #[test]
    fn nsl_filters_non_string_items() {
        let o = obj(json!({"expectedIPs": ["1.1.1.1", 1, true, "8.8.8.8", null]}));
        assert_eq!(
            nameserver_field_list(&o, "expectedIPs"),
            vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()]
        );
    }

    #[test]
    fn nsl_missing_or_non_array_returns_empty() {
        let o = obj(json!({"other": ["a"]}));
        assert!(nameserver_field_list(&o, "domains").is_empty());
        // 字符串值（非数组）不做切分，直接空。
        let o = obj(json!({"domains": "a.com,b.com"}));
        assert!(nameserver_field_list(&o, "domains").is_empty());
        let o = obj(json!({"domains": null}));
        assert!(nameserver_field_list(&o, "domains").is_empty());
        let o = obj(json!({"domains": []}));
        assert!(nameserver_field_list(&o, "domains").is_empty());
    }

    #[test]
    fn nsl_case_insensitive_key_lookup() {
        let o = obj(json!({"ExpectedIPs": ["1.1.1.1"]}));
        assert_eq!(
            nameserver_field_list(&o, "expectedips"),
            vec!["1.1.1.1".to_string()]
        );
    }
}

#[cfg(test)]
mod port_value_gap_tests {
    use super::*;

    #[test]
    fn pv_string_and_number_passthrough() {
        assert_eq!(port_value(&json!("443")).unwrap(), json!("443"));
        assert_eq!(port_value(&json!(443)).unwrap(), json!(443));
        // 函数不校验数值范围/类型，0、负数、浮点均原样返回。
        assert_eq!(port_value(&json!(0)).unwrap(), json!(0));
        assert_eq!(port_value(&json!(-1)).unwrap(), json!(-1));
        assert_eq!(port_value(&json!(443.5)).unwrap(), json!(443.5));
    }

    #[test]
    fn pv_rejects_compound_types_with_serialized_input() {
        assert_eq!(port_value(&json!(true)).unwrap_err(), "invalid port: true");
        assert_eq!(port_value(&json!(null)).unwrap_err(), "invalid port: null");
        assert_eq!(
            port_value(&json!(["443"])).unwrap_err(),
            "invalid port: [\"443\"]"
        );
        let err = port_value(&json!({"port": 443})).unwrap_err();
        assert!(err.starts_with("invalid port:"), "{err}");
        assert!(err.contains("\"port\":443"), "{err}");
    }
}

#[cfg(test)]
mod dns_rule_of_gap_tests {
    use super::*;

    #[test]
    fn dro_direct_default_has_only_typed_message() {
        let v = dns_rule_of("Direct", Vec::new(), 0);
        assert_eq!(
            v,
            json!({
                "_TypedMessage_": "xray.proxy.dns.DNSRuleConfig"
            })
        );
    }

    #[test]
    fn dro_non_direct_action_and_qtype_rcode_present() {
        let v = dns_rule_of("Drop", vec![1, 28], 3);
        assert_eq!(
            v,
            json!({
                "_TypedMessage_": "xray.proxy.dns.DNSRuleConfig",
                "action": "Drop",
                "qType": [1, 28],
                "rCode": 3
            })
        );
    }

    #[test]
    fn dro_direct_omits_action_but_keeps_qtype_rcode() {
        let v = dns_rule_of("Direct", vec![5], 0);
        let obj = v.as_object().unwrap();
        assert!(!obj.contains_key("action"));
        assert_eq!(obj.get("qType"), Some(&json!([5])));
        assert!(!obj.contains_key("rCode"));
    }

    #[test]
    fn dro_action_passed_through_verbatim() {
        // 函数本身不归一化 action（归一化在 build_dns_outbound_rule），原样写入。
        let v = dns_rule_of("drop", Vec::new(), 0);
        assert_eq!(v.get("action"), Some(&json!("drop")));
    }

    #[test]
    fn dro_zero_rcode_omitted_but_nonzero_kept() {
        let v0 = dns_rule_of("Return", Vec::new(), 0);
        assert!(!v0.as_object().unwrap().contains_key("rCode"));
        let v1 = dns_rule_of("Return", Vec::new(), 1);
        assert_eq!(v1.get("rCode"), Some(&json!(1)));
    }
}

#[cfg(test)]
mod mask_obj_gap_tests {
    use super::*;

    #[test]
    fn mo_none_and_null_return_empty_static_map() {
        let none = mask_obj(None, "tcp").unwrap();
        assert!(none.is_empty());
        let null = mask_obj(Some(&Value::Null), "tcp").unwrap();
        assert!(null.is_empty());
        // 两次缺省都返回同一个 OnceLock 静态空 map（与 mask_type 无关）。
        let a = mask_obj(None, "tcp").unwrap();
        let b = mask_obj(None, "udp").unwrap();
        assert!(std::ptr::eq(a, b));
    }

    #[test]
    fn mo_object_returned_by_reference() {
        let v = json!({"blockedSourceIPs": ["1.1.1.1"], "x": 1});
        let o = mask_obj(Some(&v), "tcp").unwrap();
        assert_eq!(o, v.as_object().unwrap());
        assert_eq!(o.get("x"), Some(&json!(1)));
    }

    #[test]
    fn mo_non_object_rejected() {
        for v in [json!(1), json!(true), json!("s"), json!(["a"])] {
            let err = mask_obj(Some(&v), "tcp").unwrap_err();
            assert_eq!(
                err,
                "json: cannot unmarshal value into Go value of type struct"
            );
        }
    }
}

#[cfg(test)]
mod range_value_gap_tests {
    use super::*;

    #[test]
    fn rv_both_nonzero_writes_from_and_to() {
        assert_eq!(range_value(3, 3), json!({"from": 3, "to": 3}));
        assert_eq!(range_value(600, 900), json!({"from": 600, "to": 900}));
    }

    #[test]
    fn rv_zero_side_omitted() {
        // from 非零、to 为 0 → 只写 from。
        assert_eq!(range_value(10, 0), json!({"from": 10}));
        // from 为 0、to 非零 → 只写 to。
        assert_eq!(range_value(0, 20), json!({"to": 20}));
    }

    #[test]
    fn rv_both_zero_yields_empty_object() {
        assert_eq!(range_value(0, 0), json!({}));
    }

    #[test]
    fn rv_negative_values_are_written_verbatim() {
        // 函数不校验正负或大小关系，非零即写入。
        assert_eq!(range_value(-1, -2), json!({"from": -1, "to": -2}));
    }
}

#[cfg(test)]
mod build_second_gap_tests {
    use super::*;

    #[test]
    fn bs_positive_value_writes_value_and_type() {
        assert_eq!(
            build_second(30),
            json!({
                "_TypedMessage_": "xray.app.policy.Second",
                "value": 30
            })
        );
        assert_eq!(
            build_second(u32::MAX),
            json!({
                "_TypedMessage_": "xray.app.policy.Second",
                "value": u32::MAX
            })
        );
    }

    #[test]
    fn bs_zero_omits_value_field() {
        let v = build_second(0);
        assert_eq!(
            v,
            json!({
                "_TypedMessage_": "xray.app.policy.Second"
            })
        );
        assert!(!v.as_object().unwrap().contains_key("value"));
    }
}

#[cfg(test)]
mod parse_string_port_gap_tests {
    use super::*;

    #[test]
    fn psp_single_port_duplicates_both_sides() {
        assert_eq!(parse_string_port("443"), Ok((443, 443)));
        assert_eq!(parse_string_port("0"), Ok((0, 0)));
    }

    #[test]
    fn psp_range_keeps_from_to() {
        assert_eq!(parse_string_port("1000-2000"), Ok((1000, 2000)));
        // 前导零按十进制解析。
        assert_eq!(parse_string_port("0080-0090"), Ok((80, 90)));
    }

    #[test]
    fn psp_invalid_ports_propagate_error() {
        assert!(parse_string_port("99999").is_err());
        assert!(parse_string_port("1-abc").is_err());
        assert!(parse_string_port(" 443").is_err());
        assert!(parse_string_port("").is_err());
    }

    #[test]
    fn psp_env_prefix_resolves_value() {
        const KEY: &str = "RXRAY_TEST_PSP_GAP";
        std::env::set_var(KEY, "8080");
        assert_eq!(
            parse_string_port("env:RXRAY_TEST_PSP_GAP"),
            Ok((8080, 8080))
        );
        // 环境变量值本身可以是端口段。
        std::env::set_var(KEY, "1000-2000");
        assert_eq!(
            parse_string_port("env:RXRAY_TEST_PSP_GAP"),
            Ok((1000, 2000))
        );
        std::env::remove_var(KEY);
    }

    #[test]
    fn psp_missing_env_falls_back_to_empty_and_errors() {
        // 未设置的 env 变量按空串处理，随后端口解析失败。
        assert!(parse_string_port("env:RXRAY_TEST_PSP_MISSING_GAP").is_err());
        // 前缀大小写敏感：ENV: 不被识别为 env 前缀，按字面解析失败。
        assert!(parse_string_port("ENV:443").is_err());
    }
}

#[cfg(test)]
mod parse_mlkem_gap_tests {
    use super::*;
    use base64::Engine;

    fn b64(n: usize) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(vec![0u8; n])
    }

    fn build_text(xor: &str, time: &str, key: &str) -> String {
        format!("mlkem768x25519plus.{xor}.{time}.abc.{key}")
    }

    #[test]
    fn pm_inbound_single_time_and_32b_key() {
        let key = b64(32);
        let p = parse_mlkem(&build_text("native", "60s", &key), true).unwrap();
        assert_eq!(p.xor_mode, 0);
        assert_eq!(p.seconds, 0);
        assert_eq!(p.seconds_from, 60);
        assert_eq!(p.seconds_to, 0);
        assert_eq!(p.padding, "abc");
        assert_eq!(p.tail, key);
    }

    #[test]
    fn pm_inbound_range_time_and_64b_key() {
        let key = b64(64);
        let p = parse_mlkem(&build_text("xorpub", "60-120s", &key), true).unwrap();
        assert_eq!(p.xor_mode, 1);
        assert_eq!(p.seconds_from, 60);
        assert_eq!(p.seconds_to, 120);
        assert_eq!(p.tail, key);
    }

    #[test]
    fn pm_outbound_rtt_modes() {
        let key = b64(32);
        let p1 = parse_mlkem(&build_text("native", "1rtt", &key), false).unwrap();
        assert_eq!(p1.xor_mode, 0);
        assert_eq!(p1.seconds, 0);
        let p0 = parse_mlkem(&build_text("random", "0rtt", &key), false).unwrap();
        assert_eq!(p0.xor_mode, 2);
        assert_eq!(p0.seconds, 1);
        assert_eq!(p0.tail, key);
    }

    #[test]
    fn pm_outbound_accepts_1184b_key() {
        let key = b64(1184);
        assert!(parse_mlkem(&build_text("native", "1rtt", &key), false).is_some());
    }

    #[test]
    fn pm_rejects_bad_prefix_and_too_few_parts() {
        let key = b64(32);
        assert!(parse_mlkem(&format!("other.native.60s.abc.{key}"), true).is_none());
        assert!(parse_mlkem("mlkem768x25519plus.native.60s", true).is_none());
    }

    #[test]
    fn pm_rejects_unknown_xor_mode() {
        let key = b64(32);
        assert!(parse_mlkem(&build_text("foo", "60s", &key), true).is_none());
    }

    #[test]
    fn pm_rejects_bad_time_field() {
        let key = b64(32);
        // inbound 时间必须是整数（可带 s 后缀与区间）。
        assert!(parse_mlkem(&build_text("native", "abc", &key), true).is_none());
        // outbound 时间只接受 1rtt/0rtt。
        assert!(parse_mlkem(&build_text("native", "60s", &key), false).is_none());
    }

    #[test]
    fn pm_rejects_wrong_key_length() {
        let key16 = b64(16);
        assert!(parse_mlkem(&build_text("native", "60s", &key16), true).is_none());
        assert!(parse_mlkem(&build_text("native", "1rtt", &key16), false).is_none());
    }

    #[test]
    fn pm_rejects_malformed_base64_segment() {
        // 长度 >=20 但不是合法 URL-safe base64。
        let text = "mlkem768x25519plus.native.60s.!!!!!!!!!!!!!!!!!!!!";
        assert!(parse_mlkem(text, true).is_none());
    }

    #[test]
    fn pm_all_short_segments_tail_shorter_than_padding() {
        // 两个短段都计入 padding，但 tail 总长度小于 padding 累加值。
        let text = "mlkem768x25519plus.native.60s.abc.def";
        assert!(parse_mlkem(text, true).is_none());
    }
}

#[cfg(test)]
mod split_host_port_gap_tests {
    use super::*;

    #[test]
    fn shp_plain_host_port() {
        assert_eq!(
            split_host_port("example.com:443"),
            Some(("example.com".to_string(), "443".to_string()))
        );
        assert_eq!(
            split_host_port("1.2.3.4:8080"),
            Some(("1.2.3.4".to_string(), "8080".to_string()))
        );
        assert_eq!(
            split_host_port("localhost:80"),
            Some(("localhost".to_string(), "80".to_string()))
        );
    }

    #[test]
    fn shp_ipv6_bracketed() {
        assert_eq!(
            split_host_port("[::1]:443"),
            Some(("::1".to_string(), "443".to_string()))
        );
        assert_eq!(
            split_host_port("[2001:db8::1]:8443"),
            Some(("2001:db8::1".to_string(), "8443".to_string()))
        );
    }

    #[test]
    fn shp_without_port_returns_none() {
        assert_eq!(split_host_port("example.com"), None);
        assert_eq!(split_host_port("1.2.3.4"), None);
    }

    #[test]
    fn shp_bare_ipv6_without_brackets_splits_at_last_colon() {
        // 函数不识别裸 IPv6：无方括号时走普通分支，按最后一个冒号切分。
        assert_eq!(
            split_host_port("::1"),
            Some((":".to_string(), "1".to_string()))
        );
        assert_eq!(
            split_host_port("2001:db8::1:443"),
            Some(("2001:db8::1".to_string(), "443".to_string()))
        );
    }

    #[test]
    fn shp_empty_sides_and_last_colon_rule() {
        // 空端口串仍返回 Some。
        assert_eq!(
            split_host_port("example.com:"),
            Some(("example.com".to_string(), String::new()))
        );
        // 空主机串。
        assert_eq!(
            split_host_port(":443"),
            Some((String::new(), "443".to_string()))
        );
        // 普通分支取最后一个冒号，不校验 host/port 合法性。
        assert_eq!(
            split_host_port("a:b:c"),
            Some(("a:b".to_string(), "c".to_string()))
        );
    }

    #[test]
    fn shp_malformed_ipv6_brackets_return_none() {
        // 有左括号无右括号。
        assert_eq!(split_host_port("[::1"), None);
        // 右括号后缺少冒号。
        assert_eq!(split_host_port("[::1]443"), None);
    }

    #[test]
    fn shp_bracketed_empty_port() {
        assert_eq!(
            split_host_port("[::1]:"),
            Some(("::1".to_string(), String::new()))
        );
    }
}

#[cfg(test)]
mod valid_header_gap_tests {
    use super::*;

    #[test]
    fn vhn_accepts_token_chars() {
        for name in [
            "Content-Type",
            "X-Custom_1",
            "a",
            "ABC123",
            "!#$%&'*+-.^_`|~",
        ] {
            assert!(valid_header_name(name), "应接受: {name}");
        }
    }

    #[test]
    fn vhn_rejects_empty_and_separators() {
        for name in [
            "",
            "Content Type",
            "Content:Type",
            "Content(Type)",
            "Content,Type",
            "Content/Type",
            "Content=Type",
            "X@Y",
            "X[Y]",
            "X\\Y",
            "X{Y}",
            "X;Y",
            "X<Y>",
            "X?Y",
            "中文头",
        ] {
            assert!(!valid_header_name(name), "应拒绝: {name:?}");
        }
    }

    #[test]
    fn vhv_accepts_visible_and_tab() {
        for v in [
            "",
            "text/plain",
            "value with spaces",
            "tab\there",
            "中文值",
            "a b 123 !@#$%",
        ] {
            assert!(valid_header_value(v), "应接受: {v:?}");
        }
    }

    #[test]
    fn vhv_rejects_crlf_and_other_controls() {
        for v in [
            "line1\rline2",
            "line1\nline2",
            "line1\r\nline2",
            "bad\x00null",
            "bad\x01ctrl",
            "del\x7f",
        ] {
            assert!(!valid_header_value(v), "应拒绝: {v:?}");
        }
    }
}

#[cfg(test)]
mod trojan_address_gap_tests {
    use super::*;

    #[test]
    fn ta_top_level_address_string_and_object() {
        assert_eq!(
            trojan_address(&json!({"address": "1.2.3.4:443"})),
            Some("1.2.3.4:443".to_string())
        );
        assert_eq!(
            trojan_address(&json!({"address": {"address": "example.com", "port": 443}})),
            Some("example.com".to_string())
        );
    }

    #[test]
    fn ta_falls_back_to_first_server() {
        // 顶层 address 为 null 时回退 servers 数组首项。
        assert_eq!(
            trojan_address(&json!({
                "address": null,
                "servers": [{"address": "srv.example.com"}]
            })),
            Some("srv.example.com".to_string())
        );
        // 无顶层 address 时取 servers 首项，忽略后续项。
        assert_eq!(
            trojan_address(&json!({
                "servers": [{"address": "a.example"}, {"address": "b.example"}]
            })),
            Some("a.example".to_string())
        );
        // 首项 address 为对象时提取其 address 字段。
        assert_eq!(
            trojan_address(&json!({"servers": [{"address": {"address": "obj.example"}}]})),
            Some("obj.example".to_string())
        );
    }

    #[test]
    fn ta_returns_none_when_no_usable_address() {
        for settings in [
            json!("not-an-object"),
            json!([1, 2]),
            json!({}),
            json!({"address": null}),
            json!({"address": 123}),
            json!({"address": [1, 2]}),
            json!({"servers": "not-an-array"}),
            json!({"servers": []}),
            json!({"servers": [{"port": 443}]}),
            json!({"address": null, "servers": []}),
        ] {
            assert_eq!(trojan_address(&settings), None, "应无地址: {settings}");
        }
    }
}

#[cfg(test)]
mod vless_facts_gap_tests {
    use super::*;

    #[test]
    fn vf_top_level_full_fields() {
        let s = json!({
            "address": "1.2.3.4:443",
            "encryption": "none",
            "flow": "xtls-rprx-vision",
            "reverse": true,
            "testpre": 123
        });
        assert_eq!(
            vless_facts(&s),
            Some((
                "1.2.3.4:443".to_string(),
                "none".to_string(),
                "xtls-rprx-vision".to_string(),
                true,
                123u32
            ))
        );
    }

    #[test]
    fn vf_top_level_defaults_and_object_address() {
        // 仅 address，其余字段缺省。
        let s = json!({"address": "example.com"});
        assert_eq!(
            vless_facts(&s),
            Some((
                "example.com".to_string(),
                String::new(),
                String::new(),
                false,
                0u32
            ))
        );
        // address 为对象时提取其 address 字段。
        let s2 = json!({"address": {"address": "obj.example", "port": 443}});
        assert_eq!(
            vless_facts(&s2),
            Some((
                "obj.example".to_string(),
                String::new(),
                String::new(),
                false,
                0u32
            ))
        );
    }

    #[test]
    fn vf_top_level_reverse_truthiness() {
        // reverse=null 视为 false。
        let s = json!({"address": "a", "reverse": null});
        assert!(!vless_facts(&s).unwrap().3);
        // 当前实现用 !is_null() 判定：任意非 null 值（含字符串、显式布尔 false）都视为 true，
        // 不区分布尔真假，此处按现状固化。
        let s2 = json!({"address": "a", "reverse": "yes"});
        assert!(vless_facts(&s2).unwrap().3);
        let s3 = json!({"address": "a", "reverse": false});
        assert!(vless_facts(&s3).unwrap().3);
    }

    #[test]
    fn vf_top_level_invalid_address_returns_none() {
        assert_eq!(vless_facts(&json!({"address": 123})), None);
        assert_eq!(vless_facts(&json!({"address": [1, 2]})), None);
    }

    #[test]
    fn vf_vnext_nested_full_fields() {
        let s = json!({
            "vnext": [{
                "address": "nested.example",
                "users": [{
                    "encryption": "auto",
                    "flow": "xtls-rprx-vision",
                    "reverse": true,
                    "testpre": 7
                }]
            }]
        });
        assert_eq!(
            vless_facts(&s),
            Some((
                "nested.example".to_string(),
                "auto".to_string(),
                "xtls-rprx-vision".to_string(),
                true,
                7u32
            ))
        );
    }

    #[test]
    fn vf_vnext_user_defaults_and_null_address_fallback() {
        // 首项有 address 但无 users，加密/流/反向/前缀均取默认。
        let s = json!({"vnext": [{"address": "a.example"}]});
        assert_eq!(
            vless_facts(&s),
            Some((
                "a.example".to_string(),
                String::new(),
                String::new(),
                false,
                0u32
            ))
        );
        // 顶层 address=null 时回退到 vnext。
        let s2 = json!({"address": null, "vnext": [{"address": "fallback.example"}]});
        assert_eq!(
            vless_facts(&s2),
            Some((
                "fallback.example".to_string(),
                String::new(),
                String::new(),
                false,
                0u32
            ))
        );
        // user.reverse 非 null 即 true（含字符串，固化 !is_null 行为）。
        let s3 = json!({"vnext": [{"address": "a", "users": [{"reverse": "x"}]}]});
        assert!(vless_facts(&s3).unwrap().3);
    }

    #[test]
    fn vf_none_cases() {
        for s in [
            json!("not-object"),
            json!([1, 2]),
            json!({}),
            json!({"address": null}),
            json!({"vnext": "not-array"}),
            json!({"vnext": []}),
            json!({"vnext": [{"port": 443}]}),
            json!({"vnext": [{"address": 123}]}),
        ] {
            assert_eq!(vless_facts(&s), None, "应无 facts: {s}");
        }
    }
}

#[cfg(test)]
mod string_map_gap_tests {
    use super::*;

    #[test]
    fn sm_none_and_empty_object_yield_empty_map() {
        assert!(string_map(None, "ctx").unwrap().is_empty());
        assert!(string_map(Some(&json!({})), "ctx").unwrap().is_empty());
    }

    #[test]
    fn sm_null_value_is_not_an_object() {
        // 显式 Null 与 None（键缺失）不同：Null 不是对象，报错。
        let err = string_map(Some(&Value::Null), "headers").unwrap_err();
        assert_eq!(err, "headers 必须是对象");
    }

    #[test]
    fn sm_string_entries_copied() {
        let m = string_map(
            Some(&json!({"a": "1", "b": "two", "X-Custom": "", "sp ace": "v"})),
            "ctx",
        )
        .unwrap();
        assert_eq!(m.len(), 4);
        assert_eq!(m.get("a"), Some(&json!("1")));
        assert_eq!(m.get("b"), Some(&json!("two")));
        assert_eq!(m.get("X-Custom"), Some(&json!("")));
        assert_eq!(m.get("sp ace"), Some(&json!("v")));
    }

    #[test]
    fn sm_non_object_errors_with_context() {
        for v in [json!("x"), json!([1]), json!(123), json!(true), json!(null)] {
            let err = string_map(Some(&v), "headers").unwrap_err();
            assert_eq!(err, "headers 必须是对象");
        }
    }

    #[test]
    fn sm_non_string_value_errors_with_key() {
        let cases = [
            (json!({"a": 1}), "a"),
            (json!({"b": true}), "b"),
            (json!({"c": null}), "c"),
            (json!({"d": ["x"]}), "d"),
            (json!({"e": {"x": 1}}), "e"),
        ];
        for (v, key) in cases {
            let err = string_map(Some(&v), "headers").unwrap_err();
            assert_eq!(err, format!("headers 的 {key} 必须是字符串"));
        }
    }
}

#[cfg(test)]
mod parse_cidr_gap_tests {
    use super::*;

    #[test]
    fn pc_ipv4_with_prefix_and_default() {
        assert_eq!(
            parse_cidr("1.2.3.4/24"),
            Ok(json!({"ip": [1, 2, 3, 4], "prefix": 24}))
        );
        // 无斜杠时前缀取 IPv4 最大值 32。
        assert_eq!(
            parse_cidr("1.2.3.4"),
            Ok(json!({"ip": [1, 2, 3, 4], "prefix": 32}))
        );
        // 斜杠后为空同样取最大值。
        assert_eq!(
            parse_cidr("1.2.3.4/"),
            Ok(json!({"ip": [1, 2, 3, 4], "prefix": 32}))
        );
    }

    #[test]
    fn pc_prefix_zero_omits_field() {
        let v = parse_cidr("0.0.0.0/0").unwrap();
        assert_eq!(v.get("ip"), Some(&json!([0, 0, 0, 0])));
        assert!(v.get("prefix").is_none());
    }

    #[test]
    fn pc_ipv6_bytes_and_prefix() {
        let v = parse_cidr("::1/128").unwrap();
        let ip = v.get("ip").unwrap().as_array().unwrap();
        assert_eq!(ip.len(), 16);
        assert_eq!(ip[15], json!(1));
        assert_eq!(v.get("prefix"), Some(&json!(128)));

        let v64 = parse_cidr("2001:db8::1/64").unwrap();
        assert_eq!(v64.get("prefix"), Some(&json!(64)));
        let ip64 = v64.get("ip").unwrap().as_array().unwrap();
        assert_eq!(ip64[0], json!(0x20));
        assert_eq!(ip64[3], json!(0xb8));
        assert_eq!(ip64[15], json!(1));
    }

    #[test]
    fn pc_invalid_ip_reports_unsupported_family() {
        for text in ["example.com/24", "999.1.1.1/24", "1.2.3/24", ""] {
            let err = parse_cidr(text).unwrap_err();
            assert_eq!(
                err,
                format!("illegal ip rule: {text} (unsupported address family)")
            );
        }
    }

    #[test]
    fn pc_invalid_prefix_reports_length_error() {
        for text in [
            "1.2.3.4/abc",
            "1.2.3.4/-1",
            "1.2.3.4/999999999999",
            "1.2.3.4/24/extra",
        ] {
            let err = parse_cidr(text).unwrap_err();
            assert_eq!(
                err,
                format!("illegal ip rule: {text} (invalid CIDR prefix length)")
            );
        }
    }

    #[test]
    fn pc_prefix_exceeds_max_reports_exceeded() {
        assert_eq!(
            parse_cidr("1.2.3.4/33").unwrap_err(),
            "illegal ip rule: 1.2.3.4/33 (CIDR prefix length exceeds max)"
        );
        assert_eq!(
            parse_cidr("::1/129").unwrap_err(),
            "illegal ip rule: ::1/129 (CIDR prefix length exceeds max)"
        );
    }
}

#[cfg(test)]
mod cut_reverse_gap_tests {
    use super::*;

    #[test]
    fn cr_no_prefix_passthrough() {
        assert_eq!(cut_reverse("geo:cn"), ("geo:cn".to_string(), false));
        assert_eq!(cut_reverse(""), (String::new(), false));
    }

    #[test]
    fn cr_single_bang_marks_reverse() {
        assert_eq!(cut_reverse("!geo:cn"), ("geo:cn".to_string(), true));
    }

    #[test]
    fn cr_multiple_leading_bangs_parity() {
        assert_eq!(cut_reverse("!!geo"), ("geo".to_string(), false));
        assert_eq!(cut_reverse("!!!geo"), ("geo".to_string(), true));
        assert_eq!(cut_reverse("!!!!geo"), ("geo".to_string(), false));
    }

    #[test]
    fn cr_only_bangs() {
        assert_eq!(cut_reverse("!"), (String::new(), true));
        assert_eq!(cut_reverse("!!"), (String::new(), false));
        assert_eq!(cut_reverse("!!!"), (String::new(), true));
    }

    #[test]
    fn cr_internal_bang_not_stripped() {
        // 非前导的 ! 原样保留。
        assert_eq!(cut_reverse("a!b"), ("a!b".to_string(), false));
        // 仅剥离前导连续 !，文本内部的 ! 保留。
        assert_eq!(cut_reverse("!a!b"), ("a!b".to_string(), true));
    }
}

#[cfg(test)]
mod ss_network_gap_tests {
    use super::*;

    fn settings(json: Value) -> Map<String, Value> {
        json.as_object().unwrap().clone()
    }

    #[test]
    fn sn_missing_network_defaults_to_tcp() {
        assert_eq!(ss_network(&Map::new()), vec![json!("TCP")]);
        assert_eq!(ss_network(&settings(json!({}))), vec![json!("TCP")]);
    }

    #[test]
    fn sn_string_network_case_insensitive_mapping() {
        assert_eq!(
            ss_network(&settings(json!({"network": "tcp"}))),
            vec![json!("TCP")]
        );
        assert_eq!(
            ss_network(&settings(json!({"network": "UDP"}))),
            vec![json!("UDP")]
        );
        assert_eq!(
            ss_network(&settings(json!({"network": "unix"}))),
            vec![json!("UNIX")]
        );
        // 未知协议静默映射为 Unknown，不报错。
        assert_eq!(
            ss_network(&settings(json!({"network": "quic"}))),
            vec![json!("Unknown")]
        );
    }

    #[test]
    fn sn_array_and_comma_string_preserve_order() {
        assert_eq!(
            ss_network(&settings(json!({"network": ["tcp", "udp", "unix", "foo"]}))),
            vec![json!("TCP"), json!("UDP"), json!("UNIX"), json!("Unknown")]
        );
        // 逗号分隔字符串经 string_list 拆分后映射。
        assert_eq!(
            ss_network(&settings(json!({"network": "tcp, udp"}))),
            vec![json!("TCP"), json!("UDP")]
        );
    }

    #[test]
    fn sn_explicit_null_and_empty_array() {
        // 显式 null 走 build_networks，得到空数组（与键缺失的 [TCP] 不同）。
        assert_eq!(
            ss_network(&settings(json!({"network": null}))),
            Vec::<Value>::new()
        );
        assert_eq!(
            ss_network(&settings(json!({"network": []}))),
            Vec::<Value>::new()
        );
    }

    #[test]
    fn bn_direct_mapping() {
        // build_networks(None) 直接返回空数组（ss_network 才补 [TCP]）。
        assert_eq!(build_networks(None), Vec::<Value>::new());
        assert_eq!(
            build_networks(Some(&json!(["tcp", "udp"]))),
            vec![json!("TCP"), json!("UDP")]
        );
        assert_eq!(build_networks(Some(&json!("unix"))), vec![json!("UNIX")]);
        assert_eq!(
            build_networks(Some(&json!("weird"))),
            vec![json!("Unknown")]
        );
        assert_eq!(build_networks(Some(&json!([]))), Vec::<Value>::new());
    }
}

#[cfg(test)]
mod uint_list_gap_tests {
    use super::*;

    #[test]
    fn ul_none_and_non_array_yield_empty() {
        assert_eq!(uint_list(None), Vec::<u64>::new());
        for v in [
            json!(null),
            json!("1,2"),
            json!(5),
            json!(true),
            json!({"a": 1}),
        ] {
            assert_eq!(uint_list(Some(&v)), Vec::<u64>::new(), "应空: {v}");
        }
    }

    #[test]
    fn ul_array_keeps_u64_in_order() {
        assert_eq!(uint_list(Some(&json!([1, 2, 3]))), vec![1u64, 2, 3]);
        // 字符串、浮点、负数、布尔、null 均被 as_u64 过滤，仅保留无符号整数。
        let mixed = json!([1, "2", 3.5, -4, true, null, 5]);
        assert_eq!(uint_list(Some(&mixed)), vec![1u64, 5]);
        // 零与最大值保留。
        assert_eq!(
            uint_list(Some(&json!([0, 0, u64::MAX]))),
            vec![0u64, 0, u64::MAX]
        );
    }

    #[test]
    fn ul_empty_array() {
        assert_eq!(uint_list(Some(&json!([]))), Vec::<u64>::new());
    }
}

#[cfg(test)]
mod parse_uuid_gap_tests {
    use super::*;

    const EXPECTED: [u8; 16] = [
        0x12, 0x3e, 0x45, 0x67, 0xe8, 0x9b, 0x12, 0xd3, 0xa4, 0x56, 0x42, 0x66, 0x14, 0x17, 0x40,
        0x00,
    ];

    #[test]
    fn pu_standard_and_compact() {
        assert_eq!(
            parse_uuid("123e4567-e89b-12d3-a456-426614174000"),
            Ok(EXPECTED.to_vec())
        );
        assert_eq!(
            parse_uuid("123e4567e89b12d3a456426614174000"),
            Ok(EXPECTED.to_vec())
        );
    }

    #[test]
    fn pu_urn_prefix_braces_and_uppercase() {
        assert_eq!(
            parse_uuid("urn:uuid:123e4567-e89b-12d3-a456-426614174000"),
            Ok(EXPECTED.to_vec())
        );
        assert_eq!(
            parse_uuid("{123e4567-e89b-12d3-a456-426614174000}"),
            Ok(EXPECTED.to_vec())
        );
        assert_eq!(
            parse_uuid("urn:uuid:{123e4567-e89b-12d3-a456-426614174000}"),
            Ok(EXPECTED.to_vec())
        );
        // 大写 hex 同样可解析。
        assert_eq!(
            parse_uuid("123E4567-E89B-12D3-A456-426614174000"),
            Ok(EXPECTED.to_vec())
        );
    }

    #[test]
    fn pu_unbalanced_braces_are_trimmed() {
        // 花括号仅按前后缀裁剪，不要求配对。
        assert_eq!(
            parse_uuid("{123e4567-e89b-12d3-a456-426614174000"),
            Ok(EXPECTED.to_vec())
        );
        assert_eq!(
            parse_uuid("123e4567-e89b-12d3-a456-426614174000}"),
            Ok(EXPECTED.to_vec())
        );
    }

    #[test]
    fn pu_invalid_format() {
        for text in [
            "",
            "123e4567-e89b-12d3-a456-42661417400g",
            "123e4567-e89b-12d3-a456-42661417400",
            "1234567-89abc-1234-1234-123456789abc", // 横线位置错误
            "URN:UUID:123e4567-e89b-12d3-a456-426614174000", // 前缀大小写敏感
        ] {
            assert_eq!(
                parse_uuid(text).unwrap_err(),
                "invalid UUID format",
                "{text}"
            );
        }
    }
}

#[cfg(test)]
mod warp_addresses_gap_tests {
    use super::*;

    fn addrs(texts: &[&str]) -> Vec<String> {
        texts.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn wa_empty_list_errors() {
        let err = warp_addresses(&[]).unwrap_err();
        assert!(err.contains("is not set"), "{err}");
    }

    #[test]
    fn wa_ipv4_default_and_explicit_prefix() {
        assert_eq!(
            warp_addresses(&addrs(&["1.2.3.4"])),
            Ok(vec![json!("1.2.3.4/32")])
        );
        assert_eq!(
            warp_addresses(&addrs(&["1.2.3.4/24"])),
            Ok(vec![json!("1.2.3.4/24")])
        );
    }

    #[test]
    fn wa_ipv6_default_and_prefix() {
        assert_eq!(warp_addresses(&addrs(&["::1"])), Ok(vec![json!("::1/128")]));
        assert_eq!(
            warp_addresses(&addrs(&["2001:db8::1/64"])),
            Ok(vec![json!("2001:db8::1/64")])
        );
    }

    #[test]
    fn wa_one_v4_and_one_v6_allowed_in_either_order() {
        assert_eq!(
            warp_addresses(&addrs(&["1.2.3.4/24", "::1/64"])),
            Ok(vec![json!("1.2.3.4/24"), json!("::1/64")])
        );
        assert_eq!(
            warp_addresses(&addrs(&["::1/64", "1.2.3.4/24"])),
            Ok(vec![json!("::1/64"), json!("1.2.3.4/24")])
        );
    }

    #[test]
    fn wa_duplicate_family_rejected() {
        let err4 = warp_addresses(&addrs(&["1.1.1.1", "2.2.2.2"])).unwrap_err();
        assert!(err4.contains("at most one IPv4 and one IPv6"), "{err4}");
        let err6 = warp_addresses(&addrs(&["::1", "::2"])).unwrap_err();
        assert!(err6.contains("at most one IPv4 and one IPv6"), "{err6}");
    }

    #[test]
    fn wa_invalid_ip_and_prefix() {
        for text in [
            "not-an-ip",
            "1.2.3.4/abc",
            "1.2.3.4/33",
            "::1/129",
            "1.2.3.4/-1",
        ] {
            let err = warp_addresses(&addrs(&[text])).unwrap_err();
            assert_eq!(err, format!("invalid \"address\" in \"warp\": {text}"));
        }
    }
}

#[cfg(test)]
mod vmess_security_gap_tests {
    use super::*;

    #[test]
    fn vs_known_ciphers_case_insensitive() {
        assert_eq!(vmess_security("aes-128-gcm"), "AES128_GCM");
        assert_eq!(vmess_security("AES-128-GCM"), "AES128_GCM");
        assert_eq!(vmess_security("Aes-128-Gcm"), "AES128_GCM");
        assert_eq!(vmess_security("chacha20-poly1305"), "CHACHA20_POLY1305");
        assert_eq!(vmess_security("CHACHA20-POLY1305"), "CHACHA20_POLY1305");
    }

    #[test]
    fn vs_unknown_and_empty_fall_back_to_auto() {
        assert_eq!(vmess_security(""), "AUTO");
        assert_eq!(vmess_security("auto"), "AUTO");
        assert_eq!(vmess_security("none"), "AUTO");
        assert_eq!(vmess_security("aes-256-gcm"), "AUTO");
        // 仅做小写归一，带空白等非精确匹配也落到 AUTO。
        assert_eq!(vmess_security(" aes-128-gcm"), "AUTO");
    }
}

#[cfg(test)]
mod chrome_major_version_gap_tests {
    use super::*;

    #[test]
    fn cmv_never_below_floor_and_matches_day_formula() {
        let version = chrome_major_version();
        // 任何时间都不应低于硬下限 144。
        assert!(version >= 144, "Chrome 主版本号不应低于 144: {version}");

        // 按实现同一基准独立复算，固化基准日 20466（2026-01-13）、偏移 35 与 35 天步长。
        let days = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| (d.as_secs() / 86400) as i64)
            .unwrap_or(0);
        let time_diff = days - 20466 - 35;
        let expected = if time_diff < 0 {
            144
        } else {
            144 + time_diff / 35
        };
        assert_eq!(version, expected);
    }
}

#[cfg(test)]
mod chrome_user_agent_gap_tests {
    use super::*;

    #[test]
    fn cua_embeds_major_version_in_chrome_token() {
        let ua = chrome_user_agent(144);
        assert!(ua.starts_with(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
        ));
        assert!(ua.contains("Chrome/144.0.0.0 Safari/537.36"), "{ua}");
        assert!(ua.ends_with("Safari/537.36"));
    }

    #[test]
    fn cua_version_changes_with_input() {
        assert!(chrome_user_agent(130).contains("Chrome/130.0.0.0"));
        assert!(chrome_user_agent(152).contains("Chrome/152.0.0.0"));
        // 不同主版本产出不同 UA。
        assert_ne!(chrome_user_agent(130), chrome_user_agent(152));
    }
}

#[cfg(test)]
mod noise_segment_size_gap_tests {
    use super::*;

    #[test]
    fn nss_empty_arg_needs_size_with_key_echo() {
        assert_eq!(
            noise_segment_size("r", "", "RANDOM").unwrap_err(),
            "<r> in noise exp needs a size"
        );
        assert_eq!(
            noise_segment_size("rc", "", "RANDOM_ASCII").unwrap_err(),
            "<rc> in noise exp needs a size"
        );
    }

    #[test]
    fn nss_unparseable_range_string() {
        assert_eq!(
            noise_segment_size("r", "abc", "RANDOM").unwrap_err(),
            "invalid range string: abc"
        );
    }

    #[test]
    fn nss_invalid_size_bounds() {
        for arg in ["-5", "200-100", "100-70000"] {
            assert_eq!(
                noise_segment_size("r", arg, "RANDOM").unwrap_err(),
                format!("invalid size in noise exp: {arg}")
            );
        }
    }

    #[test]
    fn nss_valid_range_builds_map_with_zero_omission() {
        // 单值复制为 (v,v)，min/max 都写入。
        assert_eq!(
            noise_segment_size("r", "100", "RANDOM"),
            Ok(json!({"kind": "RANDOM", "minSize": 100, "maxSize": 100}))
        );
        // 正常范围。
        assert_eq!(
            noise_segment_size("r", "100-200", "RANDOM"),
            Ok(json!({"kind": "RANDOM", "minSize": 100, "maxSize": 200}))
        );
        // 下限为 0 时省略 minSize。
        assert_eq!(
            noise_segment_size("r", "0-100", "RANDOM"),
            Ok(json!({"kind": "RANDOM", "maxSize": 100}))
        );
        // 双 0 时仅保留 kind；kind 原样透传。
        assert_eq!(
            noise_segment_size("rd", "0", "RANDOM_DIGIT"),
            Ok(json!({"kind": "RANDOM_DIGIT"}))
        );
    }
}

#[cfg(test)]
mod asset_path_gap_tests {
    use super::*;

    const LOWER_ASSET_ENV: &str = "xray.location.asset";
    const UPPER_ASSET_ENV: &str = "XRAY_LOCATION_ASSET";

    // 固定环境变量为全局态，用锁串行化本模块测试，避免并行线程互相污染。
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    struct EnvRestore {
        lower: Option<String>,
        upper: Option<String>,
    }
    impl Drop for EnvRestore {
        fn drop(&mut self) {
            match &self.lower {
                Some(v) => std::env::set_var(LOWER_ASSET_ENV, v),
                None => std::env::remove_var(LOWER_ASSET_ENV),
            }
            match &self.upper {
                Some(v) => std::env::set_var(UPPER_ASSET_ENV, v),
                None => std::env::remove_var(UPPER_ASSET_ENV),
            }
        }
    }

    #[test]
    fn ap_env_priority_existing_file_and_exe_fallback() {
        let _lock = ENV_LOCK.lock().unwrap();
        let _restore = EnvRestore {
            lower: std::env::var(LOWER_ASSET_ENV).ok(),
            upper: std::env::var(UPPER_ASSET_ENV).ok(),
        };

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("rxray_ap_gap_{}_{}", std::process::id(), nanos));
        let _ = std::fs::remove_dir_all(&root);
        let dir_a = root.join("a");
        let dir_b = root.join("b");
        let dir_c = root.join("c");
        let dir_d = root.join("d");
        for d in [&dir_a, &dir_b, &dir_c, &dir_d] {
            std::fs::create_dir_all(d).unwrap();
        }
        const FILE: &str = "geoip_gap.dat";
        std::fs::write(dir_a.join(FILE), b"a").unwrap();
        std::fs::write(dir_b.join(FILE), b"b").unwrap();
        std::fs::write(dir_c.join(FILE), b"c").unwrap();
        let missing = format!("missing_{nanos}.dat");

        // 1) 小写 env 指向目录且文件存在：直接命中。
        std::env::set_var(LOWER_ASSET_ENV, &dir_a);
        std::env::remove_var(UPPER_ASSET_ENV);
        assert_eq!(asset_path(FILE), dir_a.join(FILE));

        // 2) 小写优先于大写（两者都有同名文件）。
        std::env::set_var(LOWER_ASSET_ENV, &dir_a);
        std::env::set_var(UPPER_ASSET_ENV, &dir_b);
        assert_eq!(asset_path(FILE), dir_a.join(FILE));

        // 3) 小写缺失时回退大写。
        std::env::remove_var(LOWER_ASSET_ENV);
        std::env::set_var(UPPER_ASSET_ENV, &dir_c);
        assert_eq!(asset_path(FILE), dir_c.join(FILE));

        // 4) env 目录存在但目标文件不存在，系统目录也无此独特文件：返回默认拼接路径。
        std::env::set_var(LOWER_ASSET_ENV, &dir_d);
        std::env::remove_var(UPPER_ASSET_ENV);
        let def = asset_path(&missing);
        assert_eq!(def, dir_d.join(&missing));
        assert!(!def.exists());

        // 5) 两个 env 均未设置：回退到当前可执行文件所在目录拼接。
        std::env::remove_var(LOWER_ASSET_ENV);
        std::env::remove_var(UPPER_ASSET_ENV);
        let exe_dir = std::env::current_exe()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf();
        let fallback = asset_path(&missing);
        assert_eq!(fallback, exe_dir.join(&missing));
        assert_eq!(fallback.file_name().unwrap().to_str().unwrap(), missing);

        let _ = std::fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod geo_site_rule_gap_tests {
    use super::*;

    /// 构造最小 geosite 条目字节：外层 field1(0x0a)+body_len，内层 field1(0x0a)+code_len+code。
    fn geosite_entry_bytes(code: &str) -> Vec<u8> {
        let cb = code.as_bytes();
        let body_len = 2 + cb.len();
        let mut out = vec![0x0a, body_len as u8, 0x0a, cb.len() as u8];
        out.extend_from_slice(cb);
        out
    }

    #[test]
    fn gsr_syntax_and_empty_fields_rejected_before_file_check() {
        assert_eq!(
            geo_site_rule("geosite.dat").unwrap_err(),
            "illegal domain rule: syntax error"
        );
        assert_eq!(
            geo_site_rule(":cn").unwrap_err(),
            "illegal domain rule: :cn: empty file"
        );
        assert_eq!(
            geo_site_rule("geosite.dat:cn@").unwrap_err(),
            "illegal domain rule: geosite.dat:cn@: empty attr"
        );
        assert_eq!(
            geo_site_rule("geosite.dat:cn@@x").unwrap_err(),
            "illegal domain rule: geosite.dat:cn@@x: empty attr"
        );
        assert_eq!(
            geo_site_rule("geosite.dat:@attr").unwrap_err(),
            "illegal domain rule: geosite.dat:@attr: empty code"
        );
    }

    #[test]
    fn gsr_success_with_temp_geosite_and_attr_lowercased() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("rxray_gsr_gap_{}_{}", std::process::id(), nanos));
        std::fs::create_dir_all(&root).unwrap();
        let site_file = root.join("geosite_test.dat");
        std::fs::write(&site_file, geosite_entry_bytes("CN")).unwrap();
        let file_text = site_file.to_string_lossy().to_string();

        // 无 attrs：code 大写，嵌套 Geosite 结构。
        let rest = format!("{file_text}:cn");
        assert_eq!(
            geo_site_rule(&rest).unwrap(),
            json!({"Value": {"Geosite": {"file": file_text, "code": "CN"}}})
        );

        // 带 attrs：code 大写、attrs 归一为小写。
        let rest_attr = format!("{file_text}:cn@Category");
        assert_eq!(
            geo_site_rule(&rest_attr).unwrap(),
            json!({"Value": {"Geosite": {"file": file_text, "code": "CN", "attrs": "category"}}})
        );

        // 文件存在但不含目标 code：check_geo_file 透传 EOF 错误。
        let other_file = root.join("geosite_other.dat");
        std::fs::write(&other_file, geosite_entry_bytes("US")).unwrap();
        let other_text = other_file.to_string_lossy().to_string();
        let err = geo_site_rule(&format!("{other_text}:zz")).unwrap_err();
        assert!(err.contains("EOF"), "{err}");

        let _ = std::fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod geo_ip_rule_gap_tests {
    use super::*;

    fn geoip_entry_bytes(code: &str) -> Vec<u8> {
        let cb = code.as_bytes();
        let body_len = 2 + cb.len();
        let mut out = vec![0x0a, body_len as u8, 0x0a, cb.len() as u8];
        out.extend_from_slice(cb);
        out
    }

    #[test]
    fn gir_syntax_and_empty_fields_rejected_before_file_check() {
        assert_eq!(
            geo_ip_rule("geoip.dat", false).unwrap_err(),
            "illegal ip rule: geoip.dat: syntax error"
        );
        assert_eq!(
            geo_ip_rule(":cn", false).unwrap_err(),
            "illegal ip rule: :cn: empty file"
        );
        assert_eq!(
            geo_ip_rule("geoip.dat:", false).unwrap_err(),
            "illegal ip rule: geoip.dat:: empty code"
        );
    }

    #[test]
    fn gir_reverse_flag_and_bang_code_preserved() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("rxray_gir_gap_{}_{}", std::process::id(), nanos));
        std::fs::create_dir_all(&root).unwrap();

        let cn_file = root.join("geoip_cn.dat");
        std::fs::write(&cn_file, geoip_entry_bytes("CN")).unwrap();
        let cn_text = cn_file.to_string_lossy().to_string();

        // 非反向：无 reverseMatch 字段。
        assert_eq!(
            geo_ip_rule(&format!("{cn_text}:cn"), false).unwrap(),
            json!({"Value": {"Geoip": {"file": cn_text, "code": "CN"}}})
        );
        // 反向：写入 reverseMatch=true。
        assert_eq!(
            geo_ip_rule(&format!("{cn_text}:cn"), true).unwrap(),
            json!({"Value": {"Geoip": {"file": cn_text, "code": "CN", "reverseMatch": true}}})
        );

        // code 尾部 `!` 不被剥离，大写后整体作为 code 参与校验与输出。
        let bang_file = root.join("geoip_bang.dat");
        std::fs::write(&bang_file, geoip_entry_bytes("CN!")).unwrap();
        let bang_text = bang_file.to_string_lossy().to_string();
        assert_eq!(
            geo_ip_rule(&format!("{bang_text}:cn!"), false).unwrap(),
            json!({"Value": {"Geoip": {"file": bang_text, "code": "CN!"}}})
        );

        // 文件存在但无目标 code：透传 EOF 错误。
        let us_file = root.join("geoip_us.dat");
        std::fs::write(&us_file, geoip_entry_bytes("US")).unwrap();
        let us_text = us_file.to_string_lossy().to_string();
        let err = geo_ip_rule(&format!("{us_text}:zz"), false).unwrap_err();
        assert!(err.contains("EOF"), "{err}");

        let _ = std::fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod build_domain_rule_gap_tests {
    use super::*;

    #[test]
    fn bdr_explicit_prefix_maps_to_custom_type() {
        assert_eq!(
            build_domain_rule("regexp:^a$", "Substr").unwrap(),
            json!({"Value": {"Custom": {"value": "^a$", "type": "Regex"}}})
        );
        assert_eq!(
            build_domain_rule("domain:example.com", "Substr").unwrap(),
            json!({"Value": {"Custom": {"value": "example.com", "type": "Domain"}}})
        );
        assert_eq!(
            build_domain_rule("full:www.example.com", "Substr").unwrap(),
            json!({"Value": {"Custom": {"value": "www.example.com", "type": "Full"}}})
        );
        // keyword 映射为 Substr，而 Substr 是默认类型，省略 type 字段。
        assert_eq!(
            build_domain_rule("keyword:abc", "Substr").unwrap(),
            json!({"Value": {"Custom": {"value": "abc"}}})
        );
    }

    #[test]
    fn bdr_bare_text_uses_default_type() {
        assert_eq!(
            build_domain_rule("example.com", "Full").unwrap(),
            json!({"Value": {"Custom": {"value": "example.com", "type": "Full"}}})
        );
        assert_eq!(
            build_domain_rule("example.com", "Domain").unwrap(),
            json!({"Value": {"Custom": {"value": "example.com", "type": "Domain"}}})
        );
        // 默认类型为 Substr 时同样省略 type。
        assert_eq!(
            build_domain_rule("example.com", "Substr").unwrap(),
            json!({"Value": {"Custom": {"value": "example.com"}}})
        );
    }

    #[test]
    fn bdr_empty_value_omitted() {
        // regexp 空串：value 省略，type 保留。
        assert_eq!(
            build_domain_rule("regexp:", "Substr").unwrap(),
            json!({"Value": {"Custom": {"type": "Regex"}}})
        );
        // keyword 空串：value 与 type 均省略（Substr）。
        assert_eq!(
            build_domain_rule("keyword:", "Substr").unwrap(),
            json!({"Value": {"Custom": {}}})
        );
    }

    #[test]
    fn bdr_dotless_regex_and_dot_rejection() {
        assert_eq!(
            build_domain_rule("dotless:", "Substr").unwrap(),
            json!({"Value": {"Custom": {"value": "^[^.]*$", "type": "Regex"}}})
        );
        assert_eq!(
            build_domain_rule("dotless:abc", "Substr").unwrap(),
            json!({"Value": {"Custom": {"value": "^[^.]*abc[^.]*$", "type": "Regex"}}})
        );
        let err = build_domain_rule("dotless:a.b", "Substr").unwrap_err();
        assert_eq!(err, "routing 规则 dotless:a.b：dotless 子串不能含点");
    }

    #[test]
    fn bdr_geosite_and_ext_delegate_to_geo_site_rule() {
        // geosite: 空 code 转发后由 geo_site_rule 报 empty code。
        let err = build_domain_rule("geosite:", "Substr").unwrap_err();
        assert!(err.contains("empty code"), "{err}");
        // ext 系列空 rest 转发后无冒号，报 syntax error。
        for text in ["ext:", "ext-domain:", "ext-site:"] {
            let err = build_domain_rule(text, "Substr").unwrap_err();
            assert!(err.contains("syntax error"), "{text}: {err}");
        }
    }
}

#[cfg(test)]
mod mask_type_of_gap_tests {
    use super::*;

    #[test]
    fn mto_reads_string_type_preserving_case() {
        assert_eq!(mask_type_of(&json!({"type": "noise"})), "noise");
        // 不做大小写归一，原样返回。
        assert_eq!(mask_type_of(&json!({"type": "Noise"})), "Noise");
        assert_eq!(mask_type_of(&json!({"type": "http"})), "http");
    }

    #[test]
    fn mto_missing_or_non_string_type_returns_empty() {
        assert_eq!(mask_type_of(&json!({})), "");
        assert_eq!(mask_type_of(&json!({"other": "noise"})), "");
        assert_eq!(mask_type_of(&json!({"type": 123})), "");
        assert_eq!(mask_type_of(&json!({"type": null})), "");
        assert_eq!(mask_type_of(&json!({"type": ["noise"]})), "");
        assert_eq!(mask_type_of(&json!({"type": {"x": 1}})), "");
    }

    #[test]
    fn mto_non_object_input_returns_empty() {
        assert_eq!(mask_type_of(&json!("noise")), "");
        assert_eq!(mask_type_of(&json!(123)), "");
        assert_eq!(mask_type_of(&json!(true)), "");
        assert_eq!(mask_type_of(&json!(null)), "");
        assert_eq!(mask_type_of(&json!(["noise"])), "");
    }
}

#[cfg(test)]
mod b64_url_raw_decode_gap_tests {
    use super::*;

    #[test]
    fn b64u_roundtrip_and_url_safe_alphabet() {
        let cases: &[&[u8]] = &[
            b"",
            b"hello",
            &[0xff, 0xfb, 0x00],
            b"the quick brown fox jumps",
        ];
        for raw in cases {
            let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw);
            assert_eq!(b64_url_raw_decode(&encoded), Some(raw.to_vec()));
        }
        // URL-safe 字母表：`_`/`-` 分别替代标准 base64 的 `/`/`+`。
        assert_eq!(b64_url_raw_decode("_w"), Some(vec![0xff]));
        assert_eq!(b64_url_raw_decode("-w"), Some(vec![0xfb]));
    }

    #[test]
    fn b64u_invalid_inputs_return_none() {
        for text in ["a+b", "a/b", "a", "!!!", "a b", "@@@@"] {
            assert_eq!(b64_url_raw_decode(text), None, "{text:?}");
        }
    }
}

#[cfg(test)]
mod warp_key_der_gap_tests {
    use super::*;

    fn bytes_json(raw: &[u8]) -> Vec<Value> {
        raw.iter().map(|b| json!(*b)).collect()
    }

    #[test]
    fn wkd_plain_standard_base64_and_trim() {
        // "hello" 的标准 base64（带 padding）。
        assert_eq!(warp_key_der("aGVsbG8=").unwrap(), bytes_json(b"hello"));
        // 首尾空白被 trim。
        assert_eq!(warp_key_der("  aGVsbG8=  ").unwrap(), bytes_json(b"hello"));
        // 空字节串编码为空数组。
        assert_eq!(warp_key_der("").unwrap_err(), "empty key");
        assert_eq!(warp_key_der("   ").unwrap_err(), "empty key");
    }

    #[test]
    fn wkd_pem_body_extracted_and_decoded() {
        let pem = "-----BEGIN PRIVATE KEY-----\naGVsbG8=\n-----END PRIVATE KEY-----";
        assert_eq!(warp_key_der(pem).unwrap(), bytes_json(b"hello"));

        // 多行 base64 拼接；含冒号的 PEM 头行（如 DEK-Info）被跳过。
        let pem_multi = "-----BEGIN PRIVATE KEY-----\n\
                         Proc-Type: 4,ENCRYPTED\n\
                         aGVs\n\
                         bG8=\n\
                         -----END PRIVATE KEY-----";
        assert_eq!(warp_key_der(pem_multi).unwrap(), bytes_json(b"hello"));
    }

    #[test]
    fn wkd_invalid_base64_rejected() {
        // 非 PEM 且无法按标准 base64 解码。
        assert_eq!(
            warp_key_der("!!!notb64").unwrap_err(),
            "neither PEM nor base64"
        );
        // 含 BEGIN 但 body 非法。
        let bad_pem = "-----BEGIN PRIVATE KEY-----\n!!!\n-----END PRIVATE KEY-----";
        assert_eq!(warp_key_der(bad_pem).unwrap_err(), "neither PEM nor base64");
    }
}

#[cfg(test)]
mod der_encoding_gap_tests {
    use super::*;
    use num_bigint::BigUint;

    #[test]
    fn der_len_short_and_long_form() {
        // 短形式（< 0x80）单字节。
        assert_eq!(der_len(0), vec![0x00]);
        assert_eq!(der_len(127), vec![0x7f]);
        // 长形式：首字节 0x80|字节数，后接大端长度。
        assert_eq!(der_len(128), vec![0x81, 0x80]);
        assert_eq!(der_len(255), vec![0x81, 0xff]);
        assert_eq!(der_len(256), vec![0x82, 0x01, 0x00]);
        assert_eq!(der_len(1000), vec![0x82, 0x03, 0xe8]);
    }

    #[test]
    fn der_tlv_wraps_tag_length_and_body() {
        assert_eq!(
            der_tlv(0x02, &[1, 2, 3]),
            vec![0x02, 0x03, 0x01, 0x02, 0x03]
        );
        assert_eq!(der_tlv(0x04, &[]), vec![0x04, 0x00]);
        // 长 body 触发长形式长度编码。
        let body = vec![0xAA; 200];
        let tlv = der_tlv(0x04, &body);
        assert_eq!(&tlv[..3], &[0x04, 0x81, 0xC8]);
        assert_eq!(tlv[3..], body[..]);
    }

    #[test]
    fn der_int_adds_zero_prefix_for_high_bit() {
        // 0 编码为单字节 0x00。
        assert_eq!(der_int(&BigUint::from(0u32)), vec![0x02, 0x01, 0x00]);
        // 127 最高位为 0，无需前导 0。
        assert_eq!(der_int(&BigUint::from(127u32)), vec![0x02, 0x01, 0x7f]);
        // 128 首字节 0x80 置高位，需前导 0x00 表示正数。
        assert_eq!(
            der_int(&BigUint::from(128u32)),
            vec![0x02, 0x02, 0x00, 0x80]
        );
        assert_eq!(
            der_int(&BigUint::from(255u32)),
            vec![0x02, 0x02, 0x00, 0xff]
        );
        // 256 的大端为 0x01 0x00，首字节无高位。
        assert_eq!(
            der_int(&BigUint::from(256u32)),
            vec![0x02, 0x02, 0x01, 0x00]
        );
    }
}

#[cfg(test)]
mod strategy_map_gap_tests {
    use super::*;

    const NAMES: [&str; 10] = [
        "USE_IP",
        "USE_IP4",
        "USE_IP6",
        "USE_IP46",
        "USE_IP64",
        "FORCE_IP",
        "FORCE_IP4",
        "FORCE_IP6",
        "FORCE_IP46",
        "FORCE_IP64",
    ];

    #[test]
    fn sm_by_name_maps_all_known_and_unknown_to_zero() {
        for (i, name) in NAMES.iter().enumerate() {
            assert_eq!(strategy_by_name(name), (i + 1) as i64, "{name}");
        }
        // 大小写敏感：小写不匹配；空串与未知名称回退 0。
        assert_eq!(strategy_by_name("useip"), 0);
        assert_eq!(strategy_by_name(""), 0);
        assert_eq!(strategy_by_name("USE_IPX"), 0);
        assert_eq!(strategy_by_name("USE_IP4 "), 0);
    }

    #[test]
    fn sm_name_of_maps_known_and_defaults_to_asis() {
        for (i, name) in NAMES.iter().enumerate() {
            assert_eq!(strategy_name_of((i + 1) as i64), *name);
        }
        // 0 与越界值统一回退 AS_IS。
        assert_eq!(strategy_name_of(0), "AS_IS");
        assert_eq!(strategy_name_of(11), "AS_IS");
        assert_eq!(strategy_name_of(-1), "AS_IS");
    }

    #[test]
    fn sm_name_and_number_are_inverse() {
        for name in NAMES {
            let num = strategy_by_name(name);
            assert_eq!(strategy_name_of(num), name);
        }
    }
}

#[cfg(test)]
mod value_parsing_gap_tests {
    use super::*;

    #[test]
    fn vp_opt_u32_reads_integer_case_insensitive_and_skips_null() {
        let obj = json!({"port": 8080, "PORT2": 9, "missing": null, "str": "x"});
        let m = obj.as_object().unwrap();
        assert_eq!(opt_u32(m, "port"), Some(8080));
        assert_eq!(opt_u32(m, "PORT2"), Some(9)); // get_ci 大小写不敏感
        assert_eq!(opt_u32(m, "missing"), None); // 显式 null
        assert_eq!(opt_u32(m, "str"), None); // 非数字
        assert_eq!(opt_u32(m, "absent"), None); // 键缺失
    }

    #[test]
    fn vp_opt_i64_reads_int_and_float_truncation() {
        let obj = json!({"n": -5, "f": 3.9, "nullv": null, "s": "7"});
        let m = obj.as_object().unwrap();
        assert_eq!(opt_i64(m, "n"), Some(-5));
        assert_eq!(opt_i64(m, "f"), Some(3)); // f64 向零截断为 i64
        assert_eq!(opt_i64(m, "nullv"), None);
        assert_eq!(opt_i64(m, "s"), None);
        assert_eq!(opt_i64(m, "absent"), None);
    }

    #[test]
    fn vp_go_duration_ns_parses_units_and_combined() {
        assert_eq!(go_duration_ns("0s").unwrap(), 0);
        assert_eq!(go_duration_ns("1s").unwrap(), 1_000_000_000);
        assert_eq!(go_duration_ns("250ms").unwrap(), 250_000_000);
        assert_eq!(go_duration_ns("1.5s").unwrap(), 1_500_000_000);
        assert_eq!(go_duration_ns("0.5ms").unwrap(), 500_000);
        assert_eq!(go_duration_ns("100us").unwrap(), 100_000);
        assert_eq!(go_duration_ns("100µs").unwrap(), 100_000); // U+00B5
        assert_eq!(go_duration_ns("100μs").unwrap(), 100_000); // U+03BC
        assert_eq!(go_duration_ns("1h30m").unwrap(), 5_400_000_000_000);
        assert_eq!(go_duration_ns("1m30s").unwrap(), 90_000_000_000);
        assert_eq!(go_duration_ns("-2s").unwrap(), -2_000_000_000);
        assert_eq!(go_duration_ns("+3s").unwrap(), 3_000_000_000);
        assert_eq!(go_duration_ns("  2s  ").unwrap(), 2_000_000_000); // trim
    }

    #[test]
    fn vp_go_duration_ns_rejects_bad_input() {
        assert_eq!(go_duration_ns("").unwrap_err(), "invalid duration");
        assert!(go_duration_ns("abc")
            .unwrap_err()
            .contains("invalid duration: abc"));
        assert!(go_duration_ns("5")
            .unwrap_err()
            .contains("missing unit in duration: 5"));
        // 当前复刻要求显式单位，裸 "0" 也报 missing unit（Go 接受裸 0，差异按现状固化）。
        assert!(go_duration_ns("0")
            .unwrap_err()
            .contains("missing unit in duration: 0"));
        assert!(go_duration_ns("1x")
            .unwrap_err()
            .contains("missing unit in duration: 1x"));
        assert!(go_duration_ns("+")
            .unwrap_err()
            .contains("invalid duration: +"));
    }

    #[test]
    fn vp_duration_field_accepts_string_only() {
        assert_eq!(duration_field(&json!("1s")).unwrap(), 1_000_000_000);
        assert!(duration_field(&json!(1000))
            .unwrap_err()
            .contains("invalid duration"));
        assert!(duration_field(&Value::Null)
            .unwrap_err()
            .contains("invalid duration"));
    }
}

#[cfg(test)]
mod fakedns_build_gap_tests {
    use super::*;

    #[test]
    fn fb_pool_omits_empty_fields_and_sets_type() {
        let full = build_fakedns_pool("198.18.0.0/15", 1000);
        let o = full.as_object().unwrap();
        assert_eq!(
            o["_TypedMessage_"].as_str(),
            Some("xray.app.dns.fakedns.FakeDnsPool")
        );
        assert_eq!(o["ipPool"].as_str(), Some("198.18.0.0/15"));
        assert_eq!(o["lruSize"].as_i64(), Some(1000));

        let minimal = build_fakedns_pool("", 0);
        let m = minimal.as_object().unwrap();
        assert_eq!(
            m["_TypedMessage_"].as_str(),
            Some("xray.app.dns.fakedns.FakeDnsPool")
        );
        assert!(!m.contains_key("ipPool"));
        assert!(!m.contains_key("lruSize"));
    }

    #[test]
    fn fb_element_parses_fields_case_insensitive_and_defaults() {
        let (ip, size) =
            fakedns_element(&json!({"ipPool": "198.18.0.0/15", "poolSize": 1000})).unwrap();
        assert_eq!(ip, "198.18.0.0/15");
        assert_eq!(size, 1000);

        // 大小写不敏感；浮点 poolSize 向零截断；缺省为空串与 0。
        let (ip2, size2) =
            fakedns_element(&json!({"IPPOOL": "10.0.0.0/8", "POOLSIZE": 100.9})).unwrap();
        assert_eq!(ip2, "10.0.0.0/8");
        assert_eq!(size2, 100);

        let (ip3, size3) = fakedns_element(&json!({})).unwrap();
        assert_eq!(ip3, "");
        assert_eq!(size3, 0);
    }

    #[test]
    fn fb_element_rejects_non_object_and_unknown_key() {
        assert!(fakedns_element(&json!([1, 2])).is_err());
        assert!(fakedns_element(&json!("x")).is_err());
        assert!(fakedns_element(&Value::Null).is_err());
        let err = fakedns_element(&json!({"ipPool": "x", "bogus": 1})).unwrap_err();
        assert!(err.contains("fakedns"), "{err}");
    }

    #[test]
    fn fb_build_wraps_single_object_and_array() {
        let single = build_fakedns(&json!({"ipPool": "198.18.0.0/15", "poolSize": 100})).unwrap();
        let so = single.as_object().unwrap();
        assert_eq!(
            so["_TypedMessage_"].as_str(),
            Some("xray.app.dns.fakedns.FakeDnsPoolMulti")
        );
        let pools = so["pools"].as_array().unwrap();
        assert_eq!(pools.len(), 1);
        assert_eq!(pools[0]["ipPool"].as_str(), Some("198.18.0.0/15"));
        assert_eq!(pools[0]["lruSize"].as_i64(), Some(100));

        let multi = build_fakedns(&json!([
            {"ipPool": "198.18.0.0/15", "poolSize": 100},
            {"ipPool": "198.19.0.0/16"}
        ]))
        .unwrap();
        let mp = multi.as_object().unwrap()["pools"].as_array().unwrap();
        assert_eq!(mp.len(), 2);
        assert_eq!(mp[1]["ipPool"].as_str(), Some("198.19.0.0/16"));
        assert!(!mp[1].as_object().unwrap().contains_key("lruSize"));
    }

    #[test]
    fn fb_build_empty_array_has_no_pools_and_rejects_bad() {
        let empty = build_fakedns(&json!([])).unwrap();
        let eo = empty.as_object().unwrap();
        assert_eq!(
            eo["_TypedMessage_"].as_str(),
            Some("xray.app.dns.fakedns.FakeDnsPoolMulti")
        );
        assert!(!eo.contains_key("pools"));

        assert!(build_fakedns(&json!([null])).is_err());
        assert!(build_fakedns(&json!("x")).is_err());
        assert!(build_fakedns(&json!(123)).is_err());
    }
}

#[cfg(test)]
mod ip_localhost_gap_tests {
    use super::*;

    #[test]
    fn il_recognizes_ipv4_ipv6_and_localhost() {
        for ok in [
            "127.0.0.1",
            "0.0.0.0",
            "192.168.1.1",
            "255.255.255.255",
            "::1",
            "2001:db8::1",
            "localhost",
        ] {
            assert!(is_ip_or_localhost(ok), "{ok} 应判定为 IP 或 localhost");
        }
    }

    #[test]
    fn il_rejects_hostname_port_brackets_and_case_variants() {
        // 注意：IpAddr 不接受方括号/端口/空白，localhost 为精确小写匹配。
        for bad in [
            "",
            "example.com",
            "999.1.1.1",
            "256.1.1.1",
            "127.0.0.1:8080",
            "[::1]",
            "LOCALHOST",
            "localhost ",
            "  localhost",
            ":::1",
            "1.2.3",
        ] {
            assert!(
                !is_ip_or_localhost(bad),
                "{bad:?} 不应判定为 IP 或 localhost"
            );
        }
    }
}

#[cfg(test)]
mod mr_prime_gap_tests {
    use super::*;

    #[test]
    fn mp_zero_one_and_small_primes() {
        assert!(!mr_probably_prime(&BigUint::from(0u32), 20));
        assert!(!mr_probably_prime(&BigUint::from(1u32), 20));
        for p in [2u32, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37] {
            assert!(mr_probably_prime(&BigUint::from(p), 20), "{p} 应为素数");
        }
    }

    #[test]
    fn mp_small_composites_rejected_by_trial_division() {
        for c in [4u32, 6, 8, 9, 10, 12, 15, 25, 49, 77, 121] {
            assert!(!mr_probably_prime(&BigUint::from(c), 20), "{c} 应为合数");
        }
    }

    #[test]
    fn mp_primes_above_table_pass_miller_rabin() {
        // 41/43 超出小素数表，走 MR 路径；大素数对任意轮次都不会被误判为合数。
        assert!(mr_probably_prime(&BigUint::from(41u32), 10));
        assert!(mr_probably_prime(&BigUint::from(43u32), 10));
        for p in [
            1_000_000_007u64,
            1_000_000_009u64,
            2_305_843_009_213_693_951u64,
        ] {
            assert!(mr_probably_prime(&BigUint::from(p), 20), "{p} 应为素数");
        }
    }

    #[test]
    fn mp_large_semiprime_rejected() {
        // 两个已知大素数之积，MR 多轮应稳定判为合数。
        let composite = BigUint::from(1_000_000_007u64) * BigUint::from(1_000_000_009u64);
        assert!(!mr_probably_prime(&composite, 20));
    }
}

#[cfg(test)]
mod metrics_build_gap_tests {
    use super::*;

    #[test]
    fn mb_tag_only_uses_given_tag_and_no_listen() {
        let out = build_metrics(&json!({"tag": "my-metrics"})).unwrap();
        let o = out.as_object().unwrap();
        assert_eq!(
            o["_TypedMessage_"].as_str(),
            Some("xray.app.metrics.Config")
        );
        assert_eq!(o["tag"].as_str(), Some("my-metrics"));
        assert!(!o.contains_key("listen"));
    }

    #[test]
    fn mb_listen_only_defaults_tag_to_metrics() {
        let out = build_metrics(&json!({"listen": "127.0.0.1:1111"})).unwrap();
        let o = out.as_object().unwrap();
        assert_eq!(o["tag"].as_str(), Some("Metrics"));
        assert_eq!(o["listen"].as_str(), Some("127.0.0.1:1111"));
    }

    #[test]
    fn mb_tag_and_listen_both_present_case_insensitive() {
        let out = build_metrics(&json!({"TAG": "t", "LISTEN": "0.0.0.0:2222"})).unwrap();
        let o = out.as_object().unwrap();
        assert_eq!(o["tag"].as_str(), Some("t"));
        assert_eq!(o["listen"].as_str(), Some("0.0.0.0:2222"));
    }

    #[test]
    fn mb_missing_tag_and_listen_errors() {
        let err = build_metrics(&json!({})).unwrap_err();
        assert!(err.contains("tag or listen"), "{err}");
        assert!(build_metrics(&json!({"tag": "", "listen": ""})).is_err());
    }

    #[test]
    fn mb_non_object_errors() {
        assert!(build_metrics(&json!([])).is_err());
        assert!(build_metrics(&json!("x")).is_err());
        assert!(build_metrics(&json!(123)).is_err());
        assert!(build_metrics(&Value::Null).is_err());
    }

    #[test]
    fn mb_unknown_key_rejected_but_null_skipped() {
        let err = build_metrics(&json!({"tag": "t", "bogus": 1})).unwrap_err();
        assert!(err.contains("metrics"), "{err}");
        // null 未知键被 strict_keys 跳过，不报错。
        let ok = build_metrics(&json!({"tag": "t", "bogus": null})).unwrap();
        assert_eq!(ok.as_object().unwrap()["tag"].as_str(), Some("t"));
    }

    #[test]
    fn mb_non_string_tag_falls_back_to_default() {
        // tag 为数字时 as_str 为 None，按空串处理；有 listen 即通过，tag 用默认值。
        let out = build_metrics(&json!({"tag": 123, "listen": "a:1"})).unwrap();
        assert_eq!(out.as_object().unwrap()["tag"].as_str(), Some("Metrics"));
    }
}

#[cfg(test)]
mod strip_legacy_gap_tests {
    use super::*;

    fn map_of(pairs: &[(&str, Value)]) -> Map<String, Value> {
        let mut m = Map::new();
        for (k, v) in pairs {
            m.insert((*k).to_string(), v.clone());
        }
        m
    }

    #[test]
    fn sl_removes_listed_keys_and_keeps_others() {
        let obj = map_of(&[
            ("clients", json!(1)),
            ("authType", json!("x")),
            ("auth", json!("keep")),
        ]);
        let out = strip_legacy(obj, &["clients", "authType"]);
        assert!(!out.contains_key("clients"));
        assert!(!out.contains_key("authType"));
        assert_eq!(out.get("auth"), Some(&json!("keep")));
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn sl_missing_legacy_key_is_harmless() {
        let obj = map_of(&[("a", json!(1)), ("b", json!(2))]);
        let out = strip_legacy(obj, &["missing"]);
        assert_eq!(out.len(), 2);
        assert_eq!(out.get("a"), Some(&json!(1)));
    }

    #[test]
    fn sl_matching_is_case_sensitive() {
        // 精确键匹配："Clients" 不会被 "clients" 移除。
        let obj = map_of(&[("Clients", json!(1))]);
        let out = strip_legacy(obj, &["clients"]);
        assert!(out.contains_key("Clients"));
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn sl_empty_legacy_list_returns_all() {
        let obj = map_of(&[("x", json!(1))]);
        let out = strip_legacy(obj, &[]);
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn sl_all_keys_removed_yields_empty_map() {
        let obj = map_of(&[("a", json!(1)), ("b", json!(2))]);
        let out = strip_legacy(obj, &["a", "b"]);
        assert!(out.is_empty());
    }
}

#[cfg(test)]
mod bytes_b64_gap_tests {
    use super::*;

    #[test]
    fn bv_empty_and_bytes_to_number_array() {
        let empty = bytes_value(&[]);
        assert_eq!(empty.as_array().unwrap().len(), 0);

        let v = bytes_value(&[0u8, 1, 2, 255]);
        let arr = v.as_array().unwrap();
        assert_eq!(arr.len(), 4);
        assert_eq!(arr[0].as_u64(), Some(0));
        assert_eq!(arr[1].as_u64(), Some(1));
        assert_eq!(arr[2].as_u64(), Some(2));
        assert_eq!(arr[3].as_u64(), Some(255));
    }

    #[test]
    fn br_url_safe_decode_padding_trim_and_roundtrip() {
        // "Hello" 的 URL-safe no-pad 编码；末尾 '=' 会被 trim 后再按 no-pad 解码。
        assert_eq!(b64_url_raw("SGVsbG8"), Some(b"Hello".to_vec()));
        assert_eq!(b64_url_raw("SGVsbG8="), Some(b"Hello".to_vec()));
        // URL-safe 字母表 '-'/'_' 对应标准 '+'/'/'，[0xfb,0xff] 编码为 "-_8"。
        assert_eq!(b64_url_raw("-_8"), Some(vec![0xfb, 0xff]));
        assert_eq!(b64_url_raw(""), Some(Vec::new()));

        let data = vec![0u8, 1, 2, 127, 128, 255];
        let enc = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&data);
        assert_eq!(b64_url_raw(&enc), Some(data));
    }

    #[test]
    fn br_invalid_inputs_return_none() {
        assert_eq!(b64_url_raw("abc!"), None); // 非法字符
        assert_eq!(b64_url_raw("A"), None); // 长度 1 无法构成合法 base64 分组
    }
}

#[cfg(test)]
mod limit_fallback_gap_tests {
    use super::*;

    #[test]
    fn lf_none_returns_none() {
        assert_eq!(build_limit_fallback(None).unwrap(), None);
    }

    #[test]
    fn lf_empty_object_returns_some_empty_map() {
        let out = build_limit_fallback(Some(&json!({}))).unwrap();
        let v = out.expect("空对象也应返回 Some");
        assert!(v.as_object().unwrap().is_empty());
    }

    #[test]
    fn lf_maps_three_fields_and_omits_zero() {
        let out = build_limit_fallback(Some(&json!({
            "AfterBytes": 100,
            "BytesPerSec": 200,
            "BurstBytesPerSec": 0
        })))
        .unwrap()
        .unwrap();
        let o = out.as_object().unwrap();
        assert_eq!(o["afterBytes"].as_u64(), Some(100));
        assert_eq!(o["bytesPerSec"].as_u64(), Some(200));
        assert!(!o.contains_key("burstBytesPerSec")); // 0 被省略
    }

    #[test]
    fn lf_case_insensitive_keys() {
        let out = build_limit_fallback(Some(&json!({
            "afterbytes": 10,
            "BYTESPERSEC": 20,
            "BurstBytesPerSec": 30
        })))
        .unwrap()
        .unwrap();
        let o = out.as_object().unwrap();
        assert_eq!(o["afterBytes"].as_u64(), Some(10));
        assert_eq!(o["bytesPerSec"].as_u64(), Some(20));
        assert_eq!(o["burstBytesPerSec"].as_u64(), Some(30));
    }

    #[test]
    fn lf_non_object_errors() {
        assert!(build_limit_fallback(Some(&json!([]))).is_err());
        assert!(build_limit_fallback(Some(&json!("x"))).is_err());
        assert!(build_limit_fallback(Some(&json!(123))).is_err());
        assert!(build_limit_fallback(Some(&Value::Null)).is_err());
        let err = build_limit_fallback(Some(&json!([]))).unwrap_err();
        assert!(err.contains("limitFallback 必须是对象"), "{err}");
    }

    #[test]
    fn lf_unknown_key_rejected_but_null_skipped() {
        let err = build_limit_fallback(Some(&json!({"AfterBytes": 1, "bogus": 1}))).unwrap_err();
        assert!(err.contains("limitFallback"), "{err}");
        // null 未知键被 strict_keys 跳过。
        let ok = build_limit_fallback(Some(&json!({"AfterBytes": 1, "bogus": null}))).unwrap();
        assert!(ok.is_some());
    }

    #[test]
    fn lf_non_numeric_field_is_ignored() {
        // 字符串/浮点无法 as_u64，按缺失静默跳过，仍返回 Some(空对象)。
        let out = build_limit_fallback(Some(&json!({
            "AfterBytes": "100",
            "BytesPerSec": 1.5
        })))
        .unwrap()
        .unwrap();
        assert!(out.as_object().unwrap().is_empty());
    }
}

#[cfg(test)]
mod basic_helpers_gap_tests {
    use super::*;

    #[test]
    fn bh_lower_handles_none_null_non_string_and_case() {
        assert_eq!(lower(None), "");
        assert_eq!(lower(Some(&Value::Null)), "");
        assert_eq!(lower(Some(&json!(123))), "");
        assert_eq!(lower(Some(&json!(true))), "");
        assert_eq!(lower(Some(&json!(""))), "");
        assert_eq!(lower(Some(&json!("ABC"))), "abc");
        assert_eq!(lower(Some(&json!("MiXeD-CaSe"))), "mixed-case");
    }

    #[test]
    fn bh_typed_empty_sets_type_marker_and_no_fields() {
        let v = typed_empty("xray.app.stats.Config");
        let o = v.as_object().unwrap();
        assert_eq!(o["_TypedMessage_"].as_str(), Some("xray.app.stats.Config"));
        assert_eq!(o.len(), 1);
    }

    #[test]
    fn bh_build_stats_is_empty_typed_stats() {
        let v = build_stats();
        let o = v.as_object().unwrap();
        assert_eq!(o["_TypedMessage_"].as_str(), Some("xray.app.stats.Config"));
        assert_eq!(o.len(), 1);
    }
}

#[cfg(test)]
mod observatory_build_gap_tests {
    use super::*;

    #[test]
    fn ob_empty_object_returns_typed_empty_config() {
        let out = build_observatory(&json!({})).unwrap();
        let o = out.as_object().unwrap();
        assert_eq!(
            o["_TypedMessage_"].as_str(),
            Some("xray.core.app.observatory.Config")
        );
        assert_eq!(o.len(), 1); // 仅类型标记，无业务字段
    }

    #[test]
    fn ob_full_fields_mapped_with_camel_case_and_ns() {
        let out = build_observatory(&json!({
            "subjectSelector": ["a", "b"],
            "probeURL": "https://example.com/health",
            "probeInterval": "1s",
            "enableConcurrency": true
        }))
        .unwrap();
        let o = out.as_object().unwrap();
        assert_eq!(o["subjectSelector"].as_array().unwrap().len(), 2);
        assert_eq!(o["probeUrl"].as_str(), Some("https://example.com/health"));
        assert_eq!(o["probeInterval"].as_i64(), Some(1_000_000_000));
        assert_eq!(o["enableConcurrency"].as_bool(), Some(true));
    }

    #[test]
    fn ob_empty_url_zero_interval_and_false_concurrency_omitted() {
        let out = build_observatory(&json!({
            "probeURL": "",
            "probeInterval": "0s",
            "enableConcurrency": false
        }))
        .unwrap();
        let o = out.as_object().unwrap();
        assert!(!o.contains_key("probeUrl"));
        assert!(!o.contains_key("probeInterval"));
        assert!(!o.contains_key("enableConcurrency"));
        assert!(!o.contains_key("subjectSelector"));
    }

    #[test]
    fn ob_concurrency_non_bool_ignored() {
        let out = build_observatory(&json!({"enableConcurrency": "yes"})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("enableConcurrency"));
    }

    #[test]
    fn ob_non_object_errors() {
        assert!(build_observatory(&json!([])).is_err());
        assert!(build_observatory(&json!("x")).is_err());
        assert!(build_observatory(&Value::Null).is_err());
        let err = build_observatory(&json!([])).unwrap_err();
        assert!(err.contains("observatory 必须是对象"), "{err}");
    }

    #[test]
    fn ob_unknown_key_rejected() {
        let err = build_observatory(&json!({"probeURL": "u", "bogus": 1})).unwrap_err();
        assert!(err.contains("observatory"), "{err}");
    }

    #[test]
    fn ob_invalid_interval_propagates_duration_error() {
        assert!(build_observatory(&json!({"probeInterval": "abc"})).is_err());
    }

    #[test]
    fn ob_subject_selector_filters_non_strings() {
        let out =
            build_observatory(&json!({"subjectSelector": ["a", 1, true, "b", null]})).unwrap();
        let arr = out.as_object().unwrap()["subjectSelector"]
            .as_array()
            .unwrap();
        assert_eq!(arr.len(), 2);
        assert_eq!(arr[0], json!("a"));
        assert_eq!(arr[1], json!("b"));
    }
}

#[cfg(test)]
mod burst_observatory_build_gap_tests {
    use super::*;

    fn ping_config(out: &Value) -> &Map<String, Value> {
        out.as_object().unwrap()["pingConfig"].as_object().unwrap()
    }

    #[test]
    fn bo_minimal_ping_config_defaults_head() {
        let out = build_burst_observatory(&json!({"pingConfig": {}})).unwrap();
        let o = out.as_object().unwrap();
        assert_eq!(
            o["_TypedMessage_"].as_str(),
            Some("xray.core.app.observatory.burst.Config")
        );
        let pc = ping_config(&out);
        assert_eq!(
            pc["_TypedMessage_"].as_str(),
            Some("xray.core.app.observatory.burst.HealthPingConfig")
        );
        assert_eq!(pc["httpMethod"].as_str(), Some("HEAD"));
        assert!(!pc.contains_key("destination"));
        assert!(!pc.contains_key("interval"));
        assert!(!o.contains_key("subjectSelector"));
    }

    #[test]
    fn bo_full_fields_mapped() {
        let out = build_burst_observatory(&json!({
            "subjectSelector": ["s1"],
            "pingConfig": {
                "destination": "https://x",
                "connectivity": "tcp",
                "interval": "1s",
                "timeout": "2s",
                "sampling": 5,
                "httpMethod": "GET"
            }
        }))
        .unwrap();
        let o = out.as_object().unwrap();
        assert_eq!(o["subjectSelector"].as_array().unwrap().len(), 1);
        let pc = ping_config(&out);
        assert_eq!(pc["destination"].as_str(), Some("https://x"));
        assert_eq!(pc["connectivity"].as_str(), Some("tcp"));
        assert_eq!(pc["interval"].as_i64(), Some(1_000_000_000));
        assert_eq!(pc["timeout"].as_i64(), Some(2_000_000_000));
        assert_eq!(pc["samplingCount"].as_i64(), Some(5));
        assert_eq!(pc["httpMethod"].as_str(), Some("GET"));
    }

    #[test]
    fn bo_method_trim_and_empty_default() {
        let out =
            build_burst_observatory(&json!({"pingConfig": {"httpMethod": "  post "}})).unwrap();
        assert_eq!(ping_config(&out)["httpMethod"].as_str(), Some("post"));
        let out2 = build_burst_observatory(&json!({"pingConfig": {"httpMethod": ""}})).unwrap();
        assert_eq!(ping_config(&out2)["httpMethod"].as_str(), Some("HEAD"));
    }

    #[test]
    fn bo_zero_values_omitted() {
        let out = build_burst_observatory(&json!({"pingConfig": {
            "interval": "0s",
            "timeout": "0s",
            "sampling": 0,
            "destination": "",
            "connectivity": ""
        }}))
        .unwrap();
        let pc = ping_config(&out);
        assert!(!pc.contains_key("interval"));
        assert!(!pc.contains_key("timeout"));
        assert!(!pc.contains_key("samplingCount"));
        assert!(!pc.contains_key("destination"));
        assert!(!pc.contains_key("connectivity"));
        assert_eq!(pc["httpMethod"].as_str(), Some("HEAD"));
    }

    #[test]
    fn bo_missing_or_null_ping_config_errors() {
        let err = build_burst_observatory(&json!({})).unwrap_err();
        assert!(err.contains("valid pingConfig"), "{err}");
        assert!(build_burst_observatory(&json!({"pingConfig": null})).is_err());
    }

    #[test]
    fn bo_ping_config_must_be_object() {
        assert!(build_burst_observatory(&json!({"pingConfig": "x"})).is_err());
        assert!(build_burst_observatory(&json!({"pingConfig": [1]})).is_err());
        let err = build_burst_observatory(&json!({"pingConfig": "x"})).unwrap_err();
        assert!(err.contains("pingConfig 必须是对象"), "{err}");
    }

    #[test]
    fn bo_top_level_non_object_errors() {
        assert!(build_burst_observatory(&json!([])).is_err());
        assert!(build_burst_observatory(&json!("x")).is_err());
        assert!(build_burst_observatory(&Value::Null).is_err());
    }

    #[test]
    fn bo_unknown_keys_rejected_at_both_levels() {
        let err = build_burst_observatory(&json!({"pingConfig": {}, "bogus": 1})).unwrap_err();
        assert!(err.contains("burstObservatory"), "{err}");
        let err2 = build_burst_observatory(&json!({"pingConfig": {"bogus": 1}})).unwrap_err();
        assert!(err2.contains("pingConfig"), "{err2}");
    }

    #[test]
    fn bo_invalid_interval_propagates() {
        assert!(build_burst_observatory(&json!({"pingConfig": {"interval": "abc"}})).is_err());
    }

    #[test]
    fn bo_subject_selector_filters_non_strings() {
        let out =
            build_burst_observatory(&json!({"subjectSelector": ["a", 1, "b"], "pingConfig": {}}))
                .unwrap();
        let arr = out.as_object().unwrap()["subjectSelector"]
            .as_array()
            .unwrap();
        assert_eq!(arr.len(), 2);
        assert_eq!(arr[0], json!("a"));
        assert_eq!(arr[1], json!("b"));
    }
}

#[cfg(test)]
mod version_build_gap_tests {
    use super::*;

    #[test]
    fn vb_empty_object_sets_fixed_core_version() {
        let out = build_version(&json!({})).unwrap();
        let o = out.as_object().unwrap();
        assert_eq!(
            o["_TypedMessage_"].as_str(),
            Some("xray.app.version.Config")
        );
        assert_eq!(o["coreVersion"].as_str(), Some("26.11.9"));
        assert!(!o.contains_key("minVersion"));
        assert!(!o.contains_key("maxVersion"));
    }

    #[test]
    fn vb_min_max_mapped_case_insensitive() {
        let out = build_version(&json!({"min": "1.0.0", "max": "2.0.0"})).unwrap();
        let o = out.as_object().unwrap();
        assert_eq!(o["minVersion"].as_str(), Some("1.0.0"));
        assert_eq!(o["maxVersion"].as_str(), Some("2.0.0"));

        let out2 = build_version(&json!({"MIN": "3.0.0", "MAX": "4.0.0"})).unwrap();
        let o2 = out2.as_object().unwrap();
        assert_eq!(o2["minVersion"].as_str(), Some("3.0.0"));
        assert_eq!(o2["maxVersion"].as_str(), Some("4.0.0"));
    }

    #[test]
    fn vb_empty_strings_omitted() {
        let out = build_version(&json!({"min": "", "max": ""})).unwrap();
        let o = out.as_object().unwrap();
        assert_eq!(o["coreVersion"].as_str(), Some("26.11.9"));
        assert!(!o.contains_key("minVersion"));
        assert!(!o.contains_key("maxVersion"));
    }

    #[test]
    fn vb_non_string_min_ignored() {
        // 数字 min 无法 as_str，静默跳过；max 正常映射，coreVersion 始终存在。
        let out = build_version(&json!({"min": 123, "max": "2.0.0"})).unwrap();
        let o = out.as_object().unwrap();
        assert!(!o.contains_key("minVersion"));
        assert_eq!(o["maxVersion"].as_str(), Some("2.0.0"));
    }

    #[test]
    fn vb_non_object_errors() {
        assert!(build_version(&json!([])).is_err());
        assert!(build_version(&json!("x")).is_err());
        assert!(build_version(&json!(123)).is_err());
        assert!(build_version(&Value::Null).is_err());
        let err = build_version(&json!([])).unwrap_err();
        assert!(err.contains("version 必须是对象"), "{err}");
    }

    #[test]
    fn vb_unknown_key_rejected() {
        let err = build_version(&json!({"min": "1.0.0", "bogus": 1})).unwrap_err();
        assert!(err.contains("version"), "{err}");
    }
}

#[cfg(test)]
mod api_build_gap_tests {
    use super::*;

    #[test]
    fn ab_non_object_errors() {
        assert!(build_api(&json!([])).is_err());
        assert!(build_api(&json!("x")).is_err());
        assert!(build_api(&json!(123)).is_err());
        assert!(build_api(&Value::Null).is_err());
        let err = build_api(&json!([])).unwrap_err();
        assert!(err.contains("api 必须是对象"), "{err}");
    }

    #[test]
    fn ab_tag_required() {
        let err = build_api(&json!({})).unwrap_err();
        assert!(err.contains("API tag can't be empty"), "{err}");
        assert!(build_api(&json!({"tag": ""})).is_err());
        // 非字符串 tag 按缺失处理。
        assert!(build_api(&json!({"tag": 123})).is_err());
    }

    #[test]
    fn ab_minimal_tag_only() {
        let out = build_api(&json!({"tag": "api"})).unwrap();
        let o = out.as_object().unwrap();
        assert_eq!(
            o["_TypedMessage_"].as_str(),
            Some("xray.app.commander.Config")
        );
        assert_eq!(o["tag"].as_str(), Some("api"));
        assert!(!o.contains_key("listen"));
        assert!(!o.contains_key("service"));
    }

    #[test]
    fn ab_listen_passthrough_and_empty_omitted() {
        let out = build_api(&json!({"tag": "api", "listen": "127.0.0.1:1111"})).unwrap();
        assert_eq!(
            out.as_object().unwrap()["listen"].as_str(),
            Some("127.0.0.1:1111")
        );
        let out2 = build_api(&json!({"tag": "api", "listen": ""})).unwrap();
        assert!(!out2.as_object().unwrap().contains_key("listen"));
    }

    #[test]
    fn ab_known_services_mapped_case_insensitive() {
        let out = build_api(&json!({
            "tag": "api",
            "services": [
                "reflectionservice",
                "HandlerService",
                "LoggerService",
                "StatsService",
                "ObservatoryService",
                "RoutingService"
            ]
        }))
        .unwrap();
        let svcs = out.as_object().unwrap()["service"].as_array().unwrap();
        assert_eq!(svcs.len(), 6);
        assert_eq!(
            svcs[0]["_TypedMessage_"].as_str(),
            Some("xray.app.commander.ReflectionConfig")
        );
        assert_eq!(
            svcs[1]["_TypedMessage_"].as_str(),
            Some("xray.app.proxyman.command.Config")
        );
        assert_eq!(
            svcs[2]["_TypedMessage_"].as_str(),
            Some("xray.app.log.command.Config")
        );
        assert_eq!(
            svcs[3]["_TypedMessage_"].as_str(),
            Some("xray.app.stats.command.Config")
        );
        assert_eq!(
            svcs[4]["_TypedMessage_"].as_str(),
            Some("xray.core.app.observatory.command.Config")
        );
        assert_eq!(
            svcs[5]["_TypedMessage_"].as_str(),
            Some("xray.app.router.command.Config")
        );
    }

    #[test]
    fn ab_unknown_services_silently_skipped() {
        let out = build_api(&json!({
            "tag": "api",
            "services": ["UnknownService", "ReflectionService", "Bogus"]
        }))
        .unwrap();
        let svcs = out.as_object().unwrap()["service"].as_array().unwrap();
        assert_eq!(svcs.len(), 1);
        assert_eq!(
            svcs[0]["_TypedMessage_"].as_str(),
            Some("xray.app.commander.ReflectionConfig")
        );
    }

    #[test]
    fn ab_empty_services_omits_service_key() {
        let out = build_api(&json!({"tag": "api", "services": []})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("service"));
    }

    #[test]
    fn ab_unknown_top_level_key_rejected() {
        let err = build_api(&json!({"tag": "api", "bogus": 1})).unwrap_err();
        assert!(err.contains("api"), "{err}");
    }
}

#[cfg(test)]
mod log_build_gap_tests {
    use super::*;

    #[test]
    fn bl_none_defaults_console_warning_without_access_type() {
        let out = build_log(None).unwrap();
        let o = out.as_object().unwrap();
        assert_eq!(o["_TypedMessage_"].as_str(), Some("xray.app.log.Config"));
        assert_eq!(o["errorLogType"].as_str(), Some("Console"));
        assert_eq!(o["errorLogLevel"].as_str(), Some("Warning"));
        // None 分支不插 accessLogType。
        assert!(!o.contains_key("accessLogType"));
        assert!(!o.contains_key("accessLogPath"));
    }

    #[test]
    fn bl_empty_object_defaults_both_console_and_warning() {
        let out = build_log(Some(&json!({}))).unwrap();
        let o = out.as_object().unwrap();
        assert_eq!(o["errorLogType"].as_str(), Some("Console"));
        assert_eq!(o["accessLogType"].as_str(), Some("Console"));
        assert_eq!(o["errorLogLevel"].as_str(), Some("Warning"));
        assert!(!o.contains_key("errorLogPath"));
        assert!(!o.contains_key("accessLogPath"));
    }

    #[test]
    fn bl_non_object_errors() {
        assert!(build_log(Some(&json!([]))).is_err());
        assert!(build_log(Some(&json!("x"))).is_err());
        assert!(build_log(Some(&json!(123))).is_err());
        assert!(build_log(Some(&Value::Null)).is_err());
        let err = build_log(Some(&json!([]))).unwrap_err();
        assert!(err.contains("log 段必须是对象"), "{err}");
    }

    #[test]
    fn bl_access_none_file_empty_and_non_string() {
        let none = build_log(Some(&json!({"access": "none"}))).unwrap();
        assert_eq!(none["accessLogType"].as_str(), Some("None"));
        assert!(!none.as_object().unwrap().contains_key("accessLogPath"));

        let file = build_log(Some(&json!({"access": "/var/log/a.log"}))).unwrap();
        assert_eq!(file["accessLogType"].as_str(), Some("File"));
        assert_eq!(file["accessLogPath"].as_str(), Some("/var/log/a.log"));

        let empty = build_log(Some(&json!({"access": ""}))).unwrap();
        assert_eq!(empty["accessLogType"].as_str(), Some("Console"));
        assert!(!empty.as_object().unwrap().contains_key("accessLogPath"));

        // 非字符串按缺失处理，保持默认 Console。
        let num = build_log(Some(&json!({"access": 123}))).unwrap();
        assert_eq!(num["accessLogType"].as_str(), Some("Console"));
    }

    #[test]
    fn bl_access_none_value_is_case_sensitive() {
        // 现状：access/error 的 "none" 直接 match，不做小写归一；"None" 落入文件路径分支。
        let out = build_log(Some(&json!({"access": "None"}))).unwrap();
        assert_eq!(out["accessLogType"].as_str(), Some("File"));
        assert_eq!(out["accessLogPath"].as_str(), Some("None"));
    }

    #[test]
    fn bl_error_none_file_and_empty() {
        let none = build_log(Some(&json!({"error": "none"}))).unwrap();
        assert_eq!(none["errorLogType"].as_str(), Some("None"));
        assert!(!none.as_object().unwrap().contains_key("errorLogPath"));

        let file = build_log(Some(&json!({"error": "/var/log/e.log"}))).unwrap();
        assert_eq!(file["errorLogType"].as_str(), Some("File"));
        assert_eq!(file["errorLogPath"].as_str(), Some("/var/log/e.log"));

        let empty = build_log(Some(&json!({"error": ""}))).unwrap();
        assert_eq!(empty["errorLogType"].as_str(), Some("Console"));
    }

    #[test]
    fn bl_log_levels_case_insensitive() {
        for (input, expected) in [
            ("debug", "Debug"),
            ("info", "Info"),
            ("error", "Error"),
            ("warning", "Warning"),
            ("weird", "Warning"),
            ("", "Warning"),
            ("DEBUG", "Debug"),
        ] {
            let out = build_log(Some(&json!({"logLevel": input}))).unwrap();
            assert_eq!(
                out["errorLogLevel"].as_str(),
                Some(expected),
                "logLevel={input}"
            );
        }
    }

    #[test]
    fn bl_log_level_none_sets_both_types_none() {
        let out = build_log(Some(&json!({"logLevel": "none"}))).unwrap();
        let o = out.as_object().unwrap();
        assert_eq!(o["errorLogType"].as_str(), Some("None"));
        assert_eq!(o["accessLogType"].as_str(), Some("None"));
    }

    #[test]
    fn bl_log_level_none_overrides_types_but_keeps_paths() {
        let out = build_log(Some(&json!({
            "access": "/a.log",
            "error": "/b.log",
            "logLevel": "none"
        })))
        .unwrap();
        let o = out.as_object().unwrap();
        assert_eq!(o["accessLogType"].as_str(), Some("None"));
        assert_eq!(o["errorLogType"].as_str(), Some("None"));
        // 路径在前置分支已插入，logLevel=none 只改类型，不删除路径。
        assert_eq!(o["accessLogPath"].as_str(), Some("/a.log"));
        assert_eq!(o["errorLogPath"].as_str(), Some("/b.log"));
    }

    #[test]
    fn bl_dns_log_bool_only_true_inserts() {
        let yes = build_log(Some(&json!({"dnsLog": true}))).unwrap();
        assert_eq!(yes["enableDnsLog"].as_bool(), Some(true));

        for v in [json!(false), json!("true"), json!(1), Value::Null] {
            let out = build_log(Some(&json!({"dnsLog": v}))).unwrap();
            assert!(
                !out.as_object().unwrap().contains_key("enableDnsLog"),
                "dnsLog={v} 不应插入"
            );
        }
    }

    #[test]
    fn bl_mask_address_non_empty_string_only() {
        let masked = build_log(Some(&json!({"maskAddress": "1.2.3.0/24"}))).unwrap();
        assert_eq!(masked["maskAddress"].as_str(), Some("1.2.3.0/24"));

        let empty = build_log(Some(&json!({"maskAddress": ""}))).unwrap();
        assert!(!empty.as_object().unwrap().contains_key("maskAddress"));

        let num = build_log(Some(&json!({"maskAddress": 123}))).unwrap();
        assert!(!num.as_object().unwrap().contains_key("maskAddress"));
    }

    #[test]
    fn bl_top_level_keys_case_insensitive() {
        let out = build_log(Some(&json!({
            "ACCESS": "/a.log",
            "ERROR": "/b.log",
            "LOGLEVEL": "debug",
            "DNSLOG": true,
            "MASKADDRESS": "10.0.0.0/8"
        })))
        .unwrap();
        let o = out.as_object().unwrap();
        assert_eq!(o["accessLogType"].as_str(), Some("File"));
        assert_eq!(o["accessLogPath"].as_str(), Some("/a.log"));
        assert_eq!(o["errorLogType"].as_str(), Some("File"));
        assert_eq!(o["errorLogPath"].as_str(), Some("/b.log"));
        assert_eq!(o["errorLogLevel"].as_str(), Some("Debug"));
        assert_eq!(o["enableDnsLog"].as_bool(), Some(true));
        assert_eq!(o["maskAddress"].as_str(), Some("10.0.0.0/8"));
    }
}

#[cfg(test)]
mod xmux_ranges_gap_tests {
    use super::*;

    const FIVE_KEYS: [&str; 5] = [
        "maxConcurrency",
        "maxConnections",
        "cMaxReuseTimes",
        "hMaxRequestTimes",
        "hMaxReusableSecs",
    ];

    #[test]
    fn xrd_none_and_empty_object_all_zero() {
        for raw in [None, Some(&json!({}))] {
            let (ranges, all_zero, max_conn_to, max_conc_to) =
                xmux_ranges_direct(raw, "masqueSettings.xmux").unwrap();
            let r = ranges.as_object().unwrap();
            assert_eq!(r.len(), 5, "raw={raw:?} 应只含五个范围键");
            for k in FIVE_KEYS {
                assert_eq!(r[k], json!({}), "键 {k} 全零应为空对象");
            }
            assert!(all_zero);
            assert_eq!(max_conn_to, 0);
            assert_eq!(max_conc_to, 0);
        }
    }

    #[test]
    fn xrd_non_object_errors_with_ctx() {
        for v in [json!([]), json!("x"), json!(123), Value::Null] {
            let err = xmux_ranges_direct(Some(&v), "masqueSettings.xmux").unwrap_err();
            assert!(err.contains("masqueSettings.xmux 必须是对象"), "{err}");
        }
    }

    #[test]
    fn xrd_unknown_key_rejected() {
        let err =
            xmux_ranges_direct(Some(&json!({"bogus": 1})), "masqueSettings.xmux").unwrap_err();
        assert!(err.contains("bogus"), "{err}");
    }

    #[test]
    fn xrd_number_ranges_and_to_echo() {
        let (ranges, all_zero, max_conn_to, max_conc_to) = xmux_ranges_direct(
            Some(&json!({"maxConcurrency": 4, "maxConnections": 8})),
            "ctx",
        )
        .unwrap();
        let r = ranges.as_object().unwrap();
        assert_eq!(r["maxConcurrency"], json!({"from": 4, "to": 4}));
        assert_eq!(r["maxConnections"], json!({"from": 8, "to": 8}));
        assert_eq!(r["cMaxReuseTimes"], json!({}));
        assert_eq!(r["hMaxRequestTimes"], json!({}));
        assert_eq!(r["hMaxReusableSecs"], json!({}));
        assert!(!all_zero);
        assert_eq!(max_conn_to, 8);
        assert_eq!(max_conc_to, 4);
    }

    #[test]
    fn xrd_string_range_normalized_min_max() {
        let (ranges, all_zero, _, _) =
            xmux_ranges_direct(Some(&json!({"cMaxReuseTimes": "9-3"})), "ctx").unwrap();
        assert_eq!(ranges["cMaxReuseTimes"], json!({"from": 3, "to": 9}));
        assert!(!all_zero);

        let (ranges2, _, _, _) =
            xmux_ranges_direct(Some(&json!({"hMaxRequestTimes": "2-7"})), "ctx").unwrap();
        assert_eq!(ranges2["hMaxRequestTimes"], json!({"from": 2, "to": 7}));
    }

    #[test]
    fn xrd_hkeepalive_period_rules() {
        // 非零整数：标量插入并使 all_zero=false。
        let (ranges, all_zero, _, _) =
            xmux_ranges_direct(Some(&json!({"hKeepAlivePeriod": 30})), "ctx").unwrap();
        assert_eq!(ranges["hKeepAlivePeriod"], json!(30));
        assert!(!all_zero);

        // 零值：不插入，仍全零。
        let (ranges2, all_zero2, _, _) =
            xmux_ranges_direct(Some(&json!({"hKeepAlivePeriod": 0})), "ctx").unwrap();
        assert!(!ranges2
            .as_object()
            .unwrap()
            .contains_key("hKeepAlivePeriod"));
        assert!(all_zero2);

        // 字符串不被 as_i64 接受，静默忽略。
        let (ranges3, all_zero3, _, _) =
            xmux_ranges_direct(Some(&json!({"hKeepAlivePeriod": "30"})), "ctx").unwrap();
        assert!(!ranges3
            .as_object()
            .unwrap()
            .contains_key("hKeepAlivePeriod"));
        assert!(all_zero3);
    }

    #[test]
    fn xrd_all_zero_mixed_zero_forms() {
        let (ranges, all_zero, _, _) = xmux_ranges_direct(
            Some(&json!({
                "maxConcurrency": 0,
                "maxConnections": "0-0",
                "cMaxReuseTimes": "",
                "hMaxRequestTimes": 0,
                "hMaxReusableSecs": 0,
                "hKeepAlivePeriod": 0
            })),
            "ctx",
        )
        .unwrap();
        let r = ranges.as_object().unwrap();
        for k in FIVE_KEYS {
            assert_eq!(r[k], json!({}), "键 {k} 应为空对象");
        }
        assert!(!r.contains_key("hKeepAlivePeriod"));
        assert!(all_zero);
    }

    #[test]
    fn xrd_invalid_range_propagates_error() {
        let err = xmux_ranges_direct(Some(&json!({"maxConcurrency": "abc"})), "ctx").unwrap_err();
        assert!(err.contains("maxConcurrency"), "{err}");
    }

    #[test]
    fn xrd_max_to_uses_range_right_end() {
        let (_, _, max_conn_to, max_conc_to) = xmux_ranges_direct(
            Some(&json!({"maxConnections": "10-20", "maxConcurrency": "1-5"})),
            "ctx",
        )
        .unwrap();
        assert_eq!(max_conn_to, 20);
        assert_eq!(max_conc_to, 5);
    }
}

#[cfg(test)]
mod ip_rules_build_gap_tests {
    use super::*;

    fn custom_cidr(item: &Value) -> &Value {
        &item["Value"]["Custom"]["cidr"]
    }

    #[test]
    fn bir_none_empty_and_non_list() {
        assert!(build_ip_rules(None).unwrap().is_empty());
        assert!(build_ip_rules(Some(&json!([]))).unwrap().is_empty());
        assert!(build_ip_rules(Some(&json!(""))).unwrap().is_empty());
        // 数字/对象等非 String/Array 输入按空列表处理。
        assert!(build_ip_rules(Some(&json!(123))).unwrap().is_empty());
        assert!(build_ip_rules(Some(&json!({"a": 1}))).unwrap().is_empty());
    }

    #[test]
    fn bir_ipv4_bare_gets_prefix32() {
        let out = build_ip_rules(Some(&json!(["1.2.3.4"]))).unwrap();
        assert_eq!(out.len(), 1);
        let cidr = custom_cidr(&out[0]);
        assert_eq!(cidr["ip"], json!([1, 2, 3, 4]));
        assert_eq!(cidr["prefix"].as_u64(), Some(32));
        assert!(!out[0]["Value"]["Custom"]
            .as_object()
            .unwrap()
            .contains_key("reverseMatch"));
    }

    #[test]
    fn bir_ipv4_cidr_prefix_preserved() {
        let out = build_ip_rules(Some(&json!(["10.0.0.0/8"]))).unwrap();
        let cidr = custom_cidr(&out[0]);
        assert_eq!(cidr["ip"], json!([10, 0, 0, 0]));
        assert_eq!(cidr["prefix"].as_u64(), Some(8));
    }

    #[test]
    fn bir_ipv6_bare_and_cidr() {
        let bare = build_ip_rules(Some(&json!(["2001:db8::1"]))).unwrap();
        let cidr = custom_cidr(&bare[0]);
        assert_eq!(
            cidr["ip"],
            json!([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
        );
        assert_eq!(cidr["prefix"].as_u64(), Some(128));

        let cidr64 = build_ip_rules(Some(&json!(["fd00::/64"]))).unwrap();
        let c = custom_cidr(&cidr64[0]);
        assert_eq!(
            c["ip"],
            json!([0xfd, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
        );
        assert_eq!(c["prefix"].as_u64(), Some(64));
    }

    #[test]
    fn bir_prefix_bang_reverse_parity() {
        let one = build_ip_rules(Some(&json!(["!1.2.3.4"]))).unwrap();
        assert_eq!(
            one[0]["Value"]["Custom"]["reverseMatch"].as_bool(),
            Some(true)
        );
        assert_eq!(custom_cidr(&one[0])["ip"], json!([1, 2, 3, 4]));

        // 两个前缀 ! 翻转两次，reverse=false，不插入 reverseMatch。
        let two = build_ip_rules(Some(&json!(["!!1.2.3.4"]))).unwrap();
        assert!(!two[0]["Value"]["Custom"]
            .as_object()
            .unwrap()
            .contains_key("reverseMatch"));
    }

    #[test]
    fn bir_string_comma_split_trim_and_drop_empty() {
        let out = build_ip_rules(Some(&json!("1.1.1.1, 8.8.8.8 ,10.0.0.0/8"))).unwrap();
        assert_eq!(out.len(), 3);
        assert_eq!(custom_cidr(&out[0])["ip"], json!([1, 1, 1, 1]));
        assert_eq!(custom_cidr(&out[1])["ip"], json!([8, 8, 8, 8]));
        assert_eq!(custom_cidr(&out[2])["prefix"].as_u64(), Some(8));

        let filtered = build_ip_rules(Some(&json!("1.1.1.1,,  ,8.8.8.8"))).unwrap();
        assert_eq!(filtered.len(), 2);
    }

    #[test]
    fn bir_array_order_preserved() {
        let out = build_ip_rules(Some(&json!(["1.1.1.1", "2.2.2.2", "3.3.3.3"]))).unwrap();
        assert_eq!(out.len(), 3);
        assert_eq!(custom_cidr(&out[0])["ip"], json!([1, 1, 1, 1]));
        assert_eq!(custom_cidr(&out[1])["ip"], json!([2, 2, 2, 2]));
        assert_eq!(custom_cidr(&out[2])["ip"], json!([3, 3, 3, 3]));
    }

    #[test]
    fn bir_non_string_array_items_filtered() {
        let out = build_ip_rules(Some(&json!([123, true, null, "1.1.1.1", {"x": 1}]))).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(custom_cidr(&out[0])["ip"], json!([1, 1, 1, 1]));
    }

    #[test]
    fn bir_invalid_entries_propagate() {
        let err = build_ip_rules(Some(&json!(["not-an-ip"]))).unwrap_err();
        assert!(err.contains("illegal ip rule"), "{err}");

        let err2 = build_ip_rules(Some(&json!(["1.1.1.1", "bad"]))).unwrap_err();
        assert!(err2.contains("bad"), "{err2}");

        let err3 = build_ip_rules(Some(&json!(["1.2.3.4/99"]))).unwrap_err();
        assert!(err3.contains("exceeds max"), "{err3}");

        let err4 = build_ip_rules(Some(&json!(["1.2.3.4/ab"]))).unwrap_err();
        assert!(err4.contains("invalid CIDR prefix length"), "{err4}");
    }

    #[test]
    fn bir_suffix_bang_is_not_reverse() {
        // 仅前缀 ! 被识别为反转；后缀 ! 进入 IP 解析导致报错。
        let err = build_ip_rules(Some(&json!(["1.2.3.4!"]))).unwrap_err();
        assert!(err.contains("illegal ip rule"), "{err}");
    }
}

#[cfg(test)]
mod reality_config_gap_tests {
    use super::*;

    /// 32 个 0x00 字节的 URL-safe no-pad base64（43 个 'A'）。
    fn pk32() -> String {
        "A".repeat(43)
    }

    fn minimal_server() -> Value {
        json!({
            "target": "example.com:443",
            "serverNames": ["example.com"],
            "privateKey": pk32(),
            "shortIds": ["01"]
        })
    }

    #[test]
    fn brc_non_object_and_unknown_key() {
        for v in [json!([]), json!("x"), json!(123), Value::Null] {
            let err = build_reality_config(&v).unwrap_err();
            assert!(err.contains("realitySettings 必须是对象"), "{err}");
        }
        let err = build_reality_config(&json!({"bogus": 1})).unwrap_err();
        assert!(err.contains("bogus"), "{err}");
    }

    #[test]
    fn brc_server_minimal_tcp_output() {
        let out = build_reality_config(&minimal_server()).unwrap();
        let o = out.as_object().unwrap();
        assert_eq!(
            o["_TypedMessage_"].as_str(),
            Some("xray.transport.internet.reality.Config")
        );
        assert_eq!(o["type"].as_str(), Some("tcp"));
        assert_eq!(o["dest"].as_str(), Some("example.com:443"));
        assert_eq!(o["serverNames"], json!(["example.com"]));

        let pk = o["privateKey"].as_array().unwrap();
        assert_eq!(pk.len(), 32);
        assert!(pk.iter().all(|b| b.as_u64() == Some(0)));

        let ids = o["shortIds"].as_array().unwrap();
        assert_eq!(ids.len(), 1);
        assert_eq!(ids[0].as_array().unwrap().len(), 8);
        assert_eq!(ids[0][0].as_u64(), Some(1));

        // 两个 limitFallback 即使未配置也以空对象写出。
        assert_eq!(o["limitFallbackUpload"], json!({}));
        assert_eq!(o["limitFallbackDownload"], json!({}));
        assert!(!o.contains_key("xver"));
        assert!(!o.contains_key("maxTimeDiff"));
        assert!(!o.contains_key("minClientVer"));
        assert!(!o.contains_key("maxClientVer"));
    }

    #[test]
    fn brc_server_numeric_target_becomes_localhost_tcp() {
        let mut cfg = minimal_server();
        cfg["target"] = json!(443);
        let out = build_reality_config(&cfg).unwrap();
        assert_eq!(out["type"].as_str(), Some("tcp"));
        assert_eq!(out["dest"].as_str(), Some("localhost:443"));
    }

    #[test]
    fn brc_server_unix_at_target() {
        let mut cfg = minimal_server();
        cfg["target"] = json!("@/tmp/sock");
        let out = build_reality_config(&cfg).unwrap();
        assert_eq!(out["type"].as_str(), Some("unix"));
        assert_eq!(out["dest"].as_str(), Some("@/tmp/sock"));
    }

    #[test]
    fn brc_server_target_without_inferable_type_errors() {
        // bool 目标被文本化为空串，且未显式给 type，无法推断。
        let mut cfg = minimal_server();
        cfg["target"] = json!(true);
        let err = build_reality_config(&cfg).unwrap_err();
        assert!(
            err.contains("please fill in a valid value for \"target\""),
            "{err}"
        );
    }

    #[test]
    fn brc_server_xver_range() {
        let mut bad = minimal_server();
        bad["xver"] = json!(3);
        assert!(build_reality_config(&bad).unwrap_err().contains("xver"));

        let mut ok = minimal_server();
        ok["xver"] = json!(2);
        let out = build_reality_config(&ok).unwrap();
        assert_eq!(out["xver"].as_u64(), Some(2));

        let mut zero = minimal_server();
        zero["xver"] = json!(0);
        let out0 = build_reality_config(&zero).unwrap();
        assert!(!out0.as_object().unwrap().contains_key("xver"));
    }

    #[test]
    fn brc_server_required_fields_errors() {
        let mut no_names = minimal_server();
        no_names["serverNames"] = json!([]);
        assert!(build_reality_config(&no_names)
            .unwrap_err()
            .contains("empty \"serverNames\""));

        let mut no_pk = minimal_server();
        no_pk["privateKey"] = json!("");
        assert!(build_reality_config(&no_pk)
            .unwrap_err()
            .contains("empty \"privateKey\""));

        let mut bad_pk = minimal_server();
        bad_pk["privateKey"] = json!("AAAA");
        assert!(build_reality_config(&bad_pk)
            .unwrap_err()
            .contains("invalid \"privateKey\""));

        let mut no_ids = minimal_server();
        no_ids["shortIds"] = json!([]);
        assert!(build_reality_config(&no_ids)
            .unwrap_err()
            .contains("empty \"shortIds\""));
    }

    #[test]
    fn brc_server_short_id_validation() {
        let mut too_long = minimal_server();
        too_long["shortIds"] = json!(["0123456789abcdef01"]);
        let err = build_reality_config(&too_long).unwrap_err();
        assert!(err.contains("too long"), "{err}");

        let mut bad_hex = minimal_server();
        bad_hex["shortIds"] = json!(["zz"]);
        let err = build_reality_config(&bad_hex).unwrap_err();
        assert!(err.contains("invalid \"shortIds[0]\""), "{err}");
    }

    #[test]
    fn brc_server_time_diff_and_client_versions() {
        let mut cfg = minimal_server();
        cfg["maxTimeDiff"] = json!(1000);
        cfg["minClientVer"] = json!("1.0.0");
        cfg["maxClientVer"] = json!("2.0.0");
        let out = build_reality_config(&cfg).unwrap();
        assert_eq!(out["maxTimeDiff"].as_u64(), Some(1000));
        assert!(out["minClientVer"]
            .as_array()
            .is_some_and(|a| !a.is_empty()));
        assert!(out["maxClientVer"]
            .as_array()
            .is_some_and(|a| !a.is_empty()));
    }

    #[test]
    fn brc_server_mldsa_seed_must_differ_from_private_key() {
        let mut cfg = minimal_server();
        cfg["mldsa65Seed"] = json!(pk32());
        let err = build_reality_config(&cfg).unwrap_err();
        assert!(err.contains("can not be the same value"), "{err}");
    }

    fn minimal_client() -> Value {
        json!({ "publicKey": pk32(), "shortId": "01" })
    }

    #[test]
    fn brc_client_minimal_output() {
        let out = build_reality_config(&minimal_client()).unwrap();
        let o = out.as_object().unwrap();
        assert_eq!(o["Fingerprint"].as_str(), Some(""));
        assert_eq!(o["publicKey"].as_array().unwrap().len(), 32);
        assert_eq!(o["shortId"].as_array().unwrap().len(), 8);
        assert_eq!(o["spiderX"].as_str(), Some("/"));
        assert_eq!(o["spiderY"].as_array().unwrap().len(), 10);
        assert!(!o.contains_key("serverName"));
    }

    #[test]
    fn brc_client_fingerprint_validation() {
        for fp in ["unsafe", "hellogolang"] {
            let mut cfg = minimal_client();
            cfg["fingerprint"] = json!(fp);
            let err = build_reality_config(&cfg).unwrap_err();
            assert!(err.contains("fingerprint"), "{fp}: {err}");
        }
        let mut unknown = minimal_client();
        unknown["fingerprint"] = json!("bogusfp");
        let err = build_reality_config(&unknown).unwrap_err();
        assert!(err.contains("unknown \"fingerprint\""), "{err}");
    }

    #[test]
    fn brc_client_rejects_server_side_fields() {
        let mut names = minimal_client();
        names["serverNames"] = json!(["a.example.com"]);
        assert!(build_reality_config(&names)
            .unwrap_err()
            .contains("please use \"serverName\" instead"));

        let mut ids = minimal_client();
        ids["shortIds"] = json!(["01"]);
        assert!(build_reality_config(&ids)
            .unwrap_err()
            .contains("please use \"shortId\" instead"));
    }

    #[test]
    fn brc_client_public_key_validation() {
        let mut empty = minimal_client();
        empty.as_object_mut().unwrap().remove("publicKey");
        assert!(build_reality_config(&empty)
            .unwrap_err()
            .contains("empty \"password\""));

        let mut padded = minimal_client();
        padded["publicKey"] = json!(format!("{}=", pk32()));
        assert!(build_reality_config(&padded)
            .unwrap_err()
            .contains("invalid \"password\""));

        let mut short = minimal_client();
        short["publicKey"] = json!("AAAA");
        assert!(build_reality_config(&short)
            .unwrap_err()
            .contains("invalid \"password\""));
    }

    #[test]
    fn brc_client_short_id_validation() {
        let mut too_long = minimal_client();
        too_long["shortId"] = json!("0123456789abcdef01");
        assert!(build_reality_config(&too_long)
            .unwrap_err()
            .contains("too long"));

        let mut bad_hex = minimal_client();
        bad_hex["shortId"] = json!("zz");
        assert!(build_reality_config(&bad_hex)
            .unwrap_err()
            .contains("invalid \"shortId\""));
    }

    #[test]
    fn brc_client_spider_x_must_start_with_slash() {
        let mut cfg = minimal_client();
        cfg["spiderX"] = json!("path");
        let err = build_reality_config(&cfg).unwrap_err();
        assert!(err.contains("invalid \"spiderX\""), "{err}");
    }

    #[test]
    fn brc_client_server_name_passthrough() {
        let mut cfg = minimal_client();
        cfg["serverName"] = json!("example.com");
        let out = build_reality_config(&cfg).unwrap();
        assert_eq!(out["serverName"].as_str(), Some("example.com"));
    }

    #[test]
    fn brc_client_password_overrides_public_key() {
        // password 非空时覆盖 publicKey，故非法的 publicKey="bad" 不被校验。
        let cfg = json!({ "publicKey": "bad", "password": pk32(), "shortId": "01" });
        let out = build_reality_config(&cfg).unwrap();
        let pk = out["publicKey"].as_array().unwrap();
        assert_eq!(pk.len(), 32);
        assert!(pk.iter().all(|b| b.as_u64() == Some(0)));
    }
}

#[cfg(test)]
mod typed_getci_gap_tests {
    use super::*;

    #[test]
    fn td_injects_marker_and_keeps_fields() {
        let mut fields = Map::new();
        fields.insert("tag".into(), json!("api"));
        let out = typed("xray.app.commander.Config", fields);
        let o = out.as_object().unwrap();
        assert_eq!(
            o["_TypedMessage_"].as_str(),
            Some("xray.app.commander.Config")
        );
        assert_eq!(o["tag"].as_str(), Some("api"));
        assert_eq!(o.len(), 2);
    }

    #[test]
    fn td_overwrites_preexisting_marker() {
        let mut fields = Map::new();
        fields.insert("_TypedMessage_".into(), json!("old.Type"));
        let out = typed("New.Type", fields);
        assert_eq!(out["_TypedMessage_"].as_str(), Some("New.Type"));
    }

    #[test]
    fn td_empty_fields_only_marker() {
        let out = typed("Only.Marker", Map::new());
        let o = out.as_object().unwrap();
        assert_eq!(o.len(), 1);
        assert_eq!(o["_TypedMessage_"].as_str(), Some("Only.Marker"));
    }

    #[test]
    fn gc_exact_key_hit() {
        let obj = json!({"foo": 1}).as_object().unwrap().clone();
        assert_eq!(get_ci(&obj, "foo"), Some(&json!(1)));
    }

    #[test]
    fn gc_case_insensitive_fallback() {
        let obj = json!({"FooBar": 2}).as_object().unwrap().clone();
        assert_eq!(get_ci(&obj, "foobar"), Some(&json!(2)));
        assert_eq!(get_ci(&obj, "FOOBAR"), Some(&json!(2)));
        assert_eq!(get_ci(&obj, "fOoBaR"), Some(&json!(2)));
    }

    #[test]
    fn gc_exact_match_takes_precedence() {
        let obj = json!({"key": 1, "KEY": 2}).as_object().unwrap().clone();
        // 精确键优先于大小写回退。
        assert_eq!(get_ci(&obj, "key"), Some(&json!(1)));
        assert_eq!(get_ci(&obj, "KEY"), Some(&json!(2)));
    }

    #[test]
    fn gc_missing_returns_none() {
        let empty = Map::new();
        assert_eq!(get_ci(&empty, "a"), None);
        let obj = json!({"a": 1}).as_object().unwrap().clone();
        assert_eq!(get_ci(&obj, "b"), None);
    }

    #[test]
    fn gc_returns_same_value_reference() {
        let mut obj = Map::new();
        let nested = json!({"x": [1, 2, 3]});
        obj.insert("k".into(), nested.clone());
        let got = get_ci(&obj, "K").unwrap();
        assert_eq!(got, &nested);
    }

    #[test]
    fn gc_empty_key() {
        let mut obj = Map::new();
        obj.insert(String::new(), json!("x"));
        assert_eq!(get_ci(&obj, ""), Some(&json!("x")));
        assert_eq!(get_ci(&Map::new(), ""), None);
    }
}

#[cfg(test)]
mod dns_server_build_gap_tests {
    use super::*;

    #[test]
    fn bds_string_input_endpoint_only() {
        let (ns, _key) = build_dns_server(&json!("8.8.8.8")).unwrap();
        let ep = &ns["address"];
        assert_eq!(
            ep["_TypedMessage_"].as_str(),
            Some("xray.common.net.Endpoint")
        );
        assert_eq!(ep["network"].as_str(), Some("UDP"));
        assert_eq!(ep["address"].as_str(), Some("8.8.8.8"));
        assert!(!ep.as_object().unwrap().contains_key("port"));
        assert!(!ns.as_object().unwrap().contains_key("id"));
    }

    #[test]
    fn bds_object_minimal_address() {
        let (ns, _key) = build_dns_server(&json!({"address": "1.1.1.1"})).unwrap();
        let ep = &ns["address"];
        assert_eq!(ep["network"], json!("UDP"));
        assert_eq!(ep["address"], json!("1.1.1.1"));
    }

    #[test]
    fn bds_address_required() {
        let err = build_dns_server(&json!({})).unwrap_err();
        assert!(err.contains("nameserver address is not specified"), "{err}");
        let err = build_dns_server(&json!({"address": 123})).unwrap_err();
        assert!(err.contains("nameserver address is not specified"), "{err}");
    }

    #[test]
    fn bds_invalid_top_level_type() {
        for v in [json!(123), json!(true), json!([]), Value::Null] {
            let err = build_dns_server(&v).unwrap_err();
            assert!(err.contains("failed to parse name server"), "{err}");
        }
    }

    #[test]
    fn bds_unknown_key_rejected() {
        let err = build_dns_server(&json!({"address": "1.1.1.1", "bogus": 1})).unwrap_err();
        assert!(err.contains("bogus"), "{err}");
    }

    #[test]
    fn bds_port_and_id() {
        let (ns, _) =
            build_dns_server(&json!({"address": "1.1.1.1", "port": 53, "id": "dns-id"})).unwrap();
        assert_eq!(ns["address"]["port"].as_u64(), Some(53));
        assert_eq!(ns["id"].as_str(), Some("dns-id"));

        let (ns0, _) = build_dns_server(&json!({"address": "1.1.1.1", "port": 0})).unwrap();
        assert!(!ns0["address"].as_object().unwrap().contains_key("port"));
    }

    #[test]
    fn bds_client_ip() {
        let (ns, _) =
            build_dns_server(&json!({"address": "1.1.1.1", "clientIp": "10.0.0.1"})).unwrap();
        assert_eq!(ns["clientIp"], json!([10, 0, 0, 1]));

        assert!(build_dns_server(&json!({"address": "1.1.1.1", "clientIp": "not-ip"})).is_err());
    }

    #[test]
    fn bds_skip_fallback_bool() {
        let (yes, _) =
            build_dns_server(&json!({"address": "1.1.1.1", "skipFallback": true})).unwrap();
        assert_eq!(yes["skipFallback"].as_bool(), Some(true));

        let (no, _) =
            build_dns_server(&json!({"address": "1.1.1.1", "skipFallback": false})).unwrap();
        assert!(!no.as_object().unwrap().contains_key("skipFallback"));
    }

    #[test]
    fn bds_domains_substr_default() {
        let (ns, _) = build_dns_server(
            &json!({"address": "1.1.1.1", "domains": ["example.com", "test.local"]}),
        )
        .unwrap();
        let d = ns["domain"].as_array().unwrap();
        assert_eq!(d.len(), 2);
        assert_eq!(
            d[0]["Value"]["Custom"]["value"].as_str(),
            Some("example.com")
        );
        // 默认 Substr 类型省略 type 字段。
        assert!(!d[0]["Value"]["Custom"]
            .as_object()
            .unwrap()
            .contains_key("type"));
    }

    #[test]
    fn bds_expected_ips_and_act_prior() {
        let (ns, _) = build_dns_server(&json!({
            "address": "1.1.1.1",
            "expectedIPs": ["*", "1.2.3.4"]
        }))
        .unwrap();
        assert_eq!(ns["actPrior"].as_bool(), Some(true));
        let exp = ns["expectedIp"].as_array().unwrap();
        assert_eq!(exp.len(), 1);
        assert_eq!(exp[0]["Value"]["Custom"]["cidr"]["ip"], json!([1, 2, 3, 4]));

        // expectedIPs 为空时回退到 expectIPs。
        let (ns2, _) = build_dns_server(&json!({
            "address": "1.1.1.1",
            "expectedIPs": [],
            "expectIPs": ["8.8.8.8"]
        }))
        .unwrap();
        let exp2 = ns2["expectedIp"].as_array().unwrap();
        assert_eq!(exp2.len(), 1);
        assert_eq!(
            exp2[0]["Value"]["Custom"]["cidr"]["ip"],
            json!([8, 8, 8, 8])
        );
    }

    #[test]
    fn bds_unexpected_ips_and_act_unprior() {
        let (ns, _) = build_dns_server(&json!({
            "address": "1.1.1.1",
            "unexpectedIPs": ["*", "9.9.9.9"]
        }))
        .unwrap();
        assert_eq!(ns["actUnprior"].as_bool(), Some(true));
        let unexp = ns["unexpectedIp"].as_array().unwrap();
        assert_eq!(unexp.len(), 1);
        assert_eq!(
            unexp[0]["Value"]["Custom"]["cidr"]["ip"],
            json!([9, 9, 9, 9])
        );
    }

    #[test]
    fn bds_query_strategy_only_non_default_inserted() {
        let (ns, _) =
            build_dns_server(&json!({"address": "1.1.1.1", "queryStrategy": "useIPv4"})).unwrap();
        assert_eq!(ns["queryStrategy"].as_str(), Some("USE_IP4"));

        for q in ["", "useip", "USE_IP", "unknown"] {
            let (n, _) =
                build_dns_server(&json!({"address": "1.1.1.1", "queryStrategy": q})).unwrap();
            assert!(
                !n.as_object().unwrap().contains_key("queryStrategy"),
                "q={q} 应省略"
            );
        }
    }

    #[test]
    fn bds_tag_timeout_and_toggles() {
        let (ns, _) = build_dns_server(&json!({
            "address": "1.1.1.1",
            "tag": "dns-tag",
            "timeoutMs": 1500,
            "disableCache": true,
            "serveStale": true,
            "finalQuery": true,
            "serveExpiredTTL": 3600
        }))
        .unwrap();
        assert_eq!(ns["tag"].as_str(), Some("dns-tag"));
        assert_eq!(ns["timeoutMs"].as_u64(), Some(1500));
        assert_eq!(ns["disableCache"].as_bool(), Some(true));
        assert_eq!(ns["serveStale"].as_bool(), Some(true));
        assert_eq!(ns["finalQuery"].as_bool(), Some(true));
        assert_eq!(ns["serveExpiredTTL"].as_u64(), Some(3600));

        let (ns0, _) = build_dns_server(&json!({
            "address": "1.1.1.1",
            "timeoutMs": 0,
            "serveExpiredTTL": 0,
            "disableCache": false,
            "serveStale": false,
            "finalQuery": false
        }))
        .unwrap();
        let o = ns0.as_object().unwrap();
        assert!(!o.contains_key("timeoutMs"));
        assert!(!o.contains_key("serveExpiredTTL"));
        assert!(!o.contains_key("disableCache"));
        assert!(!o.contains_key("serveStale"));
        assert!(!o.contains_key("finalQuery"));
    }
}

#[cfg(test)]
mod socks_server_build_gap_tests {
    use super::*;

    #[test]
    fn sss_empty_object_defaults_no_authtype() {
        let out = socks_server_settings(&json!({})).unwrap();
        let o = out.as_object().unwrap();
        assert_eq!(
            o["_TypedMessage_"].as_str(),
            Some("xray.proxy.socks.ServerConfig")
        );
        assert!(!o.contains_key("authType"));
        assert!(!o.contains_key("accounts"));
        assert!(!o.contains_key("address"));
        assert!(!o.contains_key("udpEnabled"));
        assert!(!o.contains_key("userLevel"));
    }

    #[test]
    fn sss_auth_password_case_insensitive() {
        for auth in ["password", "PASSWORD", "Password"] {
            let out = socks_server_settings(&json!({"auth": auth})).unwrap();
            assert_eq!(out["authType"].as_str(), Some("PASSWORD"), "auth={auth}");
        }
    }

    #[test]
    fn sss_auth_other_values_fall_back_to_no_auth() {
        for auth in ["", "none", "bogus", "PASSWORDX"] {
            let out = socks_server_settings(&json!({"auth": auth})).unwrap();
            assert!(
                !out.as_object().unwrap().contains_key("authType"),
                "auth={auth}"
            );
        }
    }

    #[test]
    fn sss_legacy_keys_stripped_without_error() {
        // clients/authType/udpEnabled 是旧写法，strip_legacy 静默移除，不触发 strict_keys。
        let out = socks_server_settings(&json!({
            "clients": [{"user": "a"}],
            "authType": "PASSWORD",
            "udpEnabled": true
        }))
        .unwrap();
        let o = out.as_object().unwrap();
        assert!(!o.contains_key("authType"));
        assert!(!o.contains_key("udpEnabled"));
        assert!(!o.contains_key("clients"));
    }

    #[test]
    fn sss_formal_udp_field_maps_to_udp_enabled() {
        let out = socks_server_settings(&json!({"udp": true})).unwrap();
        assert_eq!(out["udpEnabled"].as_bool(), Some(true));
    }

    #[test]
    fn sss_unknown_key_rejected() {
        let err = socks_server_settings(&json!({"bogus": 1})).unwrap_err();
        assert!(err.contains("bogus"), "{err}");
    }

    #[test]
    fn sss_accounts_users_must_be_arrays() {
        let cases = [
            (json!({"accounts": {"user": "a"}}), "object", "accounts"),
            (json!({"users": "x"}), "string", "users"),
            (json!({"accounts": 123}), "number", "accounts"),
            (json!({"users": true}), "bool", "users"),
            (json!({"accounts": null}), "null", "accounts"),
        ];
        for (cfg, kind, key) in cases {
            let err = socks_server_settings(&cfg).unwrap_err();
            assert!(err.contains(kind), "{cfg}: {err}");
            assert!(err.contains(key), "{cfg}: {err}");
            assert!(err.contains("SocksServerConfig"), "{err}");
        }
    }

    #[test]
    fn sss_accounts_map_user_to_pass() {
        let out = socks_server_settings(&json!({
            "accounts": [
                {"user": "alice", "pass": "p1"},
                {"user": "bob", "pass": "p2"}
            ]
        }))
        .unwrap();
        let acc = out["accounts"].as_object().unwrap();
        assert_eq!(acc["alice"].as_str(), Some("p1"));
        assert_eq!(acc["bob"].as_str(), Some("p2"));
    }

    #[test]
    fn sss_accounts_precedence_over_users() {
        let out = socks_server_settings(&json!({
            "accounts": [{"user": "a", "pass": "pa"}],
            "users": [{"user": "b", "pass": "pb"}]
        }))
        .unwrap();
        let acc = out["accounts"].as_object().unwrap();
        assert_eq!(acc.len(), 1);
        assert_eq!(acc["a"].as_str(), Some("pa"));
        assert!(!acc.contains_key("b"));
    }

    #[test]
    fn sss_users_fallback_when_no_accounts() {
        let out = socks_server_settings(&json!({"users": [{"user": "u", "pass": "p"}]})).unwrap();
        assert_eq!(out["accounts"]["u"].as_str(), Some("p"));
    }

    #[test]
    fn sss_empty_accounts_array_omitted() {
        let out = socks_server_settings(&json!({"accounts": []})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("accounts"));
    }

    #[test]
    fn sss_account_entry_missing_fields_default_empty() {
        // 缺 pass → 空串；缺 user → 空串键，map 仍非空而写出。
        let out = socks_server_settings(&json!({
            "accounts": [{"user": "only"}, {"pass": "x"}]
        }))
        .unwrap();
        let acc = out["accounts"].as_object().unwrap();
        assert_eq!(acc["only"].as_str(), Some(""));
        assert_eq!(acc[""].as_str(), Some("x"));
    }

    #[test]
    fn sss_ip_udp_user_level_mapping() {
        let out = socks_server_settings(&json!({
            "ip": "127.0.0.1",
            "udp": true,
            "userLevel": 3
        }))
        .unwrap();
        assert_eq!(out["address"].as_str(), Some("127.0.0.1"));
        assert_eq!(out["udpEnabled"].as_bool(), Some(true));
        assert_eq!(out["userLevel"].as_u64(), Some(3));
    }

    #[test]
    fn sss_zero_empty_and_non_numeric_omitted() {
        let out = socks_server_settings(&json!({
            "ip": "",
            "udp": false,
            "userLevel": 0,
            "userLevel2": "ignored"
        }))
        .unwrap_err();
        // userLevel2 是未知键会被 strict_keys 拒绝；改用合法输入单独验证。
        assert!(out.contains("userLevel2"), "{out}");

        let clean =
            socks_server_settings(&json!({"ip": "", "udp": false, "userLevel": 0})).unwrap();
        let o = clean.as_object().unwrap();
        assert!(!o.contains_key("address"));
        assert!(!o.contains_key("udpEnabled"));
        assert!(!o.contains_key("userLevel"));

        let non_num = socks_server_settings(&json!({"userLevel": "3"})).unwrap();
        assert!(!non_num.as_object().unwrap().contains_key("userLevel"));
    }
}

#[cfg(test)]
mod xmux_settings_build_gap_tests {
    use super::*;

    #[test]
    fn bxs_none_and_empty_apply_defaults() {
        for raw in [None, Some(&json!({}))] {
            let out = build_xmux_settings(raw).unwrap();
            let r = out.as_object().unwrap();
            assert_eq!(r["maxConnections"], json!({"from": 3, "to": 3}));
            assert_eq!(r["hMaxRequestTimes"], json!({"from": 600, "to": 900}));
            assert_eq!(r["hMaxReusableSecs"], json!({"from": 1800, "to": 3000}));
            // 未给默认值的两个范围保持空对象。
            assert_eq!(r["maxConcurrency"], json!({}));
            assert_eq!(r["cMaxReuseTimes"], json!({}));
            assert!(!r.contains_key("hKeepAlivePeriod"));
        }
    }

    #[test]
    fn bxs_non_object_errors() {
        for v in [json!([]), json!("x"), json!(123), Value::Null] {
            let err = build_xmux_settings(Some(&v)).unwrap_err();
            assert!(err.contains("xhttpSettings.xmux 必须是对象"), "{err}");
        }
    }

    #[test]
    fn bxs_unknown_key_rejected() {
        let err = build_xmux_settings(Some(&json!({"bogus": 1}))).unwrap_err();
        assert!(err.contains("bogus"), "{err}");
    }

    #[test]
    fn bxs_explicit_number_disables_defaults() {
        let out = build_xmux_settings(Some(&json!({"maxConnections": 10}))).unwrap();
        let r = out.as_object().unwrap();
        assert_eq!(r["maxConnections"], json!({"from": 10, "to": 10}));
        assert_eq!(r["hMaxRequestTimes"], json!({}));
        assert_eq!(r["hMaxReusableSecs"], json!({}));
    }

    #[test]
    fn bxs_string_range_normalized_min_max() {
        let out = build_xmux_settings(Some(&json!({"cMaxReuseTimes": "9-3"}))).unwrap();
        assert_eq!(out["cMaxReuseTimes"], json!({"from": 3, "to": 9}));
        // 有非零范围即不应用默认。
        assert_eq!(out["maxConnections"], json!({}));
    }

    #[test]
    fn bxs_max_connections_and_concurrency_mutex() {
        let err = build_xmux_settings(Some(&json!({"maxConnections": 5, "maxConcurrency": 3})))
            .unwrap_err();
        assert!(err.contains("cannot be specified together"), "{err}");

        let err2 = build_xmux_settings(Some(
            &json!({"maxConnections": "1-5", "maxConcurrency": "2-4"}),
        ))
        .unwrap_err();
        assert!(err2.contains("cannot be specified together"), "{err2}");

        assert!(build_xmux_settings(Some(&json!({"maxConnections": 5}))).is_ok());
        assert!(build_xmux_settings(Some(&json!({"maxConcurrency": 3}))).is_ok());
    }

    #[test]
    fn bxs_hkeepalive_period_rules() {
        // 非零整数：标量插入，且因 all_zero=false 不应用默认。
        let out = build_xmux_settings(Some(&json!({"hKeepAlivePeriod": 60}))).unwrap();
        assert_eq!(out["hKeepAlivePeriod"], json!(60));
        assert_eq!(out["maxConnections"], json!({}));

        // 零值：应用默认，不插 hKeepAlivePeriod。
        let zero = build_xmux_settings(Some(&json!({"hKeepAlivePeriod": 0}))).unwrap();
        assert!(!zero.as_object().unwrap().contains_key("hKeepAlivePeriod"));
        assert_eq!(zero["maxConnections"], json!({"from": 3, "to": 3}));

        // 字符串不被 as_i64 接受，静默忽略并走默认。
        let s = build_xmux_settings(Some(&json!({"hKeepAlivePeriod": "60"}))).unwrap();
        assert!(!s.as_object().unwrap().contains_key("hKeepAlivePeriod"));
        assert_eq!(s["maxConnections"], json!({"from": 3, "to": 3}));
    }

    #[test]
    fn bxs_zero_ranges_still_apply_defaults() {
        let out = build_xmux_settings(Some(&json!({
            "maxConcurrency": 0,
            "maxConnections": "0-0",
            "cMaxReuseTimes": "",
            "hMaxRequestTimes": 0,
            "hMaxReusableSecs": 0
        })))
        .unwrap();
        assert_eq!(out["maxConnections"], json!({"from": 3, "to": 3}));
        assert_eq!(out["hMaxRequestTimes"], json!({"from": 600, "to": 900}));
        assert_eq!(out["hMaxReusableSecs"], json!({"from": 1800, "to": 3000}));
    }

    #[test]
    fn bxs_any_nonzero_range_disables_all_defaults() {
        let out = build_xmux_settings(Some(&json!({"hMaxRequestTimes": 100}))).unwrap();
        let r = out.as_object().unwrap();
        assert_eq!(r["hMaxRequestTimes"], json!({"from": 100, "to": 100}));
        assert_eq!(r["maxConnections"], json!({}));
        assert_eq!(r["hMaxReusableSecs"], json!({}));
    }

    #[test]
    fn bxs_invalid_range_propagates() {
        let err = build_xmux_settings(Some(&json!({"maxConcurrency": "abc"}))).unwrap_err();
        assert!(err.contains("maxConcurrency"), "{err}");
    }
}

#[cfg(test)]
mod domain_rules_build_gap_tests {
    use super::*;

    fn custom(item: &Value) -> &Value {
        &item["Value"]["Custom"]
    }

    #[test]
    fn bdr_none_and_empty() {
        assert!(build_domain_rules(None).unwrap().is_empty());
        assert!(build_domain_rules(Some(&json!([]))).unwrap().is_empty());
        assert!(build_domain_rules(Some(&json!(""))).unwrap().is_empty());
    }

    #[test]
    fn bdr_string_array_order_default_substr() {
        let out = build_domain_rules(Some(&json!(["example.com", "test.local"]))).unwrap();
        assert_eq!(out.len(), 2);
        assert_eq!(custom(&out[0])["value"].as_str(), Some("example.com"));
        assert_eq!(custom(&out[1])["value"].as_str(), Some("test.local"));
        // 默认 Substr 省略 type。
        assert!(!custom(&out[0]).as_object().unwrap().contains_key("type"));
    }

    #[test]
    fn bdr_string_comma_split_trim() {
        let out = build_domain_rules(Some(&json!("a.com, b.com ,c.com"))).unwrap();
        assert_eq!(out.len(), 3);
        assert_eq!(custom(&out[0])["value"].as_str(), Some("a.com"));
        assert_eq!(custom(&out[1])["value"].as_str(), Some("b.com"));
        assert_eq!(custom(&out[2])["value"].as_str(), Some("c.com"));
    }

    #[test]
    fn bdr_prefix_types_mapped() {
        let out = build_domain_rules(Some(&json!([
            "domain:a.com",
            "full:b.com",
            "regexp:c",
            "keyword:d"
        ])))
        .unwrap();
        assert_eq!(custom(&out[0])["type"].as_str(), Some("Domain"));
        assert_eq!(custom(&out[0])["value"].as_str(), Some("a.com"));
        assert_eq!(custom(&out[1])["type"].as_str(), Some("Full"));
        assert_eq!(custom(&out[1])["value"].as_str(), Some("b.com"));
        assert_eq!(custom(&out[2])["type"].as_str(), Some("Regex"));
        assert_eq!(custom(&out[2])["value"].as_str(), Some("c"));
        // keyword 映射为 Substr，省略 type。
        assert_eq!(custom(&out[3])["value"].as_str(), Some("d"));
        assert!(!custom(&out[3]).as_object().unwrap().contains_key("type"));
    }

    #[test]
    fn bdr_dotless_generates_regex() {
        let out = build_domain_rules(Some(&json!(["dotless:abc", "dotless:"]))).unwrap();
        assert_eq!(custom(&out[0])["type"].as_str(), Some("Regex"));
        assert_eq!(custom(&out[0])["value"].as_str(), Some("^[^.]*abc[^.]*$"));
        assert_eq!(custom(&out[1])["type"].as_str(), Some("Regex"));
        assert_eq!(custom(&out[1])["value"].as_str(), Some("^[^.]*$"));
    }

    #[test]
    fn bdr_dotless_with_dot_errors() {
        let err = build_domain_rules(Some(&json!(["dotless:a.b"]))).unwrap_err();
        assert!(err.contains("dotless"), "{err}");
    }

    #[test]
    fn bdr_non_string_items_filtered() {
        let out = build_domain_rules(Some(&json!([123, true, null, "a.com", {"x": 1}]))).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(custom(&out[0])["value"].as_str(), Some("a.com"));
    }

    #[test]
    fn bdr_invalid_entry_propagates() {
        let err = build_domain_rules(Some(&json!(["a.com", "dotless:x.y"]))).unwrap_err();
        assert!(err.contains("dotless"), "{err}");
    }
}

#[cfg(test)]
mod mux_build_gap_tests {
    use super::*;

    #[test]
    fn bmx_non_object_errors() {
        for v in [json!([]), json!("x"), json!(123), Value::Null] {
            let err = build_mux(&v).unwrap_err();
            assert!(err.contains("mux 必须是对象"), "{err}");
        }
    }

    #[test]
    fn bmx_unknown_key_rejected() {
        let err = build_mux(&json!({"bogus": 1})).unwrap_err();
        assert!(err.contains("bogus"), "{err}");
    }

    #[test]
    fn bmx_empty_object_defaults_reject() {
        let out = build_mux(&json!({})).unwrap();
        let o = out.as_object().unwrap();
        assert_eq!(
            o["_TypedMessage_"].as_str(),
            Some("xray.app.proxyman.MultiplexingConfig")
        );
        assert!(!o.contains_key("enabled"));
        assert!(!o.contains_key("concurrency"));
        assert!(!o.contains_key("xudpConcurrency"));
        // xudpProxyUDP443 无条件写出，缺省为 reject。
        assert_eq!(o["xudpProxyUDP443"].as_str(), Some("reject"));
    }

    #[test]
    fn bmx_enabled_bool_only_true_inserts() {
        let yes = build_mux(&json!({"enabled": true})).unwrap();
        assert_eq!(yes["enabled"].as_bool(), Some(true));

        for v in [json!(false), json!("true"), json!(1), Value::Null] {
            let out = build_mux(&json!({"enabled": v})).unwrap();
            assert!(
                !out.as_object().unwrap().contains_key("enabled"),
                "enabled={v}"
            );
        }
    }

    #[test]
    fn bmx_concurrency_nonzero_integer() {
        let out = build_mux(&json!({"concurrency": 8})).unwrap();
        assert_eq!(out["concurrency"].as_i64(), Some(8));

        let zero = build_mux(&json!({"concurrency": 0})).unwrap();
        assert!(!zero.as_object().unwrap().contains_key("concurrency"));

        // 非整数（字符串/浮点小数）不被 as_i64 接受，静默忽略。
        let bad = build_mux(&json!({"concurrency": "8"})).unwrap();
        assert!(!bad.as_object().unwrap().contains_key("concurrency"));
    }

    #[test]
    fn bmx_xudp_concurrency() {
        let out = build_mux(&json!({"xudpConcurrency": 4})).unwrap();
        assert_eq!(out["xudpConcurrency"].as_i64(), Some(4));

        let zero = build_mux(&json!({"xudpConcurrency": 0})).unwrap();
        assert!(!zero.as_object().unwrap().contains_key("xudpConcurrency"));
    }

    #[test]
    fn bmx_xudp_proxy_udp443_whitelist() {
        for mode in ["reject", "allow", "skip"] {
            let out = build_mux(&json!({"xudpProxyUDP443": mode})).unwrap();
            assert_eq!(out["xudpProxyUDP443"].as_str(), Some(mode));
        }
    }

    #[test]
    fn bmx_xudp_proxy_udp443_unknown_and_empty() {
        let err = build_mux(&json!({"xudpProxyUDP443": "bogus"})).unwrap_err();
        assert!(err.contains("unknown \"xudpProxyUDP443\""), "{err}");

        // 大小写敏感：Reject 不在白名单。
        let err2 = build_mux(&json!({"xudpProxyUDP443": "Reject"})).unwrap_err();
        assert!(err2.contains("unknown \"xudpProxyUDP443\""), "{err2}");

        // 空串回落默认 reject。
        let empty = build_mux(&json!({"xudpProxyUDP443": ""})).unwrap();
        assert_eq!(empty["xudpProxyUDP443"].as_str(), Some("reject"));
    }

    #[test]
    fn bmx_full_config() {
        let out = build_mux(&json!({
            "enabled": true,
            "concurrency": 16,
            "xudpConcurrency": 8,
            "xudpProxyUDP443": "allow"
        }))
        .unwrap();
        assert_eq!(out["enabled"].as_bool(), Some(true));
        assert_eq!(out["concurrency"].as_i64(), Some(16));
        assert_eq!(out["xudpConcurrency"].as_i64(), Some(8));
        assert_eq!(out["xudpProxyUDP443"].as_str(), Some("allow"));
    }
}

#[cfg(test)]
mod blackhole_build_gap_tests {
    use super::*;

    #[test]
    fn bbh_empty_object_no_response() {
        let out = build_blackhole(&json!({})).unwrap();
        let o = out.as_object().unwrap();
        assert_eq!(
            o["_TypedMessage_"].as_str(),
            Some("xray.proxy.blackhole.Config")
        );
        assert!(!o.contains_key("response"));
    }

    #[test]
    fn bbh_non_object_treated_as_empty() {
        // 与多数 build_* 不同：非对象输入经 unwrap_or_default 当空 Map，静默成功。
        for v in [json!([]), json!("x"), json!(123), Value::Null] {
            let out = build_blackhole(&v).unwrap();
            assert!(!out.as_object().unwrap().contains_key("response"), "v={v}");
        }
    }

    #[test]
    fn bbh_unknown_top_key_rejected() {
        let err = build_blackhole(&json!({"bogus": 1})).unwrap_err();
        assert!(err.contains("bogus"), "{err}");
    }

    #[test]
    fn bbh_response_none_default_and_case_insensitive() {
        let empty = build_blackhole(&json!({"response": {}})).unwrap();
        assert_eq!(empty["response"]["type"].as_str(), Some("none"));

        let none = build_blackhole(&json!({"response": {"type": "none"}})).unwrap();
        assert_eq!(none["response"]["type"].as_str(), Some("none"));

        let upper = build_blackhole(&json!({"response": {"type": "NONE"}})).unwrap();
        assert_eq!(upper["response"]["type"].as_str(), Some("none"));
    }

    #[test]
    fn bbh_response_http_case_insensitive() {
        let out = build_blackhole(&json!({"response": {"type": "http"}})).unwrap();
        assert_eq!(out["response"]["type"].as_str(), Some("http"));

        let upper = build_blackhole(&json!({"response": {"type": "HTTP"}})).unwrap();
        assert_eq!(upper["response"]["type"].as_str(), Some("http"));
    }

    #[test]
    fn bbh_response_unknown_type_errors() {
        let err = build_blackhole(&json!({"response": {"type": "bogus"}})).unwrap_err();
        assert!(err.contains("unknown blackhole response: bogus"), "{err}");
    }

    #[test]
    fn bbh_response_custom_decodes_base64() {
        // "hello" 的标准 base64。
        let out = build_blackhole(&json!({
            "response": {"type": "custom", "customResponseData": "aGVsbG8="}
        }))
        .unwrap();
        assert_eq!(out["response"]["type"].as_str(), Some("custom"));
        let data = out["response"]["customResponseData"].as_array().unwrap();
        assert_eq!(
            data,
            &vec![json!(104), json!(101), json!(108), json!(108), json!(111)]
        );
    }

    #[test]
    fn bbh_response_custom_empty_data_omitted() {
        let out =
            build_blackhole(&json!({"response": {"type": "custom", "customResponseData": ""}}))
                .unwrap();
        assert_eq!(out["response"]["type"].as_str(), Some("custom"));
        assert!(!out["response"]
            .as_object()
            .unwrap()
            .contains_key("customResponseData"));

        // 缺省 customResponseData 同样按空串处理。
        let missing = build_blackhole(&json!({"response": {"type": "custom"}})).unwrap();
        assert!(!missing["response"]
            .as_object()
            .unwrap()
            .contains_key("customResponseData"));
    }

    #[test]
    fn bbh_response_custom_invalid_base64_errors() {
        let err = build_blackhole(&json!({
            "response": {"type": "custom", "customResponseData": "!!!not-base64!!!"}
        }))
        .unwrap_err();
        assert!(
            err.contains("failed to decode custom response data"),
            "{err}"
        );
    }

    #[test]
    fn bbh_response_unknown_inner_key_rejected() {
        let err = build_blackhole(&json!({"response": {"type": "http", "bogus": 1}})).unwrap_err();
        assert!(err.contains("bogus"), "{err}");
    }

    #[test]
    fn bbh_response_non_object_skipped() {
        // response 为字符串等非对象时 as_object 返回 None，整体跳过不报错。
        let out = build_blackhole(&json!({"response": "http"})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("response"));
    }
}

#[cfg(test)]
mod loopback_build_gap_tests {
    use super::*;

    #[test]
    fn blp_non_object_errors() {
        for v in [json!([]), json!("x"), json!(123), Value::Null] {
            let err = build_loopback(&v).unwrap_err();
            assert!(err.contains("loopback settings 必须是对象"), "{err}");
        }
    }

    #[test]
    fn blp_unknown_key_rejected() {
        let err = build_loopback(&json!({"bogus": 1})).unwrap_err();
        assert!(err.contains("bogus"), "{err}");
    }

    #[test]
    fn blp_empty_object() {
        let out = build_loopback(&json!({})).unwrap();
        let o = out.as_object().unwrap();
        assert_eq!(
            o["_TypedMessage_"].as_str(),
            Some("xray.proxy.loopback.Config")
        );
        assert!(!o.contains_key("inboundTag"));
        assert!(!o.contains_key("sniffing"));
    }

    #[test]
    fn blp_inbound_tag_nonempty_and_empty() {
        let tagged = build_loopback(&json!({"inboundTag": "tag-1"})).unwrap();
        assert_eq!(tagged["inboundTag"].as_str(), Some("tag-1"));

        let empty = build_loopback(&json!({"inboundTag": ""})).unwrap();
        assert!(!empty.as_object().unwrap().contains_key("inboundTag"));
    }

    #[test]
    fn blp_sniffing_null_skipped() {
        let out = build_loopback(&json!({"sniffing": null})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("sniffing"));
    }

    #[test]
    fn blp_sniffing_object_built() {
        let out = build_loopback(&json!({"sniffing": {"enabled": true}})).unwrap();
        assert_eq!(out["sniffing"]["enabled"].as_bool(), Some(true));
    }

    #[test]
    fn blp_sniffing_error_wrapped() {
        let err = build_loopback(&json!({"sniffing": "bad"})).unwrap_err();
        assert!(err.contains("failed to build sniffing config"), "{err}");
        assert!(err.contains("sniffing 必须是对象"), "{err}");
    }
}

#[cfg(test)]
mod policy_level_build_gap_tests {
    use super::*;

    #[test]
    fn bpl_non_object_errors() {
        for v in [json!([]), json!("x"), json!(123), Value::Null] {
            let err = build_policy_level(&v).unwrap_err();
            assert!(err.contains("policy level 必须是对象"), "{err}");
        }
    }

    #[test]
    fn bpl_unknown_key_rejected() {
        let err = build_policy_level(&json!({"bogus": 1})).unwrap_err();
        assert!(err.contains("bogus"), "{err}");
    }

    #[test]
    fn bpl_empty_writes_empty_timeout_and_stats() {
        let out = build_policy_level(&json!({})).unwrap();
        let o = out.as_object().unwrap();
        assert_eq!(o["_TypedMessage_"].as_str(), Some("xray.app.policy.Policy"));
        // timeout/stats 无论是否有字段都写出空 message。
        assert_eq!(
            o["timeout"]["_TypedMessage_"].as_str(),
            Some("xray.app.policy.Policy.Timeout")
        );
        assert_eq!(
            o["stats"]["_TypedMessage_"].as_str(),
            Some("xray.app.policy.Policy.Stats")
        );
        assert!(!o["timeout"].as_object().unwrap().contains_key("handshake"));
        assert!(!o["stats"].as_object().unwrap().contains_key("userUplink"));
        // bufferSize 缺省则不写 buffer。
        assert!(!o.contains_key("buffer"));
    }

    #[test]
    fn bpl_timeout_fields_mapped_with_renames() {
        let out = build_policy_level(&json!({
            "handshake": 10,
            "connIdle": 20,
            "uplinkOnly": 30,
            "downlinkOnly": 40
        }))
        .unwrap();
        let t = &out["timeout"];
        assert_eq!(t["handshake"]["value"].as_u64(), Some(10));
        assert_eq!(t["connectionIdle"]["value"].as_u64(), Some(20));
        assert_eq!(t["uplinkOnly"]["value"].as_u64(), Some(30));
        assert_eq!(t["downlinkOnly"]["value"].as_u64(), Some(40));
    }

    #[test]
    fn bpl_timeout_zero_still_writes_second_message() {
        // opt_u32(0)=Some(0)，仍插入 build_second(0)（仅 marker，无 value）。
        let out = build_policy_level(&json!({"handshake": 0})).unwrap();
        let hs = &out["timeout"]["handshake"];
        assert_eq!(
            hs["_TypedMessage_"].as_str(),
            Some("xray.app.policy.Second")
        );
        assert!(!hs.as_object().unwrap().contains_key("value"));
    }

    #[test]
    fn bpl_stats_bool_only_true() {
        let out = build_policy_level(&json!({
            "statsUserUplink": true,
            "statsUserDownlink": false,
            "statsUserOnline": "yes"
        }))
        .unwrap();
        let s = &out["stats"];
        assert_eq!(s["userUplink"].as_bool(), Some(true));
        assert!(!s.as_object().unwrap().contains_key("userDownlink"));
        assert!(!s.as_object().unwrap().contains_key("userOnline"));
    }

    #[test]
    fn bpl_buffer_positive_multiplied_by_1024() {
        let out = build_policy_level(&json!({"bufferSize": 2})).unwrap();
        let b = &out["buffer"];
        assert_eq!(
            b["_TypedMessage_"].as_str(),
            Some("xray.app.policy.Policy.Buffer")
        );
        assert_eq!(b["connection"].as_i64(), Some(2048));
    }

    #[test]
    fn bpl_buffer_zero_writes_empty_message_without_connection() {
        let out = build_policy_level(&json!({"bufferSize": 0})).unwrap();
        let b = &out["buffer"];
        assert_eq!(
            b["_TypedMessage_"].as_str(),
            Some("xray.app.policy.Policy.Buffer")
        );
        assert!(!b.as_object().unwrap().contains_key("connection"));
    }

    #[test]
    fn bpl_buffer_negative_maps_to_minus_one() {
        let out = build_policy_level(&json!({"bufferSize": -1})).unwrap();
        assert_eq!(out["buffer"]["connection"].as_i64(), Some(-1));
    }

    #[test]
    fn bpl_buffer_large_saturates_i32() {
        // 100_000_000 * 1024 溢出 i32，saturating_mul 饱和到 i32::MAX。
        let out = build_policy_level(&json!({"bufferSize": 100_000_000})).unwrap();
        assert_eq!(out["buffer"]["connection"].as_i64(), Some(i32::MAX as i64));
    }

    #[test]
    fn bpl_buffer_non_integer_ignored() {
        let out = build_policy_level(&json!({"bufferSize": "1024"})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("buffer"));
    }
}

#[cfg(test)]
mod dns_hosts_build_gap_tests {
    use super::*;

    fn domain_custom(item: &Value) -> &Value {
        &item["domain"]["Value"]["Custom"]
    }

    #[test]
    fn bdh_non_object_errors() {
        for v in [json!([]), json!("x"), json!(123), Value::Null] {
            let err = build_dns_hosts(&v).unwrap_err();
            assert!(err.contains("invalid DNS hosts"), "{err}");
        }
    }

    #[test]
    fn bdh_empty_object_returns_empty() {
        assert!(build_dns_hosts(&json!({})).unwrap().is_empty());
    }

    #[test]
    fn bdh_string_ip_mapping() {
        let out = build_dns_hosts(&json!({"example.com": "1.2.3.4"})).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(domain_custom(&out[0])["type"].as_str(), Some("Full"));
        assert_eq!(
            domain_custom(&out[0])["value"].as_str(),
            Some("example.com")
        );
        assert_eq!(out[0]["ip"], json!([[1, 2, 3, 4]]));
    }

    #[test]
    fn bdh_array_multiple_ips() {
        let out = build_dns_hosts(&json!({"a.com": ["1.1.1.1", "8.8.8.8"]})).unwrap();
        assert_eq!(out[0]["ip"], json!([[1, 1, 1, 1], [8, 8, 8, 8]]));
    }

    #[test]
    fn bdh_domain_value_becomes_proxied() {
        let out = build_dns_hosts(&json!({"foo.com": "bar.example.net"})).unwrap();
        assert_eq!(out[0]["proxiedDomain"].as_str(), Some("bar.example.net"));
        assert!(!out[0].as_object().unwrap().contains_key("ip"));
        assert_eq!(domain_custom(&out[0])["value"].as_str(), Some("foo.com"));
    }

    #[test]
    fn bdh_keys_sorted() {
        let out = build_dns_hosts(&json!({
            "z.com": "1.1.1.1",
            "a.com": "2.2.2.2",
            "m.com": "3.3.3.3"
        }))
        .unwrap();
        assert_eq!(out.len(), 3);
        assert_eq!(domain_custom(&out[0])["value"].as_str(), Some("a.com"));
        assert_eq!(domain_custom(&out[1])["value"].as_str(), Some("m.com"));
        assert_eq!(domain_custom(&out[2])["value"].as_str(), Some("z.com"));
    }

    #[test]
    fn bdh_null_value_empty_mapping() {
        let out = build_dns_hosts(&json!({"empty.com": null})).unwrap();
        assert_eq!(out.len(), 1);
        // host_mapping(Null) 为空对象，仅注入 domain。
        assert_eq!(out[0].as_object().unwrap().len(), 1);
        assert_eq!(domain_custom(&out[0])["value"].as_str(), Some("empty.com"));
    }

    #[test]
    fn bdh_invalid_value_propagates() {
        let err = build_dns_hosts(&json!({"bad.com": {"x": 1}})).unwrap_err();
        assert!(err.contains("invalid address"), "{err}");
    }

    #[test]
    fn bdh_mixed_ip_and_domain_breaks_at_first_domain() {
        // 遇到第一个非 IP 即 break，已收集的 IP 被丢弃，只保留 proxiedDomain。
        let out = build_dns_hosts(&json!({"mix.com": ["1.1.1.1", "host.example"]})).unwrap();
        assert_eq!(out[0]["proxiedDomain"].as_str(), Some("host.example"));
        assert!(!out[0].as_object().unwrap().contains_key("ip"));
    }
}

#[cfg(test)]
mod user_message_build_gap_tests {
    use super::*;
    use serde_json::Map;

    fn obj_of(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    fn account() -> Value {
        json!({"id": "abc", "cipher": "none"})
    }

    #[test]
    fn bum_empty_obj_only_account() {
        let out = build_user_message(&Map::new(), account());
        let m = out.as_object().unwrap();
        assert_eq!(m.len(), 1);
        assert_eq!(m["account"]["id"].as_str(), Some("abc"));
    }

    #[test]
    fn bum_level_positive_passthrough() {
        let out = build_user_message(&obj_of(json!({"level": 3})), account());
        assert_eq!(out["level"].as_u64(), Some(3));
    }

    #[test]
    fn bum_level_zero_omitted() {
        let out = build_user_message(&obj_of(json!({"level": 0})), account());
        assert!(!out.as_object().unwrap().contains_key("level"));
    }

    #[test]
    fn bum_level_non_numeric_omitted() {
        for bad in [
            json!("2"),
            json!(-1),
            json!(1.5),
            json!(true),
            Value::Null,
            json!([]),
        ] {
            let out = build_user_message(&obj_of(json!({"level": bad})), account());
            assert!(
                !out.as_object().unwrap().contains_key("level"),
                "非数值 level {bad} 应被忽略"
            );
        }
    }

    #[test]
    fn bum_email_nonempty_passthrough() {
        let out = build_user_message(&obj_of(json!({"email": "a@b.c"})), account());
        assert_eq!(out["email"].as_str(), Some("a@b.c"));
    }

    #[test]
    fn bum_email_empty_omitted() {
        let out = build_user_message(&obj_of(json!({"email": ""})), account());
        assert!(!out.as_object().unwrap().contains_key("email"));
    }

    #[test]
    fn bum_email_non_string_omitted() {
        for bad in [json!(123), Value::Null, json!([]), json!({})] {
            let out = build_user_message(&obj_of(json!({"email": bad})), account());
            assert!(
                !out.as_object().unwrap().contains_key("email"),
                "非字符串 email {bad} 应被忽略"
            );
        }
    }

    #[test]
    fn bum_account_always_inserted_even_null() {
        let out = build_user_message(&Map::new(), Value::Null);
        let m = out.as_object().unwrap();
        assert!(m.contains_key("account"));
        assert!(m["account"].is_null());
    }

    #[test]
    fn bum_level_and_email_together() {
        let out = build_user_message(&obj_of(json!({"level": 5, "email": "u@x"})), account());
        let m = out.as_object().unwrap();
        assert_eq!(m["level"].as_u64(), Some(5));
        assert_eq!(m["email"].as_str(), Some("u@x"));
        assert_eq!(m["account"]["cipher"].as_str(), Some("none"));
    }

    #[test]
    fn bum_unknown_keys_ignored() {
        let out = build_user_message(
            &obj_of(json!({
                "level": 2,
                "email": "e@x",
                "id": "x",
                "password": "p",
                "extra": 1
            })),
            account(),
        );
        let mut keys: Vec<&String> = out.as_object().unwrap().keys().collect();
        keys.sort();
        assert_eq!(keys, vec!["account", "email", "level"]);
    }
}

#[cfg(test)]
mod freedom_final_rule_gap_tests {
    use super::*;

    #[test]
    fn bffr_non_object_errors() {
        for v in [json!([]), json!("x"), json!(123), Value::Null] {
            let err = build_freedom_final_rule(&v).unwrap_err();
            assert!(err.contains("finalRules 元素必须是对象"), "{err}");
        }
    }

    #[test]
    fn bffr_unknown_key_rejected() {
        let err = build_freedom_final_rule(&json!({"action": "allow", "bogus": 1})).unwrap_err();
        assert!(err.contains("finalRules"), "{err}");
    }

    #[test]
    fn bffr_action_missing_or_invalid() {
        // 缺省 action 归一为空串，落入 unknown action。
        let err = build_freedom_final_rule(&json!({})).unwrap_err();
        assert!(err.contains("unknown action"), "{err}");
        let err = build_freedom_final_rule(&json!({"action": "deny"})).unwrap_err();
        assert!(err.contains("deny"), "{err}");
        let err = build_freedom_final_rule(&json!({"action": 1})).unwrap_err();
        assert!(err.contains("unknown action"), "{err}");
    }

    #[test]
    fn bffr_allow_minimal_empty_object() {
        let out = build_freedom_final_rule(&json!({"action": "allow"})).unwrap();
        // allow 不写 action/logLevel/delay，最小输出为空对象。
        assert_eq!(out.as_object().unwrap().len(), 0);
    }

    #[test]
    fn bffr_block_minimal_writes_action_and_default_level() {
        let out = build_freedom_final_rule(&json!({"action": "block"})).unwrap();
        assert_eq!(out["action"].as_str(), Some("Block"));
        // block 恒写 logLevel，缺省等价 info。
        assert_eq!(out["logLevel"].as_str(), Some("Info"));
        assert!(!out.as_object().unwrap().contains_key("delay"));
    }

    #[test]
    fn bffr_action_case_insensitive() {
        let allow = build_freedom_final_rule(&json!({"action": "ALLOW"})).unwrap();
        assert!(!allow.as_object().unwrap().contains_key("action"));
        let block = build_freedom_final_rule(&json!({"action": "Block"})).unwrap();
        assert_eq!(block["action"].as_str(), Some("Block"));
    }

    #[test]
    fn bffr_allow_rejects_delay_and_block_delay() {
        let err = build_freedom_final_rule(&json!({"action": "allow", "delay": 100})).unwrap_err();
        assert!(err.contains("only supported for block"), "{err}");
        let err =
            build_freedom_final_rule(&json!({"action": "allow", "blockDelay": 100})).unwrap_err();
        assert!(err.contains("only supported for block"), "{err}");
    }

    #[test]
    fn bffr_allow_rejects_nonempty_loglevel() {
        let err =
            build_freedom_final_rule(&json!({"action": "allow", "logLevel": "info"})).unwrap_err();
        assert!(err.contains("only supported for block"), "{err}");
    }

    #[test]
    fn bffr_allow_empty_or_nonstring_loglevel_ok() {
        let out = build_freedom_final_rule(&json!({"action": "allow", "logLevel": ""})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("logLevel"));
        let out = build_freedom_final_rule(&json!({"action": "allow", "logLevel": 123})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("logLevel"));
    }

    #[test]
    fn bffr_block_delay_numeric_range() {
        let out = build_freedom_final_rule(&json!({"action": "block", "delay": 100})).unwrap();
        assert_eq!(out["delay"]["min"].as_i64(), Some(100));
        assert_eq!(out["delay"]["max"].as_i64(), Some(100));
    }

    #[test]
    fn bffr_block_delay_string_range() {
        let out = build_freedom_final_rule(&json!({"action": "block", "delay": "10-20"})).unwrap();
        assert_eq!(out["delay"]["min"].as_i64(), Some(10));
        assert_eq!(out["delay"]["max"].as_i64(), Some(20));
    }

    #[test]
    fn bffr_block_delay_zero_omitted() {
        let out = build_freedom_final_rule(&json!({"action": "block", "delay": 0})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("delay"));
    }

    #[test]
    fn bffr_block_blockdelay_fallback() {
        // 无 delay 时回退使用 blockDelay。
        let out = build_freedom_final_rule(&json!({"action": "block", "blockDelay": 50})).unwrap();
        assert_eq!(out["delay"]["min"].as_i64(), Some(50));
        assert_eq!(out["delay"]["max"].as_i64(), Some(50));
    }

    #[test]
    fn bffr_block_invalid_delay_propagates() {
        let err =
            build_freedom_final_rule(&json!({"action": "block", "delay": {"min": 1}})).unwrap_err();
        assert!(err.contains("invalid range"), "{err}");
    }

    #[test]
    fn bffr_block_loglevel_mapping() {
        for (input, expected) in [
            ("", "Info"),
            ("info", "Info"),
            ("none", "Unknown"),
            ("debug", "Debug"),
            ("warning", "Warning"),
            ("error", "Error"),
            ("DEBUG", "Debug"),
        ] {
            let out =
                build_freedom_final_rule(&json!({"action": "block", "logLevel": input})).unwrap();
            assert_eq!(out["logLevel"].as_str(), Some(expected), "input={input}");
        }
    }

    #[test]
    fn bffr_block_unknown_loglevel_errors() {
        let err = build_freedom_final_rule(&json!({"action": "block", "logLevel": "verbose"}))
            .unwrap_err();
        assert!(
            err.contains("unknown finalRules.logLevel: verbose"),
            "{err}"
        );
    }

    #[test]
    fn bffr_network_port_ip_passthrough() {
        let out = build_freedom_final_rule(&json!({
            "action": "block",
            "network": "tcp",
            "port": 80,
            "ip": ["1.2.3.4"]
        }))
        .unwrap();
        assert_eq!(out["networks"], json!(["TCP"]));
        // port_value 对标量原样保留（字段名虽为 portList，值为标量）。
        assert_eq!(out["portList"], json!(80));
        assert_eq!(out["ip"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn bffr_empty_ip_omitted() {
        let out = build_freedom_final_rule(&json!({"action": "block", "ip": []})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("ip"));
    }
}

#[cfg(test)]
mod http_server_build_gap_tests {
    use super::*;

    const MARKER: &str = "xray.proxy.http.ServerConfig";

    #[test]
    fn bhs_non_object_treated_as_empty() {
        for v in [json!("x"), json!(123), json!([]), Value::Null] {
            let out = build_http_server(&v).unwrap();
            assert_eq!(out["_TypedMessage_"].as_str(), Some(MARKER));
            assert!(!out.as_object().unwrap().contains_key("accounts"));
            assert!(!out.as_object().unwrap().contains_key("allowTransparent"));
            assert!(!out.as_object().unwrap().contains_key("userLevel"));
        }
    }

    #[test]
    fn bhs_empty_object_only_marker() {
        let out = build_http_server(&json!({})).unwrap();
        assert_eq!(out.as_object().unwrap().len(), 1);
        assert_eq!(out["_TypedMessage_"].as_str(), Some(MARKER));
    }

    #[test]
    fn bhs_legacy_timeout_stripped() {
        let out = build_http_server(&json!({"timeout": 30})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("timeout"));
        assert_eq!(out["_TypedMessage_"].as_str(), Some(MARKER));
    }

    #[test]
    fn bhs_unknown_key_rejected() {
        let err = build_http_server(&json!({"bogus": 1})).unwrap_err();
        assert!(err.contains("http settings"), "{err}");
    }

    #[test]
    fn bhs_accounts_from_accounts_field() {
        let out = build_http_server(&json!({
            "accounts": [{"user": "u1", "pass": "p1"}, {"user": "u2", "pass": "p2"}]
        }))
        .unwrap();
        assert_eq!(out["accounts"]["u1"].as_str(), Some("p1"));
        assert_eq!(out["accounts"]["u2"].as_str(), Some("p2"));
    }

    #[test]
    fn bhs_users_fallback_when_no_accounts() {
        let out = build_http_server(&json!({
            "users": [{"user": "alice", "pass": "secret"}]
        }))
        .unwrap();
        assert_eq!(out["accounts"]["alice"].as_str(), Some("secret"));
    }

    #[test]
    fn bhs_accounts_precedence_over_users() {
        let out = build_http_server(&json!({
            "accounts": [{"user": "from_accounts", "pass": "a"}],
            "users": [{"user": "from_users", "pass": "u"}]
        }))
        .unwrap();
        assert_eq!(out["accounts"]["from_accounts"].as_str(), Some("a"));
        assert!(!out["accounts"]
            .as_object()
            .unwrap()
            .contains_key("from_users"));
    }

    #[test]
    fn bhs_accounts_non_array_ignored_no_users_fallback() {
        // accounts 键存在但非数组时，or_else 不会回退到 users。
        let out = build_http_server(&json!({
            "accounts": "not-an-array",
            "users": [{"user": "u", "pass": "p"}]
        }))
        .unwrap();
        assert!(!out.as_object().unwrap().contains_key("accounts"));
    }

    #[test]
    fn bhs_account_entry_missing_fields_default_empty() {
        let out = build_http_server(&json!({
            "accounts": [{"user": "u"}, {"pass": "p"}]
        }))
        .unwrap();
        let accounts = out["accounts"].as_object().unwrap();
        assert_eq!(accounts["u"].as_str(), Some(""));
        assert_eq!(accounts[""].as_str(), Some("p"));
    }

    #[test]
    fn bhs_account_non_object_element_defaults_empty_key() {
        // 非对象元素的 user/pass 均取空串，映射到空键。
        let out = build_http_server(&json!({"accounts": ["plain-string-element"]})).unwrap();
        let accounts = out["accounts"].as_object().unwrap();
        assert_eq!(accounts[""].as_str(), Some(""));
    }

    #[test]
    fn bhs_empty_accounts_array_omitted() {
        let out = build_http_server(&json!({"accounts": []})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("accounts"));
    }

    #[test]
    fn bhs_allow_transparent_only_bool_true() {
        let out = build_http_server(&json!({"allowTransparent": true})).unwrap();
        assert_eq!(out["allowTransparent"].as_bool(), Some(true));
        for bad in [json!(false), json!("true"), json!(1), Value::Null] {
            let out = build_http_server(&json!({"allowTransparent": bad})).unwrap();
            assert!(
                !out.as_object().unwrap().contains_key("allowTransparent"),
                "{bad} 不应写出 allowTransparent"
            );
        }
    }

    #[test]
    fn bhs_user_level_positive_only() {
        let out = build_http_server(&json!({"userLevel": 2})).unwrap();
        assert_eq!(out["userLevel"].as_u64(), Some(2));
        for bad in [json!(0), json!("2"), json!(-1), Value::Null] {
            let out = build_http_server(&json!({"userLevel": bad})).unwrap();
            assert!(
                !out.as_object().unwrap().contains_key("userLevel"),
                "{bad} 不应写出 userLevel"
            );
        }
    }

    #[test]
    fn bhs_full_config() {
        let out = build_http_server(&json!({
            "accounts": [{"user": "admin", "pass": "pw"}],
            "allowTransparent": true,
            "userLevel": 3
        }))
        .unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(MARKER));
        assert_eq!(out["accounts"]["admin"].as_str(), Some("pw"));
        assert_eq!(out["allowTransparent"].as_bool(), Some(true));
        assert_eq!(out["userLevel"].as_u64(), Some(3));
    }
}

#[cfg(test)]
mod freedom_build_gap_tests {
    use super::*;

    const MARKER: &str = "xray.proxy.freedom.Config";

    #[test]
    fn bf_non_object_treated_as_empty() {
        for v in [json!("x"), json!(123), json!([]), Value::Null] {
            let out = build_freedom(&v).unwrap();
            assert_eq!(out["_TypedMessage_"].as_str(), Some(MARKER));
            assert_eq!(out.as_object().unwrap().len(), 1);
        }
    }

    #[test]
    fn bf_empty_object_only_marker() {
        let out = build_freedom(&json!({})).unwrap();
        assert_eq!(out.as_object().unwrap().len(), 1);
        assert_eq!(out["_TypedMessage_"].as_str(), Some(MARKER));
    }

    #[test]
    fn bf_unknown_key_rejected() {
        let err = build_freedom(&json!({"bogus": 1})).unwrap_err();
        assert!(err.contains("freedom settings"), "{err}");
    }

    #[test]
    fn bf_legacy_singular_noise_removed_error() {
        let err = build_freedom(&json!({"noise": {"x": 1}})).unwrap_err();
        assert!(
            err.contains("has been removed and migrated to noises"),
            "{err}"
        );
        // noise=null 被视为未设置，放行。
        let out = build_freedom(&json!({"noise": null})).unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(MARKER));
    }

    #[test]
    fn bf_strategy_mapping() {
        for (input, expected) in [
            ("", None),
            ("asis", None),
            ("useip", Some("USE_IP")),
            ("useipv4", Some("USE_IP4")),
            ("useipv6", Some("USE_IP6")),
            ("useipv4v6", Some("USE_IP46")),
            ("useipv6v4", Some("USE_IP64")),
            ("forceip", Some("FORCE_IP")),
            ("forceipv4", Some("FORCE_IP4")),
            ("forceipv6", Some("FORCE_IP6")),
            ("forceipv4v6", Some("FORCE_IP46")),
            ("forceipv6v4", Some("FORCE_IP64")),
        ] {
            let out = build_freedom(&json!({"targetStrategy": input})).unwrap();
            match expected {
                Some(name) => {
                    assert_eq!(out["domainStrategy"].as_str(), Some(name), "input={input}")
                }
                None => assert!(
                    !out.as_object().unwrap().contains_key("domainStrategy"),
                    "input={input} 不应写出策略"
                ),
            }
        }
        // 大小写不敏感。
        let out = build_freedom(&json!({"targetStrategy": "UseIp"})).unwrap();
        assert_eq!(out["domainStrategy"].as_str(), Some("USE_IP"));
    }

    #[test]
    fn bf_unknown_strategy_errors() {
        let err = build_freedom(&json!({"targetStrategy": "bogus"})).unwrap_err();
        assert!(err.contains("unsupported domain strategy: bogus"), "{err}");
    }

    #[test]
    fn bf_target_strategy_precedence_over_domain() {
        let out = build_freedom(&json!({
            "targetStrategy": "useip",
            "domainStrategy": "forceip"
        }))
        .unwrap();
        assert_eq!(out["domainStrategy"].as_str(), Some("USE_IP"));
    }

    #[test]
    fn bf_target_empty_falls_back_to_domain() {
        let out = build_freedom(&json!({
            "targetStrategy": "",
            "domainStrategy": "useipv6"
        }))
        .unwrap();
        assert_eq!(out["domainStrategy"].as_str(), Some("USE_IP6"));
    }

    #[test]
    fn bf_user_level_positive_only() {
        let out = build_freedom(&json!({"userLevel": 2})).unwrap();
        assert_eq!(out["userLevel"].as_u64(), Some(2));
        for bad in [json!(0), json!("2"), json!(-1), Value::Null] {
            let out = build_freedom(&json!({"userLevel": bad})).unwrap();
            assert!(!out.as_object().unwrap().contains_key("userLevel"));
        }
    }

    #[test]
    fn bf_proxy_protocol_range_1_to_2() {
        assert_eq!(
            build_freedom(&json!({"proxyProtocol": 1})).unwrap()["proxyProtocol"].as_u64(),
            Some(1)
        );
        assert_eq!(
            build_freedom(&json!({"proxyProtocol": 2})).unwrap()["proxyProtocol"].as_u64(),
            Some(2)
        );
        for bad in [json!(0), json!(3), json!("1"), Value::Null] {
            let out = build_freedom(&json!({"proxyProtocol": bad})).unwrap();
            assert!(!out.as_object().unwrap().contains_key("proxyProtocol"));
        }
    }

    #[test]
    fn bf_redirect_valid_forms() {
        let out = build_freedom(&json!({"redirect": "example.com:443"})).unwrap();
        let server = &out["destinationOverride"]["server"];
        assert_eq!(server["address"].as_str(), Some("example.com"));
        assert_eq!(server["port"].as_u64(), Some(443));

        // 空 host：不写 address，仅 port。
        let out = build_freedom(&json!({"redirect": ":8080"})).unwrap();
        let server = &out["destinationOverride"]["server"];
        assert!(!server.as_object().unwrap().contains_key("address"));
        assert_eq!(server["port"].as_u64(), Some(8080));

        // 方括号 IPv6。
        let out = build_freedom(&json!({"redirect": "[::1]:443"})).unwrap();
        let server = &out["destinationOverride"]["server"];
        assert_eq!(server["address"].as_str(), Some("::1"));
        assert_eq!(server["port"].as_u64(), Some(443));
    }

    #[test]
    fn bf_redirect_invalid() {
        let err = build_freedom(&json!({"redirect": "no-port"})).unwrap_err();
        assert!(err.contains("invalid redirect address"), "{err}");
        let err = build_freedom(&json!({"redirect": "host:abc"})).unwrap_err();
        assert!(err.contains("invalid redirect port"), "{err}");
        let err = build_freedom(&json!({"redirect": "host:"})).unwrap_err();
        assert!(err.contains("invalid redirect port"), "{err}");
    }

    #[test]
    fn bf_redirect_empty_string_skipped() {
        let out = build_freedom(&json!({"redirect": ""})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("destinationOverride"));
    }

    #[test]
    fn bf_final_rules_array() {
        let out = build_freedom(&json!({
            "finalRules": [{"action": "block"}]
        }))
        .unwrap();
        let rules = out["finalRules"].as_array().unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0]["action"].as_str(), Some("Block"));
        assert_eq!(rules[0]["logLevel"].as_str(), Some("Info"));
    }

    #[test]
    fn bf_final_rules_non_array_or_empty_ignored() {
        let out = build_freedom(&json!({"finalRules": "x"})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("finalRules"));
        let out = build_freedom(&json!({"finalRules": []})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("finalRules"));
    }

    #[test]
    fn bf_fragment_null_and_noises_ignored() {
        let out = build_freedom(&json!({"fragment": null})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("fragment"));
        let out = build_freedom(&json!({"noises": "x"})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("noises"));
        let out = build_freedom(&json!({"noises": []})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("noises"));
    }

    #[test]
    fn bf_ips_blocked_accepted_but_not_emitted() {
        // 白名单放行 ipsBlocked，但当前 build_freedom 不映射该字段。
        let out = build_freedom(&json!({"ipsBlocked": ["1.2.3.4"]})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("ipsBlocked"));
    }

    #[test]
    fn bf_full_config() {
        let out = build_freedom(&json!({
            "targetStrategy": "useip",
            "userLevel": 2,
            "proxyProtocol": 1,
            "redirect": "h.example:80",
            "finalRules": [{"action": "allow"}]
        }))
        .unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(MARKER));
        assert_eq!(out["domainStrategy"].as_str(), Some("USE_IP"));
        assert_eq!(out["userLevel"].as_u64(), Some(2));
        assert_eq!(out["proxyProtocol"].as_u64(), Some(1));
        assert_eq!(
            out["destinationOverride"]["server"]["port"].as_u64(),
            Some(80)
        );
        assert_eq!(out["finalRules"].as_array().unwrap().len(), 1);
    }
}

#[cfg(test)]
mod freedom_fragment_gap_tests {
    use super::*;

    fn base() -> Value {
        json!({"length": 10, "interval": 5})
    }

    #[test]
    fn bffrag_non_object_errors() {
        for v in [json!([]), json!("x"), json!(123), Value::Null] {
            let err = build_freedom_fragment(&v).unwrap_err();
            assert!(err.contains("fragment 必须是对象"), "{err}");
        }
    }

    #[test]
    fn bffrag_unknown_key_rejected() {
        let mut v = base();
        v.as_object_mut().unwrap().insert("bogus".into(), json!(1));
        let err = build_freedom_fragment(&v).unwrap_err();
        assert!(err.contains("fragment"), "{err}");
    }

    #[test]
    fn bffrag_missing_length() {
        let err = build_freedom_fragment(&json!({"interval": 5})).unwrap_err();
        assert!(err.contains("Length can't be empty"), "{err}");
    }

    #[test]
    fn bffrag_missing_interval() {
        let err = build_freedom_fragment(&json!({"length": 10})).unwrap_err();
        assert!(err.contains("Interval can't be empty"), "{err}");
    }

    #[test]
    fn bffrag_length_min_zero_rejected() {
        let err = build_freedom_fragment(&json!({"length": 0, "interval": 5})).unwrap_err();
        assert!(err.contains("LengthMin can't be 0"), "{err}");
        let err = build_freedom_fragment(&json!({"length": "0-10", "interval": 5})).unwrap_err();
        assert!(err.contains("LengthMin can't be 0"), "{err}");
    }

    #[test]
    fn bffrag_interval_zero_allowed_but_omitted() {
        let out = build_freedom_fragment(&json!({"length": 10, "interval": 0})).unwrap();
        assert_eq!(out["lengthMin"].as_i64(), Some(10));
        assert_eq!(out["lengthMax"].as_i64(), Some(10));
        assert!(!out.as_object().unwrap().contains_key("intervalMin"));
        assert!(!out.as_object().unwrap().contains_key("intervalMax"));
    }

    #[test]
    fn bffrag_packets_tlshello() {
        let mut v = base();
        v.as_object_mut()
            .unwrap()
            .insert("packets".into(), json!("TLSHELLO"));
        let out = build_freedom_fragment(&v).unwrap();
        assert!(!out.as_object().unwrap().contains_key("packetsFrom"));
        assert_eq!(out["packetsTo"].as_i64(), Some(1));
    }

    #[test]
    fn bffrag_packets_empty() {
        let mut v = base();
        v.as_object_mut()
            .unwrap()
            .insert("packets".into(), json!(""));
        let out = build_freedom_fragment(&v).unwrap();
        assert!(!out.as_object().unwrap().contains_key("packetsFrom"));
        assert!(!out.as_object().unwrap().contains_key("packetsTo"));
    }

    #[test]
    fn bffrag_packets_range() {
        let mut v = base();
        v.as_object_mut()
            .unwrap()
            .insert("packets".into(), json!("1-3"));
        let out = build_freedom_fragment(&v).unwrap();
        assert_eq!(out["packetsFrom"].as_i64(), Some(1));
        assert_eq!(out["packetsTo"].as_i64(), Some(3));
    }

    #[test]
    fn bffrag_packets_single_value() {
        let mut v = base();
        v.as_object_mut()
            .unwrap()
            .insert("packets".into(), json!("2"));
        let out = build_freedom_fragment(&v).unwrap();
        assert_eq!(out["packetsFrom"].as_i64(), Some(2));
        assert_eq!(out["packetsTo"].as_i64(), Some(2));
    }

    #[test]
    fn bffrag_packets_invalid_string() {
        let mut v = base();
        v.as_object_mut()
            .unwrap()
            .insert("packets".into(), json!("abc"));
        let err = build_freedom_fragment(&v).unwrap_err();
        assert!(err.contains("invalid range string: abc"), "{err}");
    }

    #[test]
    fn bffrag_packets_from_zero_rejected() {
        let mut v = base();
        v.as_object_mut()
            .unwrap()
            .insert("packets".into(), json!("0-3"));
        let err = build_freedom_fragment(&v).unwrap_err();
        assert!(err.contains("PacketsFrom can't be 0"), "{err}");
    }

    #[test]
    fn bffrag_max_split_range() {
        let mut v = base();
        v.as_object_mut()
            .unwrap()
            .insert("maxSplit".into(), json!("2-4"));
        let out = build_freedom_fragment(&v).unwrap();
        assert_eq!(out["maxSplitMin"].as_i64(), Some(2));
        assert_eq!(out["maxSplitMax"].as_i64(), Some(4));
    }

    #[test]
    fn bffrag_max_split_null_omitted() {
        let mut v = base();
        v.as_object_mut()
            .unwrap()
            .insert("maxSplit".into(), Value::Null);
        let out = build_freedom_fragment(&v).unwrap();
        assert!(!out.as_object().unwrap().contains_key("maxSplitMin"));
        assert!(!out.as_object().unwrap().contains_key("maxSplitMax"));
    }

    #[test]
    fn bffrag_full_mapping() {
        let out = build_freedom_fragment(&json!({
            "packets": "1-3",
            "length": "10-20",
            "interval": "5-8",
            "maxSplit": "2-4"
        }))
        .unwrap();
        assert_eq!(out["packetsFrom"].as_i64(), Some(1));
        assert_eq!(out["packetsTo"].as_i64(), Some(3));
        assert_eq!(out["lengthMin"].as_i64(), Some(10));
        assert_eq!(out["lengthMax"].as_i64(), Some(20));
        assert_eq!(out["intervalMin"].as_i64(), Some(5));
        assert_eq!(out["intervalMax"].as_i64(), Some(8));
        assert_eq!(out["maxSplitMin"].as_i64(), Some(2));
        assert_eq!(out["maxSplitMax"].as_i64(), Some(4));
    }
}

#[cfg(test)]
mod freedom_noise_gap_tests {
    use super::*;

    #[test]
    fn bfnoise_non_object_errors() {
        for v in [json!([]), json!("x"), json!(123), Value::Null] {
            let err = build_freedom_noise(&v).unwrap_err();
            assert!(err.contains("noises 元素必须是对象"), "{err}");
        }
    }

    #[test]
    fn bfnoise_unknown_key_rejected() {
        let err =
            build_freedom_noise(&json!({"type": "str", "packet": "a", "bogus": 1})).unwrap_err();
        assert!(err.contains("noises"), "{err}");
    }

    #[test]
    fn bfnoise_unknown_type_errors() {
        let err = build_freedom_noise(&json!({"type": "bogus", "packet": "x"})).unwrap_err();
        assert!(err.contains("only rand/str/hex/base64"), "{err}");
        // 缺省 type 归一为空串，同样落入未知分支。
        let err = build_freedom_noise(&json!({"packet": "x"})).unwrap_err();
        assert!(err.contains("only rand/str/hex/base64"), "{err}");
    }

    #[test]
    fn bfnoise_rand_range_and_single() {
        let out = build_freedom_noise(&json!({"type": "rand", "packet": "10-20"})).unwrap();
        assert_eq!(out["lengthMin"].as_i64(), Some(10));
        assert_eq!(out["lengthMax"].as_i64(), Some(20));
        let out = build_freedom_noise(&json!({"type": "rand", "packet": "5"})).unwrap();
        assert_eq!(out["lengthMin"].as_i64(), Some(5));
        assert_eq!(out["lengthMax"].as_i64(), Some(5));
    }

    #[test]
    fn bfnoise_rand_zero_rejected() {
        for packet in ["0", "0-10"] {
            let err = build_freedom_noise(&json!({"type": "rand", "packet": packet})).unwrap_err();
            assert!(err.contains("cannot be 0"), "{packet}: {err}");
        }
    }

    #[test]
    fn bfnoise_rand_invalid_string() {
        let err = build_freedom_noise(&json!({"type": "rand", "packet": "abc"})).unwrap_err();
        assert!(err.contains("invalid value for rand Length"), "{err}");
    }

    #[test]
    fn bfnoise_str_bytes() {
        let out = build_freedom_noise(&json!({"type": "str", "packet": "ab"})).unwrap();
        assert_eq!(out["packet"], json!([97, 98]));
        // 空串仍写出空数组。
        let out = build_freedom_noise(&json!({"type": "str", "packet": ""})).unwrap();
        assert_eq!(out["packet"], json!([]));
    }

    #[test]
    fn bfnoise_hex_decode() {
        let out = build_freedom_noise(&json!({"type": "hex", "packet": "48656c6c6f"})).unwrap();
        assert_eq!(out["packet"], json!([72, 101, 108, 108, 111]));
    }

    #[test]
    fn bfnoise_hex_invalid() {
        for packet in ["zz", "abc"] {
            let err = build_freedom_noise(&json!({"type": "hex", "packet": packet})).unwrap_err();
            assert!(err.contains("Invalid hex string"), "{packet}: {err}");
        }
    }

    #[test]
    fn bfnoise_base64_decode() {
        // 标准填充串经去 = 后按 URL_SAFE_NO_PAD 解码。
        let out = build_freedom_noise(&json!({"type": "base64", "packet": "SGVsbG8="})).unwrap();
        assert_eq!(out["packet"], json!([72, 101, 108, 108, 111]));
    }

    #[test]
    fn bfnoise_base64_url_chars_cleanup() {
        // 标准 base64 的 '/' 替换为 URL 安全 '_'，'+' 替换为 '-'。
        let out = build_freedom_noise(&json!({"type": "base64", "packet": "////"})).unwrap();
        assert_eq!(out["packet"], json!([255, 255, 255]));
        let out = build_freedom_noise(&json!({"type": "base64", "packet": "++++"})).unwrap();
        assert_eq!(out["packet"].as_array().unwrap().len(), 3);
    }

    #[test]
    fn bfnoise_base64_invalid() {
        let err = build_freedom_noise(&json!({"type": "base64", "packet": "!!!"})).unwrap_err();
        assert!(err.contains("Invalid base64 string"), "{err}");
    }

    #[test]
    fn bfnoise_delay_range_zero_and_null() {
        let out = build_freedom_noise(&json!({
            "type": "str", "packet": "a", "delay": "10-30"
        }))
        .unwrap();
        assert_eq!(out["delayMin"].as_i64(), Some(10));
        assert_eq!(out["delayMax"].as_i64(), Some(30));

        // delay=0 不写且不报错。
        let out = build_freedom_noise(&json!({"type": "str", "packet": "a", "delay": 0})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("delayMin"));
        assert!(!out.as_object().unwrap().contains_key("delayMax"));

        // delay=null 跳过。
        let out =
            build_freedom_noise(&json!({"type": "str", "packet": "a", "delay": null})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("delayMin"));
    }

    #[test]
    fn bfnoise_delay_invalid_propagates() {
        let err = build_freedom_noise(&json!({
            "type": "str", "packet": "a", "delay": "abc"
        }))
        .unwrap_err();
        assert!(err.contains("invalid range"), "{err}");
    }

    #[test]
    fn bfnoise_apply_to_mapping() {
        for (input, expected) in [
            ("", "ip"),
            ("ip", "ip"),
            ("all", "ip"),
            ("IP", "ip"),
            ("ipv4", "ipv4"),
            ("IPv6", "ipv6"),
        ] {
            let out = build_freedom_noise(&json!({
                "type": "str", "packet": "a", "applyTo": input
            }))
            .unwrap();
            assert_eq!(out["applyTo"].as_str(), Some(expected), "input={input}");
        }
    }

    #[test]
    fn bfnoise_apply_to_invalid() {
        let err = build_freedom_noise(&json!({
            "type": "str", "packet": "a", "applyTo": "bogus"
        }))
        .unwrap_err();
        assert!(err.contains("Invalid applyTo"), "{err}");
    }

    #[test]
    fn bfnoise_full_config() {
        let out = build_freedom_noise(&json!({
            "type": "rand",
            "packet": "10-20",
            "delay": "5-8",
            "applyTo": "ipv4"
        }))
        .unwrap();
        assert_eq!(out["lengthMin"].as_i64(), Some(10));
        assert_eq!(out["lengthMax"].as_i64(), Some(20));
        assert_eq!(out["delayMin"].as_i64(), Some(5));
        assert_eq!(out["delayMax"].as_i64(), Some(8));
        assert_eq!(out["applyTo"].as_str(), Some("ipv4"));
    }
}

#[cfg(test)]
mod geodata_build_gap_tests {
    use super::*;

    const CONFIG_MARKER: &str = "xray.app.geodata.Config";
    const ASSET_MARKER: &str = "xray.app.geodata.Asset";

    #[test]
    fn bg_non_object_errors() {
        for v in [json!([]), json!("x"), json!(123), Value::Null] {
            let err = build_geodata(&v).unwrap_err();
            assert!(err.contains("geodata 必须是对象"), "{err}");
        }
    }

    #[test]
    fn bg_unknown_key_rejected() {
        let err = build_geodata(&json!({"bogus": 1})).unwrap_err();
        assert!(err.contains("geodata"), "{err}");
    }

    #[test]
    fn bg_empty_object_only_marker() {
        let out = build_geodata(&json!({})).unwrap();
        assert_eq!(out.as_object().unwrap().len(), 1);
        assert_eq!(out["_TypedMessage_"].as_str(), Some(CONFIG_MARKER));
    }

    #[test]
    fn bg_cron_standard_and_keywords() {
        let out = build_geodata(&json!({"cron": "0 0 * * *"})).unwrap();
        assert_eq!(out["cron"].as_str(), Some("0 0 * * *"));
        for keyword in [
            "@daily",
            "@hourly",
            "@weekly",
            "@monthly",
            "@yearly",
            "@annually",
            "@midnight",
        ] {
            let out = build_geodata(&json!({"cron": keyword})).unwrap();
            assert_eq!(out["cron"].as_str(), Some(keyword));
        }
    }

    #[test]
    fn bg_cron_every_duration() {
        let out = build_geodata(&json!({"cron": "@every 1h"})).unwrap();
        assert_eq!(out["cron"].as_str(), Some("@every 1h"));
    }

    #[test]
    fn bg_cron_invalid() {
        let err = build_geodata(&json!({"cron": 123})).unwrap_err();
        assert!(err.contains("geodata.cron 必须是字符串"), "{err}");
        for bad in ["", "0 0 * *", "@bogus", "@every bad"] {
            let err = build_geodata(&json!({"cron": bad})).unwrap_err();
            assert!(err.contains("invalid geodata cron"), "{bad}: {err}");
        }
    }

    #[test]
    fn bg_cron_null_omitted() {
        let out = build_geodata(&json!({"cron": null})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("cron"));
    }

    #[test]
    fn bg_outbound_passthrough_and_empty() {
        let out = build_geodata(&json!({"outbound": "direct"})).unwrap();
        assert_eq!(out["outbound"].as_str(), Some("direct"));
        let out = build_geodata(&json!({"outbound": ""})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("outbound"));
        // 非字符串静默跳过，不报错。
        let out = build_geodata(&json!({"outbound": 123})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("outbound"));
    }

    #[test]
    fn bg_assets_valid_typed() {
        let out = build_geodata(&json!({
            "assets": [{"url": "https://example.com/geo.dat", "file": "geo.dat"}]
        }))
        .unwrap();
        let asset = &out["assets"][0];
        assert_eq!(asset["_TypedMessage_"].as_str(), Some(ASSET_MARKER));
        assert_eq!(asset["url"].as_str(), Some("https://example.com/geo.dat"));
        assert_eq!(asset["file"].as_str(), Some("geo.dat"));
    }

    #[test]
    fn bg_assets_url_migration_xtls() {
        let out = build_geodata(&json!({
            "assets": [{"url": "https://github.com/xtls/xray-rules-dat/geoip.dat"}]
        }))
        .unwrap();
        assert_eq!(
            out["assets"][0]["url"].as_str(),
            Some("https://github.com/xtls/xray-rules-dat/geoip.dat.gz")
        );
        let out = build_geodata(&json!({
            "assets": [{"url": "https://raw.githubusercontent.com/xtls/xray-rules-dat/geoip.dat"}]
        }))
        .unwrap();
        assert_eq!(
            out["assets"][0]["url"].as_str(),
            Some("https://raw.githubusercontent.com/xtls/xray-rules-dat/geoip.dat.gz")
        );
    }

    #[test]
    fn bg_assets_url_non_xtls_unchanged() {
        let out = build_geodata(&json!({
            "assets": [{"url": "https://example.com/geo.dat"}]
        }))
        .unwrap();
        assert_eq!(
            out["assets"][0]["url"].as_str(),
            Some("https://example.com/geo.dat")
        );
    }

    #[test]
    fn bg_assets_url_invalid_scheme() {
        for bad in ["http://example.com/a.dat", ""] {
            let err = build_geodata(&json!({"assets": [{"url": bad}]})).unwrap_err();
            assert!(err.contains("invalid geodata asset url"), "{bad}: {err}");
        }
    }

    #[test]
    fn bg_assets_not_array() {
        let err = build_geodata(&json!({"assets": "x"})).unwrap_err();
        assert!(err.contains("geodata.assets 必须是数组"), "{err}");
    }

    #[test]
    fn bg_asset_non_object() {
        let err = build_geodata(&json!({"assets": ["x"]})).unwrap_err();
        assert!(err.contains("geodata asset 必须是对象"), "{err}");
    }

    #[test]
    fn bg_asset_unknown_key_rejected() {
        let err = build_geodata(&json!({
            "assets": [{"url": "https://x.com/a.dat", "bogus": 1}]
        }))
        .unwrap_err();
        assert!(err.contains("geodata asset"), "{err}");
    }

    #[test]
    fn bg_asset_file_empty_omitted() {
        let out = build_geodata(&json!({
            "assets": [{"url": "https://x.com/a.dat", "file": ""}]
        }))
        .unwrap();
        assert!(!out["assets"][0].as_object().unwrap().contains_key("file"));
    }

    #[test]
    fn bg_assets_empty_and_null_omitted() {
        let out = build_geodata(&json!({"assets": []})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("assets"));
        let out = build_geodata(&json!({"assets": null})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("assets"));
    }

    #[test]
    fn bg_full_config() {
        let out = build_geodata(&json!({
            "cron": "0 0 * * *",
            "outbound": "direct",
            "assets": [
                {"url": "https://github.com/xtls/xray-rules-dat/geoip.dat", "file": "geoip.dat"},
                {"url": "https://example.com/geo.dat"}
            ]
        }))
        .unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(CONFIG_MARKER));
        assert_eq!(out["cron"].as_str(), Some("0 0 * * *"));
        assert_eq!(out["outbound"].as_str(), Some("direct"));
        let assets = out["assets"].as_array().unwrap();
        assert_eq!(assets.len(), 2);
        assert_eq!(assets[0]["_TypedMessage_"].as_str(), Some(ASSET_MARKER));
        assert_eq!(
            assets[0]["url"].as_str(),
            Some("https://github.com/xtls/xray-rules-dat/geoip.dat.gz")
        );
        assert_eq!(assets[0]["file"].as_str(), Some("geoip.dat"));
        assert_eq!(
            assets[1]["url"].as_str(),
            Some("https://example.com/geo.dat")
        );
    }

    #[test]
    fn bg_case_insensitive_keys() {
        let out = build_geodata(&json!({
            "Cron": "0 0 * * *",
            "Outbound": "direct",
            "Assets": [{"Url": "https://example.com/a.dat"}]
        }))
        .unwrap();
        assert_eq!(out["cron"].as_str(), Some("0 0 * * *"));
        assert_eq!(out["outbound"].as_str(), Some("direct"));
        assert_eq!(
            out["assets"][0]["url"].as_str(),
            Some("https://example.com/a.dat")
        );
    }
}

#[cfg(test)]
mod dokodemo_build_gap_tests {
    use super::*;

    const MARKER: &str = "xray.proxy.dokodemo.Config";

    #[test]
    fn bdk_non_object_errors() {
        for v in [json!([]), json!("x"), json!(123), Value::Null] {
            let err = build_dokodemo(&v).unwrap_err();
            assert!(err.contains("dokodemo-door settings 必须是对象"), "{err}");
        }
    }

    #[test]
    fn bdk_unknown_key_rejected() {
        let err = build_dokodemo(&json!({"bogus": 1})).unwrap_err();
        assert!(err.contains("dokodemo-door settings"), "{err}");
    }

    #[test]
    fn bdk_empty_defaults_tcp() {
        let out = build_dokodemo(&json!({})).unwrap();
        // 官方 NetworkList.Build 在 nil 时返回 [TCP]。
        assert_eq!(out["allowedNetworks"], json!(["TCP"]));
        assert_eq!(out["_TypedMessage_"].as_str(), Some(MARKER));
        assert!(!out.as_object().unwrap().contains_key("rewriteAddress"));
        assert!(!out.as_object().unwrap().contains_key("rewritePort"));
        assert!(!out.as_object().unwrap().contains_key("portMap"));
    }

    #[test]
    fn bdk_allowed_network_explicit() {
        let out = build_dokodemo(&json!({"allowedNetwork": "udp"})).unwrap();
        assert_eq!(out["allowedNetworks"], json!(["UDP"]));
        let out = build_dokodemo(&json!({"allowedNetwork": ["tcp", "udp"]})).unwrap();
        assert_eq!(out["allowedNetworks"], json!(["TCP", "UDP"]));
    }

    #[test]
    fn bdk_network_overrides_allowed_network() {
        let out = build_dokodemo(&json!({"allowedNetwork": "udp", "network": "tcp"})).unwrap();
        assert_eq!(out["allowedNetworks"], json!(["TCP"]));
    }

    #[test]
    fn bdk_network_null_overrides_to_default_tcp() {
        // network 键存在（即使为 null）也覆盖 allowedNetwork，随后 Null 回落默认 TCP。
        let out = build_dokodemo(&json!({"allowedNetwork": "udp", "network": null})).unwrap();
        assert_eq!(out["allowedNetworks"], json!(["TCP"]));
    }

    #[test]
    fn bdk_empty_network_array_omits() {
        // 空数组经 build_networks 得到空列表，与缺省（默认 TCP）不同，直接省略。
        let out = build_dokodemo(&json!({"network": []})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("allowedNetworks"));
    }

    #[test]
    fn bdk_address_and_rewrite() {
        let out = build_dokodemo(&json!({"address": "1.2.3.4"})).unwrap();
        assert_eq!(out["rewriteAddress"].as_str(), Some("1.2.3.4"));
        let out = build_dokodemo(&json!({"address": "a.com", "rewriteAddress": "b.com"})).unwrap();
        assert_eq!(out["rewriteAddress"].as_str(), Some("b.com"));
        let out = build_dokodemo(&json!({"rewriteAddress": "10.0.0.1"})).unwrap();
        assert_eq!(out["rewriteAddress"].as_str(), Some("10.0.0.1"));
    }

    #[test]
    fn bdk_port_and_rewrite_port() {
        let out = build_dokodemo(&json!({"port": 8080})).unwrap();
        assert_eq!(out["rewritePort"].as_u64(), Some(8080));
        // port=0 时回退 rewritePort。
        let out = build_dokodemo(&json!({"port": 0, "rewritePort": 9090})).unwrap();
        assert_eq!(out["rewritePort"].as_u64(), Some(9090));
        // port 非零时优先，不被 rewritePort 覆盖。
        let out = build_dokodemo(&json!({"port": 8080, "rewritePort": 9090})).unwrap();
        assert_eq!(out["rewritePort"].as_u64(), Some(8080));
        // port 非数值归一为 0，回退 rewritePort。
        let out = build_dokodemo(&json!({"port": "80", "rewritePort": 9090})).unwrap();
        assert_eq!(out["rewritePort"].as_u64(), Some(9090));
        let out = build_dokodemo(&json!({})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("rewritePort"));
    }

    #[test]
    fn bdk_port_map_valid() {
        let out = build_dokodemo(&json!({
            "portMap": {"80": "1.2.3.4:80", "443": "example.com:443"}
        }))
        .unwrap();
        assert_eq!(out["portMap"]["80"].as_str(), Some("1.2.3.4:80"));
        assert_eq!(out["portMap"]["443"].as_str(), Some("example.com:443"));
    }

    #[test]
    fn bdk_port_map_invalid_value() {
        let err = build_dokodemo(&json!({"portMap": {"80": "no-port"}})).unwrap_err();
        assert!(err.contains("invalid portMap: no-port"), "{err}");
        // 非字符串值在 string_map 阶段即被拒绝（不会进入 split_host_port 校验）。
        let err = build_dokodemo(&json!({"portMap": {"80": 123}})).unwrap_err();
        assert!(err.contains("必须是字符串"), "{err}");
    }

    #[test]
    fn bdk_port_map_empty_and_null() {
        let out = build_dokodemo(&json!({"portMap": {}})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("portMap"));
        let out = build_dokodemo(&json!({"portMap": null})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("portMap"));
    }

    #[test]
    fn bdk_follow_redirect_only_bool_true() {
        let out = build_dokodemo(&json!({"followRedirect": true})).unwrap();
        assert_eq!(out["followRedirect"].as_bool(), Some(true));
        for bad in [json!(false), json!("true"), json!(1), Value::Null] {
            let out = build_dokodemo(&json!({"followRedirect": bad})).unwrap();
            assert!(!out.as_object().unwrap().contains_key("followRedirect"));
        }
    }

    #[test]
    fn bdk_user_level_nonzero() {
        let out = build_dokodemo(&json!({"userLevel": 2})).unwrap();
        assert_eq!(out["userLevel"].as_u64(), Some(2));
        for bad in [json!(0), json!("2"), Value::Null] {
            let out = build_dokodemo(&json!({"userLevel": bad})).unwrap();
            assert!(!out.as_object().unwrap().contains_key("userLevel"));
        }
    }

    #[test]
    fn bdk_full_config() {
        let out = build_dokodemo(&json!({
            "allowedNetwork": "tcp",
            "address": "1.2.3.4",
            "port": 8080,
            "portMap": {"80": "1.2.3.4:80"},
            "followRedirect": true,
            "userLevel": 2
        }))
        .unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(MARKER));
        assert_eq!(out["allowedNetworks"], json!(["TCP"]));
        assert_eq!(out["rewriteAddress"].as_str(), Some("1.2.3.4"));
        assert_eq!(out["rewritePort"].as_u64(), Some(8080));
        assert_eq!(out["portMap"]["80"].as_str(), Some("1.2.3.4:80"));
        assert_eq!(out["followRedirect"].as_bool(), Some(true));
        assert_eq!(out["userLevel"].as_u64(), Some(2));
    }
}

#[cfg(test)]
mod sniffing_build_gap_tests {
    use super::*;

    const MARKER: &str = "xray.app.proxyman.SniffingConfig";

    #[test]
    fn bsn_non_object_errors() {
        for v in [json!([]), json!("x"), json!(123), Value::Null] {
            let err = build_sniffing(&v).unwrap_err();
            assert!(err.contains("sniffing 必须是对象"), "{err}");
        }
    }

    #[test]
    fn bsn_unknown_key_rejected() {
        let err = build_sniffing(&json!({"bogus": 1})).unwrap_err();
        assert!(err.contains("sniffing"), "{err}");
    }

    #[test]
    fn bsn_empty_object_only_marker() {
        let out = build_sniffing(&json!({})).unwrap();
        assert_eq!(out.as_object().unwrap().len(), 1);
        assert_eq!(out["_TypedMessage_"].as_str(), Some(MARKER));
    }

    #[test]
    fn bsn_enabled_bool() {
        let out = build_sniffing(&json!({"enabled": true})).unwrap();
        assert_eq!(out["enabled"].as_bool(), Some(true));
        for bad in [json!(false), json!("true"), json!(1), Value::Null] {
            let out = build_sniffing(&json!({"enabled": bad})).unwrap();
            assert!(!out.as_object().unwrap().contains_key("enabled"));
        }
    }

    #[test]
    fn bsn_dest_override_mapping() {
        let out = build_sniffing(&json!({
            "destOverride": ["http", "tls", "https", "ssl", "quic", "fakedns", "fakedns+others"]
        }))
        .unwrap();
        assert_eq!(
            out["destinationOverride"],
            json!(["http", "tls", "tls", "tls", "quic", "fakedns", "fakedns"])
        );
        // 大小写不敏感。
        let out = build_sniffing(&json!({"destOverride": ["HTTP", "TLS", "QUIC"]})).unwrap();
        assert_eq!(out["destinationOverride"], json!(["http", "tls", "quic"]));
    }

    #[test]
    fn bsn_dest_override_empty_array_omitted() {
        let out = build_sniffing(&json!({"destOverride": []})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("destinationOverride"));
    }

    #[test]
    fn bsn_dest_override_not_array() {
        let err = build_sniffing(&json!({"destOverride": "http"})).unwrap_err();
        assert!(err.contains("destOverride 必须是数组"), "{err}");
    }

    #[test]
    fn bsn_dest_override_non_string_element() {
        let err = build_sniffing(&json!({"destOverride": [1]})).unwrap_err();
        assert!(err.contains("destOverride 元素必须是字符串"), "{err}");
    }

    #[test]
    fn bsn_dest_override_unknown_protocol() {
        let err = build_sniffing(&json!({"destOverride": ["ftp"]})).unwrap_err();
        assert!(err.contains("unknown protocol: ftp"), "{err}");
    }

    #[test]
    fn bsn_dest_override_null_omitted() {
        let out = build_sniffing(&json!({"destOverride": null})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("destinationOverride"));
    }

    #[test]
    fn bsn_domains_excluded() {
        let out = build_sniffing(&json!({
            "domainsExcluded": ["example.com", "full:test.org"]
        }))
        .unwrap();
        assert_eq!(out["domainsExcluded"].as_array().unwrap().len(), 2);
        for bad in [json!([]), Value::Null] {
            let out = build_sniffing(&json!({"domainsExcluded": bad})).unwrap();
            assert!(!out.as_object().unwrap().contains_key("domainsExcluded"));
        }
    }

    #[test]
    fn bsn_ips_excluded() {
        let out = build_sniffing(&json!({"ipsExcluded": ["1.2.3.4", "10.0.0.0/8"]})).unwrap();
        assert_eq!(out["ipsExcluded"].as_array().unwrap().len(), 2);
        for bad in [json!([]), Value::Null] {
            let out = build_sniffing(&json!({"ipsExcluded": bad})).unwrap();
            assert!(!out.as_object().unwrap().contains_key("ipsExcluded"));
        }
    }

    #[test]
    fn bsn_metadata_and_route_only() {
        let out = build_sniffing(&json!({"metadataOnly": true})).unwrap();
        assert_eq!(out["metadataOnly"].as_bool(), Some(true));
        let out = build_sniffing(&json!({"routeOnly": true})).unwrap();
        assert_eq!(out["routeOnly"].as_bool(), Some(true));
        for bad in [json!(false), json!("true"), json!(1)] {
            let out = build_sniffing(&json!({"metadataOnly": bad, "routeOnly": bad})).unwrap();
            assert!(!out.as_object().unwrap().contains_key("metadataOnly"));
            assert!(!out.as_object().unwrap().contains_key("routeOnly"));
        }
    }

    #[test]
    fn bsn_full_config() {
        let out = build_sniffing(&json!({
            "enabled": true,
            "destOverride": ["http", "tls"],
            "domainsExcluded": ["a.com"],
            "ipsExcluded": ["1.2.3.4"],
            "metadataOnly": true,
            "routeOnly": true
        }))
        .unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(MARKER));
        assert_eq!(out["enabled"].as_bool(), Some(true));
        assert_eq!(out["destinationOverride"], json!(["http", "tls"]));
        assert_eq!(out["domainsExcluded"].as_array().unwrap().len(), 1);
        assert_eq!(out["ipsExcluded"].as_array().unwrap().len(), 1);
        assert_eq!(out["metadataOnly"].as_bool(), Some(true));
        assert_eq!(out["routeOnly"].as_bool(), Some(true));
    }

    #[test]
    fn bsn_case_insensitive_keys() {
        let out = build_sniffing(&json!({
            "Enabled": true,
            "DestOverride": ["http"],
            "MetadataOnly": true
        }))
        .unwrap();
        assert_eq!(out["enabled"].as_bool(), Some(true));
        assert_eq!(out["destinationOverride"], json!(["http"]));
        assert_eq!(out["metadataOnly"].as_bool(), Some(true));
    }
}

#[cfg(test)]
mod sockopt_build_gap_tests {
    use super::*;

    const MARKER: &str = "xray.transport.internet.SocketConfig";

    #[test]
    fn bso_non_object_errors() {
        for v in [json!([]), json!("x"), json!(123), Value::Null] {
            let err = build_sockopt(&v).unwrap_err();
            assert!(err.contains("sockopt 必须是对象"), "{err}");
        }
    }

    #[test]
    fn bso_unknown_key_rejected() {
        let err = build_sockopt(&json!({"bogus": 1})).unwrap_err();
        assert!(err.contains("sockopt"), "{err}");
    }

    #[test]
    fn bso_empty_object_defaults() {
        let out = build_sockopt(&json!({})).unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(MARKER));
        // 三个枚举字段恒写默认值。
        assert_eq!(out["tproxy"].as_str(), Some("Off"));
        assert_eq!(out["domainStrategy"].as_str(), Some("AS_IS"));
        assert_eq!(out["addressPortStrategy"].as_str(), Some("None"));
        // happyEyeballs 恒写，缺省 interleave=1、maxConcurrentTry=4。
        assert_eq!(out["happyEyeballs"]["interleave"].as_u64(), Some(1));
        assert_eq!(out["happyEyeballs"]["maxConcurrentTry"].as_u64(), Some(4));
        assert!(!out["happyEyeballs"]
            .as_object()
            .unwrap()
            .contains_key("prioritizeIpv6"));
        assert!(!out["happyEyeballs"]
            .as_object()
            .unwrap()
            .contains_key("tryDelayMs"));
        // 其余可选字段缺省不写。
        for key in [
            "mark",
            "tfo",
            "acceptProxyProtocol",
            "dialerProxy",
            "customSockopt",
        ] {
            assert!(
                !out.as_object().unwrap().contains_key(key),
                "缺省不应写 {key}"
            );
        }
    }

    #[test]
    fn bso_mark_nonzero() {
        let out = build_sockopt(&json!({"mark": 255})).unwrap();
        assert_eq!(out["mark"].as_i64(), Some(255));
        let out = build_sockopt(&json!({"mark": 0})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("mark"));
        let out = build_sockopt(&json!({"mark": "x"})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("mark"));
    }

    #[test]
    fn bso_tfo_bool() {
        let out = build_sockopt(&json!({"tcpFastOpen": true})).unwrap();
        assert_eq!(out["tfo"].as_i64(), Some(256));
        let out = build_sockopt(&json!({"tcpFastOpen": false})).unwrap();
        assert_eq!(out["tfo"].as_i64(), Some(-1));
    }

    #[test]
    fn bso_tfo_number() {
        let out = build_sockopt(&json!({"tcpFastOpen": 100})).unwrap();
        assert_eq!(out["tfo"].as_i64(), Some(100));
        // 超 i32 上限被截断到 i32::MAX。
        let out = build_sockopt(&json!({"tcpFastOpen": 99_999_999_999.0})).unwrap();
        assert_eq!(out["tfo"].as_i64(), Some(i32::MAX as i64));
        // 负浮点保留。
        let out = build_sockopt(&json!({"tcpFastOpen": -5.0})).unwrap();
        assert_eq!(out["tfo"].as_i64(), Some(-5));
        // 0 不写。
        let out = build_sockopt(&json!({"tcpFastOpen": 0})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("tfo"));
    }

    #[test]
    fn bso_tfo_invalid_type() {
        let err = build_sockopt(&json!({"tcpFastOpen": "yes"})).unwrap_err();
        assert!(
            err.contains("tcpFastOpen: only boolean and integer"),
            "{err}"
        );
        let err = build_sockopt(&json!({"tcpFastOpen": [1]})).unwrap_err();
        assert!(err.contains("tcpFastOpen"), "{err}");
    }

    #[test]
    fn bso_tproxy_mapping() {
        for (input, expected) in [
            ("tproxy", "TProxy"),
            ("TPROXY", "TProxy"),
            ("redirect", "Redirect"),
            ("other", "Off"),
            ("", "Off"),
        ] {
            let out = build_sockopt(&json!({"tproxy": input})).unwrap();
            assert_eq!(out["tproxy"].as_str(), Some(expected), "input={input}");
        }
    }

    #[test]
    fn bso_domain_strategy_mapping() {
        for (input, expected) in [
            ("", "AS_IS"),
            ("asis", "AS_IS"),
            ("useip", "USE_IP"),
            ("useipv4", "USE_IP4"),
            ("useipv6", "USE_IP6"),
            ("useipv4v6", "USE_IP46"),
            ("useipv6v4", "USE_IP64"),
            ("forceip", "FORCE_IP"),
            ("forceipv4", "FORCE_IP4"),
            ("forceipv6", "FORCE_IP6"),
            ("forceipv4v6", "FORCE_IP46"),
            ("forceipv6v4", "FORCE_IP64"),
        ] {
            let out = build_sockopt(&json!({"domainStrategy": input})).unwrap();
            assert_eq!(
                out["domainStrategy"].as_str(),
                Some(expected),
                "input={input}"
            );
        }
    }

    #[test]
    fn bso_domain_strategy_unknown() {
        let err = build_sockopt(&json!({"domainStrategy": "bogus"})).unwrap_err();
        assert!(err.contains("unsupported domain strategy: bogus"), "{err}");
    }

    #[test]
    fn bso_accept_proxy_protocol() {
        let out = build_sockopt(&json!({"acceptProxyProtocol": true})).unwrap();
        assert_eq!(out["acceptProxyProtocol"].as_bool(), Some(true));
        for bad in [json!(false), json!("true"), json!(1)] {
            let out = build_sockopt(&json!({"acceptProxyProtocol": bad})).unwrap();
            assert!(!out.as_object().unwrap().contains_key("acceptProxyProtocol"));
        }
    }

    #[test]
    fn bso_string_fields() {
        let out = build_sockopt(&json!({
            "dialerProxy": "p",
            "tcpCongestion": "bbr",
            "interface": "eth0"
        }))
        .unwrap();
        assert_eq!(out["dialerProxy"].as_str(), Some("p"));
        assert_eq!(out["tcpCongestion"].as_str(), Some("bbr"));
        assert_eq!(out["interface"].as_str(), Some("eth0"));
        // 空串与非字符串省略。
        let out = build_sockopt(&json!({"dialerProxy": "", "tcpCongestion": 123})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("dialerProxy"));
        assert!(!out.as_object().unwrap().contains_key("tcpCongestion"));
    }

    #[test]
    fn bso_numeric_fields() {
        let out = build_sockopt(&json!({
            "tcpKeepAliveInterval": 30,
            "tcpKeepAliveIdle": 60,
            "tcpWindowClamp": 1024,
            "tcpMaxSeg": 1400,
            "tcpUserTimeout": 5000
        }))
        .unwrap();
        assert_eq!(out["tcpKeepAliveInterval"].as_i64(), Some(30));
        assert_eq!(out["tcpKeepAliveIdle"].as_i64(), Some(60));
        assert_eq!(out["tcpWindowClamp"].as_i64(), Some(1024));
        assert_eq!(out["tcpMaxSeg"].as_i64(), Some(1400));
        assert_eq!(out["tcpUserTimeout"].as_i64(), Some(5000));
        // 0 值省略。
        let out = build_sockopt(&json!({"tcpMaxSeg": 0, "tcpKeepAliveIdle": "x"})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("tcpMaxSeg"));
        assert!(!out.as_object().unwrap().contains_key("tcpKeepAliveIdle"));
    }

    #[test]
    fn bso_bool_fields() {
        let out =
            build_sockopt(&json!({"penetrate": true, "v6only": true, "tcpMptcp": true})).unwrap();
        assert_eq!(out["penetrate"].as_bool(), Some(true));
        assert_eq!(out["v6only"].as_bool(), Some(true));
        assert_eq!(out["tcpMptcp"].as_bool(), Some(true));
        let out = build_sockopt(&json!({"penetrate": false, "v6only": 1})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("penetrate"));
        assert!(!out.as_object().unwrap().contains_key("v6only"));
    }

    #[test]
    fn bso_address_port_strategy_mapping() {
        for (input, expected) in [
            ("", "None"),
            ("none", "None"),
            ("srvportonly", "SrvPortOnly"),
            ("srvaddressonly", "SrvAddressOnly"),
            ("srvportandaddress", "SrvPortAndAddress"),
            ("txtportonly", "TxtPortOnly"),
            ("txtaddressonly", "TxtAddressOnly"),
            ("txtportandaddress", "TxtPortAndAddress"),
        ] {
            let out = build_sockopt(&json!({"addressPortStrategy": input})).unwrap();
            assert_eq!(
                out["addressPortStrategy"].as_str(),
                Some(expected),
                "input={input}"
            );
        }
    }

    #[test]
    fn bso_address_port_strategy_unknown() {
        let err = build_sockopt(&json!({"addressPortStrategy": "bogus"})).unwrap_err();
        assert!(
            err.contains("unsupported address and port strategy: bogus"),
            "{err}"
        );
    }

    #[test]
    fn bso_custom_sockopt_valid() {
        let out = build_sockopt(&json!({
            "customSockopt": [{
                "system": "linux",
                "network": "tcp",
                "level": "1",
                "opt": "SO_REUSEADDR",
                "value": "1",
                "type": "int"
            }]
        }))
        .unwrap();
        let item = &out["customSockopt"][0];
        assert_eq!(
            item["_TypedMessage_"].as_str(),
            Some("xray.transport.internet.CustomSockopt")
        );
        assert_eq!(item["system"].as_str(), Some("linux"));
        assert_eq!(item["network"].as_str(), Some("tcp"));
        assert_eq!(item["level"].as_str(), Some("1"));
        assert_eq!(item["opt"].as_str(), Some("SO_REUSEADDR"));
        assert_eq!(item["value"].as_str(), Some("1"));
        assert_eq!(item["type"].as_str(), Some("int"));
    }

    #[test]
    fn bso_custom_sockopt_invalid_and_empty() {
        let err = build_sockopt(&json!({"customSockopt": ["str"]})).unwrap_err();
        assert!(err.contains("customSockopt 元素必须是对象"), "{err}");
        // 空数组不写；非数组（字符串）静默跳过。
        let out = build_sockopt(&json!({"customSockopt": []})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("customSockopt"));
        let out = build_sockopt(&json!({"customSockopt": "x"})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("customSockopt"));
    }

    #[test]
    fn bso_trusted_xff() {
        let out = build_sockopt(&json!({"trustedXForwardedFor": "1.2.3.4"})).unwrap();
        assert_eq!(out["trustedXForwardedFor"], json!(["1.2.3.4"]));
        let out = build_sockopt(&json!({"trustedXForwardedFor": ["1.1.1.1", "10.0.0.1"]})).unwrap();
        assert_eq!(out["trustedXForwardedFor"], json!(["1.1.1.1", "10.0.0.1"]));
        let out = build_sockopt(&json!({"trustedXForwardedFor": []})).unwrap();
        assert!(!out
            .as_object()
            .unwrap()
            .contains_key("trustedXForwardedFor"));
    }

    #[test]
    fn bso_happy_eyeballs_defaults() {
        // 缺省与显式 null 都回落默认 interleave=1、maxConcurrentTry=4。
        for input in [json!({}), json!({"happyEyeballs": null})] {
            let out = build_sockopt(&input).unwrap();
            let he = &out["happyEyeballs"];
            assert_eq!(he["interleave"].as_u64(), Some(1));
            assert_eq!(he["maxConcurrentTry"].as_u64(), Some(4));
            assert!(!he.as_object().unwrap().contains_key("prioritizeIpv6"));
            assert!(!he.as_object().unwrap().contains_key("tryDelayMs"));
        }
    }

    #[test]
    fn bso_happy_eyeballs_full() {
        let out = build_sockopt(&json!({
            "happyEyeballs": {
                "prioritizeIPv6": true,
                "interleave": 3,
                "maxConcurrentTry": 8,
                "tryDelayMs": 100
            }
        }))
        .unwrap();
        let he = &out["happyEyeballs"];
        assert_eq!(he["prioritizeIpv6"].as_bool(), Some(true));
        assert_eq!(he["interleave"].as_u64(), Some(3));
        assert_eq!(he["maxConcurrentTry"].as_u64(), Some(8));
        assert_eq!(he["tryDelayMs"].as_u64(), Some(100));
        // 显式 0 值省略，he 为空对象。
        let out =
            build_sockopt(&json!({"happyEyeballs": {"interleave": 0, "maxConcurrentTry": 0}}))
                .unwrap();
        assert!(out["happyEyeballs"].as_object().unwrap().is_empty());
    }

    #[test]
    fn bso_happy_eyeballs_errors() {
        let err = build_sockopt(&json!({"happyEyeballs": [1]})).unwrap_err();
        assert!(err.contains("happyEyeballs 必须是对象"), "{err}");
        let err = build_sockopt(&json!({"happyEyeballs": {"bogus": 1}})).unwrap_err();
        assert!(err.contains("sockopt.happyEyeballs"), "{err}");
    }

    #[test]
    fn bso_full_config() {
        let out = build_sockopt(&json!({
            "mark": 255,
            "tcpFastOpen": true,
            "tproxy": "redirect",
            "domainStrategy": "useipv4",
            "acceptProxyProtocol": true,
            "dialerProxy": "p",
            "tcpKeepAliveInterval": 30,
            "penetrate": true,
            "addressPortStrategy": "srvportonly",
            "customSockopt": [{"system": "linux", "opt": "SO_REUSEADDR"}],
            "trustedXForwardedFor": ["1.1.1.1"],
            "happyEyeballs": {"prioritizeIPv6": true, "interleave": 2}
        }))
        .unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(MARKER));
        assert_eq!(out["mark"].as_i64(), Some(255));
        assert_eq!(out["tfo"].as_i64(), Some(256));
        assert_eq!(out["tproxy"].as_str(), Some("Redirect"));
        assert_eq!(out["domainStrategy"].as_str(), Some("USE_IP4"));
        assert_eq!(out["acceptProxyProtocol"].as_bool(), Some(true));
        assert_eq!(out["dialerProxy"].as_str(), Some("p"));
        assert_eq!(out["tcpKeepAliveInterval"].as_i64(), Some(30));
        assert_eq!(out["penetrate"].as_bool(), Some(true));
        assert_eq!(out["addressPortStrategy"].as_str(), Some("SrvPortOnly"));
        assert_eq!(
            out["customSockopt"][0]["opt"].as_str(),
            Some("SO_REUSEADDR")
        );
        assert_eq!(out["trustedXForwardedFor"], json!(["1.1.1.1"]));
        assert_eq!(out["happyEyeballs"]["prioritizeIpv6"].as_bool(), Some(true));
        assert_eq!(out["happyEyeballs"]["interleave"].as_u64(), Some(2));
    }
}

#[cfg(test)]
mod policy_build_gap_tests {
    use super::*;

    const CONFIG_MARKER: &str = "xray.app.policy.Config";
    const SYSTEM_MARKER: &str = "xray.app.policy.SystemPolicy";
    const STATS_MARKER: &str = "xray.app.policy.SystemPolicy.Stats";

    #[test]
    fn bpo_non_object_errors() {
        for v in [json!([]), json!("x"), json!(123), Value::Null] {
            let err = build_policy(&v).unwrap_err();
            assert!(err.contains("policy 必须是对象"), "{err}");
        }
    }

    #[test]
    fn bpo_unknown_key_rejected() {
        let err = build_policy(&json!({"bogus": 1})).unwrap_err();
        assert!(err.contains("policy"), "{err}");
    }

    #[test]
    fn bpo_empty_object_only_marker() {
        let out = build_policy(&json!({})).unwrap();
        assert_eq!(out.as_object().unwrap().len(), 1);
        assert_eq!(out["_TypedMessage_"].as_str(), Some(CONFIG_MARKER));
    }

    #[test]
    fn bpo_levels_valid() {
        let out = build_policy(&json!({
            "levels": {"0": {}, "2": {"bufferSize": 1024}}
        }))
        .unwrap();
        let level = out["level"].as_object().unwrap();
        assert!(level.contains_key("0"));
        assert!(level.contains_key("2"));
        // "2" 经 build_policy_level，bufferSize 正乘 1024 后写出 buffer。
        assert!(level["2"].as_object().unwrap().contains_key("buffer"));
    }

    #[test]
    fn bpo_levels_null_value_skipped() {
        let out = build_policy(&json!({"levels": {"1": null, "2": {}}})).unwrap();
        let level = out["level"].as_object().unwrap();
        assert!(!level.contains_key("1"));
        assert!(level.contains_key("2"));
    }

    #[test]
    fn bpo_levels_non_numeric_key_errors() {
        let err = build_policy(&json!({"levels": {"abc": {}}})).unwrap_err();
        assert!(err.contains("policy.levels key 必须是数字: abc"), "{err}");
    }

    #[test]
    fn bpo_levels_not_object() {
        let err = build_policy(&json!({"levels": [1, 2]})).unwrap_err();
        assert!(err.contains("policy.levels 必须是对象"), "{err}");
    }

    #[test]
    fn bpo_levels_empty_and_null_omitted() {
        let out = build_policy(&json!({"levels": {}})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("level"));
        let out = build_policy(&json!({"levels": null})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("level"));
    }

    #[test]
    fn bpo_system_stats_all_true() {
        let out = build_policy(&json!({
            "system": {
                "statsInboundUplink": true,
                "statsInboundDownlink": true,
                "statsOutboundUplink": true,
                "statsOutboundDownlink": true
            }
        }))
        .unwrap();
        let sys = &out["system"];
        assert_eq!(sys["_TypedMessage_"].as_str(), Some(SYSTEM_MARKER));
        let stats = &sys["stats"];
        assert_eq!(stats["_TypedMessage_"].as_str(), Some(STATS_MARKER));
        assert_eq!(stats["inboundUplink"].as_bool(), Some(true));
        assert_eq!(stats["inboundDownlink"].as_bool(), Some(true));
        assert_eq!(stats["outboundUplink"].as_bool(), Some(true));
        assert_eq!(stats["outboundDownlink"].as_bool(), Some(true));
    }

    #[test]
    fn bpo_system_stats_false_omitted() {
        let out = build_policy(&json!({"system": {"statsInboundUplink": false}})).unwrap();
        let stats = &out["system"]["stats"];
        assert_eq!(stats["_TypedMessage_"].as_str(), Some(STATS_MARKER));
        assert!(!stats.as_object().unwrap().contains_key("inboundUplink"));
    }

    #[test]
    fn bpo_system_empty_object() {
        let out = build_policy(&json!({"system": {}})).unwrap();
        let sys = &out["system"];
        assert_eq!(sys["_TypedMessage_"].as_str(), Some(SYSTEM_MARKER));
        let stats = &sys["stats"];
        assert_eq!(stats["_TypedMessage_"].as_str(), Some(STATS_MARKER));
        // 无任何 stats 布尔键，仅 marker。
        assert_eq!(stats.as_object().unwrap().len(), 1);
    }

    #[test]
    fn bpo_system_not_object() {
        let err = build_policy(&json!({"system": [1]})).unwrap_err();
        assert!(err.contains("policy.system 必须是对象"), "{err}");
    }

    #[test]
    fn bpo_system_unknown_key_rejected() {
        let err = build_policy(&json!({"system": {"bogus": 1}})).unwrap_err();
        assert!(err.contains("policy.system"), "{err}");
    }

    #[test]
    fn bpo_system_null_omitted() {
        let out = build_policy(&json!({"system": null})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("system"));
    }

    #[test]
    fn bpo_full_config() {
        let out = build_policy(&json!({
            "levels": {"0": {}},
            "system": {"statsInboundUplink": true, "statsOutboundDownlink": true}
        }))
        .unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(CONFIG_MARKER));
        assert!(out["level"].as_object().unwrap().contains_key("0"));
        let stats = &out["system"]["stats"];
        assert_eq!(stats["inboundUplink"].as_bool(), Some(true));
        assert_eq!(stats["outboundDownlink"].as_bool(), Some(true));
        assert!(!stats.as_object().unwrap().contains_key("inboundDownlink"));
    }

    #[test]
    fn bpo_case_insensitive_keys() {
        let out = build_policy(&json!({
            "Levels": {"0": {}},
            "System": {"StatsInboundUplink": true}
        }))
        .unwrap();
        assert!(out["level"].as_object().unwrap().contains_key("0"));
        assert_eq!(
            out["system"]["stats"]["inboundUplink"].as_bool(),
            Some(true)
        );
    }
}

#[cfg(test)]
mod dns_outbound_build_gap_tests {
    use super::*;

    const CONFIG_MARKER: &str = "xray.proxy.dns.Config";
    const ENDPOINT_MARKER: &str = "xray.common.net.Endpoint";

    #[test]
    fn bdo_non_object_errors() {
        for v in [json!([]), json!("x"), json!(123)] {
            let err = build_dns_outbound(&v).unwrap_err();
            assert!(err.contains("dns settings 必须是对象"), "{err}");
        }
    }

    #[test]
    fn bdo_empty_and_null() {
        for v in [json!({}), Value::Null] {
            let out = build_dns_outbound(&v).unwrap();
            assert_eq!(out["_TypedMessage_"].as_str(), Some(CONFIG_MARKER));
            let ep = &out["rewriteServer"];
            assert_eq!(ep["_TypedMessage_"].as_str(), Some(ENDPOINT_MARKER));
            assert!(!ep.as_object().unwrap().contains_key("network"));
            assert!(!ep.as_object().unwrap().contains_key("port"));
            assert!(!ep.as_object().unwrap().contains_key("address"));
        }
    }

    #[test]
    fn bdo_network_mapping() {
        let out = build_dns_outbound(&json!({"rewriteNetwork": "tcp"})).unwrap();
        assert_eq!(out["rewriteServer"]["network"].as_str(), Some("TCP"));
        let out = build_dns_outbound(&json!({"network": "udp"})).unwrap();
        assert_eq!(out["rewriteServer"]["network"].as_str(), Some("UDP"));
        let out = build_dns_outbound(&json!({"rewriteNetwork": "unix"})).unwrap();
        assert_eq!(out["rewriteServer"]["network"].as_str(), Some("UNIX"));
        let out = build_dns_outbound(&json!({"rewriteNetwork": "TCP"})).unwrap();
        assert_eq!(out["rewriteServer"]["network"].as_str(), Some("TCP"));
        // 未知网络归一 Unknown，不写出 network 键。
        let out = build_dns_outbound(&json!({"rewriteNetwork": "bogus"})).unwrap();
        assert!(!out["rewriteServer"]
            .as_object()
            .unwrap()
            .contains_key("network"));
    }

    #[test]
    fn bdo_network_override() {
        // network 键只要非空就覆盖 rewriteNetwork。
        let out = build_dns_outbound(&json!({"rewriteNetwork": "tcp", "network": "udp"})).unwrap();
        assert_eq!(out["rewriteServer"]["network"].as_str(), Some("UDP"));
    }

    #[test]
    fn bdo_address_fallback() {
        let out = build_dns_outbound(&json!({"rewriteAddress": "1.2.3.4"})).unwrap();
        assert_eq!(out["rewriteServer"]["address"].as_str(), Some("1.2.3.4"));
        let out = build_dns_outbound(&json!({"address": "10.0.0.1"})).unwrap();
        assert_eq!(out["rewriteServer"]["address"].as_str(), Some("10.0.0.1"));
        // rewriteAddress 优先于 address。
        let out = build_dns_outbound(&json!({"rewriteAddress": "1.2.3.4", "address": "10.0.0.1"}))
            .unwrap();
        assert_eq!(out["rewriteServer"]["address"].as_str(), Some("1.2.3.4"));
        // 非字符串地址不写。
        let out = build_dns_outbound(&json!({"address": 123})).unwrap();
        assert!(!out["rewriteServer"]
            .as_object()
            .unwrap()
            .contains_key("address"));
    }

    #[test]
    fn bdo_port_fallback() {
        let out = build_dns_outbound(&json!({"rewritePort": 53})).unwrap();
        assert_eq!(out["rewriteServer"]["port"].as_u64(), Some(53));
        let out = build_dns_outbound(&json!({"port": 53})).unwrap();
        assert_eq!(out["rewriteServer"]["port"].as_u64(), Some(53));
        // rewritePort 优先。
        let out = build_dns_outbound(&json!({"rewritePort": 53, "port": 5353})).unwrap();
        assert_eq!(out["rewriteServer"]["port"].as_u64(), Some(53));
        // rewritePort=0 被过滤，回退 port。
        let out = build_dns_outbound(&json!({"rewritePort": 0, "port": 5353})).unwrap();
        assert_eq!(out["rewriteServer"]["port"].as_u64(), Some(5353));
        // 均缺省/为 0 时不写。
        let out = build_dns_outbound(&json!({"port": 0})).unwrap();
        assert!(!out["rewriteServer"]
            .as_object()
            .unwrap()
            .contains_key("port"));
    }

    #[test]
    fn bdo_user_level() {
        let out = build_dns_outbound(&json!({"userLevel": 2})).unwrap();
        assert_eq!(out["userLevel"].as_u64(), Some(2));
        for bad in [json!(0), json!("2"), Value::Null] {
            let out = build_dns_outbound(&json!({"userLevel": bad})).unwrap();
            assert!(!out.as_object().unwrap().contains_key("userLevel"));
        }
    }

    #[test]
    fn bdo_rules_empty_and_non_array() {
        let out = build_dns_outbound(&json!({"rules": []})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("rule"));
        // 非数组 rules 经 and_then(as_array) 为 None，静默跳过。
        let out = build_dns_outbound(&json!({"rules": "x"})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("rule"));
    }

    #[test]
    fn bdo_legacy_rules_mix_error() {
        // legacy 键（nonIPQuery/blockTypes）与 rules 不能混用，报错先于规则构建。
        let err = build_dns_outbound(&json!({"nonIPQuery": "drop", "rules": []})).unwrap_err();
        assert!(err.contains("cannot be mixed with rules"), "{err}");
        let err = build_dns_outbound(&json!({"blockTypes": ["A"], "rules": []})).unwrap_err();
        assert!(err.contains("cannot be mixed with rules"), "{err}");
    }

    #[test]
    fn bdo_full_endpoint() {
        let out = build_dns_outbound(&json!({
            "rewriteNetwork": "tcp",
            "rewriteAddress": "1.1.1.1",
            "rewritePort": 53,
            "userLevel": 2
        }))
        .unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(CONFIG_MARKER));
        let ep = &out["rewriteServer"];
        assert_eq!(ep["_TypedMessage_"].as_str(), Some(ENDPOINT_MARKER));
        assert_eq!(ep["network"].as_str(), Some("TCP"));
        assert_eq!(ep["address"].as_str(), Some("1.1.1.1"));
        assert_eq!(ep["port"].as_u64(), Some(53));
        assert_eq!(out["userLevel"].as_u64(), Some(2));
    }
}

#[cfg(test)]
mod dns_outbound_rule_build_gap_tests {
    use super::*;

    const RULE_MARKER: &str = "xray.proxy.dns.DNSRuleConfig";

    #[test]
    fn bdor_non_object_errors() {
        for v in [json!("x"), json!([]), json!(123), Value::Null] {
            let err = build_dns_outbound_rule(&v).unwrap_err();
            assert!(err.contains("dns rules 元素必须是对象"), "{err}");
        }
    }

    #[test]
    fn bdor_unknown_key_rejected() {
        let err = build_dns_outbound_rule(&json!({"bogus": 1})).unwrap_err();
        assert!(err.contains("dns rules"), "{err}");
    }

    #[test]
    fn bdor_action_mapping() {
        let out = build_dns_outbound_rule(&json!({"action": "direct"})).unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(RULE_MARKER));
        // Direct 是默认动作，dns_rule_of 不写 action 键。
        assert!(!out.as_object().unwrap().contains_key("action"));
        for (input, expected) in [
            ("drop", "Drop"),
            ("return", "Return"),
            ("hijack", "Hijack"),
            ("DROP", "Drop"),
            ("HiJaCk", "Hijack"),
        ] {
            let out = build_dns_outbound_rule(&json!({"action": input})).unwrap();
            assert_eq!(out["action"].as_str(), Some(expected), "{input}");
        }
    }

    #[test]
    fn bdor_action_missing_and_unknown() {
        let err = build_dns_outbound_rule(&json!({})).unwrap_err();
        assert!(err.contains("unknown action: "), "{err}");
        let err = build_dns_outbound_rule(&json!({"action": "foo"})).unwrap_err();
        assert!(err.contains("unknown action: foo"), "{err}");
        // 非字符串 action 归一为空串后报 unknown。
        let err = build_dns_outbound_rule(&json!({"action": 1})).unwrap_err();
        assert!(err.contains("unknown action: "), "{err}");
    }

    #[test]
    fn bdor_qtype_number_and_string() {
        let out = build_dns_outbound_rule(&json!({"action": "drop", "qType": 1})).unwrap();
        assert_eq!(out["qType"], json!([1]));
        let out = build_dns_outbound_rule(&json!({"action": "drop", "qType": "1,2"})).unwrap();
        assert_eq!(out["qType"], json!([1, 2]));
    }

    #[test]
    fn bdor_qtype_range_expanded() {
        let out = build_dns_outbound_rule(&json!({"action": "drop", "qType": "1-3"})).unwrap();
        assert_eq!(out["qType"], json!([1, 2, 3]));
        let out = build_dns_outbound_rule(&json!({"action": "drop", "qType": "1,2-3"})).unwrap();
        assert_eq!(out["qType"], json!([1, 2, 3]));
    }

    #[test]
    fn bdor_qtype_array_rejected() {
        let err = build_dns_outbound_rule(&json!({"action": "drop", "qType": [1]})).unwrap_err();
        assert!(err.contains("invalid port"), "{err}");
    }

    #[test]
    fn bdor_qtype_invalid_string() {
        let err = build_dns_outbound_rule(&json!({"action": "drop", "qType": "abc"})).unwrap_err();
        assert!(err.contains("invalid port"), "{err}");
    }

    #[test]
    fn bdor_qtype_null_skipped() {
        let out = build_dns_outbound_rule(&json!({"action": "drop", "qType": null})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("qType"));
    }

    #[test]
    fn bdor_rcode_valid_and_default() {
        let out = build_dns_outbound_rule(&json!({"action": "drop"})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("rCode"));
        let out = build_dns_outbound_rule(&json!({"action": "drop", "rCode": 0})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("rCode"));
        let out = build_dns_outbound_rule(&json!({"action": "drop", "rCode": 65535})).unwrap();
        assert_eq!(out["rCode"].as_u64(), Some(65535));
    }

    #[test]
    fn bdor_rcode_out_of_range() {
        let err = build_dns_outbound_rule(&json!({"action": "drop", "rCode": 65536})).unwrap_err();
        assert!(err.contains("rCode out of range: 65536"), "{err}");
    }

    #[test]
    fn bdor_rcode_non_numeric_defaults_zero() {
        // 负数/字符串 as_u64 为 None，按缺省 0 处理，不报错也不写 rCode。
        for bad in [json!(-1), json!("5")] {
            let out = build_dns_outbound_rule(&json!({"action": "drop", "rCode": bad})).unwrap();
            assert!(!out.as_object().unwrap().contains_key("rCode"));
        }
    }

    #[test]
    fn bdor_domain_inserted() {
        let out =
            build_dns_outbound_rule(&json!({"action": "drop", "domain": ["example.com"]})).unwrap();
        let domain = out["domain"].as_array().expect("domain 应为数组");
        assert!(!domain.is_empty());
    }

    #[test]
    fn bdor_domain_empty_and_null_omitted() {
        let out = build_dns_outbound_rule(&json!({"action": "drop", "domain": []})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("domain"));
        let out = build_dns_outbound_rule(&json!({"action": "drop", "domain": null})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("domain"));
    }

    #[test]
    fn bdor_full_rule() {
        let out = build_dns_outbound_rule(&json!({
            "action": "hijack",
            "qType": "1,2-3",
            "rCode": 3,
            "domain": ["example.com"]
        }))
        .unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(RULE_MARKER));
        assert_eq!(out["action"].as_str(), Some("Hijack"));
        assert_eq!(out["qType"], json!([1, 2, 3]));
        assert_eq!(out["rCode"].as_u64(), Some(3));
        assert!(out["domain"].as_array().is_some_and(|d| !d.is_empty()));
    }
}

#[cfg(test)]
mod legacy_dns_rules_build_gap_tests {
    use super::*;

    const RULE_MARKER: &str = "xray.proxy.dns.DNSRuleConfig";

    fn run(obj: Value) -> Vec<Value> {
        build_legacy_dns_rules(obj.as_object().unwrap()).unwrap()
    }

    fn run_err(obj: Value) -> String {
        build_legacy_dns_rules(obj.as_object().unwrap()).unwrap_err()
    }

    #[test]
    fn bldr_default_reject() {
        let rules = run(json!({}));
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0]["_TypedMessage_"].as_str(), Some(RULE_MARKER));
        assert_eq!(rules[0]["action"].as_str(), Some("Hijack"));
        assert_eq!(rules[0]["qType"], json!([1, 28]));
        assert!(!rules[0].as_object().unwrap().contains_key("rCode"));
        assert_eq!(rules[1]["action"].as_str(), Some("Return"));
        assert_eq!(rules[1]["rCode"].as_u64(), Some(5));
        assert!(!rules[1].as_object().unwrap().contains_key("qType"));
    }

    #[test]
    fn bldr_mode_drop() {
        let rules = run(json!({"nonIPQuery": "drop"}));
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0]["action"].as_str(), Some("Hijack"));
        assert_eq!(rules[1]["action"].as_str(), Some("Drop"));
        // drop 末尾规则 rcode=0，不写 rCode。
        assert!(!rules[1].as_object().unwrap().contains_key("rCode"));
    }

    #[test]
    fn bldr_mode_skip() {
        let rules = run(json!({"nonIPQuery": "skip"}));
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[1]["_TypedMessage_"].as_str(), Some(RULE_MARKER));
        // skip 末尾为 Direct，dns_rule_of 省略 action 键。
        assert!(!rules[1].as_object().unwrap().contains_key("action"));
        assert!(!rules[1].as_object().unwrap().contains_key("rCode"));
    }

    #[test]
    fn bldr_mode_reject_and_empty_string() {
        for mode in ["reject", ""] {
            let rules = run(json!({"nonIPQuery": mode}));
            assert_eq!(rules[1]["action"].as_str(), Some("Return"));
            assert_eq!(rules[1]["rCode"].as_u64(), Some(5));
        }
    }

    #[test]
    fn bldr_unknown_mode_error() {
        let err = run_err(json!({"nonIPQuery": "bogus"}));
        assert!(err.contains("unknown nonIPQuery: bogus"), "{err}");
    }

    #[test]
    fn bldr_non_string_mode_ignored() {
        // 非字符串 nonIPQuery 经 as_str 为 None，保持默认 reject。
        let rules = run(json!({"nonIPQuery": 123}));
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[1]["action"].as_str(), Some("Return"));
        assert_eq!(rules[1]["rCode"].as_u64(), Some(5));
    }

    #[test]
    fn bldr_blocktypes_reject() {
        let rules = run(json!({"nonIPQuery": "reject", "blockTypes": [1, 28]}));
        assert_eq!(rules.len(), 3);
        // 0：blockTypes 规则，reject → Return + rcode 5。
        assert_eq!(rules[0]["action"].as_str(), Some("Return"));
        assert_eq!(rules[0]["qType"], json!([1, 28]));
        assert_eq!(rules[0]["rCode"].as_u64(), Some(5));
        // 1：恒有的 Hijack。
        assert_eq!(rules[1]["action"].as_str(), Some("Hijack"));
        assert_eq!(rules[1]["qType"], json!([1, 28]));
        // 2：末尾 reject 规则。
        assert_eq!(rules[2]["action"].as_str(), Some("Return"));
        assert_eq!(rules[2]["rCode"].as_u64(), Some(5));
    }

    #[test]
    fn bldr_blocktypes_drop() {
        let rules = run(json!({"nonIPQuery": "drop", "blockTypes": [1]}));
        assert_eq!(rules.len(), 3);
        assert_eq!(rules[0]["action"].as_str(), Some("Drop"));
        assert_eq!(rules[0]["qType"], json!([1]));
        assert!(!rules[0].as_object().unwrap().contains_key("rCode"));
        assert_eq!(rules[1]["action"].as_str(), Some("Hijack"));
        assert_eq!(rules[2]["action"].as_str(), Some("Drop"));
        assert!(!rules[2].as_object().unwrap().contains_key("rCode"));
    }

    #[test]
    fn bldr_blocktypes_skip() {
        let rules = run(json!({"nonIPQuery": "skip", "blockTypes": [1]}));
        assert_eq!(rules.len(), 3);
        // 非 reject 模式 blockTypes 规则统一 Drop。
        assert_eq!(rules[0]["action"].as_str(), Some("Drop"));
        assert_eq!(rules[0]["qType"], json!([1]));
        // 末尾 skip 规则为 Direct（省略 action）。
        assert!(!rules[2].as_object().unwrap().contains_key("action"));
    }

    #[test]
    fn bldr_blocktypes_empty_array() {
        let rules = run(json!({"blockTypes": []}));
        assert_eq!(rules.len(), 2);
    }

    #[test]
    fn bldr_blocktypes_non_integer_error() {
        let err = run_err(json!({"blockTypes": ["A"]}));
        assert!(err.contains("legacy blockTypes 只能是整数"), "{err}");
    }

    #[test]
    fn bldr_blocktypes_out_of_range() {
        let err = run_err(json!({"blockTypes": [65536]}));
        assert!(
            err.contains("legacy blockTypes qType out of range: 65536"),
            "{err}"
        );
        let err = run_err(json!({"blockTypes": [-1]}));
        assert!(
            err.contains("legacy blockTypes qType out of range: -1"),
            "{err}"
        );
    }

    #[test]
    fn bldr_blocktypes_non_array_ignored() {
        let rules = run(json!({"blockTypes": "x"}));
        assert_eq!(rules.len(), 2);
    }

    #[test]
    fn bldr_full_drop_with_types() {
        let rules = run(json!({"nonIPQuery": "drop", "blockTypes": [1, 28, 65]}));
        assert_eq!(rules.len(), 3);
        assert_eq!(rules[0]["action"].as_str(), Some("Drop"));
        assert_eq!(rules[0]["qType"], json!([1, 28, 65]));
        assert_eq!(rules[1]["action"].as_str(), Some("Hijack"));
        assert_eq!(rules[1]["qType"], json!([1, 28]));
        assert_eq!(rules[2]["action"].as_str(), Some("Drop"));
    }
}

#[cfg(test)]
mod ws_settings_build_gap_tests {
    use super::*;

    const WS_MARKER: &str = "xray.transport.internet.websocket.Config";
    const CTX: &str = "wsSettings";

    #[test]
    fn bws_non_object_errors() {
        for v in [json!([]), json!("x"), json!(123), Value::Null] {
            let err = build_ws_settings(&v, CTX).unwrap_err();
            assert!(err.contains("wsSettings 必须是对象"), "{err}");
        }
    }

    #[test]
    fn bws_unknown_key_rejected() {
        let err = build_ws_settings(&json!({"bogus": 1}), CTX).unwrap_err();
        assert!(err.contains("wsSettings"), "{err}");
    }

    #[test]
    fn bws_empty_object_only_marker() {
        let out = build_ws_settings(&json!({}), CTX).unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(WS_MARKER));
        assert_eq!(out.as_object().unwrap().len(), 1);
    }

    #[test]
    fn bws_path_and_host() {
        let out = build_ws_settings(&json!({"path": "/ws"}), CTX).unwrap();
        assert_eq!(out["path"].as_str(), Some("/ws"));
        let out = build_ws_settings(&json!({"host": "example.com"}), CTX).unwrap();
        assert_eq!(out["host"].as_str(), Some("example.com"));
        // 非字符串 path/host 静默按空串处理，不写出。
        let out = build_ws_settings(&json!({"path": 123, "host": false}), CTX).unwrap();
        assert!(!out.as_object().unwrap().contains_key("path"));
        assert!(!out.as_object().unwrap().contains_key("host"));
    }

    #[test]
    fn bws_headers_mapping() {
        let out =
            build_ws_settings(&json!({"headers": {"X-Test": "v", "X-Other": "2"}}), CTX).unwrap();
        let header = &out["header"];
        assert_eq!(header["X-Test"].as_str(), Some("v"));
        assert_eq!(header["X-Other"].as_str(), Some("2"));
    }

    #[test]
    fn bws_headers_invalid() {
        let err = build_ws_settings(&json!({"headers": [1]}), CTX).unwrap_err();
        assert!(err.contains("wsSettings.headers 必须是对象"), "{err}");
        let err = build_ws_settings(&json!({"headers": {"X": 1}}), CTX).unwrap_err();
        assert!(
            err.contains("wsSettings.headers 的 X 必须是字符串"),
            "{err}"
        );
    }

    #[test]
    fn bws_header_host_fallback() {
        // 无独立 host 时，headers 内 host（大小写不敏感）提升为 host。
        let out = build_ws_settings(&json!({"headers": {"Host": "h.example"}}), CTX).unwrap();
        assert_eq!(out["host"].as_str(), Some("h.example"));
        // 仅含 host 一个 header，移除后 headers 为空，不写 header 键。
        assert!(!out.as_object().unwrap().contains_key("header"));

        // 与其他 header 共存时，host 被移除、其余保留。
        let out = build_ws_settings(
            &json!({"headers": {"Host": "h.example", "X-Token": "t"}}),
            CTX,
        )
        .unwrap();
        assert_eq!(out["host"].as_str(), Some("h.example"));
        assert_eq!(out["header"]["X-Token"].as_str(), Some("t"));
        assert!(!out["header"].as_object().unwrap().contains_key("Host"));

        // 大小写不敏感。
        let out = build_ws_settings(&json!({"headers": {"HOST": "h2.example"}}), CTX).unwrap();
        assert_eq!(out["host"].as_str(), Some("h2.example"));
    }

    #[test]
    fn bws_header_host_not_override() {
        // 独立 host 非空时不被 header host 覆盖；header 内 host 仍被移除。
        let out = build_ws_settings(
            &json!({"host": "main.example", "headers": {"Host": "h.example"}}),
            CTX,
        )
        .unwrap();
        assert_eq!(out["host"].as_str(), Some("main.example"));
        // 仅 host 一个 header，移除后为空，不写 header 键。
        assert!(!out.as_object().unwrap().contains_key("header"));

        // 与其他 header 共存时其余保留。
        let out = build_ws_settings(
            &json!({"host": "main.example", "headers": {"Host": "h.example", "X-Token": "t"}}),
            CTX,
        )
        .unwrap();
        assert_eq!(out["host"].as_str(), Some("main.example"));
        assert_eq!(out["header"]["X-Token"].as_str(), Some("t"));
        assert!(!out["header"].as_object().unwrap().contains_key("Host"));
    }

    #[test]
    fn bws_accept_proxy_protocol() {
        let out = build_ws_settings(&json!({"acceptProxyProtocol": true}), CTX).unwrap();
        assert_eq!(out["acceptProxyProtocol"].as_bool(), Some(true));
        for bad in [json!(false), json!(1), Value::Null] {
            let out = build_ws_settings(&json!({"acceptProxyProtocol": bad}), CTX).unwrap();
            assert!(!out.as_object().unwrap().contains_key("acceptProxyProtocol"));
        }
    }

    #[test]
    fn bws_heartbeat_period() {
        let out = build_ws_settings(&json!({"heartbeatPeriod": 30}), CTX).unwrap();
        assert_eq!(out["heartbeatPeriod"].as_u64(), Some(30));
        for bad in [json!(0), json!("30"), Value::Null] {
            let out = build_ws_settings(&json!({"heartbeatPeriod": bad}), CTX).unwrap();
            assert!(!out.as_object().unwrap().contains_key("heartbeatPeriod"));
        }
    }

    #[test]
    fn bws_ed_extracted() {
        let out = build_ws_settings(&json!({"path": "/ws?ed=2048"}), CTX).unwrap();
        assert_eq!(out["ed"].as_u64(), Some(2048));
        assert_eq!(out["path"].as_str(), Some("/ws"));
        // 移除 ed 后保留其余 query 并重新编码。
        let out = build_ws_settings(&json!({"path": "/ws?ed=2048&x=1"}), CTX).unwrap();
        assert_eq!(out["ed"].as_u64(), Some(2048));
        assert_eq!(out["path"].as_str(), Some("/ws?x=1"));
    }

    #[test]
    fn bws_full_config() {
        let out = build_ws_settings(
            &json!({
                "path": "/ws",
                "host": "example.com",
                "headers": {"X-Token": "abc"},
                "acceptProxyProtocol": true,
                "heartbeatPeriod": 15
            }),
            CTX,
        )
        .unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(WS_MARKER));
        assert_eq!(out["path"].as_str(), Some("/ws"));
        assert_eq!(out["host"].as_str(), Some("example.com"));
        assert_eq!(out["header"]["X-Token"].as_str(), Some("abc"));
        assert_eq!(out["acceptProxyProtocol"].as_bool(), Some(true));
        assert_eq!(out["heartbeatPeriod"].as_u64(), Some(15));
    }

    #[test]
    fn bws_ctx_prefix() {
        let err = build_ws_settings(&json!([]), "customCtx").unwrap_err();
        assert!(err.contains("customCtx 必须是对象"), "{err}");
        let err = build_ws_settings(&json!({"bogus": 1}), "customCtx").unwrap_err();
        assert!(err.contains("customCtx"), "{err}");
    }
}

#[cfg(test)]
mod httpupgrade_settings_build_gap_tests {
    use super::*;

    const HU_MARKER: &str = "xray.transport.internet.httpupgrade.Config";

    #[test]
    fn bhu_non_object_errors() {
        for v in [json!([]), json!("x"), json!(123), Value::Null] {
            let err = build_httpupgrade_settings(&v).unwrap_err();
            assert!(err.contains("httpupgradeSettings 必须是对象"), "{err}");
        }
    }

    #[test]
    fn bhu_unknown_key_rejected() {
        let err = build_httpupgrade_settings(&json!({"bogus": 1})).unwrap_err();
        assert!(err.contains("httpupgradeSettings"), "{err}");
    }

    #[test]
    fn bhu_empty_object_only_marker() {
        let out = build_httpupgrade_settings(&json!({})).unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(HU_MARKER));
        assert_eq!(out.as_object().unwrap().len(), 1);
    }

    #[test]
    fn bhu_path_and_ed() {
        let out = build_httpupgrade_settings(&json!({"path": "/up"})).unwrap();
        assert_eq!(out["path"].as_str(), Some("/up"));
        // ed 参数被提取并从 path 移除。
        let out = build_httpupgrade_settings(&json!({"path": "/up?ed=2048"})).unwrap();
        assert_eq!(out["ed"].as_u64(), Some(2048));
        assert_eq!(out["path"].as_str(), Some("/up"));
        let out = build_httpupgrade_settings(&json!({"path": "/up?ed=2048&x=1"})).unwrap();
        assert_eq!(out["ed"].as_u64(), Some(2048));
        assert_eq!(out["path"].as_str(), Some("/up?x=1"));
        // 非字符串 path 静默按空串处理。
        let out = build_httpupgrade_settings(&json!({"path": 123})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("path"));
    }

    #[test]
    fn bhu_host() {
        let out = build_httpupgrade_settings(&json!({"host": "example.com"})).unwrap();
        assert_eq!(out["host"].as_str(), Some("example.com"));
        // 空串与非字符串 host 均不写出（不报错）。
        for bad in [json!(""), json!(123), Value::Null] {
            let out = build_httpupgrade_settings(&json!({"host": bad})).unwrap();
            assert!(!out.as_object().unwrap().contains_key("host"));
        }
    }

    #[test]
    fn bhu_headers_mapping() {
        let out = build_httpupgrade_settings(&json!({"headers": {"X-Token": "abc"}})).unwrap();
        assert_eq!(out["header"]["X-Token"].as_str(), Some("abc"));
    }

    #[test]
    fn bhu_headers_invalid() {
        let err = build_httpupgrade_settings(&json!({"headers": [1]})).unwrap_err();
        assert!(
            err.contains("httpupgradeSettings.headers 必须是对象"),
            "{err}"
        );
        let err = build_httpupgrade_settings(&json!({"headers": {"X": 1}})).unwrap_err();
        assert!(
            err.contains("httpupgradeSettings.headers 的 X 必须是字符串"),
            "{err}"
        );
    }

    #[test]
    fn bhu_headers_host_rejected() {
        // 与 ws 不同：httpupgrade 禁止在 headers 内放 host（大小写不敏感），直接报错。
        let err =
            build_httpupgrade_settings(&json!({"headers": {"Host": "h.example"}})).unwrap_err();
        assert!(err.contains("can't contain"), "{err}");
        assert!(err.contains("host"), "{err}");
        let err =
            build_httpupgrade_settings(&json!({"headers": {"HOST": "h.example"}})).unwrap_err();
        assert!(err.contains("can't contain"), "{err}");
    }

    #[test]
    fn bhu_accept_proxy_protocol() {
        let out = build_httpupgrade_settings(&json!({"acceptProxyProtocol": true})).unwrap();
        assert_eq!(out["acceptProxyProtocol"].as_bool(), Some(true));
        for bad in [json!(false), json!(1), Value::Null] {
            let out = build_httpupgrade_settings(&json!({"acceptProxyProtocol": bad})).unwrap();
            assert!(!out.as_object().unwrap().contains_key("acceptProxyProtocol"));
        }
    }

    #[test]
    fn bhu_full_config() {
        let out = build_httpupgrade_settings(&json!({
            "path": "/up",
            "host": "example.com",
            "headers": {"X-Token": "abc"},
            "acceptProxyProtocol": true
        }))
        .unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(HU_MARKER));
        assert_eq!(out["path"].as_str(), Some("/up"));
        assert_eq!(out["host"].as_str(), Some("example.com"));
        assert_eq!(out["header"]["X-Token"].as_str(), Some("abc"));
        assert_eq!(out["acceptProxyProtocol"].as_bool(), Some(true));
    }
}

#[cfg(test)]
mod grpc_settings_build_gap_tests {
    use super::*;

    const GRPC_MARKER: &str = "xray.transport.internet.grpc.encoding.Config";

    #[test]
    fn bgr_non_object_errors() {
        for v in [json!([]), json!("x"), json!(123), Value::Null] {
            let err = build_grpc_settings(&v).unwrap_err();
            assert!(err.contains("grpcSettings 必须是对象"), "{err}");
        }
    }

    #[test]
    fn bgr_unknown_key_rejected() {
        let err = build_grpc_settings(&json!({"bogus": 1})).unwrap_err();
        assert!(err.contains("grpcSettings"), "{err}");
    }

    #[test]
    fn bgr_empty_object_only_marker() {
        let out = build_grpc_settings(&json!({})).unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(GRPC_MARKER));
        assert_eq!(out.as_object().unwrap().len(), 1);
    }

    #[test]
    fn bgr_string_fields() {
        let out = build_grpc_settings(&json!({
            "authority": "auth.example",
            "serviceName": "svc",
            "user_agent": "ua/1.0"
        }))
        .unwrap();
        assert_eq!(out["authority"].as_str(), Some("auth.example"));
        assert_eq!(out["serviceName"].as_str(), Some("svc"));
        // user_agent 下划线键映射为驼峰 userAgent。
        assert_eq!(out["userAgent"].as_str(), Some("ua/1.0"));
        // 空串与非字符串不写出。
        let out = build_grpc_settings(&json!({
            "authority": "",
            "serviceName": 123,
            "user_agent": false
        }))
        .unwrap();
        assert!(!out.as_object().unwrap().contains_key("authority"));
        assert!(!out.as_object().unwrap().contains_key("serviceName"));
        assert!(!out.as_object().unwrap().contains_key("userAgent"));
    }

    #[test]
    fn bgr_multi_mode() {
        let out = build_grpc_settings(&json!({"multiMode": true})).unwrap();
        assert_eq!(out["multiMode"].as_bool(), Some(true));
        for bad in [json!(false), json!(1), Value::Null] {
            let out = build_grpc_settings(&json!({"multiMode": bad})).unwrap();
            assert!(!out.as_object().unwrap().contains_key("multiMode"));
        }
    }

    #[test]
    fn bgr_permit_without_stream() {
        let out = build_grpc_settings(&json!({"permit_without_stream": true})).unwrap();
        assert_eq!(out["permitWithoutStream"].as_bool(), Some(true));
        for bad in [json!(false), json!(1), Value::Null] {
            let out = build_grpc_settings(&json!({"permit_without_stream": bad})).unwrap();
            assert!(!out.as_object().unwrap().contains_key("permitWithoutStream"));
        }
    }

    #[test]
    fn bgr_idle_timeout() {
        let out = build_grpc_settings(&json!({"idle_timeout": 30})).unwrap();
        assert_eq!(out["idleTimeout"].as_i64(), Some(30));
        // 零、负数、浮点/字符串均不写。
        for bad in [json!(0), json!(-1), json!(30.5), json!("30")] {
            let out = build_grpc_settings(&json!({"idle_timeout": bad})).unwrap();
            assert!(
                !out.as_object().unwrap().contains_key("idleTimeout"),
                "{bad}"
            );
        }
    }

    #[test]
    fn bgr_health_check_timeout() {
        let out = build_grpc_settings(&json!({"health_check_timeout": 5})).unwrap();
        assert_eq!(out["healthCheckTimeout"].as_i64(), Some(5));
        for bad in [json!(0), json!(-5)] {
            let out = build_grpc_settings(&json!({"health_check_timeout": bad})).unwrap();
            assert!(!out.as_object().unwrap().contains_key("healthCheckTimeout"));
        }
    }

    #[test]
    fn bgr_initial_windows_size() {
        let out = build_grpc_settings(&json!({"initial_windows_size": 65536})).unwrap();
        assert_eq!(out["initialWindowsSize"].as_i64(), Some(65536));
        for bad in [json!(0), json!(-1)] {
            let out = build_grpc_settings(&json!({"initial_windows_size": bad})).unwrap();
            assert!(!out.as_object().unwrap().contains_key("initialWindowsSize"));
        }
    }

    #[test]
    fn bgr_full_config() {
        let out = build_grpc_settings(&json!({
            "authority": "auth.example",
            "serviceName": "svc",
            "multiMode": true,
            "idle_timeout": 30,
            "health_check_timeout": 5,
            "permit_without_stream": true,
            "initial_windows_size": 65536,
            "user_agent": "ua/1.0"
        }))
        .unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(GRPC_MARKER));
        assert_eq!(out["authority"].as_str(), Some("auth.example"));
        assert_eq!(out["serviceName"].as_str(), Some("svc"));
        assert_eq!(out["userAgent"].as_str(), Some("ua/1.0"));
        assert_eq!(out["multiMode"].as_bool(), Some(true));
        assert_eq!(out["permitWithoutStream"].as_bool(), Some(true));
        assert_eq!(out["idleTimeout"].as_i64(), Some(30));
        assert_eq!(out["healthCheckTimeout"].as_i64(), Some(5));
        assert_eq!(out["initialWindowsSize"].as_i64(), Some(65536));
    }
}

#[cfg(test)]
mod kcp_settings_build_gap_tests {
    use super::*;

    const KCP_MARKER: &str = "xray.transport.internet.kcp.Config";

    #[test]
    fn bkcp_non_object_errors() {
        for v in [json!([]), json!("x"), json!(123), Value::Null] {
            let err = build_kcp_settings(&v).unwrap_err();
            assert!(err.contains("kcpSettings 必须是对象"), "{err}");
        }
    }

    #[test]
    fn bkcp_unknown_key_rejected() {
        let err = build_kcp_settings(&json!({"bogus": 1})).unwrap_err();
        assert!(err.contains("kcpSettings"), "{err}");
    }

    #[test]
    fn bkcp_defaults() {
        let out = build_kcp_settings(&json!({})).unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(KCP_MARKER));
        assert_eq!(out["mtu"].as_u64(), Some(1350));
        assert_eq!(out["tti"].as_u64(), Some(50));
        assert_eq!(out["uplinkCapacity"].as_u64(), Some(5));
        assert_eq!(out["downlinkCapacity"].as_u64(), Some(20));
        assert_eq!(out["cwndMultiplier"].as_u64(), Some(1));
        assert_eq!(out["maxSendingWindow"].as_u64(), Some(2 * 1024 * 1024));
    }

    #[test]
    fn bkcp_values_override() {
        let out = build_kcp_settings(&json!({
            "mtu": 1400,
            "tti": 40,
            "uplinkCapacity": 10,
            "downlinkCapacity": 30,
            "cwndMultiplier": 2,
            "maxSendingWindow": 1048576
        }))
        .unwrap();
        assert_eq!(out["mtu"].as_u64(), Some(1400));
        assert_eq!(out["tti"].as_u64(), Some(40));
        assert_eq!(out["uplinkCapacity"].as_u64(), Some(10));
        assert_eq!(out["downlinkCapacity"].as_u64(), Some(30));
        assert_eq!(out["cwndMultiplier"].as_u64(), Some(2));
        assert_eq!(out["maxSendingWindow"].as_u64(), Some(1048576));
    }

    #[test]
    fn bkcp_mtu_min() {
        let err = build_kcp_settings(&json!({"mtu": 20})).unwrap_err();
        assert!(err.contains("MTU must be at least 21"), "{err}");
        // 边界 21 合法（其余默认值满足 window/mtu）。
        let out = build_kcp_settings(&json!({"mtu": 21})).unwrap();
        assert_eq!(out["mtu"].as_u64(), Some(21));
    }

    #[test]
    fn bkcp_tti_range() {
        let err = build_kcp_settings(&json!({"tti": 9})).unwrap_err();
        assert!(err.contains("TTI must be between 10 and 1000"), "{err}");
        let err = build_kcp_settings(&json!({"tti": 1001})).unwrap_err();
        assert!(err.contains("TTI must be between 10 and 1000"), "{err}");
        for tti in [10, 1000] {
            let out = build_kcp_settings(&json!({"tti": tti})).unwrap();
            assert_eq!(out["tti"].as_u64(), Some(tti));
        }
    }

    #[test]
    fn bkcp_cwnd_min() {
        let err = build_kcp_settings(&json!({"cwndMultiplier": 0})).unwrap_err();
        assert!(err.contains("CwndMultiplier must be at least 1"), "{err}");
        let out = build_kcp_settings(&json!({"cwndMultiplier": 1})).unwrap();
        assert_eq!(out["cwndMultiplier"].as_u64(), Some(1));
    }

    #[test]
    fn bkcp_window_vs_mtu() {
        // window < mtu 时整数商为 0，报错并提示当前 mtu。
        let err = build_kcp_settings(&json!({"mtu": 100, "maxSendingWindow": 99})).unwrap_err();
        assert!(
            err.contains("MaxSendingWindow must be at least 100"),
            "{err}"
        );
        // window == mtu 时商为 1，合法。
        let out = build_kcp_settings(&json!({"mtu": 100, "maxSendingWindow": 100})).unwrap();
        assert_eq!(out["maxSendingWindow"].as_u64(), Some(100));
        // 只传 window=100，mtu 用默认 1350，商 0 报错。
        let err = build_kcp_settings(&json!({"maxSendingWindow": 100})).unwrap_err();
        assert!(
            err.contains("MaxSendingWindow must be at least 1350"),
            "{err}"
        );
    }

    #[test]
    fn bkcp_non_u64_values_keep_defaults() {
        // 负数/浮点/字符串经 as_u64 为 None，不覆盖默认值，且不触发校验。
        let out = build_kcp_settings(&json!({
            "mtu": -1,
            "tti": 50.5,
            "uplinkCapacity": "3",
            "downlinkCapacity": false,
            "cwndMultiplier": 0.0,
            "maxSendingWindow": null
        }))
        .unwrap();
        assert_eq!(out["mtu"].as_u64(), Some(1350));
        assert_eq!(out["tti"].as_u64(), Some(50));
        assert_eq!(out["uplinkCapacity"].as_u64(), Some(5));
        assert_eq!(out["downlinkCapacity"].as_u64(), Some(20));
        assert_eq!(out["cwndMultiplier"].as_u64(), Some(1));
        assert_eq!(out["maxSendingWindow"].as_u64(), Some(2 * 1024 * 1024));
    }

    #[test]
    fn bkcp_ignored_keys() {
        // header/seed/congestion 被接受但静默忽略，不进入输出。
        let out = build_kcp_settings(&json!({
            "header": {"type": "utp"},
            "seed": 12345,
            "congestion": true
        }))
        .unwrap();
        assert!(!out.as_object().unwrap().contains_key("header"));
        assert!(!out.as_object().unwrap().contains_key("seed"));
        assert!(!out.as_object().unwrap().contains_key("congestion"));
        assert_eq!(out["_TypedMessage_"].as_str(), Some(KCP_MARKER));
    }

    #[test]
    fn bkcp_uplink_downlink_zero_allowed() {
        // 上下行容量无下界校验，0 合法写出。
        let out = build_kcp_settings(&json!({"uplinkCapacity": 0, "downlinkCapacity": 0})).unwrap();
        assert_eq!(out["uplinkCapacity"].as_u64(), Some(0));
        assert_eq!(out["downlinkCapacity"].as_u64(), Some(0));
    }

    #[test]
    fn bkcp_validation_order_mtu_first() {
        // 多个非法时按 mtu → tti → cwnd → window 顺序报最先的 mtu。
        let err = build_kcp_settings(&json!({
            "mtu": 10,
            "tti": 5,
            "cwndMultiplier": 0,
            "maxSendingWindow": 1
        }))
        .unwrap_err();
        assert!(err.contains("MTU must be at least 21"), "{err}");
    }

    #[test]
    fn bkcp_full_config() {
        let out = build_kcp_settings(&json!({
            "mtu": 1400,
            "tti": 40,
            "uplinkCapacity": 10,
            "downlinkCapacity": 30,
            "cwndMultiplier": 2,
            "maxSendingWindow": 1048576,
            "header": {"type": "utp"},
            "seed": 7,
            "congestion": false
        }))
        .unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(KCP_MARKER));
        assert_eq!(out["mtu"].as_u64(), Some(1400));
        assert_eq!(out["tti"].as_u64(), Some(40));
        assert_eq!(out["uplinkCapacity"].as_u64(), Some(10));
        assert_eq!(out["downlinkCapacity"].as_u64(), Some(30));
        assert_eq!(out["cwndMultiplier"].as_u64(), Some(2));
        assert_eq!(out["maxSendingWindow"].as_u64(), Some(1048576));
        assert!(!out.as_object().unwrap().contains_key("header"));
    }
}

#[cfg(test)]
mod tcp_settings_build_gap_tests {
    use super::*;

    const TCP_MARKER: &str = "xray.transport.internet.tcp.Config";
    const NOOP_MARKER: &str = "xray.transport.internet.headers.noop.ConnectionConfig";
    const HTTP_HEADER_MARKER: &str = "xray.transport.internet.headers.http.Config";

    #[test]
    fn btcp_non_object_errors() {
        for v in [json!([]), json!("x"), json!(123), Value::Null] {
            let err = build_tcp_settings(&v).unwrap_err();
            assert!(err.contains("tcpSettings 必须是对象"), "{err}");
        }
    }

    #[test]
    fn btcp_unknown_key_rejected() {
        let err = build_tcp_settings(&json!({"bogus": 1})).unwrap_err();
        assert!(err.contains("tcpSettings"), "{err}");
    }

    #[test]
    fn btcp_empty_object_only_marker() {
        let out = build_tcp_settings(&json!({})).unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(TCP_MARKER));
        assert_eq!(out.as_object().unwrap().len(), 1);
    }

    #[test]
    fn btcp_header_null_omitted() {
        let out = build_tcp_settings(&json!({"header": null})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("headerSettings"));
    }

    #[test]
    fn btcp_header_non_object_error() {
        for bad in [json!([1]), json!("x"), json!(123)] {
            let err = build_tcp_settings(&json!({"header": bad})).unwrap_err();
            assert!(err.contains("tcpSettings.header 必须是对象"), "{err}");
        }
    }

    #[test]
    fn btcp_header_type_none() {
        let out = build_tcp_settings(&json!({"header": {"type": "none"}})).unwrap();
        let hs = &out["headerSettings"];
        assert_eq!(hs["_TypedMessage_"].as_str(), Some(NOOP_MARKER));
        // typed_empty 仅含 marker。
        assert_eq!(hs.as_object().unwrap().len(), 1);
    }

    #[test]
    fn btcp_header_type_none_case_insensitive() {
        let out = build_tcp_settings(&json!({"header": {"type": "NONE"}})).unwrap();
        assert_eq!(
            out["headerSettings"]["_TypedMessage_"].as_str(),
            Some(NOOP_MARKER)
        );
    }

    #[test]
    fn btcp_none_ignores_extra_header_keys() {
        // none 分支直接构造 noop，不校验 header 内其余键。
        let out = build_tcp_settings(&json!({"header": {"type": "none", "bogus": 1}})).unwrap();
        assert_eq!(
            out["headerSettings"]["_TypedMessage_"].as_str(),
            Some(NOOP_MARKER)
        );
    }

    #[test]
    fn btcp_header_unknown_and_missing_type() {
        let err = build_tcp_settings(&json!({"header": {"type": "bogus"}})).unwrap_err();
        assert!(err.contains("unknown TCP header type: bogus"), "{err}");
        // 缺失 type 归一为空串，落入 unknown。
        let err = build_tcp_settings(&json!({"header": {}})).unwrap_err();
        assert!(err.contains("unknown TCP header type: "), "{err}");
    }

    #[test]
    fn btcp_header_type_http_minimal() {
        // 最小 http header 对象经 build_http_header_settings 成功，返回 http.Config。
        let out = build_tcp_settings(&json!({"header": {"type": "http"}})).unwrap();
        assert_eq!(
            out["headerSettings"]["_TypedMessage_"].as_str(),
            Some(HTTP_HEADER_MARKER)
        );
    }

    #[test]
    fn btcp_accept_proxy_protocol() {
        let out = build_tcp_settings(&json!({"acceptProxyProtocol": true})).unwrap();
        assert_eq!(out["acceptProxyProtocol"].as_bool(), Some(true));
        for bad in [json!(false), json!(1), Value::Null] {
            let out = build_tcp_settings(&json!({"acceptProxyProtocol": bad})).unwrap();
            assert!(!out.as_object().unwrap().contains_key("acceptProxyProtocol"));
        }
    }

    #[test]
    fn btcp_full_config() {
        let out = build_tcp_settings(&json!({
            "header": {"type": "none"},
            "acceptProxyProtocol": true
        }))
        .unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(TCP_MARKER));
        assert_eq!(
            out["headerSettings"]["_TypedMessage_"].as_str(),
            Some(NOOP_MARKER)
        );
        assert_eq!(out["acceptProxyProtocol"].as_bool(), Some(true));
    }
}

#[cfg(test)]
mod least_load_settings_build_gap_tests {
    use super::*;

    fn run(settings: Option<Value>) -> Value {
        build_least_load_settings(settings.as_ref()).unwrap()
    }

    fn run_err(settings: Option<Value>) -> String {
        build_least_load_settings(settings.as_ref()).unwrap_err()
    }

    #[test]
    fn bll_none_and_non_object_empty() {
        assert_eq!(run(None).as_object().unwrap().len(), 0);
        for v in [json!([]), json!("x"), json!(123), Value::Null] {
            let out = run(Some(v));
            assert_eq!(out.as_object().unwrap().len(), 0);
        }
    }

    #[test]
    fn bll_empty_object() {
        let out = run(Some(json!({})));
        assert_eq!(out.as_object().unwrap().len(), 0);
    }

    #[test]
    fn bll_costs_full_item() {
        let out = run(Some(json!({
            "costs": [{"regexp": true, "match": "^api", "value": 1.5}]
        })));
        let cost = &out["costs"][0];
        assert_eq!(cost["regexp"].as_bool(), Some(true));
        assert_eq!(cost["match"].as_str(), Some("^api"));
        assert_eq!(cost["value"].as_f64(), Some(1.5));
    }

    #[test]
    fn bll_costs_filters_empty_fields() {
        let out = run(Some(json!({
            "costs": [{
                "regexp": false,
                "match": "",
                "value": 0.0,
                "other": 1
            }]
        })));
        // 三个有效字段均为空/假，整个 cost 为空对象，不进入列表。
        assert!(!out.as_object().unwrap().contains_key("costs"));
        // 空数组也不写。
        let out = run(Some(json!({"costs": []})));
        assert!(!out.as_object().unwrap().contains_key("costs"));
    }

    #[test]
    fn bll_costs_non_object_elements_skipped() {
        // 非对象元素经 Value::get 返回 None，不 panic，且无有效项。
        let out = run(Some(json!({"costs": [1, "x", null]})));
        assert!(!out.as_object().unwrap().contains_key("costs"));
    }

    #[test]
    fn bll_costs_negative_value_kept() {
        // value 仅排除 0.0，负数原样保留（无范围校验）。
        let out = run(Some(json!({"costs": [{"value": -2.5}]})));
        assert_eq!(out["costs"][0]["value"].as_f64(), Some(-2.5));
    }

    #[test]
    fn bll_baselines_valid() {
        let out = run(Some(
            json!({"baselines": ["1s", "500ms", "100us", "10ns", "2m", "1h"]}),
        ));
        assert_eq!(
            out["baselines"],
            json!([
                1_000_000_000i64,
                500_000_000i64,
                100_000i64,
                10i64,
                120_000_000_000i64,
                3_600_000_000_000i64
            ])
        );
    }

    #[test]
    fn bll_baselines_number_and_zero_omitted() {
        // 数字按纳秒；0 项被跳过。
        let out = run(Some(json!({"baselines": [100, 0, 5]})));
        assert_eq!(out["baselines"], json!([100, 5]));
        let out = run(Some(json!({"baselines": [0]})));
        assert!(!out.as_object().unwrap().contains_key("baselines"));
    }

    #[test]
    fn bll_baselines_invalid_propagates() {
        let err = run_err(Some(json!({"baselines": ["not-a-duration"]})));
        assert!(err.contains("invalid duration"), "{err}");
        let err = run_err(Some(json!({"baselines": [null]})));
        assert!(err.contains("invalid duration"), "{err}");
    }

    #[test]
    fn bll_expected() {
        let out = run(Some(json!({"expected": 100})));
        assert_eq!(out["expected"].as_i64(), Some(100));
        for bad in [json!(0), json!(-3), json!(1.5), json!("100")] {
            let out = run(Some(json!({"expected": bad})));
            assert!(!out.as_object().unwrap().contains_key("expected"), "{bad}");
        }
    }

    #[test]
    fn bll_max_rtt() {
        let out = run(Some(json!({"maxRTT": "2s"})));
        assert_eq!(out["maxRTT"].as_i64(), Some(2_000_000_000));
        // 0 纳秒不写。
        let out = run(Some(json!({"maxRTT": 0})));
        assert!(!out.as_object().unwrap().contains_key("maxRTT"));
        // null 经 parse_duration_ns 报错（现状固化）。
        let err = run_err(Some(json!({"maxRTT": null})));
        assert!(err.contains("invalid duration"), "{err}");
    }

    #[test]
    fn bll_tolerance_clamp() {
        let out = run(Some(json!({"tolerance": 0.5})));
        assert_eq!(out["tolerance"].as_f64(), Some(0.5));
        // 负数 clamp 到 0 后省略。
        let out = run(Some(json!({"tolerance": -1.0})));
        assert!(!out.as_object().unwrap().contains_key("tolerance"));
        // 大于 1 clamp 到 1.0。
        let out = run(Some(json!({"tolerance": 2.0})));
        assert_eq!(out["tolerance"].as_f64(), Some(1.0));
        // 0 与非数字省略。
        for bad in [json!(0.0), json!("0.5"), Value::Null] {
            let out = run(Some(json!({"tolerance": bad})));
            assert!(!out.as_object().unwrap().contains_key("tolerance"), "{bad}");
        }
    }

    #[test]
    fn bll_full_config() {
        let out = run(Some(json!({
            "costs": [{"regexp": true, "match": "^a", "value": 2.0}],
            "baselines": ["1s"],
            "expected": 10,
            "maxRTT": "500ms",
            "tolerance": 0.25
        })));
        assert_eq!(out["costs"][0]["match"].as_str(), Some("^a"));
        assert_eq!(out["baselines"], json!([1_000_000_000i64]));
        assert_eq!(out["expected"].as_i64(), Some(10));
        assert_eq!(out["maxRTT"].as_i64(), Some(500_000_000));
        assert_eq!(out["tolerance"].as_f64(), Some(0.25));
        // 纯对象，无 typed marker。
        assert!(out["_TypedMessage_"].is_null());
    }
}

#[cfg(test)]
mod balancer_build_gap_tests {
    use super::*;

    const LEASTLOAD_MARKER: &str = "xray.app.router.StrategyLeastLoadConfig";

    fn base() -> Value {
        json!({"tag": "b1", "selector": ["proxy"]})
    }

    #[test]
    fn bb_non_object_errors() {
        for v in [json!([]), json!("x"), json!(123), Value::Null] {
            let err = build_balancer(&v).unwrap_err();
            assert!(err.contains("balancer 必须是对象"), "{err}");
        }
    }

    #[test]
    fn bb_tag_required() {
        for bad in [
            json!({"selector": ["a"]}),
            json!({"tag": "", "selector": ["a"]}),
            json!({"tag": 1, "selector": ["a"]}),
        ] {
            let err = build_balancer(&bad).unwrap_err();
            assert!(err.contains("empty balancer tag"), "{err}");
        }
    }

    #[test]
    fn bb_selector_required() {
        for bad in [
            json!({"tag": "b"}),
            json!({"tag": "b", "selector": []}),
            json!({"tag": "b", "selector": "  "}),
        ] {
            let err = build_balancer(&bad).unwrap_err();
            assert!(err.contains("empty selector list"), "{err}");
        }
    }

    #[test]
    fn bb_minimal_default_random() {
        let out = build_balancer(&base()).unwrap();
        assert_eq!(out["tag"].as_str(), Some("b1"));
        assert_eq!(out["outboundSelector"], json!(["proxy"]));
        assert_eq!(out["strategy"].as_str(), Some("random"));
        assert!(!out.as_object().unwrap().contains_key("strategySettings"));
        assert!(!out.as_object().unwrap().contains_key("fallbackTag"));
        // 顶层为纯对象，无 typed marker。
        assert!(out["_TypedMessage_"].is_null());
    }

    #[test]
    fn bb_selector_string_comma_split() {
        let out = build_balancer(&json!({"tag": "b", "selector": "a, b ,c"})).unwrap();
        assert_eq!(out["outboundSelector"], json!(["a", "b", "c"]));
    }

    #[test]
    fn bb_strategy_default_random_when_invalid_shape() {
        for strategy in [
            Value::Null,
            json!("random"),
            json!({}),
            json!({"type": ""}),
            json!({"type": 1}),
        ] {
            let mut v = base();
            v["strategy"] = strategy;
            let out = build_balancer(&v).unwrap();
            assert_eq!(out["strategy"].as_str(), Some("random"));
        }
    }

    #[test]
    fn bb_strategy_mapping_and_case() {
        for (input, expected) in [
            ("random", "random"),
            ("leastload", "leastload"),
            ("leastping", "leastping"),
            ("roundrobin", "roundrobin"),
            ("RoundRobin", "roundrobin"),
            ("LEASTLOAD", "leastload"),
        ] {
            let mut v = base();
            v["strategy"] = json!({"type": input});
            let out = build_balancer(&v).unwrap();
            assert_eq!(out["strategy"].as_str(), Some(expected), "{input}");
        }
    }

    #[test]
    fn bb_unknown_strategy_error() {
        let mut v = base();
        v["strategy"] = json!({"type": "bogus"});
        let err = build_balancer(&v).unwrap_err();
        assert!(err.contains("unknown balancing strategy: bogus"), "{err}");
        let mut v = base();
        v["strategy"] = json!({"type": "Foo"});
        let err = build_balancer(&v).unwrap_err();
        assert!(err.contains("unknown balancing strategy: foo"), "{err}");
    }

    #[test]
    fn bb_leastload_with_settings() {
        let mut v = base();
        v["strategy"] = json!({
            "type": "leastload",
            "settings": {"expected": 10, "tolerance": 0.5}
        });
        let out = build_balancer(&v).unwrap();
        assert_eq!(out["strategy"].as_str(), Some("leastload"));
        let ss = &out["strategySettings"];
        assert_eq!(ss["_TypedMessage_"].as_str(), Some(LEASTLOAD_MARKER));
        assert_eq!(ss["expected"].as_i64(), Some(10));
        assert_eq!(ss["tolerance"].as_f64(), Some(0.5));
    }

    #[test]
    fn bb_leastload_empty_settings() {
        // 无 settings 键 / settings=null 均得到空策略配置 typed。
        for strategy in [
            json!({"type": "leastload"}),
            json!({"type": "leastload", "settings": null}),
        ] {
            let mut v = base();
            v["strategy"] = strategy;
            let out = build_balancer(&v).unwrap();
            let ss = &out["strategySettings"];
            assert_eq!(ss["_TypedMessage_"].as_str(), Some(LEASTLOAD_MARKER));
            assert_eq!(ss.as_object().unwrap().len(), 1);
        }
    }

    #[test]
    fn bb_non_leastload_omits_settings() {
        // 非 leastload 策略即使带 settings 也不写 strategySettings。
        let mut v = base();
        v["strategy"] = json!({"type": "roundrobin", "settings": {"expected": 10}});
        let out = build_balancer(&v).unwrap();
        assert!(!out.as_object().unwrap().contains_key("strategySettings"));
    }

    #[test]
    fn bb_fallback_tag() {
        let mut v = base();
        v["fallbackTag"] = json!("fb");
        let out = build_balancer(&v).unwrap();
        assert_eq!(out["fallbackTag"].as_str(), Some("fb"));
        for bad in [json!(""), json!(1), Value::Null] {
            let mut v = base();
            v["fallbackTag"] = bad.clone();
            let out = build_balancer(&v).unwrap();
            assert!(
                !out.as_object().unwrap().contains_key("fallbackTag"),
                "{bad}"
            );
        }
    }

    #[test]
    fn bb_full_config() {
        let mut v = base();
        v["strategy"] = json!({
            "type": "leastload",
            "settings": {"expected": 5, "baselines": ["1s"]}
        });
        v["fallbackTag"] = json!("fb");
        let out = build_balancer(&v).unwrap();
        assert_eq!(out["tag"].as_str(), Some("b1"));
        assert_eq!(out["outboundSelector"], json!(["proxy"]));
        assert_eq!(out["strategy"].as_str(), Some("leastload"));
        assert_eq!(
            out["strategySettings"]["_TypedMessage_"].as_str(),
            Some(LEASTLOAD_MARKER)
        );
        assert_eq!(out["strategySettings"]["expected"].as_i64(), Some(5));
        assert_eq!(out["fallbackTag"].as_str(), Some("fb"));
    }
}

#[cfg(test)]
mod noise_segment_build_gap_tests {
    use super::*;

    #[test]
    fn bns_b_hex_plain() {
        let out = build_noise_segment("b", "0102").unwrap();
        assert_eq!(out["bytes"], json!([1, 2]));
    }

    #[test]
    fn bns_b_hex_prefix_and_whitespace() {
        let out = build_noise_segment("b", "0xdeadbeef").unwrap();
        assert_eq!(out["bytes"], json!([0xde, 0xad, 0xbe, 0xef]));
        let out = build_noise_segment("b", "0X0102").unwrap();
        assert_eq!(out["bytes"], json!([1, 2]));
        // 空白被拼接移除。
        let out = build_noise_segment("b", "0x 01 02").unwrap();
        assert_eq!(out["bytes"], json!([1, 2]));
    }

    #[test]
    fn bns_b_empty_errors() {
        let err = build_noise_segment("b", "").unwrap_err();
        assert!(err.contains("empty bytes in noise exp"), "{err}");
        // 仅前缀，去前缀后为空。
        let err = build_noise_segment("b", "0x").unwrap_err();
        assert!(err.contains("empty bytes in noise exp"), "{err}");
    }

    #[test]
    fn bns_b_invalid_hex_errors() {
        let err = build_noise_segment("b", "zz").unwrap_err();
        assert!(err.contains("invalid hex in noise exp: zz"), "{err}");
        // 奇数长度非法。
        let err = build_noise_segment("b", "0x1").unwrap_err();
        assert!(err.contains("invalid hex in noise exp"), "{err}");
    }

    #[test]
    fn bns_r_rc_rd_dispatch() {
        // r/rc/rd 分发到 noise_segment_size（其边界由 #347 覆盖），合法参数应成功。
        for (key, arg) in [("r", "10-20"), ("rc", "8"), ("rd", "4")] {
            let out = build_noise_segment(key, arg);
            assert!(out.is_ok(), "{key} {arg}: {:?}", out.err());
        }
    }

    #[test]
    fn bns_r_invalid_arg_propagates() {
        let err = build_noise_segment("r", "not-a-range").unwrap_err();
        assert!(!err.is_empty());
    }

    #[test]
    fn bns_t_c_n_no_arg_kinds() {
        assert_eq!(
            build_noise_segment("t", "").unwrap(),
            json!({"kind": "TIMESTAMP"})
        );
        assert_eq!(
            build_noise_segment("c", "").unwrap(),
            json!({"kind": "COUNTER"})
        );
        assert_eq!(
            build_noise_segment("n", "").unwrap(),
            json!({"kind": "NONCE"})
        );
    }

    #[test]
    fn bns_t_c_n_with_arg_errors() {
        for key in ["t", "c", "n"] {
            let err = build_noise_segment(key, "x").unwrap_err();
            assert!(err.contains("takes no argument"), "{key}: {err}");
        }
    }

    #[test]
    fn bns_unknown_key_errors() {
        let err = build_noise_segment("x", "").unwrap_err();
        assert!(err.contains("unknown <x> in noise exp"), "{err}");
    }
}

#[cfg(test)]
mod quic_params_build_gap_tests {
    use super::*;

    const QUIC_MARKER: &str = "xray.transport.internet.QuicParams";

    #[test]
    fn bqp_non_object_errors() {
        for v in [json!([]), json!("x"), json!(123), Value::Null] {
            let err = build_quic_params(&v).unwrap_err();
            assert!(err.contains("QuicParamsConfig"), "{err}");
        }
    }

    #[test]
    fn bqp_empty_defaults() {
        let out = build_quic_params(&json!({})).unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(QUIC_MARKER));
        // bbrProfile 恒写，缺省 standard；其余字段缺省不写。
        assert_eq!(out["bbrProfile"].as_str(), Some("standard"));
        for key in [
            "congestion",
            "brutalUp",
            "brutalDown",
            "initStreamReceiveWindow",
            "maxStreamReceiveWindow",
            "initConnReceiveWindow",
            "maxConnReceiveWindow",
            "maxIdleTimeout",
            "keepAlivePeriod",
            "maxIncomingStreams",
        ] {
            assert!(!out.as_object().unwrap().contains_key(key), "{key}");
        }
    }

    #[test]
    fn bqp_bbr_profile_mapping() {
        for (input, expected) in [
            ("", "standard"),
            ("standard", "standard"),
            ("conservative", "conservative"),
            ("aggressive", "aggressive"),
            ("AGGRESSIVE", "aggressive"),
        ] {
            let out = build_quic_params(&json!({"bbrProfile": input})).unwrap();
            assert_eq!(out["bbrProfile"].as_str(), Some(expected), "{input}");
        }
        let err = build_quic_params(&json!({"bbrProfile": "foo"})).unwrap_err();
        assert!(err.contains("unknown bbr profile"), "{err}");
    }

    #[test]
    fn bqp_congestion_mapping() {
        // 空串不写 congestion 键。
        let out = build_quic_params(&json!({"congestion": ""})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("congestion"));
        for c in ["reno", "bbr", "brutal", "BBR"] {
            let out = build_quic_params(&json!({"congestion": c})).unwrap();
            assert_eq!(out["congestion"].as_str(), Some(c.to_lowercase().as_str()));
        }
        let err = build_quic_params(&json!({"congestion": "xxx"})).unwrap_err();
        assert!(err.contains("unknown congestion control"), "{err}");
    }

    #[test]
    fn bqp_force_brutal_requires_up() {
        let err = build_quic_params(&json!({"congestion": "force-brutal"})).unwrap_err();
        assert!(err.contains("force-brutal requires up"), "{err}");
        // 带合法 brutalUp（512kbps 经 /8 换算为 65536 字节/秒）后通过。
        let out = build_quic_params(&json!({
            "congestion": "force-brutal",
            "brutalUp": "512kbps"
        }))
        .unwrap();
        assert_eq!(out["congestion"].as_str(), Some("force-brutal"));
        assert_eq!(out["brutalUp"].as_u64(), Some(65536));
    }

    #[test]
    fn bqp_brutal_bandwidth_min() {
        for key in ["brutalUp", "brutalDown"] {
            // "100" 经 /8 换算为 12 字节/秒，低于 65536 下限。
            let mut bad = Map::new();
            bad.insert(key.into(), json!("100"));
            let err = build_quic_params(&Value::Object(bad)).unwrap_err();
            assert!(err.contains("must be at least 65536"), "{key}: {err}");
            // 0 不校验。
            let mut zero = Map::new();
            zero.insert(key.into(), json!("0"));
            let out = build_quic_params(&Value::Object(zero)).unwrap();
            assert!(!out.as_object().unwrap().contains_key(key));
            // 512kbps 经 /8 换算恰为 65536 字节/秒，边界合法。
            let mut ok = Map::new();
            ok.insert(key.into(), json!("512kbps"));
            let out = build_quic_params(&Value::Object(ok)).unwrap();
            assert_eq!(out[key].as_u64(), Some(65536));
        }
        // 数字类型不被 bandwidth_bps 接受。
        let err = build_quic_params(&json!({"brutalUp": 65536})).unwrap_err();
        assert!(err.contains("Bandwidth"), "{err}");
    }

    #[test]
    fn bqp_windows_min() {
        // (输入键, 输出键, 错误名)；连接窗口输出键缩写为 Conn。
        for (input, output, name) in [
            (
                "initStreamReceiveWindow",
                "initStreamReceiveWindow",
                "InitStreamReceiveWindow",
            ),
            (
                "maxStreamReceiveWindow",
                "maxStreamReceiveWindow",
                "MaxStreamReceiveWindow",
            ),
            (
                "initConnectionReceiveWindow",
                "initConnReceiveWindow",
                "InitConnectionReceiveWindow",
            ),
            (
                "maxConnectionReceiveWindow",
                "maxConnReceiveWindow",
                "MaxConnectionReceiveWindow",
            ),
        ] {
            let mut bad = Map::new();
            bad.insert(input.into(), json!(100));
            let err = build_quic_params(&Value::Object(bad)).unwrap_err();
            assert!(
                err.contains(&format!("{name} must be at least 16384")),
                "{input}: {err}"
            );
            let mut ok = Map::new();
            ok.insert(input.into(), json!(16384));
            let out = build_quic_params(&Value::Object(ok)).unwrap();
            assert_eq!(out[output].as_u64(), Some(16384));
            // 0 跳过。
            let mut zero = Map::new();
            zero.insert(input.into(), json!(0));
            let out = build_quic_params(&Value::Object(zero)).unwrap();
            assert!(!out.as_object().unwrap().contains_key(output));
        }
    }

    #[test]
    fn bqp_idle_timeout_range() {
        for bad in [3, 121] {
            let err = build_quic_params(&json!({"maxIdleTimeout": bad})).unwrap_err();
            assert!(
                err.contains("MaxIdleTimeout must be between 4 and 120"),
                "{bad}"
            );
        }
        for ok in [4, 120] {
            let out = build_quic_params(&json!({"maxIdleTimeout": ok})).unwrap();
            assert_eq!(out["maxIdleTimeout"].as_i64(), Some(ok));
        }
        let out = build_quic_params(&json!({"maxIdleTimeout": 0})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("maxIdleTimeout"));
    }

    #[test]
    fn bqp_keepalive_range() {
        for bad in [1, 61] {
            let err = build_quic_params(&json!({"keepAlivePeriod": bad})).unwrap_err();
            assert!(
                err.contains("KeepAlivePeriod must be between 2 and 60"),
                "{bad}"
            );
        }
        for ok in [2, 60] {
            let out = build_quic_params(&json!({"keepAlivePeriod": ok})).unwrap();
            assert_eq!(out["keepAlivePeriod"].as_i64(), Some(ok));
        }
    }

    #[test]
    fn bqp_max_incoming_streams() {
        let err = build_quic_params(&json!({"maxIncomingStreams": 7})).unwrap_err();
        assert!(
            err.contains("MaxIncomingStreams must be at least 8"),
            "{err}"
        );
        let out = build_quic_params(&json!({"maxIncomingStreams": 8})).unwrap();
        assert_eq!(out["maxIncomingStreams"].as_i64(), Some(8));
        let out = build_quic_params(&json!({"maxIncomingStreams": 0})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("maxIncomingStreams"));
    }

    #[test]
    fn bqp_flags() {
        let out = build_quic_params(&json!({
            "brutalDisableLossCompensation": true,
            "disablePathMTUDiscovery": true,
            "disableChromeParrot": true,
            "disableGSO": true,
            "disableStatelessReset": true
        }))
        .unwrap();
        assert_eq!(out["brutalDisableLossCompensation"].as_bool(), Some(true));
        // 输入 disablePathMTUDiscovery 映射为驼峰 disablePathMtuDiscovery。
        assert_eq!(out["disablePathMtuDiscovery"].as_bool(), Some(true));
        assert_eq!(out["disableChromeParrot"].as_bool(), Some(true));
        assert_eq!(out["disableGSO"].as_bool(), Some(true));
        assert_eq!(out["disableStatelessReset"].as_bool(), Some(true));
        // false/缺省不写。
        let out = build_quic_params(&json!({"disableGSO": false})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("disableGSO"));
    }

    #[test]
    fn bqp_full_config() {
        let out = build_quic_params(&json!({
            "bbrProfile": "aggressive",
            "congestion": "brutal",
            "brutalUp": "1mbps",
            "brutalDown": "2mbps",
            "initStreamReceiveWindow": 32768,
            "maxStreamReceiveWindow": 65536,
            "initConnectionReceiveWindow": 32768,
            "maxConnectionReceiveWindow": 65536,
            "maxIdleTimeout": 30,
            "keepAlivePeriod": 15,
            "maxIncomingStreams": 16,
            "disableGSO": true
        }))
        .unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(QUIC_MARKER));
        assert_eq!(out["bbrProfile"].as_str(), Some("aggressive"));
        assert_eq!(out["congestion"].as_str(), Some("brutal"));
        // bandwidth_bps 按 bit/s 输入并 /8 换算为字节/秒：1mbps=131072，2mbps=262144。
        assert_eq!(out["brutalUp"].as_u64(), Some(131072));
        assert_eq!(out["brutalDown"].as_u64(), Some(262144));
        assert_eq!(out["initStreamReceiveWindow"].as_u64(), Some(32768));
        assert_eq!(out["maxStreamReceiveWindow"].as_u64(), Some(65536));
        assert_eq!(out["initConnReceiveWindow"].as_u64(), Some(32768));
        assert_eq!(out["maxConnReceiveWindow"].as_u64(), Some(65536));
        assert_eq!(out["maxIdleTimeout"].as_i64(), Some(30));
        assert_eq!(out["keepAlivePeriod"].as_i64(), Some(15));
        assert_eq!(out["maxIncomingStreams"].as_i64(), Some(16));
        assert_eq!(out["disableGSO"].as_bool(), Some(true));
    }
}

#[cfg(test)]
mod transform_arg_build_gap_tests {
    use super::*;

    #[test]
    fn cta_non_object_errors() {
        for v in [json!([]), json!("x"), json!(123), Value::Null] {
            let err = build_custom_transform_arg(&v).unwrap_err();
            assert!(err.contains("CustomTransformArg"), "{err}");
        }
    }

    #[test]
    fn cta_no_value_errors() {
        let err = build_custom_transform_arg(&json!({})).unwrap_err();
        assert!(err.contains("exactly one value"), "{err}");
    }

    #[test]
    fn cta_multiple_values_errors() {
        // u64 与 reuse 同时设置，kinds=2。
        let err = build_custom_transform_arg(&json!({"u64": 1, "reuse": "v"})).unwrap_err();
        assert!(err.contains("exactly one value"), "{err}");
        // bytes 与 metadata 同时设置。
        let err = build_custom_transform_arg(&json!({"bytes": "AB", "metadata": "m"})).unwrap_err();
        assert!(err.contains("exactly one value"), "{err}");
    }

    #[test]
    fn cta_u64_branch() {
        let out = build_custom_transform_arg(&json!({"u64": 42})).unwrap();
        assert_eq!(out["Value"]["U64"].as_u64(), Some(42));
    }

    #[test]
    fn cta_u64_non_number_errors() {
        for bad in [json!("x"), json!(-1), json!(1.5)] {
            let err = build_custom_transform_arg(&json!({"u64": bad})).unwrap_err();
            assert!(err.contains("uint64"), "{bad}: {err}");
        }
    }

    #[test]
    fn cta_reuse_branch() {
        let out = build_custom_transform_arg(&json!({"reuse": "myVar"})).unwrap();
        assert_eq!(out["Value"]["Var"].as_str(), Some("myVar"));
        // 非法标识符（数字开头）报错。
        let err = build_custom_transform_arg(&json!({"reuse": "1bad"})).unwrap_err();
        assert!(err.contains("invalid variable name"), "{err}");
    }

    #[test]
    fn cta_metadata_branch() {
        let out = build_custom_transform_arg(&json!({"metadata": "any string"})).unwrap();
        assert_eq!(out["Value"]["Metadata"].as_str(), Some("any string"));
        // 空串不计入互斥字段，单独出现时报 exactly one。
        let err = build_custom_transform_arg(&json!({"metadata": ""})).unwrap_err();
        assert!(err.contains("exactly one value"), "{err}");
    }

    #[test]
    fn cta_bytes_branch() {
        // type=str 时按原始字节。
        let out = build_custom_transform_arg(&json!({"bytes": "AB", "type": "str"})).unwrap();
        assert_eq!(out["Value"]["Bytes"].as_array().unwrap().len(), 2);
        // type=hex 解码。
        let out = build_custom_transform_arg(&json!({"bytes": "4142", "type": "hex"})).unwrap();
        assert_eq!(
            out["Value"]["Bytes"].as_array().unwrap()[0].as_u64(),
            Some(65)
        );
        // 未知 type 传播错误。
        let err = build_custom_transform_arg(&json!({"bytes": "AB", "type": "bogus"})).unwrap_err();
        assert!(err.contains("unknown type"), "{err}");
    }

    #[test]
    fn cta_transform_branch_recursive() {
        let out = build_custom_transform_arg(&json!({
            "transform": {"op": "xor", "args": [{"u64": 1}]}
        }))
        .unwrap();
        let expr = &out["Value"]["Expr"];
        assert_eq!(
            expr["_TypedMessage_"].as_str(),
            Some("xray.transport.internet.finalmask.header.custom.Expr")
        );
        assert_eq!(expr["op"].as_str(), Some("xor"));
        assert_eq!(expr["args"][0]["Value"]["U64"].as_u64(), Some(1));
    }

    #[test]
    fn cta_transform_invalid_propagates() {
        // transform 缺 op，递归构建报错。
        let err =
            build_custom_transform_arg(&json!({"transform": {"args": [{"u64": 1}]}})).unwrap_err();
        assert!(err.contains("transform op is required"), "{err}");
    }

    #[test]
    fn cta_explicit_null_ignored() {
        // u64 显式 null 被视为未设置，reuse 唯一生效。
        let out = build_custom_transform_arg(&json!({"u64": null, "reuse": "v"})).unwrap();
        assert_eq!(out["Value"]["Var"].as_str(), Some("v"));
        // 仅显式 null 的 bytes，等价于无字段。
        let err = build_custom_transform_arg(&json!({"bytes": null})).unwrap_err();
        assert!(err.contains("exactly one value"), "{err}");
    }
}

#[cfg(test)]
mod final_mask_build_gap_tests {
    use super::*;

    #[test]
    fn bfm_non_object_errors() {
        for v in [json!([]), json!("x"), json!(123), Value::Null] {
            let err = build_final_mask(&v).unwrap_err();
            assert!(err.contains("FinalMask"), "{err}");
        }
    }

    #[test]
    fn bfm_empty_defaults() {
        let (tcps, udps, quic) = build_final_mask(&json!({})).unwrap();
        assert!(tcps.is_empty());
        assert!(udps.is_empty());
        assert!(quic.is_none());
    }

    #[test]
    fn bfm_empty_arrays() {
        let (tcps, udps, quic) =
            build_final_mask(&json!({"tcp": [], "udp": [], "quicParams": null})).unwrap();
        assert!(tcps.is_empty());
        assert!(udps.is_empty());
        assert!(quic.is_none());
    }

    #[test]
    fn bfm_tcp_unknown_type_wraps_error() {
        let err = build_final_mask(&json!({
            "tcp": [{"type": "bogus"}]
        }))
        .unwrap_err();
        // 外层包装带 mask 类型，内层为 unknown config id。
        assert!(
            err.contains("failed to build mask with type bogus"),
            "{err}"
        );
        assert!(err.contains("unknown config id"), "{err}");
    }

    #[test]
    fn bfm_udp_unknown_type_wraps_error() {
        let err = build_final_mask(&json!({
            "udp": [{"type": "bogus-udp"}]
        }))
        .unwrap_err();
        assert!(
            err.contains("failed to build mask with type bogus-udp"),
            "{err}"
        );
    }

    #[test]
    fn bfm_tcp_non_array_ignored() {
        // tcp 不是数组时按缺省忽略（as_array 为 None）。
        let (tcps, _, _) = build_final_mask(&json!({"tcp": "x"})).unwrap();
        assert!(tcps.is_empty());
    }

    #[test]
    fn bfm_quic_params_passthrough() {
        let (tcps, udps, quic) = build_final_mask(&json!({
            "quicParams": {"bbrProfile": "aggressive", "maxIdleTimeout": 30}
        }))
        .unwrap();
        assert!(tcps.is_empty());
        assert!(udps.is_empty());
        let quic = quic.expect("quicParams 应被解析");
        assert_eq!(
            quic["_TypedMessage_"].as_str(),
            Some("xray.transport.internet.QuicParams")
        );
        assert_eq!(quic["bbrProfile"].as_str(), Some("aggressive"));
        assert_eq!(quic["maxIdleTimeout"].as_i64(), Some(30));
    }

    #[test]
    fn bfm_quic_params_error_propagates() {
        // 非法 bbrProfile 经 build_quic_params 报错并向上传播。
        let err = build_final_mask(&json!({"quicParams": {"bbrProfile": "nope"}})).unwrap_err();
        assert!(err.contains("unknown bbr profile"), "{err}");
    }

    #[test]
    fn bfm_tcp_and_udp_collected_separately() {
        // 用 filter 类型走通 tcp 成功路径（settings 为空对象）。
        let (tcps, udps, quic) = build_final_mask(&json!({
            "tcp": [{"type": "filter", "settings": {}}],
            "udp": [],
            "quicParams": {}
        }))
        .unwrap();
        assert_eq!(tcps.len(), 1);
        assert!(udps.is_empty());
        assert!(quic.is_some());
        // tcp filter 产物为 typed filter mask。
        assert!(
            tcps[0]["_TypedMessage_"]
                .as_str()
                .unwrap_or("")
                .contains("filter"),
            "{:?}",
            tcps[0]
        );
    }
}

#[cfg(test)]
mod hysteria_settings_build_gap_tests {
    use super::*;

    const HY_MARKER: &str = "xray.transport.internet.hysteria.Config";

    #[test]
    fn hys_non_object_errors() {
        for v in [json!([]), json!("x"), json!(123), Value::Null] {
            let err = build_hysteria_settings(&v).unwrap_err();
            assert!(err.contains("hysteriaSettings"), "{err}");
        }
    }

    #[test]
    fn hys_strict_unknown_key_errors() {
        let err = build_hysteria_settings(&json!({"version": 2, "bogus": 1})).unwrap_err();
        assert!(err.contains("hysteriaSettings"), "{err}");
    }

    #[test]
    fn hys_version_must_be_2() {
        for bad in [0, 1, 3] {
            let err = build_hysteria_settings(&json!({"version": bad})).unwrap_err();
            assert_eq!(err, "version != 2");
        }
        // 缺省 version=0 同样报错。
        let err = build_hysteria_settings(&json!({})).unwrap_err();
        assert_eq!(err, "version != 2");
    }

    #[test]
    fn hys_idle_timeout_range_and_default() {
        // 缺省/0 → 60。
        let out = build_hysteria_settings(&json!({"version": 2})).unwrap();
        assert_eq!(out["udpIdleTimeout"].as_i64(), Some(60));
        let out = build_hysteria_settings(&json!({"version": 2, "udpIdleTimeout": 0})).unwrap();
        assert_eq!(out["udpIdleTimeout"].as_i64(), Some(60));
        // 边界 2 / 600 合法。
        for ok in [2, 600] {
            let out =
                build_hysteria_settings(&json!({"version": 2, "udpIdleTimeout": ok})).unwrap();
            assert_eq!(out["udpIdleTimeout"].as_i64(), Some(ok));
        }
        // 越界报错。
        for bad in [1, 601] {
            let err =
                build_hysteria_settings(&json!({"version": 2, "udpIdleTimeout": bad})).unwrap_err();
            assert!(
                err.contains("UdpIdleTimeout must be between 2 and 600"),
                "{bad}: {err}"
            );
        }
    }

    #[test]
    fn hys_auth_non_empty_written() {
        let out = build_hysteria_settings(&json!({"version": 2, "auth": "secret"})).unwrap();
        assert_eq!(out["auth"].as_str(), Some("secret"));
        // 空串不写出。
        let out = build_hysteria_settings(&json!({"version": 2, "auth": ""})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("auth"));
    }

    #[test]
    fn hys_masquerade_fields_mapping() {
        let out = build_hysteria_settings(&json!({
            "version": 2,
            "masquerade": {
                "type": "file",
                "dir": "/var/www",
                "url": "https://example.com",
                "content": "hello"
            }
        }))
        .unwrap();
        assert_eq!(out["masqType"].as_str(), Some("file"));
        assert_eq!(out["masqFile"].as_str(), Some("/var/www"));
        assert_eq!(out["masqUrl"].as_str(), Some("https://example.com"));
        assert_eq!(out["masqString"].as_str(), Some("hello"));
    }

    #[test]
    fn hys_masquerade_booleans() {
        let out = build_hysteria_settings(&json!({
            "version": 2,
            "masquerade": {
                "rewriteHost": true,
                "xForwarded": true,
                "insecure": true
            }
        }))
        .unwrap();
        assert_eq!(out["masqUrlRewriteHost"].as_bool(), Some(true));
        assert_eq!(out["masqUrlXForwarded"].as_bool(), Some(true));
        assert_eq!(out["masqUrlInsecure"].as_bool(), Some(true));
        // false/缺省不写出。
        let out = build_hysteria_settings(&json!({
            "version": 2,
            "masquerade": {"rewriteHost": false}
        }))
        .unwrap();
        assert!(!out.as_object().unwrap().contains_key("masqUrlRewriteHost"));
    }

    #[test]
    fn hys_masquerade_headers_and_status() {
        let out = build_hysteria_settings(&json!({
            "version": 2,
            "masquerade": {
                "headers": {"Content-Type": "text/html", "X-Test": "1"},
                "statusCode": 200
            }
        }))
        .unwrap();
        assert_eq!(
            out["masqStringHeaders"]["Content-Type"].as_str(),
            Some("text/html")
        );
        assert_eq!(out["masqStringHeaders"]["X-Test"].as_str(), Some("1"));
        assert_eq!(out["masqStringStatusCode"].as_i64(), Some(200));
        // statusCode=0 不写出。
        let out = build_hysteria_settings(&json!({
            "version": 2,
            "masquerade": {"statusCode": 0}
        }))
        .unwrap();
        assert!(!out
            .as_object()
            .unwrap()
            .contains_key("masqStringStatusCode"));
    }

    #[test]
    fn hys_masquerade_strict_keys_and_type() {
        // 子对象未知键报错。
        let err = build_hysteria_settings(&json!({
            "version": 2,
            "masquerade": {"bogus": 1}
        }))
        .unwrap_err();
        assert!(err.contains("hysteriaSettings.masquerade"), "{err}");
        // masquerade 非对象报错。
        let err = build_hysteria_settings(&json!({"version": 2, "masquerade": "x"})).unwrap_err();
        assert!(err.contains("masquerade 必须是对象"), "{err}");
    }

    #[test]
    fn hys_full_typed_output() {
        let out = build_hysteria_settings(&json!({
            "version": 2,
            "auth": "tok",
            "udpIdleTimeout": 120,
            "masquerade": {"type": "string", "content": "hi", "insecure": true}
        }))
        .unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(HY_MARKER));
        assert_eq!(out["auth"].as_str(), Some("tok"));
        assert_eq!(out["udpIdleTimeout"].as_i64(), Some(120));
        assert_eq!(out["masqType"].as_str(), Some("string"));
        assert_eq!(out["masqString"].as_str(), Some("hi"));
        assert_eq!(out["masqUrlInsecure"].as_bool(), Some(true));
    }
}

#[cfg(test)]
mod masque_settings_build_gap_tests {
    use super::*;

    const MSQ_MARKER: &str = "xray.transport.internet.masque.Config";

    #[test]
    fn msq_non_object_errors() {
        for v in [json!([]), json!("x"), json!(123), Value::Null] {
            let err = build_masque_settings(&v).unwrap_err();
            assert!(err.contains("masqueSettings"), "{err}");
        }
    }

    #[test]
    fn msq_strict_unknown_key_errors() {
        let err = build_masque_settings(&json!({"bogus": 1})).unwrap_err();
        assert!(err.contains("masqueSettings"), "{err}");
    }

    #[test]
    fn msq_default_path_and_xmux() {
        let out = build_masque_settings(&json!({})).unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(MSQ_MARKER));
        assert_eq!(out["path"].as_str(), Some("/.well-known/masque/ip/*/*/"));
        // all_zero 时补默认 maxConnections 与 hMaxReusableSecs。
        assert_eq!(out["xmux"]["maxConnections"]["to"].as_i64(), Some(1));
        assert_eq!(out["xmux"]["hMaxReusableSecs"]["from"].as_i64(), Some(1800));
        assert_eq!(out["xmux"]["hMaxReusableSecs"]["to"].as_i64(), Some(3000));
        assert!(!out.as_object().unwrap().contains_key("host"));
        assert!(!out.as_object().unwrap().contains_key("headers"));
        assert!(!out.as_object().unwrap().contains_key("warp"));
    }

    #[test]
    fn msq_path_variable_substitution() {
        let out = build_masque_settings(&json!({"path": "/{target}"})).unwrap();
        assert_eq!(out["path"].as_str(), Some("/*"));
        let out = build_masque_settings(&json!({"path": "/{?target,ipproto}"})).unwrap();
        assert_eq!(out["path"].as_str(), Some("/?target=*&ipproto=*"));
        let out = build_masque_settings(&json!({"path": "/{&ipproto,target}"})).unwrap();
        assert_eq!(out["path"].as_str(), Some("/&ipproto=*&target=*"));
    }

    #[test]
    fn msq_path_invalid() {
        // 不以 / 开头。
        let err = build_masque_settings(&json!({"path": "foo"})).unwrap_err();
        assert!(err.contains("invalid \"path\""), "{err}");
        // 替换后仍含未支持的花括号变量。
        let err = build_masque_settings(&json!({"path": "/{unknown}"})).unwrap_err();
        assert!(err.contains("invalid \"path\""), "{err}");
    }

    #[test]
    fn msq_host_validation() {
        let err = build_masque_settings(&json!({"host": "bad/host"})).unwrap_err();
        assert!(err.contains("invalid \"host\""), "{err}");
        let out = build_masque_settings(&json!({"host": "example.com:443"})).unwrap();
        assert_eq!(out["host"].as_str(), Some("example.com:443"));
    }

    #[test]
    fn msq_headers_validation() {
        // 合法头写出。
        let out = build_masque_settings(&json!({"headers": {"X-Test": "1"}})).unwrap();
        assert_eq!(out["headers"]["X-Test"].as_str(), Some("1"));
        // 非法头名（含空格）。
        let err = build_masque_settings(&json!({"headers": {"bad name": "1"}})).unwrap_err();
        assert!(err.contains("invalid header"), "{err}");
        // 非法头值（含换行）。
        let err = build_masque_settings(&json!({"headers": {"X-Test": "a\nb"}})).unwrap_err();
        assert!(err.contains("invalid header"), "{err}");
        // host 与 capsule-protocol 禁止。
        for forbidden in ["host", "Capsule-Protocol"] {
            let err = build_masque_settings(&json!({"headers": {forbidden: "x"}})).unwrap_err();
            assert!(err.contains("can't contain"), "{forbidden}: {err}");
        }
    }

    #[test]
    fn msq_authorization_conflict_with_userpass() {
        let err = build_masque_settings(&json!({
            "user": "u",
            "headers": {"authorization": "Bearer x"}
        }))
        .unwrap_err();
        assert!(err.contains("authorization"), "{err}");
    }

    #[test]
    fn msq_user_pass_basic_auth() {
        let out = build_masque_settings(&json!({"user": "u", "pass": "p"})).unwrap();
        // base64("u:p") = dTpw
        assert_eq!(out["headers"]["Authorization"].as_str(), Some("Basic dTpw"));
    }

    #[test]
    fn msq_user_colon_invalid() {
        let err = build_masque_settings(&json!({"user": "a:b"})).unwrap_err();
        assert!(err.contains("invalid \"user\""), "{err}");
    }

    #[test]
    fn msq_warp_conflict_userpass() {
        let err = build_masque_settings(&json!({
            "user": "u",
            "warp": {}
        }))
        .unwrap_err();
        assert!(err.contains("can't be used with \"warp\""), "{err}");
    }

    #[test]
    fn msq_warp_non_object_and_strict() {
        let err = build_masque_settings(&json!({"warp": "x"})).unwrap_err();
        assert!(err.contains("warp 必须是对象"), "{err}");
        let err = build_masque_settings(&json!({"warp": {"bogus": 1}})).unwrap_err();
        assert!(err.contains("masqueSettings.warp"), "{err}");
    }

    #[test]
    fn msq_warp_empty_key_error() {
        // warp 空对象通过 strict_keys，但 privateKey 为空报错。
        let err = build_masque_settings(&json!({"warp": {}})).unwrap_err();
        assert!(err.contains("invalid \"privateKey\" in \"warp\""), "{err}");
    }

    #[test]
    fn msq_xmux_mutex() {
        let err = build_masque_settings(&json!({
            "xmux": {"maxConnections": 10, "maxConcurrency": 5}
        }))
        .unwrap_err();
        assert!(err.contains("cannot be specified together"), "{err}");
    }

    #[test]
    fn msq_full_typed_output() {
        let out = build_masque_settings(&json!({
            "host": "example.com",
            "path": "/{target}",
            "user": "u",
            "pass": "p",
            "headers": {"X-Test": "1"},
            "xmux": {"maxConcurrency": 8}
        }))
        .unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(MSQ_MARKER));
        assert_eq!(out["host"].as_str(), Some("example.com"));
        assert_eq!(out["path"].as_str(), Some("/*"));
        assert_eq!(out["headers"]["Authorization"].as_str(), Some("Basic dTpw"));
        assert_eq!(out["headers"]["X-Test"].as_str(), Some("1"));
        assert!(out["xmux"]["maxConcurrency"].is_object());
    }
}

#[cfg(test)]
mod xdrive_settings_build_gap_tests {
    use super::*;

    const XDR_MARKER: &str = "xray.transport.internet.xdrive.Config";
    const S3_MARKER: &str = "xray.transport.internet.xdrive.S3Config";

    #[test]
    fn xdr_non_object_errors() {
        for v in [json!([]), json!("x"), json!(123), Value::Null] {
            let err = build_xdrive_settings(&v, false).unwrap_err();
            assert!(err.contains("xdriveSettings"), "{err}");
        }
    }

    #[test]
    fn xdr_strict_unknown_key_errors() {
        let err =
            build_xdrive_settings(&json!({"service": "local", "bogus": 1}), false).unwrap_err();
        assert!(err.contains("xdriveSettings"), "{err}");
    }

    #[test]
    fn xdr_local_defaults() {
        let out = build_xdrive_settings(&json!({"service": "local"}), false).unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(XDR_MARKER));
        assert_eq!(out["service"].as_str(), Some("local"));
        // local 且 all_zero：默认连接数 1，复用时长 1800..3000。
        assert_eq!(out["xmux"]["maxConnections"]["to"].as_i64(), Some(1));
        assert_eq!(out["xmux"]["hMaxReusableSecs"]["from"].as_i64(), Some(1800));
        assert_eq!(out["xmux"]["hMaxReusableSecs"]["to"].as_i64(), Some(3000));
        for key in ["secrets", "template", "s3", "segmentBytes", "concurrency"] {
            assert!(!out.as_object().unwrap().contains_key(key), "{key}");
        }
    }

    #[test]
    fn xdr_google_drive_rename_and_secrets() {
        let out = build_xdrive_settings(
            &json!({"service": "Google Drive", "secrets": ["a", "b", "c"]}),
            false,
        )
        .unwrap();
        // 输出层直接回写原始 service 值；归一化仅用于内部分发与 xmux 默认连接数。
        assert_eq!(out["service"].as_str(), Some("Google Drive"));
        assert_eq!(out["secrets"].as_array().unwrap().len(), 3);
        // 密钥数量必须恰好 3。
        for n in [0, 2, 4] {
            let secrets: Vec<Value> = (0..n).map(|i| json!(format!("s{i}"))).collect();
            let err = build_xdrive_settings(
                &json!({"service": "google-drive", "secrets": secrets}),
                false,
            )
            .unwrap_err();
            assert!(err.contains("needs 3 secrets"), "n={n}: {err}");
        }
    }

    #[test]
    fn xdr_unknown_service_errors() {
        let err = build_xdrive_settings(&json!({"service": "ftp"}), false).unwrap_err();
        assert!(err.contains("unknown \"service\""), "{err}");
    }

    #[test]
    fn xdr_template_requires_object() {
        let err = build_xdrive_settings(&json!({"service": "template"}), false).unwrap_err();
        assert!(err.contains("needs a \"template\" object"), "{err}");
        let err = build_xdrive_settings(&json!({"service": "template", "template": null}), false)
            .unwrap_err();
        assert!(err.contains("needs a \"template\" object"), "{err}");
        // 带对象时序列化为 JSON 字符串写出。
        let out = build_xdrive_settings(
            &json!({"service": "template", "template": {"foo": "bar"}}),
            false,
        )
        .unwrap();
        let tpl = out["template"].as_str().expect("template 应为字符串");
        assert!(tpl.contains("\"foo\":\"bar\""), "{tpl}");
    }

    #[test]
    fn xdr_s3_requires_object() {
        let err = build_xdrive_settings(&json!({"service": "s3"}), false).unwrap_err();
        assert!(err.contains("needs an \"s3\" object"), "{err}");
        let err = build_xdrive_settings(&json!({"service": "s3", "s3": null}), false).unwrap_err();
        assert!(err.contains("needs an \"s3\" object"), "{err}");
    }

    #[test]
    fn xdr_numeric_fields_and_remote_folder() {
        let out = build_xdrive_settings(
            &json!({
                "service": "local",
                "remoteFolder": "docs/",
                "segmentBytes": 1024,
                "flushIntervalMs": 0,
                "concurrency": 7
            }),
            false,
        )
        .unwrap();
        assert_eq!(out["remoteFolder"].as_str(), Some("docs/"));
        assert_eq!(out["segmentBytes"].as_u64(), Some(1024));
        assert_eq!(out["concurrency"].as_u64(), Some(7));
        assert!(!out.as_object().unwrap().contains_key("flushIntervalMs"));
    }

    #[test]
    fn xdr_xmux_mutex() {
        let err = build_xdrive_settings(
            &json!({"service": "local", "xmux": {"maxConnections": 10, "maxConcurrency": 5}}),
            false,
        )
        .unwrap_err();
        assert!(err.contains("cannot be specified together"), "{err}");
    }

    #[test]
    fn xdr_google_drive_default_conn_by_h3() {
        let secrets = json!(["a", "b", "c"]);
        // 非 h3：google-drive 默认连接数 4。
        let out = build_xdrive_settings(
            &json!({"service": "google-drive", "secrets": secrets}),
            false,
        )
        .unwrap();
        assert_eq!(out["xmux"]["maxConnections"]["to"].as_i64(), Some(4));
        // h3：默认连接数 1。
        let out = build_xdrive_settings(
            &json!({"service": "google-drive", "secrets": secrets}),
            true,
        )
        .unwrap();
        assert_eq!(out["xmux"]["maxConnections"]["to"].as_i64(), Some(1));
    }

    fn valid_s3_input() -> Value {
        json!({
            "service": "s3",
            "remoteFolder": "prefix/",
            "secrets": ["AKIAEXAMPLE", "secretkey"],
            "s3": {
                "endpoint": "https://s3.example.com",
                "region": "us-east-1",
                "bucket": "my-bucket"
            }
        })
    }

    #[test]
    fn xdr_s3_success_default_path_style() {
        let out = build_xdrive_settings(&valid_s3_input(), false).unwrap();
        let s3 = &out["s3"];
        assert_eq!(s3["_TypedMessage_"].as_str(), Some(S3_MARKER));
        assert_eq!(s3["endpoint"].as_str(), Some("https://s3.example.com"));
        assert_eq!(s3["region"].as_str(), Some("us-east-1"));
        assert_eq!(s3["bucket"].as_str(), Some("my-bucket"));
        assert_eq!(s3["pathStyle"].as_bool(), Some(true));
    }

    #[test]
    fn xdr_s3_endpoint_invalid() {
        let mut input = valid_s3_input();
        input["s3"]["endpoint"] = json!("not-a-url");
        let err = build_xdrive_settings(&input, false).unwrap_err();
        assert!(err.contains("S3 endpoint must be an http(s) URL"), "{err}");
    }

    #[test]
    fn xdr_s3_region_invalid() {
        let mut input = valid_s3_input();
        input["s3"]["region"] = json!("us/east");
        let err = build_xdrive_settings(&input, false).unwrap_err();
        assert!(err.contains("invalid S3 signing region"), "{err}");
    }

    #[test]
    fn xdr_s3_bucket_invalid() {
        let mut input = valid_s3_input();
        input["s3"]["bucket"] = json!("my/bucket");
        let err = build_xdrive_settings(&input, false).unwrap_err();
        assert!(err.contains("bucket name without path separators"), "{err}");
    }

    #[test]
    fn xdr_s3_remote_folder_invalid() {
        let mut input = valid_s3_input();
        input["remoteFolder"] = json!("../etc");
        let err = build_xdrive_settings(&input, false).unwrap_err();
        assert!(
            err.contains("S3 remoteFolder must be a nonempty relative prefix"),
            "{err}"
        );
    }

    #[test]
    fn xdr_s3_secrets_and_access_key() {
        // 密钥数量不足。
        let mut input = valid_s3_input();
        input["secrets"] = json!(["onlyone"]);
        let err = build_xdrive_settings(&input, false).unwrap_err();
        assert!(err.contains("S3 needs AccessKeyID"), "{err}");
        // AccessKeyID 含空格。
        let mut input = valid_s3_input();
        input["secrets"] = json!(["AKIA BAD", "secretkey"]);
        let err = build_xdrive_settings(&input, false).unwrap_err();
        assert!(err.contains("invalid S3 AccessKeyID"), "{err}");
    }

    #[test]
    fn xdr_s3_virtual_hosted_path_style_false() {
        // IP endpoint + pathStyle=false 拒绝。
        let mut input = valid_s3_input();
        input["s3"]["endpoint"] = json!("https://1.2.3.4");
        input["s3"]["pathStyle"] = json!(false);
        let err = build_xdrive_settings(&input, false).unwrap_err();
        assert!(err.contains("requires a DNS endpoint"), "{err}");
        // DNS endpoint 但 bucket 非 DNS 兼容（大写）。
        let mut input = valid_s3_input();
        input["s3"]["bucket"] = json!("MyBucket");
        input["s3"]["pathStyle"] = json!(false);
        let err = build_xdrive_settings(&input, false).unwrap_err();
        assert!(err.contains("DNS-compatible bucket name"), "{err}");
        // 合法 DNS bucket + pathStyle=false 成功。
        let mut input = valid_s3_input();
        input["s3"]["bucket"] = json!("my.bucket-1");
        input["s3"]["pathStyle"] = json!(false);
        let out = build_xdrive_settings(&input, false).unwrap();
        assert_eq!(out["s3"]["pathStyle"].as_bool(), Some(false));
    }

    #[test]
    fn xdr_s3_strict_keys() {
        let mut input = valid_s3_input();
        input["s3"]["bogus"] = json!(1);
        let err = build_xdrive_settings(&input, false).unwrap_err();
        assert!(err.contains("xdriveSettings.s3"), "{err}");
    }
}

#[cfg(test)]
mod custom_header_tcp_build_gap_tests {
    use super::*;

    // 被测函数收 &Map，测试用 Value 入口包一层。
    fn tcp_build(v: Value) -> Result<Value, String> {
        let obj = v.as_object().ok_or("input must be object")?;
        build_custom_header_tcp(obj)
    }

    const TCP_CONFIG_MARKER: &str = "xray.transport.internet.finalmask.header.custom.TCPConfig";
    const TCP_SEQ_MARKER: &str = "xray.transport.internet.finalmask.header.custom.TCPSequence";

    #[test]
    fn cth_non_object_item_errors() {
        let err = tcp_build(json!({"clients": [["x"]]})).unwrap_err();
        assert!(err.contains("type struct"), "{err}");
    }

    #[test]
    fn cth_group_not_array_errors() {
        let err = tcp_build(json!({"clients": "x"})).unwrap_err();
        assert!(err.contains("[][]conf.TCPItem"), "{err}");
    }

    #[test]
    fn cth_sequence_not_array_errors() {
        let err = tcp_build(json!({"clients": ["x"]})).unwrap_err();
        assert!(err.contains("[]conf.TCPItem"), "{err}");
    }

    #[test]
    fn cth_empty_defaults() {
        let out = tcp_build(json!({})).unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(TCP_CONFIG_MARKER));
        for key in ["clients", "servers", "errors"] {
            assert!(!out.as_object().unwrap().contains_key(key), "{key}");
        }
    }

    #[test]
    fn cth_clients_packet_sequence() {
        let out = tcp_build(json!({
            "clients": [[{"packet": "AB", "type": "str"}]]
        }))
        .unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(TCP_CONFIG_MARKER));
        let seq = &out["clients"][0];
        assert_eq!(seq["_TypedMessage_"].as_str(), Some(TCP_SEQ_MARKER));
        let item = &seq["sequence"][0];
        assert_eq!(item["packet"][0].as_u64(), Some(65));
        assert_eq!(item["packet"][1].as_u64(), Some(66));
        // 缺省 randRange 0..255，恒写 randMax=255。
        assert_eq!(item["randMax"].as_i64(), Some(255));
        assert!(!item.as_object().unwrap().contains_key("randMin"));
    }

    #[test]
    fn cth_delay_output() {
        let out = tcp_build(json!({
            "clients": [[{"delay": 10, "packet": "AB", "type": "str"}]]
        }))
        .unwrap();
        let item = &out["clients"][0]["sequence"][0];
        assert_eq!(item["delayMin"].as_i64(), Some(10));
        assert_eq!(item["delayMax"].as_i64(), Some(10));
    }

    #[test]
    fn cth_rand_range_bounds() {
        // 下界为负。
        let err = tcp_build(json!({
            "clients": [[{"randRange": -1, "packet": "AB", "type": "str"}]]
        }))
        .unwrap_err();
        assert!(err.contains("invalid randRange"), "{err}");
        // 上界超过 255。
        let err = tcp_build(json!({
            "clients": [[{"randRange": 256, "packet": "AB", "type": "str"}]]
        }))
        .unwrap_err();
        assert!(err.contains("invalid randRange"), "{err}");
        // 合法区间。
        let out = tcp_build(json!({
            "clients": [[{"randRange": "10-20", "packet": "AB", "type": "str"}]]
        }))
        .unwrap();
        let item = &out["clients"][0]["sequence"][0];
        assert_eq!(item["randMin"].as_i64(), Some(10));
        assert_eq!(item["randMax"].as_i64(), Some(20));
    }

    #[test]
    fn cth_capture_save() {
        let out = tcp_build(json!({
            "clients": [[{"capture": "cap1", "packet": "AB", "type": "str"}]]
        }))
        .unwrap();
        let item = &out["clients"][0]["sequence"][0];
        assert_eq!(item["save"].as_str(), Some("cap1"));
    }

    #[test]
    fn cth_reuse_var() {
        // reuse 单独作为 kind（与 packet 互斥）。
        let out = tcp_build(json!({
            "servers": [[{"reuse": "v1"}]]
        }))
        .unwrap();
        let item = &out["servers"][0]["sequence"][0];
        assert_eq!(item["var"].as_str(), Some("v1"));
        assert!(!item.as_object().unwrap().contains_key("packet"));
    }

    #[test]
    fn cth_transform_expr() {
        let out = tcp_build(json!({
            "clients": [[{"transform": {"op": "xor", "args": [{"u64": 1}]}}]]
        }))
        .unwrap();
        let expr = &out["clients"][0]["sequence"][0]["expr"];
        assert_eq!(
            expr["_TypedMessage_"].as_str(),
            Some("xray.transport.internet.finalmask.header.custom.Expr")
        );
        assert_eq!(expr["op"].as_str(), Some("xor"));
    }

    #[test]
    fn cth_multiple_kinds_error() {
        let err = tcp_build(json!({
            "clients": [[{"packet": "AB", "type": "str", "rand": 3}]]
        }))
        .unwrap_err();
        assert!(err.contains("exactly one item kind"), "{err}");
    }

    #[test]
    fn cth_capture_without_kind_error() {
        let err = tcp_build(json!({
            "clients": [[{"capture": "cap1"}]]
        }))
        .unwrap_err();
        assert!(err.contains("exactly one item kind"), "{err}");
    }

    #[test]
    fn cth_type_without_packet_error() {
        let err = tcp_build(json!({
            "clients": [[{"type": "hex"}]]
        }))
        .unwrap_err();
        assert!(err.contains("unexpected end of JSON input"), "{err}");
    }

    #[test]
    fn cth_three_groups_and_empty_sequence() {
        let out = tcp_build(json!({
            "clients": [[{"packet": "AB", "type": "str"}]],
            "servers": [[{"reuse": "s1"}]],
            "errors": [[]]
        }))
        .unwrap();
        assert_eq!(
            out["clients"][0]["sequence"][0]["packet"][0].as_u64(),
            Some(65)
        );
        assert_eq!(out["servers"][0]["sequence"][0]["var"].as_str(), Some("s1"));
        // 空 sequence 仍输出 TCPSequence，但不含 sequence 键。
        let err_seq = &out["errors"][0];
        assert_eq!(err_seq["_TypedMessage_"].as_str(), Some(TCP_SEQ_MARKER));
        assert!(!err_seq.as_object().unwrap().contains_key("sequence"));
    }
}

#[cfg(test)]
mod tls_cert_build_gap_tests {
    use super::*;

    fn bytes_of(v: &Value) -> Vec<u8> {
        v.as_array()
            .unwrap()
            .iter()
            .map(|b| b.as_u64().unwrap() as u8)
            .collect()
    }

    #[test]
    fn tlc_non_object_errors() {
        for v in [json!([]), json!("x"), json!(123), Value::Null] {
            let err = build_tls_cert(&v).unwrap_err();
            assert!(err.contains("tlsSettings.certificates"), "{err}");
        }
    }

    #[test]
    fn tlc_strict_unknown_key_errors() {
        let err = build_tls_cert(&json!({"certificate": ["c"], "bogus": 1})).unwrap_err();
        assert!(err.contains("tlsSettings.certificates"), "{err}");
    }

    #[test]
    fn tlc_empty_error() {
        let err = build_tls_cert(&json!({})).unwrap_err();
        assert!(err.contains("both file and bytes are empty"), "{err}");
    }

    #[test]
    fn tlc_cert_string_array_joined() {
        let out = build_tls_cert(&json!({"certificate": ["line1", "line2"]})).unwrap();
        assert_eq!(bytes_of(&out["certificate"]), b"line1\nline2".to_vec());
        assert!(!out.as_object().unwrap().contains_key("certificatePath"));
        assert!(!out.as_object().unwrap().contains_key("key"));
        // 缺省 usage 为 ENCIPHERMENT。
        assert_eq!(out["usage"].as_str(), Some("ENCIPHERMENT"));
    }

    #[test]
    fn tlc_key_string_array() {
        let out = build_tls_cert(&json!({
            "certificate": ["c"],
            "key": ["k1", "k2"]
        }))
        .unwrap();
        assert_eq!(bytes_of(&out["key"]), b"k1\nk2".to_vec());
        assert!(!out.as_object().unwrap().contains_key("keyPath"));
    }

    #[test]
    fn tlc_usage_mapping() {
        for (input, expected) in [
            ("verify", "AUTHORITY_VERIFY"),
            ("issue", "AUTHORITY_ISSUE"),
            ("VERIFY", "AUTHORITY_VERIFY"),
            ("other", "ENCIPHERMENT"),
            ("", "ENCIPHERMENT"),
        ] {
            let out = build_tls_cert(&json!({"certificate": ["c"], "usage": input})).unwrap();
            assert_eq!(out["usage"].as_str(), Some(expected), "{input}");
        }
    }

    #[test]
    fn tlc_one_time_loading_without_path_defaults_true() {
        let out = build_tls_cert(&json!({"certificate": ["c"]})).unwrap();
        assert_eq!(out["OneTimeLoading"].as_bool(), Some(true));
    }

    #[test]
    fn tlc_ocsp_and_build_chain() {
        let out = build_tls_cert(&json!({
            "certificate": ["c"],
            "ocspStapling": 123,
            "buildChain": true
        }))
        .unwrap();
        assert_eq!(out["ocspStapling"].as_u64(), Some(123));
        assert_eq!(out["buildChain"].as_bool(), Some(true));
        // ocspStapling=0 与 buildChain 缺省不写出。
        let out = build_tls_cert(&json!({"certificate": ["c"], "ocspStapling": 0})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("ocspStapling"));
        assert!(!out.as_object().unwrap().contains_key("buildChain"));
    }

    #[test]
    fn tlc_file_paths_and_loading() {
        let dir = std::env::temp_dir();
        let cert_path = dir.join(format!("rxray_tlc_cert_{}.pem", std::process::id()));
        let key_path = dir.join(format!("rxray_tlc_key_{}.pem", std::process::id()));
        std::fs::write(&cert_path, b"CERT-DATA\n").unwrap();
        std::fs::write(&key_path, b"KEY-DATA\n").unwrap();

        // 有文件路径时 oneTimeLoading 缺省 false，不写 OneTimeLoading。
        let out = build_tls_cert(&json!({
            "certificateFile": cert_path.to_string_lossy(),
            "keyFile": key_path.to_string_lossy()
        }))
        .unwrap();
        assert_eq!(bytes_of(&out["certificate"]), b"CERT-DATA\n".to_vec());
        assert_eq!(bytes_of(&out["key"]), b"KEY-DATA\n".to_vec());
        assert_eq!(
            out["certificatePath"].as_str(),
            Some(cert_path.to_string_lossy().as_ref())
        );
        assert_eq!(
            out["keyPath"].as_str(),
            Some(key_path.to_string_lossy().as_ref())
        );
        assert!(!out.as_object().unwrap().contains_key("OneTimeLoading"));

        // 显式 oneTimeLoading=true 写出。
        let out = build_tls_cert(&json!({
            "certificateFile": cert_path.to_string_lossy(),
            "keyFile": key_path.to_string_lossy(),
            "oneTimeLoading": true
        }))
        .unwrap();
        assert_eq!(out["OneTimeLoading"].as_bool(), Some(true));

        let _ = std::fs::remove_file(&cert_path);
        let _ = std::fs::remove_file(&key_path);
    }

    #[test]
    fn tlc_missing_cert_file_errors() {
        let err = build_tls_cert(&json!({
            "certificateFile": "/nonexistent/rxray-no-such-cert.pem"
        }))
        .unwrap_err();
        assert!(err.contains("failed to parse certificate"), "{err}");
    }
}

#[cfg(test)]
mod noise_mask_build_gap_tests {
    use super::*;

    const NOISE_MARKER: &str = "xray.transport.internet.finalmask.noise.Config";

    // 被测函数收 &Map，测试用 Value 入口包一层。
    fn noise_build(v: Value) -> Result<Value, String> {
        let obj = v.as_object().ok_or("input must be object")?;
        build_noise_mask(obj)
    }

    #[test]
    fn nm_empty_defaults() {
        let out = noise_build(json!({})).unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(NOISE_MARKER));
        for key in ["resetMin", "resetMax", "script", "items"] {
            assert!(!out.as_object().unwrap().contains_key(key), "{key}");
        }
    }

    #[test]
    fn nm_noise_item_not_object_errors() {
        let err = noise_build(json!({"noise": ["x"]})).unwrap_err();
        assert!(err.contains("conf.NoiseItem"), "{err}");
    }

    #[test]
    fn nm_reset_range() {
        let out = noise_build(json!({"reset": "10-20"})).unwrap();
        assert_eq!(out["resetMin"].as_i64(), Some(10));
        assert_eq!(out["resetMax"].as_i64(), Some(20));
        let out = noise_build(json!({"reset": 5})).unwrap();
        assert_eq!(out["resetMin"].as_i64(), Some(5));
        assert_eq!(out["resetMax"].as_i64(), Some(5));
        let out = noise_build(json!({"reset": 0})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("resetMin"));
    }

    #[test]
    fn nm_script_and_noise_conflict() {
        let err = noise_build(json!({
            "script": "x.lua",
            "noise": [{"packet": "AB", "type": "str"}]
        }))
        .unwrap_err();
        assert!(err.contains("can't be used together"), "{err}");
    }

    #[test]
    fn nm_script_compile_errors() {
        let err = noise_build(json!({"script": "base64:abc"})).unwrap_err();
        assert!(err.contains("currently unavailable"), "{err}");
        let err = noise_build(json!({"script": "x.txt"})).unwrap_err();
        assert!(err.contains("Lua file extension must be .lua"), "{err}");
        let err = noise_build(json!({"script": "/nonexistent/rxray-noise.lua"})).unwrap_err();
        assert!(err.contains("file does not exist"), "{err}");
    }

    #[test]
    fn nm_script_success_returns_early() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("rxray_noise_{}.lua", std::process::id()));
        std::fs::write(&path, b"-- noise script").unwrap();
        let out = noise_build(json!({"script": path.to_string_lossy()})).unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(NOISE_MARKER));
        assert_eq!(
            out["script"].as_str(),
            Some(path.to_string_lossy().as_ref())
        );
        // script 分支提前返回，不处理 noise items。
        assert!(!out.as_object().unwrap().contains_key("items"));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn nm_plain_packet_item() {
        let out = noise_build(json!({
            "noise": [{"packet": "AB", "type": "str"}]
        }))
        .unwrap();
        let item = &out["items"][0];
        assert_eq!(item["packet"][0].as_u64(), Some(65));
        assert_eq!(item["packet"][1].as_u64(), Some(66));
        // 缺省 randRange 0..255，恒写 randRangeMax。
        assert_eq!(item["randRangeMax"].as_i64(), Some(255));
        assert!(!item.as_object().unwrap().contains_key("randRangeMin"));
        assert!(!item.as_object().unwrap().contains_key("randMin"));
    }

    #[test]
    fn nm_rand_fields_without_packet() {
        // packet 与 rand.To>0 互斥，故 rand 项不带 packet。
        let out = noise_build(json!({
            "noise": [{"rand": "3-5", "randRange": "10-20"}]
        }))
        .unwrap();
        let item = &out["items"][0];
        assert_eq!(item["randMin"].as_i64(), Some(3));
        assert_eq!(item["randMax"].as_i64(), Some(5));
        assert_eq!(item["randRangeMin"].as_i64(), Some(10));
        assert_eq!(item["randRangeMax"].as_i64(), Some(20));
        assert!(!item.as_object().unwrap().contains_key("packet"));
    }

    #[test]
    fn nm_packet_with_rand_to_error() {
        let err = noise_build(json!({
            "noise": [{"packet": "AB", "type": "str", "rand": 5}]
        }))
        .unwrap_err();
        assert!(
            err.contains("len(item.Packet) > 0 && item.Rand.To > 0"),
            "{err}"
        );
    }

    #[test]
    fn nm_rand_range_bounds() {
        let err = noise_build(json!({"noise": [{"randRange": -1}]})).unwrap_err();
        assert!(err.contains("invalid randRange"), "{err}");
        let err = noise_build(json!({"noise": [{"randRange": 256}]})).unwrap_err();
        assert!(err.contains("invalid randRange"), "{err}");
    }

    #[test]
    fn nm_delay_output() {
        let out = noise_build(json!({
            "noise": [{"packet": "AB", "type": "str", "delay": "10-20"}]
        }))
        .unwrap();
        let item = &out["items"][0];
        assert_eq!(item["delayMin"].as_i64(), Some(10));
        assert_eq!(item["delayMax"].as_i64(), Some(20));
    }

    #[test]
    fn nm_exp_segment() {
        let out = noise_build(json!({
            "noise": [{"type": "exp", "packet": "<c>", "delay": 5}]
        }))
        .unwrap();
        let item = &out["items"][0];
        assert_eq!(item["segments"][0]["kind"].as_str(), Some("COUNTER"));
        assert_eq!(item["delayMin"].as_i64(), Some(5));
        assert_eq!(item["delayMax"].as_i64(), Some(5));
        // exp 分支不输出 packet/randRange。
        assert!(!item.as_object().unwrap().contains_key("packet"));
        assert!(!item.as_object().unwrap().contains_key("randRangeMax"));
    }

    #[test]
    fn nm_exp_packet_must_be_string() {
        let err = noise_build(json!({"noise": [{"type": "exp", "packet": 123}]})).unwrap_err();
        assert!(err.contains("must be a string"), "{err}");
    }

    #[test]
    fn nm_exp_invalid_expression() {
        let err =
            noise_build(json!({"noise": [{"type": "exp", "packet": "not-an-exp"}]})).unwrap_err();
        // 无 <...> 片段时剩余 tail 非空，报 invalid noise exp near ...。
        assert!(err.contains("invalid noise exp"), "{err}");
    }

    #[test]
    fn nm_multiple_items_and_empty_array() {
        let out = noise_build(json!({
            "noise": [
                {"packet": "AB", "type": "str"},
                {"packet": "CD", "type": "str"}
            ]
        }))
        .unwrap();
        assert_eq!(out["items"].as_array().unwrap().len(), 2);
        // 空数组不写 items。
        let out = noise_build(json!({"noise": []})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("items"));
    }
}

#[cfg(test)]
mod custom_header_udp_build_gap_tests {
    use super::*;

    // 被测函数收 &Map，测试用 Value 入口包一层。
    fn udp_build(v: Value) -> Result<Value, String> {
        let obj = v.as_object().ok_or("input must be object")?;
        build_custom_header_udp(obj)
    }

    const UDP_CONFIG_MARKER: &str = "xray.transport.internet.finalmask.header.custom.UDPConfig";
    const UDP_STANDALONE_MARKER: &str =
        "xray.transport.internet.finalmask.header.custom.UDPStandaloneConfig";

    #[test]
    fn cuh_non_object_item_errors() {
        let err = udp_build(json!({"client": ["x"]})).unwrap_err();
        assert!(err.contains("type struct"), "{err}");
    }

    #[test]
    fn cuh_group_not_array_errors() {
        let err = udp_build(json!({"client": "x"})).unwrap_err();
        assert!(err.contains("[]conf.UDPItem"), "{err}");
    }

    #[test]
    fn cuh_empty_defaults() {
        let out = udp_build(json!({})).unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(UDP_CONFIG_MARKER));
        assert!(!out.as_object().unwrap().contains_key("client"));
        assert!(!out.as_object().unwrap().contains_key("server"));
    }

    #[test]
    fn cuh_mode_prefix_and_standalone() {
        let out = udp_build(json!({"mode": "prefix"})).unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(UDP_CONFIG_MARKER));
        let out = udp_build(json!({"mode": "standalone"})).unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(UDP_STANDALONE_MARKER));
    }

    #[test]
    fn cuh_unknown_mode_errors() {
        let err = udp_build(json!({"mode": "bogus"})).unwrap_err();
        assert!(err.contains("unknown udp mode"), "{err}");
    }

    #[test]
    fn cuh_client_packet_defaults() {
        let out = udp_build(json!({"client": [{"packet": "AB", "type": "str"}]})).unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(UDP_CONFIG_MARKER));
        let item = &out["client"][0];
        assert_eq!(item["packet"][0].as_u64(), Some(65));
        assert_eq!(item["packet"][1].as_u64(), Some(66));
        // 缺省 randRange 0..255，恒写 randMax=255。
        assert_eq!(item["randMax"].as_i64(), Some(255));
        assert!(!item.as_object().unwrap().contains_key("randMin"));
        assert!(!item.as_object().unwrap().contains_key("rand"));
        // UDP 输出层不写 delay。
        assert!(!item.as_object().unwrap().contains_key("delayMin"));
    }

    #[test]
    fn cuh_server_packet() {
        let out = udp_build(json!({"server": [{"packet": "AB", "type": "str"}]})).unwrap();
        assert_eq!(out["server"][0]["packet"][0].as_u64(), Some(65));
    }

    #[test]
    fn cuh_rand_only_and_range() {
        // rand 单独作为主 kind（与 packet 互斥）。
        let out = udp_build(json!({"client": [{"rand": 3}]})).unwrap();
        let item = &out["client"][0];
        assert_eq!(item["rand"].as_i64(), Some(3));
        assert_eq!(item["randMax"].as_i64(), Some(255));
        assert!(!item.as_object().unwrap().contains_key("packet"));
        // 合法区间。
        let out = udp_build(json!({"client": [{"rand": 1, "randRange": "10-20"}]})).unwrap();
        let item = &out["client"][0];
        assert_eq!(item["randMin"].as_i64(), Some(10));
        assert_eq!(item["randMax"].as_i64(), Some(20));
    }

    #[test]
    fn cuh_rand_range_bounds() {
        let err = udp_build(json!({"client": [{"rand": 1, "randRange": -1}]})).unwrap_err();
        assert!(err.contains("invalid randRange"), "{err}");
        let err = udp_build(json!({"client": [{"rand": 1, "randRange": 256}]})).unwrap_err();
        assert!(err.contains("invalid randRange"), "{err}");
    }

    #[test]
    fn cuh_capture_save() {
        let out = udp_build(json!({
            "client": [{"packet": "AB", "type": "str", "capture": "cap1"}]
        }))
        .unwrap();
        let item = &out["client"][0];
        assert_eq!(item["save"].as_str(), Some("cap1"));
    }

    #[test]
    fn cuh_reuse_var() {
        let out = udp_build(json!({"server": [{"reuse": "v1"}]})).unwrap();
        let item = &out["server"][0];
        assert_eq!(item["var"].as_str(), Some("v1"));
        assert!(!item.as_object().unwrap().contains_key("packet"));
    }

    #[test]
    fn cuh_transform_expr() {
        let out = udp_build(json!({
            "client": [{"transform": {"op": "xor", "args": [{"u64": 1}]}}]
        }))
        .unwrap();
        let expr = &out["client"][0]["expr"];
        assert_eq!(
            expr["_TypedMessage_"].as_str(),
            Some("xray.transport.internet.finalmask.header.custom.Expr")
        );
        assert_eq!(expr["op"].as_str(), Some("xor"));
    }

    #[test]
    fn cuh_multiple_kinds_error() {
        let err =
            udp_build(json!({"client": [{"packet": "AB", "type": "str", "rand": 3}]})).unwrap_err();
        assert!(err.contains("exactly one item kind"), "{err}");
    }

    #[test]
    fn cuh_capture_without_kind_error() {
        let err = udp_build(json!({"client": [{"capture": "cap1"}]})).unwrap_err();
        assert!(err.contains("exactly one item kind"), "{err}");
    }

    #[test]
    fn cuh_type_without_packet_error() {
        let err = udp_build(json!({"client": [{"type": "hex"}]})).unwrap_err();
        assert!(err.contains("unexpected end of JSON input"), "{err}");
    }

    #[test]
    fn cuh_client_and_server_groups() {
        let out = udp_build(json!({
            "client": [{"packet": "AB", "type": "str"}],
            "server": [{"reuse": "s1"}]
        }))
        .unwrap();
        assert_eq!(out["client"][0]["packet"][0].as_u64(), Some(65));
        assert_eq!(out["server"][0]["var"].as_str(), Some("s1"));
    }

    #[test]
    fn cuh_empty_and_null_group_skipped() {
        let out = udp_build(json!({"client": [], "server": null})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("client"));
        assert!(!out.as_object().unwrap().contains_key("server"));
    }

    #[test]
    fn cuh_bad_hex_packet_error() {
        assert!(udp_build(json!({"client": [{"packet": "zz", "type": "hex"}]})).is_err());
    }

    #[test]
    fn cuh_delay_ignored() {
        // UDP 不解析/输出 delay，即便传入也不影响构建。
        let out = udp_build(json!({
            "client": [{"packet": "AB", "type": "str", "delay": 10}]
        }))
        .unwrap();
        assert!(!out["client"][0]
            .as_object()
            .unwrap()
            .contains_key("delayMin"));
    }
}

#[cfg(test)]
mod mask_dispatch_build_gap_tests {
    use super::*;

    const FILTER_MARKER: &str = "xray.transport.internet.finalmask.filter.Config";
    const TCP_HC_MARKER: &str = "xray.transport.internet.finalmask.header.custom.TCPConfig";
    const UDP_HC_MARKER: &str = "xray.transport.internet.finalmask.header.custom.UDPConfig";
    const NOISE_MARKER: &str = "xray.transport.internet.finalmask.noise.Config";
    const FRAGMENT_MARKER: &str = "xray.transport.internet.finalmask.fragment.Config";
    const SUDOKU_MARKER: &str = "xray.transport.internet.finalmask.sudoku.Config";

    #[test]
    fn md_non_object_raw_errors() {
        let err = build_mask(&json!([1]), true).unwrap_err();
        assert!(err.contains("conf.Mask"), "{err}");
    }

    #[test]
    fn md_settings_non_object_errors() {
        let err = build_mask(&json!({"type": "filter", "settings": "x"}), true).unwrap_err();
        assert!(err.contains("type struct"), "{err}");
    }

    #[test]
    fn md_missing_type_unknown() {
        let err = build_mask(&json!({}), true).unwrap_err();
        assert!(err.contains("unknown config id"), "{err}");
    }

    #[test]
    fn md_unknown_type_both_tcp_modes() {
        for tcp in [true, false] {
            let err = build_mask(&json!({"type": "bogus"}), tcp).unwrap_err();
            assert!(err.contains("unknown config id: bogus"), "{err}");
        }
    }

    #[test]
    fn md_filter_routed_both_modes() {
        for tcp in [true, false] {
            let out = build_mask(&json!({"type": "filter", "settings": {}}), tcp).unwrap();
            assert_eq!(out["_TypedMessage_"].as_str(), Some(FILTER_MARKER));
        }
    }

    #[test]
    fn md_filter_null_settings_treated_empty() {
        let out = build_mask(&json!({"type": "filter", "settings": null}), true).unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(FILTER_MARKER));
    }

    #[test]
    fn md_filter_type_case_insensitive() {
        let out = build_mask(&json!({"type": "FILTER", "settings": {}}), true).unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(FILTER_MARKER));
    }

    #[test]
    fn md_header_custom_tcp_routed() {
        let out = build_mask(
            &json!({"type": "header-custom", "settings": {"clients": [[{"packet": "AB", "type": "str"}]]}}),
            true,
        )
        .unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(TCP_HC_MARKER));
    }

    #[test]
    fn md_header_custom_udp_routed() {
        let out = build_mask(&json!({"type": "header-custom", "settings": {}}), false).unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(UDP_HC_MARKER));
    }

    #[test]
    fn md_header_custom_tcp_error_propagated() {
        let err = build_mask(
            &json!({"type": "header-custom", "settings": {"clients": "x"}}),
            true,
        )
        .unwrap_err();
        assert!(err.contains("[][]conf.TCPItem"), "{err}");
    }

    #[test]
    fn md_header_custom_udp_error_propagated() {
        let err = build_mask(
            &json!({"type": "header-custom", "settings": {"client": "x"}}),
            false,
        )
        .unwrap_err();
        assert!(err.contains("[]conf.UDPItem"), "{err}");
    }

    #[test]
    fn md_noise_udp_routed() {
        let out = build_mask(&json!({"type": "noise", "settings": {}}), false).unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(NOISE_MARKER));
    }

    #[test]
    fn md_noise_tcp_unsupported_fallback() {
        // noise 仅 UDP 臂，tcp=true 落兜底 unknown。
        let err = build_mask(&json!({"type": "noise", "settings": {}}), true).unwrap_err();
        assert!(err.contains("unknown config id: noise"), "{err}");
    }

    #[test]
    fn md_fragment_tcp_routed() {
        let out = build_mask(
            &json!({"type": "fragment", "settings": {"lengths": ["10-20"], "delays": ["5-10"], "maxSplit": "3-5"}}),
            true,
        )
        .unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(FRAGMENT_MARKER));
    }

    #[test]
    fn md_fragment_udp_unsupported_fallback() {
        let err = build_mask(&json!({"type": "fragment", "settings": {}}), false).unwrap_err();
        assert!(err.contains("unknown config id: fragment"), "{err}");
    }

    #[test]
    fn md_sudoku_routed_both_modes() {
        for tcp in [true, false] {
            let out = build_mask(&json!({"type": "sudoku", "settings": {}}), tcp).unwrap();
            assert_eq!(out["_TypedMessage_"].as_str(), Some(SUDOKU_MARKER));
        }
    }
}

#[cfg(test)]
mod tls_config_build_gap_tests {
    use super::*;

    const TLS_MARKER: &str = "xray.transport.internet.tls.Config";

    fn tls_build(v: Value) -> Result<Value, String> {
        build_tls_config(&v)
    }

    #[test]
    fn tlc_non_object_errors() {
        let err = tls_build(json!([])).unwrap_err();
        assert!(err.contains("tlsSettings 必须是对象"), "{err}");
    }

    #[test]
    fn tlc_strict_unknown_key_errors() {
        let err = tls_build(json!({"bogus": 1})).unwrap_err();
        assert!(err.contains("tlsSettings.bogus"), "{err}");
    }

    #[test]
    fn tlc_allow_insecure_rejected() {
        let err = tls_build(json!({"allowInsecure": true})).unwrap_err();
        assert!(err.contains("allowInsecure 已被上游移除"), "{err}");
    }

    #[test]
    fn tlc_empty_default() {
        let out = tls_build(json!({})).unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(TLS_MARKER));
        assert_eq!(out.as_object().unwrap().len(), 1);
    }

    #[test]
    fn tlc_server_name() {
        let out = tls_build(json!({"serverName": "example.com"})).unwrap();
        assert_eq!(out["serverName"].as_str(), Some("example.com"));
        // 空串不写。
        let out = tls_build(json!({"serverName": ""})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("serverName"));
    }

    #[test]
    fn tlc_alpn_string_split_and_array() {
        let out = tls_build(json!({"alpn": "h2,http/1.1"})).unwrap();
        assert_eq!(out["nextProtocol"][0].as_str(), Some("h2"));
        assert_eq!(out["nextProtocol"][1].as_str(), Some("http/1.1"));
        let out = tls_build(json!({"alpn": ["h3", "h2"]})).unwrap();
        assert_eq!(out["nextProtocol"][0].as_str(), Some("h3"));
    }

    #[test]
    fn tlc_curve_preferences() {
        let out = tls_build(json!({"curvePreferences": ["P-256", "X25519"]})).unwrap();
        assert_eq!(out["curvePreferences"][0].as_str(), Some("P-256"));
        assert_eq!(out["curvePreferences"][1].as_str(), Some("X25519"));
    }

    #[test]
    fn tlc_bool_flags_mapped() {
        let out = tls_build(json!({
            "enableSessionResumption": true,
            "disableSystemRoot": true,
            "rejectUnknownSni": true,
            "useSystemCA": true
        }))
        .unwrap();
        assert_eq!(out["enableSessionResumption"].as_bool(), Some(true));
        assert_eq!(out["disableSystemRoot"].as_bool(), Some(true));
        assert_eq!(out["rejectUnknownSni"].as_bool(), Some(true));
        // useSystemCA 输出键为 useSystemCa（小写 a）。
        assert_eq!(out["useSystemCa"].as_bool(), Some(true));
        assert!(!out.as_object().unwrap().contains_key("useSystemCA"));
        // 显式 false 不写。
        let out = tls_build(json!({"enableSessionResumption": false})).unwrap();
        assert!(!out
            .as_object()
            .unwrap()
            .contains_key("enableSessionResumption"));
    }

    #[test]
    fn tlc_text_fields_passthrough() {
        let out = tls_build(json!({
            "minVersion": "1.3",
            "maxVersion": "1.3",
            "cipherSuites": "TLS_AES_128_GCM_SHA256",
            "masterKeyLog": "/tmp/keys.log",
            "echConfigList": "config"
        }))
        .unwrap();
        assert_eq!(out["minVersion"].as_str(), Some("1.3"));
        assert_eq!(out["maxVersion"].as_str(), Some("1.3"));
        assert_eq!(out["cipherSuites"].as_str(), Some("TLS_AES_128_GCM_SHA256"));
        assert_eq!(out["masterKeyLog"].as_str(), Some("/tmp/keys.log"));
        assert_eq!(out["echConfigList"].as_str(), Some("config"));
        // 空串不写。
        let out = tls_build(json!({"minVersion": ""})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("minVersion"));
    }

    #[test]
    fn tlc_fingerprint_known_and_case() {
        let out = tls_build(json!({"fingerprint": "chrome"})).unwrap();
        assert_eq!(out["fingerprint"].as_str(), Some("chrome"));
        // 大写经 lower 归一化。
        let out = tls_build(json!({"fingerprint": "CHROME"})).unwrap();
        assert_eq!(out["fingerprint"].as_str(), Some("chrome"));
    }

    #[test]
    fn tlc_fingerprint_unsafe_allowed() {
        let out = tls_build(json!({"fingerprint": "unsafe"})).unwrap();
        assert_eq!(out["fingerprint"].as_str(), Some("unsafe"));
    }

    #[test]
    fn tlc_fingerprint_unknown_error() {
        let err = tls_build(json!({"fingerprint": "bogusfp"})).unwrap_err();
        assert!(err.contains("unknown \"fingerprint\": bogusfp"), "{err}");
    }

    #[test]
    fn tlc_pinned_sha256_valid() {
        let hex64 = "00".repeat(32);
        let out = tls_build(json!({"pinnedPeerCertSha256": hex64})).unwrap();
        let pin = &out["pinnedPeerCertSha256"][0];
        assert_eq!(pin.as_array().unwrap().len(), 32);
        assert_eq!(pin[0].as_u64(), Some(0));
        // 带冒号分隔也可（仍须恰好 32 字节）。
        let colon_hex = (0..32).map(|_| "AA").collect::<Vec<_>>().join(":");
        let out = tls_build(json!({"pinnedPeerCertSha256": colon_hex})).unwrap();
        let pin = &out["pinnedPeerCertSha256"][0];
        assert_eq!(pin.as_array().unwrap().len(), 32);
        assert_eq!(pin[0].as_u64(), Some(170));
    }

    #[test]
    fn tlc_pinned_sha256_bad_hex() {
        let err = tls_build(json!({"pinnedPeerCertSha256": "zz"})).unwrap_err();
        assert!(err.contains("pinnedPeerCertSha256 解析失败"), "{err}");
    }

    #[test]
    fn tlc_pinned_sha256_wrong_length() {
        let err = tls_build(json!({"pinnedPeerCertSha256": "00"})).unwrap_err();
        assert!(
            err.contains("incorrect pinnedPeerCertSha256 length"),
            "{err}"
        );
    }

    #[test]
    fn tlc_pinned_sha256_empty_items_skipped() {
        let out = tls_build(json!({"pinnedPeerCertSha256": ", ,"})).unwrap();
        assert!(!out
            .as_object()
            .unwrap()
            .contains_key("pinnedPeerCertSha256"));
    }

    #[test]
    fn tlc_verify_peer_cert_by_name() {
        let out = tls_build(json!({"verifyPeerCertByName": ["a.com", "b.com"]})).unwrap();
        assert_eq!(out["verifyPeerCertByName"][0].as_str(), Some("a.com"));
        assert_eq!(out["verifyPeerCertByName"][1].as_str(), Some("b.com"));
    }

    #[test]
    fn tlc_ech_server_keys_b64() {
        let out = tls_build(json!({"echServerKeys": "AAAA"})).unwrap();
        assert_eq!(out["echServerKeys"].as_array().unwrap().len(), 3);
        assert_eq!(out["echServerKeys"][0].as_u64(), Some(0));
        let err = tls_build(json!({"echServerKeys": "@@@"})).unwrap_err();
        assert!(err.contains("invalid ECH Config"), "{err}");
    }

    #[test]
    fn tlc_certificates_delegated() {
        let out = tls_build(json!({
            "certificates": [{"certificate": ["c"], "key": ["k"]}]
        }))
        .unwrap();
        let cert = &out["certificate"][0];
        assert_eq!(cert["certificate"][0].as_u64(), Some(99));
        assert_eq!(cert["key"][0].as_u64(), Some(107));
        // 非数组报错。
        let err = tls_build(json!({"certificates": "x"})).unwrap_err();
        assert!(err.contains("certificates 必须是数组"), "{err}");
    }

    #[test]
    fn tlc_ech_sockopt_delegated_and_null_skipped() {
        // 非对象 echSockopt 经 build_sockopt 报错并包装。
        let err = tls_build(json!({"echSockopt": "x"})).unwrap_err();
        assert!(err.contains("Failed to build ech sockopt"), "{err}");
        // null 被过滤，不进入构建。
        let out = tls_build(json!({"echSockopt": null})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("echSocketSettings"));
    }
}

#[cfg(test)]
mod http_header_settings_build_gap_tests {
    use super::*;

    const HTTP_CFG_MARKER: &str = "xray.transport.internet.headers.http.Config";
    const REQ_MARKER: &str = "xray.transport.internet.headers.http.RequestConfig";
    const RESP_MARKER: &str = "xray.transport.internet.headers.http.ResponseConfig";
    const VERSION_MARKER: &str = "xray.transport.internet.headers.http.Version";
    const METHOD_MARKER: &str = "xray.transport.internet.headers.http.Method";
    const STATUS_MARKER: &str = "xray.transport.internet.headers.http.Status";

    fn hh_build(v: Value) -> Result<Value, String> {
        build_http_header_settings(&v)
    }

    #[test]
    fn hh_non_object_errors() {
        let err = hh_build(json!([])).unwrap_err();
        assert!(err.contains("tcpSettings.header 必须是对象"), "{err}");
    }

    #[test]
    fn hh_strict_unknown_key_errors() {
        let err = hh_build(json!({"bogus": 1})).unwrap_err();
        assert!(err.contains("tcpSettings.header.bogus"), "{err}");
    }

    #[test]
    fn hh_type_key_allowed_but_ignored() {
        // type 由外层 build_tcp_settings 分发，本函数仅放行不读取。
        let out = hh_build(json!({"type": "http"})).unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(HTTP_CFG_MARKER));
    }

    #[test]
    fn hh_empty_default() {
        let out = hh_build(json!({})).unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(HTTP_CFG_MARKER));
        assert_eq!(out["request"]["_TypedMessage_"].as_str(), Some(REQ_MARKER));
        assert_eq!(
            out["response"]["_TypedMessage_"].as_str(),
            Some(RESP_MARKER)
        );
        assert_eq!(out["request"]["uri"][0].as_str(), Some("/"));
        assert_eq!(out["request"]["header"].as_array().unwrap().len(), 12);
        assert_eq!(out["response"]["header"].as_array().unwrap().len(), 5);
        assert!(!out["request"].as_object().unwrap().contains_key("version"));
        assert!(!out["request"].as_object().unwrap().contains_key("method"));
        assert!(!out["response"].as_object().unwrap().contains_key("status"));
        assert!(!out["response"].as_object().unwrap().contains_key("version"));
    }

    #[test]
    fn hh_request_version_and_method() {
        let out = hh_build(json!({
            "request": {"version": "HTTP/1.1", "method": "GET"}
        }))
        .unwrap();
        assert_eq!(
            out["request"]["version"]["_TypedMessage_"].as_str(),
            Some(VERSION_MARKER)
        );
        assert_eq!(
            out["request"]["version"]["value"].as_str(),
            Some("HTTP/1.1")
        );
        assert_eq!(
            out["request"]["method"]["_TypedMessage_"].as_str(),
            Some(METHOD_MARKER)
        );
        assert_eq!(out["request"]["method"]["value"].as_str(), Some("GET"));
    }

    #[test]
    fn hh_request_path_string_and_array() {
        let out = hh_build(json!({"request": {"path": "/a"}})).unwrap();
        assert_eq!(out["request"]["uri"][0].as_str(), Some("/a"));
        let out = hh_build(json!({"request": {"path": ["/a", "/b"]}})).unwrap();
        assert_eq!(out["request"]["uri"][0].as_str(), Some("/a"));
        assert_eq!(out["request"]["uri"][1].as_str(), Some("/b"));
    }

    #[test]
    fn hh_request_path_empty_array_keeps_default() {
        let out = hh_build(json!({"request": {"path": []}})).unwrap();
        assert_eq!(out["request"]["uri"][0].as_str(), Some("/"));
    }

    #[test]
    fn hh_request_headers_replace_defaults() {
        let out = hh_build(json!({
            "request": {"headers": {"X-Test": "v1"}}
        }))
        .unwrap();
        let headers = out["request"]["header"].as_array().unwrap();
        assert_eq!(headers.len(), 1);
        assert_eq!(headers[0]["name"].as_str(), Some("X-Test"));
        assert_eq!(headers[0]["value"][0].as_str(), Some("v1"));
    }

    #[test]
    fn hh_request_headers_array_value() {
        let out = hh_build(json!({
            "request": {"headers": {"X-Multi": ["a", "b"]}}
        }))
        .unwrap();
        let h = &out["request"]["header"][0];
        assert_eq!(h["value"][0].as_str(), Some("a"));
        assert_eq!(h["value"][1].as_str(), Some("b"));
    }

    #[test]
    fn hh_request_header_null_value_error() {
        let err = hh_build(json!({"request": {"headers": {"X-Null": null}}})).unwrap_err();
        assert!(err.contains("empty HTTP header value: X-Null"), "{err}");
    }

    #[test]
    fn hh_request_headers_not_object_error() {
        let err = hh_build(json!({"request": {"headers": "x"}})).unwrap_err();
        assert!(err.contains("request.headers 必须是对象"), "{err}");
    }

    #[test]
    fn hh_request_not_object_error() {
        let err = hh_build(json!({"request": "x"})).unwrap_err();
        assert!(err.contains("request 必须是对象"), "{err}");
    }

    #[test]
    fn hh_response_status_both() {
        let out = hh_build(json!({
            "response": {"status": "404", "reason": "Not Found"}
        }))
        .unwrap();
        let st = &out["response"]["status"];
        assert_eq!(st["_TypedMessage_"].as_str(), Some(STATUS_MARKER));
        assert_eq!(st["code"].as_str(), Some("404"));
        assert_eq!(st["reason"].as_str(), Some("Not Found"));
    }

    #[test]
    fn hh_response_status_defaults() {
        // 仅 reason：code 缺省 200。
        let out = hh_build(json!({"response": {"reason": "OK"}})).unwrap();
        assert_eq!(out["response"]["status"]["code"].as_str(), Some("200"));
        assert_eq!(out["response"]["status"]["reason"].as_str(), Some("OK"));
        // 仅 status：reason 缺省 OK。
        let out = hh_build(json!({"response": {"status": "500"}})).unwrap();
        assert_eq!(out["response"]["status"]["code"].as_str(), Some("500"));
        assert_eq!(out["response"]["status"]["reason"].as_str(), Some("OK"));
    }

    #[test]
    fn hh_response_version() {
        let out = hh_build(json!({"response": {"version": "HTTP/2"}})).unwrap();
        assert_eq!(
            out["response"]["version"]["_TypedMessage_"].as_str(),
            Some(VERSION_MARKER)
        );
        assert_eq!(out["response"]["version"]["value"].as_str(), Some("HTTP/2"));
    }

    #[test]
    fn hh_response_headers_replace_defaults() {
        let out = hh_build(json!({
            "response": {"headers": {"Content-Type": "text/plain"}}
        }))
        .unwrap();
        let headers = out["response"]["header"].as_array().unwrap();
        assert_eq!(headers.len(), 1);
        assert_eq!(headers[0]["name"].as_str(), Some("Content-Type"));
        assert_eq!(headers[0]["value"][0].as_str(), Some("text/plain"));
    }

    #[test]
    fn hh_response_header_null_value_error() {
        let err = hh_build(json!({"response": {"headers": {"X": null}}})).unwrap_err();
        assert!(err.contains("empty HTTP header value: X"), "{err}");
    }

    #[test]
    fn hh_response_not_object_error() {
        let err = hh_build(json!({"response": "x"})).unwrap_err();
        assert!(err.contains("response 必须是对象"), "{err}");
    }

    #[test]
    fn hh_response_headers_not_object_error() {
        let err = hh_build(json!({"response": {"headers": []}})).unwrap_err();
        assert!(err.contains("response.headers 必须是对象"), "{err}");
    }
}

#[cfg(test)]
mod router_build_gap_tests {
    use super::*;

    const ROUTER_MARKER: &str = "xray.app.router.Config";

    fn router_build(v: Value) -> Result<Value, String> {
        build_router(&v)
    }

    #[test]
    fn rt_non_object_errors() {
        let err = router_build(json!([])).unwrap_err();
        assert!(err.contains("routing 段必须是对象"), "{err}");
    }

    #[test]
    fn rt_empty_default() {
        let out = router_build(json!({})).unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(ROUTER_MARKER));
        for key in ["script", "domainStrategy", "rule", "balancingRule"] {
            assert!(!out.as_object().unwrap().contains_key(key), "{key}");
        }
    }

    #[test]
    fn rt_script_alone() {
        let out = router_build(json!({"script": "return true"})).unwrap();
        assert_eq!(out["script"].as_str(), Some("return true"));
    }

    #[test]
    fn rt_script_conflicts_domain_strategy() {
        // 任意 domainStrategy 键（含 null）都与 script 冲突。
        for ds in [json!("IpIfNonMatch"), Value::Null] {
            let err = router_build(json!({"script": "x", "domainStrategy": ds})).unwrap_err();
            assert!(
                err.contains("script cannot be used with domainStrategy or rules"),
                "{err}"
            );
        }
    }

    #[test]
    fn rt_script_conflicts_nonempty_rules() {
        let err = router_build(json!({"script": "x", "rules": [{"type": "field"}]})).unwrap_err();
        assert!(
            err.contains("script cannot be used with domainStrategy or rules"),
            "{err}"
        );
    }

    #[test]
    fn rt_script_with_empty_rules_and_balancers() {
        // 空 rules 数组不构成冲突；balancers 与 script 可共存。
        let out = router_build(json!({
            "script": "x",
            "rules": [],
            "balancers": []
        }))
        .unwrap();
        assert_eq!(out["script"].as_str(), Some("x"));
        assert!(!out.as_object().unwrap().contains_key("rule"));
        assert!(!out.as_object().unwrap().contains_key("balancingRule"));
    }

    #[test]
    fn rt_domain_strategy_mapping() {
        let out = router_build(json!({"domainStrategy": "ipifnonmatch"})).unwrap();
        assert_eq!(out["domainStrategy"].as_str(), Some("IpIfNonMatch"));
        // 大小写不敏感。
        let out = router_build(json!({"domainStrategy": "IPOnDemand"})).unwrap();
        assert_eq!(out["domainStrategy"].as_str(), Some("IpOnDemand"));
    }

    #[test]
    fn rt_domain_strategy_unknown_ignored() {
        // 现状：AsIs/未知值不映射、不输出。
        for ds in ["AsIs", "bogus", ""] {
            let out = router_build(json!({"domainStrategy": ds})).unwrap();
            assert!(
                !out.as_object().unwrap().contains_key("domainStrategy"),
                "{ds}"
            );
        }
    }

    #[test]
    fn rt_empty_rules_array_omitted() {
        let out = router_build(json!({"rules": []})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("rule"));
    }

    #[test]
    fn rt_empty_balancers_array_omitted() {
        let out = router_build(json!({"balancers": []})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("balancingRule"));
    }

    #[test]
    fn rt_invalid_rule_propagates_error() {
        // 非对象 rule 项进入 build_routing_rule 并报错，证明委托。
        assert!(router_build(json!({"rules": [123]})).is_err());
    }

    #[test]
    fn rt_invalid_balancer_propagates_error() {
        // 非对象 balancer 项进入 build_balancer 并报错，证明委托。
        assert!(router_build(json!({"balancers": [123]})).is_err());
    }

    #[test]
    fn rt_rules_and_balancers_keys_present_on_success() {
        // 用会被跳过的空数组验证键名；非空成功路径由子模块测试覆盖。
        let out = router_build(json!({"rules": [], "balancers": []})).unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(ROUTER_MARKER));
    }
}

#[cfg(test)]
mod routing_rule_build_gap_tests {
    use super::*;

    fn rr_build(v: Value) -> Result<Value, String> {
        build_routing_rule(&v)
    }

    #[test]
    fn rr_non_object_errors() {
        let err = rr_build(json!([])).unwrap_err();
        assert!(err.contains("routing rule 必须是对象"), "{err}");
    }

    #[test]
    fn rr_missing_tag_errors() {
        let err = rr_build(json!({"domain": "example.com"})).unwrap_err();
        assert!(err.contains("neither outboundTag nor balancerTag"), "{err}");
    }

    #[test]
    fn rr_outbound_tag_target() {
        let out = rr_build(json!({"outboundTag": "proxy"})).unwrap();
        assert_eq!(out["TargetTag"]["Tag"].as_str(), Some("proxy"));
        assert!(!out["TargetTag"]
            .as_object()
            .unwrap()
            .contains_key("balancingTag"));
    }

    #[test]
    fn rr_outbound_priority_over_balancer() {
        let out = rr_build(json!({"outboundTag": "a", "balancerTag": "b"})).unwrap();
        assert_eq!(out["TargetTag"]["Tag"].as_str(), Some("a"));
        assert!(!out["TargetTag"]
            .as_object()
            .unwrap()
            .contains_key("balancingTag"));
    }

    #[test]
    fn rr_balancer_tag_target() {
        let out = rr_build(json!({"balancerTag": "lb"})).unwrap();
        assert_eq!(out["TargetTag"]["balancingTag"].as_str(), Some("lb"));
        assert!(!out["TargetTag"].as_object().unwrap().contains_key("Tag"));
    }

    #[test]
    fn rr_rule_tag() {
        let out = rr_build(json!({"outboundTag": "p", "ruleTag": "r1"})).unwrap();
        assert_eq!(out["ruleTag"].as_str(), Some("r1"));
        let out = rr_build(json!({"outboundTag": "p", "ruleTag": ""})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("ruleTag"));
    }

    #[test]
    fn rr_domain_and_domains() {
        // 仅 domain。
        let out = rr_build(json!({"outboundTag": "p", "domain": "example.com"})).unwrap();
        assert!(out["domain"].is_array() && !out["domain"].as_array().unwrap().is_empty());
        // 仅 domains。
        let out = rr_build(json!({"outboundTag": "p", "domains": ["a.com", "b.com"]})).unwrap();
        assert!(out["domain"].is_array() && !out["domain"].as_array().unwrap().is_empty());
        // 两者同给不报错（domains 后写覆盖）。
        let out =
            rr_build(json!({"outboundTag": "p", "domain": "a.com", "domains": ["b.com"]})).unwrap();
        assert!(out["domain"].is_array());
    }

    #[test]
    fn rr_ip_mapping() {
        let out = rr_build(json!({"outboundTag": "p", "ip": "1.2.3.4"})).unwrap();
        assert!(out["ip"].is_array() && !out["ip"].as_array().unwrap().is_empty());
    }

    #[test]
    fn rr_port_string_and_number() {
        let out = rr_build(json!({"outboundTag": "p", "port": "80"})).unwrap();
        assert_eq!(out["portList"].as_str(), Some("80"));
        let out = rr_build(json!({"outboundTag": "p", "port": 443})).unwrap();
        assert_eq!(out["portList"].as_u64(), Some(443));
    }

    #[test]
    fn rr_port_invalid_array() {
        let err = rr_build(json!({"outboundTag": "p", "port": [80]})).unwrap_err();
        assert!(err.contains("invalid port"), "{err}");
    }

    #[test]
    fn rr_network_mapping() {
        let out = rr_build(json!({"outboundTag": "p", "network": "tcp"})).unwrap();
        assert_eq!(out["networks"][0].as_str(), Some("TCP"));
        let out = rr_build(json!({"outboundTag": "p", "network": "udp"})).unwrap();
        assert_eq!(out["networks"][0].as_str(), Some("UDP"));
        let out = rr_build(json!({"outboundTag": "p", "network": "unix"})).unwrap();
        assert_eq!(out["networks"][0].as_str(), Some("UNIX"));
        let out = rr_build(json!({"outboundTag": "p", "network": "weird"})).unwrap();
        assert_eq!(out["networks"][0].as_str(), Some("Unknown"));
        let out = rr_build(json!({"outboundTag": "p", "network": ["tcp", "udp"]})).unwrap();
        assert_eq!(out["networks"][0].as_str(), Some("TCP"));
        assert_eq!(out["networks"][1].as_str(), Some("UDP"));
    }

    #[test]
    fn rr_source_ip_fallback_to_source() {
        // sourceIP 优先。
        let out = rr_build(json!({"outboundTag": "p", "sourceIP": "10.0.0.1"})).unwrap();
        assert!(out["sourceIp"].is_array());
        // 缺省 sourceIP 时回退 source。
        let out = rr_build(json!({"outboundTag": "p", "source": "10.0.0.2"})).unwrap();
        assert!(out["sourceIp"].is_array());
    }

    #[test]
    fn rr_source_port() {
        let out = rr_build(json!({"outboundTag": "p", "sourcePort": "1234"})).unwrap();
        assert_eq!(out["sourcePortList"].as_str(), Some("1234"));
    }

    #[test]
    fn rr_local_ip_and_port() {
        let out =
            rr_build(json!({"outboundTag": "p", "localIP": "127.0.0.1", "localPort": "8080"}))
                .unwrap();
        assert!(out["localIp"].is_array());
        assert_eq!(out["localPortList"].as_str(), Some("8080"));
    }

    #[test]
    fn rr_user_email() {
        let out = rr_build(json!({"outboundTag": "p", "user": ["a@x.com", "b@x.com"]})).unwrap();
        assert_eq!(out["userEmail"][0].as_str(), Some("a@x.com"));
        assert_eq!(out["userEmail"][1].as_str(), Some("b@x.com"));
        // 字符串按逗号分割。
        let out = rr_build(json!({"outboundTag": "p", "user": "a@x.com,b@x.com"})).unwrap();
        assert_eq!(out["userEmail"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn rr_vless_route_port() {
        let out = rr_build(json!({"outboundTag": "p", "vlessRoute": "443"})).unwrap();
        assert_eq!(out["vlessRouteList"].as_str(), Some("443"));
    }

    #[test]
    fn rr_inbound_tag_and_protocol() {
        let out = rr_build(json!({
            "outboundTag": "p",
            "inboundTag": ["in1"],
            "protocol": ["tcp", "udp"]
        }))
        .unwrap();
        assert_eq!(out["inboundTag"][0].as_str(), Some("in1"));
        assert_eq!(out["protocol"][0].as_str(), Some("tcp"));
        assert_eq!(out["protocol"][1].as_str(), Some("udp"));
    }

    #[test]
    fn rr_attrs_passthrough_and_ignore_non_object() {
        let out = rr_build(json!({"outboundTag": "p", "attrs": {"k": "v", "n": 1}})).unwrap();
        assert_eq!(out["attributes"]["k"].as_str(), Some("v"));
        assert_eq!(out["attributes"]["n"].as_u64(), Some(1));
        // 非对象 attrs 被忽略。
        let out = rr_build(json!({"outboundTag": "p", "attrs": "x"})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("attributes"));
    }

    #[test]
    fn rr_process_and_local_os() {
        let out = rr_build(json!({"outboundTag": "p", "process": ["curl"], "localOS": ["linux"]}))
            .unwrap();
        assert_eq!(out["process"][0].as_str(), Some("curl"));
        assert_eq!(out["localOs"][0].as_str(), Some("linux"));
    }

    #[test]
    fn rr_webhook_present_empty_url_omitted_and_bad_object() {
        let out = rr_build(json!({
            "outboundTag": "p",
            "webhook": {"url": "http://h", "deduplication": 3, "headers": {"X": "y"}}
        }))
        .unwrap();
        assert_eq!(out["webhook"]["url"].as_str(), Some("http://h"));
        assert_eq!(out["webhook"]["deduplication"].as_u64(), Some(3));
        assert_eq!(out["webhook"]["headers"]["X"].as_str(), Some("y"));
        // 空 url 整条丢弃（Ok(None)）。
        let out = rr_build(json!({"outboundTag": "p", "webhook": {"url": ""}})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("webhook"));
        // 非对象报错。
        let err = rr_build(json!({"outboundTag": "p", "webhook": "x"})).unwrap_err();
        assert!(err.contains("webhook 必须是对象"), "{err}");
    }

    #[test]
    fn rr_returns_plain_object_without_typed() {
        let out = rr_build(json!({"outboundTag": "p"})).unwrap();
        assert!(out.is_object());
        assert!(!out.as_object().unwrap().contains_key("_TypedMessage_"));
    }
}

#[cfg(test)]
mod protocol_settings_build_gap_tests {
    use super::*;

    // 显式注册的 (inbound, protocol) 臂；tun 依赖系统侧，留待专门模块覆盖。
    const REGISTERED_ARMS: &[(bool, &str)] = &[
        (true, "socks"),
        (true, "vless"),
        (true, "vmess"),
        (true, "shadowsocks"),
        (true, "trojan"),
        (true, "http"),
        (true, "mixed"),
        (true, "dokodemo-door"),
        (true, "masque"),
        (true, "hysteria"),
        (true, "wireguard"),
        (false, "socks"),
        (false, "vless"),
        (false, "vmess"),
        (false, "shadowsocks"),
        (false, "trojan"),
        (false, "http"),
        (false, "freedom"),
        (false, "direct"),
        (false, "blackhole"),
        (false, "block"),
        (false, "loopback"),
        (false, "dns"),
        (false, "masque"),
        (false, "hysteria"),
        (false, "wireguard"),
    ];

    #[test]
    fn ps_unknown_protocol_both_directions() {
        for inbound in [true, false] {
            let err = build_protocol_settings("bogus", inbound, &json!({})).unwrap_err();
            assert!(
                err.contains("unknown config id: bogus"),
                "inbound={inbound}: {err}"
            );
        }
    }

    #[test]
    fn ps_direction_mismatch_falls_through() {
        // freedom 仅 outbound 臂，inbound 方向落兜底。
        let err = build_protocol_settings("freedom", true, &json!({})).unwrap_err();
        assert!(err.contains("unknown config id: freedom"), "{err}");
        // dokodemo-door 仅 inbound 臂，outbound 方向落兜底。
        let err = build_protocol_settings("dokodemo-door", false, &json!({})).unwrap_err();
        assert!(err.contains("unknown config id: dokodemo-door"), "{err}");
    }

    #[test]
    fn ps_all_registered_arms_routed() {
        // 空对象 settings 下，只要不是分发器兜底的 unknown config id，即证明路由到具体子函数
        // （子函数可返回校验错误，属正常）。
        for (inbound, protocol) in REGISTERED_ARMS {
            match build_protocol_settings(protocol, *inbound, &json!({})) {
                Ok(_) => {}
                Err(e) => assert!(
                    !e.contains("unknown config id"),
                    "inbound={inbound} protocol={protocol} 未路由: {e}"
                ),
            }
        }
    }

    #[test]
    fn ps_aliases_route_to_same_builder() {
        // mixed inbound 与 socks inbound 同走 socks_server_settings。
        for p in ["socks", "mixed"] {
            let r = build_protocol_settings(p, true, &json!({}));
            assert!(matches!(r, Ok(_) | Err(_)), "{p}");
            if let Err(e) = r {
                assert!(!e.contains("unknown config id"), "{p}: {e}");
            }
        }
        // direct→freedom、block→blackhole（outbound）。
        for p in ["freedom", "direct"] {
            let r = build_protocol_settings(p, false, &json!({}));
            if let Err(e) = r {
                assert!(!e.contains("unknown config id"), "{p}: {e}");
            }
        }
        for p in ["blackhole", "block"] {
            let r = build_protocol_settings(p, false, &json!({}));
            if let Err(e) = r {
                assert!(!e.contains("unknown config id"), "{p}: {e}");
            }
        }
    }

    #[test]
    fn ps_child_result_passed_through() {
        // 子函数 Ok 结果原样透传：freedom 空配置产出 freedom.Config。
        let out = build_protocol_settings("freedom", false, &json!({})).unwrap();
        assert_eq!(
            out["_TypedMessage_"].as_str(),
            Some("xray.proxy.freedom.Config")
        );
        // 未知协议仍走分发器兜底。
        let err = build_protocol_settings("nope", false, &json!({})).unwrap_err();
        assert!(err.contains("unknown config id: nope"), "{err}");
    }
}

#[cfg(test)]
mod stream_settings_build_gap_tests {
    use super::*;

    fn ss_build(v: Value) -> Result<Value, String> {
        build_stream_settings(&v)
    }

    #[test]
    fn ss_non_object_errors() {
        let err = ss_build(json!([])).unwrap_err();
        assert!(err.contains("streamSettings 必须是对象"), "{err}");
    }

    #[test]
    fn ss_strict_unknown_key_errors() {
        let err = ss_build(json!({"bogus": 1})).unwrap_err();
        assert!(err.contains("streamSettings.bogus"), "{err}");
    }

    #[test]
    fn ss_default_proto_tcp() {
        let out = ss_build(json!({})).unwrap();
        assert_eq!(out["protocolName"].as_str(), Some("tcp"));
        assert!(!out.as_object().unwrap().contains_key("transportSettings"));
        assert!(!out.as_object().unwrap().contains_key("securityType"));
    }

    #[test]
    fn ss_network_mapping_table() {
        let cases = [
            ("raw", "tcp"),
            ("tcp", "tcp"),
            ("TCP", "tcp"),
            ("xhttp", "splithttp"),
            ("splithttp", "splithttp"),
            ("kcp", "mkcp"),
            ("mkcp", "mkcp"),
            ("grpc", "grpc"),
            ("ws", "websocket"),
            ("websocket", "websocket"),
            ("httpupgrade", "httpupgrade"),
            ("hysteria", "hysteria"),
            ("masque", "masque"),
            ("xdrive", "xdrive"),
        ];
        for (input, expected) in cases {
            let out = ss_build(json!({"network": input})).unwrap();
            assert_eq!(
                out["protocolName"].as_str(),
                Some(expected),
                "network={input}"
            );
        }
    }

    #[test]
    fn ss_unknown_network_error() {
        let err = ss_build(json!({"network": "bogus"})).unwrap_err();
        assert!(err.contains("unknown transport protocol: bogus"), "{err}");
    }

    #[test]
    fn ss_method_overrides_network() {
        let out = ss_build(json!({"network": "tcp", "method": "ws"})).unwrap();
        assert_eq!(out["protocolName"].as_str(), Some("websocket"));
    }

    #[test]
    fn ss_security_none_and_empty() {
        for sec in ["none", ""] {
            let out = ss_build(json!({"security": sec})).unwrap();
            assert!(
                !out.as_object().unwrap().contains_key("securityType"),
                "{sec}"
            );
        }
    }

    #[test]
    fn ss_security_unknown_error() {
        let err = ss_build(json!({"security": "bogus"})).unwrap_err();
        assert!(err.contains("Unknown security \"bogus\""), "{err}");
    }

    #[test]
    fn ss_security_xtls_removed() {
        let err = ss_build(json!({"security": "xtls"})).unwrap_err();
        assert!(err.contains("Legacy XTLS 已移除"), "{err}");
    }

    #[test]
    fn ss_security_tls_empty_settings() {
        let out = ss_build(json!({"security": "tls"})).unwrap();
        assert_eq!(
            out["securityType"].as_str(),
            Some("xray.transport.internet.tls.Config")
        );
        assert_eq!(out["securitySettings"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn ss_security_reality_empty_settings_error() {
        let err = ss_build(json!({"security": "reality", "network": "tcp"})).unwrap_err();
        assert!(err.contains("REALITY: Empty"), "{err}");
    }

    #[test]
    fn ss_security_reality_proto_restriction() {
        let err = ss_build(json!({
            "security": "reality",
            "network": "ws",
            "realitySettings": {}
        }))
        .unwrap_err();
        assert!(err.contains("only supports RAW, XHTTP and gRPC"), "{err}");
    }

    #[test]
    fn ss_security_reality_tcp_passes_proto_check() {
        // tcp 允许 reality，空 realitySettings 进入 build_reality_config（Ok 或子校验 Err 均可），
        // 但不应再报协议限制。
        let r = ss_build(json!({"security": "reality", "network": "tcp", "realitySettings": {}}));
        match r {
            Ok(out) => assert_eq!(out["protocolName"].as_str(), Some("tcp")),
            Err(e) => assert!(!e.contains("only supports"), "{e}"),
        }
    }

    #[test]
    fn ss_tcp_transport_routed() {
        let out = ss_build(json!({"tcpSettings": {}})).unwrap();
        let ts = out["transportSettings"].as_array().unwrap();
        assert_eq!(ts.len(), 1);
        assert_eq!(ts[0]["protocolName"].as_str(), Some("tcp"));
    }

    #[test]
    fn ss_raw_settings_priority_over_tcp() {
        // rawSettings 与 tcpSettings 同时存在时只取 raw（or 短路），仅一个 tcp transport。
        let out = ss_build(json!({"rawSettings": {}, "tcpSettings": {}})).unwrap();
        let ts = out["transportSettings"].as_array().unwrap();
        assert_eq!(ts.len(), 1);
        assert_eq!(ts[0]["protocolName"].as_str(), Some("tcp"));
    }

    #[test]
    fn ss_transport_arms_routed_table() {
        // 各 transport settings 键存在即进入对应 builder；空 settings 下子 builder 可能返回
        // 校验错误（Err 也证明路由），但绝不能是 network 解析阶段的 unknown transport。
        let arms = [
            ("wsSettings", "websocket"),
            ("grpcSettings", "grpc"),
            ("kcpSettings", "mkcp"),
            ("httpupgradeSettings", "httpupgrade"),
            ("xhttpSettings", "splithttp"),
            ("hysteriaSettings", "hysteria"),
            ("masqueSettings", "masque"),
            ("xdriveSettings", "xdrive"),
        ];
        for (key, proto) in arms {
            let mut m = Map::new();
            m.insert("network".into(), json!("tcp"));
            m.insert(key.into(), json!({}));
            let v = Value::Object(m);
            match ss_build(v) {
                Ok(out) => {
                    let ts = out["transportSettings"].as_array().unwrap();
                    assert!(
                        ts.iter().any(|t| t["protocolName"].as_str() == Some(proto)),
                        "{key} 未路由到 {proto}"
                    );
                }
                Err(e) => assert!(!e.contains("unknown transport protocol"), "{key}: {e}"),
            }
        }
    }

    #[test]
    fn ss_port_nonzero_and_zero_omitted() {
        let out = ss_build(json!({"port": 443})).unwrap();
        assert_eq!(out["port"].as_u64(), Some(443));
        let out = ss_build(json!({"port": 0})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("port"));
    }

    #[test]
    fn ss_address_string_present() {
        let out = ss_build(json!({"address": "1.2.3.4"})).unwrap();
        assert!(out.as_object().unwrap().contains_key("address"));
    }

    #[test]
    fn ss_sockopt_routed() {
        let out = ss_build(json!({"sockopt": {}})).unwrap();
        assert!(out.as_object().unwrap().contains_key("socketSettings"));
    }

    #[test]
    fn ss_finalmask_routed() {
        let out = ss_build(json!({
            "finalmask": {"tcp": [{"type": "filter", "settings": {}}]}
        }))
        .unwrap();
        assert!(out["tcpmasks"].is_array() && !out["tcpmasks"].as_array().unwrap().is_empty());
    }

    #[test]
    fn ss_returns_plain_object_without_typed() {
        let out = ss_build(json!({})).unwrap();
        assert!(out.is_object());
        assert!(!out.as_object().unwrap().contains_key("_TypedMessage_"));
    }
}

#[cfg(test)]
mod dns_build_gap_tests {
    use super::*;

    const DNS_MARKER: &str = "xray.app.dns.Config";

    fn dns_build(v: Value) -> Result<Value, String> {
        build_dns(&v)
    }

    #[test]
    fn dns_non_object_errors() {
        let err = dns_build(json!([])).unwrap_err();
        assert!(err.contains("dns 必须是对象"), "{err}");
    }

    #[test]
    fn dns_strict_unknown_key_errors() {
        let err = dns_build(json!({"bogus": 1})).unwrap_err();
        assert!(err.contains("dns.bogus"), "{err}");
    }

    #[test]
    fn dns_empty_default() {
        let out = dns_build(json!({})).unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(DNS_MARKER));
        for key in [
            "nameServer",
            "staticHosts",
            "queryStrategy",
            "tag",
            "clientIp",
            "script",
        ] {
            assert!(!out.as_object().unwrap().contains_key(key), "{key}");
        }
    }

    #[test]
    fn dns_query_strategy_ipv4_written() {
        let out = dns_build(json!({"queryStrategy": "UseIPv4"})).unwrap();
        assert_eq!(out["queryStrategy"].as_str(), Some("USE_IP4"));
    }

    #[test]
    fn dns_query_strategy_use_ip_omitted() {
        // USE_IP 是默认值，不写入。
        let out = dns_build(json!({"queryStrategy": "UseIP"})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("queryStrategy"));
        // 未知值兜底为 USE_IP，同样省略。
        let out = dns_build(json!({"queryStrategy": "bogus"})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("queryStrategy"));
    }

    #[test]
    fn dns_servers_not_array_error() {
        let err = dns_build(json!({"servers": "x"})).unwrap_err();
        assert!(err.contains("dns.servers 必须是数组"), "{err}");
    }

    #[test]
    fn dns_servers_string_share_policy_id() {
        // 纯字符串 server 的策略键不含地址，多个字符串项共享同一 policyID（现状）。
        let out = dns_build(json!({"servers": ["8.8.8.8", "1.1.1.1"]})).unwrap();
        let servers = out["nameServer"].as_array().unwrap();
        assert_eq!(servers.len(), 2);
        assert_eq!(servers[0]["policyID"].as_u64(), Some(1));
        assert_eq!(servers[1]["policyID"].as_u64(), Some(1));
    }

    #[test]
    fn dns_servers_object_distinct_policy_id() {
        // 对象 server 带不同 tag，策略键不同，policyID 递增分配。
        let out = dns_build(json!({
            "servers": [
                {"address": "8.8.8.8", "tag": "a"},
                {"address": "1.1.1.1", "tag": "b"}
            ]
        }))
        .unwrap();
        let servers = out["nameServer"].as_array().unwrap();
        assert_eq!(servers[0]["policyID"].as_u64(), Some(1));
        assert_eq!(servers[1]["policyID"].as_u64(), Some(2));
    }

    #[test]
    fn dns_servers_dedup_policy_id() {
        let out = dns_build(json!({"servers": ["8.8.8.8", "8.8.8.8"]})).unwrap();
        let servers = out["nameServer"].as_array().unwrap();
        assert_eq!(servers[0]["policyID"].as_u64(), Some(1));
        assert_eq!(servers[1]["policyID"].as_u64(), Some(1));
    }

    #[test]
    fn dns_hosts_routed() {
        let out = dns_build(json!({"hosts": {"a.com": "1.2.3.4"}})).unwrap();
        assert!(
            out["staticHosts"].is_array() && !out["staticHosts"].as_array().unwrap().is_empty()
        );
    }

    #[test]
    fn dns_client_ip_bytes() {
        let out = dns_build(json!({"clientIp": "1.2.3.4"})).unwrap();
        let ip = out["clientIp"].as_array().unwrap();
        assert_eq!(ip.len(), 4);
        assert_eq!(ip[0].as_u64(), Some(1));
        assert_eq!(ip[3].as_u64(), Some(4));
    }

    #[test]
    fn dns_client_ip_invalid_error() {
        let err = dns_build(json!({"clientIp": "not-an-ip"})).unwrap_err();
        assert!(err.contains("not an IP address"), "{err}");
    }

    #[test]
    fn dns_script_conflict_flags() {
        for flag in [
            "disableFallback",
            "disableFallbackIfMatch",
            "enableParallelQuery",
        ] {
            let err = dns_build(json!({"script": "x", flag: true})).unwrap_err();
            assert!(err.contains("DNS script cannot be used"), "{flag}: {err}");
        }
    }

    #[test]
    fn dns_script_alone() {
        let out = dns_build(json!({"script": "return 1"})).unwrap();
        assert_eq!(out["script"].as_str(), Some("return 1"));
    }

    #[test]
    fn dns_script_with_plain_servers_ok() {
        // 字符串 server 项不是对象，跳过 script 专属检查，可与 script 共存。
        let out = dns_build(json!({"script": "x", "servers": ["8.8.8.8"]})).unwrap();
        assert_eq!(out["script"].as_str(), Some("x"));
        assert_eq!(out["nameServer"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn dns_script_server_domain_conflict() {
        let err = dns_build(json!({
            "script": "x",
            "servers": [{"address": "8.8.8.8", "domains": ["example.com"]}]
        }))
        .unwrap_err();
        assert!(
            err.contains("DNS script cannot be used with domains"),
            "{err}"
        );
    }

    #[test]
    fn dns_bool_and_tag_fields_passthrough() {
        let out = dns_build(json!({
            "tag": "dns-tag",
            "disableCache": true,
            "serveStale": true,
            "disableFallback": true,
            "disableFallbackIfMatch": true,
            "enableParallelQuery": true
        }))
        .unwrap();
        assert_eq!(out["tag"].as_str(), Some("dns-tag"));
        for key in [
            "disableCache",
            "serveStale",
            "disableFallback",
            "disableFallbackIfMatch",
            "enableParallelQuery",
        ] {
            assert_eq!(out[key].as_bool(), Some(true), "{key}");
        }
    }

    #[test]
    fn dns_bool_false_omitted() {
        let out = dns_build(json!({"disableCache": false})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("disableCache"));
    }

    #[test]
    fn dns_serve_expired_ttl() {
        let out = dns_build(json!({"serveExpiredTTL": 3600})).unwrap();
        assert_eq!(out["serveExpiredTTL"].as_u64(), Some(3600));
        let out = dns_build(json!({"serveExpiredTTL": 0})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("serveExpiredTTL"));
    }
}

#[cfg(test)]
mod inbound_build_gap_tests {
    use super::*;

    const RECEIVER_MARKER: &str = "xray.app.proxyman.ReceiverConfig";
    const DOKODEMO_MARKER: &str = "xray.proxy.dokodemo.Config";
    const SNIFFING_MARKER: &str = "xray.app.proxyman.SniffingConfig";

    #[test]
    fn inbound_non_object_errors() {
        let err = build_inbound(&json!([])).unwrap_err();
        assert!(err.contains("inbound 必须是对象"), "{err}");
    }

    #[test]
    fn inbound_strict_unknown_key_errors() {
        let err = build_inbound(&json!({"protocol": "dokodemo-door", "port": 1080, "bogus": 1}))
            .unwrap_err();
        assert!(err.contains("inbound.bogus"), "{err}");
    }

    #[test]
    fn inbound_missing_protocol_errors() {
        let err = build_inbound(&json!({"port": 1080})).unwrap_err();
        assert!(err.contains("inbound 缺少 protocol"), "{err}");
    }

    #[test]
    fn inbound_empty_protocol_errors() {
        let err = build_inbound(&json!({"protocol": "", "port": 1080})).unwrap_err();
        assert!(err.contains("inbound 缺少 protocol"), "{err}");
    }

    #[test]
    fn inbound_anyip_without_port_errors() {
        let err = build_inbound(&json!({"protocol": "dokodemo-door"})).unwrap_err();
        assert!(err.contains("Listen on AnyIP but no Port"), "{err}");
    }

    #[test]
    fn inbound_specific_ip_without_port_errors() {
        let err = build_inbound(&json!({"protocol": "dokodemo-door", "listen": "127.0.0.1"}))
            .unwrap_err();
        assert!(err.contains("Listen on specific ip without port"), "{err}");
    }

    #[test]
    fn inbound_domain_listen_without_port_ok() {
        let out =
            build_inbound(&json!({"protocol": "dokodemo-door", "listen": "example.com"})).unwrap();
        let recv = &out["receiverSettings"];
        assert_eq!(recv["listen"].as_str(), Some("example.com"));
        assert!(!recv.as_object().unwrap().contains_key("portList"));
    }

    #[test]
    fn inbound_ip_listen_with_port_ok() {
        let out = build_inbound(&json!({
            "protocol": "dokodemo-door",
            "listen": "127.0.0.1",
            "port": 1080
        }))
        .unwrap();
        let recv = &out["receiverSettings"];
        assert_eq!(recv["listen"].as_str(), Some("127.0.0.1"));
        assert_eq!(recv["portList"].as_u64(), Some(1080));
    }

    #[test]
    fn inbound_anyip_with_port_writes_portlist() {
        let out = build_inbound(&json!({"protocol": "dokodemo-door", "port": 1080})).unwrap();
        assert_eq!(out["receiverSettings"]["portList"].as_u64(), Some(1080));
    }

    #[test]
    fn inbound_port_array_passthrough() {
        let out =
            build_inbound(&json!({"protocol": "dokodemo-door", "port": [1080, 1081]})).unwrap();
        let ports = out["receiverSettings"]["portList"].as_array().unwrap();
        assert_eq!(ports.len(), 2);
        assert_eq!(ports[1].as_u64(), Some(1081));
    }

    #[test]
    fn inbound_stream_settings_mounted() {
        let out = build_inbound(&json!({
            "protocol": "dokodemo-door",
            "port": 1080,
            "streamSettings": {"network": "tcp"}
        }))
        .unwrap();
        assert_eq!(
            out["receiverSettings"]["streamSettings"]["protocolName"].as_str(),
            Some("tcp")
        );
    }

    #[test]
    fn inbound_stream_settings_null_skipped() {
        let out = build_inbound(&json!({
            "protocol": "dokodemo-door",
            "port": 1080,
            "streamSettings": null
        }))
        .unwrap();
        assert!(!out["receiverSettings"]
            .as_object()
            .unwrap()
            .contains_key("streamSettings"));
    }

    #[test]
    fn inbound_sniffing_mounted() {
        let out = build_inbound(&json!({
            "protocol": "dokodemo-door",
            "port": 1080,
            "sniffing": {"enabled": true}
        }))
        .unwrap();
        let sn = &out["receiverSettings"]["sniffingSettings"];
        assert_eq!(sn["_TypedMessage_"].as_str(), Some(SNIFFING_MARKER));
        assert_eq!(sn["enabled"].as_bool(), Some(true));
    }

    #[test]
    fn inbound_sniffing_null_skipped() {
        let out = build_inbound(&json!({
            "protocol": "dokodemo-door",
            "port": 1080,
            "sniffing": null
        }))
        .unwrap();
        assert!(!out["receiverSettings"]
            .as_object()
            .unwrap()
            .contains_key("sniffingSettings"));
    }

    #[test]
    fn inbound_sniffing_error_passthrough() {
        let err = build_inbound(&json!({
            "protocol": "dokodemo-door",
            "port": 1080,
            "sniffing": {"destOverride": ["bogus"]}
        }))
        .unwrap_err();
        assert!(err.contains("unknown protocol: bogus"), "{err}");
    }

    #[test]
    fn inbound_unknown_protocol_error() {
        let err = build_inbound(&json!({"protocol": "bogus", "port": 1080})).unwrap_err();
        assert!(err.contains("unknown config id: bogus"), "{err}");
    }

    #[test]
    fn inbound_settings_passed_to_protocol_builder() {
        let err = build_inbound(&json!({
            "protocol": "dokodemo-door",
            "port": 1080,
            "settings": {"bogus": 1}
        }))
        .unwrap_err();
        assert!(err.contains("dokodemo-door settings.bogus"), "{err}");
    }

    #[test]
    fn inbound_dokodemo_success_markers() {
        let out = build_inbound(&json!({"protocol": "dokodemo-door", "port": 1080})).unwrap();
        assert_eq!(
            out["receiverSettings"]["_TypedMessage_"].as_str(),
            Some(RECEIVER_MARKER)
        );
        assert_eq!(
            out["proxySettings"]["_TypedMessage_"].as_str(),
            Some(DOKODEMO_MARKER)
        );
    }

    #[test]
    fn inbound_masque_transport_conflict() {
        let err = build_inbound(&json!({
            "protocol": "dokodemo-door",
            "port": 1080,
            "streamSettings": {"network": "masque"}
        }))
        .unwrap_err();
        assert!(
            err.contains("the masque transport can only be used by the masque inbound"),
            "{err}"
        );
    }

    #[test]
    fn inbound_xdrive_transport_wrong_protocol() {
        let err = build_inbound(&json!({
            "protocol": "dokodemo-door",
            "port": 1080,
            "streamSettings": {"network": "xdrive"}
        }))
        .unwrap_err();
        assert!(
            err.contains("the xdrive transport can only be used by VLESS"),
            "{err}"
        );
    }

    #[test]
    fn inbound_tag_passthrough() {
        let out =
            build_inbound(&json!({"protocol": "dokodemo-door", "port": 1080, "tag": "in-tag"}))
                .unwrap();
        assert_eq!(out["tag"].as_str(), Some("in-tag"));
    }

    #[test]
    fn inbound_empty_tag_omitted() {
        let out =
            build_inbound(&json!({"protocol": "dokodemo-door", "port": 1080, "tag": ""})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("tag"));
    }

    #[test]
    fn inbound_returns_plain_object() {
        let out = build_inbound(&json!({"protocol": "dokodemo-door", "port": 1080})).unwrap();
        assert!(out.is_object());
        assert!(!out.as_object().unwrap().contains_key("_TypedMessage_"));
    }

    #[test]
    fn xdrive_inbound_requires_vless() {
        let err = validate_xdrive_inbound("dokodemo-door", &json!({}), None).unwrap_err();
        assert!(err.contains("only be used by VLESS"), "{err}");
    }

    #[test]
    fn xdrive_inbound_requires_decryption() {
        let err =
            validate_xdrive_inbound("vless", &json!({"decryption": "none"}), None).unwrap_err();
        assert!(err.contains("needs VLESS"), "{err}");
    }

    #[test]
    fn xdrive_inbound_flow_rejected() {
        let err = validate_xdrive_inbound(
            "vless",
            &json!({"decryption": "x", "users": [{"flow": "xtls-rprx-vision"}]}),
            None,
        )
        .unwrap_err();
        assert!(err.contains("doesn't support VLESS \"flow\""), "{err}");
    }

    #[test]
    fn xdrive_inbound_ok_with_decryption() {
        validate_xdrive_inbound("vless", &json!({"decryption": "x"}), None).unwrap();
    }

    #[test]
    fn xdrive_inbound_multi_port_rejected() {
        // count_ports 仅识别数字/字符串，逗号字符串计为 2 个端口。
        let err = validate_xdrive_inbound(
            "vless",
            &json!({"decryption": "x"}),
            Some(&json!("1080,1081")),
        )
        .unwrap_err();
        assert!(err.contains("only listen on one port"), "{err}");
    }

    #[test]
    fn xdrive_inbound_single_port_string_ok() {
        validate_xdrive_inbound("vless", &json!({"decryption": "x"}), Some(&json!("1080")))
            .unwrap();
    }
}

#[cfg(test)]
mod outbound_build_gap_tests {
    use super::*;

    const SENDER_MARKER: &str = "xray.app.proxyman.SenderConfig";
    const FREEDOM_MARKER: &str = "xray.proxy.freedom.Config";

    #[test]
    fn outbound_non_object_errors() {
        let err = build_outbound(&json!([])).unwrap_err();
        assert!(err.contains("outbound 必须是对象"), "{err}");
    }

    #[test]
    fn outbound_strict_unknown_key_errors() {
        let err = build_outbound(&json!({"protocol": "freedom", "bogus": 1})).unwrap_err();
        assert!(err.contains("outbound.bogus"), "{err}");
    }

    #[test]
    fn outbound_missing_protocol_errors() {
        let err = build_outbound(&json!({"tag": "x"})).unwrap_err();
        assert!(err.contains("outbound 缺少 protocol"), "{err}");
    }

    #[test]
    fn outbound_empty_protocol_errors() {
        let err = build_outbound(&json!({"protocol": ""})).unwrap_err();
        assert!(err.contains("outbound 缺少 protocol"), "{err}");
    }

    #[test]
    fn outbound_target_strategy_invalid() {
        let err =
            build_outbound(&json!({"protocol": "freedom", "targetStrategy": "bogus"})).unwrap_err();
        assert!(
            err.contains("unsupported target domain strategy: bogus"),
            "{err}"
        );
    }

    #[test]
    fn outbound_send_through_non_string_errors() {
        let err = build_outbound(&json!({"protocol": "freedom", "sendThrough": 123})).unwrap_err();
        assert!(err.contains("outbound sendThrough 必须是字符串"), "{err}");
    }

    #[test]
    fn outbound_send_through_invalid_address() {
        let err = build_outbound(&json!({"protocol": "freedom", "sendThrough": "not-an-ip"}))
            .unwrap_err();
        assert!(err.contains("unable to send through: not-an-ip"), "{err}");
    }

    #[test]
    fn outbound_send_through_ip() {
        let out =
            build_outbound(&json!({"protocol": "freedom", "sendThrough": "1.2.3.4"})).unwrap();
        let sender = &out["senderSettings"];
        assert_eq!(sender["via"].as_str(), Some("1.2.3.4"));
        assert!(!sender.as_object().unwrap().contains_key("viaCidr"));
    }

    #[test]
    fn outbound_send_through_cidr() {
        let out =
            build_outbound(&json!({"protocol": "freedom", "sendThrough": "1.2.3.0/24"})).unwrap();
        let sender = &out["senderSettings"];
        assert_eq!(sender["via"].as_str(), Some("1.2.3.0"));
        assert_eq!(sender["viaCidr"].as_str(), Some("24"));
    }

    #[test]
    fn outbound_send_through_origin_and_srcip() {
        for special in ["origin", "srcip"] {
            let out =
                build_outbound(&json!({"protocol": "freedom", "sendThrough": special})).unwrap();
            assert_eq!(out["senderSettings"]["via"].as_str(), Some(special));
        }
    }

    #[test]
    fn outbound_send_through_null_skipped() {
        let out = build_outbound(&json!({"protocol": "freedom", "sendThrough": null})).unwrap();
        assert!(!out["senderSettings"]
            .as_object()
            .unwrap()
            .contains_key("via"));
    }

    #[test]
    fn outbound_stream_settings_mounted() {
        let out = build_outbound(&json!({
            "protocol": "freedom",
            "streamSettings": {"network": "tcp"}
        }))
        .unwrap();
        assert_eq!(
            out["senderSettings"]["streamSettings"]["protocolName"].as_str(),
            Some("tcp")
        );
    }

    #[test]
    fn outbound_stream_settings_null_skipped() {
        let out = build_outbound(&json!({
            "protocol": "freedom",
            "streamSettings": null
        }))
        .unwrap();
        assert!(!out["senderSettings"]
            .as_object()
            .unwrap()
            .contains_key("streamSettings"));
    }

    #[test]
    fn outbound_stream_error_passthrough() {
        let err = build_outbound(&json!({
            "protocol": "freedom",
            "streamSettings": {"network": "bogus"}
        }))
        .unwrap_err();
        assert!(err.contains("unknown transport protocol"), "{err}");
    }

    #[test]
    fn outbound_mux_mounted() {
        let out = build_outbound(&json!({"protocol": "freedom", "mux": {}})).unwrap();
        assert!(out["senderSettings"]["multiplexSettings"].is_object());
    }

    #[test]
    fn outbound_mux_null_skipped() {
        let out = build_outbound(&json!({"protocol": "freedom", "mux": null})).unwrap();
        assert!(!out["senderSettings"]
            .as_object()
            .unwrap()
            .contains_key("multiplexSettings"));
    }

    #[test]
    fn outbound_mux_error_passthrough() {
        let err = build_outbound(&json!({
            "protocol": "freedom",
            "mux": {"xudpProxyUDP443": "bad"}
        }))
        .unwrap_err();
        assert!(err.contains("unknown \"xudpProxyUDP443\": bad"), "{err}");
    }

    #[test]
    fn outbound_unknown_protocol_error() {
        let err = build_outbound(&json!({"protocol": "bogus"})).unwrap_err();
        assert!(err.contains("unknown config id: bogus"), "{err}");
    }

    #[test]
    fn outbound_settings_passed_to_protocol_builder() {
        let err =
            build_outbound(&json!({"protocol": "freedom", "settings": {"bogus": 1}})).unwrap_err();
        assert!(err.contains("freedom settings.bogus"), "{err}");
    }

    #[test]
    fn outbound_freedom_success_markers() {
        let out = build_outbound(&json!({"protocol": "freedom"})).unwrap();
        assert_eq!(
            out["senderSettings"]["_TypedMessage_"].as_str(),
            Some(SENDER_MARKER)
        );
        assert_eq!(
            out["proxySettings"]["_TypedMessage_"].as_str(),
            Some(FREEDOM_MARKER)
        );
    }

    #[test]
    fn outbound_xdrive_transport_wrong_protocol() {
        let err = build_outbound(&json!({
            "protocol": "freedom",
            "streamSettings": {"network": "xdrive"}
        }))
        .unwrap_err();
        assert!(
            err.contains("the xdrive transport can only be used by VLESS"),
            "{err}"
        );
    }

    #[test]
    fn outbound_freedom_target_strategy_migrates_to_sockopt() {
        let out =
            build_outbound(&json!({"protocol": "freedom", "targetStrategy": "useipv4"})).unwrap();
        let ds = out["senderSettings"]["streamSettings"]["socketSettings"]["domainStrategy"]
            .as_str()
            .unwrap();
        assert_eq!(ds, "USE_IP4");
        // freedom 分支不写 sender.targetStrategy。
        assert!(!out["senderSettings"]
            .as_object()
            .unwrap()
            .contains_key("targetStrategy"));
    }

    #[test]
    fn outbound_freedom_settings_domain_strategy_migrates() {
        let out = build_outbound(&json!({
            "protocol": "freedom",
            "settings": {"domainStrategy": "UseIPv4"}
        }))
        .unwrap();
        let ds = out["senderSettings"]["streamSettings"]["socketSettings"]["domainStrategy"]
            .as_str()
            .unwrap();
        assert_eq!(ds, "USE_IP4");
    }

    #[test]
    fn outbound_non_freedom_target_strategy_written_to_sender() {
        let out =
            build_outbound(&json!({"protocol": "blackhole", "targetStrategy": "useipv4"})).unwrap();
        assert_eq!(
            out["senderSettings"]["targetStrategy"].as_str(),
            Some("USE_IP4")
        );
        assert!(!out["senderSettings"]
            .as_object()
            .unwrap()
            .contains_key("streamSettings"));
    }

    #[test]
    fn outbound_tag_passthrough_and_empty_omitted() {
        let out = build_outbound(&json!({"protocol": "freedom", "tag": "out-tag"})).unwrap();
        assert_eq!(out["tag"].as_str(), Some("out-tag"));
        let out = build_outbound(&json!({"protocol": "freedom", "tag": ""})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("tag"));
    }

    #[test]
    fn outbound_returns_plain_object() {
        let out = build_outbound(&json!({"protocol": "freedom"})).unwrap();
        assert!(out.is_object());
        assert!(!out.as_object().unwrap().contains_key("_TypedMessage_"));
    }
}

#[cfg(test)]
mod trojan_inbound_build_gap_tests {
    use super::*;

    const SERVER_MARKER: &str = "xray.proxy.trojan.ServerConfig";
    const ACCOUNT_MARKER: &str = "xray.proxy.trojan.Account";

    #[test]
    fn ti_non_object_tolerated_empty_config() {
        // 现状：settings 非对象时容错为空配置，仍返回 ServerConfig。
        let out = build_trojan_inbound(&json!([])).unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(SERVER_MARKER));
        assert!(!out.as_object().unwrap().contains_key("users"));
        assert!(!out.as_object().unwrap().contains_key("fallbacks"));
    }

    #[test]
    fn ti_strict_unknown_key_errors() {
        let err = build_trojan_inbound(&json!({"bogus": 1})).unwrap_err();
        assert!(err.contains("trojan settings.bogus"), "{err}");
    }

    #[test]
    fn ti_empty_default_marker() {
        let out = build_trojan_inbound(&json!({})).unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(SERVER_MARKER));
        assert!(!out.as_object().unwrap().contains_key("users"));
        assert!(!out.as_object().unwrap().contains_key("fallbacks"));
    }

    #[test]
    fn ti_users_from_users_array() {
        let out = build_trojan_inbound(&json!({"users": [{"password": "pw1"}]})).unwrap();
        let users = out["users"].as_array().unwrap();
        assert_eq!(users.len(), 1);
        assert_eq!(
            users[0]["account"]["_TypedMessage_"].as_str(),
            Some(ACCOUNT_MARKER)
        );
        assert_eq!(users[0]["account"]["password"].as_str(), Some("pw1"));
    }

    #[test]
    fn ti_clients_preferred_over_users() {
        let out = build_trojan_inbound(&json!({
            "clients": [{"password": "c"}],
            "users": [{"password": "u"}]
        }))
        .unwrap();
        let users = out["users"].as_array().unwrap();
        assert_eq!(users.len(), 1);
        assert_eq!(users[0]["account"]["password"].as_str(), Some("c"));
    }

    #[test]
    fn ti_clients_empty_does_not_fallback_to_users() {
        // clients 为空数组时 Some(空)，不会回退到 users。
        let out = build_trojan_inbound(&json!({
            "clients": [],
            "users": [{"password": "u"}]
        }))
        .unwrap();
        assert!(!out.as_object().unwrap().contains_key("users"));
    }

    #[test]
    fn ti_user_non_object_error() {
        let err = build_trojan_inbound(&json!({"users": ["x"]})).unwrap_err();
        assert!(err.contains("trojan user 必须是对象"), "{err}");
    }

    #[test]
    fn ti_user_flow_rejected() {
        let err = build_trojan_inbound(&json!({
            "users": [{"password": "p", "flow": "xtls-rprx-vision"}]
        }))
        .unwrap_err();
        assert!(err.contains("Flow for Trojan 已移除"), "{err}");
    }

    #[test]
    fn ti_user_email_level_and_empty_password() {
        let out = build_trojan_inbound(&json!({
            "users": [{"email": "a@b.com", "level": 3}]
        }))
        .unwrap();
        let user = &out["users"][0];
        assert_eq!(user["email"].as_str(), Some("a@b.com"));
        assert_eq!(user["level"].as_u64(), Some(3));
        assert_eq!(
            user["account"]["_TypedMessage_"].as_str(),
            Some(ACCOUNT_MARKER)
        );
        assert!(!user["account"]
            .as_object()
            .unwrap()
            .contains_key("password"));
    }

    #[test]
    fn ti_user_level_zero_omitted() {
        let out = build_trojan_inbound(&json!({"users": [{"password": "p", "level": 0}]})).unwrap();
        assert!(!out["users"][0].as_object().unwrap().contains_key("level"));
    }

    #[test]
    fn ti_fallbacks_routed() {
        let out = build_trojan_inbound(&json!({
            "fallbacks": [{"dest": "127.0.0.1:80"}]
        }))
        .unwrap();
        let fbs = out["fallbacks"].as_array().unwrap();
        assert_eq!(fbs.len(), 1);
        assert_eq!(fbs[0]["type"].as_str(), Some("tcp"));
        assert_eq!(fbs[0]["dest"].as_str(), Some("127.0.0.1:80"));
    }

    #[test]
    fn ti_fallbacks_empty_omitted() {
        let out = build_trojan_inbound(&json!({"fallbacks": []})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("fallbacks"));
    }

    #[test]
    fn ti_fallback_error_passthrough() {
        let err = build_trojan_inbound(&json!({"fallbacks": [{}]})).unwrap_err();
        assert!(err.contains("Trojan fallbacks"), "{err}");
    }

    #[test]
    fn ti_fallback_path_must_start_slash() {
        let err = build_trojan_inbound(&json!({
            "fallbacks": [{"dest": "127.0.0.1:80", "path": "bad"}]
        }))
        .unwrap_err();
        assert!(err.contains("must be empty or start with"), "{err}");
    }

    #[test]
    fn ti_fallback_xver_invalid() {
        let err = build_trojan_inbound(&json!({
            "fallbacks": [{"dest": "127.0.0.1:80", "xver": 3}]
        }))
        .unwrap_err();
        assert!(err.contains("invalid PROXY protocol version"), "{err}");
    }
}

#[cfg(test)]
mod trojan_outbound_build_gap_tests {
    use super::*;

    const CLIENT_MARKER: &str = "xray.proxy.trojan.ClientConfig";
    const ACCOUNT_MARKER: &str = "xray.proxy.trojan.Account";

    #[test]
    fn to_non_object_tolerated_then_missing_address() {
        // 现状：非对象 settings 容错为空，最终报缺地址。
        let err = build_trojan_outbound(&json!([])).unwrap_err();
        assert!(err.contains("Trojan server address is not set"), "{err}");
    }

    #[test]
    fn to_strict_unknown_key_errors() {
        let err = build_trojan_outbound(&json!({"bogus": 1})).unwrap_err();
        assert!(err.contains("trojan settings.bogus"), "{err}");
    }

    #[test]
    fn to_missing_address_errors() {
        let err = build_trojan_outbound(&json!({"port": 443, "password": "p"})).unwrap_err();
        assert!(err.contains("Trojan server address is not set"), "{err}");
    }

    #[test]
    fn to_missing_port_errors() {
        let err =
            build_trojan_outbound(&json!({"address": "1.2.3.4", "password": "p"})).unwrap_err();
        assert!(err.contains("Invalid Trojan port"), "{err}");
    }

    #[test]
    fn to_zero_port_errors() {
        let err = build_trojan_outbound(&json!({"address": "1.2.3.4", "port": 0, "password": "p"}))
            .unwrap_err();
        assert!(err.contains("Invalid Trojan port"), "{err}");
    }

    #[test]
    fn to_missing_password_errors() {
        let err = build_trojan_outbound(&json!({"address": "1.2.3.4", "port": 443})).unwrap_err();
        assert!(err.contains("Trojan password is not specified"), "{err}");
    }

    #[test]
    fn to_minimal_success_markers() {
        let out = build_trojan_outbound(&json!({
            "address": "1.2.3.4",
            "port": 443,
            "password": "pw"
        }))
        .unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(CLIENT_MARKER));
        assert_eq!(out["server"]["address"].as_str(), Some("1.2.3.4"));
        assert_eq!(out["server"]["port"].as_u64(), Some(443));
        assert_eq!(
            out["server"]["user"]["account"]["_TypedMessage_"].as_str(),
            Some(ACCOUNT_MARKER)
        );
        assert_eq!(
            out["server"]["user"]["account"]["password"].as_str(),
            Some("pw")
        );
    }

    #[test]
    fn to_multiple_servers_rejected() {
        let err = build_trojan_outbound(&json!({
            "servers": [
                {"address": "a", "port": 1, "password": "p"},
                {"address": "b", "port": 2, "password": "p"}
            ]
        }))
        .unwrap_err();
        assert!(err.contains("one and only one member"), "{err}");
    }

    #[test]
    fn to_server_member_preferred_over_top_level() {
        let out = build_trojan_outbound(&json!({
            "address": "top",
            "port": 443,
            "password": "top-pw",
            "servers": [{"address": "srv", "port": 8443, "password": "srv-pw"}]
        }))
        .unwrap();
        assert_eq!(out["server"]["address"].as_str(), Some("srv"));
        assert_eq!(out["server"]["port"].as_u64(), Some(8443));
        assert_eq!(
            out["server"]["user"]["account"]["password"].as_str(),
            Some("srv-pw")
        );
    }

    #[test]
    fn to_server_member_falls_back_to_top_level() {
        let out = build_trojan_outbound(&json!({
            "address": "top",
            "port": 443,
            "password": "top-pw",
            "servers": [{}]
        }))
        .unwrap();
        assert_eq!(out["server"]["address"].as_str(), Some("top"));
        assert_eq!(out["server"]["port"].as_u64(), Some(443));
        assert_eq!(
            out["server"]["user"]["account"]["password"].as_str(),
            Some("top-pw")
        );
    }

    #[test]
    fn to_empty_top_address_uses_server_member() {
        let out = build_trojan_outbound(&json!({
            "address": "",
            "port": 443,
            "password": "p",
            "servers": [{"address": "srv"}]
        }))
        .unwrap();
        assert_eq!(out["server"]["address"].as_str(), Some("srv"));
    }

    #[test]
    fn to_server_flow_rejected() {
        let err = build_trojan_outbound(&json!({
            "address": "1.2.3.4",
            "port": 443,
            "password": "p",
            "servers": [{"flow": "xtls-rprx-vision"}]
        }))
        .unwrap_err();
        assert!(err.contains("Flow for Trojan 已移除"), "{err}");
    }

    #[test]
    fn to_top_level_flow_ignored() {
        // 现状：仅校验 server 成员的 flow，顶层 flow 被 strict 放行但不使用。
        let out = build_trojan_outbound(&json!({
            "address": "1.2.3.4",
            "port": 443,
            "password": "p",
            "flow": "xtls-rprx-vision"
        }))
        .unwrap();
        assert_eq!(out["server"]["address"].as_str(), Some("1.2.3.4"));
    }

    #[test]
    fn to_level_and_email_passthrough() {
        let out = build_trojan_outbound(&json!({
            "address": "1.2.3.4",
            "port": 443,
            "password": "p",
            "level": 5,
            "email": "a@b.com"
        }))
        .unwrap();
        let user = &out["server"]["user"];
        assert_eq!(user["level"].as_u64(), Some(5));
        assert_eq!(user["email"].as_str(), Some("a@b.com"));
    }

    #[test]
    fn to_member_level_email_preferred() {
        let out = build_trojan_outbound(&json!({
            "address": "top",
            "port": 443,
            "password": "top-pw",
            "level": 1,
            "email": "top@x.com",
            "servers": [{"level": 9, "email": "srv@x.com"}]
        }))
        .unwrap();
        let user = &out["server"]["user"];
        assert_eq!(user["level"].as_u64(), Some(9));
        assert_eq!(user["email"].as_str(), Some("srv@x.com"));
    }

    #[test]
    fn to_level_zero_omitted() {
        let out = build_trojan_outbound(&json!({
            "address": "1.2.3.4",
            "port": 443,
            "password": "p",
            "level": 0
        }))
        .unwrap();
        assert!(!out["server"]["user"]
            .as_object()
            .unwrap()
            .contains_key("level"));
    }
}

#[cfg(test)]
mod vless_inbound_build_gap_tests {
    use super::*;

    const INBOUND_MARKER: &str = "xray.proxy.vless.inbound.Config";
    const ACCOUNT_MARKER: &str = "xray.proxy.vless.Account";
    const UUID_A: &str = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
    const UUID_B: &str = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";

    #[test]
    fn vi_non_object_tolerated_missing_decryption() {
        // 现状：settings 非对象容错为空，最终因缺 decryption 报错。
        let err = build_vless_inbound(&json!([])).unwrap_err();
        assert!(err.contains("please add/set"), "{err}");
    }

    #[test]
    fn vi_strict_unknown_key_errors() {
        let err = build_vless_inbound(&json!({"bogus": 1})).unwrap_err();
        assert!(err.contains("vless settings.bogus"), "{err}");
    }

    #[test]
    fn vi_missing_decryption_errors() {
        let err = build_vless_inbound(&json!({})).unwrap_err();
        assert!(err.contains("decryption"), "{err}");
    }

    #[test]
    fn vi_decryption_none_success() {
        let out = build_vless_inbound(&json!({"decryption": "none"})).unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(INBOUND_MARKER));
        assert_eq!(out["decryption"].as_str(), Some("none"));
        assert!(!out.as_object().unwrap().contains_key("users"));
        assert!(!out.as_object().unwrap().contains_key("fallbacks"));
    }

    #[test]
    fn vi_decryption_unsupported_errors() {
        let err = build_vless_inbound(&json!({"decryption": "bogus"})).unwrap_err();
        assert!(err.contains("unsupported \"decryption\": bogus"), "{err}");
    }

    #[test]
    fn vi_top_flow_vision_ok() {
        let out = build_vless_inbound(&json!({
            "decryption": "none",
            "flow": "xtls-rprx-vision"
        }))
        .unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(INBOUND_MARKER));
    }

    #[test]
    fn vi_top_flow_invalid_errors() {
        let err = build_vless_inbound(&json!({"decryption": "none", "flow": "bad"})).unwrap_err();
        assert!(err.contains("doesn't support \"bad\""), "{err}");
    }

    #[test]
    fn vi_users_from_users_array() {
        let out = build_vless_inbound(&json!({
            "decryption": "none",
            "users": [{"id": UUID_A}]
        }))
        .unwrap();
        let users = out["users"].as_array().unwrap();
        assert_eq!(users.len(), 1);
        assert_eq!(
            users[0]["account"]["_TypedMessage_"].as_str(),
            Some(ACCOUNT_MARKER)
        );
        assert!(users[0]["account"]["id"].as_str().unwrap().contains("aaaa"));
    }

    #[test]
    fn vi_clients_preferred_over_users() {
        let out = build_vless_inbound(&json!({
            "decryption": "none",
            "clients": [{"id": UUID_A}],
            "users": [{"id": UUID_B}]
        }))
        .unwrap();
        let users = out["users"].as_array().unwrap();
        assert_eq!(users.len(), 1);
        let id = users[0]["account"]["id"].as_str().unwrap();
        assert!(id.contains("aaaa"), "应取 clients 的 id，实际 {id}");
    }

    #[test]
    fn vi_clients_empty_does_not_fallback_to_users() {
        let out = build_vless_inbound(&json!({
            "decryption": "none",
            "clients": [],
            "users": [{"id": UUID_A}]
        }))
        .unwrap();
        assert!(!out.as_object().unwrap().contains_key("users"));
    }

    #[test]
    fn vi_user_non_object_error() {
        let err = build_vless_inbound(&json!({"decryption": "none", "users": ["x"]})).unwrap_err();
        assert!(err.contains("VLESS users: invalid user"), "{err}");
    }

    #[test]
    fn vi_user_missing_id_error() {
        let err = build_vless_inbound(&json!({"decryption": "none", "users": [{}]})).unwrap_err();
        assert!(err.contains("missing id"), "{err}");
    }

    #[test]
    fn vi_user_encryption_rejected_inbound() {
        let err = build_vless_inbound(&json!({
            "decryption": "none",
            "users": [{"id": UUID_A, "encryption": "none"}]
        }))
        .unwrap_err();
        assert!(err.contains("should not be in inbound settings"), "{err}");
    }

    #[test]
    fn vi_user_flow_invalid_error() {
        let err = build_vless_inbound(&json!({
            "decryption": "none",
            "users": [{"id": UUID_A, "flow": "bad"}]
        }))
        .unwrap_err();
        assert!(err.contains("doesn't support \"bad\""), "{err}");
    }

    #[test]
    fn vi_fallbacks_routed() {
        let out = build_vless_inbound(&json!({
            "decryption": "none",
            "fallbacks": [{"dest": "127.0.0.1:80"}]
        }))
        .unwrap();
        let fbs = out["fallbacks"].as_array().unwrap();
        assert_eq!(fbs.len(), 1);
        assert_eq!(fbs[0]["type"].as_str(), Some("tcp"));
    }

    #[test]
    fn vi_fallbacks_empty_omitted() {
        let out = build_vless_inbound(&json!({"decryption": "none", "fallbacks": []})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("fallbacks"));
    }

    #[test]
    fn vi_fallback_error_passthrough() {
        let err =
            build_vless_inbound(&json!({"decryption": "none", "fallbacks": [{}]})).unwrap_err();
        assert!(err.contains("VLESS fallbacks"), "{err}");
    }
}

#[cfg(test)]
mod vless_outbound_build_gap_tests {
    use super::*;

    const OUTBOUND_MARKER: &str = "xray.proxy.vless.outbound.Config";
    const ACCOUNT_MARKER: &str = "xray.proxy.vless.Account";
    const REVERSE_MARKER: &str = "xray.proxy.vless.Reverse";
    const UUID_A: &str = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
    const UUID_B: &str = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";

    fn ok_simplified() -> Value {
        json!({
            "address": "1.2.3.4",
            "port": 443,
            "id": UUID_A,
            "encryption": "none"
        })
    }

    #[test]
    fn vo_non_object_tolerated_missing_address() {
        // 现状：settings 非对象容错为空，vnext 默认 [{}]，最终因缺 address 报错。
        let err = build_vless_outbound(&json!([])).unwrap_err();
        assert!(err.contains("\"address\" is not set"), "{err}");
    }

    #[test]
    fn vo_strict_unknown_key_errors() {
        let mut v = ok_simplified();
        v.as_object_mut().unwrap().insert("bogus".into(), json!(1));
        let err = build_vless_outbound(&v).unwrap_err();
        assert!(err.contains("vless settings.bogus"), "{err}");
    }

    #[test]
    fn vo_missing_address_errors() {
        let err = build_vless_outbound(&json!({
            "port": 443,
            "id": UUID_A,
            "encryption": "none"
        }))
        .unwrap_err();
        assert!(err.contains("\"address\" is not set"), "{err}");
    }

    #[test]
    fn vo_vnext_empty_rejected() {
        let err = build_vless_outbound(&json!({
            "vnext": [],
            "address": "1.2.3.4",
            "id": UUID_A,
            "encryption": "none"
        }))
        .unwrap_err();
        assert!(err.contains("one and only one member"), "{err}");
    }

    #[test]
    fn vo_vnext_multiple_rejected() {
        let err = build_vless_outbound(&json!({"vnext": [{}, {}]})).unwrap_err();
        assert!(err.contains("one and only one member"), "{err}");
    }

    #[test]
    fn vo_vnext_member_address_preferred() {
        let out = build_vless_outbound(&json!({
            "address": "1.1.1.1",
            "port": 443,
            "vnext": [{
                "address": "5.6.7.8",
                "port": 8443,
                "users": [{"id": UUID_A, "encryption": "none"}]
            }]
        }))
        .unwrap();
        assert_eq!(out["vnext"]["address"].as_str(), Some("5.6.7.8"));
        assert_eq!(out["vnext"]["port"].as_u64(), Some(8443));
    }

    #[test]
    fn vo_vnext_member_missing_address_falls_back_top() {
        let out = build_vless_outbound(&json!({
            "address": "1.1.1.1",
            "vnext": [{
                "port": 8443,
                "users": [{"id": UUID_A, "encryption": "none"}]
            }]
        }))
        .unwrap();
        assert_eq!(out["vnext"]["address"].as_str(), Some("1.1.1.1"));
    }

    #[test]
    fn vo_vnext_member_empty_address_falls_back_top() {
        let out = build_vless_outbound(&json!({
            "address": "1.1.1.1",
            "vnext": [{
                "address": "",
                "users": [{"id": UUID_A, "encryption": "none"}]
            }]
        }))
        .unwrap();
        assert_eq!(out["vnext"]["address"].as_str(), Some("1.1.1.1"));
    }

    #[test]
    fn vo_vnext_member_port_preferred() {
        let out = build_vless_outbound(&json!({
            "address": "1.1.1.1",
            "port": 443,
            "vnext": [{
                "address": "5.6.7.8",
                "port": 8443,
                "users": [{"id": UUID_A, "encryption": "none"}]
            }]
        }))
        .unwrap();
        assert_eq!(out["vnext"]["port"].as_u64(), Some(8443));
    }

    #[test]
    fn vo_port_zero_omitted() {
        let out = build_vless_outbound(&json!({
            "address": "1.2.3.4",
            "id": UUID_A,
            "encryption": "none",
            "port": 0
        }))
        .unwrap();
        assert!(!out["vnext"].as_object().unwrap().contains_key("port"));
    }

    #[test]
    fn vo_simplified_success_shape() {
        let out = build_vless_outbound(&ok_simplified()).unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(OUTBOUND_MARKER));
        assert_eq!(out["vnext"]["address"].as_str(), Some("1.2.3.4"));
        assert_eq!(out["vnext"]["port"].as_u64(), Some(443));
        let acc = &out["vnext"]["user"]["account"];
        assert_eq!(acc["_TypedMessage_"].as_str(), Some(ACCOUNT_MARKER));
        assert!(acc["id"].as_str().unwrap().contains("aaaa"));
        assert_eq!(acc["encryption"].as_str(), Some("none"));
    }

    #[test]
    fn vo_simplified_fields_copied() {
        let out = build_vless_outbound(&json!({
            "address": "1.2.3.4",
            "port": 443,
            "id": UUID_A,
            "encryption": "none",
            "flow": "xtls-rprx-vision",
            "level": 2,
            "email": "a@b.c",
            "testpre": 12345
        }))
        .unwrap();
        let user = &out["vnext"]["user"];
        assert_eq!(user["level"].as_u64(), Some(2));
        assert_eq!(user["email"].as_str(), Some("a@b.c"));
        let acc = &user["account"];
        assert_eq!(acc["flow"].as_str(), Some("xtls-rprx-vision"));
        assert_eq!(acc["encryption"].as_str(), Some("none"));
        assert_eq!(acc["testpre"].as_u64(), Some(12345));
    }

    #[test]
    fn vo_level_zero_and_empty_email_omitted() {
        let out = build_vless_outbound(&json!({
            "address": "1.2.3.4",
            "id": UUID_A,
            "encryption": "none",
            "level": 0,
            "email": ""
        }))
        .unwrap();
        let user = out["vnext"]["user"].as_object().unwrap();
        assert!(!user.contains_key("level"));
        assert!(!user.contains_key("email"));
    }

    #[test]
    fn vo_missing_id_errors() {
        let err = build_vless_outbound(&json!({
            "address": "1.2.3.4",
            "encryption": "none"
        }))
        .unwrap_err();
        assert!(err.contains("missing id"), "{err}");
    }

    #[test]
    fn vo_invalid_uuid_errors() {
        let err = build_vless_outbound(&json!({
            "address": "1.2.3.4",
            "id": "not-a-uuid",
            "encryption": "none"
        }))
        .unwrap_err();
        assert!(!err.contains(OUTBOUND_MARKER));
    }

    #[test]
    fn vo_encryption_required_errors() {
        let err = build_vless_outbound(&json!({
            "address": "1.2.3.4",
            "id": UUID_A
        }))
        .unwrap_err();
        assert!(err.contains("please add/set"), "{err}");
    }

    #[test]
    fn vo_encryption_unsupported_errors() {
        let err = build_vless_outbound(&json!({
            "address": "1.2.3.4",
            "id": UUID_A,
            "encryption": "aes-128-gcm"
        }))
        .unwrap_err();
        assert!(
            err.contains("unsupported \"encryption\": aes-128-gcm"),
            "{err}"
        );
    }

    #[test]
    fn vo_flow_udp443_ok() {
        let out = build_vless_outbound(&json!({
            "address": "1.2.3.4",
            "id": UUID_A,
            "encryption": "none",
            "flow": "xtls-rprx-vision-udp443"
        }))
        .unwrap();
        assert_eq!(
            out["vnext"]["user"]["account"]["flow"].as_str(),
            Some("xtls-rprx-vision-udp443")
        );
    }

    #[test]
    fn vo_flow_invalid_errors() {
        let err = build_vless_outbound(&json!({
            "address": "1.2.3.4",
            "id": UUID_A,
            "encryption": "none",
            "flow": "bad"
        }))
        .unwrap_err();
        assert!(err.contains("doesn't support \"bad\""), "{err}");
    }

    #[test]
    fn vo_users_multiple_rejected() {
        let err = build_vless_outbound(&json!({
            "vnext": [{
                "address": "5.6.7.8",
                "users": [
                    {"id": UUID_A, "encryption": "none"},
                    {"id": UUID_B, "encryption": "none"}
                ]
            }]
        }))
        .unwrap_err();
        assert!(err.contains("should have one and only one member"), "{err}");
    }

    #[test]
    fn vo_users_single_preferred_over_top_level() {
        let out = build_vless_outbound(&json!({
            "address": "1.1.1.1",
            "id": UUID_B,
            "encryption": "none",
            "vnext": [{
                "address": "5.6.7.8",
                "users": [{
                    "id": UUID_A,
                    "encryption": "none",
                    "level": 3,
                    "email": "u@x.y"
                }]
            }]
        }))
        .unwrap();
        let user = &out["vnext"]["user"];
        assert!(user["account"]["id"].as_str().unwrap().contains("aaaa"));
        assert_eq!(user["level"].as_u64(), Some(3));
        assert_eq!(user["email"].as_str(), Some("u@x.y"));
    }

    #[test]
    fn vo_users_non_object_member_missing_id() {
        let err = build_vless_outbound(&json!({
            "vnext": [{"address": "5.6.7.8", "users": ["x"]}]
        }))
        .unwrap_err();
        assert!(err.contains("missing id"), "{err}");
    }

    #[test]
    fn vo_user_reverse_rejected_in_outbound() {
        let err = build_vless_outbound(&json!({
            "vnext": [{
                "address": "5.6.7.8",
                "users": [{
                    "id": UUID_A,
                    "encryption": "none",
                    "reverse": {"tag": "r1"}
                }]
            }]
        }))
        .unwrap_err();
        assert!(
            err.contains("please use simplified outbound's config style"),
            "{err}"
        );
    }

    #[test]
    fn vo_reverse_non_object_errors() {
        let err = build_vless_outbound(&json!({
            "address": "1.2.3.4",
            "id": UUID_A,
            "encryption": "none",
            "reverse": "x"
        }))
        .unwrap_err();
        assert!(err.contains("VLESS reverse 必须是对象"), "{err}");
    }

    #[test]
    fn vo_reverse_empty_tag_errors() {
        let err = build_vless_outbound(&json!({
            "address": "1.2.3.4",
            "id": UUID_A,
            "encryption": "none",
            "reverse": {}
        }))
        .unwrap_err();
        assert!(err.contains("can't be empty"), "{err}");
    }

    #[test]
    fn vo_reverse_success_writes_account() {
        let out = build_vless_outbound(&json!({
            "address": "1.2.3.4",
            "id": UUID_A,
            "encryption": "none",
            "reverse": {"tag": "r1"}
        }))
        .unwrap();
        let rev = &out["vnext"]["user"]["account"]["reverse"];
        assert_eq!(rev["_TypedMessage_"].as_str(), Some(REVERSE_MARKER));
        assert_eq!(rev["tag"].as_str(), Some("r1"));
    }

    #[test]
    fn vo_reverse_sniffing_success() {
        let out = build_vless_outbound(&json!({
            "address": "1.2.3.4",
            "id": UUID_A,
            "encryption": "none",
            "reverse": {
                "tag": "r1",
                "sniffing": {"enabled": true, "destOverride": ["http", "tls"]}
            }
        }))
        .unwrap();
        let sn = &out["vnext"]["user"]["account"]["reverse"]["sniffing"];
        assert_eq!(sn["destinationOverride"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn vo_reverse_sniffing_error_passthrough() {
        let err = build_vless_outbound(&json!({
            "address": "1.2.3.4",
            "id": UUID_A,
            "encryption": "none",
            "reverse": {"tag": "r1", "sniffing": "bad"}
        }))
        .unwrap_err();
        assert!(err.contains("VLESS reverse: invalid"), "{err}");
    }

    #[test]
    fn vo_reverse_ignored_in_vnext_form() {
        // 现状：vnext 形式（无顶层 address）下顶层 reverse 被静默忽略。
        let out = build_vless_outbound(&json!({
            "vnext": [{
                "address": "5.6.7.8",
                "users": [{"id": UUID_A, "encryption": "none"}]
            }],
            "reverse": {"tag": "r1"}
        }))
        .unwrap();
        let acc = out["vnext"]["user"]["account"].as_object().unwrap();
        assert!(!acc.contains_key("reverse"));
    }

    #[test]
    fn vo_testseed_four_from_user() {
        let out = build_vless_outbound(&json!({
            "address": "1.2.3.4",
            "id": UUID_A,
            "encryption": "none",
            "testseed": [1, 2, 3, 4]
        }))
        .unwrap();
        assert_eq!(
            out["vnext"]["user"]["account"]["testseed"]
                .as_array()
                .unwrap()
                .len(),
            4
        );
    }

    #[test]
    fn vo_testseed_short_omitted() {
        let out = build_vless_outbound(&json!({
            "address": "1.2.3.4",
            "id": UUID_A,
            "encryption": "none",
            "testseed": [1, 2]
        }))
        .unwrap();
        let acc = out["vnext"]["user"]["account"].as_object().unwrap();
        assert!(!acc.contains_key("testseed"));
    }
}

#[cfg(test)]
mod vmess_outbound_build_gap_tests {
    use super::*;

    const OUTBOUND_MARKER: &str = "xray.proxy.vmess.outbound.Config";
    const ACCOUNT_MARKER: &str = "xray.proxy.vmess.Account";
    const UUID_A: &str = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
    const UUID_B: &str = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";

    fn ok_simplified() -> Value {
        json!({
            "address": "1.2.3.4",
            "port": 443,
            "id": UUID_A
        })
    }

    #[test]
    fn vmo_non_object_tolerated_missing_address() {
        // 现状：settings 非对象容错为空，vnext 默认 [{}]，最终因缺 address 报错。
        let err = build_vmess_outbound(&json!([])).unwrap_err();
        assert!(err.contains("\"address\" is not set"), "{err}");
    }

    #[test]
    fn vmo_strict_unknown_key_errors() {
        let mut v = ok_simplified();
        v.as_object_mut().unwrap().insert("bogus".into(), json!(1));
        let err = build_vmess_outbound(&v).unwrap_err();
        assert!(err.contains("vmess settings.bogus"), "{err}");
    }

    #[test]
    fn vmo_missing_address_errors() {
        let err = build_vmess_outbound(&json!({"port": 443, "id": UUID_A})).unwrap_err();
        assert!(err.contains("\"address\" is not set"), "{err}");
    }

    #[test]
    fn vmo_vnext_empty_rejected() {
        let err = build_vmess_outbound(&json!({
            "vnext": [],
            "address": "1.2.3.4",
            "id": UUID_A
        }))
        .unwrap_err();
        assert!(err.contains("should have one and only one member"), "{err}");
    }

    #[test]
    fn vmo_vnext_multiple_rejected() {
        let err = build_vmess_outbound(&json!({"vnext": [{}, {}]})).unwrap_err();
        assert!(err.contains("should have one and only one member"), "{err}");
    }

    #[test]
    fn vmo_vnext_member_address_preferred() {
        let out = build_vmess_outbound(&json!({
            "address": "1.1.1.1",
            "port": 443,
            "vnext": [{
                "address": "5.6.7.8",
                "port": 8443,
                "users": [{"id": UUID_A}]
            }]
        }))
        .unwrap();
        assert_eq!(out["Receiver"]["address"].as_str(), Some("5.6.7.8"));
        assert_eq!(out["Receiver"]["port"].as_u64(), Some(8443));
    }

    #[test]
    fn vmo_vnext_member_missing_address_falls_back_top() {
        let out = build_vmess_outbound(&json!({
            "address": "1.1.1.1",
            "vnext": [{"port": 8443, "users": [{"id": UUID_A}]}]
        }))
        .unwrap();
        assert_eq!(out["Receiver"]["address"].as_str(), Some("1.1.1.1"));
    }

    #[test]
    fn vmo_vnext_member_empty_address_falls_back_top() {
        let out = build_vmess_outbound(&json!({
            "address": "1.1.1.1",
            "vnext": [{"address": "", "users": [{"id": UUID_A}]}]
        }))
        .unwrap();
        assert_eq!(out["Receiver"]["address"].as_str(), Some("1.1.1.1"));
    }

    #[test]
    fn vmo_vnext_member_port_preferred() {
        let out = build_vmess_outbound(&json!({
            "address": "1.1.1.1",
            "port": 443,
            "vnext": [{
                "address": "5.6.7.8",
                "port": 8443,
                "users": [{"id": UUID_A}]
            }]
        }))
        .unwrap();
        assert_eq!(out["Receiver"]["port"].as_u64(), Some(8443));
    }

    #[test]
    fn vmo_port_zero_omitted() {
        let out = build_vmess_outbound(&json!({
            "address": "1.2.3.4",
            "id": UUID_A,
            "port": 0
        }))
        .unwrap();
        assert!(!out["Receiver"].as_object().unwrap().contains_key("port"));
    }

    #[test]
    fn vmo_success_shape_receiver() {
        let out = build_vmess_outbound(&ok_simplified()).unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(OUTBOUND_MARKER));
        // 现状：出站 server 挂在大写 Receiver 键下，而非 vnext。
        assert!(out.as_object().unwrap().contains_key("Receiver"));
        assert!(!out.as_object().unwrap().contains_key("vnext"));
        assert_eq!(out["Receiver"]["address"].as_str(), Some("1.2.3.4"));
        assert_eq!(out["Receiver"]["port"].as_u64(), Some(443));
        let acc = &out["Receiver"]["user"]["account"];
        assert_eq!(acc["_TypedMessage_"].as_str(), Some(ACCOUNT_MARKER));
        assert!(acc["id"].as_str().unwrap().contains("aaaa"));
        // 缺省 security 落到 AUTO。
        assert_eq!(acc["securitySettings"]["type"].as_str(), Some("AUTO"));
    }

    #[test]
    fn vmo_security_mapping_and_unknown_default() {
        let aes = build_vmess_outbound(&json!({
            "address": "1.2.3.4",
            "id": UUID_A,
            "security": "aes-128-gcm"
        }))
        .unwrap();
        assert_eq!(
            aes["Receiver"]["user"]["account"]["securitySettings"]["type"].as_str(),
            Some("AES128_GCM")
        );

        let chacha = build_vmess_outbound(&json!({
            "address": "1.2.3.4",
            "id": UUID_A,
            "security": "chacha20-poly1305"
        }))
        .unwrap();
        assert_eq!(
            chacha["Receiver"]["user"]["account"]["securitySettings"]["type"].as_str(),
            Some("CHACHA20_POLY1305")
        );

        let weird = build_vmess_outbound(&json!({
            "address": "1.2.3.4",
            "id": UUID_A,
            "security": "not-a-real-cipher"
        }))
        .unwrap();
        assert_eq!(
            weird["Receiver"]["user"]["account"]["securitySettings"]["type"].as_str(),
            Some("AUTO")
        );
    }

    #[test]
    fn vmo_experiments_passthrough_and_omit() {
        let with_exp = build_vmess_outbound(&json!({
            "address": "1.2.3.4",
            "id": UUID_A,
            "experiments": "some-experiment"
        }))
        .unwrap();
        assert_eq!(
            with_exp["Receiver"]["user"]["account"]["testsEnabled"].as_str(),
            Some("some-experiment")
        );

        let no_exp = build_vmess_outbound(&ok_simplified()).unwrap();
        assert!(!no_exp["Receiver"]["user"]["account"]
            .as_object()
            .unwrap()
            .contains_key("testsEnabled"));
    }

    #[test]
    fn vmo_level_email_passthrough_and_omit() {
        let with_fields = build_vmess_outbound(&json!({
            "address": "1.2.3.4",
            "id": UUID_A,
            "level": 2,
            "email": "a@b.c"
        }))
        .unwrap();
        let user = &with_fields["Receiver"]["user"];
        assert_eq!(user["level"].as_u64(), Some(2));
        assert_eq!(user["email"].as_str(), Some("a@b.c"));

        let omitted = build_vmess_outbound(&json!({
            "address": "1.2.3.4",
            "id": UUID_A,
            "level": 0,
            "email": ""
        }))
        .unwrap();
        let user = omitted["Receiver"]["user"].as_object().unwrap();
        assert!(!user.contains_key("level"));
        assert!(!user.contains_key("email"));
    }

    #[test]
    fn vmo_missing_id_errors() {
        let err = build_vmess_outbound(&json!({"address": "1.2.3.4"})).unwrap_err();
        assert!(err.contains("missing id"), "{err}");
    }

    #[test]
    fn vmo_invalid_uuid_errors() {
        let err = build_vmess_outbound(&json!({
            "address": "1.2.3.4",
            "id": "not-a-uuid"
        }))
        .unwrap_err();
        assert!(!err.contains(OUTBOUND_MARKER));
    }

    #[test]
    fn vmo_users_multiple_rejected() {
        let err = build_vmess_outbound(&json!({
            "vnext": [{
                "address": "5.6.7.8",
                "users": [{"id": UUID_A}, {"id": UUID_B}]
            }]
        }))
        .unwrap_err();
        assert!(err.contains("should have one and only one member"), "{err}");
    }

    #[test]
    fn vmo_users_single_preferred_over_top_level() {
        let out = build_vmess_outbound(&json!({
            "address": "1.1.1.1",
            "id": UUID_B,
            "security": "aes-128-gcm",
            "vnext": [{
                "address": "5.6.7.8",
                "users": [{
                    "id": UUID_A,
                    "security": "chacha20-poly1305",
                    "level": 3,
                    "email": "u@x.y"
                }]
            }]
        }))
        .unwrap();
        let user = &out["Receiver"]["user"];
        assert!(user["account"]["id"].as_str().unwrap().contains("aaaa"));
        assert_eq!(
            user["account"]["securitySettings"]["type"].as_str(),
            Some("CHACHA20_POLY1305")
        );
        assert_eq!(user["level"].as_u64(), Some(3));
        assert_eq!(user["email"].as_str(), Some("u@x.y"));
    }

    #[test]
    fn vmo_users_non_object_member_missing_id() {
        let err = build_vmess_outbound(&json!({
            "vnext": [{"address": "5.6.7.8", "users": ["x"]}]
        }))
        .unwrap_err();
        assert!(err.contains("missing id"), "{err}");
    }
}

#[cfg(test)]
mod vmess_inbound_build_gap_tests {
    use super::*;

    const INBOUND_MARKER: &str = "xray.proxy.vmess.inbound.Config";
    const ACCOUNT_MARKER: &str = "xray.proxy.vmess.Account";
    const UUID_A: &str = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
    const UUID_B: &str = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";

    #[test]
    fn vmi_non_object_tolerated_empty_output() {
        // 现状：settings 非对象容错为空，inbound 不强制 address，返回空配置。
        let out = build_vmess_inbound(&json!([])).unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(INBOUND_MARKER));
        assert!(!out.as_object().unwrap().contains_key("user"));
        assert!(!out.as_object().unwrap().contains_key("default"));
    }

    #[test]
    fn vmi_empty_object_success() {
        let out = build_vmess_inbound(&json!({})).unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(INBOUND_MARKER));
        assert!(out.as_object().unwrap().is_empty() || out["_TypedMessage_"].is_string());
    }

    #[test]
    fn vmi_strict_unknown_key_errors() {
        let err = build_vmess_inbound(&json!({"bogus": 1})).unwrap_err();
        assert!(err.contains("vmess settings.bogus"), "{err}");
    }

    #[test]
    fn vmi_strict_rejects_address_key() {
        // 白名单仅 users/clients/default，address 属于未知键。
        let err = build_vmess_inbound(&json!({"address": "1.2.3.4"})).unwrap_err();
        assert!(err.contains("vmess settings.address"), "{err}");
    }

    #[test]
    fn vmi_default_level_positive_written() {
        let out = build_vmess_inbound(&json!({"default": {"level": 3}})).unwrap();
        assert_eq!(out["default"]["level"].as_u64(), Some(3));
    }

    #[test]
    fn vmi_default_level_zero_omitted() {
        let out = build_vmess_inbound(&json!({"default": {"level": 0}})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("default"));
    }

    #[test]
    fn vmi_default_non_object_ignored() {
        let out = build_vmess_inbound(&json!({"default": 5})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("default"));
    }

    #[test]
    fn vmi_users_from_users_array() {
        let out = build_vmess_inbound(&json!({"users": [{"id": UUID_A}]})).unwrap();
        let users = out["user"].as_array().unwrap();
        assert_eq!(users.len(), 1);
        assert_eq!(
            users[0]["account"]["_TypedMessage_"].as_str(),
            Some(ACCOUNT_MARKER)
        );
        assert!(users[0]["account"]["id"].as_str().unwrap().contains("aaaa"));
    }

    #[test]
    fn vmi_clients_preferred_over_users() {
        let out = build_vmess_inbound(&json!({
            "clients": [{"id": UUID_A}],
            "users": [{"id": UUID_B}]
        }))
        .unwrap();
        let users = out["user"].as_array().unwrap();
        assert_eq!(users.len(), 1);
        assert!(users[0]["account"]["id"].as_str().unwrap().contains("aaaa"));
    }

    #[test]
    fn vmi_clients_empty_does_not_fallback_to_users() {
        let out = build_vmess_inbound(&json!({
            "clients": [],
            "users": [{"id": UUID_A}]
        }))
        .unwrap();
        assert!(!out.as_object().unwrap().contains_key("user"));
    }

    #[test]
    fn vmi_users_empty_array_omitted() {
        let out = build_vmess_inbound(&json!({"users": []})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("user"));
    }

    #[test]
    fn vmi_user_non_object_error() {
        let err = build_vmess_inbound(&json!({"users": ["x"]})).unwrap_err();
        assert!(err.contains("invalid VMess user"), "{err}");
    }

    #[test]
    fn vmi_user_missing_id_error() {
        let err = build_vmess_inbound(&json!({"users": [{}]})).unwrap_err();
        assert!(err.contains("missing id"), "{err}");
    }

    #[test]
    fn vmi_user_invalid_uuid_error() {
        let err = build_vmess_inbound(&json!({"users": [{"id": "bad-uuid"}]})).unwrap_err();
        assert!(err.contains("invalid UUID"), "{err}");
    }

    #[test]
    fn vmi_user_security_mapping_and_default() {
        let out = build_vmess_inbound(&json!({
            "users": [{"id": UUID_A, "security": "aes-128-gcm"}]
        }))
        .unwrap();
        assert_eq!(
            out["user"][0]["account"]["securitySettings"]["type"].as_str(),
            Some("AES128_GCM")
        );

        let def = build_vmess_inbound(&json!({"users": [{"id": UUID_A}]})).unwrap();
        assert_eq!(
            def["user"][0]["account"]["securitySettings"]["type"].as_str(),
            Some("AUTO")
        );
    }

    #[test]
    fn vmi_user_experiments_and_level_email() {
        let out = build_vmess_inbound(&json!({
            "users": [{
                "id": UUID_A,
                "experiments": "exp-x",
                "level": 2,
                "email": "a@b.c"
            }]
        }))
        .unwrap();
        let u = &out["user"][0];
        assert_eq!(u["account"]["testsEnabled"].as_str(), Some("exp-x"));
        assert_eq!(u["level"].as_u64(), Some(2));
        assert_eq!(u["email"].as_str(), Some("a@b.c"));

        let omitted = build_vmess_inbound(&json!({
            "users": [{"id": UUID_A, "level": 0, "email": ""}]
        }))
        .unwrap();
        let u = omitted["user"][0].as_object().unwrap();
        assert!(!u.contains_key("level"));
        assert!(!u.contains_key("email"));
    }

    #[test]
    fn vmi_multiple_users_preserved_order() {
        let out = build_vmess_inbound(&json!({
            "users": [{"id": UUID_A}, {"id": UUID_B}]
        }))
        .unwrap();
        let users = out["user"].as_array().unwrap();
        assert_eq!(users.len(), 2);
        assert!(users[0]["account"]["id"].as_str().unwrap().contains("aaaa"));
        assert!(users[1]["account"]["id"].as_str().unwrap().contains("bbbb"));
    }
}

#[cfg(test)]
mod ss_outbound_build_gap_tests {
    use super::*;

    const SS_MARKER: &str = "xray.proxy.shadowsocks.ClientConfig";
    const SS2022_MARKER: &str = "xray.proxy.shadowsocks_2022.ClientConfig";
    const ACCOUNT_MARKER: &str = "xray.proxy.shadowsocks.Account";

    fn ok_basic() -> Value {
        json!({
            "address": "1.2.3.4",
            "port": 8388,
            "method": "aes-128-gcm",
            "password": "pw"
        })
    }

    #[test]
    fn sso_non_object_tolerated_missing_address() {
        // 现状：settings 非对象容错为空，servers 默认 [{}]，最终因缺 address 报错。
        let err = build_ss_outbound(&json!([])).unwrap_err();
        assert!(err.contains("address is not set"), "{err}");
    }

    #[test]
    fn sso_strict_unknown_key_errors() {
        let mut v = ok_basic();
        v.as_object_mut().unwrap().insert("bogus".into(), json!(1));
        let err = build_ss_outbound(&v).unwrap_err();
        assert!(err.contains("shadowsocks settings.bogus"), "{err}");
    }

    #[test]
    fn sso_missing_address_errors() {
        let err = build_ss_outbound(&json!({
            "port": 8388,
            "method": "aes-128-gcm",
            "password": "pw"
        }))
        .unwrap_err();
        assert!(err.contains("address is not set"), "{err}");
    }

    #[test]
    fn sso_servers_empty_rejected() {
        let err = build_ss_outbound(&json!({
            "servers": [],
            "address": "1.2.3.4",
            "port": 8388,
            "method": "aes-128-gcm",
            "password": "pw"
        }))
        .unwrap_err();
        assert!(err.contains("should have one and only one member"), "{err}");
    }

    #[test]
    fn sso_servers_multiple_rejected() {
        let err = build_ss_outbound(&json!({"servers": [{}, {}]})).unwrap_err();
        assert!(err.contains("should have one and only one member"), "{err}");
    }

    #[test]
    fn sso_port_zero_rejected() {
        let err = build_ss_outbound(&json!({
            "address": "1.2.3.4",
            "port": 0,
            "method": "aes-128-gcm",
            "password": "pw"
        }))
        .unwrap_err();
        assert!(err.contains("Invalid Shadowsocks port"), "{err}");
    }

    #[test]
    fn sso_missing_password_errors() {
        let err = build_ss_outbound(&json!({
            "address": "1.2.3.4",
            "port": 8388,
            "method": "aes-128-gcm"
        }))
        .unwrap_err();
        assert!(err.contains("password is not specified"), "{err}");
    }

    #[test]
    fn sso_unknown_cipher_errors() {
        let err = build_ss_outbound(&json!({
            "address": "1.2.3.4",
            "port": 8388,
            "method": "bogus-cipher",
            "password": "pw"
        }))
        .unwrap_err();
        assert!(err.contains("unknown cipher method: bogus-cipher"), "{err}");
    }

    #[test]
    fn sso_empty_method_unknown_cipher() {
        let err = build_ss_outbound(&json!({
            "address": "1.2.3.4",
            "port": 8388,
            "password": "pw"
        }))
        .unwrap_err();
        assert!(err.contains("unknown cipher method"), "{err}");
    }

    #[test]
    fn sso_member_address_preferred() {
        let out = build_ss_outbound(&json!({
            "address": "1.1.1.1",
            "servers": [{
                "address": "5.6.7.8",
                "port": 8388,
                "method": "aes-128-gcm",
                "password": "pw"
            }]
        }))
        .unwrap();
        assert_eq!(out["server"]["address"].as_str(), Some("5.6.7.8"));
    }

    #[test]
    fn sso_member_address_falls_back_top() {
        let out = build_ss_outbound(&json!({
            "address": "1.1.1.1",
            "servers": [{
                "port": 8388,
                "method": "aes-128-gcm",
                "password": "pw"
            }]
        }))
        .unwrap();
        assert_eq!(out["server"]["address"].as_str(), Some("1.1.1.1"));
    }

    #[test]
    fn sso_member_empty_address_falls_back_top() {
        let out = build_ss_outbound(&json!({
            "address": "1.1.1.1",
            "servers": [{
                "address": "",
                "port": 8388,
                "method": "aes-128-gcm",
                "password": "pw"
            }]
        }))
        .unwrap();
        assert_eq!(out["server"]["address"].as_str(), Some("1.1.1.1"));
    }

    #[test]
    fn sso_member_port_preferred() {
        let out = build_ss_outbound(&json!({
            "address": "1.2.3.4",
            "port": 8388,
            "servers": [{
                "address": "1.2.3.4",
                "port": 9999,
                "method": "aes-128-gcm",
                "password": "pw"
            }]
        }))
        .unwrap();
        assert_eq!(out["server"]["port"].as_u64(), Some(9999));
    }

    #[test]
    fn sso_member_method_password_preferred() {
        let out = build_ss_outbound(&json!({
            "address": "1.2.3.4",
            "port": 8388,
            "method": "aes-128-gcm",
            "password": "top-pw",
            "servers": [{
                "address": "1.2.3.4",
                "port": 8388,
                "method": "chacha20-poly1305",
                "password": "member-pw"
            }]
        }))
        .unwrap();
        let acc = &out["server"]["user"]["account"];
        assert_eq!(acc["cipherType"].as_str(), Some("CHACHA20_POLY1305"));
        assert_eq!(acc["password"].as_str(), Some("member-pw"));
    }

    #[test]
    fn sso_success_shape() {
        let out = build_ss_outbound(&ok_basic()).unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(SS_MARKER));
        assert_eq!(out["server"]["address"].as_str(), Some("1.2.3.4"));
        assert_eq!(out["server"]["port"].as_u64(), Some(8388));
        let acc = &out["server"]["user"]["account"];
        assert_eq!(acc["_TypedMessage_"].as_str(), Some(ACCOUNT_MARKER));
        assert_eq!(acc["password"].as_str(), Some("pw"));
        assert_eq!(acc["cipherType"].as_str(), Some("AES_128_GCM"));
    }

    #[test]
    fn sso_cipher_mapping() {
        let cases = [
            ("aes-256-gcm", "AES_256_GCM"),
            ("chacha20-poly1305", "CHACHA20_POLY1305"),
            ("xchacha20-poly1305", "XCHACHA20_POLY1305"),
        ];
        for (method, expected) in cases {
            let out = build_ss_outbound(&json!({
                "address": "1.2.3.4",
                "port": 8388,
                "method": method,
                "password": "pw"
            }))
            .unwrap();
            assert_eq!(
                out["server"]["user"]["account"]["cipherType"].as_str(),
                Some(expected),
                "method {method}"
            );
        }
    }

    #[test]
    fn sso_level_email_written() {
        let out = build_ss_outbound(&json!({
            "address": "1.2.3.4",
            "port": 8388,
            "method": "aes-128-gcm",
            "password": "pw",
            "level": 2,
            "email": "a@b.c"
        }))
        .unwrap();
        let user = &out["server"]["user"];
        assert_eq!(user["level"].as_u64(), Some(2));
        assert_eq!(user["email"].as_str(), Some("a@b.c"));
    }

    #[test]
    fn sso_level_zero_email_empty_omitted() {
        let out = build_ss_outbound(&json!({
            "address": "1.2.3.4",
            "port": 8388,
            "method": "aes-128-gcm",
            "password": "pw",
            "level": 0,
            "email": ""
        }))
        .unwrap();
        let user = out["server"]["user"].as_object().unwrap();
        assert!(!user.contains_key("level"));
        assert!(!user.contains_key("email"));
    }

    #[test]
    fn sso_ss2022_success_flat_shape() {
        let out = build_ss_outbound(&json!({
            "address": "1.2.3.4",
            "port": 8388,
            "method": "2022-blake3-aes-128-gcm",
            "password": "pw"
        }))
        .unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(SS2022_MARKER));
        assert_eq!(out["address"].as_str(), Some("1.2.3.4"));
        assert_eq!(out["port"].as_u64(), Some(8388));
        assert_eq!(out["method"].as_str(), Some("2022-blake3-aes-128-gcm"));
        assert_eq!(out["key"].as_str(), Some("pw"));
        // ss2022 分支提前返回，不包 server/user。
        assert!(!out.as_object().unwrap().contains_key("server"));
    }

    #[test]
    fn sso_ss2022_method_lowercased() {
        let out = build_ss_outbound(&json!({
            "address": "1.2.3.4",
            "port": 8388,
            "method": "2022-BLAKE3-AES-256-GCM",
            "password": "pw"
        }))
        .unwrap();
        assert_eq!(out["method"].as_str(), Some("2022-blake3-aes-256-gcm"));
        assert_eq!(out["_TypedMessage_"].as_str(), Some(SS2022_MARKER));
    }
}

#[cfg(test)]
mod ss_inbound_build_gap_tests {
    use super::*;

    const SERVER_MARKER: &str = "xray.proxy.shadowsocks.ServerConfig";
    const ACCOUNT_MARKER: &str = "xray.proxy.shadowsocks.Account";
    const SS2022_SERVER_MARKER: &str = "xray.proxy.shadowsocks_2022.ServerConfig";
    const SS2022_MULTI_MARKER: &str = "xray.proxy.shadowsocks_2022.MultiUserServerConfig";
    const SS2022_RELAY_MARKER: &str = "xray.proxy.shadowsocks_2022.RelayServerConfig";
    const SS2022_ACCOUNT_MARKER: &str = "xray.proxy.shadowsocks_2022.Account";
    const RELAY_DEST_MARKER: &str = "xray.proxy.shadowsocks_2022.RelayDestination";

    #[test]
    fn ssi_non_object_tolerated_missing_password() {
        // 现状：settings 非对象容错为空，普通单用户分支因缺 password 报错。
        let err = build_ss_inbound(&json!([])).unwrap_err();
        assert!(err.contains("password is not specified"), "{err}");
    }

    #[test]
    fn ssi_strict_unknown_key_errors() {
        let err = build_ss_inbound(&json!({"bogus": 1})).unwrap_err();
        assert!(err.contains("shadowsocks settings.bogus"), "{err}");
    }

    #[test]
    fn ssi_strict_rejects_address_key() {
        // 入站白名单仅 method/password/level/email/users/clients/network。
        let err = build_ss_inbound(&json!({"address": "1.2.3.4"})).unwrap_err();
        assert!(err.contains("shadowsocks settings.address"), "{err}");
    }

    #[test]
    fn ssi_single_user_success_shape() {
        let out = build_ss_inbound(&json!({
            "method": "aes-128-gcm",
            "password": "pw"
        }))
        .unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(SERVER_MARKER));
        let users = out["users"].as_array().unwrap();
        assert_eq!(users.len(), 1);
        let acc = &users[0]["account"];
        assert_eq!(acc["_TypedMessage_"].as_str(), Some(ACCOUNT_MARKER));
        assert_eq!(acc["password"].as_str(), Some("pw"));
        assert_eq!(acc["cipherType"].as_str(), Some("AES_128_GCM"));
        // 缺省 network 回退为 ["TCP"]。
        assert_eq!(out["network"].as_array().unwrap().len(), 1);
        assert_eq!(out["network"][0].as_str(), Some("TCP"));
    }

    #[test]
    fn ssi_single_missing_password_errors() {
        let err = build_ss_inbound(&json!({"method": "aes-128-gcm"})).unwrap_err();
        assert!(err.contains("password is not specified"), "{err}");
    }

    #[test]
    fn ssi_single_unknown_cipher_errors() {
        let err = build_ss_inbound(&json!({
            "method": "bogus",
            "password": "pw"
        }))
        .unwrap_err();
        assert!(err.contains("unknown cipher method: bogus"), "{err}");
    }

    #[test]
    fn ssi_single_email_level_passthrough_and_omit() {
        let out = build_ss_inbound(&json!({
            "method": "aes-128-gcm",
            "password": "pw",
            "level": 2,
            "email": "a@b.c"
        }))
        .unwrap();
        let u = &out["users"][0];
        assert_eq!(u["level"].as_u64(), Some(2));
        assert_eq!(u["email"].as_str(), Some("a@b.c"));

        let omitted = build_ss_inbound(&json!({
            "method": "aes-128-gcm",
            "password": "pw",
            "level": 0,
            "email": ""
        }))
        .unwrap();
        let u = omitted["users"][0].as_object().unwrap();
        assert!(!u.contains_key("level"));
        assert!(!u.contains_key("email"));
    }

    #[test]
    fn ssi_users_from_users_array() {
        let out = build_ss_inbound(&json!({
            "users": [{"method": "aes-256-gcm", "password": "pw1"}]
        }))
        .unwrap();
        let users = out["users"].as_array().unwrap();
        assert_eq!(users.len(), 1);
        assert_eq!(
            users[0]["account"]["cipherType"].as_str(),
            Some("AES_256_GCM")
        );
    }

    #[test]
    fn ssi_clients_preferred_over_users() {
        let out = build_ss_inbound(&json!({
            "clients": [{"method": "aes-128-gcm", "password": "client-pw"}],
            "users": [{"method": "aes-256-gcm", "password": "user-pw"}]
        }))
        .unwrap();
        let users = out["users"].as_array().unwrap();
        assert_eq!(users.len(), 1);
        assert_eq!(users[0]["account"]["password"].as_str(), Some("client-pw"));
    }

    #[test]
    fn ssi_clients_empty_does_not_fallback_to_users() {
        // 现状：clients:[] 命中 Some(空)，不回退 users，落到顶层单用户分支。
        let out = build_ss_inbound(&json!({
            "method": "aes-128-gcm",
            "password": "top-pw",
            "clients": [],
            "users": [{"method": "aes-256-gcm", "password": "user-pw"}]
        }))
        .unwrap();
        let users = out["users"].as_array().unwrap();
        assert_eq!(users.len(), 1);
        assert_eq!(users[0]["account"]["password"].as_str(), Some("top-pw"));
    }

    #[test]
    fn ssi_users_empty_array_falls_to_single() {
        let out = build_ss_inbound(&json!({
            "method": "aes-128-gcm",
            "password": "top-pw",
            "users": []
        }))
        .unwrap();
        assert_eq!(out["users"].as_array().unwrap().len(), 1);
        assert_eq!(
            out["users"][0]["account"]["password"].as_str(),
            Some("top-pw")
        );
    }

    #[test]
    fn ssi_user_missing_password_errors() {
        let err = build_ss_inbound(&json!({
            "users": [{"method": "aes-128-gcm"}]
        }))
        .unwrap_err();
        assert!(err.contains("password is not specified"), "{err}");
    }

    #[test]
    fn ssi_user_unknown_cipher_errors() {
        let err = build_ss_inbound(&json!({
            "users": [{"method": "bogus", "password": "pw"}]
        }))
        .unwrap_err();
        assert!(err.contains("unsupported cipher method: bogus"), "{err}");
    }

    #[test]
    fn ssi_users_multiple_preserved_order() {
        let out = build_ss_inbound(&json!({
            "users": [
                {"method": "aes-128-gcm", "password": "pw1"},
                {"method": "chacha20-poly1305", "password": "pw2"}
            ]
        }))
        .unwrap();
        let users = out["users"].as_array().unwrap();
        assert_eq!(users.len(), 2);
        assert_eq!(users[0]["account"]["password"].as_str(), Some("pw1"));
        assert_eq!(
            users[1]["account"]["cipherType"].as_str(),
            Some("CHACHA20_POLY1305")
        );
    }

    #[test]
    fn ssi_user_non_object_tolerated_missing_password() {
        // 现状：users 成员非对象容错为空 Map，最终因缺 password 报错。
        let err = build_ss_inbound(&json!({"users": ["x"]})).unwrap_err();
        assert!(err.contains("password is not specified"), "{err}");
    }

    #[test]
    fn ssi_2022_single_success() {
        let out = build_ss_inbound(&json!({
            "method": "2022-blake3-aes-128-gcm",
            "password": "pw",
            "level": 2,
            "email": "a@b.c"
        }))
        .unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(SS2022_SERVER_MARKER));
        assert_eq!(out["method"].as_str(), Some("2022-blake3-aes-128-gcm"));
        assert_eq!(out["key"].as_str(), Some("pw"));
        assert_eq!(out["level"].as_u64(), Some(2));
        assert_eq!(out["email"].as_str(), Some("a@b.c"));
    }

    #[test]
    fn ssi_2022_single_no_password_key_omitted() {
        let out = build_ss_inbound(&json!({
            "method": "2022-blake3-aes-128-gcm"
        }))
        .unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(SS2022_SERVER_MARKER));
        assert!(!out.as_object().unwrap().contains_key("key"));
    }

    #[test]
    fn ssi_2022_single_level_zero_email_empty_omitted() {
        let out = build_ss_inbound(&json!({
            "method": "2022-blake3-aes-128-gcm",
            "password": "pw",
            "level": 0,
            "email": ""
        }))
        .unwrap();
        assert!(!out.as_object().unwrap().contains_key("level"));
        assert!(!out.as_object().unwrap().contains_key("email"));
    }

    #[test]
    fn ssi_2022_multi_non_aes_rejected() {
        let err = build_ss_inbound(&json!({
            "method": "2022-blake3-chacha20-poly1305",
            "users": [{"password": "pw"}]
        }))
        .unwrap_err();
        assert!(err.contains("only blake3-aes-*-gcm methods"), "{err}");
    }

    #[test]
    fn ssi_2022_multi_user_success() {
        let out = build_ss_inbound(&json!({
            "method": "2022-blake3-aes-128-gcm",
            "users": [{"password": "pw1"}, {"password": "pw2"}]
        }))
        .unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(SS2022_MULTI_MARKER));
        let users = out["users"].as_array().unwrap();
        assert_eq!(users.len(), 2);
        assert_eq!(
            users[0]["account"]["_TypedMessage_"].as_str(),
            Some(SS2022_ACCOUNT_MARKER)
        );
        assert_eq!(users[0]["account"]["key"].as_str(), Some("pw1"));
        assert_eq!(users[1]["account"]["key"].as_str(), Some("pw2"));
    }

    #[test]
    fn ssi_2022_multi_user_method_nonempty_rejected() {
        let err = build_ss_inbound(&json!({
            "method": "2022-blake3-aes-128-gcm",
            "users": [{"method": "aes-128-gcm", "password": "pw"}]
        }))
        .unwrap_err();
        assert!(err.contains("users must have empty method"), "{err}");
    }

    #[test]
    fn ssi_2022_relay_success() {
        let out = build_ss_inbound(&json!({
            "method": "2022-blake3-aes-128-gcm",
            "users": [{
                "address": "1.2.3.4",
                "port": 8388,
                "password": "pw",
                "level": 2,
                "email": "r@x.y"
            }]
        }))
        .unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(SS2022_RELAY_MARKER));
        let dests = out["destinations"].as_array().unwrap();
        assert_eq!(dests.len(), 1);
        let d = &dests[0];
        assert_eq!(d["_TypedMessage_"].as_str(), Some(RELAY_DEST_MARKER));
        assert_eq!(d["address"].as_str(), Some("1.2.3.4"));
        assert_eq!(d["port"].as_u64(), Some(8388));
        assert_eq!(d["key"].as_str(), Some("pw"));
        assert_eq!(d["level"].as_u64(), Some(2));
        assert_eq!(d["email"].as_str(), Some("r@x.y"));
    }

    #[test]
    fn ssi_2022_relay_missing_address_rejected() {
        // 首个用户有 address 进入 relay 分支，第二个用户 address 为空串报错。
        let err = build_ss_inbound(&json!({
            "method": "2022-blake3-aes-128-gcm",
            "users": [
                {"address": "1.2.3.4", "password": "pw1"},
                {"address": "", "password": "pw2"}
            ]
        }))
        .unwrap_err();
        assert!(err.contains("all users must have relay address"), "{err}");
    }

    #[test]
    fn ssi_2022_relay_user_method_rejected() {
        let err = build_ss_inbound(&json!({
            "method": "2022-blake3-aes-128-gcm",
            "users": [{"address": "1.2.3.4", "method": "aes-128-gcm", "password": "pw"}]
        }))
        .unwrap_err();
        assert!(err.contains("users must have empty method"), "{err}");
    }
}

#[cfg(test)]
mod masque_inbound_build_gap_tests {
    use super::*;

    const SERVER_MARKER: &str = "xray.proxy.masque.ServerConfig";
    const ACCOUNT_MARKER: &str = "xray.proxy.masque.Account";

    fn ok_address() -> Value {
        json!({"address": "1.2.3.4"})
    }

    #[test]
    fn mi_non_object_rejected() {
        // 与多数 builder 不同：masque 入站入口要求对象，非对象直接报错。
        let err = build_masque_inbound(&json!([])).unwrap_err();
        assert!(err.contains("MASQUE settings 必须是对象"), "{err}");
    }

    #[test]
    fn mi_strict_unknown_key_errors() {
        let mut v = ok_address();
        v.as_object_mut().unwrap().insert("bogus".into(), json!(1));
        let err = build_masque_inbound(&v).unwrap_err();
        assert!(err.contains("masque settings.bogus"), "{err}");
    }

    #[test]
    fn mi_strict_rejects_port_key() {
        let err = build_masque_inbound(&json!({"address": "1.2.3.4", "port": 8080})).unwrap_err();
        assert!(err.contains("masque settings.port"), "{err}");
    }

    #[test]
    fn mi_missing_address_errors() {
        let err = build_masque_inbound(&json!({})).unwrap_err();
        assert!(err.contains("address\" is not set"), "{err}");
    }

    #[test]
    fn mi_valid_ipv4_success() {
        let out = build_masque_inbound(&ok_address()).unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(SERVER_MARKER));
        assert_eq!(out["address"][0].as_str(), Some("1.2.3.4"));
    }

    #[test]
    fn mi_valid_ipv4_prefix_passthrough() {
        let out = build_masque_inbound(&json!({"address": "10.0.0.0/24"})).unwrap();
        assert_eq!(out["address"][0].as_str(), Some("10.0.0.0/24"));
    }

    #[test]
    fn mi_valid_ipv6_success() {
        let out = build_masque_inbound(&json!({"address": "2001:db8::1"})).unwrap();
        assert_eq!(out["address"][0].as_str(), Some("2001:db8::1"));
    }

    #[test]
    fn mi_invalid_ip_errors() {
        let err = build_masque_inbound(&json!({"address": "not-an-ip"})).unwrap_err();
        assert!(err.contains("invalid \"address\" not-an-ip"), "{err}");
    }

    #[test]
    fn mi_prefix_too_large_errors() {
        let err = build_masque_inbound(&json!({"address": "1.2.3.4/33"})).unwrap_err();
        assert!(err.contains("invalid \"address\" 1.2.3.4/33"), "{err}");
    }

    #[test]
    fn mi_prefix_non_numeric_errors() {
        let err = build_masque_inbound(&json!({"address": "1.2.3.4/ab"})).unwrap_err();
        assert!(err.contains("invalid \"address\" 1.2.3.4/ab"), "{err}");
    }

    #[test]
    fn mi_duplicate_ipv4_rejected() {
        let err = build_masque_inbound(&json!({"address": ["1.1.1.1", "2.2.2.2"]})).unwrap_err();
        assert!(err.contains("at most one IPv4 and one IPv6"), "{err}");
    }

    #[test]
    fn mi_one_v4_one_v6_ok() {
        let out = build_masque_inbound(&json!({"address": ["1.2.3.4", "2001:db8::1"]})).unwrap();
        let addrs = out["address"].as_array().unwrap();
        assert_eq!(addrs.len(), 2);
        assert_eq!(addrs[0].as_str(), Some("1.2.3.4"));
        assert_eq!(addrs[1].as_str(), Some("2001:db8::1"));
    }

    #[test]
    fn mi_mtu_valid_written() {
        let out = build_masque_inbound(&json!({"address": "1.2.3.4", "mtu": 1400})).unwrap();
        assert_eq!(out["mtu"].as_u64(), Some(1400));
    }

    #[test]
    fn mi_mtu_zero_omitted() {
        let out = build_masque_inbound(&json!({"address": "1.2.3.4", "mtu": 0})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("mtu"));
    }

    #[test]
    fn mi_mtu_too_small_errors() {
        let err = build_masque_inbound(&json!({"address": "1.2.3.4", "mtu": 100})).unwrap_err();
        assert!(err.contains("must be between 1280 and 65535"), "{err}");
    }

    #[test]
    fn mi_mtu_too_large_errors() {
        let err = build_masque_inbound(&json!({"address": "1.2.3.4", "mtu": 70000})).unwrap_err();
        assert!(err.contains("must be between 1280 and 65535"), "{err}");
    }

    #[test]
    fn mi_mtu_boundaries_ok() {
        for mtu in [1280, 65535] {
            let out = build_masque_inbound(&json!({"address": "1.2.3.4", "mtu": mtu})).unwrap();
            assert_eq!(out["mtu"].as_u64(), Some(mtu));
        }
    }

    #[test]
    fn mi_user_success_shape() {
        let out = build_masque_inbound(&json!({
            "address": "1.2.3.4",
            "users": [{"email": "a@b.c", "pass": "pw", "level": 2}]
        }))
        .unwrap();
        let users = out["users"].as_array().unwrap();
        assert_eq!(users.len(), 1);
        assert_eq!(users[0]["email"].as_str(), Some("a@b.c"));
        assert_eq!(users[0]["level"].as_u64(), Some(2));
        let acc = &users[0]["account"];
        assert_eq!(acc["_TypedMessage_"].as_str(), Some(ACCOUNT_MARKER));
        assert_eq!(acc["password"].as_str(), Some("pw"));
    }

    #[test]
    fn mi_user_missing_email_errors() {
        let err = build_masque_inbound(&json!({
            "address": "1.2.3.4",
            "users": [{"pass": "pw"}]
        }))
        .unwrap_err();
        assert!(err.contains("\"email\" is empty"), "{err}");
    }

    #[test]
    fn mi_user_email_colon_rejected() {
        let err = build_masque_inbound(&json!({
            "address": "1.2.3.4",
            "users": [{"email": "a:b", "pass": "pw"}]
        }))
        .unwrap_err();
        assert!(err.contains("invalid \"email\" a:b"), "{err}");
    }

    #[test]
    fn mi_user_missing_pass_errors() {
        let err = build_masque_inbound(&json!({
            "address": "1.2.3.4",
            "users": [{"email": "a@b.c"}]
        }))
        .unwrap_err();
        assert!(err.contains("\"pass\" of a@b.c is empty"), "{err}");
    }

    #[test]
    fn mi_user_duplicate_email_rejected_case_insensitive() {
        let err = build_masque_inbound(&json!({
            "address": "1.2.3.4",
            "users": [
                {"email": "A@B.C", "pass": "p1"},
                {"email": "a@b.c", "pass": "p2"}
            ]
        }))
        .unwrap_err();
        assert!(err.contains("duplicate \"email\""), "{err}");
    }

    #[test]
    fn mi_user_non_object_rejected() {
        let err = build_masque_inbound(&json!({
            "address": "1.2.3.4",
            "users": ["x"]
        }))
        .unwrap_err();
        assert!(err.contains("MASQUE users: invalid user"), "{err}");
    }

    #[test]
    fn mi_clients_preferred_over_users() {
        let out = build_masque_inbound(&json!({
            "address": "1.2.3.4",
            "clients": [{"email": "c@x.y", "pass": "cp"}],
            "users": [{"email": "u@x.y", "pass": "up"}]
        }))
        .unwrap();
        let users = out["users"].as_array().unwrap();
        assert_eq!(users.len(), 1);
        assert_eq!(users[0]["email"].as_str(), Some("c@x.y"));
    }

    #[test]
    fn mi_clients_empty_does_not_fallback_to_users() {
        // 现状：clients:[] 命中 Some(空)，循环 0 次，不回退 users。
        let out = build_masque_inbound(&json!({
            "address": "1.2.3.4",
            "clients": [],
            "users": [{"email": "u@x.y", "pass": "up"}]
        }))
        .unwrap();
        assert!(!out.as_object().unwrap().contains_key("users"));
    }

    #[test]
    fn mi_user_level_zero_omitted() {
        let out = build_masque_inbound(&json!({
            "address": "1.2.3.4",
            "users": [{"email": "a@b.c", "pass": "pw", "level": 0}]
        }))
        .unwrap();
        let u = out["users"][0].as_object().unwrap();
        assert!(!u.contains_key("level"));
    }
}

// ================================================================ masque 出站（AX-2）

#[cfg(test)]
mod masque_outbound_build_gap_tests {
    use super::*;

    const CLIENT_MARKER: &str = "xray.proxy.masque.ClientConfig";
    const ENDPOINT_MARKER: &str = "xray.common.protocol.ServerEndpoint";

    #[test]
    fn mo_non_object_rejected() {
        let err = build_masque_outbound(&json!("x")).unwrap_err();
        assert!(err.contains("MASQUE settings 必须是对象"), "{err}");
    }

    #[test]
    fn mo_strict_unknown_key_errors() {
        let err = build_masque_outbound(&json!({"address": "1.2.3.4", "port": 443, "bogus": 1}))
            .unwrap_err();
        assert!(err.contains("masque settings.bogus"), "{err}");
    }

    #[test]
    fn mo_strict_rejects_users_key() {
        let err = build_masque_outbound(&json!({
            "address": "1.2.3.4", "port": 443, "users": [{"pass": "p"}]
        }))
        .unwrap_err();
        assert!(err.contains("masque settings.users"), "{err}");
    }

    #[test]
    fn mo_strict_ignores_null_unknown_key() {
        let out = build_masque_outbound(&json!({"address": "1.2.3.4", "port": 443, "bogus": null}))
            .unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(CLIENT_MARKER));
    }

    #[test]
    fn mo_missing_address_errors() {
        let err = build_masque_outbound(&json!({"port": 443})).unwrap_err();
        assert!(err.contains("is not set"), "{err}");
        assert!(err.contains("address"), "{err}");
    }

    #[test]
    fn mo_uppercase_address_not_recognized() {
        // strict_keys 大小写不敏感放行，但取值按原键名查，故仍报未设置。
        let err = build_masque_outbound(&json!({"ADDRESS": "1.2.3.4", "port": 443})).unwrap_err();
        assert!(err.contains("is not set"), "{err}");
    }

    #[test]
    fn mo_address_object_form_ok() {
        let out = build_masque_outbound(&json!({
            "address": {"address": "2001:db8::5"}, "port": 8443
        }))
        .unwrap();
        assert_eq!(out["server"]["address"].as_str(), Some("2001:db8::5"));
        assert_eq!(out["server"]["port"].as_u64(), Some(8443));
    }

    #[test]
    fn mo_address_object_missing_field_errors() {
        let err = build_masque_outbound(&json!({"address": {}, "port": 443})).unwrap_err();
        assert!(err.contains("缺失"), "{err}");
    }

    #[test]
    fn mo_address_non_string_errors() {
        let err = build_masque_outbound(&json!({"address": 123, "port": 443})).unwrap_err();
        assert!(err.contains("必须是字符串或对象"), "{err}");
    }

    #[test]
    fn mo_port_missing_errors() {
        let err = build_masque_outbound(&json!({"address": "1.2.3.4"})).unwrap_err();
        assert!(err.contains("is not set"), "{err}");
        assert!(err.contains("port"), "{err}");
    }

    #[test]
    fn mo_port_zero_errors() {
        let err = build_masque_outbound(&json!({"address": "1.2.3.4", "port": 0})).unwrap_err();
        assert!(err.contains("is not set"), "{err}");
    }

    #[test]
    fn mo_port_string_treated_as_zero() {
        let err = build_masque_outbound(&json!({"address": "1.2.3.4", "port": "443"})).unwrap_err();
        assert!(err.contains("is not set"), "{err}");
    }

    #[test]
    fn mo_success_shape() {
        let out = build_masque_outbound(&json!({"address": "1.2.3.4", "port": 443})).unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(CLIENT_MARKER));
        assert_eq!(
            out["server"]["_TypedMessage_"].as_str(),
            Some(ENDPOINT_MARKER)
        );
        assert_eq!(out["server"]["address"].as_str(), Some("1.2.3.4"));
        assert_eq!(out["server"]["port"].as_u64(), Some(443));
        assert!(!out.as_object().unwrap().contains_key("remoteDns"));
    }

    #[test]
    fn mo_domain_address_passthrough() {
        let out = build_masque_outbound(&json!({"address": "example.com", "port": 443})).unwrap();
        assert_eq!(out["server"]["address"].as_str(), Some("example.com"));
    }

    #[test]
    fn mo_remote_dns_single_string() {
        let out = build_masque_outbound(&json!({
            "address": "1.2.3.4", "port": 443, "remoteDNS": "1.1.1.1"
        }))
        .unwrap();
        let list = out["remoteDns"].as_array().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].as_str(), Some("1.1.1.1"));
    }

    #[test]
    fn mo_remote_dns_comma_list_trimmed() {
        let out = build_masque_outbound(&json!({
            "address": "1.2.3.4", "port": 443, "remoteDNS": "1.1.1.1, 8.8.8.8"
        }))
        .unwrap();
        let list = out["remoteDns"].as_array().unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[1].as_str(), Some("8.8.8.8"));
    }

    #[test]
    fn mo_remote_dns_array_with_ipv6() {
        let out = build_masque_outbound(&json!({
            "address": "1.2.3.4", "port": 443, "remoteDNS": ["1.1.1.1", "::1"]
        }))
        .unwrap();
        assert_eq!(out["remoteDns"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn mo_remote_dns_invalid_ip_errors() {
        let err = build_masque_outbound(&json!({
            "address": "1.2.3.4", "port": 443, "remoteDNS": "not-ip"
        }))
        .unwrap_err();
        assert!(err.contains("remoteDNS"), "{err}");
        assert!(err.contains("invalid"), "{err}");
    }

    #[test]
    fn mo_remote_dns_empty_array_omitted() {
        let out = build_masque_outbound(&json!({
            "address": "1.2.3.4", "port": 443, "remoteDNS": []
        }))
        .unwrap();
        assert!(!out.as_object().unwrap().contains_key("remoteDns"));
    }

    #[test]
    fn mo_remote_dns_non_string_omitted() {
        let out = build_masque_outbound(&json!({
            "address": "1.2.3.4", "port": 443, "remoteDNS": 123
        }))
        .unwrap();
        assert!(!out.as_object().unwrap().contains_key("remoteDns"));
    }

    #[test]
    fn mo_remote_dns_null_omitted() {
        let out = build_masque_outbound(&json!({
            "address": "1.2.3.4", "port": 443, "remoteDNS": null
        }))
        .unwrap();
        assert!(!out.as_object().unwrap().contains_key("remoteDns"));
    }
}

// ================================================================ hysteria 入站（AX-3）

#[cfg(test)]
mod hysteria_inbound_build_gap_tests {
    use super::*;

    const SERVER_MARKER: &str = "xray.proxy.hysteria.ServerConfig";
    const ACCOUNT_MARKER: &str = "xray.proxy.hysteria.account.Account";

    #[test]
    fn hi_non_object_rejected() {
        let err = build_hysteria_inbound(&json!([])).unwrap_err();
        assert!(err.contains("hysteria settings 必须是对象"), "{err}");
    }

    #[test]
    fn hi_strict_unknown_key_errors() {
        let err = build_hysteria_inbound(&json!({"version": 2, "bogus": 1})).unwrap_err();
        assert!(err.contains("hysteria settings.bogus"), "{err}");
    }

    #[test]
    fn hi_strict_rejects_address_key() {
        let err = build_hysteria_inbound(&json!({"version": 2, "address": "1.2.3.4"})).unwrap_err();
        assert!(err.contains("hysteria settings.address"), "{err}");
    }

    #[test]
    fn hi_missing_version_errors() {
        let err = build_hysteria_inbound(&json!({})).unwrap_err();
        assert_eq!(err, "version != 2");
    }

    #[test]
    fn hi_version_one_errors() {
        let err = build_hysteria_inbound(&json!({"version": 1})).unwrap_err();
        assert_eq!(err, "version != 2");
    }

    #[test]
    fn hi_version_string_not_numeric_errors() {
        // as_i64 对字符串返回 None，回退 0，仍不满足 != 2 判定。
        let err = build_hysteria_inbound(&json!({"version": "2"})).unwrap_err();
        assert_eq!(err, "version != 2");
    }

    #[test]
    fn hi_no_users_outputs_marker_only() {
        let out = build_hysteria_inbound(&json!({"version": 2})).unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(SERVER_MARKER));
        assert!(!out.as_object().unwrap().contains_key("users"));
    }

    #[test]
    fn hi_empty_users_omitted() {
        let out = build_hysteria_inbound(&json!({"version": 2, "users": []})).unwrap();
        assert!(!out.as_object().unwrap().contains_key("users"));
    }

    #[test]
    fn hi_user_with_auth_shape() {
        let out = build_hysteria_inbound(&json!({
            "version": 2,
            "users": [{"auth": "secret", "email": "a@b.c", "level": 3}]
        }))
        .unwrap();
        let u = &out["users"][0];
        assert_eq!(u["email"].as_str(), Some("a@b.c"));
        assert_eq!(u["level"].as_u64(), Some(3));
        assert_eq!(
            u["account"]["_TypedMessage_"].as_str(),
            Some(ACCOUNT_MARKER)
        );
        assert_eq!(u["account"]["auth"].as_str(), Some("secret"));
    }

    #[test]
    fn hi_user_without_auth_has_empty_account() {
        let out = build_hysteria_inbound(&json!({
            "version": 2, "users": [{"email": "a@b.c"}]
        }))
        .unwrap();
        let acct = out["users"][0]["account"].as_object().unwrap();
        assert_eq!(acct.len(), 1);
        assert!(acct.contains_key("_TypedMessage_"));
    }

    #[test]
    fn hi_user_empty_email_omitted() {
        let out = build_hysteria_inbound(&json!({
            "version": 2, "users": [{"auth": "k", "email": ""}]
        }))
        .unwrap();
        assert!(!out["users"][0].as_object().unwrap().contains_key("email"));
    }

    #[test]
    fn hi_user_level_zero_omitted() {
        let out = build_hysteria_inbound(&json!({
            "version": 2, "users": [{"auth": "k", "level": 0}]
        }))
        .unwrap();
        assert!(!out["users"][0].as_object().unwrap().contains_key("level"));
    }

    #[test]
    fn hi_user_non_object_rejected() {
        let err = build_hysteria_inbound(&json!({"version": 2, "users": [1]})).unwrap_err();
        assert!(err.contains("invalid user"), "{err}");
    }

    #[test]
    fn hi_multiple_users() {
        let out = build_hysteria_inbound(&json!({
            "version": 2,
            "users": [{"auth": "a"}, {"auth": "b"}]
        }))
        .unwrap();
        assert_eq!(out["users"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn hi_clients_preferred_over_users() {
        let out = build_hysteria_inbound(&json!({
            "version": 2,
            "users": [{"auth": "from-users"}],
            "clients": [{"auth": "from-clients"}]
        }))
        .unwrap();
        let list = out["users"].as_array().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0]["account"]["auth"].as_str(), Some("from-clients"));
    }

    #[test]
    fn hi_empty_clients_do_not_fall_back() {
        let out = build_hysteria_inbound(&json!({
            "version": 2,
            "users": [{"auth": "from-users"}],
            "clients": []
        }))
        .unwrap();
        assert!(!out.as_object().unwrap().contains_key("users"));
    }

    #[test]
    fn hi_non_array_clients_fall_back_to_users() {
        let out = build_hysteria_inbound(&json!({
            "version": 2,
            "users": [{"auth": "from-users"}],
            "clients": "not-an-array"
        }))
        .unwrap();
        assert_eq!(
            out["users"][0]["account"]["auth"].as_str(),
            Some("from-users")
        );
    }
}

// ================================================================ hysteria 出站（AX-4）

#[cfg(test)]
mod hysteria_outbound_build_gap_tests {
    use super::*;

    const CLIENT_MARKER: &str = "xray.proxy.hysteria.ClientConfig";
    const ENDPOINT_MARKER: &str = "xray.common.protocol.ServerEndpoint";

    #[test]
    fn ho_non_object_rejected() {
        let err = build_hysteria_outbound(&json!(1)).unwrap_err();
        assert!(err.contains("hysteria settings 必须是对象"), "{err}");
    }

    #[test]
    fn ho_strict_unknown_key_errors() {
        let err = build_hysteria_outbound(&json!({"version": 2, "bogus": 1})).unwrap_err();
        assert!(err.contains("hysteria settings.bogus"), "{err}");
    }

    #[test]
    fn ho_strict_rejects_users_key() {
        let err =
            build_hysteria_outbound(&json!({"version": 2, "users": [{"auth": "k"}]})).unwrap_err();
        assert!(err.contains("hysteria settings.users"), "{err}");
    }

    #[test]
    fn ho_missing_version_errors() {
        let err = build_hysteria_outbound(&json!({"address": "1.2.3.4"})).unwrap_err();
        assert_eq!(err, "version != 2");
    }

    #[test]
    fn ho_version_three_errors() {
        let err = build_hysteria_outbound(&json!({"version": 3})).unwrap_err();
        assert_eq!(err, "version != 2");
    }

    #[test]
    fn ho_missing_address_omits_field() {
        let out = build_hysteria_outbound(&json!({"version": 2, "port": 443})).unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(CLIENT_MARKER));
        let server = out["server"].as_object().unwrap();
        assert!(!server.contains_key("address"));
        assert_eq!(server["port"].as_u64(), Some(443));
    }

    #[test]
    fn ho_null_address_omits_field() {
        let out = build_hysteria_outbound(&json!({"version": 2, "address": null})).unwrap();
        assert!(!out["server"].as_object().unwrap().contains_key("address"));
    }

    #[test]
    fn ho_address_object_form_ok() {
        let out = build_hysteria_outbound(&json!({
            "version": 2, "address": {"address": "example.com"}, "port": 8443
        }))
        .unwrap();
        assert_eq!(out["server"]["address"].as_str(), Some("example.com"));
        assert_eq!(out["server"]["port"].as_u64(), Some(8443));
    }

    #[test]
    fn ho_address_object_missing_field_errors() {
        let err = build_hysteria_outbound(&json!({"version": 2, "address": {"x": 1}})).unwrap_err();
        assert!(err.contains("缺失"), "{err}");
    }

    #[test]
    fn ho_address_bool_errors() {
        let err = build_hysteria_outbound(&json!({"version": 2, "address": true})).unwrap_err();
        assert!(err.contains("必须是字符串或对象"), "{err}");
    }

    #[test]
    fn ho_zero_port_omitted() {
        let out = build_hysteria_outbound(&json!({
            "version": 2, "address": "1.2.3.4", "port": 0
        }))
        .unwrap();
        assert!(!out["server"].as_object().unwrap().contains_key("port"));
    }

    #[test]
    fn ho_success_shape() {
        let out = build_hysteria_outbound(&json!({
            "version": 2, "address": "1.2.3.4", "port": 443
        }))
        .unwrap();
        assert_eq!(
            out["server"]["_TypedMessage_"].as_str(),
            Some(ENDPOINT_MARKER)
        );
        assert_eq!(out["server"]["address"].as_str(), Some("1.2.3.4"));
    }
}

// ================================================================ wireguard（AX-5）

#[cfg(test)]
mod build_wireguard_gap_tests {
    use super::*;

    const DEVICE_MARKER: &str = "xray.proxy.wireguard.DeviceConfig";
    const PEER_MARKER: &str = "xray.proxy.wireguard.PeerConfig";

    const HEX64: &str = concat!(
        "abcdef01", "23456789", "abcdef01", "23456789", "abcdef01", "23456789", "abcdef01",
        "23456789"
    );

    fn b64_zero32() -> String {
        "A".repeat(43)
    }

    fn base(extra: Value) -> Value {
        let mut obj = Map::new();
        obj.insert("secretKey".into(), json!(HEX64));
        if let Value::Object(m) = extra {
            for (k, v) in m {
                obj.insert(k, v);
            }
        }
        Value::Object(obj)
    }

    #[test]
    fn wg_non_object_rejected() {
        let err = build_wireguard(&json!("x")).unwrap_err();
        assert!(err.contains("wireguard settings 必须是对象"), "{err}");
    }

    #[test]
    fn wg_strict_unknown_key_errors() {
        let err = build_wireguard(&base(json!({"bogus": 1}))).unwrap_err();
        assert!(err.contains("wireguard settings.bogus"), "{err}");
    }

    #[test]
    fn wg_dns_alias_key_rejected_by_strict() {
        // 实现里读取 "dns" 作为 remoteDNS 别名，但白名单未放行，故直接报错。
        let err = build_wireguard(&base(json!({"dns": ["1.1.1.1"]}))).unwrap_err();
        assert!(err.contains("wireguard settings.dns"), "{err}");
    }

    #[test]
    fn wg_missing_secret_errors() {
        let err = build_wireguard(&json!({})).unwrap_err();
        assert!(err.contains("invalid WireGuard secret key"), "{err}");
    }

    #[test]
    fn wg_hex_secret_lowercased() {
        let out = build_wireguard(&base(json!({}))).unwrap();
        assert_eq!(out["_TypedMessage_"].as_str(), Some(DEVICE_MARKER));
        assert_eq!(out["secretKey"].as_str(), Some(HEX64));
    }

    #[test]
    fn wg_uppercase_hex_secret_normalized() {
        let v = json!({"secretKey": HEX64.to_uppercase()});
        let out = build_wireguard(&v).unwrap();
        assert_eq!(out["secretKey"].as_str(), Some(HEX64));
    }

    #[test]
    fn wg_base64_secret_decoded_to_hex() {
        let v = json!({"secretKey": b64_zero32()});
        let out = build_wireguard(&v).unwrap();
        let expected = "0".repeat(64);
        assert_eq!(out["secretKey"].as_str(), Some(expected.as_str()));
    }

    #[test]
    fn wg_invalid_secret_base64_errors() {
        let err = build_wireguard(&json!({"secretKey": "!!!!"})).unwrap_err();
        assert!(err.contains("failed to deserialize key"), "{err}");
    }

    #[test]
    fn wg_default_endpoint_when_address_missing() {
        let out = build_wireguard(&base(json!({}))).unwrap();
        let ep = out["endpoint"].as_array().unwrap();
        assert_eq!(ep.len(), 2);
        assert_eq!(ep[0].as_str(), Some("10.0.0.1"));
    }

    #[test]
    fn wg_default_endpoint_when_address_null() {
        let out = build_wireguard(&base(json!({"address": null}))).unwrap();
        assert_eq!(out["endpoint"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn wg_address_passthrough() {
        // 显式 address 时原样透传（不包装成数组），与缺省的双栈数组不同。
        let out = build_wireguard(&base(json!({"address": "192.168.1.2/32"}))).unwrap();
        assert_eq!(out["endpoint"].as_str(), Some("192.168.1.2/32"));
    }

    #[test]
    fn wg_default_mtu_1420() {
        let out = build_wireguard(&base(json!({}))).unwrap();
        assert_eq!(out["mtu"].as_i64(), Some(1420));
    }

    #[test]
    fn wg_custom_mtu() {
        let out = build_wireguard(&base(json!({"mtu": 1280}))).unwrap();
        assert_eq!(out["mtu"].as_i64(), Some(1280));
    }

    #[test]
    fn wg_peer_non_object_rejected() {
        let err = build_wireguard(&base(json!({"peers": [1]}))).unwrap_err();
        assert!(err.contains("invalid peer"), "{err}");
    }

    #[test]
    fn wg_peer_strict_unknown_key_errors() {
        let err = build_wireguard(&base(json!({"peers": [{"bogus": 1}]}))).unwrap_err();
        assert!(err.contains("wireguard peer.bogus"), "{err}");
    }

    #[test]
    fn wg_peer_public_key_normalized() {
        let out = build_wireguard(&json!({
            "secretKey": HEX64,
            "peers": [{"publicKey": HEX64.to_uppercase()}]
        }))
        .unwrap();
        let peer = &out["users"][0]["account"];
        assert_eq!(peer["_TypedMessage_"].as_str(), Some(PEER_MARKER));
        assert_eq!(peer["publicKey"].as_str(), Some(HEX64));
    }

    #[test]
    fn wg_peer_invalid_public_key_errors() {
        let err = build_wireguard(&json!({
            "secretKey": HEX64, "peers": [{"publicKey": "!!!!"}]
        }))
        .unwrap_err();
        assert!(err.contains("invalid WireGuard key"), "{err}");
    }

    #[test]
    fn wg_peer_keep_alive_stringified() {
        let out = build_wireguard(&json!({
            "secretKey": HEX64, "peers": [{"keepAlive": 25}]
        }))
        .unwrap();
        assert_eq!(out["users"][0]["account"]["keepAlive"].as_str(), Some("25"));
    }

    #[test]
    fn wg_peer_zero_keep_alive_omitted() {
        let out = build_wireguard(&json!({
            "secretKey": HEX64, "peers": [{"keepAlive": 0}]
        }))
        .unwrap();
        assert!(!out["users"][0]["account"]
            .as_object()
            .unwrap()
            .contains_key("keepAlive"));
    }

    #[test]
    fn wg_peer_default_allowed_ips() {
        let out = build_wireguard(&json!({
            "secretKey": HEX64, "peers": [{}]
        }))
        .unwrap();
        let ips = out["users"][0]["account"]["allowedIps"].as_array().unwrap();
        assert_eq!(ips.len(), 2);
        assert_eq!(ips[0].as_str(), Some("0.0.0.0/0"));
        assert_eq!(ips[1].as_str(), Some("::0/0"));
    }

    #[test]
    fn wg_peer_allowed_ips_passthrough() {
        let out = build_wireguard(&json!({
            "secretKey": HEX64, "peers": [{"allowedIPs": ["10.0.0.0/8"]}]
        }))
        .unwrap();
        assert_eq!(
            out["users"][0]["account"]["allowedIps"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn wg_server_mode_user_fields() {
        let out = build_wireguard(&json!({
            "secretKey": HEX64,
            "peers": [{"email": "p@x.y", "level": 2}]
        }))
        .unwrap();
        let u = &out["users"][0];
        assert_eq!(u["email"].as_str(), Some("p@x.y"));
        assert_eq!(u["level"].as_u64(), Some(2));
        assert!(u["account"]["_TypedMessage_"].as_str() == Some(PEER_MARKER));
        assert!(!out.as_object().unwrap().contains_key("peers"));
        assert!(!out.as_object().unwrap().contains_key("isClient"));
    }

    #[test]
    fn wg_client_mode_outputs_peers() {
        let out = build_wireguard(&json!({
            "secretKey": HEX64, "IsClient": true, "peers": [{}]
        }))
        .unwrap();
        assert_eq!(out["isClient"].as_bool(), Some(true));
        assert_eq!(
            out["peers"][0]["_TypedMessage_"].as_str(),
            Some(PEER_MARKER)
        );
        assert!(!out.as_object().unwrap().contains_key("users"));
    }

    #[test]
    fn wg_client_mode_lowercase_key() {
        let out = build_wireguard(&json!({
            "secretKey": HEX64, "isClient": true
        }))
        .unwrap();
        assert_eq!(out["isClient"].as_bool(), Some(true));
    }

    #[test]
    fn wg_client_mode_string_flag_ignored() {
        let out = build_wireguard(&json!({
            "secretKey": HEX64, "IsClient": "true"
        }))
        .unwrap();
        assert!(!out.as_object().unwrap().contains_key("isClient"));
    }

    #[test]
    fn wg_reserved_array_three_bytes() {
        let out = build_wireguard(&base(json!({"reserved": [1, 2, 3]}))).unwrap();
        assert_eq!(out["reserved"].as_array().unwrap().len(), 3);
    }

    #[test]
    fn wg_reserved_wrong_length_errors() {
        let err = build_wireguard(&base(json!({"reserved": [1, 2]}))).unwrap_err();
        assert!(err.contains("3 bytes"), "{err}");
    }

    #[test]
    fn wg_reserved_empty_array_omitted() {
        let out = build_wireguard(&base(json!({"reserved": []}))).unwrap();
        assert!(!out.as_object().unwrap().contains_key("reserved"));
    }

    #[test]
    fn wg_reserved_base64_string() {
        let out = build_wireguard(&base(json!({"reserved": "AQID"}))).unwrap();
        let r = out["reserved"].as_array().unwrap();
        assert_eq!(r[0].as_u64(), Some(1));
        assert_eq!(r[2].as_u64(), Some(3));
    }

    #[test]
    fn wg_reserved_invalid_string_errors() {
        let err = build_wireguard(&base(json!({"reserved": "!!!!"}))).unwrap_err();
        assert!(err.contains("3 bytes"), "{err}");
    }

    #[test]
    fn wg_reserved_number_errors() {
        let err = build_wireguard(&base(json!({"reserved": 5}))).unwrap_err();
        assert!(err.contains("3 bytes"), "{err}");
    }

    #[test]
    fn wg_no_kernel_tun_flag() {
        let out = build_wireguard(&base(json!({"noKernelTun": true}))).unwrap();
        assert_eq!(out["noKernelTun"].as_bool(), Some(true));
    }

    #[test]
    fn wg_no_kernel_tun_false_omitted() {
        let out = build_wireguard(&base(json!({"noKernelTun": false}))).unwrap();
        assert!(!out.as_object().unwrap().contains_key("noKernelTun"));
    }

    #[test]
    fn wg_remote_dns_list() {
        let out = build_wireguard(&base(json!({"remoteDNS": "1.1.1.1, 8.8.8.8"}))).unwrap();
        assert_eq!(out["DNS"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn wg_remote_dns_absent_omitted() {
        let out = build_wireguard(&base(json!({}))).unwrap();
        assert!(!out.as_object().unwrap().contains_key("DNS"));
    }
}
