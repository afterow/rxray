//! `xray convert pb`：把 JSON 配置编译成 `xray.core.Config` 的 protobuf 字节。
//!
//! 复刻 `infra/conf` 的 Build 主干：默认 app 列表、log 默认值、inbound/outbound 的
//! receiver/sender 包装，以及协议专属 settings 的最小字段映射。范围外的段（api/stats/
//! routing/dns/policy/streamSettings 等）暂未实现，会明确报错而不是静默产出错误配置。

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
            match obj.get("access").and_then(|x| x.as_str()).unwrap_or("") {
                "none" => {
                    out.insert("accessLogType".into(), json!("None"));
                }
                "" => {}
                path => {
                    out.insert("accessLogType".into(), json!("File"));
                    out.insert("accessLogPath".into(), json!(path));
                }
            }
            match obj.get("error").and_then(|x| x.as_str()).unwrap_or("") {
                "none" => {
                    out.insert("errorLogType".into(), json!("None"));
                }
                "" => {}
                path => {
                    out.insert("errorLogType".into(), json!("File"));
                    out.insert("errorLogPath".into(), json!(path));
                }
            }
            let level = obj
                .get("logLevel")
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
            if obj.get("dnsLog").and_then(|x| x.as_bool()).unwrap_or(false) {
                out.insert("enableDnsLog".into(), json!(true));
            }
            if let Some(mask) = obj.get("maskAddress").and_then(|x| x.as_str()) {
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
    let obj = settings.as_object().cloned().unwrap_or_default();
    let mut out = Map::new();
    if obj.get("udp").and_then(|v| v.as_bool()).unwrap_or(false) {
        out.insert("udpEnabled".into(), json!(true));
    }
    let auth = obj
        .get("auth")
        .and_then(|v| v.as_str())
        .unwrap_or("noauth")
        .to_lowercase();
    if auth != "noauth" && !auth.is_empty() {
        return Err(format!("socks inbound 暂不支持 auth={auth}"));
    }
    Ok(typed("xray.proxy.socks.ServerConfig", out))
}

fn socks_client_settings(settings: &Value) -> Result<Value, String> {
    let obj = settings.as_object().cloned().unwrap_or_default();
    let server = obj
        .get("servers")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .ok_or("socks 出站缺少 servers")?;
    let addr = server
        .get("address")
        .and_then(|v| v.as_str())
        .ok_or("socks 出站缺少 address")?;
    let port = server
        .get("port")
        .and_then(|v| v.as_u64())
        .ok_or("socks 出站缺少 port")?;
    let mut cfg_inner = Map::new();
    cfg_inner.insert("address".into(), Value::String(addr.to_string()));
    cfg_inner.insert("port".into(), json!(port));
    if let Some(u) = obj.get("users").and_then(|v| v.as_array()).and_then(|a| a.first()) {
        let mut user = Map::new();
        if let Some(name) = u.get("user").and_then(|v| v.as_str()) {
            user.insert("user".into(), json!(name));
        }
        if let Some(pass) = u.get("pass").and_then(|v| v.as_str()) {
            user.insert("pass".into(), json!(pass));
        }
        cfg_inner.insert("users".into(), Value::Array(vec![Value::Object(user)]));
    }
    Ok(typed("xray.proxy.socks.ClientConfig", cfg_inner))
}

fn build_protocol_settings(
    protocol: &str,
    inbound: bool,
    settings: &Value,
) -> Result<Value, String> {
    match (inbound, protocol) {
        (true, "socks") => socks_server_settings(settings),
        (false, "socks") => socks_client_settings(settings),
        (true, "http") => Ok(typed_empty("xray.proxy.http.ServerConfig")),
        (false, "http") => Ok(typed_empty("xray.proxy.http.ClientConfig")),
        (false, "freedom") => Ok(typed_empty("xray.proxy.freedom.Config")),
        (false, "blackhole") => Ok(typed_empty("xray.proxy.blackhole.Config")),
        _ => Err(format!(
            "protocol {protocol}（{}）暂未实现",
            if inbound { "inbound" } else { "outbound" }
        )),
    }
}

fn build_inbound(raw: &Value) -> Result<Value, String> {
    let obj = raw.as_object().ok_or("inbound 必须是对象")?;
    let protocol = lower(obj.get("protocol"));
    if protocol.is_empty() {
        return Err("inbound 缺少 protocol".into());
    }
    let mut receiver = Map::new();
    let listen = obj.get("listen").and_then(|v| v.as_str()).unwrap_or("");
    if protocol != "tun" {
        if listen.is_empty() {
            let port = obj.get("port").ok_or("Listen on AnyIP but no Port(s) set in InboundDetour.")?;
            receiver.insert("portList".into(), port.clone());
        } else {
            receiver.insert("listen".into(), json!(listen));
            if is_ip_or_localhost(listen) {
                let port = obj.get("port").ok_or("Listen on specific ip without port in InboundDetour.")?;
                receiver.insert("portList".into(), port.clone());
            }
        }
    }
    let empty = Value::Object(Map::new());
    let settings = obj.get("settings").unwrap_or(&empty);
    let proxy = build_protocol_settings(&protocol, true, settings)?;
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

fn build_outbound(raw: &Value) -> Result<Value, String> {
    let obj = raw.as_object().ok_or("outbound 必须是对象")?;
    let protocol = lower(obj.get("protocol"));
    if protocol.is_empty() {
        return Err("outbound 缺少 protocol".into());
    }
    let empty = Value::Object(Map::new());
    let settings = obj.get("settings").unwrap_or(&empty);
    let proxy = build_protocol_settings(&protocol, false, settings)?;
    let mut out = Map::new();
    if let Some(tag) = obj.get("tag").and_then(|v| v.as_str()) {
        if !tag.is_empty() {
            out.insert("tag".into(), json!(tag));
        }
    }
    out.insert(
        "senderSettings".into(),
        typed_empty("xray.app.proxyman.SenderConfig"),
    );
    out.insert("proxySettings".into(), proxy);
    Ok(Value::Object(out))
}

/// 复刻 `infra/conf.Config.Build()` 的主干（暂只覆盖 log + inbounds + outbounds）。
pub fn build_config(cfg: &Value) -> Result<Vec<u8>, String> {
    let obj = cfg.as_object().ok_or("配置根必须是对象")?;
    for key in ["api", "metrics", "stats", "routing", "dns", "policy", "transport", "reverse", "fakeDns", "observatory", "burstObservatory", "version", "geodata", "env"] {
        if obj.get(key).map(|v| !v.is_null()).unwrap_or(false) {
            return Err(format!("配置段 {key} 暂未实现"));
        }
    }

    let mut app = vec![
        typed_empty("xray.app.dispatcher.Config"),
        typed_empty("xray.app.proxyman.OutboundConfig"),
    ];
    let log = build_log(obj.get("log"))?;
    app.insert(0, log);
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
    use base64::Engine as _;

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
    fn unimplemented_sections_are_explicit_errors() {
        let cfg: Value = serde_json::from_str(r#"{"routing": {"domainStrategy": "AsIs"}}"#).unwrap();
        assert!(build_config(&cfg).is_err());
    }
}
