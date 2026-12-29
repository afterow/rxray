//! `.pb`（protobuf）配置的运行期反序列化：`xray.core.Config` → 内部 JSON 配置。
//!
//! 官方运行期直接把 protobuf 反序列化进 `core.Config`，再按 handler 创建；本项目
//! 的内部结构来自 JSON 配置（`Config`/`StreamSettings` 等 serde 结构），因此这里
//! 做一次等价转换：把 pb 里的 typed message 逐层翻译成同一份 JSON 配置，再交给
//! `Config::load_text`。**只翻译本项目 JSON 配置能表达的字段**，遇到表达不了的
//! 构造直接报错，绝不静默丢弃（否则等于「配置说加密了、实际裸奔」）。
//!
//! 命名与 `confpb`（JSON → pb 的正向转换）对称：那边的 `build_*` 是本文件
//! `from_*` 的逆向参考。

use serde_json::{json, Map, Value};

/// 把 `xray.core.Config` 的 protobuf 字节翻译成 JSON 配置值。
pub fn config_from_pb(bytes: &[u8]) -> Result<Value, String> {
    // 注入模式：嵌套的 `TypedMessage` 会展开成 `{_TypedMessage_, ...字段}`，
    // 这正是逐层翻译需要的形态（非注入模式只会留下 type/value 两个原始字段）。
    let core = crate::pbjson::dump_typed_message("xray.core.Config", bytes, true)
        .ok_or_else(|| crate::pbconfig::WIRE_ERROR.to_string())?;
    let obj = core.as_object().ok_or("配置根必须是对象")?;
    let mut out = Map::new();

    if let Some(apps) = obj.get("app").and_then(|v| v.as_array()) {
        for app in apps {
            apply_app(app, &mut out)?;
        }
    }
    if let Some(list) = obj.get("inbound").and_then(|v| v.as_array()) {
        let mut arr = Vec::new();
        for (i, item) in list.iter().enumerate() {
            arr.push(from_inbound(item).map_err(|e| format!("inbound[{i}]: {e}"))?);
        }
        if !arr.is_empty() {
            out.insert("inbounds".into(), Value::Array(arr));
        }
    }
    if let Some(list) = obj.get("outbound").and_then(|v| v.as_array()) {
        let mut arr = Vec::new();
        for (i, item) in list.iter().enumerate() {
            arr.push(from_outbound(item).map_err(|e| format!("outbound[{i}]: {e}"))?);
        }
        if !arr.is_empty() {
            out.insert("outbounds".into(), Value::Array(arr));
        }
    }
    Ok(Value::Object(out))
}

// ---------------------------------------------------------------- 通用小工具

fn typed_name(v: &Value) -> Option<&str> {
    v.get("_TypedMessage_").and_then(|x| x.as_str())
}

/// 去掉 `_TypedMessage_` 之后的字段表；非对象报错。
fn body(v: &Value, ctx: &str) -> Result<Map<String, Value>, String> {
    let mut obj = v
        .as_object()
        .cloned()
        .ok_or_else(|| format!("{ctx} 必须是对象"))?;
    obj.remove("_TypedMessage_");
    Ok(obj)
}

fn str_of(v: &Value, key: &str) -> Option<String> {
    v.get(key).and_then(|x| x.as_str()).map(|s| s.to_string())
}

fn bool_of(v: &Value, key: &str) -> bool {
    v.get(key).and_then(|x| x.as_bool()).unwrap_or(false)
}

fn u64_of(v: &Value, key: &str) -> Option<u64> {
    v.get(key).and_then(|x| x.as_u64())
}

fn u64_of_value(v: Option<&Value>) -> Option<u64> {
    v.and_then(|x| x.as_u64())
}

fn i64_of(v: &Value, key: &str) -> Option<i64> {
    v.get(key).and_then(|x| x.as_i64())
}

fn str_list(v: Option<&Value>) -> Vec<String> {
    v.and_then(|x| x.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default()
}

/// protobuf `bytes` 在 dump 里是数字数组。
fn bytes_of(v: Option<&Value>) -> Option<Vec<u8>> {
    let arr = v?.as_array()?;
    let mut out = Vec::with_capacity(arr.len());
    for x in arr {
        out.push(x.as_u64()? as u8);
    }
    Some(out)
}

const B64URL_STD: base64::engine::general_purpose::GeneralPurpose =
    base64::engine::general_purpose::URL_SAFE_NO_PAD;

fn b64_url(bytes: &[u8]) -> String {
    use base64::Engine as _;
    B64URL_STD.encode(bytes)
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// `IPOrDomain`：`{ip: bytes}` 或 `{domain: "..."}`。
fn ip_or_domain(v: Option<&Value>, ctx: &str) -> Result<Option<String>, String> {
    let Some(v) = v else { return Ok(None) };
    if v.is_null() {
        return Ok(None);
    }
    // `dump_typed_message` 对 `IPOrDomain` 做了特化：直接给字符串。
    if let Some(text) = v.as_str() {
        return Ok(if text.is_empty() {
            None
        } else {
            Some(text.to_string())
        });
    }
    if let Some(text) = v.get("domain").and_then(|x| x.as_str()) {
        if !text.is_empty() {
            return Ok(Some(text.to_string()));
        }
    }
    if let Some(ip) = bytes_of(v.get("ip")) {
        let text = match ip.len() {
            4 => std::net::Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]).to_string(),
            16 => {
                let mut a = [0u8; 16];
                a.copy_from_slice(&ip);
                std::net::Ipv6Addr::from(a).to_string()
            }
            _ => return Err(format!("{ctx}: IP 字节长度非法（{}）", ip.len())),
        };
        return Ok(Some(text));
    }
    Ok(None)
}

/// `PortList`：单端口给数字，多端口给 `"a-b,c"`（本项目的 `port` 字段只接受单端口，
/// 多端口由调用方判定是否报错）。
fn ports_of(v: Option<&Value>) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    // `PortList` 同样被特化成 `"10818"` / `"1000-2000,3000"` 这样的字符串，
    // 单端口场景还会直接给数字。
    if let Some(n) = v.and_then(|x| x.as_u64()) {
        out.push((n, n));
        return out;
    }
    if let Some(text) = v.and_then(|x| x.as_str()) {
        for part in text.split(',') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            match part.split_once('-') {
                Some((a, b)) => {
                    if let (Ok(from), Ok(to)) = (a.trim().parse(), b.trim().parse()) {
                        out.push((from, to));
                    }
                }
                None => {
                    if let Ok(n) = part.parse::<u64>() {
                        out.push((n, n));
                    }
                }
            }
        }
        return out;
    }
    if let Some(ranges) = v.and_then(|x| x.get("range")).and_then(|x| x.as_array()) {
        for r in ranges {
            let from = u64_of(r, "From").or_else(|| u64_of(r, "from")).unwrap_or(0);
            let to = u64_of(r, "To").or_else(|| u64_of(r, "to")).unwrap_or(0);
            out.push((from, to));
        }
    }
    out
}

// ---------------------------------------------------------------- app 段

fn apply_app(app: &Value, out: &mut Map<String, Value>) -> Result<(), String> {
    let name = typed_name(app).unwrap_or("");
    let obj = body(app, "app")?;
    match name {
        "xray.app.dispatcher.Config"
        | "xray.app.proxyman.InboundConfig"
        | "xray.app.proxyman.OutboundConfig" => Ok(()),
        "xray.app.log.Config" => {
            out.insert("log".into(), from_log(&obj)?);
            Ok(())
        }
        "xray.app.router.Config" => {
            out.insert("routing".into(), from_router(&obj)?);
            Ok(())
        }
        "xray.app.stats.Config" => {
            out.insert("stats".into(), json!({}));
            Ok(())
        }
        "xray.app.dns.Config" => {
            out.insert("dns".into(), from_dns_app(&obj)?);
            Ok(())
        }
        "xray.app.commander.Config" => {
            out.insert("api".into(), from_commander(&obj)?);
            Ok(())
        }
        "xray.app.metrics.Config" => {
            let mut m = Map::new();
            if let Some(tag) = obj.get("tag").and_then(|x| x.as_str()) {
                if !tag.is_empty() {
                    // 正向缺 tag 时补默认 `Metrics`，反向原样回填，重编码一致。
                    m.insert("tag".into(), json!(tag));
                }
            }
            if let Some(listen) = obj.get("listen").and_then(|x| x.as_str()) {
                if !listen.is_empty() {
                    m.insert("listen".into(), json!(listen));
                }
            }
            out.insert("metrics".into(), Value::Object(m));
            Ok(())
        }
        "xray.core.app.observatory.Config" => {
            out.insert("observatory".into(), from_observatory(&obj)?);
            Ok(())
        }
        "xray.core.app.observatory.burst.Config" => {
            out.insert("burstObservatory".into(), from_burst_observatory(&obj)?);
            Ok(())
        }
        other => Err(format!(
            "{other}: 该 app 的 pb 配置暂不支持运行期转换（当前支持 log / routing / stats）"
        )),
    }
}

/// Go `time.Duration` 的 ns 值 → 可被 `time.ParseDuration` 还原的文本。
/// 只按整秒 / 整毫秒 / 纳秒三级输出，保证解析回来逐 ns 相同。
fn duration_text(ns: i64) -> String {
    if ns % 1_000_000_000 == 0 {
        format!("{}s", ns / 1_000_000_000)
    } else if ns % 1_000_000 == 0 {
        format!("{}ms", ns / 1_000_000)
    } else {
        format!("{ns}ns")
    }
}

fn from_observatory(obj: &Map<String, Value>) -> Result<Value, String> {
    let mut m = Map::new();
    let subjects = str_list(obj.get("subjectSelector"));
    if !subjects.is_empty() {
        m.insert("subjectSelector".into(), json!(subjects));
    }
    if let Some(url) = obj.get("probeUrl").and_then(|x| x.as_str()) {
        if !url.is_empty() {
            m.insert("probeURL".into(), json!(url));
        }
    }
    if let Some(ns) = i64_of(&Value::Object(obj.clone()), "probeInterval").filter(|n| *n != 0) {
        m.insert("probeInterval".into(), json!(duration_text(ns)));
    }
    if bool_of_value(obj.get("enableConcurrency")) {
        m.insert("enableConcurrency".into(), json!(true));
    }
    Ok(Value::Object(m))
}

fn from_burst_observatory(obj: &Map<String, Value>) -> Result<Value, String> {
    let mut m = Map::new();
    let subjects = str_list(obj.get("subjectSelector"));
    if !subjects.is_empty() {
        m.insert("subjectSelector".into(), json!(subjects));
    }
    let ping = obj
        .get("pingConfig")
        .ok_or("burstObservatory 缺少 pingConfig")?;
    let p = body(ping, "burstObservatory.pingConfig")?;
    let all = Value::Object(p.clone());
    let mut pc = Map::new();
    for key in ["destination", "connectivity"] {
        if let Some(text) = p.get(key).and_then(|x| x.as_str()) {
            if !text.is_empty() {
                pc.insert(key.into(), json!(text));
            }
        }
    }
    for key in ["interval", "timeout"] {
        if let Some(ns) = i64_of(&all, key).filter(|n| *n != 0) {
            pc.insert(key.into(), json!(duration_text(ns)));
        }
    }
    if let Some(n) = i64_of(&all, "samplingCount").filter(|n| *n != 0) {
        pc.insert("sampling".into(), json!(n));
    }
    if let Some(method) = p.get("httpMethod").and_then(|x| x.as_str()) {
        pc.insert(
            "httpMethod".into(),
            json!(if method.is_empty() { "HEAD" } else { method }),
        );
    }
    m.insert("pingConfig".into(), Value::Object(pc));
    Ok(Value::Object(m))
}

/// DNS app 的 pb 形态（`xray.app.dns.Config`）。顶层开关、`clientIp`、
/// `staticHosts`（`hosts`）、`script`、`tag` 以及 nameserver 的高级字段全部反向；
/// 只有 `useSystemHosts` 无法分辨（它 Build 出来的结果与 `hosts` 同形，反向统一写
/// `hosts`，重编码字节一致）。
fn from_dns_app(obj: &Map<String, Value>) -> Result<Value, String> {
    let mut dns = Map::new();
    if let Some(qs) = obj.get("queryStrategy").and_then(|x| x.as_str()) {
        if let Some(text) = query_strategy_text(qs) {
            dns.insert("queryStrategy".into(), json!(text));
        }
    }
    for key in [
        "disableCache",
        "serveStale",
        "disableFallback",
        "disableFallbackIfMatch",
        "enableParallelQuery",
    ] {
        if obj.get(key).and_then(|x| x.as_bool()).unwrap_or(false) {
            dns.insert(key.into(), Value::Bool(true));
        }
    }
    if let Some(ttl) = u64_of_value(obj.get("serveExpiredTTL")).filter(|v| *v != 0) {
        dns.insert("serveExpiredTTL".into(), json!(ttl));
    }
    for key in ["tag", "script"] {
        if let Some(text) = obj.get(key).and_then(|x| x.as_str()) {
            if !text.is_empty() {
                dns.insert(key.into(), json!(text));
            }
        }
    }
    if let Some(ip) = ip_bytes_text(obj.get("clientIp")) {
        dns.insert("clientIp".into(), json!(ip));
    }
    if let Some(list) = obj.get("staticHosts").and_then(|x| x.as_array()) {
        let mut hosts = Map::new();
        for m in list {
            let m = body(m, "dns.staticHosts")?;
            let rule = m.get("domain").ok_or("dns.staticHosts 缺少 domain")?;
            let key = domain_rule_text(rule)?;
            let value = if let Some(pd) = m.get("proxiedDomain").and_then(|x| x.as_str()) {
                if pd.is_empty() {
                    return Err("dns.staticHosts.proxiedDomain 为空".into());
                }
                json!(pd)
            } else {
                let mut ips = Vec::new();
                for ip in m
                    .get("ip")
                    .and_then(|x| x.as_array())
                    .map(|v| v.as_slice())
                    .unwrap_or(&[])
                {
                    ips.push(json!(
                        ip_bytes_text(Some(ip)).ok_or("dns.staticHosts.ip 不是合法 IP")?
                    ));
                }
                if ips.is_empty() {
                    return Err("dns.staticHosts 既没有 ip 也没有 proxiedDomain".into());
                }
                if ips.len() == 1 {
                    ips.remove(0)
                } else {
                    Value::Array(ips)
                }
            };
            hosts.insert(key, value);
        }
        if !hosts.is_empty() {
            dns.insert("hosts".into(), Value::Object(hosts));
        }
    }
    if let Some(list) = obj.get("nameServer").and_then(|x| x.as_array()) {
        let mut servers = Vec::new();
        for ns in list {
            let nsobj = body(ns, "dns.nameServer")?;
            servers.push(from_dns_nameserver(&nsobj)?);
        }
        if !servers.is_empty() {
            dns.insert("servers".into(), Value::Array(servers));
        }
    }
    Ok(Value::Object(dns))
}

fn query_strategy_text(qs: &str) -> Option<&'static str> {
    match qs {
        "USE_IP4" => Some("UseIPv4"),
        "USE_IP6" => Some("UseIPv6"),
        "USE_SYS" => Some("UseSystem"),
        // USE_IP 是缺省值，写不写都一样。
        _ => None,
    }
}

/// pb `bytes` → IP 文本（`[u8,...]` 形态）。
fn ip_bytes_text(v: Option<&Value>) -> Option<String> {
    let ip = bytes_of(v)?;
    match ip.len() {
        4 => Some(std::net::Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]).to_string()),
        16 => {
            let mut a = [0u8; 16];
            a.copy_from_slice(&ip);
            Some(std::net::Ipv6Addr::from(a).to_string())
        }
        _ => None,
    }
}

/// 一个 nameserver：地址（含端口）、`id`/`tag`/`timeoutMs`、`skipFallback`、
/// `domains`、`expectedIp`/`unexpectedIp`（`actPrior`/`actUnprior` 回填 `*`）、
/// `queryStrategy`、`disableCache`/`serveStale`/`serveExpiredTTL`、`finalQuery`。
fn from_dns_nameserver(nsobj: &Map<String, Value>) -> Result<Value, String> {
    let mut out = Map::new();
    let endpoint = nsobj.get("address").ok_or("dns.nameServer 缺少地址")?;
    let ep = body(endpoint, "dns.nameServer.address")?;
    if let Some(net) = ep.get("network").and_then(|x| x.as_str()) {
        if !net.is_empty() && net != "UDP" {
            return Err(format!(
                "dns.nameServer.address.network={net} 暂不支持运行期转换"
            ));
        }
    }
    let text = ip_or_domain(ep.get("address"), "dns.nameServer.address")?
        .ok_or("dns.nameServer 缺少地址")?;
    out.insert("address".into(), json!(text));
    // 端口在 pb 里是 `address` 端点自己的字段，JSON 侧必须写成对象里的 `port`；
    // 拼进地址串会被正向再解析成域名（`9.9.9.9:5353` 不是合法 IP）。
    if let Some(port) = u64_of_value(endpoint.get("port")).filter(|p| *p != 0) {
        out.insert("port".into(), json!(port));
    }
    for key in ["id", "tag"] {
        if let Some(v) = nsobj.get(key).and_then(|x| x.as_str()) {
            if !v.is_empty() {
                out.insert(key.into(), json!(v));
            }
        }
    }
    if let Some(t) = u64_of_value(nsobj.get("timeoutMs")).filter(|t| *t != 0) {
        out.insert("timeoutMs".into(), json!(t));
    }
    if nsobj
        .get("skipFallback")
        .and_then(|x| x.as_bool())
        .unwrap_or(false)
    {
        out.insert("skipFallback".into(), Value::Bool(true));
    }
    if let Some(list) = nsobj.get("domain").and_then(|x| x.as_array()) {
        if !list.is_empty() {
            let mut domains = Vec::new();
            for r in list {
                domains.push(json!(domain_rule_text(r)?));
            }
            out.insert("domains".into(), Value::Array(domains));
        }
    }
    for (pb_key, json_key, act_key) in [
        ("expectedIp", "expectedIPs", "actPrior"),
        ("unexpectedIp", "unexpectedIPs", "actUnprior"),
    ] {
        let mut ips = Vec::new();
        for r in nsobj
            .get(pb_key)
            .and_then(|x| x.as_array())
            .map(|v| v.as_slice())
            .unwrap_or(&[])
        {
            ips.push(json!(ip_rule_text(r)?));
        }
        if nsobj
            .get(act_key)
            .and_then(|x| x.as_bool())
            .unwrap_or(false)
        {
            ips.push(json!("*"));
        }
        if !ips.is_empty() {
            out.insert(json_key.into(), Value::Array(ips));
        }
    }
    if let Some(qs) = nsobj.get("queryStrategy").and_then(|x| x.as_str()) {
        if let Some(text) = query_strategy_text(qs) {
            out.insert("queryStrategy".into(), json!(text));
        }
    }
    for key in ["disableCache", "serveStale", "finalQuery"] {
        if nsobj.get(key).and_then(|x| x.as_bool()).unwrap_or(false) {
            out.insert(key.into(), Value::Bool(true));
        }
    }
    if let Some(ttl) = u64_of_value(nsobj.get("serveExpiredTTL")).filter(|t| *t != 0) {
        out.insert("serveExpiredTTL".into(), json!(ttl));
    }
    if let Some(ci) = ip_bytes_text(nsobj.get("clientIp")) {
        out.insert("clientIp".into(), json!(ci));
    }
    Ok(Value::Object(out))
}

/// `api` 的 pb 形态（`xray.app.commander.Config`）：`tag` / `listen` / `service[]`，
/// `service` 是空消息的 typed message，反向只按类型名还原成服务短名。
fn from_commander(obj: &Map<String, Value>) -> Result<Value, String> {
    let tag = obj.get("tag").and_then(|x| x.as_str()).unwrap_or("");
    if tag.is_empty() {
        return Err("api 缺少 tag".into());
    }
    let mut api = Map::new();
    api.insert("tag".into(), json!(tag));
    if let Some(listen) = obj.get("listen").and_then(|x| x.as_str()) {
        if !listen.is_empty() {
            api.insert("listen".into(), json!(listen));
        }
    }
    let mut services = Vec::new();
    for item in obj
        .get("service")
        .and_then(|x| x.as_array())
        .map(|v| v.as_slice())
        .unwrap_or(&[])
    {
        let name = match typed_name(item).unwrap_or("") {
            "xray.app.commander.ReflectionConfig" => "reflectionservice",
            "xray.app.proxyman.command.Config" => "handlerservice",
            "xray.app.log.command.Config" => "loggerservice",
            "xray.app.stats.command.Config" => "statsservice",
            "xray.core.app.observatory.command.Config" => "observatoryservice",
            "xray.app.router.command.Config" => "routingservice",
            // 官方对未知 service 静默忽略，反向也丢弃。
            _ => continue,
        };
        services.push(json!(name));
    }
    if !services.is_empty() {
        api.insert("services".into(), Value::Array(services));
    }
    Ok(Value::Object(api))
}

fn from_log(obj: &Map<String, Value>) -> Result<Value, String> {
    let mut log = Map::new();
    // 官方枚举名 → JSON 配置里的日志级别。
    let level = obj
        .get("errorLogLevel")
        .and_then(|x| x.as_str())
        .unwrap_or("Warning");
    let level = match level {
        "Debug" => "debug",
        "Info" => "info",
        "Warning" => "warning",
        "Error" => "error",
        _ => "warning",
    };
    log.insert("loglevel".into(), json!(level));
    let error_type = obj
        .get("errorLogType")
        .and_then(|x| x.as_str())
        .unwrap_or("Console");
    match error_type {
        "None" => {
            log.insert("error".into(), json!("none"));
            log.insert("access".into(), json!("none"));
        }
        "File" => {
            let path = str_of_value(obj.get("errorLogPath")).unwrap_or_default();
            log.insert("error".into(), json!(path));
        }
        _ => {}
    }
    let access_type = obj
        .get("accessLogType")
        .and_then(|x| x.as_str())
        .unwrap_or("None");
    match access_type {
        "None" => {
            log.insert("access".into(), json!("none"));
        }
        "File" => {
            let path = str_of_value(obj.get("accessLogPath")).unwrap_or_default();
            log.insert("access".into(), json!(path));
        }
        _ => {}
    }
    if bool_of_value(obj.get("enableDnsLog")) {
        log.insert("dnsLog".into(), json!(true));
    }
    if let Some(mask) = obj.get("maskAddress").and_then(|x| x.as_str()) {
        if !mask.is_empty() {
            log.insert("maskAddress".into(), json!(mask));
        }
    }
    Ok(Value::Object(log))
}

fn str_of_value(v: Option<&Value>) -> Option<String> {
    v.and_then(|x| x.as_str()).map(|s| s.to_string())
}

fn bool_of_value(v: Option<&Value>) -> bool {
    v.and_then(|x| x.as_bool()).unwrap_or(false)
}

// ---------------------------------------------------------------- 入站 / 出站

fn from_inbound(v: &Value) -> Result<Value, String> {
    let mut out = Map::new();
    if let Some(tag) = str_of(v, "tag") {
        out.insert("tag".into(), json!(tag));
    }
    let receiver = v.get("receiverSettings");
    if let Some(r) = receiver {
        let robj = body(r, "receiverSettings")?;
        if let Some(listen) = ip_or_domain(robj.get("listen"), "receiverSettings.listen")? {
            out.insert("listen".into(), json!(listen));
        }
        let ranges = ports_of(robj.get("portList"));
        if ranges.len() == 1 && ranges[0].0 == ranges[0].1 {
            out.insert("port".into(), json!(ranges[0].0));
        } else if !ranges.is_empty() {
            // 多段 `PortList` 在 JSON 侧是逗号分隔串，单段区间写 `a-b`。
            let mut parts = Vec::new();
            for (a, b) in &ranges {
                if a == b {
                    parts.push(a.to_string());
                } else {
                    parts.push(format!("{a}-{b}"));
                }
            }
            out.insert("port".into(), json!(parts.join(",")));
        }
        if let Some(ss) = robj.get("streamSettings") {
            out.insert("streamSettings".into(), from_stream(ss)?);
        }
        if let Some(sniff) = robj.get("sniffingSettings") {
            out.insert("sniffing".into(), from_sniffing(sniff)?);
        }
    }
    let proxy = v
        .get("proxySettings")
        .ok_or("缺少 proxySettings（无法确定入站协议）")?;
    let name = typed_name(proxy).unwrap_or("").to_string();
    let (protocol, settings) = from_proxy_in(&name, proxy)?;
    out.insert("protocol".into(), json!(protocol));
    if let Some(s) = settings {
        out.insert("settings".into(), s);
    }
    Ok(Value::Object(out))
}

fn from_outbound(v: &Value) -> Result<Value, String> {
    let mut out = Map::new();
    if let Some(tag) = str_of(v, "tag") {
        out.insert("tag".into(), json!(tag));
    }
    if let Some(sender) = v.get("senderSettings") {
        let sobj = body(sender, "senderSettings")?;
        if let Some(ss) = sobj.get("streamSettings") {
            out.insert("streamSettings".into(), from_stream(ss)?);
        }
        if let Some(mux) = sobj.get("multiplexSettings") {
            out.insert("mux".into(), from_mux(mux)?);
        }
    }
    let proxy = v
        .get("proxySettings")
        .ok_or("缺少 proxySettings（无法确定出站协议）")?;
    let name = typed_name(proxy).unwrap_or("").to_string();
    let (protocol, settings) = from_proxy_out(&name, proxy)?;
    out.insert("protocol".into(), json!(protocol));
    if let Some(s) = settings {
        out.insert("settings".into(), s);
    }
    Ok(Value::Object(out))
}

fn from_sniffing(v: &Value) -> Result<Value, String> {
    let obj = body(v, "sniffingSettings")?;
    let mut out = Map::new();
    out.insert("enabled".into(), json!(bool_of_value(obj.get("enabled"))));
    let dest = str_list(obj.get("destinationOverride"));
    if !dest.is_empty() {
        out.insert("destOverride".into(), json!(dest));
    }
    if bool_of_value(obj.get("metadataOnly")) {
        out.insert("metadataOnly".into(), json!(true));
    }
    if bool_of_value(obj.get("routeOnly")) {
        out.insert("routeOnly".into(), json!(true));
    }
    if let Some(list) = obj.get("domainsExcluded").and_then(|x| x.as_array()) {
        let mut out_rules = Vec::new();
        for rule in list {
            out_rules.push(json!(domain_rule_text(rule)?));
        }
        if !out_rules.is_empty() {
            out.insert("domainsExcluded".into(), Value::Array(out_rules));
        }
    }
    if let Some(list) = obj.get("ipsExcluded").and_then(|x| x.as_array()) {
        let mut out_rules = Vec::new();
        for rule in list {
            out_rules.push(json!(ip_rule_text(rule)?));
        }
        if !out_rules.is_empty() {
            out.insert("ipsExcluded".into(), Value::Array(out_rules));
        }
    }
    Ok(Value::Object(out))
}

fn from_mux(v: &Value) -> Result<Value, String> {
    let obj = body(v, "multiplexSettings")?;
    let mut out = Map::new();
    out.insert("enabled".into(), json!(bool_of_value(obj.get("enabled"))));
    if let Some(n) = i64_of(&Value::Object(obj.clone()), "concurrency") {
        if n != 0 {
            out.insert("concurrency".into(), json!(n));
        }
    }
    if let Some(n) = i64_of(&Value::Object(obj.clone()), "xudpConcurrency") {
        if n != 0 {
            out.insert("xudpConcurrency".into(), json!(n));
        }
    }
    if let Some(text) = obj.get("xudpProxyUDP443").and_then(|x| x.as_str()) {
        if !text.is_empty() {
            out.insert("xudpProxyUDP443".into(), json!(text));
        }
    }
    Ok(Value::Object(out))
}

// ---------------------------------------------------------------- 协议

fn from_proxy_in(name: &str, v: &Value) -> Result<(&'static str, Option<Value>), String> {
    let obj = body(v, "proxySettings")?;
    match name {
        "xray.proxy.socks.ServerConfig" => Ok(("socks", Some(from_socks_server(&obj)?))),
        "xray.proxy.http.ServerConfig" => Ok(("http", Some(from_http_server(&obj)?))),
        "xray.proxy.vless.inbound.Config" => Ok(("vless", Some(from_vless_in(&obj)?))),
        "xray.proxy.vmess.inbound.Config" => Ok(("vmess", Some(from_vmess_in(&obj)?))),
        "xray.proxy.trojan.ServerConfig" => Ok(("trojan", Some(from_trojan_in(&obj)?))),
        "xray.proxy.shadowsocks.ServerConfig" => Ok(("shadowsocks", Some(from_ss_in(&obj)?))),
        "xray.proxy.shadowsocks_2022.ServerConfig" => {
            Ok(("shadowsocks", Some(from_ss2022_in(&obj)?)))
        }
        "xray.proxy.shadowsocks_2022.MultiUserServerConfig" => {
            Ok(("shadowsocks", Some(from_ss2022_multi(&obj)?)))
        }
        "xray.proxy.shadowsocks_2022.RelayServerConfig" => {
            Ok(("shadowsocks", Some(from_ss2022_relay(&obj)?)))
        }
        "xray.proxy.dokodemo.Config" => Ok(("dokodemo-door", Some(from_dokodemo(&obj)?))),
        "xray.proxy.tun.Config" => Ok(("tun", Some(from_tun(&obj)?))),
        "xray.proxy.wireguard.DeviceConfig" => Ok(("wireguard", Some(from_wireguard(&obj, false)?))),
        "xray.proxy.masque.ServerConfig" => Ok(("masque", Some(from_masque_in(&obj)?))),
        "xray.proxy.hysteria.ServerConfig" => Ok(("hysteria", Some(from_hysteria_in(&obj)?))),
        other => Err(format!(
            "{other}: 该入站协议的 pb 配置暂不支持运行期转换（当前支持 socks / http / vless / vmess / trojan / shadowsocks / dokodemo-door / tun / wireguard / masque / hysteria）"
        )),
    }
}

fn from_dokodemo(obj: &Map<String, Value>) -> Result<Value, String> {
    let all = Value::Object(obj.clone());
    let mut settings = Map::new();
    if let Some(list) = obj.get("allowedNetworks").and_then(|x| x.as_array()) {
        let mut nets = Vec::new();
        for n in list {
            let name = n.as_str().unwrap_or("").to_lowercase();
            if !name.is_empty() && name != "unknown" {
                nets.push(json!(name));
            }
        }
        if !nets.is_empty() {
            settings.insert("network".into(), Value::Array(nets));
        }
    }
    if let Some(text) = ip_or_domain(obj.get("rewriteAddress"), "dokodemo rewriteAddress")? {
        settings.insert("address".into(), json!(text));
    }
    if let Some(port) = u64_of(&all, "rewritePort") {
        if port != 0 {
            settings.insert("port".into(), json!(port));
        }
    }
    if let Some(map) = obj.get("portMap").and_then(|x| x.as_object()) {
        if !map.is_empty() {
            settings.insert("portMap".into(), Value::Object(map.clone()));
        }
    }
    if bool_of(&all, "followRedirect") {
        settings.insert("followRedirect".into(), json!(true));
    }
    if let Some(level) = u64_of(&all, "userLevel") {
        if level != 0 {
            settings.insert("userLevel".into(), json!(level));
        }
    }
    Ok(Value::Object(settings))
}

/// SS-2022 多用户入站：顶部 `method` / `key` / `level` / `network`，
/// `users[]` 每项是 `{level,email,account:{key}}`，JSON 侧是 `users[{password,email,level}]`。
fn from_ss2022_multi(obj: &Map<String, Value>) -> Result<Value, String> {
    let mut settings = from_ss2022_in(obj)?;
    if let Some(list) = obj.get("users").and_then(|x| x.as_array()) {
        let mut users = Vec::new();
        for u in list {
            let (mut fields, account) = user_fields(u);
            let body = account_body(&account, "ss2022 用户账号")?;
            let key = body.get("key").and_then(|x| x.as_str()).unwrap_or("");
            if key.is_empty() {
                return Err("SS-2022 用户缺少 key".into());
            }
            fields.insert("password".into(), json!(key));
            if let Some(email) = u.get("email").and_then(|x| x.as_str()) {
                if !email.is_empty() {
                    fields.insert("email".into(), json!(email));
                }
            }
            users.push(Value::Object(fields));
        }
        if !users.is_empty() {
            settings
                .as_object_mut()
                .expect("settings 是对象")
                .insert("users".into(), Value::Array(users));
        }
    }
    Ok(settings)
}

/// SS-2022 relay 入站：`destinations[]` 每项 `{key,email,address,port,level}`，
/// JSON 侧是 `users[{password,address,port,email,level}]`。
fn from_ss2022_relay(obj: &Map<String, Value>) -> Result<Value, String> {
    let mut settings = from_ss2022_in(obj)?;
    if let Some(list) = obj.get("destinations").and_then(|x| x.as_array()) {
        let mut users = Vec::new();
        for d in list {
            let mut fields = Map::new();
            if let Some(key) = d.get("key").and_then(|x| x.as_str()) {
                fields.insert("password".into(), json!(key));
            }
            if let Some(address) = ip_or_domain(d.get("address"), "ss2022 中继地址")? {
                fields.insert("address".into(), json!(address));
            }
            if let Some(port) = u64_of(d, "port") {
                if port != 0 {
                    fields.insert("port".into(), json!(port));
                }
            }
            if let Some(email) = d.get("email").and_then(|x| x.as_str()) {
                if !email.is_empty() {
                    fields.insert("email".into(), json!(email));
                }
            }
            if let Some(level) = u64_of(d, "level") {
                if level != 0 {
                    fields.insert("level".into(), json!(level));
                }
            }
            users.push(Value::Object(fields));
        }
        if !users.is_empty() {
            settings
                .as_object_mut()
                .expect("settings 是对象")
                .insert("users".into(), Value::Array(users));
        }
    }
    Ok(settings)
}

fn from_proxy_out(name: &str, v: &Value) -> Result<(&'static str, Option<Value>), String> {
    let obj = body(v, "proxySettings")?;
    match name {
        "xray.proxy.socks.ClientConfig" => Ok(("socks", Some(from_socks_client(&obj)?))),
        "xray.proxy.http.ClientConfig" => Ok(("http", Some(from_http_client(&obj)?))),
        "xray.proxy.vless.outbound.Config" => Ok(("vless", Some(from_vless_out(&obj)?))),
        "xray.proxy.vmess.outbound.Config" => Ok(("vmess", Some(from_vmess_out(&obj)?))),
        "xray.proxy.trojan.ClientConfig" => Ok(("trojan", Some(from_trojan_out(&obj)?))),
        "xray.proxy.shadowsocks.ClientConfig" => {
            Ok(("shadowsocks", Some(from_ss_out(&obj)?)))
        }
        "xray.proxy.loopback.Config" => Ok(("loopback", Some(from_loopback(&obj)?))),
        "xray.proxy.shadowsocks_2022.ClientConfig" => {
            Ok(("shadowsocks", Some(from_ss2022_client(&obj)?)))
        }
        "xray.proxy.freedom.Config" => Ok(("freedom", Some(from_freedom(&obj)?))),
        "xray.proxy.blackhole.Config" => Ok(("blackhole", Some(from_blackhole(&obj)?))),
        "xray.proxy.wireguard.DeviceConfig" => Ok(("wireguard", Some(from_wireguard(&obj, true)?))),
        "xray.proxy.masque.ClientConfig" => Ok(("masque", Some(from_masque_out(&obj)?))),
        "xray.proxy.hysteria.ClientConfig" => Ok(("hysteria", Some(from_hysteria_out(&obj)?))),
        "xray.proxy.dns.Config" => Ok(("dns", Some(from_dns_out(&obj)?))),
        other => Err(format!(
            "{other}: 该出站协议的 pb 配置暂不支持运行期转换（当前支持 socks / http / vless / vmess / trojan / shadowsocks / freedom / blackhole / wireguard / masque / hysteria / dns）"
        )),
    }
}

fn from_socks_server(obj: &Map<String, Value>) -> Result<Value, String> {
    let all = Value::Object(obj.clone());
    let mut settings = Map::new();
    let auth = obj
        .get("authType")
        .and_then(|x| x.as_str())
        .unwrap_or("NO_AUTH");
    if auth == "PASSWORD" {
        settings.insert("auth".into(), json!("password"));
    }
    // proto 里 accounts 是 map<string,string>，dump 出来就是对象；数组形态只为兼容旧样本。
    if let Some(map) = obj.get("accounts").and_then(|x| x.as_object()) {
        let mut list = Vec::new();
        for (user, pass) in map {
            list.push(json!({"user": user, "pass": pass.as_str().unwrap_or("")}));
        }
        if !list.is_empty() {
            settings.insert("accounts".into(), Value::Array(list));
        }
    } else if let Some(accounts) = obj.get("accounts").and_then(|x| x.as_array()) {
        let mut list = Vec::new();
        for item in accounts {
            let user = str_of(item, "key").unwrap_or_default();
            let pass = item.get("value").and_then(|x| x.as_str()).unwrap_or("");
            list.push(json!({"user": user, "pass": pass}));
        }
        if !list.is_empty() {
            settings.insert("accounts".into(), Value::Array(list));
        }
    }
    if let Some(addr) = ip_or_domain(obj.get("address"), "socks.address")? {
        settings.insert("ip".into(), json!(addr));
    }
    if bool_of(&all, "udpEnabled") {
        settings.insert("udp".into(), json!(true));
    }
    if let Some(level) = u64_of(&all, "userLevel") {
        if level > 0 {
            settings.insert("userLevel".into(), json!(level));
        }
    }
    Ok(Value::Object(settings))
}

fn from_http_server(obj: &Map<String, Value>) -> Result<Value, String> {
    let all = Value::Object(obj.clone());
    let mut settings = Map::new();
    // proto 里 accounts 是 map<string,string>，dump 出来就是对象；数组形态只为兼容旧样本。
    if let Some(map) = obj.get("accounts").and_then(|x| x.as_object()) {
        let mut list = Vec::new();
        for (user, pass) in map {
            list.push(json!({"user": user, "pass": pass.as_str().unwrap_or("")}));
        }
        if !list.is_empty() {
            settings.insert("accounts".into(), Value::Array(list));
        }
    } else if let Some(accounts) = obj.get("accounts").and_then(|x| x.as_array()) {
        let mut list = Vec::new();
        for item in accounts {
            let user = str_of(item, "key").unwrap_or_default();
            let pass = item.get("value").and_then(|x| x.as_str()).unwrap_or("");
            list.push(json!({"user": user, "pass": pass}));
        }
        if !list.is_empty() {
            settings.insert("accounts".into(), Value::Array(list));
        }
    }
    if bool_of(&all, "allowTransparent") {
        settings.insert("allowTransparent".into(), json!(true));
    }
    if let Some(level) = u64_of(&all, "userLevel") {
        if level > 0 {
            settings.insert("userLevel".into(), json!(level));
        }
    }
    Ok(Value::Object(settings))
}

/// `ServerEndpoint`（出站通用）：address + port + user（level/email/account）。
fn from_endpoint(v: &Value, ctx: &str) -> Result<Value, String> {
    let mut out = Map::new();
    if let Some(addr) = ip_or_domain(v.get("address"), ctx)? {
        out.insert("address".into(), json!(addr));
    }
    if let Some(port) = u64_of(v, "port") {
        out.insert("port".into(), json!(port));
    }
    if let Some(user) = v.get("user") {
        let mut u = Map::new();
        if let Some(level) = u64_of(user, "level") {
            if level > 0 {
                u.insert("level".into(), json!(level));
            }
        }
        if let Some(email) = str_of(user, "email") {
            if !email.is_empty() {
                u.insert("email".into(), json!(email));
            }
        }
        if let Some(account) = user.get("account") {
            if let Some((_, Some(acc))) = account_settings(account)? {
                u.insert(
                    "user".into(),
                    acc.get("username").cloned().unwrap_or(json!("")),
                );
                if let Some(pass) = acc.get("password") {
                    u.insert("pass".into(), pass.clone());
                }
            }
        }
        // 26.12.22 的扁平写法：level/email/user/pass 与 address/port 同级。
        for (k, v) in u {
            out.insert(k, v);
        }
    }
    Ok(Value::Object(out))
}

/// 账号 typed message → (类型名, `{username,password}`)。
fn account_settings(v: &Value) -> Result<Option<(&'static str, Option<Value>)>, String> {
    let name = typed_name(v).unwrap_or("");
    let obj = body(v, "account")?;
    let all = Value::Object(obj.clone());
    match name {
        "xray.proxy.socks.Account" | "xray.proxy.http.Account" => {
            let mut m = Map::new();
            m.insert(
                "username".into(),
                json!(str_of(&all, "username").unwrap_or_default()),
            );
            if let Some(pass) = str_of(&all, "password") {
                if !pass.is_empty() {
                    m.insert("password".into(), json!(pass));
                }
            }
            Ok(Some(("", Some(Value::Object(m)))))
        }
        other => Err(format!("{other}: 该账号类型的 pb 配置暂不支持运行期转换")),
    }
}

fn from_socks_client(obj: &Map<String, Value>) -> Result<Value, String> {
    let server = obj.get("server").ok_or("socks 出站缺少 server")?.clone();
    from_endpoint(&server, "socks.server")
}

fn from_http_client(obj: &Map<String, Value>) -> Result<Value, String> {
    let server = obj.get("server").ok_or("http 出站缺少 server")?.clone();
    let mut endpoint = from_endpoint(&server, "http.server")?;
    if let Some(headers) = obj.get("header").and_then(|x| x.as_array()) {
        let mut map = Map::new();
        for h in headers {
            let key = str_of(h, "key").unwrap_or_default();
            let value = str_of(h, "value").unwrap_or_default();
            if !key.is_empty() {
                map.insert(key, json!(value));
            }
        }
        if !map.is_empty() {
            if let Some(e) = endpoint.as_object_mut() {
                e.insert("headers".into(), Value::Object(map));
            }
        }
    }
    Ok(endpoint)
}

fn from_freedom(obj: &Map<String, Value>) -> Result<Value, String> {
    let all = Value::Object(obj.clone());
    let mut settings = Map::new();
    if let Some(strategy) = obj.get("domainStrategy").and_then(|x| x.as_str()) {
        let text = match strategy {
            "USE_IP" => "UseIP",
            "USE_IP4" => "UseIPv4",
            "USE_IP6" => "UseIPv6",
            "USE_IP46" => "UseIP4v6",
            "USE_IP64" => "UseIP6v4",
            "FORCE_IP" => "ForceIP",
            "FORCE_IP4" => "ForceIPv4",
            "FORCE_IP6" => "ForceIPv6",
            "FORCE_IP46" => "ForceIP4v6",
            "FORCE_IP64" => "ForceIP6v4",
            other => other,
        };
        settings.insert("domainStrategy".into(), json!(text));
    }
    if let Some(level) = u64_of(&all, "userLevel") {
        if level > 0 {
            settings.insert("userLevel".into(), json!(level));
        }
    }
    if let Some(pp) = u64_of(&all, "proxyProtocol") {
        if pp > 0 {
            settings.insert("proxyProtocol".into(), json!(pp));
        }
    }
    if let Some(dest) = obj.get("destinationOverride") {
        if let Some(server) = dest.get("server") {
            let host = ip_or_domain(server.get("address"), "freedom.destinationOverride")?
                .unwrap_or_default();
            let port = u64_of(server, "port").unwrap_or(0);
            if host.is_empty() {
                return Err("freedom destinationOverride 缺少地址".into());
            }
            let text = if host.contains(':') {
                format!("[{host}]:{port}")
            } else {
                format!("{host}:{port}")
            };
            settings.insert("redirect".into(), json!(text));
        }
    }
    // `firewall` 是 26.12.22 的规范键，旧 pb 里叫 `finalRules`；输出统一用新名字。
    if let Some(rules) = obj
        .get("firewall")
        .or_else(|| obj.get("finalRules"))
        .and_then(|x| x.as_array())
    {
        let mut list = Vec::new();
        for r in rules {
            list.push(from_freedom_final_rule(r)?);
        }
        settings.insert("firewall".into(), Value::Array(list));
    }
    if let Some(frag) = obj.get("fragment").filter(|x| !x.is_null()) {
        settings.insert("fragment".into(), from_freedom_fragment(frag)?);
    }
    if let Some(list) = obj.get("noises").and_then(|x| x.as_array()) {
        let mut noises = Vec::new();
        for n in list {
            noises.push(from_freedom_noise(n)?);
        }
        settings.insert("noises".into(), Value::Array(noises));
    }
    Ok(Value::Object(settings))
}

/// 整数区间反向成 JSON 侧写法：两端相同给数字，否则给 `"min-max"`。
fn range_text(min: u64, max: u64) -> Value {
    if min == max {
        json!(min)
    } else {
        json!(format!("{min}-{max}"))
    }
}

fn from_freedom_final_rule(v: &Value) -> Result<Value, String> {
    use base64::Engine as _;
    let obj = body(v, "freedom.firewall")?;
    let mut out = Map::new();
    // pb 侧只有 `Block` 才写 `action`；JSON 侧 `action` 必填（缺省会报 unknown action）。
    let block = str_of(v, "action").is_some_and(|a| a.eq_ignore_ascii_case("Block"));
    out.insert(
        "action".into(),
        json!(if block { "block" } else { "allow" }),
    );
    if let Some(list) = obj.get("networks").and_then(|x| x.as_array()) {
        let mut nets = Vec::new();
        for n in list {
            let name = n.as_str().unwrap_or("").to_lowercase();
            if !name.is_empty() && name != "unknown" {
                nets.push(json!(name));
            }
        }
        if !nets.is_empty() {
            out.insert("network".into(), Value::Array(nets));
        }
    }
    if let Some(p) = obj.get("portList").filter(|x| !x.is_null()) {
        out.insert("port".into(), p.clone());
    }
    if let Some(list) = obj.get("ip").and_then(|x| x.as_array()) {
        let mut rules = Vec::new();
        for item in list {
            rules.push(json!(ip_rule_text(item)?));
        }
        if !rules.is_empty() {
            out.insert("ip".into(), Value::Array(rules));
        }
    }
    if let Some(delay) = obj.get("delay") {
        // 空 `{}` 也要回写成 `0`，否则重编码时这个 message 会被整个丢掉（少 2 字节）。
        let min = u64_of(delay, "min").unwrap_or(0);
        let max = u64_of(delay, "max").unwrap_or(0);
        out.insert("delay".into(), range_text(min, max));
    }
    if let Some(rep) = obj.get("reply").filter(|x| !x.is_null()) {
        let kind = str_of(rep, "type").unwrap_or_default();
        let mut r = Map::new();
        match kind.as_str() {
            // 官方 `Reply.Build` 里 `none` / `""` 都归一成 `none`。
            "" | "none" => {
                r.insert("type".into(), json!("none"));
            }
            "http" => {
                r.insert("type".into(), json!("http"));
            }
            "custom" => {
                r.insert("type".into(), json!("custom"));
                if let Some(arr) = rep.get("customResponseData").and_then(|x| x.as_array()) {
                    let bytes: Vec<u8> =
                        arr.iter().map(|x| x.as_u64().unwrap_or(0) as u8).collect();
                    if !bytes.is_empty() {
                        r.insert(
                            "customResponseData".into(),
                            json!(base64::engine::general_purpose::STANDARD.encode(&bytes)),
                        );
                    }
                }
            }
            other => {
                r.insert("type".into(), json!(other));
            }
        }
        out.insert("reply".into(), Value::Object(r));
    }
    if let Some(level) = str_of(v, "logLevel") {
        let text = match level.as_str() {
            "Unknown" => "none",
            "Debug" => "debug",
            "Warning" => "warning",
            "Error" => "error",
            // 空值等价 info，官方 block 规则总写 "Info"。
            _ => "info",
        };
        if text != "info" {
            out.insert("logLevel".into(), json!(text));
        }
    }
    Ok(Value::Object(out))
}

fn from_freedom_fragment(v: &Value) -> Result<Value, String> {
    let obj = body(v, "freedom.fragment")?;
    let from = u64_of(v, "packetsFrom").unwrap_or(0);
    let to = u64_of(v, "packetsTo").unwrap_or(0);
    let packets = if from == 0 && to == 1 {
        json!("tlshello")
    } else if from == 0 && to == 0 {
        json!("")
    } else {
        json!(format!("{from}-{to}"))
    };
    let length = range_text(
        u64_of(v, "lengthMin").unwrap_or(0),
        u64_of(v, "lengthMax").unwrap_or(0),
    );
    let interval = range_text(
        u64_of(v, "intervalMin").unwrap_or(0),
        u64_of(v, "intervalMax").unwrap_or(0),
    );
    let mut out = Map::new();
    out.insert("packets".into(), packets);
    out.insert("length".into(), length);
    out.insert("interval".into(), interval);
    let split_min = u64_of(v, "maxSplitMin").unwrap_or(0);
    let split_max = u64_of(v, "maxSplitMax").unwrap_or(0);
    if split_min > 0 || split_max > 0 {
        out.insert("maxSplit".into(), range_text(split_min, split_max));
    }
    let _ = obj;
    Ok(Value::Object(out))
}

fn from_freedom_noise(v: &Value) -> Result<Value, String> {
    let obj = body(v, "freedom.noises")?;
    let mut out = Map::new();
    let length_min = u64_of(v, "lengthMin").unwrap_or(0);
    let length_max = u64_of(v, "lengthMax").unwrap_or(0);
    if length_min > 0 || length_max > 0 {
        // `rand` 只留长度区间，类型由「无 packet 字节、只有 length*」反推。
        out.insert("type".into(), json!("rand"));
        out.insert("packet".into(), range_text(length_min, length_max));
    } else {
        let bytes: Vec<u8> = obj
            .get("packet")
            .and_then(|x| x.as_array())
            .map(|list| {
                list.iter()
                    .map(|b| b.as_u64().unwrap_or(0) as u8)
                    .collect::<Vec<u8>>()
            })
            .unwrap_or_default();
        // `str` / `hex` / `base64` 在 pb 里都是同一份字节数组，反向只能按可打印性选一种；
        // 三种写法重新编码出的 pb 完全一致。
        if !bytes.is_empty()
            && bytes
                .iter()
                .all(|b| *b == 0x20 || (0x21..=0x7e).contains(b))
        {
            out.insert("type".into(), json!("str"));
            out.insert("packet".into(), json!(String::from_utf8_lossy(&bytes)));
        } else {
            out.insert("type".into(), json!("hex"));
            out.insert("packet".into(), json!(hex_lower(&bytes)));
        }
    }
    let delay_min = u64_of(v, "delayMin").unwrap_or(0);
    let delay_max = u64_of(v, "delayMax").unwrap_or(0);
    if delay_min > 0 || delay_max > 0 {
        out.insert("delay".into(), range_text(delay_min, delay_max));
    }
    if let Some(apply) = str_of(v, "applyTo") {
        if !apply.is_empty() {
            out.insert("applyTo".into(), json!(apply));
        }
    }
    Ok(Value::Object(out))
}

fn from_loopback(obj: &Map<String, Value>) -> Result<Value, String> {
    let mut settings = Map::new();
    if let Some(tag) = obj.get("inboundTag").and_then(|x| x.as_str()) {
        if !tag.is_empty() {
            settings.insert("inboundTag".into(), json!(tag));
        }
    }
    if let Some(sn) = obj.get("sniffing").filter(|x| !x.is_null()) {
        settings.insert("sniffing".into(), from_sniffing(sn)?);
    }
    Ok(Value::Object(settings))
}

/// SS-2022 出站的 pb 只有 `address` / `port` / `method` / `key`，
/// JSON 侧对应扁平的 `address` / `port` / `method` / `password`。
fn from_ss2022_client(obj: &Map<String, Value>) -> Result<Value, String> {
    let address = obj.get("address").and_then(|x| x.as_str()).unwrap_or("");
    if address.is_empty() {
        return Err("SS-2022 出站缺少 address".into());
    }
    let port = u64_of(&Value::Object(obj.clone()), "port").unwrap_or(0);
    let method = obj.get("method").and_then(|x| x.as_str()).unwrap_or("");
    if method.is_empty() {
        return Err("SS-2022 出站缺少 method".into());
    }
    let key = obj.get("key").and_then(|x| x.as_str()).unwrap_or("");
    if key.is_empty() {
        return Err("SS-2022 出站缺少 key".into());
    }
    Ok(json!({
        "address": address,
        "port": port,
        "method": method,
        "password": key,
    }))
}

fn from_blackhole(obj: &Map<String, Value>) -> Result<Value, String> {
    let mut settings = Map::new();
    if let Some(response) = obj.get("response") {
        let mut r = Map::new();
        let kind = response
            .get("type")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let kind = match kind.as_str() {
            "none" => "none".to_string(),
            "http" => "http".to_string(),
            "" => "none".to_string(),
            other => other.to_string(),
        };
        r.insert("type".into(), json!(kind));
        if let Some(data) = bytes_of(response.get("customResponseData")) {
            if !data.is_empty() {
                use base64::Engine as _;
                r.insert(
                    "customResponseData".into(),
                    json!(base64::engine::general_purpose::STANDARD.encode(&data)),
                );
            }
        }
        settings.insert("response".into(), Value::Object(r));
    }
    Ok(Value::Object(settings))
}

// ------------------------------------------------ tun / wireguard / masque / hysteria / dns

/// `xray.proxy.tun.Config`：官方 `TunConfig` 的十个字段原样回写。
/// 除 `name`/`MTU`/`user_level` 外的系统接管键本仓只做类型校验（A1），转换不丢字段。
fn from_tun(obj: &Map<String, Value>) -> Result<Value, String> {
    let all = Value::Object(obj.clone());
    let mut s = Map::new();
    if let Some(n) = str_of(&all, "name") {
        if !n.is_empty() {
            s.insert("name".into(), json!(n));
        }
    }
    if let Some(d) = str_of(&all, "desc") {
        if !d.is_empty() {
            s.insert("desc".into(), json!(d));
        }
    }
    if let Some(m) = u64_of(&all, "MTU") {
        if m != 0 {
            s.insert("mtu".into(), json!(m));
        }
    }
    for (pk, jk) in [
        ("gateway", "gateway"),
        ("DNS", "dns"),
        ("autoSystemRoutingTable", "autoSystemRoutingTable"),
        ("autoSystemWfpBlockLeak", "autoSystemWfpBlockLeak"),
    ] {
        if let Some(a) = obj.get(pk).and_then(|x| x.as_array()) {
            let list: Vec<Value> = a
                .iter()
                .filter_map(|v| v.as_str())
                .map(|x| json!(x))
                .collect();
            if !list.is_empty() {
                s.insert(jk.into(), Value::Array(list));
            }
        }
    }
    if let Some(l) = u64_of(&all, "userLevel") {
        if l != 0 {
            s.insert("userLevel".into(), json!(l));
        }
    }
    if let Some(o) = str_of(&all, "autoOutboundsInterface") {
        if !o.is_empty() {
            s.insert("autoOutboundsInterface".into(), json!(o));
        }
    }
    if bool_of(&all, "autoSystemDnsToGateway") {
        s.insert("autoSystemDnsToGateway".into(), json!(true));
    }
    Ok(Value::Object(s))
}

/// 一个 wireguard peer（客户端形态直接是 `PeerConfig`，服务端形态在其外面套一层
/// `User{email,level,account}`）。`keepAlive` 在 pb 里是字符串，JSON 侧是数字。
fn wireguard_peer_from_pb(p: &Map<String, Value>) -> Result<Value, String> {
    let all = Value::Object(p.clone());
    let mut peer = Map::new();
    if let Some(k) = str_of(&all, "publicKey") {
        if !k.is_empty() {
            peer.insert("publicKey".into(), json!(k));
        }
    }
    if let Some(k) = str_of(&all, "preSharedKey") {
        if !k.is_empty() {
            peer.insert("preSharedKey".into(), json!(k));
        }
    }
    if let Some(ep) = str_of(&all, "endpoint") {
        if !ep.is_empty() {
            peer.insert("endpoint".into(), json!(ep));
        }
    }
    if let Some(ka) = str_of(&all, "keepAlive") {
        if let Ok(n) = ka.parse::<u64>() {
            if n != 0 {
                peer.insert("keepAlive".into(), json!(n));
            }
        }
    }
    if let Some(ips) = p.get("allowedIps").and_then(|x| x.as_array()) {
        peer.insert("allowedIPs".into(), Value::Array(ips.clone()));
    }
    Ok(Value::Object(peer))
}

fn from_wireguard(obj: &Map<String, Value>, is_client: bool) -> Result<Value, String> {
    let all = Value::Object(obj.clone());
    let mut s = Map::new();
    if let Some(k) = str_of(&all, "secretKey") {
        if !k.is_empty() {
            s.insert("secretKey".into(), json!(k));
        }
    }
    if let Some(ep) = obj.get("endpoint").and_then(|x| x.as_array()) {
        let list: Vec<Value> = ep
            .iter()
            .filter_map(|v| v.as_str())
            .map(|x| json!(x))
            .collect();
        if !list.is_empty() {
            s.insert("address".into(), Value::Array(list));
        }
    }
    let mut peers = Vec::new();
    if is_client {
        if let Some(list) = obj.get("peers").and_then(|x| x.as_array()) {
            for p in list {
                let pb = body(p, "wireguard peer")?;
                peers.push(wireguard_peer_from_pb(&pb)?);
            }
        }
    } else if let Some(list) = obj.get("users").and_then(|x| x.as_array()) {
        for u in list {
            let ub = body(u, "wireguard user")?;
            let all_u = Value::Object(ub.clone());
            let acc = account_body(
                ub.get("account").unwrap_or(&Value::Null),
                "wireguard account",
            )?;
            let mut peer = wireguard_peer_from_pb(&acc)?;
            if let Some(m) = peer.as_object_mut() {
                if let Some(email) = str_of(&all_u, "email") {
                    if !email.is_empty() {
                        m.insert("email".into(), json!(email));
                    }
                }
                if let Some(level) = u64_of(&all_u, "level") {
                    if level != 0 {
                        m.insert("level".into(), json!(level));
                    }
                }
            }
            peers.push(peer);
        }
    }
    if !peers.is_empty() {
        s.insert("peers".into(), Value::Array(peers));
    }
    if let Some(m) = u64_of(&all, "mtu") {
        if m != 0 {
            s.insert("mtu".into(), json!(m));
        }
    }
    if let Some(res) = obj.get("reserved").and_then(|x| x.as_array()) {
        if !res.is_empty() {
            s.insert("reserved".into(), Value::Array(res.clone()));
        }
    }
    if is_client {
        s.insert("IsClient".into(), json!(true));
    }
    if bool_of(&all, "noKernelTun") {
        s.insert("noKernelTun".into(), json!(true));
    }
    if let Some(dns) = obj.get("DNS").and_then(|x| x.as_array()) {
        let list: Vec<Value> = dns
            .iter()
            .filter_map(|v| v.as_str())
            .map(|x| json!(x))
            .collect();
        if !list.is_empty() {
            s.insert("remoteDNS".into(), Value::Array(list));
        }
    }
    Ok(Value::Object(s))
}

fn from_masque_in(obj: &Map<String, Value>) -> Result<Value, String> {
    let mut s = Map::new();
    if let Some(list) = obj.get("users").and_then(|x| x.as_array()) {
        let mut users = Vec::new();
        for u in list {
            let ub = body(u, "masque user")?;
            let all = Value::Object(ub.clone());
            let acc = account_body(ub.get("account").unwrap_or(&Value::Null), "masque account")?;
            let mut user = Map::new();
            if let Some(email) = str_of(&all, "email") {
                if !email.is_empty() {
                    user.insert("email".into(), json!(email));
                }
            }
            if let Some(pass) = acc.get("password").and_then(|x| x.as_str()) {
                user.insert("pass".into(), json!(pass));
            }
            if let Some(level) = u64_of(&all, "level") {
                if level != 0 {
                    user.insert("level".into(), json!(level));
                }
            }
            users.push(Value::Object(user));
        }
        if !users.is_empty() {
            s.insert("users".into(), Value::Array(users));
        }
    }
    if let Some(addr) = obj.get("address").and_then(|x| x.as_array()) {
        let list: Vec<Value> = addr
            .iter()
            .filter_map(|v| v.as_str())
            .map(|x| json!(x))
            .collect();
        if !list.is_empty() {
            s.insert("address".into(), Value::Array(list));
        }
    }
    if let Some(m) = u64_of(&Value::Object(obj.clone()), "mtu") {
        if m != 0 {
            s.insert("mtu".into(), json!(m));
        }
    }
    Ok(Value::Object(s))
}

fn from_masque_out(obj: &Map<String, Value>) -> Result<Value, String> {
    let mut s = Map::new();
    if let Some(server) = obj.get("server") {
        let sb = body(server, "masque server")?;
        if let Some(addr) = ip_or_domain(sb.get("address"), "masque server.address")? {
            s.insert("address".into(), json!(addr));
        }
        if let Some(port) = u64_of(&Value::Object(sb.clone()), "port") {
            if port != 0 {
                s.insert("port".into(), json!(port));
            }
        }
    }
    if let Some(dns) = obj.get("remoteDns").and_then(|x| x.as_array()) {
        let list: Vec<Value> = dns
            .iter()
            .filter_map(|v| v.as_str())
            .map(|x| json!(x))
            .collect();
        if !list.is_empty() {
            s.insert("remoteDNS".into(), Value::Array(list));
        }
    }
    Ok(Value::Object(s))
}

fn from_hysteria_in(obj: &Map<String, Value>) -> Result<Value, String> {
    // 官方 `HysteriaServerConfig` 没有 version 字段，JSON 侧靠 `version: 2` 选协议。
    let mut s = Map::new();
    s.insert("version".into(), json!(2));
    if let Some(list) = obj.get("users").and_then(|x| x.as_array()) {
        let mut users = Vec::new();
        for u in list {
            let ub = body(u, "hysteria user")?;
            let all = Value::Object(ub.clone());
            let acc = account_body(
                ub.get("account").unwrap_or(&Value::Null),
                "hysteria account",
            )?;
            let mut user = Map::new();
            if let Some(auth) = acc.get("auth").and_then(|x| x.as_str()) {
                user.insert("auth".into(), json!(auth));
            }
            if let Some(email) = str_of(&all, "email") {
                if !email.is_empty() {
                    user.insert("email".into(), json!(email));
                }
            }
            if let Some(level) = u64_of(&all, "level") {
                if level != 0 {
                    user.insert("level".into(), json!(level));
                }
            }
            users.push(Value::Object(user));
        }
        if !users.is_empty() {
            s.insert("users".into(), Value::Array(users));
        }
    }
    Ok(Value::Object(s))
}

fn from_hysteria_out(obj: &Map<String, Value>) -> Result<Value, String> {
    let mut s = Map::new();
    s.insert("version".into(), json!(2));
    if let Some(server) = obj.get("server") {
        let sb = body(server, "hysteria server")?;
        if let Some(addr) = ip_or_domain(sb.get("address"), "hysteria server.address")? {
            s.insert("address".into(), json!(addr));
        }
        if let Some(port) = u64_of(&Value::Object(sb.clone()), "port") {
            if port != 0 {
                s.insert("port".into(), json!(port));
            }
        }
    }
    Ok(Value::Object(s))
}

/// `xray.proxy.dns.Config`：`rewriteServer` + `userLevel` + `rule[]`。
/// `qType` 在 pb 里是连续整数列表，JSON 侧用逗号字符串（逐项写，避免区间被展开成别的集合）。
fn from_dns_out(obj: &Map<String, Value>) -> Result<Value, String> {
    let all = Value::Object(obj.clone());
    let mut s = Map::new();
    if let Some(server) = obj.get("rewriteServer") {
        let sb = body(server, "dns rewriteServer")?;
        let sb_all = Value::Object(sb.clone());
        if let Some(net) = str_of(&sb_all, "network") {
            let text = match net.as_str() {
                "TCP" => "tcp",
                "UDP" => "udp",
                "UNIX" => "unix",
                _ => "",
            };
            if !text.is_empty() {
                s.insert("rewriteNetwork".into(), json!(text));
            }
        }
        if let Some(port) = u64_of(&sb_all, "port") {
            if port != 0 {
                s.insert("rewritePort".into(), json!(port));
            }
        }
        if let Some(addr) = ip_or_domain(sb.get("address"), "dns rewriteServer.address")? {
            s.insert("rewriteAddress".into(), json!(addr));
        }
    }
    if let Some(l) = u64_of(&all, "userLevel") {
        if l != 0 {
            s.insert("userLevel".into(), json!(l));
        }
    }
    if let Some(list) = obj.get("rule").and_then(|x| x.as_array()) {
        let mut rules = Vec::new();
        for r in list {
            let rb = body(r, "dns rule")?;
            let rall = Value::Object(rb.clone());
            let mut rule = Map::new();
            let action = str_of(&rall, "action").unwrap_or_else(|| "Direct".to_string());
            let action = action.to_lowercase();
            rule.insert("action".into(), json!(action));
            if let Some(q) = rb.get("qType").and_then(|x| x.as_array()) {
                let nums: Vec<u64> = q.iter().filter_map(|v| v.as_u64()).collect();
                if !nums.is_empty() {
                    // JSON 侧的 `qType` 是官方 `PortList`：逗号串（`"28,65"`）合法，
                    // 整数数组反而会被 Go 当成 `unmarshal array into uint32` 拒掉。
                    // 所以这里按逗号串写回，与 `build_dns_outbound_rule` 的
                    // `port_list_ranges` 解析口径一致。
                    let text = nums
                        .iter()
                        .map(|n| n.to_string())
                        .collect::<Vec<_>>()
                        .join(",");
                    rule.insert("qType".into(), json!(text));
                }
            }
            if let Some(rc) = u64_of(&rall, "rCode") {
                if rc != 0 {
                    rule.insert("rCode".into(), json!(rc));
                }
            }
            if let Some(domains) = rb.get("domain").and_then(|x| x.as_array()) {
                let mut list_out = Vec::new();
                for d in domains {
                    list_out.push(json!(domain_rule_text(d)?));
                }
                if !list_out.is_empty() {
                    rule.insert("domain".into(), Value::Array(list_out));
                }
            }
            rules.push(Value::Object(rule));
        }
        if !rules.is_empty() {
            s.insert("rules".into(), Value::Array(rules));
        }
    }
    Ok(Value::Object(s))
}

// ---------------------------------------------------------------- streamSettings

fn from_stream(v: &Value) -> Result<Value, String> {
    let obj = body(v, "streamSettings")?;
    let mut out = Map::new();
    let network = obj
        .get("protocolName")
        .and_then(|x| x.as_str())
        .unwrap_or("tcp");
    let network = match network {
        "" | "tcp" => "raw",
        "websocket" => "ws",
        "splithttp" => "xhttp",
        "mkcp" => "kcp",
        other => other,
    };
    out.insert("network".into(), json!(network));
    if let Some(addr) = ip_or_domain(obj.get("address"), "streamSettings.address")? {
        out.insert("address".into(), json!(addr));
    }
    if let Some(port) = u64_of(&Value::Object(obj.clone()), "port") {
        if port != 0 {
            out.insert("port".into(), json!(port));
        }
    }
    if let Some(transports) = obj.get("transportSettings").and_then(|x| x.as_array()) {
        for t in transports {
            apply_transport(t, &mut out)?;
        }
    }
    if let Some(sec) = obj.get("securityType").and_then(|x| x.as_str()) {
        let settings = obj
            .get("securitySettings")
            .and_then(|x| x.as_array())
            .and_then(|a| a.first())
            .ok_or("securityType 存在但 securitySettings 为空")?;
        match sec {
            "xray.transport.internet.tls.Config" => {
                out.insert("security".into(), json!("tls"));
                out.insert("tlsSettings".into(), from_tls(settings)?);
            }
            "xray.transport.internet.reality.Config" => {
                out.insert("security".into(), json!("reality"));
                out.insert("realitySettings".into(), from_reality(settings)?);
            }
            other => {
                return Err(format!(
                    "{other}: 该传输安全类型的 pb 配置暂不支持运行期转换（当前支持 tls / reality）"
                ))
            }
        }
    }
    if let Some(sock) = obj.get("socketSettings") {
        out.insert("sockopt".into(), from_sockopt(sock)?);
    }
    if let Some(m) = obj.get("tcpmasks").filter(|v| !v.is_null()) {
        let list = from_final_mask_list(m, true)?;
        let fm = out
            .entry("finalmask".to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        if let Value::Object(fm_obj) = fm {
            fm_obj.insert("tcp".into(), list);
        }
    }
    if let Some(m) = obj.get("udpmasks").filter(|v| !v.is_null()) {
        let list = from_final_mask_list(m, false)?;
        let fm = out
            .entry("finalmask".to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        if let Value::Object(fm_obj) = fm {
            fm_obj.insert("udp".into(), list);
        }
    }
    if let Some(q) = obj.get("quicParams").filter(|v| !v.is_null()) {
        let qv = from_quic_params(q)?;
        let fm = out
            .entry("finalmask".to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        if let Value::Object(fm_obj) = fm {
            fm_obj.insert("quicParams".into(), qv);
        }
    }
    Ok(Value::Object(out))
}

// —— finalmask：pb 里 `tcpmasks` / `udpmasks` 是 typed mask 列表，反向逐条还原成
// `finalmask.tcp[] / udp[]`（`{type, settings}`）。暂不支持的类型显式报错，不静默丢。

fn from_final_mask_list(v: &Value, tcp: bool) -> Result<Value, String> {
    let arr = v.as_array().ok_or("finalmask 的 mask 列表必须是数组")?;
    let mut out = Vec::with_capacity(arr.len());
    for m in arr {
        out.push(from_final_mask_one(m, tcp)?);
    }
    Ok(Value::Array(out))
}

fn mask_type_name(v: &Value) -> String {
    v.get("_TypedMessage_")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string()
}

fn mask_json(mask_type: &str, settings: Map<String, Value>) -> Value {
    let mut o = Map::new();
    o.insert("type".into(), json!(mask_type));
    if !settings.is_empty() {
        o.insert("settings".into(), Value::Object(settings));
    }
    Value::Object(o)
}

fn range_str(min: i64, max: i64) -> String {
    if min == max {
        format!("{min}")
    } else {
        format!("{min}-{max}")
    }
}

fn i64_arr(v: &Value, key: &str) -> Vec<i64> {
    v.get(key)
        .and_then(|x| x.as_array())
        .map(|a| a.iter().map(|x| x.as_i64().unwrap_or(0)).collect())
        .unwrap_or_default()
}

fn from_final_mask_one(v: &Value, tcp: bool) -> Result<Value, String> {
    let all = v;
    let t = mask_type_name(v);
    let obj = body(v, "mask")?;
    match t.as_str() {
        "xray.transport.internet.finalmask.filter.Config" => {
            let mut s = Map::new();
            for (pb_key, json_key) in [
                ("blockedSourceIps", "blockedSourceIPs"),
                ("allowedSourceIps", "allowedSourceIPs"),
            ] {
                if let Some(arr) = obj.get(pb_key).and_then(|x| x.as_array()) {
                    let mut items = Vec::new();
                    for r in arr {
                        items.push(json!(ip_rule_text(r)?));
                    }
                    if !items.is_empty() {
                        s.insert(json_key.into(), Value::Array(items));
                    }
                }
            }
            Ok(mask_json("filter", s))
        }
        "xray.transport.internet.finalmask.fragment.Config" => {
            let pf = i64_of(all, "packetsFrom").unwrap_or(0);
            let pt = i64_of(all, "packetsTo").unwrap_or(0);
            let mut s = Map::new();
            if pf == 0 && pt == 0 {
                // 空 packets：builder 会原样还原成 0/0。
            } else if pf == 0 && pt == 1 {
                s.insert("packets".into(), json!("tlshello"));
            } else {
                s.insert("packets".into(), json!(range_str(pf, pt)));
            }
            let lm = i64_arr(all, "lengthsMin");
            let lx = i64_arr(all, "lengthsMax");
            if !lm.is_empty() {
                let mut lengths = Vec::new();
                for (a, b) in lm.iter().zip(lx.iter()) {
                    lengths.push(json!(range_str(*a, *b)));
                }
                s.insert("lengths".into(), Value::Array(lengths));
            }
            let dm = i64_arr(all, "delaysMin");
            let dx = i64_arr(all, "delaysMax");
            if !dm.is_empty() {
                let mut delays = Vec::new();
                for (a, b) in dm.iter().zip(dx.iter()) {
                    delays.push(json!(range_str(*a, *b)));
                }
                s.insert("delays".into(), Value::Array(delays));
            }
            let sf = i64_of(all, "maxSplitMin").unwrap_or(0);
            let st = i64_of(all, "maxSplitMax").unwrap_or(0);
            if sf != 0 || st != 0 {
                s.insert("maxSplit".into(), json!(range_str(sf, st)));
            }
            Ok(mask_json("fragment", s))
        }
        "xray.transport.internet.finalmask.sudoku.Config" => {
            let mut s = Map::new();
            for key in ["password", "ascii", "customTable"] {
                if let Some(x) = str_of(all, key).filter(|x| !x.is_empty()) {
                    s.insert(key.into(), json!(x));
                }
            }
            if let Some(arr) = obj.get("customTables").and_then(|x| x.as_array()) {
                let list: Vec<Value> = arr
                    .iter()
                    .filter_map(|x| x.as_str().map(|x| json!(x)))
                    .collect();
                if !list.is_empty() {
                    s.insert("customTables".into(), Value::Array(list));
                }
            }
            for key in ["paddingMin", "paddingMax"] {
                if let Some(n) = i64_of(all, key).filter(|n| *n != 0) {
                    s.insert(key.into(), json!(n));
                }
            }
            Ok(mask_json("sudoku", s))
        }
        "xray.transport.internet.finalmask.salamander.Config" => {
            let mut s = Map::new();
            if let Some(x) = str_of(all, "password").filter(|x| !x.is_empty()) {
                s.insert("password".into(), json!(x));
            }
            Ok(mask_json("salamander", s))
        }
        "xray.transport.internet.finalmask.salamander.GeckoConfig" => {
            let mut s = Map::new();
            if let Some(x) = str_of(all, "password").filter(|x| !x.is_empty()) {
                s.insert("password".into(), json!(x));
            }
            s.insert(
                "packetSize".into(),
                json!(range_str(
                    i64_of(all, "MinPacketSize").unwrap_or(0),
                    i64_of(all, "MaxPacketSize").unwrap_or(0)
                )),
            );
            Ok(mask_json("salamander", s))
        }
        "xray.transport.internet.finalmask.mkcp.original.Config" => Ok(Value::Object({
            let mut o = Map::new();
            o.insert("type".into(), json!("mkcp-legacy"));
            o
        })),
        "xray.transport.internet.finalmask.mkcp.aes128gcm.Config" => {
            let mut s = Map::new();
            if let Some(x) = str_of(all, "password").filter(|x| !x.is_empty()) {
                s.insert("value".into(), json!(x));
            }
            Ok(mask_json("mkcp-legacy", s))
        }
        "xray.transport.internet.finalmask.mkcp.header.Config" => {
            let id = i64_of(all, "ID").unwrap_or(0);
            let mut s = Map::new();
            let header = match id {
                0 => "dns",
                1 => "dtls",
                2 => "srtp",
                3 => "utp",
                4 => "wechat",
                5 => "wireguard",
                other => return Err(format!("mkcp header ID {other} 不认识")),
            };
            s.insert("header".into(), json!(header));
            if let Some(x) = str_of(all, "domain").filter(|x| !x.is_empty()) {
                s.insert("value".into(), json!(x));
            }
            Ok(mask_json("mkcp-legacy", s))
        }
        "xray.transport.internet.finalmask.xicmp.Config" => {
            let mut s = Map::new();
            if bool_of(all, "DGRAM") {
                s.insert("dgram".into(), json!(true));
            }
            if let Some(arr) = obj.get("IPs").and_then(|x| x.as_array()) {
                let list: Vec<Value> = arr
                    .iter()
                    .filter_map(|x| x.as_str().map(|x| json!(x)))
                    .collect();
                if !list.is_empty() {
                    s.insert("ips".into(), Value::Array(list));
                }
            }
            Ok(mask_json("xicmp", s))
        }
        "xray.transport.internet.finalmask.udphop.Config" => from_udphop_mask(&obj),
        "xray.transport.internet.finalmask.xmc.Config" => from_xmc_mask(&obj),
        "xray.transport.internet.finalmask.header.custom.TCPConfig" => from_custom_header_tcp(&obj),
        "xray.transport.internet.finalmask.header.custom.UDPConfig" => {
            from_custom_header_udp(&obj, false)
        }
        "xray.transport.internet.finalmask.header.custom.UDPStandaloneConfig" => {
            from_custom_header_udp(&obj, true)
        }
        "xray.transport.internet.finalmask.realm.Config" => from_realm_mask(&obj),
        "xray.transport.internet.finalmask.xdns.Config" => from_xdns_mask(&obj),
        "xray.transport.internet.finalmask.noise.Config" => from_noise_mask(&obj),
        other => {
            let short = other.rsplit('.').nth(1).unwrap_or(other);
            Err(format!(
                "finalmask 类型 {short} 暂不支持运行期转换（{} 下）",
                if tcp { "tcpmasks" } else { "udpmasks" }
            ))
        }
    }
}

// —— 第二批 finalmask 掩码反向：udphop / realm / xdns / noise。

fn pct_encode(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '~') {
            out.push(c);
        } else {
            out.push_str(&format!("%{:02X}", c as u32));
        }
    }
    out
}

fn collapse_ports(nums: &[i64]) -> String {
    let mut parts = Vec::new();
    let mut i = 0;
    while i < nums.len() {
        let start = nums[i];
        let mut end = start;
        while i + 1 < nums.len() && nums[i + 1] == end + 1 {
            i += 1;
            end = nums[i];
        }
        if start == end {
            parts.push(format!("{start}"));
        } else {
            parts.push(format!("{start}-{end}"));
        }
        i += 1;
    }
    parts.join(",")
}

fn from_udphop_mask(obj: &Map<String, Value>) -> Result<Value, String> {
    let all = Value::Object(obj.clone());
    let mut modes = Vec::new();
    if bool_of(&all, "local") {
        modes.push("intervalLocal");
    }
    if bool_of(&all, "remote") {
        modes.push("intervalRemote");
    }
    if bool_of(&all, "remoteOnce") {
        modes.push("perConnRemote");
    }
    let mut s = Map::new();
    if !modes.is_empty() {
        s.insert("mode".into(), json!(modes.join(",")));
    }
    s.insert(
        "interval".into(),
        json!(range_str(
            i64_of(&all, "intervalMin").unwrap_or(0),
            i64_of(&all, "intervalMax").unwrap_or(0)
        )),
    );
    if let Some(arr) = obj.get("remoteIPs").and_then(|x| x.as_array()) {
        let list: Vec<Value> = arr
            .iter()
            .filter_map(|x| x.as_str().map(|x| json!(x)))
            .collect();
        if !list.is_empty() {
            s.insert("remoteIPs".into(), Value::Array(list));
        }
    }
    if let Some(arr) = obj.get("remotePorts").and_then(|x| x.as_array()) {
        let nums: Vec<i64> = arr.iter().filter_map(|x| x.as_i64()).collect();
        if !nums.is_empty() {
            s.insert("remotePorts".into(), json!(collapse_ports(&nums)));
        }
    }
    Ok(mask_json("udphop", s))
}

fn from_realm_mask(obj: &Map<String, Value>) -> Result<Value, String> {
    let all = Value::Object(obj.clone());
    let scheme_raw = str_of(&all, "scheme").unwrap_or_else(|| "https".into());
    let scheme = if scheme_raw == "http" {
        "realm+http"
    } else {
        "realm"
    };
    let host = str_of(&all, "host").unwrap_or_default();
    let port = str_of(&all, "port").unwrap_or_default();
    let token = str_of(&all, "token").unwrap_or_default();
    let id = str_of(&all, "ID").unwrap_or_default();
    let host_part = if host.contains(':') {
        format!("[{host}]")
    } else {
        host
    };
    let url = format!(
        "{scheme}://{}@{host_part}:{port}/{}",
        pct_encode(&token),
        pct_encode(&id)
    );
    let mut s = Map::new();
    s.insert("url".into(), json!(url));
    if let Some(list) = obj.get("stunServers").and_then(|x| x.as_array()) {
        let items: Vec<Value> = list
            .iter()
            .filter_map(|x| x.as_str().map(|x| json!(x)))
            .collect();
        if !items.is_empty() {
            s.insert("stunServers".into(), Value::Array(items));
        }
    }
    if let Some(t) = obj.get("tlsConfig").filter(|v| !v.is_null()) {
        s.insert("tlsConfig".into(), from_tls(t)?);
    }
    if let Some(m) = str_of(&all, "IPMode").filter(|x| !x.is_empty()) {
        s.insert("ipMode".into(), json!(m));
    }
    if let Some(pm) = obj.get("portMapping").filter(|v| !v.is_null()) {
        let p = body(pm, "portMapping")?;
        let pv = Value::Object(p.clone());
        let mut m = Map::new();
        if bool_of(&pv, "enabled") {
            m.insert("enabled".into(), json!(true));
        }
        for key in ["timeout", "lifetime"] {
            if let Some(n) = i64_of(&pv, key).filter(|n| *n != 0) {
                m.insert(key.into(), json!(n));
            }
        }
        s.insert("portMapping".into(), Value::Object(m));
    }
    Ok(mask_json("realm", s))
}

fn from_xdns_mask(obj: &Map<String, Value>) -> Result<Value, String> {
    let all = Value::Object(obj.clone());
    let mut domains = Vec::new();
    if let Some(arr) = obj.get("domains").and_then(|x| x.as_array()) {
        let mut groups: Vec<(Vec<i64>, Vec<String>)> = Vec::new();
        for d in arr {
            let dobj = body(d, "xdns domain")?;
            let dv = Value::Object(dobj.clone());
            let name = str_of(&dv, "name").unwrap_or_default();
            let limits = [
                i64_of(&dv, "lenLimit").unwrap_or(0),
                i64_of(&dv, "labelLimit").unwrap_or(0),
                i64_of(&dv, "edns0").unwrap_or(0),
            ];
            let types: Vec<i64> = dobj
                .get("types")
                .and_then(|x| x.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_i64()).collect())
                .unwrap_or_default();
            let key = vec![limits[0], limits[1], limits[2], types.len() as i64]
                .into_iter()
                .chain(types.iter().copied())
                .collect::<Vec<i64>>();
            if let Some((k, names)) = groups.last_mut() {
                if *k == key {
                    names.push(name);
                    continue;
                }
            }
            groups.push((key, vec![name]));
        }
        for (key, names) in groups {
            let mut d = Map::new();
            let (len_limit, label_limit, edns0) = (key[0], key[1], key[2]);
            if len_limit != 0 {
                d.insert("lenLimit".into(), json!(len_limit));
            }
            if label_limit != 0 {
                d.insert("labelLimit".into(), json!(label_limit));
            }
            if edns0 != 0 {
                d.insert("edns0".into(), json!(edns0));
            }
            if key.len() > 4 {
                d.insert(
                    "types".into(),
                    Value::Array(key[4..].iter().map(|x| json!(x)).collect()),
                );
            }
            d.insert(
                "names".into(),
                Value::Array(names.into_iter().map(|n| json!(n)).collect()),
            );
            domains.push(Value::Object(d));
        }
    }
    let mut s = Map::new();
    if !domains.is_empty() {
        s.insert("domains".into(), Value::Array(domains));
    }
    let mut resolvers = Vec::new();
    if let Some(arr) = obj.get("resolvers").and_then(|x| x.as_array()) {
        for r in arr {
            let robj = body(r, "xdns resolver")?;
            let rv = Value::Object(robj.clone());
            let typ = str_of(&rv, "type").unwrap_or_default();
            let addr = str_of(&rv, "addr").unwrap_or_default();
            let addr_text = if typ == "https" {
                addr.clone()
            } else {
                format!("{typ}://{addr}")
            };
            let mut m = Map::new();
            m.insert("addrs".into(), json!([addr_text]));
            if let Some(w) = i64_of(&rv, "worker").filter(|n| *n != 0) {
                m.insert("worker".into(), json!(w));
            }
            if let Some(t) = robj.get("tlsConfig").filter(|v| !v.is_null()) {
                m.insert("tlsConfig".into(), from_tls(t)?);
            }
            if let Some(q) = robj.get("quicConfig").filter(|v| !v.is_null()) {
                m.insert("quicConfig".into(), from_quic_params(q)?);
            }
            resolvers.push(Value::Object(m));
        }
    }
    if !resolvers.is_empty() {
        s.insert("resolvers".into(), Value::Array(resolvers));
    }
    if let Some(n) = i64_of(&all, "extraPoll").filter(|n| *n != 0) {
        s.insert("extraPoll".into(), json!(n));
    }
    Ok(mask_json("xdns", s))
}

fn noise_seg_text(seg: &Value) -> Result<String, String> {
    let obj = seg.as_object().ok_or("noise segment 必须是对象")?;
    let kind = obj.get("kind").and_then(|x| x.as_str()).unwrap_or("BYTES");
    let min = obj.get("minSize").and_then(|x| x.as_i64()).unwrap_or(0);
    let max = obj.get("maxSize").and_then(|x| x.as_i64()).unwrap_or(0);
    let text = match kind {
        "BYTES" => {
            let bytes = bytes_of(obj.get("bytes")).unwrap_or_default();
            let mut hex = String::new();
            for b in &bytes {
                hex.push_str(&format!("{b:02x}"));
            }
            format!("<b 0x{hex}>")
        }
        "RANDOM" => format!("<r {}>", range_str(min, max)),
        "RANDOM_ASCII" => format!("<rc {}>", range_str(min, max)),
        "RANDOM_DIGIT" => format!("<rd {}>", range_str(min, max)),
        "TIMESTAMP" => "<t>".to_string(),
        "COUNTER" => "<c>".to_string(),
        "NONCE" => "<n>".to_string(),
        other => return Err(format!("noise segment kind {other} 不认识")),
    };
    Ok(text)
}

fn from_noise_mask(obj: &Map<String, Value>) -> Result<Value, String> {
    let all = Value::Object(obj.clone());
    let mut s = Map::new();
    let rmin = i64_of(&all, "resetMin").unwrap_or(0);
    let rmax = i64_of(&all, "resetMax").unwrap_or(0);
    if rmin != 0 || rmax != 0 {
        s.insert("reset".into(), json!(range_str(rmin, rmax)));
    }
    if let Some(script) = str_of(&all, "script").filter(|x| !x.is_empty()) {
        s.insert("script".into(), json!(script));
    }
    if let Some(arr) = obj.get("items").and_then(|x| x.as_array()) {
        let mut items = Vec::new();
        for it in arr {
            let iobj = body(it, "noise item")?;
            let iv = Value::Object(iobj.clone());
            let mut m = Map::new();
            if let Some(segments) = iobj.get("segments").and_then(|x| x.as_array()) {
                let mut text = String::new();
                for seg in segments {
                    text.push_str(&noise_seg_text(seg)?);
                }
                m.insert("type".into(), json!("exp"));
                m.insert("packet".into(), json!(text));
            } else {
                let rmin = i64_of(&iv, "randMin").unwrap_or(0);
                let rmax = i64_of(&iv, "randMax").unwrap_or(0);
                if rmin != 0 || rmax != 0 {
                    m.insert("rand".into(), json!(range_str(rmin, rmax)));
                }
                let rrmin = i64_of(&iv, "randRangeMin").unwrap_or(0);
                let rrmax = i64_of(&iv, "randRangeMax").unwrap_or(0);
                if rrmin != 0 || rrmax != 255 {
                    m.insert("randRange".into(), json!(range_str(rrmin, rrmax)));
                }
                if let Some(p) = iobj.get("packet") {
                    let bytes = bytes_of(Some(p)).unwrap_or_default();
                    if !bytes.is_empty() {
                        m.insert(
                            "packet".into(),
                            Value::Array(bytes.iter().map(|b| json!(b)).collect()),
                        );
                    }
                }
            }
            let dmin = i64_of(&iv, "delayMin").unwrap_or(0);
            let dmax = i64_of(&iv, "delayMax").unwrap_or(0);
            if dmin != 0 || dmax != 0 {
                m.insert("delay".into(), json!(range_str(dmin, dmax)));
            }
            items.push(Value::Object(m));
        }
        if !items.is_empty() {
            s.insert("noise".into(), Value::Array(items));
        }
    }
    Ok(mask_json("noise", s))
}

// —— finalmask 的 header-custom 反向：TCP 嵌套序列 / UDP 单序列 / 表达式树。

fn from_custom_transform(v: &Value) -> Result<Value, String> {
    let obj = body(v, "transform")?;
    let mut m = Map::new();
    if let Some(op) = obj
        .get("op")
        .and_then(|x| x.as_str())
        .filter(|x| !x.is_empty())
    {
        m.insert("op".into(), json!(op));
    }
    if let Some(arr) = obj.get("args").and_then(|x| x.as_array()) {
        let mut args = Vec::new();
        for a in arr {
            args.push(from_custom_transform_arg(a)?);
        }
        if !args.is_empty() {
            m.insert("args".into(), Value::Array(args));
        }
    }
    Ok(Value::Object(m))
}

fn from_custom_transform_arg(v: &Value) -> Result<Value, String> {
    let val = v.get("Value").ok_or("transform arg 缺少 Value")?;
    let vo = val.as_object().ok_or("transform arg 的 Value 必须是对象")?;
    if let Some(bytes) = vo.get("Bytes") {
        let raw = bytes_of(Some(bytes)).ok_or("transform arg 的 Bytes 必须是数组")?;
        let mut m = Map::new();
        m.insert(
            "bytes".into(),
            Value::Array(raw.iter().map(|b| json!(b)).collect()),
        );
        return Ok(Value::Object(m));
    }
    for key in ["U64", "Var", "Metadata"] {
        if let Some(x) = vo.get(key) {
            let mut m = Map::new();
            let json_key = match key {
                "U64" => "u64",
                "Var" => "reuse",
                _ => "metadata",
            };
            m.insert(json_key.into(), x.clone());
            return Ok(Value::Object(m));
        }
    }
    if let Some(expr) = vo.get("Expr") {
        let mut m = Map::new();
        m.insert("transform".into(), from_custom_transform(expr)?);
        return Ok(Value::Object(m));
    }
    Err("transform arg 的取值类型不认识".into())
}

fn from_custom_item(v: &Value, tcp: bool) -> Result<Value, String> {
    let obj = body(v, "custom item")?;
    let all = Value::Object(obj.clone());
    let mut m = Map::new();
    let dmin = i64_of(&all, "delayMin").unwrap_or(0);
    let dmax = i64_of(&all, "delayMax").unwrap_or(0);
    if tcp && (dmin != 0 || dmax != 0) {
        m.insert("delay".into(), json!(range_str(dmin, dmax)));
    }
    if let Some(r) = i64_of(&all, "rand").filter(|n| *n != 0) {
        m.insert("rand".into(), json!(r));
    }
    let rmin = i64_of(&all, "randMin").unwrap_or(0);
    let rmax = i64_of(&all, "randMax").unwrap_or(255);
    if rmin != 0 || rmax != 255 {
        m.insert("randRange".into(), json!(range_str(rmin, rmax)));
    }
    if let Some(p) = obj.get("packet") {
        let raw = bytes_of(Some(p)).ok_or("custom item 的 packet 必须是数组")?;
        if !raw.is_empty() {
            m.insert(
                "packet".into(),
                Value::Array(raw.iter().map(|b| json!(b)).collect()),
            );
        }
    }
    if let Some(s) = str_of(&all, "save").filter(|x| !x.is_empty()) {
        m.insert("capture".into(), json!(s));
    }
    if let Some(s) = str_of(&all, "var").filter(|x| !x.is_empty()) {
        m.insert("reuse".into(), json!(s));
    }
    if let Some(t) = obj.get("expr").filter(|x| !x.is_null()) {
        m.insert("transform".into(), from_custom_transform(t)?);
    }
    Ok(Value::Object(m))
}

fn from_custom_header_tcp(obj: &Map<String, Value>) -> Result<Value, String> {
    let mut s = Map::new();
    for key in ["clients", "servers", "errors"] {
        let Some(arr) = obj.get(key).and_then(|x| x.as_array()) else {
            continue;
        };
        let mut seqs = Vec::new();
        for seq in arr {
            let sobj = body(seq, "TCPSequence")?;
            let mut items = Vec::new();
            if let Some(list) = sobj.get("sequence").and_then(|x| x.as_array()) {
                for it in list {
                    items.push(from_custom_item(it, true)?);
                }
            }
            seqs.push(Value::Array(items));
        }
        s.insert(key.to_string(), Value::Array(seqs));
    }
    Ok(mask_json("header-custom", s))
}

fn from_custom_header_udp(obj: &Map<String, Value>, standalone: bool) -> Result<Value, String> {
    let mut s = Map::new();
    if standalone {
        s.insert("mode".into(), json!("standalone"));
    }
    for key in ["client", "server"] {
        let Some(arr) = obj.get(key).and_then(|x| x.as_array()) else {
            continue;
        };
        let mut items = Vec::new();
        for it in arr {
            items.push(from_custom_item(it, false)?);
        }
        s.insert(key.to_string(), Value::Array(items));
    }
    Ok(mask_json("header-custom", s))
}

// —— finalmask 的 xmc 反向：profiles 里的 uuid 从 16 字节还原成标准文本。

fn from_xmc_mask(obj: &Map<String, Value>) -> Result<Value, String> {
    let all = Value::Object(obj.clone());
    let mut s = Map::new();
    if let Some(p) = str_of(&all, "password").filter(|x| !x.is_empty()) {
        s.insert("password".into(), json!(p));
    }
    if let Some(h) = str_of(&all, "hostname").filter(|x| !x.is_empty()) {
        s.insert("hostname".into(), json!(h));
    }
    let mut profiles = Vec::new();
    if let Some(arr) = obj.get("profiles").and_then(|x| x.as_array()) {
        for p in arr {
            let pobj = body(p, "xmc profile")?;
            let pv = Value::Object(pobj.clone());
            let mut m = Map::new();
            if let Some(u) = str_of(&pv, "username") {
                m.insert("username".into(), json!(u));
            }
            if let Some(uuid) = pobj.get("uuid") {
                let raw = bytes_of(Some(uuid)).ok_or("xmc profile 的 uuid 必须是数组")?;
                if raw.len() != 16 {
                    return Err("xmc profile 的 uuid 长度不是 16".into());
                }
                let text = format!(
                    "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                    raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
                    raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15]
                );
                m.insert("uuid".into(), json!(text));
            }
            for key in ["texturesValue", "texturesSignature"] {
                if let Some(x) = str_of(&pv, key).filter(|x| !x.is_empty()) {
                    m.insert(key.into(), json!(x));
                }
            }
            profiles.push(Value::Object(m));
        }
    }
    if !profiles.is_empty() {
        s.insert("profiles".into(), Value::Array(profiles));
    }
    // paddings：proto 里是 `lengthMin/lengthMax/direction/delayMin/delayMax`，
    // JSON 侧是 `length`/`delay` 区间串 + `direction` 文本，反向往回拼。
    if let Some(arr) = obj.get("paddings").and_then(|x| x.as_array()) {
        let mut turns = Vec::new();
        for (idx, turn) in arr.iter().enumerate() {
            let tobj = body(turn, "xmc padding")?;
            let tv = Value::Object(tobj.clone());
            let len_min = i64_of(&tv, "lengthMin").unwrap_or(0);
            let len_max = i64_of(&tv, "lengthMax").unwrap_or(len_min);
            let delay_min = i64_of(&tv, "delayMin").unwrap_or(0);
            let delay_max = i64_of(&tv, "delayMax").unwrap_or(delay_min);
            let direction = match i64_of(&tv, "direction").unwrap_or(0) {
                1 => "c2s",
                2 => "s2c",
                other => {
                    return Err(format!(
                        "xmc padding turn {idx}: invalid direction {other} (must be 1 or 2)"
                    ))
                }
            };
            let mut t = Map::new();
            t.insert("length".into(), json!(xmc_range_string(len_min, len_max)));
            t.insert("direction".into(), json!(direction));
            if delay_min != 0 || delay_max != 0 {
                t.insert(
                    "delay".into(),
                    json!(xmc_range_string(delay_min, delay_max)),
                );
            }
            turns.push(Value::Object(t));
        }
        if !turns.is_empty() {
            s.insert("paddings".into(), Value::Array(turns));
        }
    }
    if bool_of(&all, "noPadding") {
        s.insert("noPadding".into(), json!(true));
    }
    if let Some(v) = i64_of(&all, "protocolVersion").filter(|v| *v != 0) {
        s.insert("protocolVersion".into(), json!(v));
    }
    Ok(mask_json("xmc", s))
}

/// `conf.ParseRangeString` 的反向写法：两端相同写单个数字，否则 `min-max`。
/// xmc 的 `length` / `delay` 在 JSON 侧必须是字符串，所以不能复用 `range_text`。
fn xmc_range_string(min: i64, max: i64) -> String {
    if min == max {
        min.to_string()
    } else {
        format!("{min}-{max}")
    }
}

/// `xray.transport.internet.QuicParams`：JSON 侧挂在 `finalmask.quicParams` 下。
/// `bbrProfile` 缺省 `standard`（官方 Build 期总会写进去），反向只在非缺省时输出，
/// 否则重编码会多出一个 JSON 键、但 pb 仍然一致。
fn from_quic_params(v: &Value) -> Result<Value, String> {
    let obj = body(v, "quicParams")?;
    let all = Value::Object(obj.clone());
    let mut m = Map::new();
    if let Some(c) = str_of(&all, "congestion") {
        if !c.is_empty() {
            m.insert("congestion".into(), json!(c));
        }
    }
    if let Some(p) = str_of(&all, "bbrProfile") {
        if !p.is_empty() && p != "standard" {
            m.insert("bbrProfile".into(), json!(p));
        }
    }
    // pb 里是 bytes/s；JSON 侧 `Bandwidth` 只接受字符串，按比特数写回才能精确还原。
    for key in ["brutalUp", "brutalDown"] {
        if let Some(n) = u64_of(&all, key) {
            if n != 0 {
                m.insert(key.into(), json!(format!("{} bps", n.saturating_mul(8))));
            }
        }
    }
    // pb 侧与 JSON 侧有两组键名不一致：`disablePathMtuDiscovery` ↔ `disablePathMTUDiscovery`。
    for (proto_key, json_key) in [
        (
            "brutalDisableLossCompensation",
            "brutalDisableLossCompensation",
        ),
        ("disablePathMtuDiscovery", "disablePathMTUDiscovery"),
        ("disableChromeParrot", "disableChromeParrot"),
        ("disableGSO", "disableGSO"),
        ("disableStatelessReset", "disableStatelessReset"),
    ] {
        if bool_of(&all, proto_key) {
            m.insert(json_key.into(), json!(true));
        }
    }
    for (proto_key, json_key) in [
        ("initStreamReceiveWindow", "initStreamReceiveWindow"),
        ("maxStreamReceiveWindow", "maxStreamReceiveWindow"),
        ("initConnReceiveWindow", "initConnectionReceiveWindow"),
        ("maxConnReceiveWindow", "maxConnectionReceiveWindow"),
        ("maxIdleTimeout", "maxIdleTimeout"),
        ("keepAlivePeriod", "keepAlivePeriod"),
        ("maxIncomingStreams", "maxIncomingStreams"),
    ] {
        if let Some(n) = i64_of(&all, proto_key) {
            if n != 0 {
                m.insert(json_key.into(), json!(n));
            }
        }
    }
    Ok(Value::Object(m))
}

/// `xray.transport.internet.hysteria.Config`：`auth` / `udpIdleTimeout`（缺省 60）/ `masq*` 一组。
fn from_hysteria_transport(obj: &Map<String, Value>) -> Result<Value, String> {
    let all = Value::Object(obj.clone());
    let mut m = Map::new();
    m.insert("version".into(), json!(2));
    if let Some(a) = str_of(&all, "auth") {
        if !a.is_empty() {
            m.insert("auth".into(), json!(a));
        }
    }
    m.insert(
        "udpIdleTimeout".into(),
        json!(u64_of(&all, "udpIdleTimeout").unwrap_or(60)),
    );
    let mut masq = Map::new();
    for (proto_key, json_key) in [
        ("masqType", "type"),
        ("masqFile", "dir"),
        ("masqUrl", "url"),
        ("masqString", "content"),
    ] {
        if let Some(v) = str_of(&all, proto_key) {
            if !v.is_empty() {
                masq.insert(json_key.into(), json!(v));
            }
        }
    }
    for (proto_key, json_key) in [
        ("masqUrlRewriteHost", "rewriteHost"),
        ("masqUrlXForwarded", "xForwarded"),
        ("masqUrlInsecure", "insecure"),
    ] {
        if bool_of(&all, proto_key) {
            masq.insert(json_key.into(), json!(true));
        }
    }
    if let Some(h) = obj.get("masqStringHeaders").and_then(|x| x.as_object()) {
        if !h.is_empty() {
            masq.insert("headers".into(), Value::Object(h.clone()));
        }
    }
    if let Some(sc) = u64_of(&all, "masqStringStatusCode") {
        if sc != 0 {
            masq.insert("statusCode".into(), json!(sc));
        }
    }
    if !masq.is_empty() {
        m.insert("masquerade".into(), Value::Object(masq));
    }
    Ok(Value::Object(m))
}

/// `xray.transport.internet.masque.Config`：`host` / `path` / `headers` / `warp` / `xmux`。
/// `warp` 的 key 在 pb 里存的是 DER（私钥 PKCS8、公钥 SPKI），JSON 侧是二者的标准 base64；
/// `host` / `path` 在启用 warp 时会被官方补成 `cloudflareaccess.com` / `/`，反向按缺省省略。
fn from_masque_transport(obj: &Map<String, Value>) -> Result<Value, String> {
    use base64::Engine as _;
    let all = Value::Object(obj.clone());
    let mut m = Map::new();
    let mut warp = None;
    if let Some(w) = obj.get("warp").and_then(|x| x.as_object()) {
        let mut wo = Map::new();
        for (pb_key, json_key) in [("privateKey", "privateKey"), ("publicKey", "publicKey")] {
            let bytes = bytes_of(w.get(pb_key)).unwrap_or_default();
            if !bytes.is_empty() {
                wo.insert(
                    json_key.into(),
                    json!(base64::engine::general_purpose::STANDARD.encode(&bytes)),
                );
            }
        }
        if let Some(addrs) = w.get("address").and_then(|x| x.as_array()) {
            if !addrs.is_empty() {
                wo.insert("address".into(), Value::Array(addrs.clone()));
            }
        }
        if !wo.is_empty() {
            warp = Some(Value::Object(wo));
        }
    }
    let warp_host_path = warp.is_some();
    if let Some(h) = str_of(&all, "host") {
        if !h.is_empty() && !(warp_host_path && h == "cloudflareaccess.com") {
            m.insert("host".into(), json!(h));
        }
    }
    if let Some(p) = str_of(&all, "path") {
        if !p.is_empty() && !(warp_host_path && p == "/") {
            m.insert("path".into(), json!(p));
        }
    }
    if let Some(w) = warp {
        m.insert("warp".into(), w);
    }
    if let Some(h) = obj.get("headers").and_then(|x| x.as_object()) {
        if !h.is_empty() {
            m.insert("headers".into(), Value::Object(h.clone()));
        }
    }
    if let Some(x) = obj.get("xmux").and_then(|x| x.as_object()) {
        let mut xmux = Map::new();
        for (key, value) in x {
            if let Some(v) = range_json(Some(value)) {
                xmux.insert(key.clone(), v);
            } else if !value.is_null() {
                xmux.insert(key.clone(), value.clone());
            }
        }
        if !xmux.is_empty() {
            m.insert("xmux".into(), Value::Object(xmux));
        }
    }
    Ok(Value::Object(m))
}

/// `headers.http.Config` → JSON `{type:"http", request:{...}, response:{...}}`。
/// pb 里每个 `Header` 是 `{name, value[]}`，JSON 侧要合成 `{name: [value...]}`；
/// 正向按名字排序重编，这里也按名字排序，保证 pb 字节一致。
fn from_http_header(obj: &Map<String, Value>) -> Result<Value, String> {
    // 内置模板在 pb 里的名字顺序不是字典序，而 JSON 显式 `headers` 会被正向按名字排序；
    // 因此「非字典序」只可能是模板，省略即可让正向原样重建（UA 由版本号确定性生成）。
    fn headers_of(v: &Map<String, Value>, ctx: &str) -> Result<Option<Value>, String> {
        let mut by_name: std::collections::BTreeMap<String, Vec<Value>> = Default::default();
        let mut order = Vec::new();
        if let Some(list) = v.get("header").and_then(|x| x.as_array()) {
            for h in list {
                let hobj = body(h, ctx)?;
                let name = hobj.get("name").and_then(|x| x.as_str()).unwrap_or("");
                if name.is_empty() {
                    continue;
                }
                if order.last() != Some(&name.to_string()) {
                    order.push(name.to_string());
                }
                let vals = by_name.entry(name.to_string()).or_default();
                if let Some(arr) = hobj.get("value").and_then(|x| x.as_array()) {
                    for val in arr {
                        vals.push(val.clone());
                    }
                }
            }
        }
        let mut sorted = order.clone();
        sorted.sort();
        if order != sorted || order.is_empty() {
            return Ok(None);
        }
        Ok(Some(Value::Object(
            by_name
                .into_iter()
                .map(|(k, v)| (k, Value::Array(v)))
                .collect(),
        )))
    }

    let mut m = Map::new();
    m.insert("type".into(), json!("http"));
    if let Some(req) = obj.get("request") {
        let robj = body(req, "tcpSettings.header.request")?;
        let mut r = Map::new();
        if let Some(v) = robj.get("version") {
            let vobj = body(v, "tcpSettings.header.request.version")?;
            if let Some(text) = vobj.get("value").and_then(|x| x.as_str()) {
                if !text.is_empty() {
                    r.insert("version".into(), json!(text));
                }
            }
        }
        if let Some(v) = robj.get("method") {
            let vobj = body(v, "tcpSettings.header.request.method")?;
            if let Some(text) = vobj.get("value").and_then(|x| x.as_str()) {
                if !text.is_empty() {
                    r.insert("method".into(), json!(text));
                }
            }
        }
        let uri = str_list(robj.get("uri"));
        if !uri.is_empty() {
            r.insert("path".into(), json!(uri));
        }
        if let Some(hs) = headers_of(&robj, "tcpSettings.header.request.header")? {
            r.insert("headers".into(), hs);
        }
        m.insert("request".into(), Value::Object(r));
    }
    if let Some(resp) = obj.get("response") {
        let robj = body(resp, "tcpSettings.header.response")?;
        let mut r = Map::new();
        if let Some(v) = robj.get("version") {
            let vobj = body(v, "tcpSettings.header.response.version")?;
            if let Some(text) = vobj.get("value").and_then(|x| x.as_str()) {
                if !text.is_empty() {
                    r.insert("version".into(), json!(text));
                }
            }
        }
        if let Some(v) = robj.get("status") {
            let sobj = body(v, "tcpSettings.header.response.status")?;
            let code = sobj.get("code").and_then(|x| x.as_str()).unwrap_or("");
            let reason = sobj.get("reason").and_then(|x| x.as_str()).unwrap_or("");
            // 正向只在用户给了 status/reason 时才建 Status 消息，重建时补默认 200/OK。
            if !code.is_empty() {
                r.insert("status".into(), json!(code));
            }
            if !reason.is_empty() {
                r.insert("reason".into(), json!(reason));
            }
        }
        if let Some(hs) = headers_of(&robj, "tcpSettings.header.response.header")? {
            r.insert("headers".into(), hs);
        }
        m.insert("response".into(), Value::Object(r));
    }
    Ok(Value::Object(m))
}

fn apply_transport(t: &Value, out: &mut Map<String, Value>) -> Result<(), String> {
    // `TransportConfig{protocolName, settings(TypedMessage)}`：真正的载荷在 settings 里。
    let inner = t.get("settings").ok_or("transportSettings 缺少 settings")?;
    let name = typed_name(inner).unwrap_or("");
    let obj = body(inner, "transportSettings.settings")?;
    match name {
        "xray.transport.internet.raw.Config" => {
            let mut m = Map::new();
            if let Some(header) = obj.get("headerSettings") {
                let kind = typed_name(header).unwrap_or("");
                match kind {
                    "xray.transport.internet.headers.noop.ConnectionConfig" => {
                        m.insert("header".into(), json!({"type": "none"}));
                    }
                    "xray.transport.internet.headers.http.Config" => {
                        let h = body(header, "tcpSettings.header")?;
                        m.insert("header".into(), from_http_header(&h)?);
                    }
                    other => {
                        return Err(format!(
                            "{other}: TCP 混淆头暂不支持运行期转换（当前支持 none / http）"
                        ))
                    }
                }
            }
            if bool_of_value(obj.get("acceptProxyProtocol")) {
                m.insert("acceptProxyProtocol".into(), json!(true));
            }
            out.insert("tcpSettings".into(), Value::Object(m));
            Ok(())
        }
        "xray.transport.internet.splithttp.Config" => {
            out.insert("xhttpSettings".into(), from_xhttp(&obj)?);
            Ok(())
        }
        "xray.transport.internet.kcp.Config" => {
            let all = Value::Object(obj.clone());
            let mut m = Map::new();
            for (proto_key, json_key) in [
                ("mtu", "mtu"),
                ("tti", "tti"),
                ("uplinkCapacity", "uplinkCapacity"),
                ("downlinkCapacity", "downlinkCapacity"),
                ("cwndMultiplier", "cwndMultiplier"),
                ("maxSendingWindow", "maxSendingWindow"),
            ] {
                if let Some(n) = u64_of(&all, proto_key) {
                    m.insert(json_key.into(), json!(n));
                }
            }
            out.insert("kcpSettings".into(), Value::Object(m));
            Ok(())
        }
        "xray.transport.internet.hysteria.Config" => {
            out.insert("hysteriaSettings".into(), from_hysteria_transport(&obj)?);
            Ok(())
        }
        "xray.transport.internet.xdrive.Config" => {
            out.insert(
                "xdriveSettings".into(),
                from_xdrive_transport(&obj)?,
            );
            Ok(())
        }
        "xray.transport.internet.masque.Config" => {
            out.insert("masqueSettings".into(), from_masque_transport(&obj)?);
            Ok(())
        }
        "xray.transport.internet.websocket.Config" => {
            out.insert("wsSettings".into(), from_ws(&obj, "wsSettings")?);
            Ok(())
        }
        "xray.transport.internet.httpupgrade.Config" => {
            out.insert(
                "httpupgradeSettings".into(),
                from_ws(&obj, "httpupgradeSettings")?,
            );
            Ok(())
        }
        "xray.transport.internet.grpc.encoding.Config" => {
            let mut m = Map::new();
            if let Some(text) = obj.get("serviceName").and_then(|x| x.as_str()) {
                if !text.is_empty() {
                    m.insert("serviceName".into(), json!(text));
                }
            }
            if bool_of_value(obj.get("permitWithoutStream")) {
                m.insert("permit_without_stream".into(), json!(true));
            }
            if let Some(text) = obj.get("userAgent").and_then(|x| x.as_str()) {
                if !text.is_empty() {
                    m.insert("user_agent".into(), json!(text));
                }
            }
            let all_grpc = Value::Object(obj.clone());
            if let Some(a) = str_of(&all_grpc, "authority") {
                if !a.is_empty() {
                    m.insert("authority".into(), json!(a));
                }
            }
            if bool_of(&all_grpc, "multiMode") {
                m.insert("multiMode".into(), json!(true));
            }
            for (proto_key, json_key) in [
                ("idleTimeout", "idle_timeout"),
                ("healthCheckTimeout", "health_check_timeout"),
                ("initialWindowsSize", "initial_windows_size"),
            ] {
                if let Some(n) = i64_of(&all_grpc, proto_key) {
                    if n > 0 {
                        m.insert(json_key.into(), json!(n));
                    }
                }
            }
            out.insert("grpcSettings".into(), Value::Object(m));
            Ok(())
        }
        other => Err(format!(
            "[{other}] 该传输方式的 pb 配置暂不支持运行期转换（当前支持 tcp / ws / httpupgrade / grpc / xhttp / kcp / hysteria / masque / xdrive）"
        )),
    }
}

/// `xray.transport.internet.xdrive.Config`：`remoteFolder` / `service` / `secrets` /
/// 八个数值键 / `template`（pb 里存的是 JSON 文本）/ `s3` / `xmux`。
fn from_xdrive_transport(obj: &Map<String, Value>) -> Result<Value, String> {
    let all = Value::Object(obj.clone());
    let mut m = Map::new();
    for key in ["remoteFolder", "service"] {
        if let Some(text) = str_of(&all, key) {
            if !text.is_empty() {
                m.insert(key.into(), json!(text));
            }
        }
    }
    let secrets = str_list(obj.get("secrets"));
    if !secrets.is_empty() {
        m.insert("secrets".into(), json!(secrets));
    }
    for key in [
        "segmentBytes",
        "flushIntervalMs",
        "pollIntervalMs",
        "maxPollIntervalMs",
        "sessionTtlSeconds",
        "concurrency",
        "eagerWindowMs",
        "holeTimeoutMs",
    ] {
        if let Some(n) = u64_of(&all, key) {
            if n != 0 {
                m.insert(key.into(), json!(n));
            }
        }
    }
    if let Some(text) = str_of(&all, "template") {
        if !text.is_empty() {
            let template: Value = serde_json::from_str(&text)
                .map_err(|e| format!("xdrive template 不是合法 JSON: {e}"))?;
            m.insert("template".into(), template);
        }
    }
    if let Some(s3) = obj.get("s3") {
        let sb = body(s3, "xdriveSettings.s3")?;
        let mut so = Map::new();
        for key in ["endpoint", "region", "bucket"] {
            if let Some(text) = sb.get(key).and_then(|x| x.as_str()) {
                if !text.is_empty() {
                    so.insert(key.into(), json!(text));
                }
            }
        }
        // 正向默认 path_style=true，pb 里是显式 bool，原样回填。
        so.insert(
            "pathStyle".into(),
            json!(bool_of_value(sb.get("pathStyle"))),
        );
        m.insert("s3".into(), Value::Object(so));
    }
    if let Some(x) = obj.get("xmux").and_then(|x| x.as_object()) {
        let mut xmux = Map::new();
        for (key, value) in x {
            if let Some(v) = range_json(Some(value)) {
                xmux.insert(key.clone(), v);
            } else if !value.is_null() {
                xmux.insert(key.clone(), value.clone());
            }
        }
        if !xmux.is_empty() {
            m.insert("xmux".into(), Value::Object(xmux));
        }
    }
    Ok(Value::Object(m))
}

fn from_ws(obj: &Map<String, Value>, ctx: &str) -> Result<Value, String> {
    let all = Value::Object(obj.clone());
    let mut m = Map::new();
    let mut path = obj
        .get("path")
        .and_then(|x| x.as_str())
        .unwrap_or_default()
        .to_string();
    // `ed` 在 JSON 里是 path 的查询参数（官方 Build 时从 `?ed=` 摘出来存独立字段），
    // 反向拼回查询串；无查询时接 `?ed=`，已有查询时接 `&ed=`。
    if let Some(ed) = u64_of(&all, "ed").filter(|n| *n > 0) {
        let sep = if path.contains('?') { '&' } else { '?' };
        path = format!("{path}{sep}ed={ed}");
    }
    if !path.is_empty() {
        m.insert("path".into(), json!(path));
    }
    if let Some(host) = obj.get("host").and_then(|x| x.as_str()) {
        if !host.is_empty() {
            m.insert("host".into(), json!(host));
        }
    }
    if let Some(headers) = obj.get("header").and_then(|x| x.as_object()) {
        if !headers.is_empty() {
            m.insert("headers".into(), Value::Object(headers.clone()));
        }
    }
    if bool_of(&all, "acceptProxyProtocol") {
        m.insert("acceptProxyProtocol".into(), json!(true));
    }
    // `heartbeatPeriod` 只有 WebSocket 的 JSON 配置有这个键。
    if ctx.starts_with("ws") {
        if let Some(hb) = u64_of(&all, "heartbeatPeriod").filter(|n| *n > 0) {
            m.insert("heartbeatPeriod".into(), json!(hb));
        }
    }
    Ok(Value::Object(m))
}

fn from_tls(v: &Value) -> Result<Value, String> {
    let obj = body(v, "tlsSettings")?;
    let all = Value::Object(obj.clone());
    let mut m = Map::new();
    if let Some(name) = obj.get("serverName").and_then(|x| x.as_str()) {
        if !name.is_empty() {
            m.insert("serverName".into(), json!(name));
        }
    }
    let alpn = str_list(obj.get("nextProtocol"));
    if !alpn.is_empty() {
        m.insert("alpn".into(), json!(alpn));
    }
    if let Some(fp) = obj.get("fingerprint").and_then(|x| x.as_str()) {
        if !fp.is_empty() {
            m.insert("fingerprint".into(), json!(fp));
        }
    }
    if let Some(certs) = obj.get("certificate").and_then(|x| x.as_array()) {
        let mut list = Vec::new();
        for c in certs {
            list.push(from_tls_cert(c)?);
        }
        if !list.is_empty() {
            m.insert("certificates".into(), Value::Array(list));
        }
    }
    if let Some(pins) = obj.get("pinnedPeerCertSha256").and_then(|x| x.as_array()) {
        let mut parts = Vec::new();
        for pin in pins {
            if let Some(bytes) = bytes_of(Some(pin)) {
                parts.push(hex_lower(&bytes));
            }
        }
        if !parts.is_empty() {
            m.insert("pinnedPeerCertSha256".into(), json!(parts.join(",")));
        }
    }
    let names = str_list(obj.get("verifyPeerCertByName"));
    if !names.is_empty() {
        m.insert("verifyPeerCertByName".into(), json!(names.join(",")));
    }
    for (proto_key, json_key) in [
        ("enableSessionResumption", "enableSessionResumption"),
        ("disableSystemRoot", "disableSystemRoot"),
        ("rejectUnknownSni", "rejectUnknownSni"),
        ("useSystemCa", "useSystemCA"),
    ] {
        if bool_of(&all, proto_key) {
            m.insert(json_key.into(), json!(true));
        }
    }
    for (proto_key, json_key) in [
        ("minVersion", "minVersion"),
        ("maxVersion", "maxVersion"),
        ("cipherSuites", "cipherSuites"),
        ("masterKeyLog", "masterKeyLog"),
        ("echConfigList", "echConfigList"),
    ] {
        if let Some(text) = str_of(&all, proto_key) {
            if !text.is_empty() {
                m.insert(json_key.into(), json!(text));
            }
        }
    }
    let curves = str_list(obj.get("curvePreferences"));
    if !curves.is_empty() {
        m.insert("curvePreferences".into(), json!(curves));
    }
    if let Some(bytes) = bytes_of(obj.get("echServerKeys")) {
        use base64::Engine as _;
        m.insert(
            "echServerKeys".into(),
            json!(base64::engine::general_purpose::STANDARD.encode(&bytes)),
        );
    }
    if let Some(ecs) = obj.get("echSocketSettings") {
        m.insert("echSockopt".into(), from_sockopt(ecs)?);
    }
    Ok(Value::Object(m))
}

fn from_tls_cert(v: &Value) -> Result<Value, String> {
    let mut m = Map::new();
    if let Some(path) = v.get("certificatePath").and_then(|x| x.as_str()) {
        if !path.is_empty() {
            m.insert("certificateFile".into(), json!(path));
        }
    } else if let Some(bytes) = bytes_of(v.get("certificate")) {
        m.insert(
            "certificate".into(),
            json!([String::from_utf8_lossy(&bytes).to_string()]),
        );
    }
    if let Some(path) = v.get("keyPath").and_then(|x| x.as_str()) {
        if !path.is_empty() {
            m.insert("keyFile".into(), json!(path));
        }
    } else if let Some(bytes) = bytes_of(v.get("key")) {
        // 与 `certificate` 对称：字节按行拆成 PEM 行数组，正向建配置时再 `join("\n")` 还原。
        m.insert(
            "key".into(),
            json!([String::from_utf8_lossy(&bytes).to_string()]),
        );
    }
    if let Some(usage) = v.get("usage").and_then(|x| x.as_str()) {
        match usage {
            "" | "ENCIPHERMENT" => {}
            "AUTHORITY_VERIFY" => {
                m.insert("usage".into(), json!("verify"));
            }
            "AUTHORITY_ISSUE" => {
                m.insert("usage".into(), json!("issue"));
            }
            other => return Err(format!("证书 usage={other} 暂不支持运行期转换")),
        }
    }
    if bool_of_value(v.get("OneTimeLoading")) {
        m.insert("oneTimeLoading".into(), json!(true));
    }
    if let Some(n) = u64_of(v, "ocspStapling") {
        if n != 0 {
            m.insert("ocspStapling".into(), json!(n));
        }
    }
    if bool_of_value(v.get("buildChain")) {
        m.insert("buildChain".into(), json!(true));
    }
    Ok(Value::Object(m))
}

fn from_reality(v: &Value) -> Result<Value, String> {
    let obj = body(v, "realitySettings")?;
    let all = Value::Object(obj.clone());
    let mut m = Map::new();
    if let Some(name) = obj.get("serverName").and_then(|x| x.as_str()) {
        if !name.is_empty() {
            m.insert("serverName".into(), json!(name));
        }
    }
    // reality 的指纹字段在 proto 里叫 `Fingerprint`（首字母大写），与 TLS 的
    // `fingerprint` 不同名，这里两个都认。
    if let Some(fp) = obj
        .get("Fingerprint")
        .or_else(|| obj.get("fingerprint"))
        .and_then(|x| x.as_str())
    {
        if !fp.is_empty() {
            m.insert("fingerprint".into(), json!(fp));
        }
    }
    if let Some(pk) = bytes_of(obj.get("publicKey")) {
        if !pk.is_empty() {
            m.insert("publicKey".into(), json!(b64_url(&pk)));
        }
    }
    if let Some(sid) = bytes_of(obj.get("shortId")) {
        if sid.iter().any(|b| *b != 0) {
            let end = sid
                .iter()
                .rposition(|b| *b != 0)
                .map(|i| i + 1)
                .unwrap_or(0);
            m.insert("shortId".into(), json!(hex_lower(&sid[..end])));
        }
    }
    if let Some(x) = obj.get("spiderX").and_then(|x| x.as_str()) {
        if !x.is_empty() {
            m.insert("spiderX".into(), json!(x));
        }
    }
    if let Some(vk) = bytes_of(obj.get("mldsa65Verify")) {
        if !vk.is_empty() {
            m.insert("mldsa65Verify".into(), json!(b64_url(&vk)));
        }
    }
    if let Some(key) = bytes_of(obj.get("privateKey")) {
        if !key.is_empty() {
            m.insert("privateKey".into(), json!(b64_url(&key)));
        }
    }
    let names = str_list(obj.get("serverNames"));
    if !names.is_empty() {
        m.insert("serverNames".into(), json!(names));
    }
    if let Some(ids) = obj.get("shortIds").and_then(|x| x.as_array()) {
        let mut list = Vec::new();
        for id in ids {
            if let Some(bytes) = bytes_of(Some(id)) {
                let end = bytes
                    .iter()
                    .rposition(|b| *b != 0)
                    .map(|i| i + 1)
                    .unwrap_or(0);
                list.push(hex_lower(&bytes[..end]));
            }
        }
        if !list.is_empty() {
            m.insert("shortIds".into(), json!(list));
        }
    }
    if let Some(seed) = bytes_of(obj.get("mldsa65Seed")) {
        if !seed.is_empty() {
            m.insert("mldsa65Seed".into(), json!(b64_url(&seed)));
        }
    }
    for (key, out_key) in [
        ("minClientVer", "minClientVer"),
        ("maxClientVer", "maxClientVer"),
    ] {
        if let Some(bytes) = bytes_of(obj.get(key)) {
            if !bytes.is_empty() {
                let text = bytes
                    .iter()
                    .map(|b| b.to_string())
                    .collect::<Vec<_>>()
                    .join(".");
                m.insert(out_key.into(), json!(text));
            }
        }
    }
    if let Some(diff) = u64_of(&all, "maxTimeDiff") {
        if diff != 0 {
            m.insert("maxTimeDiff".into(), json!(diff));
        }
    }
    if let Some(dest) = obj.get("dest").and_then(|x| x.as_str()) {
        if !dest.is_empty() {
            m.insert("target".into(), json!(dest));
        }
    }
    if let Some(ty) = obj.get("type").and_then(|x| x.as_str()) {
        if !ty.is_empty() {
            m.insert("type".into(), json!(ty));
        }
    }
    if let Some(xver) = u64_of(&all, "xver") {
        if xver != 0 {
            m.insert("xver".into(), json!(xver));
        }
    }
    if bool_of(&all, "show") {
        m.insert("show".into(), json!(true));
    }
    if let Some(text) = obj.get("masterKeyLog").and_then(|x| x.as_str()) {
        if !text.is_empty() {
            m.insert("masterKeyLog".into(), json!(text));
        }
    }
    for (key, out_key) in [
        ("limitFallbackUpload", "limitFallbackUpload"),
        ("limitFallbackDownload", "limitFallbackDownload"),
    ] {
        if let Some(limit) = obj.get(key).filter(|x| !x.is_null()) {
            let mut lim = Map::new();
            for (proto_key, json_key) in [
                ("afterBytes", "AfterBytes"),
                ("bytesPerSec", "BytesPerSec"),
                ("burstBytesPerSec", "BurstBytesPerSec"),
            ] {
                if let Some(n) = u64_of(limit, proto_key) {
                    if n != 0 {
                        lim.insert(json_key.into(), json!(n));
                    }
                }
            }
            if !lim.is_empty() {
                m.insert(out_key.into(), Value::Object(lim));
            }
        }
    }
    Ok(Value::Object(m))
}

fn from_sockopt(v: &Value) -> Result<Value, String> {
    let obj = body(v, "socketSettings")?;
    let all = Value::Object(obj.clone());
    let mut m = Map::new();
    if let Some(n) = i64_of(&all, "mark") {
        if n != 0 {
            m.insert("mark".into(), json!(n));
        }
    }
    if let Some(tfo) = i64_of(&all, "tfo") {
        match tfo {
            0 => {}
            256 => {
                m.insert("tcpFastOpen".into(), json!(true));
            }
            -1 => {
                m.insert("tcpFastOpen".into(), json!(false));
            }
            n => {
                m.insert("tcpFastOpen".into(), json!(n));
            }
        }
    }
    if let Some(tp) = obj.get("tproxy").and_then(|x| x.as_str()) {
        let text = match tp {
            "TProxy" => "tproxy",
            "Redirect" => "redirect",
            _ => "",
        };
        if !text.is_empty() {
            m.insert("tproxy".into(), json!(text));
        }
    }
    if let Some(ds) = obj.get("domainStrategy").and_then(|x| x.as_str()) {
        let text = match ds {
            "AS_IS" | "" => "",
            "USE_IP" => "UseIP",
            "USE_IP4" => "UseIPv4",
            "USE_IP6" => "UseIPv6",
            "USE_IP46" => "UseIP4v6",
            "USE_IP64" => "UseIP6v4",
            "FORCE_IP" => "ForceIP",
            "FORCE_IP4" => "ForceIPv4",
            "FORCE_IP6" => "ForceIPv6",
            "FORCE_IP46" => "ForceIP4v6",
            "FORCE_IP64" => "ForceIP6v4",
            other => other,
        };
        if !text.is_empty() {
            m.insert("domainStrategy".into(), json!(text));
        }
    }
    for (key, out_key) in [
        ("dialerProxy", "dialerProxy"),
        ("tcpCongestion", "tcpCongestion"),
        ("interface", "interface"),
    ] {
        if let Some(text) = obj.get(key).and_then(|x| x.as_str()) {
            if !text.is_empty() {
                m.insert(out_key.into(), json!(text));
            }
        }
    }
    for key in [
        "tcpKeepAliveInterval",
        "tcpKeepAliveIdle",
        "tcpWindowClamp",
        "tcpMaxSeg",
        "tcpUserTimeout",
    ] {
        if let Some(n) = i64_of(&all, key) {
            if n != 0 {
                m.insert(key.into(), json!(n));
            }
        }
    }
    if bool_of(&all, "acceptProxyProtocol") {
        m.insert("acceptProxyProtocol".into(), json!(true));
    }
    if bool_of_value(obj.get("v6only")) {
        m.insert("v6only".into(), json!(true));
    }
    if let Some(list) = obj.get("customSockopt").and_then(|x| x.as_array()) {
        let mut out_list = Vec::new();
        for item in list {
            let mut cs = Map::new();
            for key in ["system", "network", "level", "opt", "value"] {
                if let Some(text) = item.get(key).and_then(|x| x.as_str()) {
                    if !text.is_empty() {
                        cs.insert(key.into(), json!(text));
                    }
                }
            }
            if let Some(text) = item.get("type").and_then(|x| x.as_str()) {
                if !text.is_empty() {
                    cs.insert("type".into(), json!(text));
                }
            }
            out_list.push(Value::Object(cs));
        }
        if !out_list.is_empty() {
            m.insert("customSockopt".into(), Value::Array(out_list));
        }
    }
    // 这三个字段在 JSON 侧没有对应键（pb-only），rxray 运行期也没有接线；
    // 出现时明确报错而不是静默丢，保证「不能翻译就不装作翻译了」。
    for key in ["penetrate", "tcpMptcp", "receiveOriginalDestAddress"] {
        if obj.get(key).is_some() {
            return Err(format!("sockopt.{key} 暂不支持运行期转换"));
        }
    }
    Ok(Value::Object(m))
}
// ---------------------------------------------------------------- vless

/// `common.protocol.User` → `{level, email, account 字段}`。
fn user_fields(v: &Value) -> (Map<String, Value>, Value) {
    let mut m = Map::new();
    if let Some(level) = u64_of(v, "level") {
        if level > 0 {
            m.insert("level".into(), json!(level));
        }
    }
    let account = v.get("account").cloned().unwrap_or(Value::Null);
    (m, account)
}

fn account_body(account: &Value, ctx: &str) -> Result<Map<String, Value>, String> {
    if account.is_null() {
        return Ok(Map::new());
    }
    body(account, ctx)
}

fn from_vless_in(obj: &Map<String, Value>) -> Result<Value, String> {
    let mut settings = Map::new();
    let mut users = Vec::new();
    if let Some(list) = obj.get("users").and_then(|x| x.as_array()) {
        for u in list {
            let (mut user, account) = user_fields(u);
            let acc = account_body(&account, "vless account")?;
            let id = acc
                .get("id")
                .and_then(|x| x.as_str())
                .ok_or("vless 用户缺少 id")?;
            user.insert("id".into(), json!(id));
            if let Some(flow) = acc.get("flow").and_then(|x| x.as_str()) {
                if !flow.is_empty() {
                    user.insert("flow".into(), json!(flow));
                }
            }
            users.push(Value::Object(user));
        }
    }
    if !users.is_empty() {
        settings.insert("clients".into(), Value::Array(users));
    }
    let decryption = obj
        .get("decryption")
        .and_then(|x| x.as_str())
        .unwrap_or("none");
    match mlkem_inbound_decryption(obj, decryption) {
        Ok(Some(text)) => {
            settings.insert("decryption".into(), json!(text));
        }
        Ok(None) => {
            settings.insert("decryption".into(), json!("none"));
        }
        Err(e) => return Err(e),
    }
    if let Some(fbs) = obj.get("fallbacks").and_then(|x| x.as_array()) {
        let mut list = Vec::new();
        for fb in fbs {
            list.push(from_fallback(fb)?);
        }
        if !list.is_empty() {
            settings.insert("fallbacks".into(), Value::Array(list));
        }
    }
    Ok(Value::Object(settings))
}

/// 入站 `decryption` 在 pb 里只存 mlkem 尾巴，`xorMode` / `secondsFrom` / `secondsTo` / `padding`
/// 是同一份字符串拆出去的独立字段；这里按官方 `parse_mlkem` 的拆法逆拼回去。
fn mlkem_inbound_decryption(
    obj: &Map<String, Value>,
    tail: &str,
) -> Result<Option<String>, String> {
    if tail == "none" {
        return Ok(None);
    }
    let all = Value::Object(obj.clone());
    let mode = match u64_of(&all, "xorMode").unwrap_or(0) {
        0 => "native",
        1 => "xorpub",
        2 => "random",
        other => return Err(format!("VLESS xorMode={other} 暂不支持运行期转换")),
    };
    let from = i64_of(&all, "secondsFrom").unwrap_or(0);
    let to = i64_of(&all, "secondsTo").unwrap_or(0);
    let time = if to != 0 {
        format!("{from}-{to}s")
    } else {
        format!("{from}s")
    };
    let padding = str_of(&all, "padding").unwrap_or_default();
    let suffix = if padding.is_empty() {
        tail.to_string()
    } else {
        format!("{padding}.{tail}")
    };
    Ok(Some(format!("mlkem768x25519plus.{mode}.{time}.{suffix}")))
}

/// 出站账号：`encryption` 存尾巴，`xorMode` / `seconds` / `padding` 拆开存；`0` 秒是 `1rtt`。
fn mlkem_outbound_encryption(
    acc: &Map<String, Value>,
    tail: &str,
) -> Result<Option<String>, String> {
    if tail.is_empty() || tail == "none" {
        return Ok(None);
    }
    let all = Value::Object(acc.clone());
    let mode = match u64_of(&all, "xorMode").unwrap_or(0) {
        0 => "native",
        1 => "xorpub",
        2 => "random",
        other => return Err(format!("VLESS xorMode={other} 暂不支持运行期转换")),
    };
    let time = if u64_of(&all, "seconds").unwrap_or(0) == 0 {
        "1rtt"
    } else {
        "0rtt"
    };
    let padding = str_of(&all, "padding").unwrap_or_default();
    let suffix = if padding.is_empty() {
        tail.to_string()
    } else {
        format!("{padding}.{tail}")
    };
    Ok(Some(format!("mlkem768x25519plus.{mode}.{time}.{suffix}")))
}

fn from_fallback(v: &Value) -> Result<Value, String> {
    let mut m = Map::new();
    for key in ["name", "alpn", "path"] {
        if let Some(text) = v.get(key).and_then(|x| x.as_str()) {
            if !text.is_empty() {
                m.insert(key.into(), json!(text));
            }
        }
    }
    if let Some(dest) = v.get("dest").and_then(|x| x.as_str()) {
        if !dest.is_empty() {
            m.insert("dest".into(), json!(dest));
        }
    }
    // `type:"unix"` 在 JSON 侧是合法写法（`dest` 给路径或 `@` 抽象名），原样回填。
    // `type:"serve"` 不写：官方在 `dest == "serve-ws-none"` 时会自动补成 serve。
    if let Some(kind) = v.get("type").and_then(|x| x.as_str()) {
        if !kind.is_empty() && kind != "serve" {
            m.insert("type".into(), json!(kind));
        }
    }
    if let Some(xver) = u64_of(v, "xver") {
        if xver > 0 {
            m.insert("xver".into(), json!(xver));
        }
    }
    Ok(Value::Object(m))
}

fn acc_value(m: &Map<String, Value>) -> Value {
    Value::Object(m.clone())
}

fn from_vless_out(obj: &Map<String, Value>) -> Result<Value, String> {
    // v26.12.22 的出站 conf 是扁平结构：address/port/level/email/id/... 全在 settings 顶层。
    let empty = Map::new();
    let vnext = obj
        .get("vnext")
        .and_then(|v| v.as_object())
        .unwrap_or(&empty);
    let mut out = Map::new();
    if let Some(addr) = ip_or_domain(vnext.get("address"), "vless.address")? {
        out.insert("address".into(), json!(addr));
    }
    if let Some(port) = vnext.get("port").and_then(|v| v.as_u64()) {
        out.insert("port".into(), json!(port));
    }
    if let Some(u) = vnext.get("user") {
        let (mut fields, account) = user_fields(u);
        let acc = account_body(&account, "vless account")?;
        let id = acc
            .get("id")
            .and_then(|x| x.as_str())
            .ok_or("vless 用户缺少 id")?;
        fields.insert("id".into(), json!(id));
        let encryption = acc
            .get("encryption")
            .and_then(|x| x.as_str())
            .unwrap_or("none");
        fields.insert("encryption".into(), json!(encryption));
        if let Some(flow) = acc.get("flow").and_then(|x| x.as_str()) {
            if !flow.is_empty() {
                fields.insert("flow".into(), json!(flow));
            }
        }
        if let Some(mlkem) = mlkem_outbound_encryption(&acc, encryption)? {
            fields.insert("encryption".into(), json!(mlkem));
        }
        if let Some(pre) = u64_of(&acc_value(&acc), "testpre").filter(|n| *n > 0) {
            fields.insert("testpre".into(), json!(pre));
        }
        if let Some(seed) = acc.get("testseed").and_then(|v| v.as_array()) {
            if !seed.is_empty() {
                fields.insert("testseed".into(), Value::Array(seed.clone()));
            }
        }
        if let Some(rv) = acc.get("reverse").and_then(|v| v.as_object()) {
            let mut rev = Map::new();
            if let Some(tag) = rv.get("tag").and_then(|v| v.as_str()) {
                if !tag.is_empty() {
                    rev.insert("tag".into(), json!(tag));
                }
            }
            if let Some(sn) = rv.get("sniffing").filter(|v| !v.is_null()) {
                rev.insert("sniffing".into(), from_sniffing(sn)?);
            }
            fields.insert("reverse".into(), Value::Object(rev));
        }
        for (k, v) in fields {
            out.insert(k, v);
        }
    }
    Ok(Value::Object(out))
}

// ---------------------------------------------------------------- vmess

fn vmess_security_name(name: &str) -> &'static str {
    match name {
        "AES128_GCM" => "aes-128-gcm",
        "CHACHA20_POLY1305" => "chacha20-poly1305",
        _ => "auto",
    }
}

fn from_vmess_user(u: &Value) -> Result<Value, String> {
    let (mut user, account) = user_fields(u);
    let acc = account_body(&account, "vmess account")?;
    let id = acc
        .get("id")
        .and_then(|x| x.as_str())
        .ok_or("vmess 用户缺少 id")?;
    user.insert("id".into(), json!(id));
    if let Some(sec) = acc.get("securitySettings") {
        let kind = sec.get("type").and_then(|x| x.as_str()).unwrap_or("AUTO");
        user.insert("security".into(), json!(vmess_security_name(kind)));
    }
    if let Some(text) = acc.get("testsEnabled").and_then(|x| x.as_str()) {
        if !text.is_empty() {
            user.insert("experiments".into(), json!(text));
        }
    }
    Ok(Value::Object(user))
}

fn from_vmess_in(obj: &Map<String, Value>) -> Result<Value, String> {
    let mut settings = Map::new();
    if let Some(def) = obj.get("default") {
        if let Some(level) = u64_of(def, "level") {
            if level > 0 {
                settings.insert("default".into(), json!({"level": level}));
            }
        }
    }
    let mut users = Vec::new();
    if let Some(list) = obj.get("user").and_then(|x| x.as_array()) {
        for u in list {
            users.push(from_vmess_user(u)?);
        }
    }
    if !users.is_empty() {
        settings.insert("clients".into(), Value::Array(users));
    }
    Ok(Value::Object(settings))
}

fn from_vmess_out(obj: &Map<String, Value>) -> Result<Value, String> {
    let receiver = obj.get("Receiver").ok_or("vmess 出站缺少 Receiver")?;
    let mut server = Map::new();
    if let Some(addr) = ip_or_domain(receiver.get("address"), "vmess.address")? {
        server.insert("address".into(), json!(addr));
    }
    if let Some(port) = u64_of(receiver, "port") {
        server.insert("port".into(), json!(port));
    }
    let user = match receiver.get("user") {
        Some(u) => from_vmess_user(u)?,
        None => Value::Object(Map::new()),
    };
    // 26.12.22 的扁平写法：用户字段直接放 settings 顶层。
    if let Some(m) = user.as_object() {
        for (k, v) in m {
            server.insert(k.clone(), v.clone());
        }
    }
    Ok(Value::Object(server))
}

// ---------------------------------------------------------------- trojan

fn from_trojan_in(obj: &Map<String, Value>) -> Result<Value, String> {
    let mut settings = Map::new();
    let mut users = Vec::new();
    if let Some(list) = obj.get("users").and_then(|x| x.as_array()) {
        for u in list {
            let (mut user, account) = user_fields(u);
            let acc = account_body(&account, "trojan account")?;
            if let Some(pass) = acc.get("password").and_then(|x| x.as_str()) {
                user.insert("password".into(), json!(pass));
            }
            users.push(Value::Object(user));
        }
    }
    if !users.is_empty() {
        settings.insert("clients".into(), Value::Array(users));
    }
    if let Some(fbs) = obj.get("fallbacks").and_then(|x| x.as_array()) {
        let mut list = Vec::new();
        for fb in fbs {
            list.push(from_fallback(fb)?);
        }
        if !list.is_empty() {
            settings.insert("fallbacks".into(), Value::Array(list));
        }
    }
    Ok(Value::Object(settings))
}

fn from_trojan_out(obj: &Map<String, Value>) -> Result<Value, String> {
    let server = obj.get("server").ok_or("trojan 出站缺少 server")?;
    let mut rec = Map::new();
    if let Some(addr) = ip_or_domain(server.get("address"), "trojan.address")? {
        rec.insert("address".into(), json!(addr));
    }
    if let Some(port) = u64_of(server, "port") {
        rec.insert("port".into(), json!(port));
    }
    if let Some(user) = server.get("user") {
        if let Some(level) = u64_of(user, "level") {
            if level > 0 {
                rec.insert("level".into(), json!(level));
            }
        }
        if let Some(email) = user.get("email").and_then(|x| x.as_str()) {
            if !email.is_empty() {
                rec.insert("email".into(), json!(email));
            }
        }
        let acc = account_body(
            &user.get("account").cloned().unwrap_or(Value::Null),
            "trojan account",
        )?;
        if let Some(pass) = acc.get("password").and_then(|x| x.as_str()) {
            rec.insert("password".into(), json!(pass));
        }
    }
    // 26.12.22 的扁平写法：address/port/level/email/password 全在 settings 顶层。
    Ok(Value::Object(rec))
}

// ---------------------------------------------------------------- shadowsocks

fn ss_cipher_name(name: &str) -> String {
    match name {
        "AES_128_GCM" => "aes-128-gcm".into(),
        "AES_256_GCM" => "aes-256-gcm".into(),
        "CHACHA20_POLY1305" => "chacha20-poly1305".into(),
        "XCHACHA20_POLY1305" => "xchacha20-poly1305".into(),
        other => other.to_lowercase(),
    }
}

fn from_ss_in(obj: &Map<String, Value>) -> Result<Value, String> {
    let mut settings = Map::new();
    let mut users = Vec::new();
    if let Some(list) = obj.get("users").and_then(|x| x.as_array()) {
        for u in list {
            let (mut user, account) = user_fields(u);
            let acc = account_body(&account, "shadowsocks account")?;
            if let Some(pass) = acc.get("password").and_then(|x| x.as_str()) {
                user.insert("password".into(), json!(pass));
            }
            if let Some(kind) = acc.get("cipherType").and_then(|x| x.as_str()) {
                user.insert("method".into(), json!(ss_cipher_name(kind)));
            }
            if acc.get("ivCheck").is_some() {
                return Err("shadowsocks 账号字段 ivCheck 暂不支持运行期转换".into());
            }
            users.push(Value::Object(user));
        }
    }
    if !users.is_empty() {
        settings.insert("clients".into(), Value::Array(users));
    }
    let networks = str_list(obj.get("network"));
    if !networks.is_empty() {
        settings.insert(
            "network".into(),
            Value::Array(
                networks
                    .iter()
                    .map(|n| json!(n.to_lowercase()))
                    .collect::<Vec<_>>(),
            ),
        );
    }
    Ok(Value::Object(settings))
}

fn from_ss2022_in(obj: &Map<String, Value>) -> Result<Value, String> {
    let mut settings = Map::new();
    if let Some(method) = obj.get("method").and_then(|x| x.as_str()) {
        settings.insert("method".into(), json!(method));
    }
    if let Some(key) = obj.get("key").and_then(|x| x.as_str()) {
        settings.insert("password".into(), json!(key));
    }
    if let Some(email) = obj.get("email").and_then(|x| x.as_str()) {
        if !email.is_empty() {
            settings.insert("email".into(), json!(email));
        }
    }
    if let Some(level) = u64_of(&Value::Object(obj.clone()), "level") {
        if level > 0 {
            settings.insert("level".into(), json!(level));
        }
    }
    let networks = str_list(obj.get("network"));
    if !networks.is_empty() {
        settings.insert(
            "network".into(),
            Value::Array(
                networks
                    .iter()
                    .map(|n| json!(n.to_lowercase()))
                    .collect::<Vec<_>>(),
            ),
        );
    }
    Ok(Value::Object(settings))
}

fn from_ss_out(obj: &Map<String, Value>) -> Result<Value, String> {
    let server = obj.get("server").ok_or("shadowsocks 出站缺少 server")?;
    let mut rec = Map::new();
    if let Some(addr) = ip_or_domain(server.get("address"), "shadowsocks.address")? {
        rec.insert("address".into(), json!(addr));
    }
    if let Some(port) = u64_of(server, "port") {
        rec.insert("port".into(), json!(port));
    }
    if let Some(user) = server.get("user") {
        if let Some(level) = u64_of(user, "level") {
            if level > 0 {
                rec.insert("level".into(), json!(level));
            }
        }
        if let Some(email) = user.get("email").and_then(|x| x.as_str()) {
            if !email.is_empty() {
                rec.insert("email".into(), json!(email));
            }
        }
        let acc = account_body(
            &user.get("account").cloned().unwrap_or(Value::Null),
            "shadowsocks account",
        )?;
        if let Some(pass) = acc.get("password").and_then(|x| x.as_str()) {
            rec.insert("password".into(), json!(pass));
        }
        if let Some(kind) = acc.get("cipherType").and_then(|x| x.as_str()) {
            rec.insert("method".into(), json!(ss_cipher_name(kind)));
        }
    }
    Ok(Value::Object(rec))
}

// ---------------------------------------------------------------- routing

fn from_router(obj: &Map<String, Value>) -> Result<Value, String> {
    let mut routing = Map::new();
    if let Some(strategy) = obj.get("domainStrategy").and_then(|x| x.as_str()) {
        let text = match strategy {
            "IpIfNonMatch" => "IPIfNonMatch",
            "IpOnDemand" => "IPOnDemand",
            _ => "AsIs",
        };
        routing.insert("domainStrategy".into(), json!(text));
    }
    // 官方 `infra/conf/router.go` 的 `Script`：pb 里是普通字符串字段，转回 JSON 时原样透传。
    // 这里早先直接报「Lua 引擎尚未实现」，是数据面还没接时的占位；`net/route_script.rs`
    // 已经跑起来了，JSON 侧也认这个键，pb→json 再拒就会让「pb 配置 + routing.script」用不了。
    if let Some(script) = obj.get("script").and_then(|x| x.as_str()) {
        if !script.is_empty() {
            routing.insert("script".into(), json!(script));
        }
    }
    let mut rules = Vec::new();
    if let Some(list) = obj.get("rule").and_then(|x| x.as_array()) {
        for r in list {
            rules.push(from_routing_rule(r)?);
        }
    }
    if !rules.is_empty() {
        routing.insert("rules".into(), Value::Array(rules));
    }
    if let Some(list) = obj.get("balancingRule").and_then(|x| x.as_array()) {
        let mut balancers = Vec::new();
        for b in list {
            balancers.push(from_balancer(b)?);
        }
        if !balancers.is_empty() {
            routing.insert("balancers".into(), Value::Array(balancers));
        }
    }
    Ok(Value::Object(routing))
}

/// `balancingRule[]`：`tag` / `outboundSelector[]` / `strategy`（枚举名）/ `fallbackTag`。
/// `leastload` 的 `strategySettings` 目前不在样本里，遇到就退回「暂不支持」，避免假装支持。
fn from_balancer(v: &Value) -> Result<Value, String> {
    let obj = body(v, "routing.balancers")?;
    let tag = obj.get("tag").and_then(|x| x.as_str()).unwrap_or("");
    if tag.is_empty() {
        return Err("balancer 缺少 tag".into());
    }
    let selectors = str_list(obj.get("outboundSelector"));
    if selectors.is_empty() {
        return Err(format!("balancer {tag} 缺少 outboundSelector"));
    }
    let strategy = obj
        .get("strategy")
        .and_then(|x| x.as_str())
        .unwrap_or("random")
        .to_lowercase();
    let mut strategy_json = Map::new();
    strategy_json.insert("type".into(), json!(strategy));
    // `leastload` 的 `strategySettings`：pb 里是 `StrategyLeastLoadConfig` 的
    // TypedMessage，`costs` / `baselines` / `expected` / `maxRTT` / `tolerance`
    // 五个字段。时长在 pb 里就是纳秒 int64，JSON 侧直接写数字（正向
    // `parse_duration_ns` 同样接受数字），避免再复刻 Go 的 Duration 字符串格式。
    if strategy == "leastload" {
        let settings = match obj.get("strategySettings") {
            Some(v) => {
                let name = typed_name(v).unwrap_or("");
                if !name.is_empty() && !name.ends_with("StrategyLeastLoadConfig") {
                    return Err(format!(
                        "balancer {tag} 的 strategySettings 类型 {name} 暂不支持"
                    ));
                }
                body(v, "balancer.strategySettings")?
            }
            None => Map::new(),
        };
        let mut settings_json = Map::new();
        let mut costs = Vec::new();
        for c in settings
            .get("costs")
            .and_then(|x| x.as_array())
            .map(|v| v.as_slice())
            .unwrap_or(&[])
        {
            let c = body(c, "balancer.strategySettings.costs")?;
            let mut w = Map::new();
            if c.get("regexp").and_then(|x| x.as_bool()).unwrap_or(false) {
                w.insert("regexp".into(), Value::Bool(true));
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
                costs.push(Value::Object(w));
            }
        }
        if !costs.is_empty() {
            settings_json.insert("costs".into(), Value::Array(costs));
        }
        if let Some(list) = settings.get("baselines").and_then(|x| x.as_array()) {
            let values: Vec<Value> = list
                .iter()
                .filter_map(|b| b.as_i64().filter(|v| *v > 0))
                .map(|v| json!(v))
                .collect();
            if !values.is_empty() {
                settings_json.insert("baselines".into(), Value::Array(values));
            }
        }
        for key in ["expected", "maxRTT"] {
            if let Some(v) = settings
                .get(key)
                .and_then(|x| x.as_i64())
                .filter(|v| *v > 0)
            {
                settings_json.insert(key.into(), json!(v));
            }
        }
        if let Some(t) = settings.get("tolerance").and_then(|x| x.as_f64()) {
            if t != 0.0 {
                settings_json.insert("tolerance".into(), json!(t));
            }
        }
        // 正向对 `leastload` 一律写一个（可能是空 body 的）TypedMessage，
        // 这里同样总是给 `settings`，重编码才逐字节一致。
        strategy_json.insert("settings".into(), Value::Object(settings_json));
    }
    let mut out = Map::new();
    out.insert("tag".into(), json!(tag));
    out.insert("selector".into(), json!(selectors));
    out.insert("strategy".into(), Value::Object(strategy_json));
    if let Some(f) = obj.get("fallbackTag").and_then(|x| x.as_str()) {
        if !f.is_empty() {
            out.insert("fallbackTag".into(), json!(f));
        }
    }
    Ok(Value::Object(out))
}

fn from_routing_rule(v: &Value) -> Result<Value, String> {
    let mut rule = Map::new();
    if let Some(target) = v.get("TargetTag") {
        if let Some(tag) = target.get("Tag").and_then(|x| x.as_str()) {
            rule.insert("outboundTag".into(), json!(tag));
        } else if let Some(tag) = target.get("balancingTag").and_then(|x| x.as_str()) {
            rule.insert("balancerTag".into(), json!(tag));
        }
    }
    if let Some(tag) = v.get("ruleTag").and_then(|x| x.as_str()) {
        if !tag.is_empty() {
            rule.insert("ruleTag".into(), json!(tag));
        }
    }
    if let Some(list) = v.get("domain").and_then(|x| x.as_array()) {
        let mut out = Vec::new();
        for d in list {
            out.push(domain_rule_text(d)?);
        }
        if !out.is_empty() {
            rule.insert("domain".into(), json!(out));
        }
    }
    if let Some(list) = v.get("ip").and_then(|x| x.as_array()) {
        let mut out = Vec::new();
        for d in list {
            out.push(ip_rule_text(d)?);
        }
        if !out.is_empty() {
            rule.insert("ip".into(), json!(out));
        }
    }
    for (key, out_key) in [
        ("portList", "port"),
        ("sourcePortList", "sourcePort"),
        ("localPortList", "localPort"),
        ("vlessRouteList", "vlessRoute"),
    ] {
        if let Some(p) = v.get(key) {
            rule.insert(out_key.into(), p.clone());
        }
    }
    if let Some(list) = v.get("networks").and_then(|x| x.as_array()) {
        let nets: Vec<String> = list
            .iter()
            .filter_map(|x| x.as_str().map(|s| s.to_lowercase()))
            .collect();
        if !nets.is_empty() {
            rule.insert("network".into(), json!(nets));
        }
    }
    for (key, out_key) in [
        ("userEmail", "user"),
        ("inboundTag", "inboundTag"),
        ("protocol", "protocol"),
        ("process", "process"),
        ("localOs", "localOS"),
    ] {
        if let Some(list) = v.get(key).and_then(|x| x.as_array()) {
            let items: Vec<String> = list
                .iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect();
            if !items.is_empty() {
                rule.insert(out_key.into(), json!(items));
            }
        }
    }
    if let Some(list) = v.get("sourceIp").and_then(|x| x.as_array()) {
        let mut out = Vec::new();
        for d in list {
            out.push(ip_rule_text(d)?);
        }
        if !out.is_empty() {
            rule.insert("sourceIP".into(), json!(out));
        }
    }
    if let Some(list) = v.get("localIp").and_then(|x| x.as_array()) {
        let mut out = Vec::new();
        for d in list {
            out.push(ip_rule_text(d)?);
        }
        if !out.is_empty() {
            rule.insert("localIP".into(), json!(out));
        }
    }
    if let Some(attrs) = v.get("attributes").and_then(|x| x.as_object()) {
        if !attrs.is_empty() {
            rule.insert("attrs".into(), Value::Object(attrs.clone()));
        }
    }
    // `xray.app.router.WebhookConfig`（RoutingRule 字段 #22）：url / deduplication /
    // headers。官方 `parseFieldRule` 语义：url 为空（含字段缺省）时整条 webhook 不挂载，
    // 也不报错；deduplication=0、headers 为空在 pb 线上本就缺省，反向不得写出多余字段，
    // 否则正向重编码会与原始 pb 字节不一致。
    if let Some(hook) = v.get("webhook") {
        let Some(hook_obj) = hook.as_object() else {
            return Err("routing 规则的 webhook 字段形态非法".into());
        };
        let url = hook_obj.get("url").and_then(|x| x.as_str()).unwrap_or("");
        if !url.is_empty() {
            let mut wh = Map::new();
            wh.insert("url".into(), json!(url));
            if let Some(d) = hook_obj.get("deduplication").and_then(|x| x.as_u64()) {
                if d > 0 {
                    wh.insert("deduplication".into(), json!(d));
                }
            }
            if let Some(h) = hook_obj.get("headers").and_then(|x| x.as_object()) {
                if !h.is_empty() {
                    wh.insert("headers".into(), Value::Object(h.clone()));
                }
            }
            rule.insert("webhook".into(), Value::Object(wh));
        }
    }
    Ok(Value::Object(rule))
}

fn domain_rule_text(v: &Value) -> Result<String, String> {
    if let Some(geo) = v.get("Value").and_then(|x| x.get("Geosite")) {
        let file = geo
            .get("file")
            .and_then(|x| x.as_str())
            .unwrap_or("geosite.dat");
        let code = geo.get("code").and_then(|x| x.as_str()).unwrap_or("");
        if code.is_empty() {
            return Err("geosite 规则缺少 code".into());
        }
        let attrs = geo.get("attrs").and_then(|x| x.as_str()).unwrap_or("");
        let code = code.to_lowercase();
        let code = if attrs.is_empty() {
            code
        } else {
            format!("{code}@{attrs}")
        };
        return Ok(if file == "geosite.dat" {
            format!("geosite:{code}")
        } else {
            format!("ext:{file}:{code}")
        });
    }
    if let Some(custom) = v.get("Value").and_then(|x| x.get("Custom")) {
        let value = custom.get("value").and_then(|x| x.as_str()).unwrap_or("");
        let kind = custom.get("type").and_then(|x| x.as_str()).unwrap_or("");
        return Ok(match kind {
            "" | "Substr" => value.to_string(),
            "Domain" => format!("domain:{value}"),
            "Full" => format!("full:{value}"),
            "Regex" => format!("regexp:{value}"),
            other => return Err(format!("未知的域名规则类型 {other}")),
        });
    }
    Err("无法识别的域名规则".into())
}

fn ip_rule_text(v: &Value) -> Result<String, String> {
    if let Some(geo) = v.get("Value").and_then(|x| x.get("Geoip")) {
        let file = geo
            .get("file")
            .and_then(|x| x.as_str())
            .unwrap_or("geoip.dat");
        let code = geo.get("code").and_then(|x| x.as_str()).unwrap_or("");
        if code.is_empty() {
            return Err("geoip 规则缺少 code".into());
        }
        let reverse = geo
            .get("reverseMatch")
            .and_then(|x| x.as_bool())
            .unwrap_or(false);
        let code = code.to_lowercase();
        let body = if file == "geoip.dat" {
            format!("geoip:{code}")
        } else {
            format!("ext:{file}:{code}")
        };
        return Ok(if reverse { format!("!{body}") } else { body });
    }
    if let Some(custom) = v.get("Value").and_then(|x| x.get("Custom")) {
        let cidr = custom.get("cidr").ok_or("CIDR 规则缺少 cidr")?;
        let ip = bytes_of(cidr.get("ip")).ok_or("CIDR 规则缺少 ip")?;
        let prefix = u64_of(cidr, "prefix").unwrap_or(0);
        let text = match ip.len() {
            4 => format!(
                "{}/{}",
                std::net::Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]),
                prefix
            ),
            16 => {
                let mut a = [0u8; 16];
                a.copy_from_slice(&ip);
                format!("{}/{}", std::net::Ipv6Addr::from(a), prefix)
            }
            _ => return Err("CIDR 规则的 ip 长度非法".into()),
        };
        let reverse = custom
            .get("reverseMatch")
            .and_then(|x| x.as_bool())
            .unwrap_or(false);
        return Ok(if reverse { format!("!{text}") } else { text });
    }
    Err("无法识别的 IP 规则".into())
}

// ---------------------------------------------------------------- xhttp（splithttp）

fn range_json(v: Option<&Value>) -> Option<Value> {
    let v = v?;
    if v.is_null() {
        return None;
    }
    if let Some(n) = v.as_u64() {
        return Some(json!(n));
    }
    let from = u64_of(v, "From").or_else(|| u64_of(v, "from"));
    let to = u64_of(v, "To").or_else(|| u64_of(v, "to"));
    match (from, to) {
        (Some(a), Some(b)) => Some(if a == b {
            json!(a)
        } else {
            json!(format!("{a}-{b}"))
        }),
        // 空区间（`{}`）在官方等于 0-0，JSON 里写 0 即可。
        _ if v.as_object().is_some_and(|o| o.is_empty()) => Some(json!(0)),
        _ => None,
    }
}

fn from_xhttp(obj: &Map<String, Value>) -> Result<Value, String> {
    let mut m = Map::new();
    for key in ["host", "path", "mode"] {
        if let Some(text) = obj.get(key).and_then(|x| x.as_str()) {
            if !text.is_empty() {
                m.insert(key.into(), json!(text));
            }
        }
    }
    if let Some(headers) = obj.get("headers").and_then(|x| x.as_object()) {
        if !headers.is_empty() {
            m.insert("headers".into(), Value::Object(headers.clone()));
        }
    }
    for key in [
        "xPaddingBytes",
        "scMaxEachPostBytes",
        "scMinPostsIntervalMs",
        "scStreamUpServerSecs",
        "uplinkChunkSize",
        "sessionIDLength",
    ] {
        if let Some(v) = range_json(obj.get(key)) {
            m.insert(key.into(), v);
        }
    }
    for key in ["noGRPCHeader", "noSSEHeader", "xPaddingObfsMode"] {
        if bool_of(&Value::Object(obj.clone()), key) {
            m.insert(key.into(), json!(true));
        }
    }
    if let Some(n) = i64_of(&Value::Object(obj.clone()), "scMaxBufferedPosts") {
        if n != 0 {
            m.insert("scMaxBufferedPosts".into(), json!(n));
        }
    }
    if let Some(n) = i64_of(&Value::Object(obj.clone()), "serverMaxHeaderBytes") {
        if n != 0 {
            m.insert("serverMaxHeaderBytes".into(), json!(n));
        }
    }
    for key in [
        "xPaddingKey",
        "xPaddingHeader",
        "xPaddingPlacement",
        "xPaddingMethod",
        "uplinkHTTPMethod",
        "sessionIDPlacement",
        "sessionIDKey",
        "seqPlacement",
        "seqKey",
        "uplinkDataPlacement",
        "uplinkDataKey",
        "sessionIDTable",
    ] {
        if let Some(text) = obj.get(key).and_then(|x| x.as_str()) {
            if !text.is_empty() {
                m.insert(key.into(), json!(text));
            }
        }
    }
    if let Some(xmux) = obj.get("xmux") {
        if !xmux.is_null() {
            let xobj = body(xmux, "xmux")?;
            let mut x = Map::new();
            for (key, value) in &xobj {
                if let Some(v) = range_json(Some(value)) {
                    x.insert(key.clone(), v);
                } else if !value.is_null() {
                    x.insert(key.clone(), value.clone());
                }
            }
            if !x.is_empty() {
                m.insert("xmux".into(), Value::Object(x));
            }
        }
    }
    if let Some(dl) = obj.get("downloadSettings") {
        if !dl.is_null() {
            m.insert("downloadSettings".into(), from_stream(dl)?);
        }
    }
    if let Some(bytes) = bytes_of(obj.get("h2Params")) {
        // 正向是把 `h2Params` 交给 serde 序列化成字符串再塞进 bytes；这里原路反序列化。
        let text = String::from_utf8(bytes.clone())
            .map_err(|_| "xhttpSettings.h2Params 不是合法 UTF-8".to_string())?;
        let value: Value = serde_json::from_str(&text)
            .map_err(|e| format!("xhttpSettings.h2Params 反序列化失败: {e}"))?;
        m.insert("h2Params".into(), value);
    }
    Ok(Value::Object(m))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// dns 出站规则的 `qType` 写回**逗号串**：官方 JSON 侧是 `PortList`，
    /// 整数数组会被当成 `unmarshal array into uint32` 拒掉。
    #[test]
    fn dns_out_qtype_written_as_comma_string() {
        let obj = serde_json::json!({
            "rule": [{"action": "Reject", "qType": [28, 65], "rCode": 0}]
        });
        let out = from_dns_out(obj.as_object().unwrap()).unwrap();
        let rule = &out["rules"][0];
        assert_eq!(rule["qType"], serde_json::json!("28,65"));
        assert_eq!(rule["action"], serde_json::json!("reject"));
    }

    /// `.pb` 运行期转换的对照测试：`testenv/configs/*.json` 先按正向转换（JSON → pb）
    /// 生成字节，再走本模块反向翻译，最后把结果正向重编码，与原始字节逐字节比对。
    ///
    /// 暂不支持的构造（本模块显式报错）计入 `unsupported`，不算失败；凡是能翻译成功的
    /// 配置必须重新编码出同一份 pb，否则说明反向映射漏了字段。
    #[test]
    fn roundtrip_corpus() {
        let dir = std::path::Path::new("testenv/configs");
        let Ok(entries) = std::fs::read_dir(dir) else {
            eprintln!("跳过：找不到 {:?}", dir);
            return;
        };
        let mut total = 0usize;
        let mut supported = 0usize;
        let mut mismatched = Vec::new();
        let mut unsupported: Vec<(String, String)> = Vec::new();
        let mut paths: Vec<_> = entries
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|x| x.to_str()) == Some("json"))
            .collect();
        paths.sort();
        for path in paths {
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            let Ok(json) = serde_json::from_str::<Value>(&text) else {
                continue;
            };
            let Ok(pb) = crate::confpb::build_config(&json) else {
                // 正向转换就拒绝的配置（本来就是非法样本）不参与统计。
                continue;
            };
            total += 1;
            let name = path.file_name().unwrap().to_string_lossy().to_string();
            match config_from_pb(&pb) {
                Ok(back) => {
                    supported += 1;
                    match crate::confpb::build_config(&back) {
                        Ok(again) if again == pb => {}
                        Ok(again) => mismatched.push(format!(
                            "{name}: 字节不一致（原 {} / 重编 {}）",
                            pb.len(),
                            again.len()
                        )),
                        Err(e) => mismatched.push(format!("{name}: 重编码失败 {e}")),
                    }
                }
                Err(e) => unsupported.push((name, e)),
            }
        }
        eprintln!(
            "pb 运行期转换覆盖率：{supported}/{total} 可翻译，{} 字节不一致",
            mismatched.len()
        );
        let mut bucket: std::collections::BTreeMap<String, usize> = Default::default();
        for (_, e) in &unsupported {
            let key = e.split(':').next_back().unwrap_or(e).trim().to_string();
            *bucket.entry(key).or_default() += 1;
        }
        let n_free = unsupported
            .iter()
            .filter(|(_, e)| e.contains("freedom"))
            .count();
        eprintln!("  freedom 相关未支持：{n_free}");
        for (name, e) in unsupported
            .iter()
            .filter(|(_, e)| e.contains("freedom"))
            .take(3)
        {
            eprintln!("  样本 {name}: {e}");
        }
        let mut pairs: Vec<_> = bucket.into_iter().collect();
        pairs.sort_by_key(|a| std::cmp::Reverse(a.1));
        for (key, n) in pairs.iter().take(20) {
            eprintln!("  未支持 x{n} {key}");
        }
        for m in mismatched.iter().take(15) {
            eprintln!("  不一致 {m}");
        }
        assert!(mismatched.is_empty(), "存在翻译后重编码不一致的配置");
        // 覆盖率下限：本轮把出站 loopback / SS-2022、reality 的 type / xver / limitFallback、
        // kcp、commander、dokodemo、balancer、dns app 都接上后达到 268/268，
        // 这里钉住 95%，防止后续把已经能翻的构造又退回「暂不支持」。
        assert!(
            supported * 100 >= total * 95,
            "pb 运行期转换覆盖率退化：{supported}/{total}"
        );
    }

    /// dns app 的「全字段」往返：顶层开关 + 静态 hosts + nameserver 高级字段
    /// （domains / expectedIPs / unexpectedIPs / clientIp / 端口 / 策略 ID）。
    #[test]
    fn dns_app_full_roundtrip() {
        let raw = r#"{
          "dns": {
            "tag": "dns-in",
            "clientIp": "1.2.3.4",
            "queryStrategy": "UseIPv4",
            "disableCache": true,
            "serveStale": true,
            "serveExpiredTTL": 60,
            "disableFallback": true,
            "disableFallbackIfMatch": true,
            "enableParallelQuery": true,
            "hosts": {
              "example.com": ["1.1.1.1", "2.2.2.2"],
              "proxied.example": "real.example",
              "full:hosts.example": "3.3.3.3"
            },
            "servers": [
              "8.8.8.8:53",
              {
                "address": "9.9.9.9",
                "port": 5353,
                "id": "s1",
                "clientIp": "5.6.7.8",
                "tag": "ns-tag",
                "queryStrategy": "UseIPv6",
                "timeoutMs": 3000,
                "skipFallback": true,
                "finalQuery": true,
                "disableCache": true,
                "serveStale": true,
                "serveExpiredTTL": 30,
                "domains": ["domain:aa.example", "full:x.example"],
                "expectedIPs": ["1.0.0.0/8", "*"],
                "unexpectedIPs": ["2.0.0.0/8", "*"]
              },
              {
                "address": "10.0.0.8",
                "domains": ["domain:aa.example", "full:x.example"],
                "expectedIPs": ["1.0.0.0/8", "*"],
                "unexpectedIPs": ["2.0.0.0/8", "*"],
                "skipFallback": true,
                "finalQuery": true,
                "clientIp": "5.6.7.8",
                "tag": "ns-tag",
                "queryStrategy": "UseIPv6"
              }
            ]
          }
        }"#;
        let json: Value = serde_json::from_str(raw).unwrap();
        let pb = crate::confpb::build_config(&json).expect("正向编码应成功");
        let back = config_from_pb(&pb).expect("dns 全字段应能反向");
        let again = crate::confpb::build_config(&back).expect("重编码应成功");
        assert_eq!(again, pb, "dns 全字段往返字节不一致");
    }

    /// sniffing 的排除规则、入站多段 `PortList`、sockopt 的 `v6only` 与
    /// `customSockopt` 往返：这些原先都显式报「暂不支持运行期转换」。
    #[test]
    fn sniffing_port_sockopt_roundtrip() {
        let raw = r#"{
          "inbounds": [
            {
              "listen": "127.0.0.1",
              "port": "1000-2000,3000",
              "protocol": "socks",
              "settings": {},
              "sniffing": {
                "enabled": true,
                "destOverride": ["http", "tls"],
                "domainsExcluded": ["domain:aa.example", "full:x.example"],
                "ipsExcluded": ["10.0.0.0/8", "192.168.0.0/16"]
              },
              "streamSettings": {
                "network": "tcp",
                "sockopt": {
                  "v6only": true,
                  "customSockopt": [
                    {
                      "system": "linux",
                      "network": "tcp",
                      "level": "6",
                      "opt": "42",
                      "value": "7",
                      "type": "int"
                    }
                  ]
                }
              }
            }
          ]
        }"#;
        let json: Value = serde_json::from_str(raw).unwrap();
        let pb = crate::confpb::build_config(&json).expect("正向编码应成功");
        let back = config_from_pb(&pb).expect("sniffing/端口/sockopt 应能反向");
        let again = crate::confpb::build_config(&back).expect("重编码应成功");
        assert_eq!(again, pb, "sniffing/端口/sockopt 往返字节不一致");
    }

    /// balancer `leastload` 的 `strategySettings` 往返：costs / baselines /
    /// expected / maxRTT / tolerance 全字段 + 默认空 settings。
    #[test]
    fn balancer_leastload_roundtrip() {
        let raw = r#"{
          "routing": {
            "balancers": [
              {
                "tag": "ll",
                "selector": ["out-a", "out-b"],
                "strategy": {
                  "type": "leastLoad",
                  "settings": {
                    "costs": [
                      {"regexp": true, "match": "^hk$", "value": 0.5},
                      {"match": "tw", "value": 1.2}
                    ],
                    "baselines": ["800ms", "1s"],
                    "expected": 2,
                    "maxRTT": "2s",
                    "tolerance": 0.3
                  }
                },
                "fallbackTag": "direct"
              },
              {
                "tag": "ll-empty",
                "selector": ["out-a"],
                "strategy": {"type": "leastLoad"}
              },
              {
                "tag": "rr",
                "selector": ["out-a"],
                "strategy": {"type": "roundRobin"}
              }
            ]
          }
        }"#;
        let json: Value = serde_json::from_str(raw).unwrap();
        let pb = crate::confpb::build_config(&json).expect("正向编码应成功");
        let back = config_from_pb(&pb).expect("leastload 应能反向");
        let again = crate::confpb::build_config(&back).expect("重编码应成功");
        assert_eq!(again, pb, "leastload 往返字节不一致");
    }

    /// webhook 往返公共流程：JSON → pb → 反向 JSON → 重编码 pb，断言逐字节一致，
    /// 并返回反向得到的第一条规则 webhook 对象供字段断言。
    fn webhook_roundtrip(raw: &str) -> Value {
        let json: Value = serde_json::from_str(raw).unwrap();
        let pb = crate::confpb::build_config(&json).expect("正向编码应成功");
        let back = config_from_pb(&pb).expect("webhook 应能反向");
        let again = crate::confpb::build_config(&back).expect("重编码应成功");
        assert_eq!(again, pb, "webhook 往返字节不一致");
        back["routing"]["rules"][0]["webhook"].clone()
    }

    /// `routing.script`：pb→json 这一侧原来直接报「Lua 引擎尚未实现」，json→pb 却认这个键，
    /// 于是「pb 配置文件 + routing.script」用不了。数据面（`net/route_script.rs`）早就实现了，
    /// 两边都应当原样透传。
    #[test]
    fn routing_script_survives_pb_roundtrip() {
        let raw = r#"{
          "inbounds": [{"protocol": "socks", "port": 1080}],
          "outbounds": [{"protocol": "freedom", "tag": "d"}],
          "routing": {"script": "route.lua"}
        }"#;
        let json: Value = serde_json::from_str(raw).unwrap();
        let pb = crate::confpb::build_config(&json).expect("json→pb 应接受 routing.script");
        let back = config_from_pb(&pb).expect("pb→json 不应再拒绝 routing.script");
        assert_eq!(back["routing"]["script"], "route.lua");
        // 再编码一次要与第一次字节一致，说明这一趟没有丢东西。
        let again = crate::confpb::build_config(&back).expect("重编码应成功");
        assert_eq!(again, pb, "routing.script 往返字节不一致");
    }

    /// 全字段：url + deduplication + 非空 headers 都应原样往返。
    #[test]
    fn routing_webhook_full_roundtrip() {
        let raw = r#"{
          "inbounds": [{"protocol": "socks", "port": 1080}],
          "outbounds": [{"protocol": "freedom", "tag": "d"}],
          "routing": {
            "rules": [{
              "type": "field", "domain": ["full:wh.test"], "outboundTag": "d",
              "webhook": {
                "url": "http://127.0.0.1:9/alert",
                "deduplication": 300,
                "headers": {"X-API-Key": "k"}
              }
            }]
          }
        }"#;
        let hook = webhook_roundtrip(raw);
        assert_eq!(hook["url"], "http://127.0.0.1:9/alert");
        assert_eq!(hook["deduplication"], 300);
        assert_eq!(hook["headers"]["X-API-Key"], "k");
        assert_eq!(hook.as_object().unwrap().len(), 3);
    }

    /// headers 为空对象：正向本就丢弃，反向不得写出 `headers` 多余字段。
    #[test]
    fn routing_webhook_empty_headers_roundtrip() {
        let raw = r#"{
          "inbounds": [{"protocol": "socks", "port": 1081}],
          "outbounds": [{"protocol": "freedom", "tag": "d"}],
          "routing": {
            "rules": [{
              "type": "field", "domain": ["full:eh.test"], "outboundTag": "d",
              "webhook": {"url": "http://127.0.0.1:9/alert", "headers": {}}
            }]
          }
        }"#;
        let hook = webhook_roundtrip(raw);
        assert_eq!(hook["url"], "http://127.0.0.1:9/alert");
        assert!(hook.get("headers").is_none(), "空 headers 不得写出");
        assert!(hook.get("deduplication").is_none());
        assert_eq!(hook.as_object().unwrap().len(), 1);
    }

    /// deduplication=0：正向按 0 值丢弃，反向不得写出 `deduplication` 多余字段。
    #[test]
    fn routing_webhook_dedup_zero_roundtrip() {
        let raw = r#"{
          "inbounds": [{"protocol": "socks", "port": 1082}],
          "outbounds": [{"protocol": "freedom", "tag": "d"}],
          "routing": {
            "rules": [{
              "type": "field", "domain": ["full:d0.test"], "outboundTag": "d",
              "webhook": {"url": "http://127.0.0.1:9/alert", "deduplication": 0}
            }]
          }
        }"#;
        let hook = webhook_roundtrip(raw);
        assert_eq!(hook["url"], "http://127.0.0.1:9/alert");
        assert!(
            hook.get("deduplication").is_none(),
            "deduplication=0 不得写出"
        );
        assert!(hook.get("headers").is_none());
        assert_eq!(hook.as_object().unwrap().len(), 1);
    }

    /// 空 url（含缺省）：官方 `parseFieldRule` 不挂 webhook 也不报错，反向结果不含 webhook。
    #[test]
    fn routing_webhook_empty_url_ignored() {
        for hook in [
            json!({"url": ""}),
            json!({}),
            json!({"url": "", "deduplication": 5, "headers": {"X-API-Key": "k"}}),
        ] {
            let rule = json!({"TargetTag": {"Tag": "d"}, "webhook": hook});
            let out = from_routing_rule(&rule).expect("空 url webhook 不应报错");
            assert!(out.get("webhook").is_none(), "空 url 应省略 webhook：{out}");
        }
        // 解码层不可能产出非对象 webhook；若真出现非法形态仍显式报错，不静默丢弃。
        let bad = json!({"TargetTag": {"Tag": "d"}, "webhook": 123});
        assert!(from_routing_rule(&bad).is_err());
    }

    #[test]
    fn b64_url_uses_url_safe_no_padding() {
        assert_eq!(b64_url(b""), "");
        assert_eq!(b64_url(b"f"), "Zg");
        assert_eq!(b64_url(b"fo"), "Zm8");
        assert_eq!(b64_url(b"foo"), "Zm9v");
        // URL-safe 字母表：标准 +/ 替换为 -_，且无 = 填充。
        assert_eq!(b64_url(&[0xfb, 0xff]), "-_8");
    }

    #[test]
    fn hex_lower_formats_each_byte() {
        assert_eq!(hex_lower(&[]), "");
        assert_eq!(hex_lower(&[0x00, 0x0f, 0xab, 0xff]), "000fabff");
        assert_eq!(hex_lower(&[0x1, 0x23]), "0123");
    }

    #[test]
    fn duration_text_picks_coarse_unit() {
        assert_eq!(duration_text(0), "0s");
        assert_eq!(duration_text(1_000_000_000), "1s");
        assert_eq!(duration_text(2_500_000_000), "2500ms");
        // 1.5ms 不整除 1ms，落到 ns 分支（按现状固化）。
        assert_eq!(duration_text(1_500_000), "1500000ns");
        assert_eq!(duration_text(1_000_000), "1ms");
        assert_eq!(duration_text(123_456_789), "123456789ns");
    }

    #[test]
    fn query_strategy_text_maps_known_enums() {
        assert_eq!(query_strategy_text("USE_IP4"), Some("UseIPv4"));
        assert_eq!(query_strategy_text("USE_IP6"), Some("UseIPv6"));
        assert_eq!(query_strategy_text("USE_SYS"), Some("UseSystem"));
        // USE_IP 为缺省值，未知值也回退 None。
        assert_eq!(query_strategy_text("USE_IP"), None);
        assert_eq!(query_strategy_text(""), None);
        assert_eq!(query_strategy_text("WHATEVER"), None);
    }

    #[test]
    fn pct_encode_keeps_unreserved_and_escapes_others() {
        assert_eq!(pct_encode(""), "");
        assert_eq!(pct_encode("abcDEF123"), "abcDEF123");
        assert_eq!(pct_encode("-_.~"), "-_.~");
        assert_eq!(pct_encode("a b/c"), "a%20b%2Fc");
        assert_eq!(pct_encode("x?y=1&z"), "x%3Fy%3D1%26z");
    }

    #[test]
    fn collapse_ports_groups_consecutive_runs() {
        assert_eq!(collapse_ports(&[]), "");
        assert_eq!(collapse_ports(&[80]), "80");
        assert_eq!(collapse_ports(&[80, 443]), "80,443");
        assert_eq!(collapse_ports(&[80, 81, 82]), "80-82");
        assert_eq!(collapse_ports(&[80, 81, 443, 444, 445]), "80-81,443-445");
        // 缺号断开：1000-1001 连续，1003 单独。
        assert_eq!(collapse_ports(&[1000, 1001, 1003]), "1000-1001,1003");
    }

    #[test]
    fn range_str_and_mask_type_name() {
        assert_eq!(range_str(80, 80), "80");
        assert_eq!(range_str(1000, 2000), "1000-2000");
        assert_eq!(
            mask_type_name(&json!({"_TypedMessage_": "type.googleapis.com/x"})),
            "type.googleapis.com/x"
        );
        assert_eq!(mask_type_name(&json!({})), "");
        // 非字符串类型安全回退空串。
        assert_eq!(mask_type_name(&json!({"_TypedMessage_": 123})), "");
    }

    #[test]
    fn security_and_cipher_names_map_known_values() {
        assert_eq!(vmess_security_name("AES128_GCM"), "aes-128-gcm");
        assert_eq!(
            vmess_security_name("CHACHA20_POLY1305"),
            "chacha20-poly1305"
        );
        assert_eq!(vmess_security_name("AUTO"), "auto");
        assert_eq!(vmess_security_name("unknown"), "auto");

        assert_eq!(ss_cipher_name("AES_128_GCM"), "aes-128-gcm");
        assert_eq!(ss_cipher_name("AES_256_GCM"), "aes-256-gcm");
        assert_eq!(ss_cipher_name("CHACHA20_POLY1305"), "chacha20-poly1305");
        assert_eq!(ss_cipher_name("XCHACHA20_POLY1305"), "xchacha20-poly1305");
        // 未知 cipher 原样小写。
        assert_eq!(ss_cipher_name("PLAIN"), "plain");
    }
}

// ================================================================ pb→JSON 基础辅助（BD-3）

#[cfg(test)]
mod pb2conf_basic_helpers_gap_tests {
    use super::*;

    #[test]
    fn typed_name_reads_marker_and_ignores_others() {
        assert_eq!(
            typed_name(&json!({"_TypedMessage_": "xray.foo.Config"})),
            Some("xray.foo.Config")
        );
        assert_eq!(typed_name(&json!({"_TypedMessage_": 1})), None);
        assert_eq!(typed_name(&json!({})), None);
        assert_eq!(typed_name(&json!("x")), None);
    }

    #[test]
    fn body_strips_marker_and_rejects_non_object() {
        let b = body(&json!({"_TypedMessage_": "t", "a": 1}), "ctx").unwrap();
        assert_eq!(b.len(), 1);
        assert_eq!(b["a"].as_u64(), Some(1));
        assert!(body(&json!([]), "ctx").is_err());
        assert_eq!(body(&json!(1), "ctx").unwrap_err(), "ctx 必须是对象");
    }

    #[test]
    fn scalar_getters() {
        let v = json!({"s": "x", "b": true, "u": 7, "i": -3, "n": null});
        assert_eq!(str_of(&v, "s").as_deref(), Some("x"));
        assert_eq!(str_of(&v, "u"), None);
        assert!(bool_of(&v, "b"));
        assert!(!bool_of(&v, "s"));
        assert_eq!(u64_of(&v, "u"), Some(7));
        assert_eq!(u64_of(&v, "i"), None);
        assert_eq!(u64_of_value(v.get("u")), Some(7));
        assert_eq!(u64_of_value(None), None);
        assert_eq!(i64_of(&v, "i"), Some(-3));
        assert_eq!(i64_of(&v, "u"), Some(7));
        assert_eq!(str_of_value(Some(&json!("z"))).as_deref(), Some("z"));
        assert!(bool_of_value(Some(&json!(true))));
        assert!(!bool_of_value(Some(&json!("true"))));
        assert!(!bool_of_value(None));
    }

    #[test]
    fn str_list_keeps_only_strings() {
        assert_eq!(str_list(Some(&json!(["a", 1, "b"]))), vec!["a", "b"]);
        assert!(str_list(Some(&json!("a"))).is_empty());
        assert!(str_list(None).is_empty());
    }

    #[test]
    fn bytes_of_needs_u8_range_array() {
        assert_eq!(bytes_of(Some(&json!([1, 2, 255]))), Some(vec![1, 2, 255]));
        // `as u8` 截断：256 落成 0（解码层只会产出 0..=255，这里固化现状）。
        assert_eq!(bytes_of(Some(&json!([256]))), Some(vec![0]));
        assert_eq!(bytes_of(Some(&json!("ab"))), None);
        assert_eq!(bytes_of(None), None);
    }

    #[test]
    fn ip_or_domain_variants() {
        assert_eq!(ip_or_domain(None, "c").unwrap(), None);
        assert_eq!(ip_or_domain(Some(&Value::Null), "c").unwrap(), None);
        assert_eq!(
            ip_or_domain(Some(&json!("a.com")), "c").unwrap(),
            Some("a.com".to_string())
        );
        assert_eq!(ip_or_domain(Some(&json!("")), "c").unwrap(), None);
        assert_eq!(
            ip_or_domain(Some(&json!({"domain": "b.com"})), "c").unwrap(),
            Some("b.com".to_string())
        );
        assert_eq!(
            ip_or_domain(Some(&json!({"ip": [1, 2, 3, 4]})), "c").unwrap(),
            Some("1.2.3.4".to_string())
        );
        let v6: Vec<u8> = {
            let mut a = vec![0u8; 16];
            a[15] = 1;
            a
        };
        assert_eq!(
            ip_or_domain(Some(&json!({"ip": v6})), "c").unwrap(),
            Some("::1".to_string())
        );
        let e = ip_or_domain(Some(&json!({"ip": [1, 2]})), "c").unwrap_err();
        assert!(e.starts_with("c: IP 字节长度非法（2）"), "{e}");
        assert_eq!(ip_or_domain(Some(&json!({})), "c").unwrap(), None);
    }

    #[test]
    fn ip_bytes_text_formats_v4_v6_and_rejects_other() {
        assert_eq!(
            ip_bytes_text(Some(&json!([10, 0, 0, 1]))),
            Some("10.0.0.1".into())
        );
        let mut a = vec![0u8; 16];
        a[0] = 0x20;
        a[1] = 0x01;
        assert_eq!(ip_bytes_text(Some(&json!(a))), Some("2001::".into()));
        assert_eq!(ip_bytes_text(Some(&json!([1, 2, 3]))), None);
        assert_eq!(ip_bytes_text(None), None);
    }

    #[test]
    fn ports_of_accepts_number_string_and_ranges() {
        assert_eq!(ports_of(Some(&json!(1080))), vec![(1080, 1080)]);
        assert_eq!(
            ports_of(Some(&json!("1000-2000,3000"))),
            vec![(1000, 2000), (3000, 3000)]
        );
        assert_eq!(
            ports_of(Some(&json!("1080 , 2000-2001"))),
            vec![(1080, 1080), (2000, 2001)]
        );
        assert!(ports_of(Some(&json!("bad"))).is_empty());
        assert_eq!(
            ports_of(Some(
                &json!({"range": [{"From": 1, "To": 3}, {"from": 5, "to": 5}]})
            )),
            vec![(1, 3), (5, 5)]
        );
        assert_eq!(ports_of(Some(&json!({"range": [{"To": 9}]}))), vec![(0, 9)]);
        assert!(ports_of(None).is_empty());
    }

    #[test]
    fn user_fields_emit_level_only_when_positive() {
        let (m, acc) = user_fields(&json!({"level": 2, "account": {"x": 1}}));
        assert_eq!(m["level"].as_u64(), Some(2));
        assert_eq!(acc["x"].as_u64(), Some(1));
        let (m2, acc2) = user_fields(&json!({"level": 0}));
        assert!(m2.is_empty());
        assert!(acc2.is_null());
    }

    #[test]
    fn account_body_handles_null_and_requires_object() {
        assert!(account_body(&Value::Null, "acc").unwrap().is_empty());
        assert_eq!(
            account_body(&json!({"_TypedMessage_": "t", "id": "x"}), "acc")
                .unwrap()
                .len(),
            1
        );
        assert!(account_body(&json!("x"), "acc").is_err());
    }

    #[test]
    fn acc_value_wraps_map() {
        let mut m = Map::new();
        m.insert("k".into(), json!(1));
        assert_eq!(acc_value(&m), json!({"k": 1}));
        assert_eq!(acc_value(&Map::new()), json!({}));
    }
}

// ================================================================ pb→JSON 文本格式化（BD-4）

#[cfg(test)]
mod pb2conf_text_formatters_gap_tests {
    use super::*;

    #[test]
    fn range_text_collapses_equal_bounds() {
        assert_eq!(range_text(5, 5), json!(5));
        assert_eq!(range_text(1, 3), json!("1-3"));
        assert_eq!(range_text(0, 0), json!(0));
    }

    #[test]
    fn range_json_accepts_number_object_and_empty() {
        assert_eq!(range_json(None), None);
        assert_eq!(range_json(Some(&Value::Null)), None);
        assert_eq!(range_json(Some(&json!(7))), Some(json!(7)));
        assert_eq!(
            range_json(Some(&json!({"From": 1, "To": 4}))),
            Some(json!("1-4"))
        );
        assert_eq!(
            range_json(Some(&json!({"from": 2, "to": 2}))),
            Some(json!(2))
        );
        assert_eq!(range_json(Some(&json!({}))), Some(json!(0)));
        assert_eq!(range_json(Some(&json!({"From": 3}))), None);
    }

    #[test]
    fn domain_rule_text_geosite_and_custom() {
        let geo = json!({"Value": {"Geosite": {"code": "CN", "attrs": "ads"}}});
        assert_eq!(domain_rule_text(&geo).unwrap(), "geosite:cn@ads");
        let geo2 = json!({"Value": {"Geosite": {"file": "mysite.dat", "code": "XX"}}});
        assert_eq!(domain_rule_text(&geo2).unwrap(), "ext:mysite.dat:xx");
        assert_eq!(
            domain_rule_text(&json!({"Value": {"Geosite": {}}})).unwrap_err(),
            "geosite 规则缺少 code"
        );

        for (kind, expect) in [
            ("", "v"),
            ("Substr", "v"),
            ("Domain", "domain:v"),
            ("Full", "full:v"),
            ("Regex", "regexp:v"),
        ] {
            let v = json!({"Value": {"Custom": {"type": kind, "value": "v"}}});
            assert_eq!(domain_rule_text(&v).unwrap(), expect, "type={kind}");
        }
        let bad = json!({"Value": {"Custom": {"type": "Weird", "value": "v"}}});
        assert_eq!(
            domain_rule_text(&bad).unwrap_err(),
            "未知的域名规则类型 Weird"
        );
        assert_eq!(
            domain_rule_text(&json!({})).unwrap_err(),
            "无法识别的域名规则"
        );
    }

    #[test]
    fn ip_rule_text_geoip_custom_and_reverse() {
        assert_eq!(
            ip_rule_text(&json!({"Value": {"Geoip": {"code": "CN"}}})).unwrap(),
            "geoip:cn"
        );
        assert_eq!(
            ip_rule_text(&json!({"Value": {"Geoip": {"code": "cn", "reverseMatch": true}}}))
                .unwrap(),
            "!geoip:cn"
        );
        assert_eq!(
            ip_rule_text(&json!({"Value": {"Geoip": {"file": "my.dat", "code": "xx"}}})).unwrap(),
            "ext:my.dat:xx"
        );
        assert_eq!(
            ip_rule_text(&json!({"Value": {"Geoip": {}}})).unwrap_err(),
            "geoip 规则缺少 code"
        );

        let cidr = json!({"Value": {"Custom": {"cidr": {"ip": [10, 0, 0, 0], "prefix": 8}}}});
        assert_eq!(ip_rule_text(&cidr).unwrap(), "10.0.0.0/8");
        let cidr_rev = json!({"Value": {"Custom": {
            "cidr": {"ip": [192, 168, 0, 0], "prefix": 16}, "reverseMatch": true
        }}});
        assert_eq!(ip_rule_text(&cidr_rev).unwrap(), "!192.168.0.0/16");

        let mut ip6 = vec![0u8; 16];
        ip6[0] = 0x20;
        ip6[1] = 0x01;
        let v6 = json!({"Value": {"Custom": {"cidr": {"ip": ip6, "prefix": 32}}}});
        assert_eq!(ip_rule_text(&v6).unwrap(), "2001::/32");

        assert_eq!(
            ip_rule_text(&json!({"Value": {"Custom": {}}})).unwrap_err(),
            "CIDR 规则缺少 cidr"
        );
        assert_eq!(
            ip_rule_text(&json!({"Value": {"Custom": {"cidr": {}}}})).unwrap_err(),
            "CIDR 规则缺少 ip"
        );
        assert_eq!(ip_rule_text(&json!({})).unwrap_err(), "无法识别的 IP 规则");
    }

    #[test]
    fn noise_seg_text_kinds() {
        assert_eq!(
            noise_seg_text(&json!({"kind": "BYTES", "bytes": [1, 255]})).unwrap(),
            "<b 0x01ff>"
        );
        assert_eq!(
            noise_seg_text(&json!({"kind": "RANDOM", "minSize": 1, "maxSize": 4})).unwrap(),
            "<r 1-4>"
        );
        assert_eq!(
            noise_seg_text(&json!({"kind": "RANDOM", "minSize": 3, "maxSize": 3})).unwrap(),
            "<r 3>"
        );
        assert_eq!(
            noise_seg_text(&json!({"kind": "RANDOM_ASCII", "minSize": 1, "maxSize": 2})).unwrap(),
            "<rc 1-2>"
        );
        assert_eq!(
            noise_seg_text(&json!({"kind": "RANDOM_DIGIT", "minSize": 1, "maxSize": 2})).unwrap(),
            "<rd 1-2>"
        );
        assert_eq!(
            noise_seg_text(&json!({"kind": "TIMESTAMP"})).unwrap(),
            "<t>"
        );
        assert_eq!(noise_seg_text(&json!({"kind": "COUNTER"})).unwrap(), "<c>");
        assert_eq!(noise_seg_text(&json!({"kind": "NONCE"})).unwrap(), "<n>");
        assert_eq!(
            noise_seg_text(&json!({"kind": "BAD"})).unwrap_err(),
            "noise segment kind BAD 不认识"
        );
        assert!(noise_seg_text(&json!("x")).is_err());
    }

    #[test]
    fn mlkem_inbound_decryption_builds_text() {
        let mut m = Map::new();
        m.insert("padding".into(), json!("pad"));
        assert_eq!(
            mlkem_inbound_decryption(&m, "none").unwrap(),
            None,
            "tail 为 none 时不输出"
        );
        assert_eq!(
            mlkem_inbound_decryption(&m, "K").unwrap(),
            Some("mlkem768x25519plus.native.0s.pad.K".to_string())
        );
        m.insert("xorMode".into(), json!(1));
        m.insert("secondsFrom".into(), json!(5));
        m.insert("secondsTo".into(), json!(9));
        assert_eq!(
            mlkem_inbound_decryption(&m, "K").unwrap(),
            Some("mlkem768x25519plus.xorpub.5-9s.pad.K".to_string())
        );
        m.remove("padding");
        assert_eq!(
            mlkem_inbound_decryption(&m, "K").unwrap(),
            Some("mlkem768x25519plus.xorpub.5-9s.K".to_string())
        );
        m.insert("xorMode".into(), json!(7));
        assert_eq!(
            mlkem_inbound_decryption(&m, "K").unwrap_err(),
            "VLESS xorMode=7 暂不支持运行期转换"
        );
    }

    #[test]
    fn mlkem_outbound_encryption_builds_text() {
        let mut m = Map::new();
        assert_eq!(mlkem_outbound_encryption(&m, "").unwrap(), None);
        assert_eq!(mlkem_outbound_encryption(&m, "none").unwrap(), None);
        assert_eq!(
            mlkem_outbound_encryption(&m, "K").unwrap(),
            Some("mlkem768x25519plus.native.1rtt.K".to_string())
        );
        m.insert("xorMode".into(), json!(2));
        m.insert("seconds".into(), json!(30));
        m.insert("padding".into(), json!("pad"));
        assert_eq!(
            mlkem_outbound_encryption(&m, "K").unwrap(),
            Some("mlkem768x25519plus.random.0rtt.pad.K".to_string())
        );
        m.insert("xorMode".into(), json!(3));
        assert!(mlkem_outbound_encryption(&m, "K").is_err());
    }
}

// ================================================================ pb→JSON 出站转换片段（BD-5）

#[cfg(test)]
mod pb2conf_outbound_fragments_gap_tests {
    use super::*;

    #[test]
    fn sniffing_defaults_and_overrides() {
        let empty = from_sniffing(&json!({})).unwrap();
        assert_eq!(empty, json!({"enabled": false}));

        let full = from_sniffing(&json!({
            "enabled": true,
            "destinationOverride": ["http", "tls"],
            "metadataOnly": true,
            "routeOnly": true,
            "domainsExcluded": [{"Value": {"Custom": {"type": "Domain", "value": "a.com"}}}],
            "ipsExcluded": [{"Value": {"Custom": {"cidr": {"ip": [10, 0, 0, 0], "prefix": 8}}}}]
        }))
        .unwrap();
        assert_eq!(full["enabled"], json!(true));
        assert_eq!(full["destOverride"], json!(["http", "tls"]));
        assert_eq!(full["metadataOnly"], json!(true));
        assert_eq!(full["routeOnly"], json!(true));
        assert_eq!(full["domainsExcluded"], json!(["domain:a.com"]));
        assert_eq!(full["ipsExcluded"], json!(["10.0.0.0/8"]));

        assert!(from_sniffing(&json!("x")).is_err());
    }

    #[test]
    fn mux_zero_values_omitted() {
        assert_eq!(from_mux(&json!({})).unwrap(), json!({"enabled": false}));
        let m = from_mux(&json!({
            "enabled": true, "concurrency": 8, "xudpConcurrency": 16,
            "xudpProxyUDP443": "reject"
        }))
        .unwrap();
        assert_eq!(m["concurrency"], json!(8));
        assert_eq!(m["xudpConcurrency"], json!(16));
        assert_eq!(m["xudpProxyUDP443"], json!("reject"));

        let zero =
            from_mux(&json!({"concurrency": 0, "xudpConcurrency": 0, "xudpProxyUDP443": ""}))
                .unwrap();
        assert!(zero.get("concurrency").is_none());
        assert!(zero.get("xudpConcurrency").is_none());
        assert!(zero.get("xudpProxyUDP443").is_none());
    }

    #[test]
    fn loopback_keeps_tag_and_sniffing() {
        assert_eq!(from_loopback(&Map::new()).unwrap(), json!({}));
        let v = from_loopback(
            &json!({"inboundTag": "t", "sniffing": {"enabled": true}})
                .as_object()
                .unwrap()
                .clone(),
        )
        .unwrap();
        assert_eq!(v["inboundTag"], json!("t"));
        assert_eq!(v["sniffing"]["enabled"], json!(true));
    }

    #[test]
    fn blackhole_response_type_defaults_to_none() {
        assert_eq!(from_blackhole(&Map::new()).unwrap(), json!({}));
        let v = from_blackhole(
            &json!({"response": {"type": "http", "customResponseData": [104, 105]}})
                .as_object()
                .unwrap()
                .clone(),
        )
        .unwrap();
        assert_eq!(v["response"]["type"], json!("http"));
        assert_eq!(v["response"]["customResponseData"], json!("aGk="));

        let empty_type = from_blackhole(
            &json!({"response": {"customResponseData": []}})
                .as_object()
                .unwrap()
                .clone(),
        )
        .unwrap();
        assert_eq!(empty_type["response"]["type"], json!("none"));
        assert!(empty_type["response"].get("customResponseData").is_none());
    }

    #[test]
    fn freedom_domain_strategy_mapping() {
        for (pb, json_text) in [
            ("USE_IP", "UseIP"),
            ("USE_IP4", "UseIPv4"),
            ("USE_IP6", "UseIPv6"),
            ("USE_IP46", "UseIP4v6"),
            ("USE_IP64", "UseIP6v4"),
            ("FORCE_IP", "ForceIP"),
            ("FORCE_IP4", "ForceIPv4"),
            ("FORCE_IP6", "ForceIPv6"),
            ("FORCE_IP46", "ForceIP4v6"),
            ("FORCE_IP64", "ForceIP6v4"),
            ("WEIRD", "WEIRD"),
        ] {
            let v =
                from_freedom(&json!({"domainStrategy": pb}).as_object().unwrap().clone()).unwrap();
            assert_eq!(v["domainStrategy"], json!(json_text), "pb={pb}");
        }
    }

    #[test]
    fn freedom_levels_and_redirect() {
        let v = from_freedom(
            &json!({"userLevel": 2, "proxyProtocol": 1})
                .as_object()
                .unwrap()
                .clone(),
        )
        .unwrap();
        assert_eq!(v["userLevel"], json!(2));
        assert_eq!(v["proxyProtocol"], json!(1));

        let zero = from_freedom(&Map::new()).unwrap();
        assert!(zero.get("userLevel").is_none());
        assert!(zero.get("proxyProtocol").is_none());

        let redirect = from_freedom(
            &json!({"destinationOverride": {"server": {"address": "example.com", "port": 443}}})
                .as_object()
                .unwrap()
                .clone(),
        )
        .unwrap();
        assert_eq!(redirect["redirect"], json!("example.com:443"));

        let v6 = from_freedom(
            &json!({"destinationOverride": {"server": {"address": "::1", "port": 80}}})
                .as_object()
                .unwrap()
                .clone(),
        )
        .unwrap();
        assert_eq!(v6["redirect"], json!("[::1]:80"));

        let bad = from_freedom(
            &json!({"destinationOverride": {"server": {"port": 80}}})
                .as_object()
                .unwrap()
                .clone(),
        );
        assert_eq!(bad.unwrap_err(), "freedom destinationOverride 缺少地址");
    }
}

// ================================================================ pb→JSON 协议分发与路由汇总（BE-1）

#[cfg(test)]
mod pb2conf_dispatch_router_gap_tests {
    use super::*;

    #[test]
    fn proxy_in_unknown_type_errors() {
        let v = json!({"_TypedMessage_": "xray.proxy.unknown.Config", "x": 1});
        let e = from_proxy_in("xray.proxy.unknown.Config", &v).unwrap_err();
        assert!(e.starts_with("xray.proxy.unknown.Config: "), "{e}");
        assert!(e.contains("暂不支持运行期转换"), "{e}");
    }

    #[test]
    fn proxy_in_dispatch_returns_protocol_names() {
        let cases: [(&str, &str); 13] = [
            ("xray.proxy.socks.ServerConfig", "socks"),
            ("xray.proxy.http.ServerConfig", "http"),
            ("xray.proxy.vless.inbound.Config", "vless"),
            ("xray.proxy.vmess.inbound.Config", "vmess"),
            ("xray.proxy.trojan.ServerConfig", "trojan"),
            ("xray.proxy.shadowsocks.ServerConfig", "shadowsocks"),
            ("xray.proxy.shadowsocks_2022.ServerConfig", "shadowsocks"),
            (
                "xray.proxy.shadowsocks_2022.MultiUserServerConfig",
                "shadowsocks",
            ),
            (
                "xray.proxy.shadowsocks_2022.RelayServerConfig",
                "shadowsocks",
            ),
            ("xray.proxy.dokodemo.Config", "dokodemo-door"),
            ("xray.proxy.tun.Config", "tun"),
            ("xray.proxy.wireguard.DeviceConfig", "wireguard"),
            ("xray.proxy.masque.ServerConfig", "masque"),
        ];
        for (name, expect) in cases {
            let v = json!({"_TypedMessage_": name});
            let (proto, _) = from_proxy_in(name, &v).expect(name);
            assert_eq!(proto, expect, "{name}");
        }
    }

    #[test]
    fn proxy_out_unknown_type_errors() {
        let e = from_proxy_out("xray.proxy.nope.ClientConfig", &json!({})).unwrap_err();
        assert!(e.contains("暂不支持运行期转换"), "{e}");
    }

    #[test]
    fn proxy_out_dispatch_returns_protocol_names() {
        // socks 出站要求 server，空体只会走到参数校验；dispatch 是否命中用报错文案验证。
        let socks = from_proxy_out("xray.proxy.socks.ClientConfig", &json!({})).unwrap_err();
        assert_eq!(socks, "socks 出站缺少 server");

        let cases: [(&str, &str); 13] = [
            ("xray.proxy.http.ClientConfig", "http"),
            ("xray.proxy.vless.outbound.Config", "vless"),
            ("xray.proxy.vmess.outbound.Config", "vmess"),
            ("xray.proxy.trojan.ClientConfig", "trojan"),
            ("xray.proxy.shadowsocks.ClientConfig", "shadowsocks"),
            ("xray.proxy.loopback.Config", "loopback"),
            ("xray.proxy.shadowsocks_2022.ClientConfig", "shadowsocks"),
            ("xray.proxy.freedom.Config", "freedom"),
            ("xray.proxy.blackhole.Config", "blackhole"),
            ("xray.proxy.wireguard.DeviceConfig", "wireguard"),
            ("xray.proxy.masque.ClientConfig", "masque"),
            ("xray.proxy.hysteria.ClientConfig", "hysteria"),
            ("xray.proxy.dns.Config", "dns"),
        ];
        for (name, expect) in cases {
            // 空体会让 vless / vmess / trojan / shadowsocks 在必填字段处报错，
            // 那也证明分发表命中了对应转换器；关键是否定「暂不支持」这类兜底。
            let v = json!({"_TypedMessage_": name});
            match from_proxy_out(name, &v) {
                Ok((proto, _)) => assert_eq!(proto, expect, "{name}"),
                Err(e) => assert!(
                    !e.contains("暂不支持运行期转换"),
                    "{name} 未命中出站分发表：{e}"
                ),
            }
        }
    }

    #[test]
    fn router_strategy_and_script() {
        assert_eq!(from_router(&Map::new()).unwrap(), json!({}));

        for (pb, expect) in [
            ("AsIs", "AsIs"),
            ("IpIfNonMatch", "IPIfNonMatch"),
            ("IpOnDemand", "IPOnDemand"),
            ("Anything", "AsIs"),
        ] {
            let v =
                from_router(&json!({"domainStrategy": pb}).as_object().unwrap().clone()).unwrap();
            assert_eq!(v["domainStrategy"], json!(expect), "pb={pb}");
        }

        let s = from_router(&json!({"script": "return 1"}).as_object().unwrap().clone()).unwrap();
        assert_eq!(s["script"], json!("return 1"));

        let empty = from_router(&json!({"script": ""}).as_object().unwrap().clone()).unwrap();
        assert!(empty.get("script").is_none());
    }

    #[test]
    fn balancer_requires_tag_and_selector() {
        assert_eq!(from_balancer(&json!({})).unwrap_err(), "balancer 缺少 tag");
        assert_eq!(
            from_balancer(&json!({"tag": "b1"})).unwrap_err(),
            "balancer b1 缺少 outboundSelector"
        );
        assert_eq!(
            from_balancer(&json!({"tag": "b1", "outboundSelector": []})).unwrap_err(),
            "balancer b1 缺少 outboundSelector"
        );
    }

    #[test]
    fn balancer_random_default_and_fallback() {
        let v = from_balancer(
            &json!({"tag": "b1", "outboundSelector": ["o1", "o2"], "fallbackTag": "f"}),
        )
        .unwrap();
        assert_eq!(v["tag"], json!("b1"));
        assert_eq!(v["selector"], json!(["o1", "o2"]));
        assert_eq!(v["strategy"]["type"], json!("random"));
        assert_eq!(v["fallbackTag"], json!("f"));

        let no_fb = from_balancer(
            &json!({"tag": "b2", "outboundSelector": ["o"], "strategy": "RoundRobin"}),
        )
        .unwrap();
        assert_eq!(no_fb["strategy"]["type"], json!("roundrobin"));
        assert!(no_fb.get("fallbackTag").is_none());
    }

    #[test]
    fn balancer_leastload_settings() {
        let v = from_balancer(&json!({
            "tag": "b1",
            "outboundSelector": ["o"],
            "strategy": "leastload",
            "strategySettings": {
                "_TypedMessage_": "xray.routing.StrategyLeastLoadConfig",
                "costs": [
                    {"regexp": true, "match": "^a", "value": 0.5},
                    {"match": "", "value": 0.0}
                ],
                "baselines": [100, 0, -5],
                "expected": 200,
                "maxRTT": 0,
                "tolerance": 0.3
            }
        }))
        .unwrap();
        let st = &v["strategy"];
        assert_eq!(st["type"], json!("leastload"));
        let s = &st["settings"];
        assert_eq!(
            s["costs"],
            json!([{"regexp": true, "match": "^a", "value": 0.5}])
        );
        assert_eq!(s["baselines"], json!([100]));
        assert_eq!(s["expected"], json!(200));
        assert!(s.get("maxRTT").is_none(), "0 值不写出");
        assert_eq!(s["tolerance"], json!(0.3));
    }

    #[test]
    fn balancer_leastload_wrong_settings_type_errors() {
        let e = from_balancer(&json!({
            "tag": "b1",
            "outboundSelector": ["o"],
            "strategy": "leastload",
            "strategySettings": {"_TypedMessage_": "xray.other.Config"}
        }))
        .unwrap_err();
        assert!(e.contains("strategySettings 类型"), "{e}");
        assert!(e.contains("暂不支持"), "{e}");
    }

    #[test]
    fn balancer_leastload_without_settings_still_emits_empty_settings() {
        let v = from_balancer(
            &json!({"tag": "b1", "outboundSelector": ["o"], "strategy": "leastload"}),
        )
        .unwrap();
        assert_eq!(v["strategy"]["settings"], json!({}));
    }
}

// ================================================================ pb→JSON 传输层转换（BE-2）

#[cfg(test)]
mod pb2conf_stream_transport_gap_tests {
    use super::*;

    fn stream(v: serde_json::Value) -> Result<Value, String> {
        from_stream(&v)
    }

    #[test]
    fn stream_network_alias_mapping() {
        for (pb, expect) in [
            ("tcp", "raw"),
            ("", "raw"),
            ("websocket", "ws"),
            ("xhttp", "xhttp"),
            ("splithttp", "xhttp"),
            ("mkcp", "kcp"),
            ("grpc", "grpc"),
        ] {
            let v = stream(json!({"protocolName": pb})).unwrap();
            assert_eq!(v["network"], json!(expect), "pb={pb}");
        }
        // 缺省协议名按 tcp 处理。
        assert_eq!(stream(json!({})).unwrap()["network"], json!("raw"));
    }

    #[test]
    fn stream_address_port_and_sockopt() {
        let v = stream(json!({
            "address": "example.com",
            "port": 443,
            "socketSettings": {"mark": 5, "tfo": 256}
        }))
        .unwrap();
        assert_eq!(v["address"], json!("example.com"));
        assert_eq!(v["port"], json!(443));
        assert_eq!(v["sockopt"]["mark"], json!(5));
        assert_eq!(v["sockopt"]["tcpFastOpen"], json!(true));

        let zero = stream(json!({"port": 0})).unwrap();
        assert!(zero.get("port").is_none());
    }

    #[test]
    fn stream_tls_and_reality_security() {
        let tls = stream(json!({
            "securityType": "xray.transport.internet.tls.Config",
            "securitySettings": [{"serverName": "a.com"}]
        }))
        .unwrap();
        assert_eq!(tls["security"], json!("tls"));
        assert_eq!(tls["tlsSettings"]["serverName"], json!("a.com"));

        let reality = stream(json!({
            "securityType": "xray.transport.internet.reality.Config",
            "securitySettings": [{"serverName": "b.com", "fingerprint": "chrome"}]
        }))
        .unwrap();
        assert_eq!(reality["security"], json!("reality"));
        assert_eq!(reality["realitySettings"]["fingerprint"], json!("chrome"));
    }

    #[test]
    fn stream_unknown_security_and_missing_settings_error() {
        let e = stream(json!({
            "securityType": "xray.transport.internet.mtls.Config",
            "securitySettings": [{}]
        }))
        .unwrap_err();
        assert!(e.contains("暂不支持运行期转换"), "{e}");
        assert!(e.contains("tls / reality"), "{e}");

        let e2 = stream(json!({"securityType": "xray.transport.internet.tls.Config"})).unwrap_err();
        assert_eq!(e2, "securityType 存在但 securitySettings 为空");
    }

    #[test]
    fn transport_requires_settings_and_known_type() {
        let mut out = Map::new();
        let e = apply_transport(&json!({}), &mut out).unwrap_err();
        assert_eq!(e, "transportSettings 缺少 settings");

        let bad = json!({"settings": {"_TypedMessage_": "xray.transport.internet.quic.Config"}});
        let e2 = apply_transport(&bad, &mut out).unwrap_err();
        assert!(
            e2.starts_with("[xray.transport.internet.quic.Config]"),
            "{e2}"
        );
        assert!(e2.contains("当前支持 tcp / ws"), "{e2}");
    }

    #[test]
    fn transport_tcp_and_websocket_settings() {
        let mut out = Map::new();
        apply_transport(
            &json!({"settings": {
                "_TypedMessage_": "xray.transport.internet.raw.Config",
                "acceptProxyProtocol": true
            }}),
            &mut out,
        )
        .unwrap();
        assert_eq!(out["tcpSettings"]["acceptProxyProtocol"], json!(true));

        let mut out2 = Map::new();
        apply_transport(
            &json!({"settings": {
                "_TypedMessage_": "xray.transport.internet.websocket.Config",
                "path": "/ws",
                "host": "h.com"
            }}),
            &mut out2,
        )
        .unwrap();
        assert_eq!(out2["wsSettings"]["path"], json!("/ws"));
        assert_eq!(out2["wsSettings"]["host"], json!("h.com"));
    }

    #[test]
    fn transport_tcp_header_kinds() {
        let mut out = Map::new();
        apply_transport(
            &json!({"settings": {
                "_TypedMessage_": "xray.transport.internet.raw.Config",
                "headerSettings": {"_TypedMessage_": "xray.transport.internet.headers.noop.ConnectionConfig"}
            }}),
            &mut out,
        )
        .unwrap();
        assert_eq!(out["tcpSettings"]["header"], json!({"type": "none"}));

        let mut bad = Map::new();
        let e = apply_transport(
            &json!({"settings": {
                "_TypedMessage_": "xray.transport.internet.raw.Config",
                "headerSettings": {"_TypedMessage_": "xray.transport.internet.headers.srtp.Config"}
            }}),
            &mut bad,
        )
        .unwrap_err();
        assert!(e.contains("TCP 混淆头暂不支持"), "{e}");
    }

    #[test]
    fn sockopt_marks_tfo_tproxy_and_strategy() {
        let v = from_sockopt(&json!({
            "mark": 255,
            "tfo": -1,
            "tproxy": "TProxy",
            "domainStrategy": "USE_IP4",
            "tcpCongestion": "bbr",
            "tcpKeepAliveIdle": 30,
            "acceptProxyProtocol": true,
            "v6only": true
        }))
        .unwrap();
        assert_eq!(v["mark"], json!(255));
        assert_eq!(v["tcpFastOpen"], json!(false));
        assert_eq!(v["tproxy"], json!("tproxy"));
        assert_eq!(v["domainStrategy"], json!("UseIPv4"));
        assert_eq!(v["tcpCongestion"], json!("bbr"));
        assert_eq!(v["tcpKeepAliveIdle"], json!(30));
        assert_eq!(v["acceptProxyProtocol"], json!(true));
        assert_eq!(v["v6only"], json!(true));
    }

    #[test]
    fn sockopt_zero_and_default_values_omitted() {
        let v = from_sockopt(&json!({
            "mark": 0, "tfo": 0, "tproxy": "Off", "domainStrategy": "AS_IS",
            "tcpKeepAliveIdle": 0, "acceptProxyProtocol": false
        }))
        .unwrap();
        assert_eq!(v, json!({}));

        let redirect = from_sockopt(&json!({"tproxy": "Redirect"})).unwrap();
        assert_eq!(redirect["tproxy"], json!("redirect"));

        let custom_tfo = from_sockopt(&json!({"tfo": 10})).unwrap();
        assert_eq!(custom_tfo["tcpFastOpen"], json!(10));
    }

    #[test]
    fn sockopt_custom_entries_keep_strings_only() {
        let v = from_sockopt(&json!({
            "customSockopt": [
                {"system": "linux", "network": "tcp", "level": "6", "opt": "1", "value": "3", "type": "int"},
                {"system": "", "opt": "9"}
            ]
        }))
        .unwrap();
        let list = v["customSockopt"].as_array().unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0]["level"], json!("6"));
        assert_eq!(list[0]["type"], json!("int"));
        assert_eq!(list[1]["opt"], json!("9"));
        assert!(list[1].get("system").is_none());
    }
}

// ================================================================ pb→JSON DNS 转换（BE-3）

#[cfg(test)]
mod pb2conf_dns_gap_tests {
    use super::*;

    #[test]
    fn nameserver_minimal_address() {
        let v = from_dns_nameserver(
            &json!({"address": {"address": "8.8.8.8"}})
                .as_object()
                .unwrap()
                .clone(),
        )
        .unwrap();
        assert_eq!(v, json!({"address": "8.8.8.8"}));

        assert_eq!(
            from_dns_nameserver(&Map::new()).unwrap_err(),
            "dns.nameServer 缺少地址"
        );
        let e = from_dns_nameserver(
            &json!({"address": {"port": 53}})
                .as_object()
                .unwrap()
                .clone(),
        )
        .unwrap_err();
        assert_eq!(e, "dns.nameServer 缺少地址");
    }

    #[test]
    fn nameserver_rejects_non_udp_network() {
        let e = from_dns_nameserver(
            &json!({"address": {"network": "TCP", "address": "1.1.1.1"}})
                .as_object()
                .unwrap()
                .clone(),
        )
        .unwrap_err();
        assert!(e.contains("network=TCP"), "{e}");
        assert!(e.contains("暂不支持"), "{e}");

        // UDP 是缺省值，显式写也接受。
        let ok = from_dns_nameserver(
            &json!({"address": {"network": "UDP", "address": "1.1.1.1"}})
                .as_object()
                .unwrap()
                .clone(),
        )
        .unwrap();
        assert_eq!(ok["address"], json!("1.1.1.1"));
    }

    #[test]
    fn nameserver_scalar_fields() {
        let v = from_dns_nameserver(
            &json!({
                "address": {"address": "dns.example.com", "port": 5353},
                "id": "srv1", "tag": "t1", "timeoutMs": 2000,
                "skipFallback": true, "disableCache": true,
                "serveStale": true, "finalQuery": true, "serveExpiredTTL": 60,
                "queryStrategy": "USE_IP4",
                "clientIp": [10, 0, 0, 1]
            })
            .as_object()
            .unwrap()
            .clone(),
        )
        .unwrap();
        assert_eq!(v["port"], json!(5353));
        assert_eq!(v["id"], json!("srv1"));
        assert_eq!(v["tag"], json!("t1"));
        assert_eq!(v["timeoutMs"], json!(2000));
        assert_eq!(v["skipFallback"], json!(true));
        assert_eq!(v["disableCache"], json!(true));
        assert_eq!(v["serveStale"], json!(true));
        assert_eq!(v["finalQuery"], json!(true));
        assert_eq!(v["serveExpiredTTL"], json!(60));
        assert_eq!(v["queryStrategy"], json!("UseIPv4"));
        assert_eq!(v["clientIp"], json!("10.0.0.1"));
    }

    #[test]
    fn nameserver_zero_values_and_unknown_strategy_dropped() {
        let v = from_dns_nameserver(
            &json!({
                "address": {"address": "1.1.1.1", "port": 0},
                "timeoutMs": 0, "serveExpiredTTL": 0,
                "queryStrategy": "USE_IP", "skipFallback": false,
                "id": "", "tag": ""
            })
            .as_object()
            .unwrap()
            .clone(),
        )
        .unwrap();
        assert_eq!(v, json!({"address": "1.1.1.1"}));
    }

    #[test]
    fn nameserver_domains_and_ip_preference_lists() {
        let v = from_dns_nameserver(
            &json!({
                "address": {"address": "1.1.1.1"},
                "domain": [
                    {"Value": {"Custom": {"type": "Domain", "value": "a.com"}}},
                    {"Value": {"Geosite": {"code": "CN"}}}
                ],
                "expectedIp": [{"Value": {"Custom": {"cidr": {"ip": [10, 0, 0, 0], "prefix": 8}}}}],
                "actPrior": true,
                "unexpectedIp": [],
                "actUnprior": true
            })
            .as_object()
            .unwrap()
            .clone(),
        )
        .unwrap();
        assert_eq!(v["domains"], json!(["domain:a.com", "geosite:cn"]));
        assert_eq!(v["expectedIPs"], json!(["10.0.0.0/8", "*"]));
        assert_eq!(v["unexpectedIPs"], json!(["*"]));
    }

    #[test]
    fn dns_out_rewrite_server_and_rules() {
        let v = from_dns_out(
            &json!({
                "rewriteServer": {"network": "TCP", "port": 5353, "address": "9.9.9.9"},
                "userLevel": 2,
                "rule": [
                    {"action": "REJECT", "qType": [1, 28], "rCode": 3,
                     "domain": [{"Value": {"Custom": {"type": "Full", "value": "x.com"}}}]},
                    {}
                ]
            })
            .as_object()
            .unwrap()
            .clone(),
        )
        .unwrap();
        assert_eq!(v["rewriteNetwork"], json!("tcp"));
        assert_eq!(v["rewritePort"], json!(5353));
        assert_eq!(v["rewriteAddress"], json!("9.9.9.9"));
        assert_eq!(v["userLevel"], json!(2));
        let rules = v["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0]["action"], json!("reject"));
        assert_eq!(rules[0]["qType"], json!("1,28"));
        assert_eq!(rules[0]["rCode"], json!(3));
        assert_eq!(rules[0]["domain"], json!(["full:x.com"]));
        assert_eq!(rules[1]["action"], json!("direct"), "缺省 action 落 Direct");
    }

    #[test]
    fn dns_out_empty_and_zero_values() {
        assert_eq!(from_dns_out(&Map::new()).unwrap(), json!({}));
        let v = from_dns_out(
            &json!({
                "rewriteServer": {"network": "QUIC", "port": 0},
                "userLevel": 0,
                "rule": []
            })
            .as_object()
            .unwrap()
            .clone(),
        )
        .unwrap();
        assert_eq!(v, json!({}), "未知网络与零值都不写出");
    }
}

// ================================================================ pb→JSON app 段转换（BE-4）

#[cfg(test)]
mod pb2conf_app_sections_gap_tests {
    use super::*;

    #[test]
    fn observatory_fields_and_duration_text() {
        assert_eq!(from_observatory(&Map::new()).unwrap(), json!({}));
        let v = from_observatory(
            &json!({
                "subjectSelector": ["out-1"],
                "probeUrl": "https://example.com",
                "probeInterval": 10_000_000_000i64,
                "enableConcurrency": true
            })
            .as_object()
            .unwrap()
            .clone(),
        )
        .unwrap();
        assert_eq!(v["subjectSelector"], json!(["out-1"]));
        assert_eq!(v["probeURL"], json!("https://example.com"));
        assert_eq!(v["probeInterval"], json!("10s"));
        assert_eq!(v["enableConcurrency"], json!(true));

        let zero = from_observatory(
            &json!({"subjectSelector": [], "probeUrl": "", "probeInterval": 0})
                .as_object()
                .unwrap()
                .clone(),
        )
        .unwrap();
        assert_eq!(zero, json!({}), "空值与零值都不写出");
    }

    #[test]
    fn burst_observatory_requires_ping_config() {
        assert_eq!(
            from_burst_observatory(&Map::new()).unwrap_err(),
            "burstObservatory 缺少 pingConfig"
        );
        let v = from_burst_observatory(
            &json!({
                "subjectSelector": ["o"],
                "pingConfig": {
                    "destination": "https://cp.cloudflare.com",
                    "connectivity": "http://x",
                    "interval": 60_000_000_000i64,
                    "timeout": 5_000_000_000i64,
                    "samplingCount": 4,
                    "httpMethod": "GET"
                }
            })
            .as_object()
            .unwrap()
            .clone(),
        )
        .unwrap();
        let pc = &v["pingConfig"];
        assert_eq!(pc["destination"], json!("https://cp.cloudflare.com"));
        assert_eq!(pc["connectivity"], json!("http://x"));
        assert_eq!(pc["interval"], json!("60s"));
        assert_eq!(pc["timeout"], json!("5s"));
        assert_eq!(pc["sampling"], json!(4));
        assert_eq!(pc["httpMethod"], json!("GET"));
    }

    #[test]
    fn burst_observatory_defaults_and_empty_method() {
        let v = from_burst_observatory(
            &json!({"pingConfig": {"httpMethod": ""}})
                .as_object()
                .unwrap()
                .clone(),
        )
        .unwrap();
        assert_eq!(v["pingConfig"]["httpMethod"], json!("HEAD"));
        assert!(v.get("subjectSelector").is_none());
        let v2 = from_burst_observatory(&json!({"pingConfig": {}}).as_object().unwrap().clone())
            .unwrap();
        assert_eq!(v2["pingConfig"], json!({}));
    }

    #[test]
    fn log_levels_and_targets() {
        let def = from_log(&Map::new()).unwrap();
        assert_eq!(def["loglevel"], json!("warning"));
        assert!(def.get("error").is_none());
        // accessLogType 缺省就是 None，反向落成 "none"。
        assert_eq!(def["access"], json!("none"));

        for (pb, expect) in [
            ("Debug", "debug"),
            ("Info", "info"),
            ("Warning", "warning"),
            ("Error", "error"),
            ("Weird", "warning"),
        ] {
            let v = from_log(&json!({"errorLogLevel": pb}).as_object().unwrap().clone()).unwrap();
            assert_eq!(v["loglevel"], json!(expect), "pb={pb}");
        }
    }

    #[test]
    fn log_error_and_access_targets() {
        let none = from_log(
            &json!({"errorLogType": "None", "accessLogType": "None"})
                .as_object()
                .unwrap()
                .clone(),
        )
        .unwrap();
        assert_eq!(none["error"], json!("none"));
        assert_eq!(none["access"], json!("none"));

        let files = from_log(
            &json!({
                "errorLogType": "File", "errorLogPath": "/var/log/e.log",
                "accessLogType": "File", "accessLogPath": "/var/log/a.log",
                "enableDnsLog": true, "maskAddress": "1.2.3.x"
            })
            .as_object()
            .unwrap()
            .clone(),
        )
        .unwrap();
        assert_eq!(files["error"], json!("/var/log/e.log"));
        assert_eq!(files["access"], json!("/var/log/a.log"));
        assert_eq!(files["dnsLog"], json!(true));
        assert_eq!(files["maskAddress"], json!("1.2.3.x"));

        // File 但路径缺失：写空串（官方零值行为）。
        let missing =
            from_log(&json!({"errorLogType": "File"}).as_object().unwrap().clone()).unwrap();
        assert_eq!(missing["error"], json!(""));

        // 未知类型不写 error/access。
        let other = from_log(
            &json!({"errorLogType": "Weird", "accessLogType": "Weird"})
                .as_object()
                .unwrap()
                .clone(),
        )
        .unwrap();
        assert!(other.get("error").is_none());
        assert!(other.get("access").is_none());
    }
}

// ================================================================ pb→JSON xhttp 传输（BE-5）

#[cfg(test)]
mod pb2conf_xhttp_gap_tests {
    use super::*;

    fn map(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    #[test]
    fn xhttp_empty_map_yields_empty_object() {
        assert_eq!(from_xhttp(&Map::new()).unwrap(), json!({}));
    }

    #[test]
    fn xhttp_scalar_strings_only_when_non_empty() {
        let v = from_xhttp(&map(json!({
            "host": "a.example.com",
            "path": "/x",
            "mode": "auto",
            "xPaddingKey": "k",
            "sessionIDLength": 16
        })))
        .unwrap();
        assert_eq!(v["host"], json!("a.example.com"));
        assert_eq!(v["path"], json!("/x"));
        assert_eq!(v["mode"], json!("auto"));
        assert_eq!(v["xPaddingKey"], json!("k"));
        assert_eq!(v["sessionIDLength"], json!(16));

        let empty = from_xhttp(&map(json!({
            "host": "",
            "path": "",
            "mode": "",
            "xPaddingKey": "",
            "xPaddingHeader": "",
            "seqKey": ""
        })))
        .unwrap();
        assert_eq!(empty, json!({}), "空串不写出");
    }

    #[test]
    fn xhttp_headers_kept_only_when_present() {
        let v = from_xhttp(&map(json!({"headers": {"X-A": "1"}}))).unwrap();
        assert_eq!(v["headers"], json!({"X-A": "1"}));
        let none = from_xhttp(&map(json!({"headers": {}}))).unwrap();
        assert_eq!(none, json!({}));
    }

    #[test]
    fn xhttp_range_fields_accept_number_and_bounds() {
        let v = from_xhttp(&map(json!({
            "xPaddingBytes": {"From": 0, "To": 100},
            "scMaxEachPostBytes": 1000000,
            "scMinPostsIntervalMs": {"from": 10, "to": 30},
            "scStreamUpServerSecs": {"From": 20, "To": 80},
            "uplinkChunkSize": {"From": 0, "To": 0}
        })))
        .unwrap();
        assert_eq!(v["xPaddingBytes"], json!("0-100"));
        assert_eq!(v["scMaxEachPostBytes"], json!(1000000));
        assert_eq!(v["scMinPostsIntervalMs"], json!("10-30"));
        assert_eq!(v["scStreamUpServerSecs"], json!("20-80"));
        // From == To 塌成单值。
        assert_eq!(v["uplinkChunkSize"], json!(0));
    }

    #[test]
    fn xhttp_bools_and_plain_numbers() {
        let v = from_xhttp(&map(json!({
            "noGRPCHeader": true,
            "noSSEHeader": true,
            "xPaddingObfsMode": true,
            "scMaxBufferedPosts": 16,
            "serverMaxHeaderBytes": 4096
        })))
        .unwrap();
        assert_eq!(v["noGRPCHeader"], json!(true));
        assert_eq!(v["noSSEHeader"], json!(true));
        assert_eq!(v["xPaddingObfsMode"], json!(true));
        assert_eq!(v["scMaxBufferedPosts"], json!(16));
        assert_eq!(v["serverMaxHeaderBytes"], json!(4096));

        let zeros = from_xhttp(&map(json!({
            "noGRPCHeader": false,
            "scMaxBufferedPosts": 0,
            "serverMaxHeaderBytes": 0
        })))
        .unwrap();
        assert_eq!(zeros, json!({}), "false 与 0 都不写出");
    }

    #[test]
    fn xhttp_xmux_ranges_and_plain_values() {
        let v = from_xhttp(&map(json!({
            "xmux": {
                "maxConcurrency": {"From": 16, "To": 32},
                "maxConnections": 6,
                "cMaxReuseTimes": {"From": 0, "To": 0}
            }
        })))
        .unwrap();
        assert_eq!(v["xmux"]["maxConcurrency"], json!("16-32"));
        assert_eq!(v["xmux"]["maxConnections"], json!(6));
        assert_eq!(v["xmux"]["cMaxReuseTimes"], json!(0));

        // null 与空对象都不写出。
        assert_eq!(from_xhttp(&map(json!({"xmux": null}))).unwrap(), json!({}));
        assert_eq!(from_xhttp(&map(json!({"xmux": {}}))).unwrap(), json!({}));
    }

    #[test]
    fn xhttp_download_settings_reuse_stream_conversion() {
        let v = from_xhttp(&map(json!({
            "downloadSettings": {"protocolName": "websocket"}
        })))
        .unwrap();
        assert_eq!(v["downloadSettings"], json!({"network": "ws"}));
        assert_eq!(
            from_xhttp(&map(json!({"downloadSettings": null}))).unwrap(),
            json!({})
        );
    }

    #[test]
    fn xhttp_h2_params_json_roundtrip() {
        // bytes 里装的是一段 JSON 文本，反向拆成对象。
        let v = from_xhttp(&map(json!({"h2Params": [123, 125]}))).unwrap();
        assert_eq!(v["h2Params"], json!({}));
        let v2 = from_xhttp(&map(json!({"h2Params": [91, 49, 93]}))).unwrap();
        assert_eq!(v2["h2Params"], json!([1]));

        let bad_utf8 = from_xhttp(&map(json!({"h2Params": [255]}))).unwrap_err();
        assert_eq!(bad_utf8, "xhttpSettings.h2Params 不是合法 UTF-8");

        let bad_json = from_xhttp(&map(json!({"h2Params": [97]}))).unwrap_err();
        assert!(
            bad_json.starts_with("xhttpSettings.h2Params 反序列化失败: "),
            "实际：{bad_json}"
        );

        assert_eq!(
            from_xhttp(&map(json!({"h2Params": "x"}))).unwrap(),
            json!({})
        );
    }
}

// ================================================================ pb→JSON ws / dokodemo（BF-1）

#[cfg(test)]
mod pb2conf_ws_dokodemo_gap_tests {
    use super::*;

    fn map(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    #[test]
    fn ws_empty_map_yields_empty_object() {
        assert_eq!(from_ws(&Map::new(), "wsSettings").unwrap(), json!({}));
    }

    #[test]
    fn ws_ed_appends_query_parameter() {
        let plain = from_ws(&map(json!({"path": "/ws", "ed": 2})), "wsSettings").unwrap();
        assert_eq!(plain["path"], json!("/ws?ed=2"));

        let with_query = from_ws(&map(json!({"path": "/ws?a=1", "ed": 5})), "wsSettings").unwrap();
        assert_eq!(with_query["path"], json!("/ws?a=1&ed=5"));

        let no_ed = from_ws(&map(json!({"path": "/ws", "ed": 0})), "wsSettings").unwrap();
        assert_eq!(no_ed["path"], json!("/ws"));

        let only_ed = from_ws(&map(json!({"ed": 3})), "wsSettings").unwrap();
        assert_eq!(only_ed["path"], json!("?ed=3"));
    }

    #[test]
    fn ws_host_headers_and_proxy_protocol() {
        let v = from_ws(
            &map(json!({
                "path": "/x",
                "host": "cdn.example.com",
                "header": {"X-A": "1"},
                "acceptProxyProtocol": true
            })),
            "wsSettings",
        )
        .unwrap();
        assert_eq!(v["host"], json!("cdn.example.com"));
        assert_eq!(v["headers"], json!({"X-A": "1"}));
        assert_eq!(v["acceptProxyProtocol"], json!(true));

        let empty = from_ws(
            &map(json!({"host": "", "header": {}, "acceptProxyProtocol": false})),
            "wsSettings",
        )
        .unwrap();
        assert_eq!(empty, json!({}));
    }

    #[test]
    fn ws_heartbeat_only_for_ws_context() {
        let body = json!({"path": "/ws", "heartbeatPeriod": 30});
        let ws = from_ws(&map(body.clone()), "wsSettings").unwrap();
        assert_eq!(ws["heartbeatPeriod"], json!(30));

        let hu = from_ws(&map(body), "httpupgradeSettings").unwrap();
        assert!(hu.get("heartbeatPeriod").is_none(), "{hu}");

        let zero = from_ws(&map(json!({"heartbeatPeriod": 0})), "wsSettings").unwrap();
        assert!(zero.get("heartbeatPeriod").is_none());
    }

    #[test]
    fn dokodemo_empty_map_yields_empty_object() {
        assert_eq!(from_dokodemo(&Map::new()).unwrap(), json!({}));
    }

    #[test]
    fn dokodemo_networks_lowercase_and_skip_unknown() {
        let v = from_dokodemo(&map(json!({
            "allowedNetworks": ["TCP", "", "UNKNOWN", "udp"]
        })))
        .unwrap();
        assert_eq!(v["network"], json!(["tcp", "udp"]));

        let all_skipped = from_dokodemo(&map(json!({"allowedNetworks": ["unknown"]}))).unwrap();
        assert!(all_skipped.get("network").is_none());
    }

    #[test]
    fn dokodemo_rewrite_target_and_port_map() {
        let v = from_dokodemo(&map(json!({
            "rewriteAddress": "example.com",
            "rewritePort": 8080,
            "portMap": {"80": 8080},
            "followRedirect": true,
            "userLevel": 2
        })))
        .unwrap();
        assert_eq!(v["address"], json!("example.com"));
        assert_eq!(v["port"], json!(8080));
        assert_eq!(v["portMap"], json!({"80": 8080}));
        assert_eq!(v["followRedirect"], json!(true));
        assert_eq!(v["userLevel"], json!(2));

        let zeros = from_dokodemo(&map(json!({
            "rewriteAddress": "",
            "rewritePort": 0,
            "portMap": {},
            "followRedirect": false,
            "userLevel": 0
        })))
        .unwrap();
        assert_eq!(zeros, json!({}), "零值与空值都不写出");
    }

    #[test]
    fn dokodemo_ip_form_address() {
        let v = from_dokodemo(&map(json!({"rewriteAddress": "1.2.3.4"}))).unwrap();
        assert_eq!(v["address"], json!("1.2.3.4"));
        let v6 = from_dokodemo(&map(
            json!({"rewriteAddress": {"ip": [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]}}),
        ))
        .unwrap();
        assert_eq!(v6["address"], json!("::1"));
    }
}

// ================================================================ pb→JSON 账号 / 出站端点（BF-2）

#[cfg(test)]
mod pb2conf_accounts_endpoints_gap_tests {
    use super::*;

    #[test]
    fn account_settings_socks_and_http() {
        for name in ["xray.proxy.socks.Account", "xray.proxy.http.Account"] {
            let v = json!({"_TypedMessage_": name, "username": "u", "password": "p"});
            let (kind, acc) = account_settings(&v).unwrap().unwrap();
            assert_eq!(kind, "");
            let acc = acc.unwrap();
            assert_eq!(acc["username"], json!("u"));
            assert_eq!(acc["password"], json!("p"));
        }
    }

    #[test]
    fn account_settings_defaults_and_empty_password() {
        let v = json!({"_TypedMessage_": "xray.proxy.socks.Account", "password": ""});
        let (_, acc) = account_settings(&v).unwrap().unwrap();
        let acc = acc.unwrap();
        assert_eq!(acc["username"], json!(""), "username 缺省写空串");
        assert!(acc.get("password").is_none(), "空密码不写出");
    }

    #[test]
    fn account_settings_rejects_unknown_type_and_non_object() {
        let e =
            account_settings(&json!({"_TypedMessage_": "xray.proxy.vless.Account"})).unwrap_err();
        assert_eq!(
            e,
            "xray.proxy.vless.Account: 该账号类型的 pb 配置暂不支持运行期转换"
        );

        let e2 = account_settings(&json!({"username": "u"})).unwrap_err();
        assert_eq!(e2, ": 该账号类型的 pb 配置暂不支持运行期转换");

        let e3 = account_settings(&json!("x")).unwrap_err();
        assert_eq!(e3, "account 必须是对象");
    }

    #[test]
    fn endpoint_address_port_and_users() {
        let plain = from_endpoint(&json!({"address": "a.com", "port": 8080}), "ep").unwrap();
        assert_eq!(plain, json!({"address": "a.com", "port": 8080}));

        // port 不做零值过滤，0 会照写。
        let zero = from_endpoint(&json!({"port": 0}), "ep").unwrap();
        assert_eq!(zero, json!({"port": 0}));

        let with_user = from_endpoint(
            &json!({
                "address": "1.2.3.4",
                "user": {
                    "level": 1,
                    "email": "a@b.c",
                    "account": {
                        "_TypedMessage_": "xray.proxy.socks.Account",
                        "username": "u",
                        "password": "p"
                    }
                }
            }),
            "ep",
        )
        .unwrap();
        assert_eq!(
            with_user,
            json!({
                "address": "1.2.3.4",
                "level": 1,
                "email": "a@b.c",
                "user": "u",
                "pass": "p"
            })
        );
    }

    #[test]
    fn endpoint_skips_empty_user_and_bad_ip() {
        let empty_user = from_endpoint(&json!({"user": {}}), "ep").unwrap();
        assert_eq!(empty_user, json!({}), "空用户不产生 users");

        let level_zero = from_endpoint(&json!({"user": {"level": 0}}), "ep").unwrap();
        assert_eq!(level_zero, json!({}));

        let e = from_endpoint(&json!({"address": {"ip": [1, 2, 3]}}), "socks.server").unwrap_err();
        assert_eq!(e, "socks.server: IP 字节长度非法（3）");
    }

    #[test]
    fn socks_client_requires_server() {
        assert_eq!(
            from_socks_client(&Map::new()).unwrap_err(),
            "socks 出站缺少 server"
        );
        let v = from_socks_client(
            &json!({"server": {"address": "1.2.3.4", "port": 1080}})
                .as_object()
                .unwrap()
                .clone(),
        )
        .unwrap();
        assert_eq!(v, json!({"address": "1.2.3.4", "port": 1080}));
    }

    #[test]
    fn http_client_requires_server_and_maps_headers() {
        assert_eq!(
            from_http_client(&Map::new()).unwrap_err(),
            "http 出站缺少 server"
        );

        let v = from_http_client(
            &json!({
                "server": {"address": "p.example.com", "port": 8080},
                "header": [
                    {"key": "X-A", "value": "1"},
                    {"key": "", "value": "dropped"}
                ]
            })
            .as_object()
            .unwrap()
            .clone(),
        )
        .unwrap();
        assert_eq!(
            v,
            json!({
                "address": "p.example.com",
                "port": 8080,
                "headers": {"X-A": "1"}
            })
        );

        let no_header =
            from_http_client(&json!({"server": {"port": 1}}).as_object().unwrap().clone()).unwrap();
        assert_eq!(no_header, json!({"port": 1}));
    }

    #[test]
    fn vmess_user_maps_security_and_experiments() {
        let v = from_vmess_user(&json!({
            "level": 2,
            "account": {
                "id": "uuid-1",
                "securitySettings": {"type": "AES128_GCM"},
                "testsEnabled": "http"
            }
        }))
        .unwrap();
        assert_eq!(
            v,
            json!({"level": 2, "id": "uuid-1", "security": "aes-128-gcm", "experiments": "http"})
        );

        for (kind, expect) in [
            ("CHACHA20_POLY1305", "chacha20-poly1305"),
            ("AUTO", "auto"),
            ("WEIRD", "auto"),
        ] {
            let v = from_vmess_user(&json!({
                "account": {"id": "u", "securitySettings": {"type": kind}}
            }))
            .unwrap();
            assert_eq!(v["security"], json!(expect), "kind={kind}");
        }

        let no_sec = from_vmess_user(&json!({"account": {"id": "u"}})).unwrap();
        assert!(
            no_sec.get("security").is_none(),
            "无 securitySettings 不写 security"
        );
        let no_exp = from_vmess_user(&json!({"account": {"id": "u", "testsEnabled": ""}})).unwrap();
        assert!(no_exp.get("experiments").is_none());
    }

    #[test]
    fn vmess_user_requires_id() {
        assert_eq!(
            from_vmess_user(&json!({"level": 1})).unwrap_err(),
            "vmess 用户缺少 id"
        );
        assert_eq!(
            from_vmess_user(&json!({"account": {"id": 5}})).unwrap_err(),
            "vmess 用户缺少 id"
        );
    }
}

// ================================================================ pb→JSON freedom 子结构 / loopback / blackhole / ss2022（BF-3）

#[cfg(test)]
mod pb2conf_freedom_parts_gap_tests {
    use super::*;

    #[test]
    fn final_rule_action_and_log_level() {
        let block = from_freedom_final_rule(&json!({"action": "Block"})).unwrap();
        assert_eq!(block["action"], json!("block"));
        let allow = from_freedom_final_rule(&json!({"action": "Allow"})).unwrap();
        assert_eq!(allow["action"], json!("allow"));
        let missing = from_freedom_final_rule(&json!({})).unwrap();
        assert_eq!(missing["action"], json!("allow"));

        for (pb, expect) in [
            ("Unknown", "none"),
            ("Debug", "debug"),
            ("Warning", "warning"),
            ("Error", "error"),
        ] {
            let v = from_freedom_final_rule(&json!({"action": "Block", "logLevel": pb})).unwrap();
            assert_eq!(v["logLevel"], json!(expect), "pb={pb}");
        }
        // Info 是缺省，不写出。
        let info =
            from_freedom_final_rule(&json!({"action": "Block", "logLevel": "Info"})).unwrap();
        assert!(info.get("logLevel").is_none());
    }

    #[test]
    fn final_rule_networks_ports_ip_and_delay() {
        let v = from_freedom_final_rule(&json!({
            "action": "Block",
            "networks": ["TCP", "", "UNKNOWN", "udp"],
            "portList": "80,443",
            "ip": [{"Value": {"Custom": {"cidr": {"ip": [1, 2, 3, 0], "prefix": 24}}}}],
            "delay": {"min": 10, "max": 40}
        }))
        .unwrap();
        assert_eq!(v["action"], json!("block"));
        assert_eq!(v["network"], json!(["tcp", "udp"]));
        assert_eq!(v["port"], json!("80,443"));
        assert_eq!(v["ip"], json!(["1.2.3.0/24"]));
        assert_eq!(v["delay"], json!("10-40"));

        let same = from_freedom_final_rule(&json!({"delay": {"min": 5, "max": 5}})).unwrap();
        assert_eq!(same["delay"], json!(5));

        // 空 `{}` 回写成 `0`，保证再编码时这个 message 不会丢。
        let all_zero = from_freedom_final_rule(&json!({"delay": {"min": 0, "max": 0}})).unwrap();
        assert_eq!(all_zero["delay"], json!(0));
        assert!(all_zero.get("network").is_none());
        assert!(all_zero.get("ip").is_none());
    }

    #[test]
    fn fragment_packets_and_ranges() {
        let tls = from_freedom_fragment(&json!({})).unwrap();
        assert_eq!(tls["packets"], json!(""), "from=0,to=0 落空串");
        assert_eq!(tls["length"], json!(0));
        assert_eq!(tls["interval"], json!(0));
        assert!(tls.get("maxSplit").is_none());

        let hello = from_freedom_fragment(&json!({"packetsTo": 1})).unwrap();
        assert_eq!(hello["packets"], json!("tlshello"));

        let custom = from_freedom_fragment(&json!({
            "packetsFrom": 2,
            "packetsTo": 5,
            "lengthMin": 100,
            "lengthMax": 200,
            "intervalMin": 7,
            "intervalMax": 7,
            "maxSplitMin": 10,
            "maxSplitMax": 20
        }))
        .unwrap();
        assert_eq!(custom["packets"], json!("2-5"));
        assert_eq!(custom["length"], json!("100-200"));
        assert_eq!(custom["interval"], json!(7));
        assert_eq!(custom["maxSplit"], json!("10-20"));
    }

    #[test]
    fn noise_rand_str_and_hex() {
        let rand = from_freedom_noise(&json!({"lengthMin": 1, "lengthMax": 3})).unwrap();
        assert_eq!(rand["type"], json!("rand"));
        assert_eq!(rand["packet"], json!("1-3"));

        // 全可打印字节按 str 输出。
        let s = from_freedom_noise(&json!({"packet": [104, 105]})).unwrap();
        assert_eq!(s["type"], json!("str"));
        assert_eq!(s["packet"], json!("hi"));

        // 含不可打印字节按 hex 输出。
        let h = from_freedom_noise(&json!({"packet": [0, 255], "applyTo": "ip"})).unwrap();
        assert_eq!(h["type"], json!("hex"));
        assert_eq!(h["packet"], json!("00ff"));
        assert_eq!(h["applyTo"], json!("ip"));

        let empty = from_freedom_noise(&json!({"applyTo": ""})).unwrap();
        assert_eq!(empty["type"], json!("hex"));
        assert_eq!(empty["packet"], json!(""));
        assert!(empty.get("applyTo").is_none());

        let delay = from_freedom_noise(&json!({
            "packet": [104],
            "delayMin": 0,
            "delayMax": 2
        }))
        .unwrap();
        assert_eq!(delay["delay"], json!("0-2"));
    }

    #[test]
    fn loopback_tag_and_sniffing() {
        assert_eq!(from_loopback(&Map::new()).unwrap(), json!({}));
        let v = from_loopback(
            &json!({"inboundTag": "in-1", "sniffing": {"enabled": true}})
                .as_object()
                .unwrap()
                .clone(),
        )
        .unwrap();
        assert_eq!(v["inboundTag"], json!("in-1"));
        assert_eq!(v["sniffing"]["enabled"], json!(true));

        let empty = from_loopback(
            &json!({"inboundTag": "", "sniffing": null})
                .as_object()
                .unwrap()
                .clone(),
        )
        .unwrap();
        assert_eq!(empty, json!({}));
    }

    #[test]
    fn blackhole_response_kinds_and_data() {
        assert_eq!(from_blackhole(&Map::new()).unwrap(), json!({}));

        let def = from_blackhole(&json!({"response": {}}).as_object().unwrap().clone()).unwrap();
        assert_eq!(def["response"]["type"], json!("none"), "缺 type 落 none");

        let http = from_blackhole(
            &json!({"response": {"type": "http", "customResponseData": [104, 105]}})
                .as_object()
                .unwrap()
                .clone(),
        )
        .unwrap();
        assert_eq!(http["response"]["type"], json!("http"));
        assert_eq!(http["response"]["customResponseData"], json!("aGk="));

        let empty_data = from_blackhole(
            &json!({"response": {"type": "none", "customResponseData": []}})
                .as_object()
                .unwrap()
                .clone(),
        )
        .unwrap();
        assert!(empty_data["response"].get("customResponseData").is_none());
    }

    #[test]
    fn ss2022_client_requires_address_method_key() {
        let ok = from_ss2022_client(
            &json!({"address": "1.2.3.4", "port": 8388, "method": "2022-blake3-aes-128-gcm", "key": "k"})
                .as_object()
                .unwrap()
                .clone(),
        )
        .unwrap();
        assert_eq!(
            ok,
            json!({
                "address": "1.2.3.4",
                "port": 8388,
                "method": "2022-blake3-aes-128-gcm",
                "password": "k"
            })
        );

        assert_eq!(
            from_ss2022_client(&Map::new()).unwrap_err(),
            "SS-2022 出站缺少 address"
        );
        assert_eq!(
            from_ss2022_client(&json!({"address": "a"}).as_object().unwrap().clone()).unwrap_err(),
            "SS-2022 出站缺少 method"
        );
        assert_eq!(
            from_ss2022_client(
                &json!({"address": "a", "method": "m"})
                    .as_object()
                    .unwrap()
                    .clone()
            )
            .unwrap_err(),
            "SS-2022 出站缺少 key"
        );
    }
}

// ================================================================ pb→JSON vless/vmess/trojan 出站（BF-4）

#[cfg(test)]
mod pb2conf_outbound_protocols_gap_tests {
    use super::*;

    fn map(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    #[test]
    fn vless_out_basic_and_defaults() {
        let v = from_vless_out(&map(json!({
            "vnext": {
                "address": "1.2.3.4",
                "port": 443,
                "user": {"level": 1, "account": {"id": "uuid-1"}}
            }
        })))
        .unwrap();
        assert_eq!(
            v,
            json!({
                "address": "1.2.3.4",
                "port": 443,
                "level": 1,
                "id": "uuid-1",
                "encryption": "none"
            })
        );

        // 没有 user 时只剩地址。
        let no_user = from_vless_out(&map(json!({"vnext": {"address": "a.com"}}))).unwrap();
        assert_eq!(no_user, json!({"address": "a.com"}));
    }

    #[test]
    fn vless_out_requires_id() {
        // 26.12.22 的扁平结构里 `vnext` 为空只是空配置，不再报错。
        assert_eq!(
            from_vless_out(&Map::new()).unwrap(),
            json!({}),
            "空出站不报错"
        );
        assert_eq!(
            from_vless_out(&map(json!({"vnext": {"user": {"level": 1}}}))).unwrap_err(),
            "vless 用户缺少 id"
        );
    }

    #[test]
    fn vless_out_flow_and_test_fields() {
        let v = from_vless_out(&map(json!({
            "vnext": {
                "address": "a.com",
                "port": 443,
                "user": {
                    "account": {
                        "id": "u",
                        "flow": "xtls-rprx-vision",
                        "testpre": 8,
                        "testseed": [1, 2]
                    }
                }
            }
        })))
        .unwrap();
        assert_eq!(v["flow"], json!("xtls-rprx-vision"));
        assert_eq!(v["testpre"], json!(8));
        assert_eq!(v["testseed"], json!([1, 2]));

        // 空 flow 不写；testpre 0 与空 testseed 都不写。
        let none = from_vless_out(&map(json!({
            "vnext": {"user": {"account": {"id": "u", "flow": "", "testpre": 0, "testseed": []}}}
        })))
        .unwrap();
        let u2 = &none;
        assert!(u2.get("flow").is_none());
        assert!(u2.get("testpre").is_none());
        assert!(u2.get("testseed").is_none());
    }

    #[test]
    fn vless_out_mlkem_encryption_text() {
        let v = from_vless_out(&map(json!({
            "vnext": {"user": {"account": {"id": "u", "encryption": "TAIL"}}}
        })))
        .unwrap();
        assert_eq!(
            v["encryption"],
            json!("mlkem768x25519plus.native.1rtt.TAIL")
        );

        let full = from_vless_out(&map(json!({
            "vnext": {"user": {"account": {
                "id": "u",
                "encryption": "TAIL",
                "xorMode": 2,
                "seconds": 5,
                "padding": "p"
            }}}
        })))
        .unwrap();
        assert_eq!(
            full["encryption"],
            json!("mlkem768x25519plus.random.0rtt.p.TAIL")
        );

        let bad = from_vless_out(&map(json!({
            "vnext": {"user": {"account": {"id": "u", "encryption": "T", "xorMode": 9}}}
        })))
        .unwrap_err();
        assert_eq!(bad, "VLESS xorMode=9 暂不支持运行期转换");
    }

    #[test]
    fn vless_out_reverse_switches_to_flat_shape() {
        let v = from_vless_out(&map(json!({
            "vnext": {
                "address": "a.com",
                "port": 443,
                "user": {"account": {
                    "id": "u",
                    "reverse": {"tag": "rv", "sniffing": {"enabled": true}},
                    "testpre": 3,
                    "testseed": [7]
                }}
            }
        })))
        .unwrap();
        assert_eq!(v["address"], json!("a.com"));
        assert_eq!(v["port"], json!(443));
        assert_eq!(v["id"], json!("u"));
        assert_eq!(v["reverse"]["tag"], json!("rv"));
        assert_eq!(v["reverse"]["sniffing"]["enabled"], json!(true));
        assert_eq!(v["testpre"], json!(3));
        assert_eq!(v["testseed"], json!([7]));
        assert!(v.get("vnext").is_none(), "reverse 走扁平写法");
    }

    #[test]
    fn vmess_out_requires_receiver_and_maps_user() {
        assert_eq!(
            from_vmess_out(&Map::new()).unwrap_err(),
            "vmess 出站缺少 Receiver"
        );

        let v = from_vmess_out(&map(json!({
            "Receiver": {
                "address": "1.2.3.4",
                "port": 8443,
                "user": {"level": 1, "account": {"id": "uuid", "securitySettings": {"type": "AES128_GCM"}}}
            }
        })))
        .unwrap();
        assert_eq!(
            v,
            json!({
                "address": "1.2.3.4",
                "port": 8443,
                "level": 1,
                "id": "uuid",
                "security": "aes-128-gcm"
            })
        );

        let no_user = from_vmess_out(&map(json!({"Receiver": {"address": "a.com"}}))).unwrap();
        assert_eq!(no_user, json!({"address": "a.com"}));
    }

    #[test]
    fn trojan_out_requires_server_and_maps_user() {
        assert_eq!(
            from_trojan_out(&Map::new()).unwrap_err(),
            "trojan 出站缺少 server"
        );

        let v = from_trojan_out(&map(json!({
            "server": {
                "address": "t.example.com",
                "port": 443,
                "user": {"level": 2, "email": "a@b.c", "account": {"password": "pw"}}
            }
        })))
        .unwrap();
        assert_eq!(
            v,
            json!({
                "address": "t.example.com",
                "port": 443,
                "level": 2,
                "email": "a@b.c",
                "password": "pw"
            })
        );

        let minimal = from_trojan_out(&map(json!({"server": {"port": 1}}))).unwrap();
        assert_eq!(minimal, json!({"port": 1}));
    }

    #[test]
    fn fallback_text_fields_and_serve_omission() {
        let full = from_fallback(&json!({
            "name": "fb",
            "alpn": "h2",
            "path": "/p",
            "dest": "8080",
            "type": "unix",
            "xver": 1
        }))
        .unwrap();
        assert_eq!(
            full,
            json!({"name": "fb", "alpn": "h2", "path": "/p", "dest": "8080", "type": "unix", "xver": 1})
        );

        let serve = from_fallback(&json!({"dest": "serve-ws-none", "type": "serve"})).unwrap();
        assert_eq!(serve, json!({"dest": "serve-ws-none"}), "serve 不写 type");

        let empty = from_fallback(&json!({
            "name": "",
            "alpn": "",
            "path": "",
            "dest": "",
            "type": "",
            "xver": 0
        }))
        .unwrap();
        assert_eq!(empty, json!({}));
    }
}

// ================================================================ pb→JSON shadowsocks 全套（BF-5）

#[cfg(test)]
mod pb2conf_shadowsocks_gap_tests {
    use super::*;

    fn map(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    #[test]
    fn ss_cipher_name_maps_known_enums() {
        assert_eq!(ss_cipher_name("AES_128_GCM"), "aes-128-gcm");
        assert_eq!(ss_cipher_name("AES_256_GCM"), "aes-256-gcm");
        assert_eq!(ss_cipher_name("CHACHA20_POLY1305"), "chacha20-poly1305");
        assert_eq!(ss_cipher_name("XCHACHA20_POLY1305"), "xchacha20-poly1305");
        assert_eq!(ss_cipher_name("NONE"), "none");
        assert_eq!(ss_cipher_name("aes-128-gcm"), "aes-128-gcm");
    }

    #[test]
    fn ss_in_maps_clients_and_network() {
        let v = from_ss_in(&map(json!({
            "users": [
                {"level": 1, "account": {"password": "pw", "cipherType": "AES_256_GCM"}},
                {"account": {"password": "pw2", "cipherType": "CHACHA20_POLY1305"}}
            ],
            "network": ["TCP", "UDP"]
        })))
        .unwrap();
        assert_eq!(
            v["clients"],
            json!([
                {"level": 1, "password": "pw", "method": "aes-256-gcm"},
                {"password": "pw2", "method": "chacha20-poly1305"}
            ])
        );
        assert_eq!(v["network"], json!(["tcp", "udp"]));

        assert_eq!(from_ss_in(&Map::new()).unwrap(), json!({}));
    }

    #[test]
    fn ss_in_rejects_iv_check() {
        let e = from_ss_in(&map(json!({
            "users": [{"account": {"password": "pw", "ivCheck": true}}]
        })))
        .unwrap_err();
        assert_eq!(e, "shadowsocks 账号字段 ivCheck 暂不支持运行期转换");
    }

    #[test]
    fn ss_out_requires_server_and_maps_cipher() {
        assert_eq!(
            from_ss_out(&Map::new()).unwrap_err(),
            "shadowsocks 出站缺少 server"
        );

        let v = from_ss_out(&map(json!({
            "server": {
                "address": "1.2.3.4",
                "port": 8388,
                "user": {"level": 1, "email": "a@b.c", "account": {"password": "pw", "cipherType": "AES_128_GCM"}}
            }
        })))
        .unwrap();
        assert_eq!(
            v,
            json!({
                "address": "1.2.3.4",
                "port": 8388,
                "level": 1,
                "email": "a@b.c",
                "password": "pw",
                "method": "aes-128-gcm"
            })
        );

        let minimal = from_ss_out(&map(json!({"server": {"port": 1}}))).unwrap();
        assert_eq!(minimal, json!({"port": 1}));
    }

    #[test]
    fn ss2022_in_top_level_fields() {
        let v = from_ss2022_in(&map(json!({
            "method": "2022-blake3-aes-128-gcm",
            "key": "k",
            "email": "",
            "level": 0,
            "network": ["TCP"]
        })))
        .unwrap();
        assert_eq!(v["method"], json!("2022-blake3-aes-128-gcm"));
        assert_eq!(v["password"], json!("k"));
        assert!(v.get("email").is_none(), "空 email 不写");
        assert!(v.get("level").is_none(), "level 0 不写");
        assert_eq!(v["network"], json!(["tcp"]));

        assert_eq!(from_ss2022_in(&Map::new()).unwrap(), json!({}));
    }

    #[test]
    fn ss2022_multi_users_require_key() {
        let v = from_ss2022_multi(&map(json!({
            "method": "m",
            "key": "top",
            "users": [
                {"level": 1, "email": "a@b.c", "account": {"key": "k1"}},
                {"account": {"key": "k2"}}
            ]
        })))
        .unwrap();
        assert_eq!(v["method"], json!("m"));
        assert_eq!(v["password"], json!("top"));
        assert_eq!(
            v["users"],
            json!([
                {"level": 1, "password": "k1", "email": "a@b.c"},
                {"password": "k2"}
            ])
        );

        let e = from_ss2022_multi(&map(json!({"users": [{"account": {}}]}))).unwrap_err();
        assert_eq!(e, "SS-2022 用户缺少 key");
        // 空 users 不写。
        let none = from_ss2022_multi(&map(json!({"users": []}))).unwrap();
        assert!(none.get("users").is_none());
    }

    #[test]
    fn ss2022_relay_destinations() {
        let v = from_ss2022_relay(&map(json!({
            "method": "m",
            "key": "top",
            "destinations": [
                {"key": "k1", "address": "a.com", "port": 443, "email": "a@b.c", "level": 2},
                {"address": {"domain": "b.com"}, "port": 0, "email": "", "level": 0}
            ]
        })))
        .unwrap();
        assert_eq!(v["password"], json!("top"));
        assert_eq!(
            v["users"],
            json!([
                {"password": "k1", "address": "a.com", "port": 443, "email": "a@b.c", "level": 2},
                {"address": "b.com"}
            ])
        );

        let e = from_ss2022_relay(&map(json!({"destinations": [{"address": {"ip": [1, 2]}}]})))
            .unwrap_err();
        assert_eq!(e, "ss2022 中继地址: IP 字节长度非法（2）");

        let none = from_ss2022_relay(&map(json!({"destinations": []}))).unwrap();
        assert!(none.get("users").is_none());
    }
}

// ================================================================ pb→JSON TLS 配置（BG-1）

#[cfg(test)]
mod pb2conf_tls_gap_tests {
    use super::*;

    #[test]
    fn tls_empty_and_text_fields() {
        assert_eq!(from_tls(&json!({})).unwrap(), json!({}));

        let v = from_tls(&json!({
            "serverName": "sni.example.com",
            "nextProtocol": ["h2", "http/1.1"],
            "fingerprint": "chrome",
            "minVersion": "1.2",
            "maxVersion": "1.3",
            "cipherSuites": "TLS_AES_128_GCM_SHA256",
            "masterKeyLog": "/tmp/keys.log",
            "echConfigList": "AEX+",
            "curvePreferences": ["X25519"]
        }))
        .unwrap();
        assert_eq!(v["serverName"], json!("sni.example.com"));
        assert_eq!(v["alpn"], json!(["h2", "http/1.1"]));
        assert_eq!(v["fingerprint"], json!("chrome"));
        assert_eq!(v["minVersion"], json!("1.2"));
        assert_eq!(v["maxVersion"], json!("1.3"));
        assert_eq!(v["cipherSuites"], json!("TLS_AES_128_GCM_SHA256"));
        assert_eq!(v["masterKeyLog"], json!("/tmp/keys.log"));
        assert_eq!(v["echConfigList"], json!("AEX+"));
        assert_eq!(v["curvePreferences"], json!(["X25519"]));

        // 空串与空数组都不写出。
        let empty = from_tls(&json!({
            "serverName": "",
            "nextProtocol": [],
            "fingerprint": "",
            "minVersion": "",
            "curvePreferences": []
        }))
        .unwrap();
        assert_eq!(empty, json!({}));
    }

    #[test]
    fn tls_pins_and_verify_names_join_with_comma() {
        let v = from_tls(&json!({
            "pinnedPeerCertSha256": [[171, 205], [239, 1]],
            "verifyPeerCertByName": ["a.com", "b.com"]
        }))
        .unwrap();
        assert_eq!(v["pinnedPeerCertSha256"], json!("abcd,ef01"));
        assert_eq!(v["verifyPeerCertByName"], json!("a.com,b.com"));

        let empty = from_tls(&json!({
            "pinnedPeerCertSha256": [],
            "verifyPeerCertByName": []
        }))
        .unwrap();
        assert_eq!(empty, json!({}));
    }

    #[test]
    fn tls_bool_switches_and_json_key_alias() {
        let v = from_tls(&json!({
            "enableSessionResumption": true,
            "disableSystemRoot": true,
            "rejectUnknownSni": true,
            "useSystemCa": true
        }))
        .unwrap();
        assert_eq!(v["enableSessionResumption"], json!(true));
        assert_eq!(v["disableSystemRoot"], json!(true));
        assert_eq!(v["rejectUnknownSni"], json!(true));
        assert_eq!(
            v["useSystemCA"],
            json!(true),
            "proto 名 useSystemCa 映射成 useSystemCA"
        );

        let false_all = from_tls(&json!({
            "enableSessionResumption": false,
            "useSystemCa": false
        }))
        .unwrap();
        assert_eq!(false_all, json!({}));
    }

    #[test]
    fn tls_certificates_and_ech_material() {
        let v = from_tls(&json!({
            "certificate": [
                {"certificatePath": "/etc/c.pem", "keyPath": "/etc/k.pem"},
                {"certificate": [67, 69, 82, 84], "key": [75, 69, 89]}
            ],
            "echServerKeys": [1, 2, 3]
        }))
        .unwrap();
        assert_eq!(
            v["certificates"],
            json!([
                {"certificateFile": "/etc/c.pem", "keyFile": "/etc/k.pem"},
                {"certificate": ["CERT"], "key": ["KEY"]}
            ])
        );
        assert_eq!(v["echServerKeys"], json!("AQID"));

        let with_sockopt = from_tls(&json!({"echSocketSettings": {"mark": 255}})).unwrap();
        assert_eq!(with_sockopt["echSockopt"]["mark"], json!(255));

        let no_cert = from_tls(&json!({"certificate": []})).unwrap();
        assert_eq!(no_cert, json!({}));
    }

    #[test]
    fn tls_cert_prefers_path_over_inline_bytes() {
        let both = from_tls_cert(&json!({
            "certificatePath": "/p",
            "certificate": [65],
            "keyPath": "/k",
            "key": [66]
        }))
        .unwrap();
        assert_eq!(
            both,
            json!({"certificateFile": "/p", "keyFile": "/k"}),
            "路径优先，忽略内联字节"
        );

        // 空串路径也算「给了路径」，不会回落到内联字节（按现状固化）。
        let blank_path = from_tls_cert(&json!({
            "certificatePath": "",
            "certificate": [67],
            "keyPath": "",
            "key": [68]
        }))
        .unwrap();
        assert_eq!(blank_path, json!({}));

        // 完全没有路径键时才用字节。
        let only_bytes = from_tls_cert(&json!({"certificate": [67], "key": [68]})).unwrap();
        assert_eq!(only_bytes, json!({"certificate": ["C"], "key": ["D"]}));

        assert_eq!(from_tls_cert(&json!({})).unwrap(), json!({}));
    }

    #[test]
    fn tls_cert_usage_mapping_and_reject_unknown() {
        for (pb, expect) in [("AUTHORITY_VERIFY", "verify"), ("AUTHORITY_ISSUE", "issue")] {
            let v = from_tls_cert(&json!({"usage": pb})).unwrap();
            assert_eq!(v["usage"], json!(expect), "pb={pb}");
        }
        for pb in ["", "ENCIPHERMENT"] {
            let v = from_tls_cert(&json!({"usage": pb})).unwrap();
            assert!(v.get("usage").is_none(), "pb={pb}");
        }
        assert_eq!(
            from_tls_cert(&json!({"usage": "WEIRD"})).unwrap_err(),
            "证书 usage=WEIRD 暂不支持运行期转换"
        );
    }

    #[test]
    fn tls_cert_flags_and_ocsp() {
        let v = from_tls_cert(&json!({
            "OneTimeLoading": true,
            "ocspStapling": 3600,
            "buildChain": true
        }))
        .unwrap();
        assert_eq!(v["oneTimeLoading"], json!(true));
        assert_eq!(v["ocspStapling"], json!(3600));
        assert_eq!(v["buildChain"], json!(true));

        let zero = from_tls_cert(&json!({
            "OneTimeLoading": false,
            "ocspStapling": 0,
            "buildChain": false
        }))
        .unwrap();
        assert_eq!(zero, json!({}));
    }
}

// ================================================================ pb→JSON reality 配置（BG-2）

#[cfg(test)]
mod pb2conf_reality_gap_tests {
    use super::*;

    #[test]
    fn reality_empty_yields_empty_object() {
        assert_eq!(from_reality(&json!({})).unwrap(), json!({}));
    }

    #[test]
    fn reality_server_name_and_fingerprint_aliases() {
        let upper = from_reality(&json!({"serverName": "a.com", "Fingerprint": "chrome"})).unwrap();
        assert_eq!(upper["serverName"], json!("a.com"));
        assert_eq!(upper["fingerprint"], json!("chrome"));

        // 小写 fingerprint 也认。
        let lower = from_reality(&json!({"fingerprint": "firefox"})).unwrap();
        assert_eq!(lower["fingerprint"], json!("firefox"));

        let empty = from_reality(&json!({"serverName": "", "Fingerprint": ""})).unwrap();
        assert_eq!(empty, json!({}));
    }

    #[test]
    fn reality_key_material_is_base64url() {
        let v = from_reality(&json!({
            "publicKey": [1, 2, 3],
            "privateKey": [4, 5, 6],
            "mldsa65Verify": [7, 8],
            "mldsa65Seed": [9]
        }))
        .unwrap();
        assert_eq!(v["publicKey"], json!("AQID"));
        assert_eq!(v["privateKey"], json!("BAUG"));
        assert_eq!(v["mldsa65Verify"], json!("Bwg"));
        assert_eq!(v["mldsa65Seed"], json!("CQ"));

        let empty = from_reality(&json!({
            "publicKey": [],
            "privateKey": [],
            "mldsa65Verify": [],
            "mldsa65Seed": []
        }))
        .unwrap();
        assert_eq!(empty, json!({}), "空字节数组不写出");
    }

    #[test]
    fn reality_short_ids_strip_zero_padding() {
        let v = from_reality(&json!({
            "shortId": [171, 205, 0, 0],
            "shortIds": [[1, 2, 0], [0, 0], []]
        }))
        .unwrap();
        assert_eq!(v["shortId"], json!("abcd"));
        assert_eq!(v["shortIds"], json!(["0102", "", ""]));

        // shortId 全零则不写。
        let zero = from_reality(&json!({"shortId": [0, 0]})).unwrap();
        assert!(zero.get("shortId").is_none());
    }

    #[test]
    fn reality_client_versions_join_with_dots() {
        let v = from_reality(&json!({
            "minClientVer": [1, 8, 0],
            "maxClientVer": [2, 0]
        }))
        .unwrap();
        assert_eq!(v["minClientVer"], json!("1.8.0"));
        assert_eq!(v["maxClientVer"], json!("2.0"));

        let empty = from_reality(&json!({"minClientVer": []})).unwrap();
        assert!(empty.get("minClientVer").is_none());
    }

    #[test]
    fn reality_fallback_target_and_flags() {
        let v = from_reality(&json!({
            "dest": "/dev/shm/x.sock",
            "type": "unix",
            "xver": 2,
            "show": true,
            "spiderX": "/spx",
            "maxTimeDiff": 60000,
            "masterKeyLog": "/tmp/r.log",
            "serverNames": ["a.com", "b.com"]
        }))
        .unwrap();
        assert_eq!(v["target"], json!("/dev/shm/x.sock"), "dest 反向成 target");
        assert_eq!(v["type"], json!("unix"));
        assert_eq!(v["xver"], json!(2));
        assert_eq!(v["show"], json!(true));
        assert_eq!(v["spiderX"], json!("/spx"));
        assert_eq!(v["maxTimeDiff"], json!(60000));
        assert_eq!(v["masterKeyLog"], json!("/tmp/r.log"));
        assert_eq!(v["serverNames"], json!(["a.com", "b.com"]));

        let zeros = from_reality(&json!({
            "dest": "",
            "type": "",
            "xver": 0,
            "show": false,
            "spiderX": "",
            "maxTimeDiff": 0,
            "masterKeyLog": "",
            "serverNames": []
        }))
        .unwrap();
        assert_eq!(zeros, json!({}), "零值全部不写出");
    }

    #[test]
    fn reality_limit_fallback_nested_limits() {
        let v = from_reality(&json!({
            "limitFallbackUpload": {"afterBytes": 1024, "bytesPerSec": 512, "burstBytesPerSec": 0},
            "limitFallbackDownload": {"afterBytes": 0, "bytesPerSec": 0, "burstBytesPerSec": 2048}
        }))
        .unwrap();
        assert_eq!(
            v["limitFallbackUpload"],
            json!({"AfterBytes": 1024, "BytesPerSec": 512})
        );
        assert_eq!(
            v["limitFallbackDownload"],
            json!({"BurstBytesPerSec": 2048})
        );

        // 全零上限整体不写出；null 也不写。
        let zeros = from_reality(&json!({
            "limitFallbackUpload": {"afterBytes": 0, "bytesPerSec": 0, "burstBytesPerSec": 0},
            "limitFallbackDownload": null
        }))
        .unwrap();
        assert_eq!(zeros, json!({}));
    }
}

// ================================================================ pb→JSON tun / masque / wireguard peer（BG-3）

#[cfg(test)]
mod pb2conf_tun_masque_wg_gap_tests {
    use super::*;

    fn map(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    #[test]
    fn tun_empty_and_scalar_fields() {
        assert_eq!(from_tun(&Map::new()).unwrap(), json!({}));

        let v = from_tun(&map(json!({
            "name": "tun0",
            "desc": "主出口",
            "MTU": 1500,
            "userLevel": 1,
            "autoOutboundsInterface": "eth0",
            "autoSystemDnsToGateway": true
        })))
        .unwrap();
        assert_eq!(v["name"], json!("tun0"));
        assert_eq!(v["desc"], json!("主出口"));
        assert_eq!(v["mtu"], json!(1500), "proto 名 MTU 映射成 mtu");
        assert_eq!(v["userLevel"], json!(1));
        assert_eq!(v["autoOutboundsInterface"], json!("eth0"));
        assert_eq!(v["autoSystemDnsToGateway"], json!(true));

        let zeros = from_tun(&map(json!({
            "name": "",
            "desc": "",
            "MTU": 0,
            "userLevel": 0,
            "autoOutboundsInterface": "",
            "autoSystemDnsToGateway": false
        })))
        .unwrap();
        assert_eq!(zeros, json!({}), "零值全部不写出");
    }

    #[test]
    fn tun_list_fields_and_dns_alias() {
        let v = from_tun(&map(json!({
            "gateway": ["10.0.0.1"],
            "DNS": ["1.1.1.1", "8.8.8.8"],
            "autoSystemRoutingTable": ["10.0.0.0/8"],
            "autoSystemWfpBlockLeak": ["0.0.0.0/0"]
        })))
        .unwrap();
        assert_eq!(v["gateway"], json!(["10.0.0.1"]));
        assert_eq!(
            v["dns"],
            json!(["1.1.1.1", "8.8.8.8"]),
            "proto 名 DNS 映射成 dns"
        );
        assert_eq!(v["autoSystemRoutingTable"], json!(["10.0.0.0/8"]));
        assert_eq!(v["autoSystemWfpBlockLeak"], json!(["0.0.0.0/0"]));

        let empty = from_tun(&map(json!({
            "gateway": [],
            "DNS": [],
            "autoSystemRoutingTable": [],
            "autoSystemWfpBlockLeak": []
        })))
        .unwrap();
        assert_eq!(empty, json!({}));
    }

    #[test]
    fn masque_in_users_address_and_mtu() {
        let v = from_masque_in(&map(json!({
            "users": [
                {"email": "a@b.c", "level": 2, "account": {"password": "p1"}},
                {"account": {"password": "p2"}}
            ],
            "address": ["10.8.0.1/32"],
            "mtu": 1400
        })))
        .unwrap();
        assert_eq!(
            v["users"],
            json!([
                {"email": "a@b.c", "pass": "p1", "level": 2},
                {"pass": "p2"}
            ])
        );
        assert_eq!(v["address"], json!(["10.8.0.1/32"]));
        assert_eq!(v["mtu"], json!(1400));

        assert_eq!(from_masque_in(&Map::new()).unwrap(), json!({}));
        let skipped = from_masque_in(&map(json!({
            "users": [],
            "address": [],
            "mtu": 0
        })))
        .unwrap();
        assert_eq!(skipped, json!({}));
    }

    #[test]
    fn masque_out_server_and_remote_dns() {
        let v = from_masque_out(&map(json!({
            "server": {"address": "1.1.1.1", "port": 443},
            "remoteDns": ["https://1.1.1.1/dns-query"]
        })))
        .unwrap();
        assert_eq!(v["address"], json!("1.1.1.1"));
        assert_eq!(v["port"], json!(443));
        assert_eq!(v["remoteDNS"], json!(["https://1.1.1.1/dns-query"]));

        assert_eq!(from_masque_out(&Map::new()).unwrap(), json!({}));

        let no_port = from_masque_out(&map(json!({
            "server": {"address": "a.com", "port": 0},
            "remoteDns": []
        })))
        .unwrap();
        assert_eq!(no_port, json!({"address": "a.com"}));
    }

    #[test]
    fn wireguard_peer_text_fields_and_keepalive() {
        let v = wireguard_peer_from_pb(&map(json!({
            "publicKey": "pub",
            "preSharedKey": "psk",
            "endpoint": "wg.example.com:51820",
            "keepAlive": "25",
            "allowedIps": ["0.0.0.0/0", "::/0"]
        })))
        .unwrap();
        assert_eq!(v["publicKey"], json!("pub"));
        assert_eq!(v["preSharedKey"], json!("psk"));
        assert_eq!(v["endpoint"], json!("wg.example.com:51820"));
        assert_eq!(v["keepAlive"], json!(25), "字符串形式转数字");
        assert_eq!(v["allowedIPs"], json!(["0.0.0.0/0", "::/0"]));
    }

    #[test]
    fn wireguard_peer_skips_zero_and_unparsable_keepalive() {
        for ka in ["0", "", "abc", "-5"] {
            let v = wireguard_peer_from_pb(&map(json!({"keepAlive": ka}))).unwrap();
            assert!(v.get("keepAlive").is_none(), "keepAlive={ka} => {v}");
        }
        let empty = wireguard_peer_from_pb(&Map::new()).unwrap();
        assert_eq!(empty, json!({}));
        // allowedIps 存在即写，即使是空数组。
        let empty_ips = wireguard_peer_from_pb(&map(json!({"allowedIps": []}))).unwrap();
        assert_eq!(empty_ips, json!({"allowedIPs": []}));
    }
}

// ================================================================ pb→JSON 传输扩展：hysteria/masque/xdrive（BG-4）

#[cfg(test)]
mod pb2conf_transport_ext_gap_tests {
    use super::*;

    fn map(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    #[test]
    fn hysteria_transport_defaults() {
        let v = from_hysteria_transport(&Map::new()).unwrap();
        assert_eq!(v["version"], json!(2), "始终写 version 2");
        assert_eq!(v["udpIdleTimeout"], json!(60), "缺省 60 秒");
        assert!(v.get("auth").is_none());
        assert!(v.get("masquerade").is_none());
    }

    #[test]
    fn hysteria_transport_auth_and_timeout() {
        let v =
            from_hysteria_transport(&map(json!({"auth": "pw", "udpIdleTimeout": 120}))).unwrap();
        assert_eq!(v["auth"], json!("pw"));
        assert_eq!(v["udpIdleTimeout"], json!(120));

        let empty_auth =
            from_hysteria_transport(&map(json!({"auth": "", "udpIdleTimeout": 0}))).unwrap();
        assert!(empty_auth.get("auth").is_none());
        assert_eq!(
            empty_auth["udpIdleTimeout"],
            json!(0),
            "0 照写，不做零值过滤"
        );
    }

    #[test]
    fn hysteria_transport_masquerade_variants() {
        let string = from_hysteria_transport(&map(json!({
            "masqType": "string",
            "masqString": "<html></html>",
            "masqStringHeaders": {"X-A": "1"},
            "masqStringStatusCode": 404
        })))
        .unwrap();
        assert_eq!(string["masquerade"]["type"], json!("string"));
        assert_eq!(string["masquerade"]["content"], json!("<html></html>"));
        assert_eq!(string["masquerade"]["headers"], json!({"X-A": "1"}));
        assert_eq!(string["masquerade"]["statusCode"], json!(404));

        let url = from_hysteria_transport(&map(json!({
            "masqType": "url",
            "masqUrl": "https://a.com",
            "masqUrlRewriteHost": true,
            "masqUrlXForwarded": true,
            "masqUrlInsecure": true
        })))
        .unwrap();
        assert_eq!(url["masquerade"]["url"], json!("https://a.com"));
        assert_eq!(url["masquerade"]["rewriteHost"], json!(true));
        assert_eq!(url["masquerade"]["xForwarded"], json!(true));
        assert_eq!(url["masquerade"]["insecure"], json!(true));

        let file = from_hysteria_transport(&map(json!({
            "masqType": "file",
            "masqFile": "/srv/www"
        })))
        .unwrap();
        assert_eq!(
            file["masquerade"]["dir"],
            json!("/srv/www"),
            "masqFile 映射成 dir"
        );
    }

    #[test]
    fn masque_transport_warp_keys_and_default_host_path() {
        let v = from_masque_transport(&map(json!({
            "privateKey": [],
            "warp": {
                "privateKey": [1, 2, 3],
                "publicKey": [4, 5],
                "address": ["172.16.0.2/32"]
            },
            "host": "cloudflareaccess.com",
            "path": "/"
        })))
        .unwrap();
        assert_eq!(v["warp"]["privateKey"], json!("AQID"));
        // 标准 base64 带填充，与 base64url 无填充不同。
        assert_eq!(v["warp"]["publicKey"], json!("BAU="));
        assert_eq!(v["warp"]["address"], json!(["172.16.0.2/32"]));
        assert!(v.get("host").is_none(), "启用 warp 时默认 host 省略");
        assert!(v.get("path").is_none(), "启用 warp 时默认 path 省略");
        assert!(v.get("privateKey").is_none(), "顶层 privateKey 不参与反向");
    }

    #[test]
    fn masque_transport_host_path_headers_and_xmux() {
        let v = from_masque_transport(&map(json!({
            "host": "cdn.example.com",
            "path": "/mq",
            "headers": {"X-A": "1"},
            "xmux": {"maxConcurrency": {"From": 8, "To": 16}, "maxConnections": 4}
        })))
        .unwrap();
        assert_eq!(v["host"], json!("cdn.example.com"));
        assert_eq!(v["path"], json!("/mq"));
        assert_eq!(v["headers"], json!({"X-A": "1"}));
        assert_eq!(v["xmux"]["maxConcurrency"], json!("8-16"));
        assert_eq!(v["xmux"]["maxConnections"], json!(4));

        assert_eq!(from_masque_transport(&Map::new()).unwrap(), json!({}));

        // warp 存在但 host/path 非默认值时照样写出。
        let custom = from_masque_transport(&map(json!({
            "warp": {"address": ["172.16.0.2/32"]},
            "host": "x.com",
            "path": "/p"
        })))
        .unwrap();
        assert_eq!(custom["host"], json!("x.com"));
        assert_eq!(custom["path"], json!("/p"));
    }

    #[test]
    fn masque_transport_empty_warp_is_dropped() {
        let v = from_masque_transport(&map(json!({
            "warp": {"privateKey": [], "publicKey": [], "address": []},
            "host": "cloudflareaccess.com"
        })))
        .unwrap();
        assert!(v.get("warp").is_none(), "空 warp 不写出");
        assert_eq!(
            v["host"],
            json!("cloudflareaccess.com"),
            "无 warp 时 host 保留"
        );
    }

    #[test]
    fn xdrive_transport_scalars_and_secrets() {
        let v = from_xdrive_transport(&map(json!({
            "remoteFolder": "/rx",
            "service": "google-drive",
            "secrets": ["s1", "s2"],
            "segmentBytes": 1_048_576,
            "flushIntervalMs": 0,
            "concurrency": 8
        })))
        .unwrap();
        assert_eq!(v["remoteFolder"], json!("/rx"));
        assert_eq!(v["service"], json!("google-drive"));
        assert_eq!(v["secrets"], json!(["s1", "s2"]));
        assert_eq!(v["segmentBytes"], json!(1_048_576));
        assert!(v.get("flushIntervalMs").is_none(), "0 不写出");
        assert_eq!(v["concurrency"], json!(8));

        assert_eq!(from_xdrive_transport(&Map::new()).unwrap(), json!({}));
    }

    #[test]
    fn xdrive_transport_template_and_s3() {
        let v = from_xdrive_transport(&map(json!({
            "template": "{\"a\":1}",
            "s3": {"endpoint": "https://s3.example.com", "region": "us-east-1", "bucket": "b", "pathStyle": false}
        })))
        .unwrap();
        assert_eq!(v["template"], json!({"a": 1}));
        assert_eq!(v["s3"]["endpoint"], json!("https://s3.example.com"));
        assert_eq!(v["s3"]["region"], json!("us-east-1"));
        assert_eq!(v["s3"]["bucket"], json!("b"));
        assert_eq!(v["s3"]["pathStyle"], json!(false), "pathStyle 总是写出");

        let bad = from_xdrive_transport(&map(json!({"template": "{oops"}))).unwrap_err();
        assert!(bad.starts_with("xdrive template 不是合法 JSON: "), "{bad}");

        // 空 s3 对象也会写出来，只有 pathStyle。
        let empty_s3 = from_xdrive_transport(&map(json!({"s3": {}}))).unwrap();
        assert_eq!(empty_s3["s3"], json!({"pathStyle": false}));
    }

    #[test]
    fn xdrive_transport_xmux_ranges() {
        let v = from_xdrive_transport(&map(json!({
            "xmux": {"maxConcurrency": {"From": 32, "To": 64}, "hKeepAlivePeriod": 0}
        })))
        .unwrap();
        assert_eq!(v["xmux"]["maxConcurrency"], json!("32-64"));
        assert_eq!(v["xmux"]["hKeepAlivePeriod"], json!(0));

        let none = from_xdrive_transport(&map(json!({"xmux": {}}))).unwrap();
        assert!(none.get("xmux").is_none());
    }
}

// ================================================================ pb→JSON wireguard 出入站（BH-1）

#[cfg(test)]
mod pb2conf_wireguard_gap_tests {
    use super::*;

    fn map(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    #[test]
    fn wireguard_client_minimal_marks_is_client() {
        let v = from_wireguard(&Map::new(), true).unwrap();
        assert_eq!(v, json!({"IsClient": true}), "客户端形态恒写 IsClient");

        let server = from_wireguard(&Map::new(), false).unwrap();
        assert_eq!(server, json!({}), "服务端不写 IsClient");
    }

    #[test]
    fn wireguard_client_keys_endpoint_and_peers() {
        let v = from_wireguard(
            &map(json!({
                "secretKey": "c2VjcmV0",
                "endpoint": ["engage.cloudflareclient.com:2408"],
                "peers": [{
                    "publicKey": "pub",
                    "endpoint": "1.1.1.1:51820",
                    "keepAlive": "25",
                    "allowedIps": ["0.0.0.0/0"]
                }],
                "mtu": 1420,
                "reserved": [0, 0, 0],
                "noKernelTun": true,
                "DNS": ["1.1.1.1"]
            })),
            true,
        )
        .unwrap();
        assert_eq!(v["secretKey"], json!("c2VjcmV0"));
        assert_eq!(v["address"], json!(["engage.cloudflareclient.com:2408"]));
        assert_eq!(
            v["peers"],
            json!([{
                "publicKey": "pub",
                "endpoint": "1.1.1.1:51820",
                "keepAlive": 25,
                "allowedIPs": ["0.0.0.0/0"]
            }])
        );
        assert_eq!(v["mtu"], json!(1420));
        assert_eq!(v["reserved"], json!([0, 0, 0]));
        assert_eq!(v["noKernelTun"], json!(true));
        assert_eq!(
            v["remoteDNS"],
            json!(["1.1.1.1"]),
            "proto 名 DNS 映射成 remoteDNS"
        );
        assert_eq!(v["IsClient"], json!(true));
    }

    #[test]
    fn wireguard_client_skips_empty_lists_and_zeros() {
        let v = from_wireguard(
            &map(json!({
                "secretKey": "",
                "endpoint": [],
                "peers": [],
                "mtu": 0,
                "reserved": [],
                "noKernelTun": false,
                "DNS": []
            })),
            true,
        )
        .unwrap();
        assert_eq!(v, json!({"IsClient": true}), "空值与零值都不写出");
    }

    #[test]
    fn wireguard_server_users_become_peers_with_email_level() {
        let v = from_wireguard(
            &map(json!({
                "secretKey": "srv",
                "users": [
                    {
                        "email": "a@b.c",
                        "level": 2,
                        "account": {
                            "publicKey": "pk1",
                            "allowedIps": ["10.0.0.2/32"],
                            "keepAlive": "0"
                        }
                    },
                    {"account": {"publicKey": "pk2"}}
                ]
            })),
            false,
        )
        .unwrap();
        assert_eq!(
            v["peers"],
            json!([
                {"publicKey": "pk1", "allowedIPs": ["10.0.0.2/32"], "email": "a@b.c", "level": 2},
                {"publicKey": "pk2"}
            ])
        );
        assert!(v.get("IsClient").is_none());
    }

    #[test]
    fn wireguard_server_ignores_client_peers_field() {
        // 服务端读 users，不读 peers；客户端读 peers，不读 users。
        let server =
            from_wireguard(&map(json!({"peers": [{"publicKey": "ignored"}]})), false).unwrap();
        assert!(server.get("peers").is_none(), "{server}");

        let client = from_wireguard(
            &map(json!({"users": [{"account": {"publicKey": "ignored"}}]})),
            true,
        )
        .unwrap();
        assert_eq!(client, json!({"IsClient": true}));
    }

    #[test]
    fn wireguard_peer_requires_object() {
        let e = from_wireguard(&map(json!({"peers": ["not-an-object"]})), true).unwrap_err();
        assert_eq!(e, "wireguard peer 必须是对象");
        let e2 = from_wireguard(&map(json!({"users": ["x"]})), false).unwrap_err();
        assert_eq!(e2, "wireguard user 必须是对象");
    }
}

// ================================================================ pb→JSON 入站/出站编排（BH-2）

#[cfg(test)]
mod pb2conf_inbound_outbound_gap_tests {
    use super::*;

    #[test]
    fn inbound_full_shape() {
        let v = from_inbound(&json!({
            "tag": "in-1",
            "receiverSettings": {
                "listen": {"ip": [127, 0, 0, 1]},
                "portList": 1080,
                "sniffingSettings": {"enabled": true, "destinationOverride": ["http", "tls"]}
            },
            "proxySettings": {
                "_TypedMessage_": "xray.proxy.dokodemo.Config",
                "rewriteAddress": "example.com",
                "rewritePort": 80
            }
        }))
        .unwrap();
        assert_eq!(v["tag"], json!("in-1"));
        assert_eq!(v["listen"], json!("127.0.0.1"), "IP 字节反向成点分");
        assert_eq!(v["port"], json!(1080));
        assert_eq!(v["sniffing"]["enabled"], json!(true));
        assert_eq!(v["sniffing"]["destOverride"], json!(["http", "tls"]));
        assert_eq!(v["protocol"], json!("dokodemo-door"));
        assert_eq!(v["settings"]["address"], json!("example.com"));
        assert_eq!(v["settings"]["port"], json!(80));
    }

    #[test]
    fn inbound_multi_port_list_and_stream() {
        let v = from_inbound(&json!({
            "receiverSettings": {
                "portList": "1080-1090,2000",
                "streamSettings": {"protocolName": "websocket"}
            },
            "proxySettings": {"_TypedMessage_": "xray.proxy.dokodemo.Config"}
        }))
        .unwrap();
        assert_eq!(v["port"], json!("1080-1090,2000"));
        assert_eq!(v["streamSettings"]["network"], json!("ws"));
        assert_eq!(v["protocol"], json!("dokodemo-door"));
        assert_eq!(v["settings"], json!({}), "空 dokodemo 配置给空 settings");
    }

    #[test]
    fn inbound_requires_proxy_settings() {
        assert_eq!(
            from_inbound(&json!({"tag": "x"})).unwrap_err(),
            "缺少 proxySettings（无法确定入站协议）"
        );
        // tag 单独存在也只写 tag。
        let only_tag = from_inbound(&json!({"tag": "x", "receiverSettings": {}}));
        assert!(only_tag.is_err());
    }

    #[test]
    fn inbound_unknown_protocol_reports_supported_list() {
        let e = from_inbound(&json!({
            "proxySettings": {"_TypedMessage_": "xray.proxy.nope.ServerConfig"}
        }))
        .unwrap_err();
        assert!(
            e.starts_with("xray.proxy.nope.ServerConfig: 该入站协议的 pb 配置暂不支持"),
            "{e}"
        );
        assert!(
            e.contains("当前支持 socks / http / vless / vmess / trojan / shadowsocks"),
            "{e}"
        );
    }

    #[test]
    fn outbound_full_shape() {
        let v = from_outbound(&json!({
            "tag": "out-1",
            "senderSettings": {
                "streamSettings": {"protocolName": "splithttp", "address": "c.com", "port": 443},
                "multiplexSettings": {"enabled": true, "concurrency": 8, "xudpProxyUDP443": "reject"}
            },
            "proxySettings": {"_TypedMessage_": "xray.proxy.freedom.Config"}
        }))
        .unwrap();
        assert_eq!(v["tag"], json!("out-1"));
        assert_eq!(
            v["streamSettings"]["network"],
            json!("xhttp"),
            "splithttp 别名成 xhttp"
        );
        assert_eq!(v["mux"]["enabled"], json!(true));
        assert_eq!(v["mux"]["concurrency"], json!(8));
        assert_eq!(v["mux"]["xudpProxyUDP443"], json!("reject"));
        assert_eq!(v["protocol"], json!("freedom"));
        assert_eq!(v["settings"], json!({}));
    }

    #[test]
    fn outbound_requires_proxy_settings() {
        assert_eq!(
            from_outbound(&json!({"tag": "x"})).unwrap_err(),
            "缺少 proxySettings（无法确定出站协议）"
        );
    }

    #[test]
    fn outbound_unknown_protocol_message() {
        let e = from_outbound(&json!({
            "proxySettings": {"_TypedMessage_": "xray.proxy.nope.ClientConfig"}
        }))
        .unwrap_err();
        assert_eq!(
            e,
            "xray.proxy.nope.ClientConfig: 该出站协议的 pb 配置暂不支持运行期转换（当前支持 socks / http / vless / vmess / trojan / shadowsocks / freedom / blackhole / wireguard / masque / hysteria / dns）"
        );
    }

    #[test]
    fn sniffing_excluded_rules_and_flags() {
        let v = from_sniffing(&json!({
            "enabled": false,
            "metadataOnly": true,
            "routeOnly": true,
            "domainsExcluded": [{"Value": {"Custom": {"type": "Domain", "value": "a.com"}}}],
            "ipsExcluded": [{"Value": {"Geoip": {"code": "cn"}}}]
        }))
        .unwrap();
        assert_eq!(v["enabled"], json!(false), "enabled 恒写出");
        assert_eq!(v["metadataOnly"], json!(true));
        assert_eq!(v["routeOnly"], json!(true));
        assert_eq!(v["domainsExcluded"], json!(["domain:a.com"]));
        assert_eq!(v["ipsExcluded"], json!(["geoip:cn"]));

        let bare = from_sniffing(&json!({})).unwrap();
        assert_eq!(bare, json!({"enabled": false}));
    }

    #[test]
    fn mux_zero_and_text_fields() {
        let bare = from_mux(&json!({})).unwrap();
        assert_eq!(bare, json!({"enabled": false}));
        let zero = from_mux(&json!({
            "enabled": false,
            "concurrency": 0,
            "xudpConcurrency": 0,
            "xudpProxyUDP443": ""
        }))
        .unwrap();
        assert_eq!(zero, json!({"enabled": false}));
        let full = from_mux(&json!({
            "enabled": true,
            "concurrency": -1,
            "xudpConcurrency": 16,
            "xudpProxyUDP443": "skip"
        }))
        .unwrap();
        assert_eq!(
            full,
            json!({"enabled": true, "concurrency": -1, "xudpConcurrency": 16, "xudpProxyUDP443": "skip"})
        );
    }
}

// ================================================================ pb→JSON app 段分发与 api（BH-3）

#[cfg(test)]
mod pb2conf_app_dispatch_gap_tests {
    use super::*;

    #[test]
    fn commander_requires_tag_and_maps_services() {
        assert_eq!(from_commander(&Map::new()).unwrap_err(), "api 缺少 tag");
        assert_eq!(
            from_commander(&json!({"tag": ""}).as_object().unwrap().clone()).unwrap_err(),
            "api 缺少 tag"
        );

        let v = from_commander(
            &json!({
                "tag": "api",
                "listen": "127.0.0.1:8080",
                "service": [
                    {"_TypedMessage_": "xray.app.commander.ReflectionConfig"},
                    {"_TypedMessage_": "xray.app.proxyman.command.Config"},
                    {"_TypedMessage_": "xray.app.log.command.Config"},
                    {"_TypedMessage_": "xray.app.stats.command.Config"},
                    {"_TypedMessage_": "xray.core.app.observatory.command.Config"},
                    {"_TypedMessage_": "xray.app.router.command.Config"},
                    {"_TypedMessage_": "xray.app.unknown.Command"}
                ]
            })
            .as_object()
            .unwrap()
            .clone(),
        )
        .unwrap();
        assert_eq!(v["tag"], json!("api"));
        assert_eq!(v["listen"], json!("127.0.0.1:8080"));
        assert_eq!(
            v["services"],
            json!([
                "reflectionservice",
                "handlerservice",
                "loggerservice",
                "statsservice",
                "observatoryservice",
                "routingservice"
            ]),
            "未知 service 静默丢弃"
        );
    }

    #[test]
    fn commander_without_listen_or_services() {
        let v = from_commander(
            &json!({"tag": "a", "listen": "", "service": []})
                .as_object()
                .unwrap()
                .clone(),
        )
        .unwrap();
        assert_eq!(v, json!({"tag": "a"}));
    }

    #[test]
    fn apply_app_noop_for_dispatcher_and_proxyman() {
        for name in [
            "xray.app.dispatcher.Config",
            "xray.app.proxyman.InboundConfig",
            "xray.app.proxyman.OutboundConfig",
        ] {
            let mut out = Map::new();
            apply_app(&json!({"_TypedMessage_": name}), &mut out).unwrap();
            assert!(out.is_empty(), "name={name}");
        }
    }

    #[test]
    fn apply_app_maps_log_routing_stats_dns() {
        let mut out = Map::new();
        apply_app(
            &json!({"_TypedMessage_": "xray.app.log.Config", "errorLogLevel": "Debug"}),
            &mut out,
        )
        .unwrap();
        assert_eq!(out["log"]["loglevel"], json!("debug"));

        apply_app(
            &json!({"_TypedMessage_": "xray.app.router.Config"}),
            &mut out,
        )
        .unwrap();
        assert_eq!(out["routing"], json!({}));

        apply_app(
            &json!({"_TypedMessage_": "xray.app.stats.Config"}),
            &mut out,
        )
        .unwrap();
        assert_eq!(out["stats"], json!({}), "stats 恒写空对象，忽略 pb 内容");

        apply_app(&json!({"_TypedMessage_": "xray.app.dns.Config"}), &mut out).unwrap();
        assert_eq!(out["dns"], json!({}));
    }

    #[test]
    fn apply_app_maps_commander_metrics_and_observatories() {
        let mut out = Map::new();
        apply_app(
            &json!({"_TypedMessage_": "xray.app.commander.Config", "tag": "api"}),
            &mut out,
        )
        .unwrap();
        assert_eq!(out["api"], json!({"tag": "api"}));

        apply_app(
            &json!({"_TypedMessage_": "xray.app.metrics.Config", "tag": "Metrics", "listen": "127.0.0.1:1111"}),
            &mut out,
        )
        .unwrap();
        assert_eq!(
            out["metrics"],
            json!({"tag": "Metrics", "listen": "127.0.0.1:1111"})
        );

        apply_app(
            &json!({
                "_TypedMessage_": "xray.core.app.observatory.Config",
                "subjectSelector": ["o"]
            }),
            &mut out,
        )
        .unwrap();
        assert_eq!(out["observatory"]["subjectSelector"], json!(["o"]));

        apply_app(
            &json!({
                "_TypedMessage_": "xray.core.app.observatory.burst.Config",
                "pingConfig": {"destination": "https://cp.cloudflare.com"}
            }),
            &mut out,
        )
        .unwrap();
        assert_eq!(
            out["burstObservatory"]["pingConfig"]["destination"],
            json!("https://cp.cloudflare.com")
        );
    }

    #[test]
    fn apply_app_metrics_empty_and_unknown_app() {
        let mut out = Map::new();
        apply_app(
            &json!({"_TypedMessage_": "xray.app.metrics.Config"}),
            &mut out,
        )
        .unwrap();
        assert_eq!(out["metrics"], json!({}), "缺省 metrics 也写空对象");

        let mut out2 = Map::new();
        let e = apply_app(
            &json!({"_TypedMessage_": "xray.app.weird.Config"}),
            &mut out2,
        )
        .unwrap_err();
        assert_eq!(
            e,
            "xray.app.weird.Config: 该 app 的 pb 配置暂不支持运行期转换（当前支持 log / routing / stats）"
        );
        assert!(out2.is_empty(), "失败不写入任何键");
    }

    #[test]
    fn apply_app_requires_object() {
        let mut out = Map::new();
        let e = apply_app(&json!("not-an-object"), &mut out).unwrap_err();
        assert_eq!(e, "app 必须是对象");
    }
}

// ================================================================ pb→JSON socks/http 入站（BH-4）

#[cfg(test)]
mod pb2conf_socks_http_server_gap_tests {
    use super::*;

    fn map(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    #[test]
    fn socks_server_empty_and_auth_type() {
        assert_eq!(from_socks_server(&Map::new()).unwrap(), json!({}));

        let password = from_socks_server(&map(json!({"authType": "PASSWORD"}))).unwrap();
        assert_eq!(password, json!({"auth": "password"}));

        let no_auth = from_socks_server(&map(json!({"authType": "NO_AUTH"}))).unwrap();
        assert_eq!(no_auth, json!({}), "NO_AUTH 不写 auth");

        let other = from_socks_server(&map(json!({"authType": "WHATEVER"}))).unwrap();
        assert!(other.get("auth").is_none());
    }

    #[test]
    fn socks_server_accounts_object_form() {
        let v = from_socks_server(&map(json!({
            "accounts": {"alice": "p1", "bob": ""}
        })))
        .unwrap();
        let list = v["accounts"].as_array().unwrap();
        assert_eq!(list.len(), 2);
        let mut pairs: Vec<(String, String)> = list
            .iter()
            .map(|x| {
                (
                    x["user"].as_str().unwrap_or("").to_string(),
                    x["pass"].as_str().unwrap_or("").to_string(),
                )
            })
            .collect();
        pairs.sort();
        assert_eq!(
            pairs,
            vec![
                ("alice".to_string(), "p1".to_string()),
                ("bob".to_string(), "".to_string())
            ]
        );
    }

    #[test]
    fn socks_server_accounts_array_form() {
        let v = from_socks_server(&map(json!({
            "accounts": [{"key": "u1", "value": "p1"}, {"key": "u2"}]
        })))
        .unwrap();
        assert_eq!(
            v["accounts"],
            json!([{"user": "u1", "pass": "p1"}, {"user": "u2", "pass": ""}])
        );

        let empty = from_socks_server(&map(json!({"accounts": {"a": "b"}}))).unwrap();
        assert!(empty.get("accounts").is_some());
        let empty_obj = from_socks_server(&map(json!({"accounts": {}}))).unwrap();
        assert!(empty_obj.get("accounts").is_none(), "空 map 不写出");
    }

    #[test]
    fn socks_server_address_udp_and_level() {
        let v = from_socks_server(&map(json!({
            "address": {"ip": [127, 0, 0, 1]},
            "udpEnabled": true,
            "userLevel": 3
        })))
        .unwrap();
        assert_eq!(v["ip"], json!("127.0.0.1"), "address 反向成 ip");
        assert_eq!(v["udp"], json!(true), "udpEnabled 反向成 udp");
        assert_eq!(v["userLevel"], json!(3));

        let zeros = from_socks_server(&map(json!({
            "udpEnabled": false,
            "userLevel": 0
        })))
        .unwrap();
        assert_eq!(zeros, json!({}));
    }

    #[test]
    fn http_server_accounts_and_flags() {
        assert_eq!(from_http_server(&Map::new()).unwrap(), json!({}));

        let v = from_http_server(&map(json!({
            "accounts": {"u": "p"},
            "allowTransparent": true,
            "userLevel": 1
        })))
        .unwrap();
        assert_eq!(v["accounts"], json!([{"user": "u", "pass": "p"}]));
        assert_eq!(v["allowTransparent"], json!(true));
        assert_eq!(v["userLevel"], json!(1));

        let arr =
            from_http_server(&map(json!({"accounts": [{"key": "k", "value": "v"}]}))).unwrap();
        assert_eq!(arr["accounts"], json!([{"user": "k", "pass": "v"}]));

        let zeros = from_http_server(&map(json!({
            "allowTransparent": false,
            "userLevel": 0
        })))
        .unwrap();
        assert_eq!(zeros, json!({}));
    }
}

// ================================================================ pb→JSON DNS app 段（BH-5）

#[cfg(test)]
mod pb2conf_dns_app_gap_tests {
    use super::*;

    fn map(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    #[test]
    fn dns_app_empty_and_switches() {
        assert_eq!(from_dns_app(&Map::new()).unwrap(), json!({}));

        let v = from_dns_app(&map(json!({
            "disableCache": true,
            "serveStale": true,
            "disableFallback": true,
            "disableFallbackIfMatch": true,
            "enableParallelQuery": true,
            "serveExpiredTTL": 3600
        })))
        .unwrap();
        assert_eq!(v["disableCache"], json!(true));
        assert_eq!(v["serveStale"], json!(true));
        assert_eq!(v["disableFallback"], json!(true));
        assert_eq!(v["disableFallbackIfMatch"], json!(true));
        assert_eq!(v["enableParallelQuery"], json!(true));
        assert_eq!(v["serveExpiredTTL"], json!(3600));

        let zeros = from_dns_app(&map(json!({
            "disableCache": false,
            "serveExpiredTTL": 0
        })))
        .unwrap();
        assert_eq!(zeros, json!({}), "false 与 0 都不写出");
    }

    #[test]
    fn dns_app_query_strategy_tag_script_client_ip() {
        let v = from_dns_app(&map(json!({
            "queryStrategy": "USE_IP4",
            "tag": "dns-in",
            "script": "dns.lua",
            "clientIp": [9, 9, 9, 9]
        })))
        .unwrap();
        assert_eq!(v["queryStrategy"], json!("UseIPv4"));
        assert_eq!(v["tag"], json!("dns-in"));
        assert_eq!(v["script"], json!("dns.lua"));
        assert_eq!(v["clientIp"], json!("9.9.9.9"));

        // USE_IP 是缺省值，不写出；空串字段也不写。
        let none = from_dns_app(&map(json!({
            "queryStrategy": "USE_IP",
            "tag": "",
            "script": "",
            "clientIp": [1, 2, 3]
        })))
        .unwrap();
        assert_eq!(none, json!({}), "非法 IP 长度也不写 clientIp");
    }

    #[test]
    fn dns_app_static_hosts_domain_rules() {
        let v = from_dns_app(&map(json!({
            "staticHosts": [
                {"domain": {"Value": {"Custom": {"type": "Domain", "value": "a.com"}}}, "ip": [[1, 1, 1, 1]]},
                {"domain": {"Value": {"Custom": {"type": "Full", "value": "b.com"}}}, "ip": [[1, 0, 0, 1], [8, 8, 8, 8]]},
                {"domain": {"Value": {"Custom": {"value": "c"}}}, "proxiedDomain": "proxy.local"}
            ]
        })))
        .unwrap();
        let hosts = v["hosts"].as_object().unwrap();
        assert_eq!(hosts["domain:a.com"], json!("1.1.1.1"), "单个 IP 给字符串");
        assert_eq!(
            hosts["full:b.com"],
            json!(["1.0.0.1", "8.8.8.8"]),
            "多个 IP 给数组"
        );
        assert_eq!(hosts["c"], json!("proxy.local"));
    }

    #[test]
    fn dns_app_static_hosts_errors() {
        assert_eq!(
            from_dns_app(&map(json!({"staticHosts": [{"ip": [[1, 1, 1, 1]]}]}))).unwrap_err(),
            "dns.staticHosts 缺少 domain"
        );
        assert_eq!(
            from_dns_app(&map(json!({
                "staticHosts": [{"domain": {"Value": {"Custom": {"value": "d"}}}, "proxiedDomain": ""}]
            })))
            .unwrap_err(),
            "dns.staticHosts.proxiedDomain 为空"
        );
        assert_eq!(
            from_dns_app(&map(json!({
                "staticHosts": [{"domain": {"Value": {"Custom": {"value": "e"}}}}]
            })))
            .unwrap_err(),
            "dns.staticHosts 既没有 ip 也没有 proxiedDomain"
        );
        assert_eq!(
            from_dns_app(&map(json!({
                "staticHosts": [{"domain": {"Value": {"Custom": {"value": "f"}}}, "ip": [[1, 2, 3]]}]
            })))
            .unwrap_err(),
            "dns.staticHosts.ip 不是合法 IP"
        );
    }

    #[test]
    fn dns_app_nameservers_and_empty_lists() {
        let v = from_dns_app(&map(json!({
            "nameServer": [
                {"address": {"address": "1.1.1.1", "network": "UDP", "port": 5353}, "tag": "cf"}
            ]
        })))
        .unwrap();
        assert_eq!(v["servers"][0]["address"], json!("1.1.1.1"));
        assert_eq!(v["servers"][0]["port"], json!(5353));
        assert_eq!(v["servers"][0]["tag"], json!("cf"));

        let empty = from_dns_app(&map(json!({
            "staticHosts": [],
            "nameServer": []
        })))
        .unwrap();
        assert_eq!(empty, json!({}), "空数组不写出 hosts/servers");

        let bad = from_dns_app(&map(json!({
            "nameServer": [{"address": {"address": "1.1.1.1", "network": "TCP"}}]
        })))
        .unwrap_err();
        assert_eq!(bad, "dns.nameServer.address.network=TCP 暂不支持运行期转换");
    }
}

// ================================================================ pb→JSON vless/vmess 入站（BI-1）

#[cfg(test)]
mod pb2conf_vless_vmess_in_gap_tests {
    use super::*;

    fn map(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    #[test]
    fn vless_in_users_and_default_decryption() {
        let v = from_vless_in(&map(json!({
            "users": [
                {"level": 1, "account": {"id": "uuid-1", "flow": "xtls-rprx-vision"}},
                {"account": {"id": "uuid-2", "flow": ""}}
            ]
        })))
        .unwrap();
        assert_eq!(
            v["clients"],
            json!([
                {"level": 1, "id": "uuid-1", "flow": "xtls-rprx-vision"},
                {"id": "uuid-2"}
            ])
        );
        assert_eq!(v["decryption"], json!("none"), "缺省 decryption 是 none");

        // 空 users 不写 clients，decryption 仍写。
        let empty = from_vless_in(&Map::new()).unwrap();
        assert_eq!(empty, json!({"decryption": "none"}));
    }

    #[test]
    fn vless_in_requires_user_id() {
        assert_eq!(
            from_vless_in(&map(json!({"users": [{"level": 1}]}))).unwrap_err(),
            "vless 用户缺少 id"
        );
    }

    #[test]
    fn vless_in_mlkem_decryption_text() {
        let base = from_vless_in(&map(json!({"decryption": "TAIL"}))).unwrap();
        assert_eq!(
            base["decryption"],
            json!("mlkem768x25519plus.native.0s.TAIL"),
            "secondsFrom 缺省 0、secondsTo 缺省 0 时只给 from"
        );

        let range = from_vless_in(&map(json!({
            "decryption": "TAIL",
            "xorMode": 1,
            "secondsFrom": 1,
            "secondsTo": 3,
            "padding": "p"
        })))
        .unwrap();
        assert_eq!(
            range["decryption"],
            json!("mlkem768x25519plus.xorpub.1-3s.p.TAIL")
        );

        let bad = from_vless_in(&map(json!({"decryption": "T", "xorMode": 7}))).unwrap_err();
        assert_eq!(bad, "VLESS xorMode=7 暂不支持运行期转换");
    }

    #[test]
    fn vless_in_fallbacks() {
        let v = from_vless_in(&map(json!({
            "decryption": "none",
            "fallbacks": [
                {"name": "h2", "alpn": "h2", "path": "/p", "dest": "8080"},
                {"dest": "serve-ws-none", "type": "serve", "xver": 2}
            ]
        })))
        .unwrap();
        assert_eq!(
            v["fallbacks"],
            json!([
                {"name": "h2", "alpn": "h2", "path": "/p", "dest": "8080"},
                {"dest": "serve-ws-none", "xver": 2}
            ])
        );

        let none = from_vless_in(&map(json!({"fallbacks": []}))).unwrap();
        assert!(none.get("fallbacks").is_none());
    }

    #[test]
    fn vmess_in_default_level_and_users() {
        let v = from_vmess_in(&map(json!({
            "default": {"level": 2},
            "user": [
                {"level": 1, "account": {"id": "u1", "securitySettings": {"type": "CHACHA20_POLY1305"}}},
                {"account": {"id": "u2"}}
            ]
        })))
        .unwrap();
        assert_eq!(v["default"], json!({"level": 2}));
        assert_eq!(
            v["clients"],
            json!([
                {"level": 1, "id": "u1", "security": "chacha20-poly1305"},
                {"id": "u2"}
            ])
        );

        let zeros = from_vmess_in(&map(json!({"default": {"level": 0}, "user": []}))).unwrap();
        assert_eq!(zeros, json!({}), "level 0 与空 user 都不写出");

        assert_eq!(from_vmess_in(&Map::new()).unwrap(), json!({}));
    }

    #[test]
    fn vmess_in_default_without_level() {
        let v = from_vmess_in(&map(json!({"default": {}}))).unwrap();
        assert!(v.get("default").is_none(), "default 里没有 level 就不写");

        let e = from_vmess_in(&map(json!({"user": [{"account": {}}]}))).unwrap_err();
        assert_eq!(e, "vmess 用户缺少 id");
    }
}

// ================================================================ pb→JSON finalmask 基础类型（BI-2）

#[cfg(test)]
mod pb2conf_finalmask_basic_gap_tests {
    use super::*;

    #[test]
    fn mask_json_wraps_type_and_settings() {
        assert_eq!(mask_json("none", Map::new()), json!({"type": "none"}));
        let mut s = Map::new();
        s.insert("password".into(), json!("p"));
        assert_eq!(
            mask_json("salamander", s),
            json!({"type": "salamander", "settings": {"password": "p"}})
        );
    }

    #[test]
    fn i64_arr_reads_numbers_and_defaults_to_zero() {
        let v = json!({"lengthsMin": [1, 2, "x", null], "other": [3]});
        assert_eq!(i64_arr(&v, "lengthsMin"), vec![1, 2, 0, 0]);
        assert_eq!(i64_arr(&json!({"a": [1, 2]}), "a"), vec![1, 2]);
        assert_eq!(i64_arr(&json!({}), "a"), Vec::<i64>::new());
        assert_eq!(i64_arr(&json!({"a": "not-array"}), "a"), Vec::<i64>::new());
        // 非数字元素落 0。
        assert_eq!(i64_arr(&json!({"a": [1, "x", null]}), "a"), vec![1, 0, 0]);
    }

    #[test]
    fn mask_type_name_reads_marker() {
        assert_eq!(mask_type_name(&json!({"_TypedMessage_": "a.b.C"})), "a.b.C");
        assert_eq!(mask_type_name(&json!({})), "");
    }

    #[test]
    fn final_mask_filter_rules() {
        let v = from_final_mask_one(
            &json!({
                "_TypedMessage_": "xray.transport.internet.finalmask.filter.Config",
                "blockedSourceIps": [{"Value": {"Custom": {"cidr": {"ip": [1, 2, 3, 0], "prefix": 24}}}}],
                "allowedSourceIps": [{"Value": {"Geoip": {"code": "CN"}}}]
            }),
            true,
        )
        .unwrap();
        assert_eq!(v["type"], json!("filter"));
        assert_eq!(v["settings"]["blockedSourceIPs"], json!(["1.2.3.0/24"]));
        assert_eq!(v["settings"]["allowedSourceIPs"], json!(["geoip:cn"]));

        let bare = from_final_mask_one(
            &json!({"_TypedMessage_": "xray.transport.internet.finalmask.filter.Config"}),
            true,
        )
        .unwrap();
        assert_eq!(bare, json!({"type": "filter"}));
    }

    #[test]
    fn final_mask_fragment_ranges() {
        let tls = from_final_mask_one(
            &json!({
                "_TypedMessage_": "xray.transport.internet.finalmask.fragment.Config",
                "packetsTo": 1,
                "lengthsMin": [1, 5],
                "lengthsMax": [3, 5],
                "delaysMin": [0, 10],
                "delaysMax": [0, 20],
                "maxSplitMin": 4,
                "maxSplitMax": 8
            }),
            true,
        )
        .unwrap();
        assert_eq!(tls["type"], json!("fragment"));
        assert_eq!(tls["settings"]["packets"], json!("tlshello"));
        assert_eq!(tls["settings"]["lengths"], json!(["1-3", "5"]));
        assert_eq!(tls["settings"]["delays"], json!(["0", "10-20"]));
        assert_eq!(tls["settings"]["maxSplit"], json!("4-8"));

        let zero = from_final_mask_one(
            &json!({"_TypedMessage_": "xray.transport.internet.finalmask.fragment.Config"}),
            true,
        )
        .unwrap();
        assert_eq!(zero, json!({"type": "fragment"}), "全零时 settings 为空");

        let custom = from_final_mask_one(
            &json!({
                "_TypedMessage_": "xray.transport.internet.finalmask.fragment.Config",
                "packetsFrom": 2,
                "packetsTo": 6
            }),
            true,
        )
        .unwrap();
        assert_eq!(custom["settings"]["packets"], json!("2-6"));
    }

    #[test]
    fn final_mask_salamander_and_mkcp() {
        let sal = from_final_mask_one(
            &json!({
                "_TypedMessage_": "xray.transport.internet.finalmask.salamander.Config",
                "password": "pw"
            }),
            false,
        )
        .unwrap();
        assert_eq!(
            sal,
            json!({"type": "salamander", "settings": {"password": "pw"}})
        );

        let gecko = from_final_mask_one(
            &json!({
                "_TypedMessage_": "xray.transport.internet.finalmask.salamander.GeckoConfig",
                "password": "pw",
                "MinPacketSize": 1,
                "MaxPacketSize": 3
            }),
            false,
        )
        .unwrap();
        assert_eq!(
            gecko["settings"],
            json!({"password": "pw", "packetSize": "1-3"})
        );

        let orig = from_final_mask_one(
            &json!({"_TypedMessage_": "xray.transport.internet.finalmask.mkcp.original.Config"}),
            false,
        )
        .unwrap();
        assert_eq!(orig, json!({"type": "mkcp-legacy"}));

        let aes = from_final_mask_one(
            &json!({
                "_TypedMessage_": "xray.transport.internet.finalmask.mkcp.aes128gcm.Config",
                "password": "k"
            }),
            false,
        )
        .unwrap();
        assert_eq!(aes["settings"]["value"], json!("k"));

        for (id, header) in [
            (0, "dns"),
            (1, "dtls"),
            (2, "srtp"),
            (3, "utp"),
            (4, "wechat"),
            (5, "wireguard"),
        ] {
            let v = from_final_mask_one(
                &json!({
                    "_TypedMessage_": "xray.transport.internet.finalmask.mkcp.header.Config",
                    "ID": id,
                    "domain": "d.com"
                }),
                false,
            )
            .unwrap();
            assert_eq!(v["settings"]["header"], json!(header), "id={id}");
            assert_eq!(v["settings"]["value"], json!("d.com"));
        }

        let bad = from_final_mask_one(
            &json!({
                "_TypedMessage_": "xray.transport.internet.finalmask.mkcp.header.Config",
                "ID": 9
            }),
            false,
        )
        .unwrap_err();
        assert_eq!(bad, "mkcp header ID 9 不认识");
    }

    #[test]
    fn final_mask_sudoku_fields() {
        let v = from_final_mask_one(
            &json!({
                "_TypedMessage_": "xray.transport.internet.finalmask.sudoku.Config",
                "password": "pw",
                "ascii": "a",
                "customTable": "t",
                "customTables": ["t1", "t2"],
                "paddingMin": 2,
                "paddingMax": 0
            }),
            false,
        )
        .unwrap();
        assert_eq!(v["type"], json!("sudoku"));
        assert_eq!(v["settings"]["password"], json!("pw"));
        assert_eq!(v["settings"]["ascii"], json!("a"));
        assert_eq!(v["settings"]["customTable"], json!("t"));
        assert_eq!(v["settings"]["customTables"], json!(["t1", "t2"]));
        assert_eq!(v["settings"]["paddingMin"], json!(2));
        assert!(v["settings"].get("paddingMax").is_none(), "0 不写出");
    }
}

// ================================================================ pb→JSON finalmask 扩展类型（BI-3）

#[cfg(test)]
mod pb2conf_finalmask_ext_gap_tests {
    use super::*;

    fn map(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    #[test]
    fn final_mask_list_requires_array() {
        let list = from_final_mask_list(
            &json!([
                {"_TypedMessage_": "xray.transport.internet.finalmask.salamander.Config", "password": "p"},
                {"_TypedMessage_": "xray.transport.internet.finalmask.mkcp.original.Config"}
            ]),
            true,
        )
        .unwrap();
        assert_eq!(
            list,
            json!([
                {"type": "salamander", "settings": {"password": "p"}},
                {"type": "mkcp-legacy"}
            ])
        );
        assert_eq!(
            from_final_mask_list(&json!({}), true).unwrap_err(),
            "finalmask 的 mask 列表必须是数组"
        );
    }

    #[test]
    fn xmc_mask_paddings_and_protocol_version() {
        // proto 里是区间数字，JSON 侧要还原成 `"100"` / `"200-300"` + `direction` 文本，
        // 否则 `convert pb` 往返会丢掉这几段（CI 的 roundtrip_corpus 就是钉这个）。
        let v = from_xmc_mask(&map(json!({
            "password": "pa",
            "profiles": [{"uuid": [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]}],
            "paddings": [
                {"lengthMin": 100, "lengthMax": 100, "direction": 1},
                {"lengthMin": 200, "lengthMax": 300, "direction": 2, "delayMin": 10, "delayMax": 20}
            ],
            "noPadding": false,
            "protocolVersion": 777
        })))
        .unwrap();
        assert_eq!(
            v["settings"]["paddings"],
            json!([
                {"length": "100", "direction": "c2s"},
                {"length": "200-300", "direction": "s2c", "delay": "10-20"}
            ])
        );
        assert_eq!(v["settings"]["protocolVersion"], json!(777));
        assert!(v["settings"].get("noPadding").is_none(), "false 不写出");
        assert_eq!(xmc_range_string(5, 5), "5");
        assert_eq!(xmc_range_string(-3, 9), "-3-9");
        // 方向只认 1 / 2，其他值按官方解码报错而不是猜一个。
        let err = from_xmc_mask(&map(json!({
            "password": "pa",
            "profiles": [{"uuid": [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]}],
            "paddings": [{"lengthMin": 1, "lengthMax": 1, "direction": 3}]
        })))
        .unwrap_err();
        assert!(err.contains("invalid direction 3"), "{err}");
    }

    #[test]
    fn xmc_mask_uuid_and_profiles() {
        let v = from_xmc_mask(&map(json!({
            "password": "pw",
            "hostname": "h.example",
            "profiles": [
                {
                    "username": "u1",
                    "uuid": [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 255],
                    "texturesValue": "tv",
                    "texturesSignature": "ts"
                },
                {"uuid": [16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]}
            ]
        })))
        .unwrap();
        assert_eq!(v["type"], json!("xmc"));
        assert_eq!(v["settings"]["password"], json!("pw"));
        assert_eq!(v["settings"]["hostname"], json!("h.example"));
        assert_eq!(
            v["settings"]["profiles"],
            json!([
                {
                    "username": "u1",
                    "uuid": "00010203-0405-0607-0809-0a0b0c0d0eff",
                    "texturesValue": "tv",
                    "texturesSignature": "ts"
                },
                {"uuid": "10000000-0000-0000-0000-000000000000"}
            ])
        );

        assert_eq!(
            from_xmc_mask(&map(json!({"profiles": [{"uuid": [1, 2]}]}))).unwrap_err(),
            "xmc profile 的 uuid 长度不是 16"
        );
        assert_eq!(
            from_xmc_mask(&map(json!({"profiles": [{"uuid": "not-bytes"}]}))).unwrap_err(),
            "xmc profile 的 uuid 必须是数组"
        );
        assert_eq!(
            from_xmc_mask(&Map::new()).unwrap(),
            json!({"type": "xmc"}),
            "全空时只有 type"
        );
    }

    #[test]
    fn xdns_mask_domains_and_resolvers() {
        let v = from_xdns_mask(&map(json!({
            "domains": [
                {"name": "a.com", "lenLimit": 3, "types": [1, 28]},
                {"name": "b.com", "lenLimit": 3, "types": [1, 28]},
                {"name": "c.com", "labelLimit": 5, "edns0": 1}
            ],
            "resolvers": [
                {"type": "https", "addr": "https://dns.example/dns-query", "worker": 2},
                {"type": "udp", "addr": "8.8.8.8:53"}
            ],
            "extraPoll": 30
        })))
        .unwrap();
        assert_eq!(v["type"], json!("xdns"));
        assert_eq!(
            v["settings"]["domains"],
            json!([
                {"lenLimit": 3, "types": [1, 28], "names": ["a.com", "b.com"]},
                {"labelLimit": 5, "edns0": 1, "names": ["c.com"]}
            ])
        );
        assert_eq!(
            v["settings"]["resolvers"],
            json!([
                {"addrs": ["https://dns.example/dns-query"], "worker": 2},
                {"addrs": ["udp://8.8.8.8:53"]}
            ])
        );
        assert_eq!(v["settings"]["extraPoll"], json!(30));

        let empty = from_xdns_mask(&Map::new()).unwrap();
        assert_eq!(empty, json!({"type": "xdns"}));
    }

    #[test]
    fn realm_mask_url_and_options() {
        let v = from_realm_mask(&map(json!({
            "scheme": "http",
            "host": "2001:db8::1",
            "port": "8443",
            "token": "tk",
            "ID": "id1",
            "stunServers": ["stun:1.1.1.1:3478"],
            "IPMode": "dual",
            "portMapping": {"enabled": true, "timeout": 5, "lifetime": 0}
        })))
        .unwrap();
        assert_eq!(v["type"], json!("realm"));
        assert_eq!(
            v["settings"]["url"],
            json!("realm+http://tk@[2001:db8::1]:8443/id1")
        );
        assert_eq!(v["settings"]["stunServers"], json!(["stun:1.1.1.1:3478"]));
        assert_eq!(v["settings"]["ipMode"], json!("dual"));
        assert_eq!(
            v["settings"]["portMapping"],
            json!({"enabled": true, "timeout": 5})
        );

        let dflt = from_realm_mask(&map(json!({
            "host": "realm.example",
            "port": "443",
            "token": "t",
            "ID": "i"
        })))
        .unwrap();
        assert_eq!(
            dflt["settings"]["url"],
            json!("realm://t@realm.example:443/i"),
            "scheme 缺省 https 落 realm"
        );
        assert!(dflt["settings"].get("portMapping").is_none());
    }

    #[test]
    fn udphop_mask_modes() {
        let v = from_udphop_mask(&map(json!({
            "local": true,
            "remoteOnce": true,
            "intervalMin": 1,
            "intervalMax": 3,
            "remoteIPs": ["1.1.1.1", "8.8.8.8"]
        })))
        .unwrap();
        assert_eq!(v["type"], json!("udphop"));
        assert_eq!(v["settings"]["mode"], json!("intervalLocal,perConnRemote"));
        assert_eq!(v["settings"]["interval"], json!("1-3"));
        assert_eq!(v["settings"]["remoteIPs"], json!(["1.1.1.1", "8.8.8.8"]));

        let empty = from_udphop_mask(&Map::new()).unwrap();
        assert_eq!(
            empty,
            json!({"type": "udphop", "settings": {"interval": "0"}}),
            "没有模式就不写 mode，interval 恒写"
        );
    }

    #[test]
    fn quic_params_mapping() {
        let v = from_quic_params(&json!({
            "congestion": "brutal",
            "bbrProfile": "conservative",
            "brutalUp": 1,
            "brutalDown": 2,
            "disablePathMtuDiscovery": true,
            "disableGSO": true,
            "initStreamReceiveWindow": 1024,
            "maxConnReceiveWindow": 4096,
            "keepAlivePeriod": 0
        }))
        .unwrap();
        assert_eq!(v["congestion"], json!("brutal"));
        assert_eq!(v["bbrProfile"], json!("conservative"));
        assert_eq!(v["brutalUp"], json!("8 bps"));
        assert_eq!(v["brutalDown"], json!("16 bps"));
        assert_eq!(
            v["disablePathMTUDiscovery"],
            json!(true),
            "键名换成 JSON 侧拼法"
        );
        assert_eq!(v["disableGSO"], json!(true));
        assert_eq!(v["initStreamReceiveWindow"], json!(1024));
        assert_eq!(v["maxConnectionReceiveWindow"], json!(4096));
        assert!(v.get("keepAlivePeriod").is_none(), "0 不写出");

        let standard = from_quic_params(&json!({"bbrProfile": "standard"})).unwrap();
        assert_eq!(standard, json!({}), "bbrProfile standard 是缺省值，不写");
    }
}

// ================================================================ pb→JSON noise / 自定义头（BI-4）

#[cfg(test)]
mod pb2conf_noise_custom_header_gap_tests {
    use super::*;

    fn map(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    #[test]
    fn noise_mask_items_and_segments() {
        let v = from_noise_mask(&map(json!({
            "resetMin": 1,
            "resetMax": 3,
            "script": "s.js",
            "items": [
                {
                    "segments": [
                        {"kind": "BYTES", "bytes": [1, 255]},
                        {"kind": "RANDOM", "minSize": 1, "maxSize": 2},
                        {"kind": "TIMESTAMP"},
                        {"kind": "COUNTER"},
                        {"kind": "NONCE"}
                    ],
                    "delayMin": 0,
                    "delayMax": 0
                },
                {"randMin": 2, "randMax": 4, "packet": [9, 9], "delayMin": 1, "delayMax": 1}
            ]
        })))
        .unwrap();
        assert_eq!(v["type"], json!("noise"));
        let s = &v["settings"];
        assert_eq!(s["reset"], json!("1-3"));
        assert_eq!(s["script"], json!("s.js"));
        assert_eq!(
            s["noise"],
            json!([
                {"type": "exp", "packet": "<b 0x01ff><r 1-2><t><c><n>"},
                {"rand": "2-4", "randRange": "0", "packet": [9, 9], "delay": "1"}
            ])
        );

        let bad = from_noise_mask(&map(json!({
            "items": [{"segments": [{"kind": "WHAT"}]}]
        })))
        .unwrap_err();
        assert_eq!(bad, "noise segment kind WHAT 不认识");

        assert_eq!(
            from_noise_mask(&map(json!({"items": [1]}))).unwrap_err(),
            "noise item 必须是对象"
        );
        // `segments` 不是数组时按「没有 segments」处理，走随机字节分支。
        let no_seg = from_noise_mask(&map(json!({"items": [{"segments": 1}]}))).unwrap();
        assert_eq!(
            no_seg["settings"]["noise"],
            json!([{"randRange": "0"}]),
            "缺 randRangeMax 时按 0 与 255 比较，仍写出 0"
        );
    }

    #[test]
    fn custom_header_tcp_sequences() {
        let v = from_custom_header_tcp(&map(json!({
            "clients": [
                {"sequence": [{"delayMin": 1, "delayMax": 2, "rand": 3, "packet": [1], "save": "c", "var": "v"}]},
                {"sequence": []}
            ],
            "errors": [{"sequence": [{"randMin": 1, "randMax": 2}]}]
        })))
        .unwrap();
        assert_eq!(v["type"], json!("header-custom"));
        assert_eq!(
            v["settings"]["clients"],
            json!([
                [{"delay": "1-2", "rand": 3, "packet": [1], "capture": "c", "reuse": "v"}],
                []
            ])
        );
        assert_eq!(v["settings"]["errors"], json!([[{"randRange": "1-2"}]]));
        assert!(v["settings"].get("servers").is_none(), "缺键不写出");

        assert_eq!(
            from_custom_header_tcp(&map(
                json!({"clients": [{"sequence": [{"packet": "str"}]}]})
            ))
            .unwrap_err(),
            "custom item 的 packet 必须是数组"
        );
    }

    #[test]
    fn custom_header_udp_ignores_delay() {
        let v = from_custom_header_udp(
            &map(json!({
                "client": [{"delayMin": 5, "delayMax": 9, "rand": 1}],
                "server": [{}]
            })),
            true,
        )
        .unwrap();
        assert_eq!(v["type"], json!("header-custom"));
        assert_eq!(v["settings"]["mode"], json!("standalone"));
        assert_eq!(
            v["settings"]["client"],
            json!([{"rand": 1}]),
            "UDP 侧忽略 delay"
        );
        assert_eq!(v["settings"]["server"], json!([{}]));

        let relay = from_custom_header_udp(&map(json!({"client": []})), false).unwrap();
        assert_eq!(
            relay,
            json!({"type": "header-custom", "settings": {"client": []}})
        );
    }

    #[test]
    fn custom_item_with_transform_expr() {
        let v = from_custom_item(
            &json!({
                "expr": {
                    "op": "xor",
                    "args": [
                        {"Value": {"Bytes": [1, 2]}},
                        {"Value": {"U64": 7}},
                        {"Value": {"Var": "v"}},
                        {"Value": {"Metadata": "m"}},
                        {"Value": {"Expr": {"op": "not"}}}
                    ]
                }
            }),
            true,
        )
        .unwrap();
        assert_eq!(
            v["transform"],
            json!({
                "op": "xor",
                "args": [
                    {"bytes": [1, 2]},
                    {"u64": 7},
                    {"reuse": "v"},
                    {"metadata": "m"},
                    {"transform": {"op": "not"}}
                ]
            })
        );

        assert_eq!(
            from_custom_transform_arg(&json!({})).unwrap_err(),
            "transform arg 缺少 Value"
        );
        assert_eq!(
            from_custom_transform_arg(&json!({"Value": 1})).unwrap_err(),
            "transform arg 的 Value 必须是对象"
        );
        assert_eq!(
            from_custom_transform_arg(&json!({"Value": {}})).unwrap_err(),
            "transform arg 的取值类型不认识"
        );
        assert_eq!(
            from_custom_transform_arg(&json!({"Value": {"Bytes": "x"}})).unwrap_err(),
            "transform arg 的 Bytes 必须是数组"
        );
        assert_eq!(
            from_custom_transform(&json!({})).unwrap(),
            json!({}),
            "空 transform 给空对象"
        );
    }

    #[test]
    fn http_header_templates_and_explicit_headers() {
        // 非字典序头名视为内置模板，省略 headers。
        let template = from_http_header(&map(json!({
            "request": {
                "version": {"value": "1.1"},
                "method": {"value": "GET"},
                "uri": ["/a"],
                "header": [
                    {"name": "Host", "value": ["x.com"]},
                    {"name": "Accept", "value": ["*/*"]}
                ]
            }
        })))
        .unwrap();
        assert_eq!(template["type"], json!("http"));
        assert_eq!(template["request"]["version"], json!("1.1"));
        assert_eq!(template["request"]["method"], json!("GET"));
        assert_eq!(template["request"]["path"], json!(["/a"]));
        assert!(
            template["request"].get("headers").is_none(),
            "非字典序会被当作模板省略"
        );

        // 字典序头名按名归并。
        let explicit = from_http_header(&map(json!({
            "request": {
                "header": [
                    {"name": "Accept", "value": ["*/*", "text/html"]},
                    {"name": "Host", "value": ["x.com"]}
                ]
            },
            "response": {
                "status": {"code": "404", "reason": "Not Found"},
                "header": [{"name": "X", "value": ["1"]}]
            }
        })))
        .unwrap();
        assert_eq!(
            explicit["request"]["headers"],
            json!({"Accept": ["*/*", "text/html"], "Host": ["x.com"]})
        );
        assert_eq!(explicit["response"]["status"], json!("404"));
        assert_eq!(explicit["response"]["reason"], json!("Not Found"));
        assert_eq!(explicit["response"]["headers"], json!({"X": ["1"]}));

        let bare = from_http_header(&Map::new()).unwrap();
        assert_eq!(
            bare,
            json!({"type": "http"}),
            "无 request/response 只给 type"
        );
    }
}

// ================================================================ pb→JSON hysteria / trojan 入站（BI-5）

#[cfg(test)]
mod pb2conf_hysteria_trojan_in_gap_tests {
    use super::*;

    fn map(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    #[test]
    fn hysteria_in_users() {
        let v = from_hysteria_in(&map(json!({
            "users": [
                {"level": 2, "email": "a@b.c", "account": {"auth": "pw1"}},
                {"account": {}},
                {"account": null}
            ]
        })))
        .unwrap();
        assert_eq!(v["version"], json!(2), "JSON 侧靠 version:2 选 hysteria");
        assert_eq!(
            v["users"],
            json!([
                {"auth": "pw1", "email": "a@b.c", "level": 2},
                {},
                {}
            ]),
            "level 0、空 email、缺 auth 都不写出"
        );

        assert_eq!(
            from_hysteria_in(&Map::new()).unwrap(),
            json!({"version": 2}),
            "没用户也写 version"
        );
        assert_eq!(
            from_hysteria_in(&map(json!({"users": []}))).unwrap(),
            json!({"version": 2})
        );
    }

    #[test]
    fn hysteria_out_server_fields() {
        let v = from_hysteria_out(&map(json!({
            "server": {"address": "hy.example", "port": 8443}
        })))
        .unwrap();
        assert_eq!(
            v,
            json!({"version": 2, "address": "hy.example", "port": 8443})
        );

        let ipv4 = from_hysteria_out(&map(json!({
            "server": {"address": {"ip": [1, 2, 3, 4]}, "port": 0}
        })))
        .unwrap();
        assert_eq!(
            ipv4,
            json!({"version": 2, "address": "1.2.3.4"}),
            "port 0 不写出"
        );

        let ipv6 = from_hysteria_out(&map(json!({
            "server": {"address": {"ip": [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]}}
        })))
        .unwrap();
        assert_eq!(ipv6["address"], json!("::1"));

        let domain = from_hysteria_out(&map(json!({
            "server": {"address": {"domain": "d.example"}}
        })))
        .unwrap();
        assert_eq!(domain["address"], json!("d.example"));

        let bad = from_hysteria_out(&map(json!({
            "server": {"address": {"ip": [1, 2]}}
        })))
        .unwrap_err();
        assert_eq!(bad, "hysteria server.address: IP 字节长度非法（2）");

        assert_eq!(
            from_hysteria_out(&Map::new()).unwrap(),
            json!({"version": 2})
        );
        assert_eq!(
            from_hysteria_out(&map(json!({"server": {"address": ""}}))).unwrap(),
            json!({"version": 2}),
            "空地址不写出"
        );
    }

    #[test]
    fn trojan_in_users_and_fallbacks() {
        let v = from_trojan_in(&map(json!({
            "users": [
                {"level": 1, "account": {"password": "pw"}},
                {"account": {}}
            ],
            "fallbacks": [
                {"name": "tr", "alpn": "h2", "path": "/x", "dest": "8080", "xver": 1},
                {"dest": "serve-ws-none", "type": "serve"}
            ]
        })))
        .unwrap();
        assert_eq!(v["clients"], json!([{"level": 1, "password": "pw"}, {}]));
        assert_eq!(
            v["fallbacks"],
            json!([
                {"name": "tr", "alpn": "h2", "path": "/x", "dest": "8080", "xver": 1},
                {"dest": "serve-ws-none"}
            ])
        );

        assert_eq!(
            from_trojan_in(&Map::new()).unwrap(),
            json!({}),
            "空配置给空对象"
        );
        assert_eq!(
            from_trojan_in(&map(json!({"fallbacks": []}))).unwrap(),
            json!({})
        );
    }
}
