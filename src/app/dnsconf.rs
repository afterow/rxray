//! DNS 配置：服务器地址解析、hosts、按出站规则的解析器。

#![allow(unused_imports)]

use crate::*;

/// `dns.clientIp` / `servers[].clientIp` 的取值：官方只认字面 IP（配置里的
/// `::ffff:1.2.3.4` 会被 `Address.IP()` 归一成 4 字节，这里同理走 `to_canonical`）。
pub(crate) fn parse_client_ip(raw: &str) -> Option<std::net::IpAddr> {
    raw.trim()
        .parse::<std::net::IpAddr>()
        .ok()
        .map(|ip| match ip {
            std::net::IpAddr::V6(v6) => v6
                .to_ipv4_mapped()
                .map(std::net::IpAddr::V4)
                .unwrap_or(std::net::IpAddr::V6(v6)),
            v4 => v4,
        })
}

/// 启动前校验 `dns.servers[]`（官方在 `app/dns` 建 client 时才发现地址写错）。
pub(crate) fn dns_servers_startup_error(cfg: &Config) -> Option<String> {
    let d = cfg.dns.as_ref()?;
    let mut servers = Vec::new();
    for v in &d.servers {
        match dns_server_entry(v) {
            Ok(Some(server)) => servers.push(server),
            Ok(None) => {}
            Err(e) => return Some(e),
        }
    }
    let (mut gv4, mut gv6, system) = resolve_query_strategy(d.query_strategy.as_deref());
    if system {
        let (r4, r6) = probe_routes();
        gv4 &= r4;
        gv6 &= r6;
    }
    apply_server_strategy((gv4, gv6), &mut servers).err()
}

/// 批次 351：`dns.script` 的启动期准备（官方 `app/dns.New` → `xlua.Compile`）。
///
/// 官方顺序（`common/lua/program.go` `Compile` → `filesystem.ResolveLuaFile`）：
/// 1. `base64:` / `base64+gzip:` 前缀的内联脚本「暂时不可用」；
/// 2. 扩展名（大小写不敏感）必须是 `.lua`；
/// 3. 绝对路径直接用，读不到就是 `open <path>: no such file or directory`；
/// 4. 相对路径依次在 `XRAY_LOCATION_CONFDIR`、`XRAY_LOCATION_CONFIG`、当前目录、可执行文件目录里找，
///    都找不到就是 `file does not exist`。
///    官方随后还会 parse/compile（语法错、缺 `HandleDNSQuery` 都在这一步报）；rxray 没有 Lua 前端，
///    只做到「能解析出路径并读到内容」，脚本体不执行。
pub(crate) fn dns_script_prepare_error(cfg: &Config) -> Option<String> {
    let script = cfg.dns.as_ref()?.script.as_deref()?;
    if script.is_empty() {
        return None;
    }
    match lua_script_prepare(script) {
        Ok(()) => None,
        Err(e) => Some(format!(
            "main: failed to create server > app/dns: failed to prepare DNS script > {e}"
        )),
    }
}

pub(crate) fn lua_script_prepare(script: &str) -> Result<(), String> {
    let path = lua_script_path(script)?;
    std::fs::read(&path).map(|_| ()).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            format!("open {}: no such file or directory", path.display())
        } else {
            format!("open {}: {e}", path.display())
        }
    })
}

/// 读出脚本源码与 chunk 名（官方 `Compile` 里 `os.ReadFile(name)` + `name` 作为 chunk 名）。
pub(crate) fn lua_script_load(script: &str) -> Result<(String, String), String> {
    let path = lua_script_path(script)?;
    let bytes = std::fs::read(&path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            format!("open {}: no such file or directory", path.display())
        } else {
            format!("open {}: {e}", path.display())
        }
    })?;
    let src = String::from_utf8(bytes).map_err(|_| format!("{}: invalid UTF-8", path.display()))?;
    Ok((src, path.display().to_string()))
}

fn lua_script_path(script: &str) -> Result<std::path::PathBuf, String> {
    if script.starts_with("base64:") || script.starts_with("base64+gzip:") {
        return Err("common/lua: currently unavailable".to_string());
    }
    let path = std::path::Path::new(script);
    let ext_ok = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("lua"))
        .unwrap_or(false);
    if !ext_ok {
        return Err("Lua file extension must be .lua".to_string());
    }
    if path.is_absolute() {
        return Ok(path.to_path_buf());
    }
    let mut dirs: Vec<std::path::PathBuf> = Vec::new();
    for key in ["XRAY_LOCATION_CONFDIR", "XRAY_LOCATION_CONFIG"] {
        if let Some(v) = std::env::var_os(key) {
            if !v.is_empty() {
                dirs.push(std::path::PathBuf::from(v));
            }
        }
    }
    dirs.push(std::path::PathBuf::from("."));
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            dirs.push(parent.to_path_buf());
        }
    }
    for dir in dirs {
        let cand = dir.join(script);
        if cand.exists() {
            return Ok(cand);
        }
    }
    Err("file does not exist".to_string())
}

/// 启动前校验 hysteria 入站的 `masquerade`（官方在 `Listen` 里做，config 期不管）。
/// 返回 `(port, addr, inner)`，`inner` 已带官方包前缀。
pub(crate) fn masq_startup_failure(cfg: &Config) -> Option<(u16, String, String)> {
    for inb in &cfg.inbounds {
        let Some(ss) = inb.stream_settings.as_ref() else {
            continue;
        };
        let is_hysteria = inb.protocol == "hysteria"
            || (inb.protocol == "vless" && ss.network.as_deref() == Some("hysteria"));
        if !is_hysteria {
            continue;
        }
        let masq = ss
            .hysteria_settings
            .as_ref()
            .and_then(|h| h.masquerade.clone())
            .unwrap_or_default();
        if let Err(inner) = crate::hysteria_server::check_masquerade(&masq) {
            let host = inb.listen.clone().unwrap_or_else(|| "0.0.0.0".to_string());
            return Some((
                inb.port.unwrap_or(0),
                crate::sockopt::join_host_port(&host, inb.port.unwrap_or(0)),
                format!("transport/internet/hysteria: {inner}"),
            ));
        }
    }
    None
}

/// `servers[].domains`：官方 `geodata.ParseDomainRules(..., Domain_Substr)`（默认子串）。
/// `resolveQueryStrategy`：大小写与 `_`/`-` 变体都认，未知值退回 `UseIP`。
pub(crate) fn resolve_query_strategy(s: Option<&str>) -> (bool, bool, bool) {
    // 官方别名表把 `_`/`-` 当分隔符，这里直接去掉所有非字母数字再比对。
    let norm: String = s
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    match norm.as_str() {
        "useip4" | "useipv4" => (true, false, false),
        "useip6" | "useipv6" => (false, true, false),
        "usesys" | "usesystem" => (true, true, true),
        _ => (true, true, false),
    }
}

/// 官方 `utils.CheckRoutes`：UDP 连一下就够（不需要真发包）。
pub(crate) fn probe_routes() -> (bool, bool) {
    let v4 = std::net::UdpSocket::bind("0.0.0.0:0")
        .and_then(|s| s.connect("192.33.4.12:53"))
        .is_ok();
    let v6 = std::net::UdpSocket::bind("[::]:0")
        .and_then(|s| s.connect("[2001:500:2::c]:53"))
        .is_ok();
    (v4, v6)
}

/// 官方 `New()` 里的 `ResolveIpOptionOverride` + 「no QueryStrategy available」。
pub(crate) fn apply_server_strategy(
    global: (bool, bool),
    servers: &mut [dns::DnsServer],
) -> Result<(), String> {
    for server in servers.iter_mut() {
        let Some(qs) = server.strategy.as_deref() else {
            continue;
        };
        let (sv4, sv6, _) = resolve_query_strategy(Some(qs));
        let (gv4, gv6) = global;
        let v4 = gv4 && sv4;
        let v6 = gv6 && sv6;
        if !v4 && !v6 {
            return Err(format!(
                "main: failed to create server > app/dns: no QueryStrategy available for {}",
                server.endpoint
            ));
        }
        server.v4 = v4;
        server.v6 = v6;
    }
    Ok(())
}

/// `servers[].expectedIPs` / `unexpectedIPs` / `expectIPs`：`StringList`，字符串或数组。
pub(crate) fn dns_server_ip_list(v: Option<&serde_json::Value>) -> Option<Vec<String>> {
    match v? {
        serde_json::Value::String(s) => Some(vec![s.clone()]),
        serde_json::Value::Array(items) => Some(
            items
                .iter()
                .filter_map(|i| i.as_str().map(|s| s.to_string()))
                .collect(),
        ),
        _ => None,
    }
}

/// 摘掉 `*`（官方 `actPrior`/`actUnprior`）。
pub(crate) fn split_prior(list: Vec<String>) -> (Vec<String>, bool) {
    let mut prior = false;
    let rest = list
        .into_iter()
        .filter(|s| {
            if s == "*" {
                prior = true;
                false
            } else {
                true
            }
        })
        .collect();
    (rest, prior)
}

pub(crate) fn dns_server_domains(
    v: Option<&serde_json::Value>,
) -> Vec<crate::route::DomainPattern> {
    let Some(v) = v else { return Vec::new() };
    let items: Vec<&str> = match v {
        serde_json::Value::String(s) => vec![s.as_str()],
        serde_json::Value::Array(list) => list.iter().filter_map(|x| x.as_str()).collect(),
        _ => Vec::new(),
    };
    items
        .iter()
        .map(|s| crate::route::DomainPattern::parse_dns(s))
        .collect()
}

/// `dns.hosts`：官方 `HostsWrapper` 逐条变成 `Config_HostMapping`（key 默认精确匹配）。
pub(crate) fn parse_dns_hosts(v: Option<&serde_json::Value>, use_system: bool) -> dns::Hosts {
    let empty = serde_json::Map::new();
    let map = match v {
        Some(serde_json::Value::Object(map)) => map,
        Some(_) => &empty,
        None if use_system => &empty,
        None => return dns::Hosts::default(),
    };
    let mut rules = Vec::new();
    for (key, val) in map {
        let values: Vec<String> = match val {
            serde_json::Value::String(s) => vec![s.clone()],
            serde_json::Value::Array(list) => list
                .iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect(),
            _ => continue,
        };
        // 官方 `newHostMapping`：单值/多值，遇到域名就整体当「域名替换」。
        if let Some(domain) = values
            .iter()
            .find(|s| s.parse::<std::net::IpAddr>().is_err() && !s.starts_with('#'))
        {
            rules.push((key.clone(), dns::HostEntry::Domain(domain.clone())));
            continue;
        }
        if let Some(rc) = values.first().and_then(|s| s.strip_prefix('#')) {
            if let Ok(n) = rc.parse::<u16>() {
                rules.push((key.clone(), dns::HostEntry::Rcode(n)));
            }
            continue;
        }
        let ips: Vec<std::net::IpAddr> = values
            .iter()
            .filter_map(|s| s.parse::<std::net::IpAddr>().ok())
            .collect();
        rules.push((key.clone(), dns::HostEntry::Ips(ips)));
    }
    // 批次 340：`useSystemHosts` 把 `/etc/hosts` 追加在配置 hosts 之后（官方同一个
    // `StaticHosts`，先命中者生效）。
    if use_system {
        rules.extend(system_hosts_rules());
    }
    dns::Hosts::new(rules)
}

/// `useSystemHosts`：官方 `readSystemHosts` 的解析——按行、`#` 截断、跳过非 IP 首列，
/// 域名小写去尾点。
pub(crate) fn system_hosts_rules() -> Vec<(String, dns::HostEntry)> {
    let Ok(text) = std::fs::read_to_string("/etc/hosts") else {
        return Vec::new();
    };
    let mut acc: Vec<(String, Vec<std::net::IpAddr>)> = Vec::new();
    for line in text.lines() {
        let line = match line.find('#') {
            Some(i) => &line[..i],
            None => line,
        };
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 2 {
            continue;
        }
        let Ok(addr) = fields[0].parse::<std::net::IpAddr>() else {
            continue;
        };
        for name in &fields[1..] {
            let name = name.trim_end_matches('.').to_ascii_lowercase();
            if let Some(slot) = acc.iter_mut().find(|(n, _)| *n == name) {
                slot.1.push(addr);
            } else {
                acc.push((name, vec![addr]));
            }
        }
    }
    acc.into_iter()
        .map(|(n, ips)| (n, dns::HostEntry::Ips(ips)))
        .collect()
}

/// `dns.servers[]` 的单条解析：返回 `Err` 时是官方 `app/dns` 启动失败的原样文案。
pub(crate) fn dns_server_entry(v: &serde_json::Value) -> Result<Option<dns::DnsServer>, String> {
    match v {
        serde_json::Value::String(s) => dns_server_from_address(s, None),
        serde_json::Value::Object(o) => {
            // 官方 `Build()` 在 `Address == nil` 时不报错，随后 `app/dns` 里 nil 解引用
            // 直接 panic（rc=2）；rxray 保持「忽略这一条」。
            let Some(base) = o.get("address").and_then(|a| a.as_str()) else {
                return Ok(None);
            };
            let port = o
                .get("port")
                .and_then(|p| p.as_u64())
                .and_then(|p| u16::try_from(p).ok());
            let domains = dns_server_domains(o.get("domains"));
            let skip_fallback = o
                .get("skipFallback")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let strategy = o
                .get("queryStrategy")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            // `timeoutMs` 是 uint64，0 或缺省都按官方默认 4000ms。
            let timeout_ms = o.get("timeoutMs").and_then(|v| v.as_u64()).unwrap_or(0);
            let final_query = o
                .get("finalQuery")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            // `servers[].clientIp`：`*Address`，非法 IP 在 Build 期就被 jsonspan 拦下。
            let client_ip = o
                .get("clientIp")
                .and_then(|v| v.as_str())
                .and_then(parse_client_ip);
            // `servers[].disableCache`：`*bool`，缺省跟随顶层。
            let disable_cache = o.get("disableCache").and_then(|v| v.as_bool());
            let serve_stale = o.get("serveStale").and_then(|v| v.as_bool());
            let serve_expired_ttl = o
                .get("serveExpiredTTL")
                .and_then(|v| v.as_u64())
                .and_then(|v| u32::try_from(v).ok());
            // `servers[].tag`：`IsOwnLink` 用；缺省继承顶层 `dns.tag`。
            let tag = o.get("tag").and_then(|v| v.as_str()).map(|s| s.to_string());
            // `expectedIPs` 为空时官方退回 `expectIPs` 别名；`*` 单独摘出来当 actPrior。
            let expected_raw = dns_server_ip_list(o.get("expectedIPs"))
                .filter(|l| !l.is_empty())
                .or_else(|| dns_server_ip_list(o.get("expectIPs")))
                .unwrap_or_default();
            let (expected, act_prior) = split_prior(expected_raw);
            let unexpected_raw = dns_server_ip_list(o.get("unexpectedIPs")).unwrap_or_default();
            let (unexpected, act_unprior) = split_prior(unexpected_raw);
            dns_server_from_address(base, port.filter(|p| *p > 0)).map(|s| {
                s.map(|mut s| {
                    s.domains = domains;
                    s.skip_fallback = skip_fallback;
                    s.final_query = final_query;
                    s.expected = dns::IpMatcher::parse(&expected);
                    s.act_prior = act_prior;
                    s.unexpected = dns::IpMatcher::parse(&unexpected);
                    s.act_unprior = act_unprior;
                    s.strategy = strategy;
                    s.client_ip = client_ip;
                    s.disable_cache = disable_cache;
                    s.serve_stale = serve_stale;
                    s.serve_expired_ttl = serve_expired_ttl;
                    s.tag = tag.unwrap_or_default();
                    if timeout_ms > 0 {
                        s.timeout = std::time::Duration::from_millis(timeout_ms);
                    }
                    s
                })
            })
        }
        _ => Ok(None),
    }
}

/// 官方 `NewServer`：地址是 IP 就用；是域名先 `url.Parse`，解析失败整条 config 起不来。
pub(crate) fn dns_server_from_address(
    base: &str,
    port: Option<u16>,
) -> Result<Option<dns::DnsServer>, String> {
    if let Some(e) = dns_address_url_error(base) {
        return Err(format!(
            "main: failed to create server > app/dns: failed to create client > app/dns: failed to create nameserver > parse \"{}\": {e}", go_quote(base)
        ));
    }
    // 官方 `strings.EqualFold(u.String(), "fakedns")`：只认整串，据此接上 `fakeDns` 池。
    if base.eq_ignore_ascii_case("fakedns") && port.is_none() {
        let mut s = dns::DnsServer::new(std::net::SocketAddr::from(([0, 0, 0, 0], 0)));
        s.kind = dns::ServerKind::Fake;
        s.endpoint = "fakedns".to_string();
        return Ok(Some(s));
    }
    // 官方 `strings.EqualFold(u.String(), "localhost")`：交给系统解析器。
    if base.eq_ignore_ascii_case("localhost") && port.is_none() {
        let mut s = dns::DnsServer::new(std::net::SocketAddr::from(([0, 0, 0, 0], 0)));
        s.kind = dns::ServerKind::Local;
        s.endpoint = "localhost".to_string();
        return Ok(Some(s));
    }
    // DoH：`https://`（官方经 dispatcher）与 `https+local://`（直连）在 rxray 里都直连；
    // `h2c://` / `h2c+local://` 官方是明文 HTTP/2（prior knowledge），这里也是真 h2。
    if let Some((prefix, rest)) = ["https://", "https+local://", "h2c://", "h2c+local://"]
        .iter()
        .find_map(|p| base.strip_prefix(p).map(|rest| (*p, rest)))
    {
        if rest.is_empty() {
            return Ok(None);
        }
        let scheme = if prefix.starts_with("h2c") {
            "http"
        } else {
            "https"
        };
        let mut s = dns::DnsServer::new(std::net::SocketAddr::from(([0, 0, 0, 0], 0)));
        s.kind = dns::ServerKind::Doh;
        s.via_local = prefix.ends_with("+local://");
        s.url = Some(format!("{scheme}://{rest}"));
        s.endpoint = dns_endpoint_text(base, port);
        return Ok(Some(s));
    }
    // `quic+local://`：DNS over QUIC（RFC 9250）。官方默认端口 853，且以 url 里的端口为准
    // （`servers[].port` 不参与），`tls.Config{}` 走系统 CA、不跳过校验。
    if let Some(rest) = base.strip_prefix("quic+local://") {
        let Some((mut addr, host_name)) = parse_tcp_dns_target(rest, None) else {
            return Ok(None);
        };
        // `parse_tcp_dns_target` 的缺省是 53，DoQ 的缺省是 853。
        if addr.port() == 53 {
            addr.set_port(853);
        }
        let mut s = dns::DnsServer::new(addr);
        s.kind = dns::ServerKind::Doq;
        s.via_local = true; // 官方只有 quic+local 一种写法
        s.host = host_name;
        s.endpoint = dns_endpoint_text(base, port);
        return Ok(Some(s));
    }
    // `tcp://` 走代理、`tcp+local://` 直连；rxray 的 DNS 查询没有 dispatcher 引用，
    // 两者都直连（差异记在提交说明里）。
    if let Some(rest) = base
        .strip_prefix("tcp+local://")
        .or_else(|| base.strip_prefix("tcp://"))
    {
        let Some((addr, host_name)) = parse_tcp_dns_target(rest, port) else {
            return Ok(None);
        };
        let mut s = dns::DnsServer::new(addr);
        s.kind = dns::ServerKind::Tcp;
        s.via_local = base.starts_with("tcp+local://");
        s.host = host_name;
        s.endpoint = dns_endpoint_text(base, port);
        return Ok(Some(s));
    }
    // 走到这里的只剩 fakedns 与无法识别的写法：DoH(`https://`、`https+local://`)、
    // 明文 h2(`h2c://`、`h2c+local://`)、DoQ(`quic+local://`)、TCP(`tcp://`、`tcp+local://`)、
    // `localhost` 都已由上面的分支接管并实现（官方没有 `tls://` 这种 DoT 写法），
    // 这里返回 None 只是「不是普通 UDP 服务器」的兜底。
    if base.starts_with("localhost")
        || base.starts_with("fakedns")
        || base.starts_with("https://")
        || base.starts_with("https+local://")
        || base.starts_with("h2c://")
        || base.starts_with("h2c+local://")
        || base.starts_with("tcp://")
        || base.starts_with("tcp+local://")
    {
        return Ok(None);
    }
    let full = match port {
        Some(p) => format!("{base}:{p}"),
        None => base.to_string(),
    };
    Ok(parse_dns_server(&full).map(|mut s| {
        s.endpoint = dns_endpoint_text(base, port);
        s
    }))
}

/// 官方 `net.Endpoint` 在 proto text 里的样子：
/// `network:UDP  address:{ip:"\x01\x01\x01\x01"}  port:5353`。
pub(crate) fn dns_endpoint_text(base: &str, port: Option<u16>) -> String {
    let mut out = String::from("network:UDP  ");
    let ip = base
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<std::net::IpAddr>()
        .ok();
    match ip {
        Some(std::net::IpAddr::V4(a)) => {
            let bytes: Vec<u8> = a.octets().to_vec();
            out.push_str(&format!("address:{{ip:\"{}\"}}", proto_quote(&bytes)));
        }
        Some(std::net::IpAddr::V6(a)) => {
            let bytes: Vec<u8> = a.octets().to_vec();
            out.push_str(&format!("address:{{ip:\"{}\"}}", proto_quote(&bytes)));
        }
        None => out.push_str(&format!("address:{{domain:\"{}\"}}", base)),
    }
    if let Some(p) = port.filter(|p| *p > 0) {
        out.push_str(&format!("  port:{p}"));
    }
    out
}

/// proto text 里的字节串转义（同 Go `%q`：可打印 ASCII 原样，其余 `\xNN`）。
pub(crate) fn proto_quote(bytes: &[u8]) -> String {
    let mut out = String::new();
    for b in bytes {
        match *b {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            0x20..=0x7e => out.push(*b as char),
            b => out.push_str(&format!("\\x{:02x}", b)),
        }
    }
    out
}

/// Go 的 `%q` 风格转义（`url.Error` 里的 URL 就是这样打出来的）。
pub(crate) fn go_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\x{:02x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// 复刻 `url.Parse` 对「不是 IP 的地址字符串」可能给出的两种错。
pub(crate) fn dns_address_url_error(addr: &str) -> Option<&'static str> {
    if addr.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    if addr.starts_with('[') && addr.ends_with(']') {
        // 裸 `[::1]` 是 IP 字面量；带端口的 `[::1]:53` 官方当域名走 `url.Parse`。
        return None;
    }
    if addr.chars().any(|c| c.is_control()) {
        return Some("net/url: invalid control character in URL");
    }
    // 官方走 Go 的 `url.Parse`：`getScheme` 只要求首字符是字母、后续为字母/数字/`+`/`-`/`.`，
    // 遇第一个 `:` 就算拿到 scheme（`tag:nope`、`dns.example.com:53` 都算，因此不报错）；
    // 首字符就是 `:` 报 `missing protocol scheme`，其余情形（无 scheme 但串里有 `:`）
    // 才是 `first path segment in URL cannot contain colon`。
    let mut has_scheme = false;
    for (i, c) in addr.char_indices() {
        if c.is_ascii_alphabetic() {
            continue;
        }
        if c.is_ascii_digit() || matches!(c, '+' | '-' | '.') {
            if i == 0 {
                break; // 数字开头 → 没有 scheme
            }
            continue;
        }
        if c == ':' {
            if i == 0 {
                return Some("missing protocol scheme");
            }
            has_scheme = true;
            break;
        }
        break; // 其它字符 → 没有 scheme
    }
    if !has_scheme && addr.contains(':') {
        return Some("first path segment in URL cannot contain colon");
    }
    None
}

/// `tcp://` 后面的 `host[:port]`（支持 `[::1]:53`），缺端口按 53。主机名返回
/// `(占位地址, Some(主机名))`，运行期用系统解析补齐。
pub(crate) fn parse_tcp_dns_target(
    rest: &str,
    port: Option<u16>,
) -> Option<(std::net::SocketAddr, Option<String>)> {
    let rest = rest.trim_end_matches('/');
    let (host, host_port) = if let Some(stripped) = rest.strip_prefix('[') {
        let (inside, tail) = stripped.split_once(']')?;
        let p = tail.strip_prefix(':').and_then(|p| p.parse::<u16>().ok());
        (inside, p)
    } else if let Some((h, p)) = rest.rsplit_once(':') {
        match p.parse::<u16>() {
            Ok(p) => (h, Some(p)),
            Err(_) => (rest, None),
        }
    } else {
        (rest, None)
    };
    let p = port.or(host_port).unwrap_or(53);
    match host.parse::<std::net::IpAddr>() {
        Ok(ip) => Some((std::net::SocketAddr::new(ip, p), None)),
        Err(_) if !host.is_empty() => Some((
            std::net::SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), p),
            Some(host.to_string()),
        )),
        Err(_) => None,
    }
}

pub(crate) fn parse_dns_server(addr: &str) -> Option<dns::DnsServer> {
    if addr.starts_with("localhost")
        || addr.starts_with("fakedns")
        || addr.starts_with("https://")
        || addr.starts_with("tcp://")
    {
        return None;
    }
    let has_port = addr
        .rfind(':')
        .map(|i| addr[i + 1..].parse::<u16>().is_ok())
        .unwrap_or(false);
    let full = if has_port {
        addr.to_string()
    } else {
        format!("{addr}:53")
    };
    full.parse().ok().map(dns::DnsServer::new)
}

/// 配置期官方接受 `decryption` 为 `mlkem768x25519plus.` 串，但 rxray 没有这套数据面。
/// 加载期保持与官方一致（`-test` 仍报 OK），真正 `run` 时明确拒绝，避免静默握手失败。
/// 官方 `DNSOutboundConfig` 的 `rules`（新式）或 legacy `nonIPQuery`/`blockTypes`
/// 展开成的等价规则（批次 336）。
pub(crate) fn dns_rules_from_settings(
    st: &config::OutSettings,
) -> Result<Vec<dns_out::DnsRule>, String> {
    use dns_out::{DnsRule, RuleAction};
    let mut rules: Vec<DnsRule> = Vec::new();
    let rule = |action, qtypes: Vec<u16>, domains, rcode| DnsRule {
        action,
        qtypes,
        domains,
        rcode,
    };
    if let Some(serde_json::Value::Array(items)) = &st.rules {
        for it in items {
            let serde_json::Value::Object(obj) = it else {
                continue;
            };
            let action = match obj
                .get("action")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_ascii_lowercase()
                .as_str()
            {
                "direct" => RuleAction::Direct,
                "drop" => RuleAction::Drop,
                "return" => RuleAction::Return,
                "hijack" => RuleAction::Hijack,
                other => return Err(format!("dns outbound: unknown action: {other}")),
            };
            let qtypes = match obj.get("qType") {
                Some(v) => expand_dns_qtypes(v)?,
                None => Vec::new(),
            };
            let domains = match obj.get("domain") {
                Some(serde_json::Value::String(s)) => {
                    vec![crate::route::DomainPattern::parse_dns(s)]
                }
                Some(serde_json::Value::Array(list)) => list
                    .iter()
                    .filter_map(|v| v.as_str())
                    .map(crate::route::DomainPattern::parse_dns)
                    .collect(),
                _ => Vec::new(),
            };
            let rcode = obj.get("rCode").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
            rules.push(rule(action, qtypes, domains, rcode));
        }
        return Ok(rules);
    }
    // legacy：官方 `buildLegacyDNSPolicy`
    if st.non_ip_query.is_none() && st.block_types.is_none() {
        return Ok(rules);
    }
    let mode = st.non_ip_query.as_deref().unwrap_or("reject");
    if let Some(types) = st.block_types.as_ref().filter(|t| !t.is_empty()) {
        let qtypes: Vec<u16> = types
            .iter()
            .filter_map(|t| u16::try_from(*t).ok())
            .collect();
        let (action, rcode) = if mode == "reject" {
            (RuleAction::Return, 5)
        } else {
            (RuleAction::Drop, 0)
        };
        rules.push(rule(action, qtypes, Vec::new(), rcode));
    }
    rules.push(rule(RuleAction::Hijack, vec![1, 28], Vec::new(), 0));
    let (action, rcode) = match mode {
        "drop" => (RuleAction::Drop, 0),
        "skip" => (RuleAction::Direct, 0),
        _ => (RuleAction::Return, 5),
    };
    rules.push(rule(action, Vec::new(), Vec::new(), rcode));
    Ok(rules)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    // ---------- parse_client_ip ----------

    #[test]
    fn parse_client_ip_ipv4_and_trim() {
        assert_eq!(
            parse_client_ip("1.2.3.4"),
            Some(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)))
        );
        // 配置里的空白应被 trim。
        assert_eq!(
            parse_client_ip("  10.0.0.1  "),
            Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))
        );
    }

    #[test]
    fn parse_client_ip_plain_ipv6_kept() {
        let ip = parse_client_ip("2001:db8::1").expect("IPv6 应可解析");
        assert_eq!(ip, IpAddr::V6("2001:db8::1".parse().unwrap()));
    }

    #[test]
    fn parse_client_ip_ipv4_mapped_normalized() {
        // `::ffff:1.2.3.4` 按官方 Address.IP() 口径归一为 4 字节 IPv4。
        let ip = parse_client_ip("::ffff:1.2.3.4").expect("mapped 地址应可解析");
        assert_eq!(ip, IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)));
    }

    #[test]
    fn parse_client_ip_invalid() {
        assert_eq!(parse_client_ip("not-an-ip"), None);
        assert_eq!(parse_client_ip(""), None);
        assert_eq!(parse_client_ip("999.1.1.1"), None);
    }

    // ---------- parse_tcp_dns_target ----------

    #[test]
    fn tcp_target_ipv4_with_port() {
        let (sa, host) = parse_tcp_dns_target("1.2.3.4:5353", None).expect("应解析");
        assert_eq!(sa, "1.2.3.4:5353".parse::<SocketAddr>().unwrap());
        assert_eq!(host, None);
    }

    #[test]
    fn tcp_target_ipv4_default_port_53() {
        let (sa, host) = parse_tcp_dns_target("1.2.3.4", None).expect("应解析");
        assert_eq!(sa.ip(), Ipv4Addr::new(1, 2, 3, 4));
        assert_eq!(sa.port(), 53);
        assert_eq!(host, None);
    }

    #[test]
    fn tcp_target_explicit_port_precedence() {
        // 无串内端口时用传入端口。
        let (sa, _) = parse_tcp_dns_target("1.2.3.4", Some(8053)).unwrap();
        assert_eq!(sa.port(), 8053);
        // 当前实现 `port.or(host_port)`：调用方传入的 port 优先于串内端口（固化可观察行为）。
        let (sa2, _) = parse_tcp_dns_target("1.2.3.4:5353", Some(8053)).unwrap();
        assert_eq!(sa2.port(), 8053);
        // 不传 port 时采用串内端口。
        let (sa3, _) = parse_tcp_dns_target("1.2.3.4:5353", None).unwrap();
        assert_eq!(sa3.port(), 5353);
    }

    #[test]
    fn tcp_target_ipv6_bracketed() {
        let (sa, host) = parse_tcp_dns_target("[2001:db8::1]:5353", None).expect("应解析");
        assert_eq!(sa, "[2001:db8::1]:5353".parse::<SocketAddr>().unwrap());
        assert_eq!(host, None);

        // 括号 IPv6 缺端口 → 53。
        let (sa2, _) = parse_tcp_dns_target("[::1]", None).unwrap();
        assert_eq!(sa2, "[::1]:53".parse::<SocketAddr>().unwrap());

        // 括号 IPv6 + 传入端口。
        let (sa3, _) = parse_tcp_dns_target("[::1]", Some(8053)).unwrap();
        assert_eq!(sa3.port(), 8053);
    }

    #[test]
    fn tcp_target_domain_returns_placeholder_and_host() {
        let (sa, host) =
            parse_tcp_dns_target("dns.example.com:5353", None).expect("域名也应返回占位");
        assert_eq!(sa.ip(), Ipv4Addr::UNSPECIFIED);
        assert_eq!(sa.port(), 5353);
        assert_eq!(host.as_deref(), Some("dns.example.com"));

        // 域名无端口 → 53。
        let (sa2, host2) = parse_tcp_dns_target("dns.example.com", None).unwrap();
        assert_eq!(sa2.port(), 53);
        assert_eq!(host2.as_deref(), Some("dns.example.com"));
    }

    #[test]
    fn tcp_target_strips_trailing_slash() {
        let (sa, _) = parse_tcp_dns_target("1.2.3.4:53/", None).unwrap();
        assert_eq!(sa, "1.2.3.4:53".parse::<SocketAddr>().unwrap());
    }

    #[test]
    fn tcp_target_non_numeric_port_falls_back_to_whole_host() {
        // 端口段非数字时不拆 host:port，整段作为主机名，端口回落 53。
        let (sa, host) = parse_tcp_dns_target("example.com:abc", None).expect("应返回占位");
        assert_eq!(sa.ip(), Ipv4Addr::UNSPECIFIED);
        assert_eq!(sa.port(), 53);
        assert_eq!(host.as_deref(), Some("example.com:abc"));
    }

    #[test]
    fn tcp_target_empty_or_malformed_host_is_none() {
        assert_eq!(parse_tcp_dns_target("", None), None);
        // 空括号 `[]`：host 为空，无法构造地址。
        assert_eq!(parse_tcp_dns_target("[]", None), None);
        // 缺右括号：split_once 失败，`?` 提前返回 None。
        assert_eq!(parse_tcp_dns_target("[::1:53", None), None);
    }

    // ---------- parse_dns_server ----------

    #[test]
    fn dns_server_ipv4_default_port() {
        let s = parse_dns_server("1.1.1.1").expect("裸 IPv4 应补 53");
        assert_eq!(s.addr, "1.1.1.1:53".parse::<SocketAddr>().unwrap());
        assert_eq!(s.kind, dns::ServerKind::Udp);
    }

    #[test]
    fn dns_server_ipv4_explicit_port() {
        let s = parse_dns_server("1.1.1.1:5353").expect("带端口应解析");
        assert_eq!(s.addr, "1.1.1.1:5353".parse::<SocketAddr>().unwrap());
    }

    #[test]
    fn dns_server_ipv6_bracketed() {
        let s = parse_dns_server("[2606:4700:4700::1111]:53").expect("括号 IPv6 应解析");
        assert_eq!(
            s.addr,
            "[2606:4700:4700::1111]:53".parse::<SocketAddr>().unwrap()
        );
    }

    #[test]
    fn dns_server_special_schemes_rejected() {
        // 这些前缀由 localhost/fakedns/DoH/TCP 专用解析器处理，本函数返回 None。
        for addr in [
            "localhost",
            "localhost:53",
            "fakedns",
            "https://dns.google/dns-query",
            "tcp://1.2.3.4:53",
        ] {
            assert!(
                parse_dns_server(addr).is_none(),
                "{addr} 不应走 UDP 裸地址解析"
            );
        }
    }

    #[test]
    fn dns_server_invalid_address_none() {
        assert!(parse_dns_server("not-an-ip").is_none());
        assert!(parse_dns_server("999.1.1.1:53").is_none());
        // 裸域名无法 parse 成 SocketAddr（域名走 tcp:// 等专用入口）。
        assert!(parse_dns_server("dns.example.com").is_none());
        // 端口段非数字：补 :53 后仍非法。
        assert!(parse_dns_server("1.2.3.4:abc").is_none());
    }

    // ---------- dns_rules_from_settings（dns 出站规则展开） ----------

    use crate::proto::dns_out::RuleAction;
    use serde_json::json;

    fn settings_with_rules(rules: serde_json::Value) -> config::OutSettings {
        config::OutSettings {
            rules: Some(rules),
            ..config::OutSettings::default()
        }
    }

    fn legacy_settings(mode: Option<&str>, blocks: Option<Vec<i32>>) -> config::OutSettings {
        config::OutSettings {
            non_ip_query: mode.map(str::to_string),
            block_types: blocks,
            ..config::OutSettings::default()
        }
    }

    #[test]
    fn dns_rules_new_empty_array() {
        let st = settings_with_rules(json!([]));
        assert!(dns_rules_from_settings(&st).unwrap().is_empty());
    }

    #[test]
    fn dns_rules_new_direct_full_fields() {
        let st = settings_with_rules(json!([
            {"action": "direct", "qType": [1, 28], "domain": "example.com", "rCode": 3}
        ]));
        let rules = dns_rules_from_settings(&st).unwrap();
        assert_eq!(rules.len(), 1);
        let r = &rules[0];
        assert_eq!(r.action, RuleAction::Direct);
        assert_eq!(r.qtypes, vec![1u16, 28]);
        assert_eq!(r.rcode, 3);
        assert_eq!(r.domains.len(), 1);
        // parse_dns 无前缀 → Keyword 子串匹配。
        assert!(r.domains[0].matches("sub.example.com"));
        assert!(!r.domains[0].matches("example.org"));
    }

    #[test]
    fn dns_rules_new_action_case_insensitive() {
        for (raw, want) in [
            ("DROP", RuleAction::Drop),
            ("ReTuRn", RuleAction::Return),
            ("HIJACK", RuleAction::Hijack),
        ] {
            let st = settings_with_rules(json!([{"action": raw}]));
            let rules = dns_rules_from_settings(&st).unwrap();
            assert_eq!(rules[0].action, want, "action={raw}");
        }
    }

    #[test]
    fn dns_rules_new_unknown_action_errors() {
        let st = settings_with_rules(json!([{"action": "bogus"}]));
        let err = dns_rules_from_settings(&st).unwrap_err();
        assert!(
            err.contains("unknown action"),
            "错误信息应含 unknown action：{err}"
        );
    }

    #[test]
    fn dns_rules_new_domain_array_with_prefixes() {
        let st = settings_with_rules(json!([
            {"action": "hijack", "domain": ["full:example.com", "keyword:foo"]}
        ]));
        let rules = dns_rules_from_settings(&st).unwrap();
        assert_eq!(rules[0].domains.len(), 2);
        assert!(rules[0].domains[0].matches("example.com"));
        assert!(!rules[0].domains[0].matches("www.example.com")); // Full 精确匹配
        assert!(rules[0].domains[1].matches("foobar")); // Keyword 子串匹配
    }

    #[test]
    fn dns_rules_new_non_object_items_skipped() {
        let st = settings_with_rules(json!([
            "ignore-me", 42, null,
            {"action": "drop"}
        ]));
        let rules = dns_rules_from_settings(&st).unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].action, RuleAction::Drop);
    }

    #[test]
    fn dns_rules_new_missing_optional_fields_default() {
        let st = settings_with_rules(json!([{"action": "hijack"}]));
        let rules = dns_rules_from_settings(&st).unwrap();
        let r = &rules[0];
        assert_eq!(r.action, RuleAction::Hijack);
        assert!(r.qtypes.is_empty());
        assert!(r.domains.is_empty());
        assert_eq!(r.rcode, 0);
    }

    #[test]
    fn dns_rules_legacy_no_settings_empty() {
        let st = config::OutSettings::default();
        assert!(dns_rules_from_settings(&st).unwrap().is_empty());
    }

    #[test]
    fn dns_rules_legacy_reject_default_hijack_then_return() {
        let st = legacy_settings(Some("reject"), None);
        let rules = dns_rules_from_settings(&st).unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].action, RuleAction::Hijack);
        assert_eq!(rules[0].qtypes, vec![1u16, 28]);
        assert_eq!(rules[1].action, RuleAction::Return);
        assert_eq!(rules[1].rcode, 5);
    }

    #[test]
    fn dns_rules_legacy_drop_with_block_types() {
        let st = legacy_settings(Some("drop"), Some(vec![28, 1]));
        let rules = dns_rules_from_settings(&st).unwrap();
        assert_eq!(rules.len(), 3);
        // blockTypes 命中规则：drop 模式 → Drop/0，保留输入顺序。
        assert_eq!(rules[0].action, RuleAction::Drop);
        assert_eq!(rules[0].qtypes, vec![28u16, 1]);
        assert_eq!(rules[0].rcode, 0);
        // A/AAAA 兜底 Hijack。
        assert_eq!(rules[1].action, RuleAction::Hijack);
        assert_eq!(rules[1].qtypes, vec![1u16, 28]);
        // 末尾模式规则 drop。
        assert_eq!(rules[2].action, RuleAction::Drop);
        assert!(rules[2].qtypes.is_empty());
    }

    #[test]
    fn dns_rules_legacy_skip_mode_direct() {
        let st = legacy_settings(Some("skip"), None);
        let rules = dns_rules_from_settings(&st).unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].action, RuleAction::Hijack);
        assert_eq!(rules[1].action, RuleAction::Direct);
        assert_eq!(rules[1].rcode, 0);
    }

    #[test]
    fn dns_rules_legacy_reject_with_block_types_rcode5() {
        let st = legacy_settings(Some("reject"), Some(vec![16]));
        let rules = dns_rules_from_settings(&st).unwrap();
        assert_eq!(rules.len(), 3);
        assert_eq!(rules[0].action, RuleAction::Return);
        assert_eq!(rules[0].qtypes, vec![16u16]);
        assert_eq!(rules[0].rcode, 5);
        assert_eq!(rules[1].action, RuleAction::Hijack);
        assert_eq!(rules[2].action, RuleAction::Return);
        assert_eq!(rules[2].rcode, 5);
    }

    #[test]
    fn dns_rules_legacy_unknown_mode_falls_back_to_return5() {
        let st = legacy_settings(Some("weird"), None);
        let rules = dns_rules_from_settings(&st).unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].action, RuleAction::Hijack);
        assert_eq!(rules[1].action, RuleAction::Return);
        assert_eq!(rules[1].rcode, 5);
    }

    #[test]
    fn dns_rules_legacy_invalid_block_type_skipped() {
        let st = legacy_settings(Some("drop"), Some(vec![-1, 28]));
        let rules = dns_rules_from_settings(&st).unwrap();
        // -1 转 u16 失败被跳过，只保留合法的 28。
        assert_eq!(rules[0].qtypes, vec![28u16]);
    }
}

#[cfg(test)]
mod dnsconf_strategy_gap_tests {
    use super::*;

    #[test]
    fn resolve_query_strategy_aliases_and_default() {
        // None / 空白 / 未知值都退回默认 UseIP (true,true,false)。
        assert_eq!(resolve_query_strategy(None), (true, true, false));
        assert_eq!(resolve_query_strategy(Some("   ")), (true, true, false));
        assert_eq!(resolve_query_strategy(Some("bogus")), (true, true, false));

        // IPv4 别名：大小写、下划线/连字符、空格分隔都归一。
        assert_eq!(resolve_query_strategy(Some("useip4")), (true, false, false));
        assert_eq!(
            resolve_query_strategy(Some("UseIPv4")),
            (true, false, false)
        );
        assert_eq!(
            resolve_query_strategy(Some("USE_IPV4")),
            (true, false, false)
        );
        assert_eq!(
            resolve_query_strategy(Some("use-ip4")),
            (true, false, false)
        );
        assert_eq!(
            resolve_query_strategy(Some("use ip4")),
            (true, false, false)
        );

        // IPv6 别名。
        assert_eq!(resolve_query_strategy(Some("useip6")), (false, true, false));
        assert_eq!(
            resolve_query_strategy(Some("UseIPv6")),
            (false, true, false)
        );

        // System 别名：v4/v6 与 system 三路全开。
        assert_eq!(resolve_query_strategy(Some("usesys")), (true, true, true));
        assert_eq!(
            resolve_query_strategy(Some("UseSystem")),
            (true, true, true)
        );
    }

    #[test]
    fn dns_server_ip_list_accepts_string_or_string_array() {
        assert_eq!(dns_server_ip_list(None), None);
        assert_eq!(
            dns_server_ip_list(Some(&serde_json::json!("1.2.3.4"))),
            Some(vec!["1.2.3.4".to_string()])
        );
        assert_eq!(
            dns_server_ip_list(Some(&serde_json::json!(["1.1.1.1", "8.8.8.8"]))),
            Some(vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()])
        );
        // 数组中的非字符串元素被过滤。
        assert_eq!(
            dns_server_ip_list(Some(&serde_json::json!(["a", 1, true, "b"]))),
            Some(vec!["a".to_string(), "b".to_string()])
        );
        // 空数组得到 Some(空 Vec)，与 None 区分。
        assert_eq!(
            dns_server_ip_list(Some(&serde_json::json!([]))),
            Some(vec![])
        );
        // 标量数字/对象/null 等非字符串或数组类型返回 None。
        assert_eq!(dns_server_ip_list(Some(&serde_json::json!(123))), None);
        assert_eq!(
            dns_server_ip_list(Some(&serde_json::json!({"k": "v"}))),
            None
        );
        assert_eq!(dns_server_ip_list(Some(&serde_json::json!(null))), None);
    }

    #[test]
    fn split_prior_removes_star_and_reports_flag() {
        assert_eq!(split_prior(vec![]), (vec![], false));
        assert_eq!(
            split_prior(vec!["a".to_string(), "b".to_string()]),
            (vec!["a".to_string(), "b".to_string()], false)
        );
        assert_eq!(split_prior(vec!["*".to_string()]), (vec![], true));
        assert_eq!(
            split_prior(vec!["a".to_string(), "*".to_string(), "b".to_string()]),
            (vec!["a".to_string(), "b".to_string()], true)
        );
        // 多个 "*" 全部摘除，其余元素相对顺序保持。
        assert_eq!(
            split_prior(vec![
                "*".to_string(),
                "x".to_string(),
                "*".to_string(),
                "y".to_string()
            ]),
            (vec!["x".to_string(), "y".to_string()], true)
        );
    }
}

#[cfg(test)]
mod dnsconf_server_domains_gap_tests {
    use super::*;

    #[test]
    fn dns_server_domains_none_and_non_string_shapes_are_empty() {
        assert!(dns_server_domains(None).is_empty());
        // 数字/对象/布尔/null 等非字符串或数组类型都得到空列表，不 panic。
        assert!(dns_server_domains(Some(&serde_json::json!(123))).is_empty());
        assert!(dns_server_domains(Some(&serde_json::json!({"a": 1}))).is_empty());
        assert!(dns_server_domains(Some(&serde_json::json!(true))).is_empty());
        assert!(dns_server_domains(Some(&serde_json::json!(null))).is_empty());
    }

    #[test]
    fn dns_server_domains_single_string_uses_parse_dns_semantics() {
        // 无前缀按 DNS 子串（Keyword）匹配。
        let kw = dns_server_domains(Some(&serde_json::json!("example.com")));
        assert_eq!(kw.len(), 1);
        assert!(kw[0].matches("sub.example.com"));
        assert!(!kw[0].matches("example.org"));

        // domain: 后缀匹配（自身与子域），但不匹配拼接域。
        let dom = dns_server_domains(Some(&serde_json::json!("domain:example.com")));
        assert_eq!(dom.len(), 1);
        assert!(dom[0].matches("example.com"));
        assert!(dom[0].matches("www.example.com"));
        assert!(!dom[0].matches("notexample.com"));

        // full: 精确匹配。
        let full = dns_server_domains(Some(&serde_json::json!("full:example.com")));
        assert!(full[0].matches("example.com"));
        assert!(!full[0].matches("www.example.com"));

        // keyword: 显式子串。
        let key = dns_server_domains(Some(&serde_json::json!("keyword:foo")));
        assert!(key[0].matches("barfoobar"));
        assert!(!key[0].matches("barbaz"));

        // regexp: 正则匹配。
        let re = dns_server_domains(Some(&serde_json::json!(r"regexp:^api\.example\.com$")));
        assert!(re[0].matches("api.example.com"));
        assert!(!re[0].matches("www.example.com"));
    }

    #[test]
    fn dns_server_domains_array_filters_non_strings_and_preserves_order() {
        let v = serde_json::json!(["a.com", 1, true, "b.com", null]);
        let domains = dns_server_domains(Some(&v));
        assert_eq!(domains.len(), 2);
        assert!(domains[0].matches("a.com"));
        assert!(domains[1].matches("b.com"));

        // 空数组得到空 Vec（与 None 一样为空，但来源是数组）。
        assert!(dns_server_domains(Some(&serde_json::json!([]))).is_empty());
    }
}

#[cfg(test)]
mod dnsconf_apply_strategy_gap_tests {
    use super::*;

    fn server(strategy: Option<&str>, endpoint: &str) -> dns::DnsServer {
        let mut s = dns::DnsServer::new("1.1.1.1:53".parse().unwrap());
        s.strategy = strategy.map(str::to_string);
        s.endpoint = endpoint.to_string();
        s
    }

    #[test]
    fn none_strategy_is_skipped_and_keeps_default_flags() {
        let mut servers = vec![server(None, "udp://1.1.1.1:53")];
        assert!(apply_server_strategy((true, true), &mut servers).is_ok());
        assert!(servers[0].v4);
        assert!(servers[0].v6);
    }

    #[test]
    fn useip4_intersects_global_and_clears_v6() {
        let mut servers = vec![server(Some("useip4"), "udp://1.1.1.1:53")];
        apply_server_strategy((true, true), &mut servers).unwrap();
        assert!(servers[0].v4);
        assert!(!servers[0].v6);
    }

    #[test]
    fn useip6_with_global_v4_only_yields_no_available() {
        let mut servers = vec![server(Some("useip6"), "udp://1.1.1.1:53")];
        let err = apply_server_strategy((true, false), &mut servers).unwrap_err();
        assert!(err.contains("no QueryStrategy available"), "{err}");
        assert!(err.contains("udp://1.1.1.1:53"), "{err}");
    }

    #[test]
    fn global_disabled_both_returns_error_with_endpoint() {
        let mut servers = vec![server(Some("useip4"), "tcp://dns.example.com:53")];
        let err = apply_server_strategy((false, false), &mut servers).unwrap_err();
        assert!(err.contains("tcp://dns.example.com:53"), "{err}");
    }

    #[test]
    fn usesys_enables_both_when_global_allows() {
        let mut servers = vec![server(Some("usesys"), "udp://1.1.1.1:53")];
        apply_server_strategy((true, true), &mut servers).unwrap();
        assert!(servers[0].v4);
        assert!(servers[0].v6);
    }

    #[test]
    fn first_valid_server_then_second_invalid_short_circuits() {
        let mut servers = vec![
            server(Some("useip4"), "ok-endpoint"),
            server(Some("useip6"), "bad-endpoint"),
        ];
        // global=(true,false)：useip4 可行（v4=true），useip6 不可行 → 报第二个 endpoint。
        let err = apply_server_strategy((true, false), &mut servers).unwrap_err();
        assert!(err.contains("bad-endpoint"), "{err}");
        assert!(
            !err.contains("ok-endpoint"),
            "短路后不应含第一个 endpoint: {err}"
        );
    }
}

#[cfg(test)]
mod dnsconf_endpoint_quote_gap_tests {
    use super::*;

    #[test]
    fn proto_quote_empty_and_printable_ascii() {
        assert_eq!(proto_quote(b""), "");
        // 0x20..=0x7e 可打印 ASCII 原样（含空格、~、标点）。
        assert_eq!(proto_quote(b"abc 123~"), "abc 123~");
        assert_eq!(
            proto_quote(b"!@#$%^&*()_+-=[]{};':,.<>/?"),
            "!@#$%^&*()_+-=[]{};':,.<>/?"
        );
    }

    #[test]
    fn proto_quote_escapes_quote_and_backslash() {
        assert_eq!(proto_quote(b"a\"b\\c"), r#"a\"b\\c"#);
        assert_eq!(proto_quote(b"\""), r#"\""#);
        assert_eq!(proto_quote(b"\\"), r#"\\"#);
    }

    #[test]
    fn proto_quote_control_and_high_bytes_use_hex() {
        assert_eq!(
            proto_quote(&[0x00, 0x01, 0x1f, 0x7f, 0x80, 0xff]),
            r"\x00\x01\x1f\x7f\x80\xff"
        );
        // 边界：0x1f 转义、0x20 原样、0x7e 原样、0x7f 转义。
        assert_eq!(proto_quote(&[0x1f, 0x20, 0x7e, 0x7f]), r"\x1f ~\x7f");
    }

    #[test]
    fn proto_quote_utf8_bytes_are_escaped_per_byte() {
        // proto_quote 按字节处理（区别于按 char 的 go_quote），中文每个字节都 >0x7e。
        assert_eq!(proto_quote("中文".as_bytes()), r"\xe4\xb8\xad\xe6\x96\x87");
    }

    #[test]
    fn dns_endpoint_text_ipv4_with_and_without_port() {
        assert_eq!(
            dns_endpoint_text("1.1.1.1", None),
            r#"network:UDP  address:{ip:"\x01\x01\x01\x01"}"#
        );
        assert_eq!(
            dns_endpoint_text("1.1.1.1", Some(53)),
            r#"network:UDP  address:{ip:"\x01\x01\x01\x01"}  port:53"#
        );
        // 端口 0 视为未设置，不追加。
        assert_eq!(
            dns_endpoint_text("1.1.1.1", Some(0)),
            r#"network:UDP  address:{ip:"\x01\x01\x01\x01"}"#
        );
    }

    #[test]
    fn dns_endpoint_text_ipv6_and_brackets() {
        let plain = dns_endpoint_text("2606:4700::1", None);
        assert!(plain.starts_with("network:UDP  address:{ip:\""), "{plain}");
        assert!(plain.ends_with("\"}"), "{plain}");
        assert!(!plain.contains("domain:"), "{plain}");
        // 方括号包裹的 IPv6 先去括号再解析。
        let bracketed = dns_endpoint_text("[2606:4700::1]", Some(5353));
        assert!(bracketed.contains("address:{ip:\""), "{bracketed}");
        assert!(bracketed.ends_with("  port:5353"), "{bracketed}");
        assert!(!bracketed.contains("domain:"), "{bracketed}");
        // 方括号 IPv4 也走 ip 分支。
        assert!(dns_endpoint_text("[1.1.1.1]", None).contains("address:{ip:\""));
    }

    #[test]
    fn dns_endpoint_text_domain_passthrough() {
        assert_eq!(
            dns_endpoint_text("dns.example.com", None),
            r#"network:UDP  address:{domain:"dns.example.com"}"#
        );
        assert_eq!(
            dns_endpoint_text("dns.example.com", Some(5353)),
            r#"network:UDP  address:{domain:"dns.example.com"}  port:5353"#
        );
        // 非 IP 且带方括号（如 [::1]:53）按域名原样保留（trim 只去首尾括号，中间冒号不影响）。
        let weird = dns_endpoint_text("[::1]:53", None);
        assert!(weird.contains(r#"address:{domain:"[::1]:53"}"#), "{weird}");
    }
}

#[cfg(test)]
mod dns_server_from_address_gap_tests {
    use super::*;
    use crate::net::dns::ServerKind;

    fn server(base: &str, port: Option<u16>) -> crate::net::dns::DnsServer {
        dns_server_from_address(base, port)
            .expect("不应返回 Err")
            .expect("应解析出服务器")
    }

    #[test]
    fn dsfa_plain_ipv4_defaults_to_udp_53() {
        let s = server("1.1.1.1", None);
        assert_eq!(s.kind, ServerKind::Udp);
        assert_eq!(
            s.addr.ip(),
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1))
        );
        assert_eq!(s.addr.port(), 53);
        assert!(!s.via_local);
        assert!(s.url.is_none());
        assert!(s.host.is_none());
        assert!(s.endpoint.contains(r"\x01\x01\x01\x01"), "{}", s.endpoint);
        assert!(
            !s.endpoint.contains("port:"),
            "缺省端口不应写入 endpoint: {}",
            s.endpoint
        );
    }

    #[test]
    fn dsfa_plain_ipv4_explicit_port() {
        let s = server("8.8.8.8", Some(5353));
        assert_eq!(s.kind, ServerKind::Udp);
        assert_eq!(s.addr.port(), 5353);
        assert!(s.endpoint.contains("port:5353"), "{}", s.endpoint);
    }

    #[test]
    fn dsfa_bracketed_ipv6_default_and_port() {
        let s = server("[::1]", None);
        assert_eq!(s.kind, ServerKind::Udp);
        assert!(s.addr.is_ipv6());
        assert_eq!(s.addr.port(), 53);
        assert!(s.endpoint.contains("address:{ip:"));
        assert!(!s.endpoint.contains("domain:"));

        let s2 = server("[2001:db8::1]", Some(5353));
        assert!(s2.addr.is_ipv6());
        assert_eq!(s2.addr.port(), 5353);
    }

    #[test]
    fn dsfa_fakedns_special_name_case_insensitive() {
        let s = server("FakeDNS", None);
        assert_eq!(s.kind, ServerKind::Fake);
        assert_eq!(s.endpoint, "fakedns");
        assert_eq!(s.addr.port(), 0);
        assert!(s.url.is_none());
    }

    #[test]
    fn dsfa_localhost_special_name_case_insensitive() {
        let s = server("LOCALHOST", None);
        assert_eq!(s.kind, ServerKind::Local);
        assert_eq!(s.endpoint, "localhost");
    }

    #[test]
    fn dsfa_special_name_with_port_falls_back_to_none() {
        // 带端口后不再走 fakedns/localhost 特殊分支，普通解析器也拒绝这些前缀。
        assert!(dns_server_from_address("fakedns", Some(53))
            .unwrap()
            .is_none());
        assert!(dns_server_from_address("localhost", Some(53))
            .unwrap()
            .is_none());
    }

    #[test]
    fn dsfa_doh_https_basic_and_local() {
        let s = server("https://dns.google/dns-query", None);
        assert_eq!(s.kind, ServerKind::Doh);
        assert_eq!(s.url.as_deref(), Some("https://dns.google/dns-query"));
        assert!(!s.via_local);
        assert!(
            s.endpoint
                .contains(r#"domain:"https://dns.google/dns-query""#),
            "{}",
            s.endpoint
        );

        let local = server("https+local://1.1.1.1/dns-query", None);
        assert_eq!(local.kind, ServerKind::Doh);
        assert!(local.via_local);
        assert_eq!(local.url.as_deref(), Some("https://1.1.1.1/dns-query"));
    }

    #[test]
    fn dsfa_doh_h2c_scheme_maps_to_http() {
        let s = server("h2c://dns.example.com:8443/dns", None);
        assert_eq!(s.kind, ServerKind::Doh);
        assert!(!s.via_local);
        assert_eq!(s.url.as_deref(), Some("http://dns.example.com:8443/dns"));

        let local = server("h2c+local://dns.example.com/", None);
        assert!(local.via_local);
        assert_eq!(local.url.as_deref(), Some("http://dns.example.com/"));
    }

    #[test]
    fn dsfa_doh_empty_rest_is_none() {
        assert!(dns_server_from_address("https://", None).unwrap().is_none());
        assert!(dns_server_from_address("h2c+local://", None)
            .unwrap()
            .is_none());
    }

    #[test]
    fn dsfa_doq_default_port_853_and_explicit() {
        let s = server("quic+local://dns.example.com", None);
        assert_eq!(s.kind, ServerKind::Doq);
        assert!(s.via_local);
        assert_eq!(s.host.as_deref(), Some("dns.example.com"));
        assert_eq!(s.addr.port(), 853);

        let explicit = server("quic+local://dns.example.com:8853", None);
        assert_eq!(explicit.addr.port(), 8853);
        assert_eq!(explicit.host.as_deref(), Some("dns.example.com"));
    }

    #[test]
    fn dsfa_tcp_proxy_and_local_variants() {
        let proxy = server("tcp://dns.example.com:5353", None);
        assert_eq!(proxy.kind, ServerKind::Tcp);
        assert!(!proxy.via_local);
        assert_eq!(proxy.host.as_deref(), Some("dns.example.com"));
        assert_eq!(proxy.addr.port(), 5353);

        let local = server("tcp+local://dns.example.com", None);
        assert_eq!(local.kind, ServerKind::Tcp);
        assert!(local.via_local);
        assert_eq!(local.host.as_deref(), Some("dns.example.com"));
        assert_eq!(local.addr.port(), 53);
    }

    #[test]
    fn dsfa_tcp_empty_host_is_none() {
        assert!(dns_server_from_address("tcp://", None).unwrap().is_none());
        assert!(dns_server_from_address("tcp+local://", None)
            .unwrap()
            .is_none());
    }

    #[test]
    fn dsfa_url_error_domain_with_colon() {
        // Go url.Parse 把 `dns.example.com:` 视作 scheme，故该串合法（经典 UDP DNS）。
        let ok = dns_server_from_address("dns.example.com:53", None)
            .unwrap()
            .unwrap();
        assert_eq!(ok.kind, ServerKind::Udp);
        assert_eq!(ok.host.as_deref(), Some("dns.example.com:53"));

        // 首字符为冒号：missing protocol scheme。
        let err = dns_server_from_address(":53", None).unwrap_err();
        assert!(err.contains("missing protocol scheme"), "{err}");

        // 无 scheme 但含冒号：first path segment in URL cannot contain colon。
        let err = dns_server_from_address("a b:53", None).unwrap_err();
        assert!(
            err.contains("first path segment in URL cannot contain colon"),
            "{err}"
        );
        assert!(err.contains(r#"parse "a b:53""#), "{err}");
    }

    #[test]
    fn dsfa_url_error_control_character_quoted() {
        let err = dns_server_from_address("bad\n", None).unwrap_err();
        assert!(err.contains("invalid control character in URL"), "{err}");
        // go_quote 把换行转义成字面 \n。
        assert!(err.contains(r#"parse "bad\n""#), "{err}");
    }

    #[test]
    fn dsfa_bracketed_ipv6_with_port_is_url_error() {
        // [::1]:53 不是裸方括号 IP，官方 url.Parse 把冒号判为路径段错误。
        let err = dns_server_from_address("[::1]:53", None).unwrap_err();
        assert!(
            err.contains("first path segment in URL cannot contain colon"),
            "{err}"
        );
    }

    #[test]
    fn dsfa_unknown_scheme_and_plain_domain_are_none() {
        // 官方没有 tls:// DoT 写法，落到普通 UDP 解析失败返回 None。
        assert!(dns_server_from_address("tls://1.1.1.1", None)
            .unwrap()
            .is_none());
        // 纯域名无端口无法解析成 SocketAddr，返回 None（不报错）。
        assert!(dns_server_from_address("dns.example.com", None)
            .unwrap()
            .is_none());
    }
}

#[cfg(test)]
mod dns_server_entry_gap_tests {
    use super::*;
    use crate::net::dns::ServerKind;

    fn entry_ok(v: serde_json::Value) -> crate::net::dns::DnsServer {
        dns_server_entry(&v)
            .expect("entry 不应返回 Err")
            .expect("应解析出 server")
    }

    #[test]
    fn dse_string_form_dispatches_to_address() {
        let s = entry_ok(serde_json::json!("1.1.1.1"));
        assert_eq!(s.kind, ServerKind::Udp);
        assert_eq!(
            s.addr.ip(),
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1))
        );
        assert_eq!(s.addr.port(), 53);
    }

    #[test]
    fn dse_non_object_scalar_returns_none() {
        for v in [
            serde_json::json!(null),
            serde_json::json!(true),
            serde_json::json!(123),
            serde_json::json!(["x"]),
        ] {
            assert!(
                dns_server_entry(&v).unwrap().is_none(),
                "标量 {v} 应返回 None"
            );
        }
    }

    #[test]
    fn dse_object_without_address_returns_none() {
        // address 缺失时官方 nil 解引用 panic，rxray 保持「忽略这一条」。
        let v = serde_json::json!({"port": 53, "tag": "t", "domains": ["example.com"]});
        assert!(dns_server_entry(&v).unwrap().is_none());
    }

    #[test]
    fn dse_object_address_non_string_returns_none() {
        for v in [
            serde_json::json!({"address": 123}),
            serde_json::json!({"address": null}),
            serde_json::json!({"address": ["x"]}),
        ] {
            assert!(
                dns_server_entry(&v).unwrap().is_none(),
                "非法 address {v} 应返回 None"
            );
        }
    }

    #[test]
    fn dse_full_object_maps_all_fields() {
        let s = entry_ok(serde_json::json!({
            "address": "1.1.1.1",
            "port": 5353,
            "domains": ["example.com"],
            "skipFallback": true,
            "queryStrategy": "useipv4",
            "timeoutMs": 1500,
            "finalQuery": true,
            "clientIp": "10.0.0.1",
            "disableCache": true,
            "serveStale": true,
            "serveExpiredTTL": 60,
            "tag": "my-tag",
            "expectedIPs": ["1.1.1.1", "*"],
            "unexpectedIPs": ["9.9.9.9"]
        }));
        assert_eq!(s.kind, ServerKind::Udp);
        assert_eq!(s.addr.port(), 5353);
        assert!(s.skip_fallback);
        assert!(s.final_query);
        assert_eq!(s.strategy.as_deref(), Some("useipv4"));
        assert_eq!(s.timeout.as_millis(), 1500);
        assert_eq!(
            s.client_ip,
            Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)))
        );
        assert_eq!(s.disable_cache, Some(true));
        assert_eq!(s.serve_stale, Some(true));
        assert_eq!(s.serve_expired_ttl, Some(60));
        assert_eq!(s.tag, "my-tag");
        assert_eq!(s.domains.len(), 1);
        assert!(s.expected.is_some());
        assert!(s.act_prior, "expectedIPs 中的 * 应摘为 actPrior");
        assert!(s.unexpected.is_some());
        assert!(!s.act_unprior);
    }

    #[test]
    fn dse_timeout_zero_and_missing_keep_default_4000() {
        let missing = entry_ok(serde_json::json!({"address": "1.1.1.1"}));
        assert_eq!(missing.timeout.as_millis(), 4000);

        let zero = entry_ok(serde_json::json!({"address": "1.1.1.1", "timeoutMs": 0}));
        assert_eq!(
            zero.timeout.as_millis(),
            4000,
            "timeoutMs=0 应按缺省 4000ms"
        );
    }

    #[test]
    fn dse_port_zero_and_over_u16_ignored() {
        let zero = entry_ok(serde_json::json!({"address": "1.1.1.1", "port": 0}));
        assert_eq!(zero.addr.port(), 53, "port=0 被过滤后走缺省 53");

        let overflow = entry_ok(serde_json::json!({"address": "1.1.1.1", "port": 70000}));
        assert_eq!(
            overflow.addr.port(),
            53,
            "超 u16 的 port 转换失败后走缺省 53"
        );
    }

    #[test]
    fn dse_expected_ips_fallback_to_expect_ips_alias() {
        let aliased = entry_ok(serde_json::json!({
            "address": "1.1.1.1",
            "expectedIPs": [],
            "expectIPs": ["1.1.1.1"]
        }));
        assert!(
            aliased.expected.is_some(),
            "expectedIPs 为空时应回退 expectIPs"
        );

        let absent = entry_ok(serde_json::json!({"address": "1.1.1.1"}));
        assert!(absent.expected.is_none());
    }

    #[test]
    fn dse_client_ip_invalid_becomes_none() {
        let s = entry_ok(serde_json::json!({"address": "1.1.1.1", "clientIp": "not-an-ip"}));
        assert!(s.client_ip.is_none());
    }

    #[test]
    fn dse_optional_fields_default_when_absent() {
        let s = entry_ok(serde_json::json!({"address": "1.1.1.1"}));
        assert_eq!(s.disable_cache, None);
        assert_eq!(s.serve_stale, None);
        assert_eq!(s.strategy, None);
        assert_eq!(s.tag, "");
        assert!(!s.skip_fallback);
        assert!(!s.final_query);
        assert!(!s.act_prior);
        assert!(!s.act_unprior);
        assert!(s.expected.is_none());
        assert!(s.unexpected.is_none());
        assert!(s.domains.is_empty());
    }

    #[test]
    fn dse_unexpected_star_sets_act_unprior() {
        let s = entry_ok(serde_json::json!({
            "address": "1.1.1.1",
            "unexpectedIPs": ["9.9.9.9", "*"]
        }));
        assert!(s.unexpected.is_some());
        assert!(s.act_unprior, "unexpectedIPs 中的 * 应摘为 actUnprior");
    }

    #[test]
    fn dse_address_url_error_propagates() {
        // `dns.example.com:53` 按 Go url.Parse 合法，改用一个真正非法的形态验证错误透传。
        let err = dns_server_entry(&serde_json::json!({"address": "a b:53"})).unwrap_err();
        assert!(
            err.contains("first path segment in URL cannot contain colon"),
            "{err}"
        );
    }
}

#[cfg(test)]
mod lua_script_path_gap_tests {
    use super::*;

    #[test]
    fn lsp_base64_inline_scripts_unavailable() {
        for s in ["base64:abc", "base64+gzip:abc"] {
            let err = lua_script_path(s).unwrap_err();
            assert!(err.contains("currently unavailable"), "{s}: {err}");
        }
    }

    #[test]
    fn lsp_extension_must_be_lua_case_insensitive() {
        // 非 .lua 扩展名一律拒绝（含无扩展名、双扩展名取最后一段）。
        for s in ["script.txt", "script", "script.lua.txt", "script.LU"] {
            let err = lua_script_path(s).unwrap_err();
            assert!(
                err.contains("Lua file extension must be .lua"),
                "{s}: {err}"
            );
        }
        // 绝对路径 + 大小写不敏感扩展名直接采用（存在性在 prepare 读取阶段才检查）。
        let p = lua_script_path("/tmp/SomeScript.LUA").unwrap();
        assert_eq!(p, std::path::PathBuf::from("/tmp/SomeScript.LUA"));
    }

    #[test]
    fn lsp_relative_missing_returns_file_does_not_exist() {
        // 独特文件名避免命中测试环境里的 XRAY_LOCATION_* / cwd / exe 目录。
        let name = format!("zz-no-such-rxray-lua-{}.lua", std::process::id());
        let err = lua_script_path(&name).unwrap_err();
        assert_eq!(err, "file does not exist");
    }

    #[test]
    fn lsp_prepare_propagates_path_errors() {
        let err = lua_script_prepare("base64:abc").unwrap_err();
        assert!(err.contains("currently unavailable"), "{err}");
        let err = lua_script_prepare("script.txt").unwrap_err();
        assert!(err.contains("Lua file extension must be .lua"), "{err}");
    }

    #[test]
    fn lsp_prepare_missing_absolute_file_reports_open_not_found() {
        let path = "/nonexistent/rxray-lua-script.lua";
        let err = lua_script_prepare(path).unwrap_err();
        assert!(err.contains("no such file or directory"), "{err}");
        assert!(err.contains(path), "{err}");
    }

    #[test]
    fn lsp_prepare_reads_existing_lua_file() {
        let path = std::env::temp_dir().join(format!(
            "rxray-lua-test-{}-{}.lua",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::write(&path, "function HandleDNSQuery() end\n").unwrap();
        let result = lua_script_prepare(path.to_str().unwrap());
        assert!(result.is_ok(), "{result:?}");
        let _ = std::fs::remove_file(&path);
    }
}
