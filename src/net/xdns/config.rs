//! 官方 `xdns` 的配置期语义（`infra/conf/transport_finalmask.go` 的 `XDNS.Build`）。

use std::collections::HashSet;
use std::sync::{Arc, Mutex, OnceLock};

use super::dns::{TYPE_A, TYPE_AAAA, TYPE_CNAME, TYPE_TXT};
use super::domain::Domain;

/// 官方 `errors.LogInfo` 走**异步 buffered logger**：`-test` 失败时 `os.Exit(23)` 会把还没
/// flush 的尾部日志整段丢掉，所以只有整段配置校验成功时那批
/// `[Info] infra/conf: <name> <cap>` 才会出现在 stdout。另外 `-test` 会走两遍配置校验
/// （`test_config` 与 `load_config` 各一次），官方 `Build` 只执行一次，这里也按内容去重。
fn show_all(shows: &[String]) {
    static SHOWN: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
    let shown = SHOWN.get_or_init(|| Mutex::new(HashSet::new()));
    let mut guard = shown.lock().unwrap_or_else(|e| e.into_inner());
    for key in shows {
        if guard.insert(key.clone()) {
            crate::log_line_unfiltered(crate::LogLevel::Info, &format!("infra/conf: {key}"));
        }
    }
}

/// 官方默认 `types`（`XDNS.Build` 里固定传这四种）。
pub const DEFAULT_TYPES: [u16; 4] = [TYPE_A, TYPE_CNAME, TYPE_TXT, TYPE_AAAA];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResolverKind {
    Tcp,
    Udp,
    Https,
}

#[derive(Clone, Debug)]
pub struct ResolverCfg {
    pub kind: ResolverKind,
    pub addr: String,
    pub worker: i32,
    /// 官方 `ResolverProto.tlsConfig`（DoH 必需）。配置期只原样保存，运行期
    /// `DohResolver::connect` 才反序列化成 `TlsSettings`（与官方 `-test` 不校验 resolver 一致）。
    pub tls: Option<serde_json::Value>,
    /// 官方 `ResolverProto.quicConfig`（仅 h3 路径用）。
    /// 本仓 h3 已实现：`doh.rs` 的 `worker_loop_h3` / `dial_h3` / `post_h3`，
    /// 按 `tlsConfig.nextProtocol == ["h3"]` 选择；运行期实际 h3 协商尚无真链路 e2e。
    pub quic: Option<serde_json::Value>,
}

/// 运行期构建 `Domain` 的原料。配置期 `XDNS.Build` 只用固定 `[1,5,16,28]` 算 `Show()`/校验，
/// 但 `DomainProto.Types` 是原样透传的；真正生效的 `types` 在 `NewClient`/`NewServer` 里才定：
/// 客户端空 → `[16]`，服务端空 → `[1,5,16,28]`。
#[derive(Clone, Debug)]
pub struct DomainCfg {
    pub name: String,
    pub len_limit: i32,
    pub label_limit: i32,
    pub types: Vec<u16>,
    pub edns0: u16,
}

#[derive(Clone, Debug)]
pub struct XdnsSettings {
    /// 配置期（`Show()` 口径）构建的域名，仅用于错误链与 Info 行。
    pub domains: Vec<Arc<Domain>>,
    pub domain_cfgs: Vec<DomainCfg>,
    pub resolvers: Vec<ResolverCfg>,
    pub extra_poll: i32,
}

impl XdnsSettings {
    /// 按官方 `NewClient`/`NewServer` 的默认值构建运行期域名列表。
    pub fn build_domains(&self, default_types: &[u16]) -> Result<Vec<Arc<Domain>>, String> {
        let mut out = Vec::with_capacity(self.domain_cfgs.len());
        for c in &self.domain_cfgs {
            let types = if c.types.is_empty() {
                default_types.to_vec()
            } else {
                c.types.clone()
            };
            let d = Domain::new(&c.name, c.len_limit, c.label_limit, types, c.edns0)?;
            out.push(Arc::new(d));
        }
        Ok(out)
    }
}

/// 官方 `Build` 的 resolver 地址走 `url.Parse`（无 `://` 时先补 `udp://`），
/// 再按 scheme 分派；这里连同 `net/url` 的报错文案一起复刻。
fn parse_resolver_addr(raw: &str) -> Result<(ResolverKind, String), String> {
    let full = if raw.contains("://") {
        raw.to_string()
    } else {
        format!("udp://{raw}")
    };
    let u = go_parse_url(&full)?;
    let kind = match u.scheme.as_str() {
        "tcp" => ResolverKind::Tcp,
        "udp" => ResolverKind::Udp,
        "https" => ResolverKind::Https,
        _ => return Err("invalid protocol".to_string()),
    };
    if kind == ResolverKind::Https {
        // 官方 `addr = u.String()`：scheme 已被 url.Parse 归一成小写，其余原样。
        let rest = &full[u.scheme.len()..];
        return Ok((kind, format!("{}{}", u.scheme, rest)));
    }
    let port = if u.port.is_empty() {
        "53".to_string()
    } else {
        u.port.clone()
    };
    // `net.JoinHostPort`：IPv6 字面量补方括号；空 host 时是 `:53`（官方放行）。
    let addr = if u.host.contains(':') {
        format!("[{}]:{port}", u.host)
    } else {
        format!("{}:{port}", u.host)
    };
    Ok((kind, addr))
}

/// Go `strconv.Quote` 的最小复刻，只覆盖 URL 里可能出现的可打印字符与控制字符。
fn go_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c if (c as u32) < 0x20 || c == '\u{7f}' => {
                out.push_str(&format!("\\x{:02x}", c as u32))
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

struct GoUrl {
    scheme: String,
    host: String,
    port: String,
}

/// `net/url.Parse` 的最小复刻：scheme 小写、host/port 拆分，以及差分里真正会出现的那几类报错。
fn go_parse_url(full: &str) -> Result<GoUrl, String> {
    // 官方用 `url.Error.Error()`，URL 走 Go `%q` 风格引用（控制字符转义成 `\t` 等）。
    let fail = |msg: String| Err(format!("parse {}: {msg}", go_quote(full)));
    if full.chars().any(|c| (c as u32) < 0x20 || c == '\u{7f}') {
        return fail("net/url: invalid control character in URL".to_string());
    }
    // 百分号转义：`%` 后必须跟两个十六进制位，报错时回显 `%` 起最多 3 个字符。
    let bytes = full.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let ok = i + 2 < bytes.len()
                && bytes[i + 1].is_ascii_hexdigit()
                && bytes[i + 2].is_ascii_hexdigit();
            if !ok {
                let end = (i + 3).min(bytes.len());
                return fail(format!("invalid URL escape \"{}\"", &full[i..end]));
            }
            i += 3;
            continue;
        }
        i += 1;
    }
    let Some((scheme_raw, rest)) = full.split_once("://") else {
        return fail("missing protocol scheme".to_string());
    };
    if scheme_raw.is_empty() {
        return fail("missing protocol scheme".to_string());
    }
    let scheme = scheme_raw.to_ascii_lowercase();
    // authority 段：到第一个 `/`、`?` 或 `#` 为止；`@` 前是 userinfo，丢弃。
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let hostport = authority
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority);
    let (host, port) = if let Some(h) = hostport.strip_prefix('[') {
        let Some((host, tail)) = h.split_once(']') else {
            return fail("missing ']' in host".to_string());
        };
        (
            host.to_string(),
            tail.strip_prefix(':').unwrap_or("").to_string(),
        )
    } else {
        match hostport.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), p.to_string()),
            None => (hostport.to_string(), String::new()),
        }
    };
    if let Some(c) = host
        .chars()
        .find(|c| *c == ' ' || *c == '<' || *c == '>' || *c == '"')
    {
        return fail(format!("invalid character \"{c}\" in host name"));
    }
    Ok(GoUrl { scheme, host, port })
}

/// 官方 `net.ParseDestination("tcp:"+Addr)` 的地址段语义：`host:port`，端口缺省 53，
/// IPv6 字面量加方括号（`net.JoinHostPort` 同款）。
fn normalize_host_port(raw: &str) -> Result<String, String> {
    let authority = raw.split(['/', '?', '#']).next().unwrap_or("");
    let (host, port) = if let Some(h) = authority.strip_prefix('[') {
        match h.split_once(']') {
            Some((host, tail)) => (
                host.to_string(),
                tail.strip_prefix(':').unwrap_or("").to_string(),
            ),
            None => (authority.to_string(), String::new()),
        }
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) if !h.is_empty() => (h.to_string(), p.to_string()),
            _ => (authority.to_string(), String::new()),
        }
    };
    let port = if port.is_empty() {
        "53".to_string()
    } else {
        port
    };
    if host.is_empty() {
        return Err("infra/conf: invalid protocol".to_string());
    }
    let addr = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    Ok(addr)
}

/// 等价 `XDNS.Build`：逐域名校验并打印 `[Info] infra/conf: <name> <cap>`，
/// 官方 `infra/conf` 在 `resolvers[i].quicConfig` 上直接调 `QuicParamsConfig.Build`
/// （`transport_finalmask.go:893-899`），所以非法值会在加载配置时就报错。
fn check_quic(quic: &Option<serde_json::Value>, index: usize) -> Result<(), String> {
    let Some(v) = quic else { return Ok(()) };
    // 1) Go 的类型错误（`encoding/json` 文案，无 `infra/conf:` 前缀）。
    crate::transport::quic_params::check_json_types(v, index)?;
    let q: crate::config::QuicParams =
        serde_json::from_value(v.clone()).map_err(|e| format!("infra/conf: {e}"))?;
    // 2) `Build` 的语义校验：`errors.New` 出来的带包名前缀，
    //    `strconv.ParseFloat` 这种裸错误不带（官方同理）。
    crate::quic_cc::validate(Some(&q)).map_err(|e| {
        if e.starts_with("strconv.") {
            e
        } else {
            format!("infra/conf: {e}")
        }
    })
}

/// `encoding/json` 报错里的值类型词。
fn kind_word(v: &serde_json::Value) -> &'static str {
    match v {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "bool",
        serde_json::Value::Number(_) => "number",
        serde_json::Value::String(_) => "string",
        serde_json::Value::Array(_) => "array",
        serde_json::Value::Object(_) => "object",
    }
}

fn is_int32(v: &serde_json::Value) -> bool {
    match v {
        serde_json::Value::Number(n) => match n.as_i64() {
            Some(x) => x >= i32::MIN as i64 && x <= i32::MAX as i64,
            None => false,
        },
        _ => false,
    }
}

fn int32_text(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::Number(n) => format!("number {n}"),
        other => kind_word(other).to_string(),
    }
}

/// 官方 `XDNS` 是 `encoding/json` 直接解的结构体，字段类型错在 Build 之前就报，
/// 报错顺序跟着文档里键的出现顺序。
fn check_shape(obj: &serde_json::Map<String, serde_json::Value>) -> Result<(), String> {
    for (k, v) in obj {
        if v.is_null() {
            continue;
        }
        let lk = k.to_ascii_lowercase();
        if lk == "domains" || lk == "resolvers" {
            let (elem_ty, list_ty) = if lk == "domains" {
                ("conf.XDNSDomain", "[]conf.XDNSDomain")
            } else {
                ("conf.XDNSResolver", "[]conf.XDNSResolver")
            };
            let items = match v {
                serde_json::Value::Array(a) => a,
                other => {
                    return Err(format!(
                        "json: cannot unmarshal {} into Go struct field XDNS.{lk} of type {list_ty}",
                        kind_word(other)
                    ));
                }
            };
            for (i, it) in items.iter().enumerate() {
                if it.is_null() {
                    continue;
                }
                let Some(fields) = it.as_object() else {
                    return Err(format!(
                        "json: cannot unmarshal {} into XDNS.{lk}.{i} of type {elem_ty}",
                        kind_word(it)
                    ));
                };
                for (fk, fv) in fields {
                    if fv.is_null() {
                        continue;
                    }
                    let flk = fk.to_ascii_lowercase();
                    let base = format!("XDNS.{lk}.{i}.{fk}");
                    let (list_ok, inner): (bool, Option<&'static str>) = if lk == "domains" {
                        match flk.as_str() {
                            "names" => (fv.is_array(), Some("string")),
                            "types" => (fv.is_array(), Some("int32")),
                            _ => (true, None),
                        }
                    } else {
                        match flk.as_str() {
                            "addrs" => (fv.is_array(), Some("string")),
                            _ => (true, None),
                        }
                    };
                    if let Some(inner) = inner {
                        let list_ty = format!("[]{inner}");
                        let arr = match fv {
                            serde_json::Value::Array(a) => a,
                            other => {
                                return Err(format!(
                                    "json: cannot unmarshal {} into Go struct field {base} of type {list_ty}",
                                    kind_word(other)
                                ));
                            }
                        };
                        let _ = list_ok;
                        for (j, one) in arr.iter().enumerate() {
                            if one.is_null() {
                                continue;
                            }
                            let ok = if inner == "string" {
                                one.is_string()
                            } else {
                                is_int32(one)
                            };
                            if !ok {
                                let kind = if inner == "string" {
                                    kind_word(one).to_string()
                                } else {
                                    int32_text(one)
                                };
                                return Err(format!(
                                    "json: cannot unmarshal {kind} into {base}.{j} of type {inner}"
                                ));
                            }
                        }
                        continue;
                    }
                    // 其余标量/对象字段。
                    let want: Option<&'static str> = match (lk.as_str(), flk.as_str()) {
                        ("domains", "lenlimit") | ("domains", "labellimit") => Some("int32"),
                        ("domains", "edns0") => Some("int32"),
                        ("resolvers", "worker") => Some("int32"),
                        ("resolvers", "tlsconfig") => Some("conf.TLSConfig"),
                        ("resolvers", "quicconfig") => Some("conf.QuicParamsConfig"),
                        _ => None,
                    };
                    if let Some(want) = want {
                        let ok = match want {
                            "int32" => is_int32(fv),
                            _ => fv.is_object(),
                        };
                        if !ok {
                            let kind = if want == "int32" {
                                int32_text(fv)
                            } else {
                                kind_word(fv).to_string()
                            };
                            return Err(format!(
                                "json: cannot unmarshal {kind} into Go struct field {base} of type {want}"
                            ));
                        }
                    }
                }
            }
            continue;
        }
        if lk == "extrapoll" && !is_int32(v) {
            return Err(format!(
                "json: cannot unmarshal {} into Go struct field XDNS.extraPoll of type int32",
                int32_text(v)
            ));
        }
    }
    Ok(())
}

/// 逐 resolver 解析地址，最后校验 `extraPoll`。
pub fn from_settings(settings: Option<&serde_json::Value>) -> Result<XdnsSettings, String> {
    let empty = serde_json::Map::new();
    let obj = settings.and_then(|v| v.as_object()).unwrap_or(&empty);
    check_shape(obj)?;
    let mut domains = Vec::new();
    let mut domain_cfgs: Vec<DomainCfg> = Vec::new();
    let mut shows: Vec<String> = Vec::new();
    if let Some(list) = obj.get("domains").and_then(|v| v.as_array()) {
        for d in list {
            let len_limit = d.get("lenLimit").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
            let label_limit = d.get("labelLimit").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
            let edns0 = d.get("edns0").and_then(|v| v.as_i64()).unwrap_or(0) as u16;
            let len_limit = if len_limit == 0 { 255 } else { len_limit };
            let label_limit = if label_limit == 0 { 63 } else { label_limit };
            // 配置期固定用四种默认类型算 `Show()`；`types` 只原样透传给运行期。
            let raw_types: Vec<u16> = d
                .get("types")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_i64())
                        .map(|x| x as u16)
                        .collect()
                })
                .unwrap_or_default();
            let names = d
                .get("names")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            for n in names {
                let name = n.as_str().unwrap_or("");
                let domain =
                    Domain::new(name, len_limit, label_limit, DEFAULT_TYPES.to_vec(), edns0)?;
                shows.push(domain.show());
                domains.push(Arc::new(domain));
                domain_cfgs.push(DomainCfg {
                    name: name.to_string(),
                    len_limit,
                    label_limit,
                    types: raw_types.clone(),
                    edns0,
                });
            }
        }
    }
    let mut resolvers = Vec::new();
    if let Some(list) = obj.get("resolvers").and_then(|v| v.as_array()) {
        for (resolved_index, r) in list.iter().enumerate() {
            let worker = r.get("worker").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
            let worker = if worker == 0 { 32 } else { worker };
            // 官方 schema 是 `ResolverProto{type, addr, worker}`（`type` 默认 udp，
            // `addr` 是裸 `host:port`）。本仓早期只认 `addrs` 数组前缀写法，两者都接。
            if r.get("addr").is_some() || r.get("type").is_some() {
                let kind = match r.get("type").and_then(|v| v.as_str()).unwrap_or("udp") {
                    "tcp" => ResolverKind::Tcp,
                    "udp" => ResolverKind::Udp,
                    "https" => ResolverKind::Https,
                    _ => return Err("infra/conf: invalid protocol".to_string()),
                };
                let raw = r.get("addr").and_then(|v| v.as_str()).unwrap_or("");
                let addr = if kind == ResolverKind::Https {
                    raw.to_string()
                } else {
                    normalize_host_port(raw)?
                };
                let tls = r.get("tlsConfig").cloned();
                let quic = r.get("quicConfig").cloned();
                check_quic(&quic, resolved_index)?;
                resolvers.push(ResolverCfg {
                    kind,
                    addr,
                    worker,
                    tls,
                    quic,
                });
                continue;
            }
            let addrs = r
                .get("addrs")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            for a in addrs {
                let raw = a.as_str().unwrap_or("");
                // `url.Parse` 错误是裸 `*url.Error`（官方链路里没有 `infra/conf:` 前缀），
                // 只有 `errors.New("invalid protocol")` 才带包名。
                check_quic(&r.get("quicConfig").cloned(), resolved_index)?;
                let (kind, addr) = parse_resolver_addr(raw).map_err(|e| {
                    if e == "invalid protocol" {
                        format!("infra/conf: {e}")
                    } else {
                        e
                    }
                })?;
                // 官方 `XDNSResolver.Build`：`tlsConfig`/`quicConfig` 是**每个 resolver 条目**
                // 的字段，`addrs` 里每个地址都继承同一份配置。早期这里漏成 None，
                // 用官方 `addrs` 写法配 DoH3 会报 "empty tls config"。
                resolvers.push(ResolverCfg {
                    kind,
                    addr,
                    worker,
                    tls: r.get("tlsConfig").cloned(),
                    quic: r.get("quicConfig").cloned(),
                });
            }
        }
    }
    // 与官方异步 logger 的 flush 时机对齐：domains 与 resolvers 都通过后才输出 Info 行，
    // 之后 `ExtraPoll` 校验失败也不会吞掉这批日志（差分用例 `fm-xdns-extra-poll` 即此形态）；
    // 反之 domains/resolvers 里一旦出错，Info 行一并丢失（`bad-proto`、`bad-len` 等）。
    show_all(&shows);
    let extra_poll = obj.get("extraPoll").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
    if !(0..=3).contains(&extra_poll) {
        return Err("infra/conf: c.ExtraPoll < 0 || c.ExtraPoll > 3".to_string());
    }
    Ok(XdnsSettings {
        domains,
        domain_cfgs,
        resolvers,
        extra_poll,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 官方 conf 层的 `addrs` 写法：`tlsConfig`/`quicConfig` 是 **resolver 条目级**字段，
    /// `addrs` 里每个地址都继承同一份；早期这里漏掉 tls，配 DoH3 会报 "empty tls config"。
    #[test]
    fn addrs_form_keeps_resolver_tls_config() {
        let v = serde_json::json!({
            "domains": [{"names": ["t.xdns.test"], "types": [16]}],
            "resolvers": [{
                "addrs": ["https://127.0.0.1:8443/dns-query"],
                "tlsConfig": {"serverName": "example.com", "alpn": ["h3"]},
            }]
        });
        let s = from_settings(Some(&v)).unwrap();
        assert_eq!(s.resolvers.len(), 1);
        assert_eq!(s.resolvers[0].kind, ResolverKind::Https);
        assert_eq!(s.resolvers[0].addr, "https://127.0.0.1:8443/dns-query");
        assert_eq!(s.resolvers[0].worker, 32);
        assert_eq!(
            s.resolvers[0]
                .tls
                .as_ref()
                .and_then(|t| t.get("alpn"))
                .unwrap(),
            &serde_json::json!(["h3"])
        );
    }

    /// 官方 `ResolverProto{type, addr}`：type 缺省 udp、addr 裸 host:port、端口缺省 53。
    #[test]
    fn parses_official_type_addr() {
        let v = serde_json::json!({
            "domains": [{"names": ["a.example.com"]}],
            "resolvers": [
                {"type": "tcp", "addr": "127.0.0.1:5353", "worker": 8},
                {"addr": "9.9.9.9"},
                {"type": "udp", "addr": "[::1]:5353"},
            ]
        });
        let s = from_settings(Some(&v)).unwrap();
        assert_eq!(s.resolvers.len(), 3);
        assert_eq!(s.resolvers[0].kind, ResolverKind::Tcp);
        assert_eq!(s.resolvers[0].addr, "127.0.0.1:5353");
        assert_eq!(s.resolvers[0].worker, 8);
        assert_eq!(s.resolvers[1].kind, ResolverKind::Udp);
        assert_eq!(s.resolvers[1].addr, "9.9.9.9:53");
        assert_eq!(s.resolvers[2].addr, "[::1]:5353");
        // 未知 type 报官方 `invalid protocol`
        let bad = from_settings(Some(&serde_json::json!({
            "domains": [{"names": ["a.example.com"]}],
            "resolvers": [{"type": "ftp", "addr": "127.0.0.1:53"}]
        })));
        assert_eq!(bad.unwrap_err(), "infra/conf: invalid protocol");
    }

    #[test]
    fn parses_defaults_and_addrs() {
        let v = serde_json::json!({
            "domains": [{"names": ["a.example.com"]}],
            "resolvers": [{"addrs": ["1.1.1.1", "udp://9.9.9.9:53", "tcp://8.8.8.8", "https://dns.google/dns-query"]}]
        });
        let s = from_settings(Some(&v)).unwrap();
        assert_eq!(s.domains.len(), 1);
        assert_eq!(s.domains[0].cap, 147);
        assert_eq!(s.resolvers.len(), 4);
        assert_eq!(s.resolvers[0].addr, "1.1.1.1:53");
        assert_eq!(s.resolvers[0].kind, ResolverKind::Udp);
        assert_eq!(s.resolvers[2].kind, ResolverKind::Tcp);
        assert_eq!(s.resolvers[2].addr, "8.8.8.8:53");
        assert_eq!(s.resolvers[3].kind, ResolverKind::Https);
        assert_eq!(s.resolvers[3].addr, "https://dns.google/dns-query");
        assert_eq!(s.resolvers[3].worker, 32);
    }

    #[test]
    fn resolver_urls_follow_go_net_url() {
        // scheme 大小写：官方 `url.Parse` 会把 scheme 归一成小写，`HTTPS://` 合法。
        let v = serde_json::json!({
            "domains": [{"names": ["a.example.com"]}],
            "resolvers": [{"addrs": ["HTTPS://Example.COM:8443/dns-query?x=1#f", "TCP://8.8.8.8"]}]
        });
        let s = from_settings(Some(&v)).unwrap();
        assert_eq!(s.resolvers[0].kind, ResolverKind::Https);
        assert_eq!(
            s.resolvers[0].addr,
            "https://Example.COM:8443/dns-query?x=1#f"
        );
        assert_eq!(s.resolvers[1].kind, ResolverKind::Tcp);
        assert_eq!(s.resolvers[1].addr, "8.8.8.8:53");

        // 空 host 官方放行（`JoinHostPort("", "53")` → `:53`）。
        let empty = from_settings(Some(&serde_json::json!({
            "domains": [{"names": ["a.example.com"]}],
            "resolvers": [{"addrs": [""]}]
        })))
        .unwrap();
        assert_eq!(empty.resolvers[0].addr, ":53");
    }

    #[test]
    fn resolver_url_errors_match_go() {
        let bad = |addr: &str| {
            from_settings(Some(&serde_json::json!({
                "domains": [{"names": ["a.example.com"]}],
                "resolvers": [{"addrs": [addr]}]
            })))
            .unwrap_err()
        };
        // 都是 `url.Parse` 的裸 `*url.Error`，链路里没有 `infra/conf:` 前缀。
        assert_eq!(
            bad("udp://%zz"),
            "parse \"udp://%zz\": invalid URL escape \"%zz\""
        );
        assert_eq!(
            bad("1.1.1.1 53"),
            "parse \"udp://1.1.1.1 53\": invalid character \" \" in host name"
        );
        assert_eq!(
            bad("://1.1.1.1"),
            "parse \"://1.1.1.1\": missing protocol scheme"
        );
        assert_eq!(bad("[::1"), "parse \"udp://[::1\": missing ']' in host");
        assert_eq!(
            bad("1.1.1.1\t53"),
            "parse \"udp://1.1.1.1\\t53\": net/url: invalid control character in URL"
        );
        // scheme 不合法仍是 Build 自己的 `invalid protocol`（带包名）。
        assert_eq!(bad("FTP://1.1.1.1"), "infra/conf: invalid protocol");
    }

    #[test]
    fn rejects_like_official() {
        let bad = |v: serde_json::Value| from_settings(Some(&v)).unwrap_err();
        assert_eq!(
            bad(
                serde_json::json!({"domains":[{"names":["a..b"]}],"resolvers":[{"addrs":["1.1.1.1"]}]})
            ),
            "invalid domain"
        );
        assert_eq!(
            bad(
                serde_json::json!({"domains":[{"names":["a.b"],"lenLimit":300}],"resolvers":[{"addrs":["1.1.1.1"]}]})
            ),
            "lenLimit < 0 || lenLimit > 255"
        );
        assert_eq!(
            bad(
                serde_json::json!({"domains":[{"names":["a.b"]}],"resolvers":[{"addrs":["ftp://1.2.3.4"]}]})
            ),
            "infra/conf: invalid protocol"
        );
        assert_eq!(
            bad(
                serde_json::json!({"domains":[{"names":["a.b"]}],"resolvers":[{"addrs":["1.1.1.1"]}],"extraPoll":5})
            ),
            "infra/conf: c.ExtraPoll < 0 || c.ExtraPoll > 3"
        );
        // 空 domains / 空 resolvers 在官方 Build 阶段放行（运行期才报）
        assert!(from_settings(Some(
            &serde_json::json!({"domains":[],"resolvers":[{"addrs":["1.1.1.1"]}]})
        ))
        .is_ok());
        assert!(from_settings(Some(
            &serde_json::json!({"domains":[{"names":["a.b"]}],"resolvers":[]})
        ))
        .is_ok());
    }

    /// 官方对每个 resolver 的 `quicConfig` 走 `QuicParamsConfig.Build`
    /// （`transport_finalmask.go:893-899`），所以非法值在加载配置时就报错，
    /// 不是静默忽略。这里覆盖语义校验与 Go 类型错误两类文案。
    #[test]
    fn resolver_quic_config_is_validated_like_official() {
        let bad = |q: serde_json::Value| {
            from_settings(Some(
                &serde_json::json!({"resolvers":[{"addrs":["1.1.1.1"],"quicConfig":q}]}),
            ))
            .unwrap_err()
        };
        assert_eq!(
            bad(serde_json::json!({"congestion":"bogus"})),
            "infra/conf: unknown congestion control: bogus, valid values: reno, bbr, brutal, force-brutal"
        );
        assert_eq!(
            bad(serde_json::json!({"bbrProfile":"fast"})),
            "infra/conf: unknown bbr profile"
        );
        assert_eq!(
            bad(serde_json::json!({"brutalUp":"1 kbps"})),
            "infra/conf: BrutalUp must be at least 65536 bytes per second"
        );
        assert_eq!(
            bad(serde_json::json!({"brutalUp":"abc"})),
            "strconv.ParseFloat: parsing \"\": invalid syntax"
        );
        assert_eq!(
            bad(serde_json::json!({"initStreamReceiveWindow":1000})),
            "infra/conf: InitStreamReceiveWindow must be at least 16384"
        );
        assert_eq!(
            bad(serde_json::json!({"maxIdleTimeout":200})),
            "infra/conf: MaxIdleTimeout must be between 4 and 120"
        );
        assert_eq!(
            bad(serde_json::json!({"keepAlivePeriod":1})),
            "infra/conf: KeepAlivePeriod must be between 2 and 60"
        );
        assert_eq!(
            bad(serde_json::json!({"maxIncomingStreams":4})),
            "infra/conf: MaxIncomingStreams must be at least 8"
        );
        assert_eq!(
            bad(serde_json::json!({"brutalUp":1024})),
            "json: cannot unmarshal number into Go struct field XDNS.resolvers.0.quicConfig.brutalUp of type conf.Bandwidth"
        );
        assert_eq!(
            bad(serde_json::json!({"congestion":123})),
            "json: cannot unmarshal number into Go struct field XDNS.resolvers.0.quicConfig.congestion of type string"
        );
        assert_eq!(
            bad(serde_json::json!({"debug":"yes"})),
            "json: cannot unmarshal string into Go struct field XDNS.resolvers.0.quicConfig.debug of type bool"
        );
        // 合法值照旧通过（含 `force-brutal`、大小写归一、null 放宽）
        assert!(from_settings(Some(&serde_json::json!({"resolvers":[
            {"addrs":["1.1.1.1"],"quicConfig":{"congestion":"force-brutal","brutalUp":"100 mbps","bbrProfile":"Aggressive"}}
        ]})))
        .is_ok());
        assert!(from_settings(Some(&serde_json::json!({"resolvers":[
            {"addrs":["1.1.1.1"],"quicConfig":{"congestion":null,"whatever":1}}
        ]})))
        .is_ok());
    }

    #[test]
    fn go_quote_escapes_control_and_special() {
        assert_eq!(go_quote("abc"), "\"abc\"");
        assert_eq!(go_quote("a\"b"), "\"a\\\"b\"");
        assert_eq!(go_quote("a\\b"), "\"a\\\\b\"");
        assert_eq!(go_quote("a\tb"), "\"a\\tb\"");
        assert_eq!(go_quote("a\nb"), "\"a\\nb\"");
        assert_eq!(go_quote("a\rb"), "\"a\\rb\"");
        assert_eq!(go_quote("a\x01b"), "\"a\\x01b\"");
        assert_eq!(go_quote("a\x7fb"), "\"a\\x7fb\"");
    }

    #[test]
    fn normalize_host_port_boundaries() {
        // 缺省端口补 53。
        assert_eq!(normalize_host_port("1.2.3.4"), Ok("1.2.3.4:53".to_string()));
        // 显式端口保留。
        assert_eq!(
            normalize_host_port("1.2.3.4:5353"),
            Ok("1.2.3.4:5353".to_string())
        );
        // IPv6 无端口补 53、有端口保留。
        assert_eq!(normalize_host_port("[::1]"), Ok("[::1]:53".to_string()));
        assert_eq!(
            normalize_host_port("[2001:db8::1]:5353"),
            Ok("[2001:db8::1]:5353".to_string())
        );
        // authority 截断路径/查询。
        assert_eq!(
            normalize_host_port("1.2.3.4:53/foo?x=1"),
            Ok("1.2.3.4:53".to_string())
        );
        assert_eq!(
            normalize_host_port("[::1]:5353/path"),
            Ok("[::1]:5353".to_string())
        );
        // 空 host 在 type/addr 路径官方不放行。
        assert_eq!(
            normalize_host_port(""),
            Err("infra/conf: invalid protocol".to_string())
        );
    }

    #[test]
    fn build_domains_defaults_and_passthrough_types() {
        let mk = |name: &str, types: Vec<u16>| XdnsSettings {
            domains: vec![],
            domain_cfgs: vec![DomainCfg {
                name: name.to_string(),
                len_limit: 255,
                label_limit: 63,
                types,
                edns0: 0,
            }],
            resolvers: vec![],
            extra_poll: 0,
        };

        // 空 types → 用调用方默认类型。
        let s = mk("a.example.com", vec![]);
        let d = s.build_domains(&[TYPE_AAAA]).unwrap();
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].types, vec![TYPE_AAAA]);

        // 非空 types 原样透传（即使与默认不同）。
        let s = mk("b.example.com", vec![TYPE_A, TYPE_TXT]);
        let d = s.build_domains(&[TYPE_AAAA]).unwrap();
        assert_eq!(d[0].types, vec![TYPE_A, TYPE_TXT]);

        // 多个 domain_cfg 一一构建。
        let mut s = mk("c.example.com", vec![TYPE_A]);
        s.domain_cfgs.push(DomainCfg {
            name: "d.example.com".to_string(),
            len_limit: 255,
            label_limit: 63,
            types: vec![TYPE_AAAA],
            edns0: 0,
        });
        assert_eq!(s.build_domains(&[TYPE_AAAA]).unwrap().len(), 2);

        // 非法域名错误传播。
        let s = mk("a..b", vec![TYPE_A]);
        assert_eq!(s.build_domains(&[TYPE_A]).unwrap_err(), "invalid domain");

        // 透传非法类型被 Domain::new 拒绝。
        let s = mk("e.example.com", vec![999]);
        assert_eq!(s.build_domains(&[TYPE_A]).unwrap_err(), "unknown types");
    }
}

#[cfg(test)]
mod xdns_config_parse_gap_tests {
    use super::*;

    #[test]
    fn parse_resolver_addr_dispatches_scheme_and_defaults_port() {
        // 显式 tcp/udp：端口缺省补 53，IPv6 补方括号。
        let (k, a) = parse_resolver_addr("tcp://1.2.3.4:80").unwrap();
        assert_eq!(k, ResolverKind::Tcp);
        assert_eq!(a, "1.2.3.4:80");

        let (k, a) = parse_resolver_addr("udp://8.8.8.8").unwrap();
        assert_eq!(k, ResolverKind::Udp);
        assert_eq!(a, "8.8.8.8:53");

        let (k, a) = parse_resolver_addr("udp://[::1]").unwrap();
        assert_eq!(k, ResolverKind::Udp);
        assert_eq!(a, "[::1]:53");

        let (k, a) = parse_resolver_addr("tcp://[2001:db8::1]:5353").unwrap();
        assert_eq!(k, ResolverKind::Tcp);
        assert_eq!(a, "[2001:db8::1]:5353");

        // 无 scheme 时补 udp://。
        let (k, a) = parse_resolver_addr("8.8.8.8").unwrap();
        assert_eq!(k, ResolverKind::Udp);
        assert_eq!(a, "8.8.8.8:53");

        // https 保留完整 URL（scheme 归一为小写，路径原样），不做 host:port 归一。
        let (k, a) = parse_resolver_addr("HTTPS://dns.google/dns-query").unwrap();
        assert_eq!(k, ResolverKind::Https);
        assert_eq!(a, "https://dns.google/dns-query");

        // 未知 scheme 报错。
        assert_eq!(
            parse_resolver_addr("ftp://1.2.3.4").unwrap_err(),
            "invalid protocol"
        );
    }

    #[test]
    fn go_parse_url_splits_scheme_host_port_and_strips_userinfo() {
        let u = go_parse_url("https://Example.COM:443/path?q=1#frag").unwrap();
        assert_eq!(u.scheme, "https");
        assert_eq!(u.host, "Example.COM"); // host 不做小写归一
        assert_eq!(u.port, "443");

        let u = go_parse_url("udp://8.8.8.8").unwrap();
        assert_eq!(u.scheme, "udp");
        assert_eq!(u.host, "8.8.8.8");
        assert_eq!(u.port, "");

        let u = go_parse_url("tcp://[2001:db8::1]:5353").unwrap();
        assert_eq!(u.host, "2001:db8::1");
        assert_eq!(u.port, "5353");

        // userinfo（@ 前）被丢弃。
        let u = go_parse_url("tcp://user:pass@1.2.3.4:53").unwrap();
        assert_eq!(u.host, "1.2.3.4");
        assert_eq!(u.port, "53");

        // 端口段不做数字校验（与 net/url.Parse 一致）。
        let u = go_parse_url("http://h:abc").unwrap();
        assert_eq!(u.host, "h");
        assert_eq!(u.port, "abc");
    }

    fn go_url_err(full: &str) -> String {
        match go_parse_url(full) {
            Err(e) => e,
            Ok(_) => panic!("expected error for {full}"),
        }
    }

    #[test]
    fn go_parse_url_rejects_malformed_inputs_with_go_style_errors() {
        let e = go_url_err("8.8.8.8");
        assert!(e.contains("missing protocol scheme"), "{}", e);

        let e = go_url_err("://x");
        assert!(e.contains("missing protocol scheme"), "{}", e);

        let e = go_url_err("http://[::1");
        assert!(e.contains("missing ']' in host"), "{}", e);

        let e = go_url_err("http://exa mple.com");
        assert!(e.contains("invalid character"), "{}", e);

        let e = go_url_err("http://example.com/%zz");
        assert!(e.contains("invalid URL escape"), "{}", e);

        let e = go_url_err("http://example.com/\t");
        assert!(e.contains("invalid control character in URL"), "{}", e);
    }
}
