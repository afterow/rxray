//! 官方 `xdns` 的配置期语义（`infra/conf/transport_finalmask.go` 的 `XDNS.Build`）。

use std::collections::HashSet;
use std::sync::{Arc, Mutex, OnceLock};

use super::domain::Domain;
use super::dns::{TYPE_A, TYPE_AAAA, TYPE_CNAME, TYPE_TXT};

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
    /// 官方 `ResolverProto.quicConfig`（仅 h3 路径用；本仓未实现 h3，保留原样）。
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
            let types = if c.types.is_empty() { default_types.to_vec() } else { c.types.clone() };
            let d = Domain::new(&c.name, c.len_limit, c.label_limit, types, c.edns0)?;
            out.push(Arc::new(d));
        }
        Ok(out)
    }
}

/// 解析 resolver 地址（官方 `Build` 里的 `url.Parse` + `JoinHostPort`）。
fn parse_resolver_addr(raw: &str) -> Result<(ResolverKind, String), String> {
    let (scheme, rest) = match raw.split_once("://") {
        Some((s, r)) => (s.to_string(), r.to_string()),
        None => ("udp".to_string(), raw.to_string()),
    };
    let kind = match scheme.as_str() {
        "tcp" => ResolverKind::Tcp,
        "udp" => ResolverKind::Udp,
        "https" => ResolverKind::Https,
        _ => return Err("invalid protocol".to_string()),
    };
    if kind == ResolverKind::Https {
        return Ok((kind, raw.to_string()));
    }
    // 取 authority 段（去掉 path/query）
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let (host, port) = if let Some(h) = authority.strip_prefix('[') {
        // IPv6：[::1]:53
        match h.split_once(']') {
            Some((host, tail)) => {
                let port = tail.strip_prefix(':').unwrap_or("");
                (host.to_string(), port.to_string())
            }
            None => (authority.to_string(), String::new()),
        }
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) if !h.is_empty() => (h.to_string(), p.to_string()),
            _ => (authority.to_string(), String::new()),
        }
    };
    let port = if port.is_empty() { "53".to_string() } else { port };
    if host.is_empty() {
        return Err("invalid protocol".to_string());
    }
    let addr = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    Ok((kind, addr))
}

/// 官方 `net.ParseDestination("tcp:"+Addr)` 的地址段语义：`host:port`，端口缺省 53，
/// IPv6 字面量加方括号（`net.JoinHostPort` 同款）。
fn normalize_host_port(raw: &str) -> Result<String, String> {
    let authority = raw.split(['/', '?', '#']).next().unwrap_or("");
    let (host, port) = if let Some(h) = authority.strip_prefix('[') {
        match h.split_once(']') {
            Some((host, tail)) => (host.to_string(), tail.strip_prefix(':').unwrap_or("").to_string()),
            None => (authority.to_string(), String::new()),
        }
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) if !h.is_empty() => (h.to_string(), p.to_string()),
            _ => (authority.to_string(), String::new()),
        }
    };
    let port = if port.is_empty() { "53".to_string() } else { port };
    if host.is_empty() {
        return Err("infra/conf: invalid protocol".to_string());
    }
    let addr = if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") };
    Ok(addr)
}

/// 等价 `XDNS.Build`：逐域名校验并打印 `[Info] infra/conf: <name> <cap>`，
/// 逐 resolver 解析地址，最后校验 `extraPoll`。
pub fn from_settings(settings: Option<&serde_json::Value>) -> Result<XdnsSettings, String> {
    let empty = serde_json::Map::new();
    let obj = settings
        .and_then(|v| v.as_object())
        .unwrap_or(&empty);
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
                .map(|a| a.iter().filter_map(|x| x.as_i64()).map(|x| x as u16).collect())
                .unwrap_or_default();
            let names = d.get("names").and_then(|v| v.as_array()).cloned().unwrap_or_default();
            for n in names {
                let name = n.as_str().unwrap_or("");
                let domain = Domain::new(name, len_limit, label_limit, DEFAULT_TYPES.to_vec(), edns0)?;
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
        for r in list {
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
                resolvers.push(ResolverCfg { kind, addr, worker, tls, quic });
                continue;
            }
            let addrs = r.get("addrs").and_then(|v| v.as_array()).cloned().unwrap_or_default();
            for a in addrs {
                let raw = a.as_str().unwrap_or("");
                let (kind, addr) = parse_resolver_addr(raw).map_err(|e| format!("infra/conf: {e}"))?;
                resolvers.push(ResolverCfg { kind, addr, worker, tls: None, quic: None });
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
    Ok(XdnsSettings { domains, domain_cfgs, resolvers, extra_poll })
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn rejects_like_official() {
        let bad = |v: serde_json::Value| from_settings(Some(&v)).unwrap_err();
        assert_eq!(
            bad(serde_json::json!({"domains":[{"names":["a..b"]}],"resolvers":[{"addrs":["1.1.1.1"]}]})),
            "invalid domain"
        );
        assert_eq!(
            bad(serde_json::json!({"domains":[{"names":["a.b"],"lenLimit":300}],"resolvers":[{"addrs":["1.1.1.1"]}]})),
            "lenLimit < 0 || lenLimit > 255"
        );
        assert_eq!(
            bad(serde_json::json!({"domains":[{"names":["a.b"]}],"resolvers":[{"addrs":["ftp://1.2.3.4"]}]})),
            "infra/conf: invalid protocol"
        );
        assert_eq!(
            bad(serde_json::json!({"domains":[{"names":["a.b"]}],"resolvers":[{"addrs":["1.1.1.1"]}],"extraPoll":5})),
            "infra/conf: c.ExtraPoll < 0 || c.ExtraPoll > 3"
        );
        // 空 domains / 空 resolvers 在官方 Build 阶段放行（运行期才报）
        assert!(from_settings(Some(&serde_json::json!({"domains":[],"resolvers":[{"addrs":["1.1.1.1"]}]}))).is_ok());
        assert!(from_settings(Some(&serde_json::json!({"domains":[{"names":["a.b"]}],"resolvers":[]}))).is_ok());
    }
}
