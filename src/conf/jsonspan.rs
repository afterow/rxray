//! 带字节偏移的最小 JSON 扫描器，只用于复刻官方（Go `encoding/json`）在
//! 「类型不匹配」时的报错位置：`failed to read config file at line L char C`。
//!
//! 官方把 `json.UnmarshalTypeError.Offset` 交给 `findOffset` 换算成行列，其中
//! `char` 是 **行内字节数**（从行首数到出错值末尾），`line` 从 1 开始。这里保持
//! 同样的口径：节点记录值的「最后一个字节之后」的偏移（`end`），行列由 `end` 换算。

pub struct Node {
    pub kind: Kind,
    /// 值的第一个字节偏移（0 基）。
    pub start: usize,
    /// 值最后一个字节之后的字节偏移（0 基）。
    pub end: usize,
}

pub struct Field {
    pub key: String,
    /// 键的字符串 token 起始偏移（开引号位置），原文保真回显用。
    pub key_start: usize,
    /// 键的字符串 token 结束偏移（含结尾引号之后），官方 map key 报错用这个位置。
    pub key_end: usize,
    pub value: Node,
}

pub enum Kind {
    Object(Vec<Field>),
    Array(Vec<Node>),
    /// `null` / `true` / `false` / 数字 / 字符串，附 Go 的类型名。
    Leaf(&'static str),
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> Parser<'a> {
    fn ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\n' | b'\r') {
            self.i += 1;
        }
    }

    fn string_end(&mut self) -> Option<usize> {
        if self.b.get(self.i) != Some(&b'"') {
            return None;
        }
        self.i += 1;
        while self.i < self.b.len() {
            match self.b[self.i] {
                b'\\' => self.i += 2,
                b'"' => {
                    self.i += 1;
                    return Some(self.i);
                }
                _ => self.i += 1,
            }
        }
        None
    }

    fn value(&mut self) -> Option<Node> {
        self.ws();
        let c = *self.b.get(self.i)?;
        match c {
            b'{' => {
                let start = self.i;
                self.i += 1;
                let mut fields = Vec::new();
                loop {
                    self.ws();
                    if self.b.get(self.i) == Some(&b'}') {
                        self.i += 1;
                        break;
                    }
                    let start = self.i;
                    self.string_end()?;
                    let key_end = self.i;
                    let key = String::from_utf8_lossy(&self.b[start + 1..self.i - 1]).into_owned();
                    self.ws();
                    if self.b.get(self.i) != Some(&b':') {
                        return None;
                    }
                    self.i += 1;
                    let value = self.value()?;
                    fields.push(Field {
                        key,
                        key_start: start,
                        key_end,
                        value,
                    });
                    self.ws();
                    match self.b.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b'}') => {
                            self.i += 1;
                            break;
                        }
                        _ => return None,
                    }
                }
                Some(Node {
                    kind: Kind::Object(fields),
                    start,
                    end: self.i,
                })
            }
            b'[' => {
                let start = self.i;
                self.i += 1;
                let mut items = Vec::new();
                loop {
                    self.ws();
                    if self.b.get(self.i) == Some(&b']') {
                        self.i += 1;
                        break;
                    }
                    items.push(self.value()?);
                    self.ws();
                    match self.b.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b']') => {
                            self.i += 1;
                            break;
                        }
                        _ => return None,
                    }
                }
                Some(Node {
                    kind: Kind::Array(items),
                    start,
                    end: self.i,
                })
            }
            b'"' => {
                let start = self.i;
                let end = self.string_end()?;
                Some(Node {
                    kind: Kind::Leaf("string"),
                    start,
                    end,
                })
            }
            b't' | b'f' => {
                let start = self.i;
                let word = if c == b't' {
                    b"true".as_slice()
                } else {
                    b"false".as_slice()
                };
                if self.b[self.i..].starts_with(word) {
                    self.i += word.len();
                    Some(Node {
                        kind: Kind::Leaf("bool"),
                        start,
                        end: self.i,
                    })
                } else {
                    None
                }
            }
            b'n' => {
                let start = self.i;
                if self.b[self.i..].starts_with(b"null") {
                    self.i += 4;
                    Some(Node {
                        kind: Kind::Leaf("null"),
                        start,
                        end: self.i,
                    })
                } else {
                    None
                }
            }
            _ => {
                let start = self.i;
                while self.i < self.b.len()
                    && matches!(
                        self.b[self.i],
                        b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E'
                    )
                {
                    self.i += 1;
                }
                if self.i == start {
                    return None;
                }
                Some(Node {
                    kind: Kind::Leaf("number"),
                    start,
                    end: self.i,
                })
            }
        }
    }
}

pub fn parse(raw: &str) -> Option<Node> {
    let mut p = Parser {
        b: raw.as_bytes(),
        i: 0,
    };
    p.ws();
    p.value()
}

/// 官方 `findOffset`：返回 `(line, char)`，`char` 为行内字节数。
/// 偏移越界（`>= 文本长度`）时官方不出位置，返回 `None`。
pub fn line_char(raw: &str, end: usize) -> Option<(usize, usize)> {
    let b = raw.as_bytes();
    if end >= b.len() {
        return None;
    }
    let mut line = 1;
    let mut char = 0;
    for (i, x) in b.iter().enumerate() {
        if i == end {
            break;
        }
        if *x == b'\n' {
            line += 1;
            char = 0;
        } else {
            char += 1;
        }
    }
    Some((line, char))
}

/// 把一个对象里的键按 `names` 做大小写不敏感的规范化（官方 `encoding/json` 语义）：
/// 精确命中优先，同名键已存在时不覆盖。只用于「Go 结构体」位置，map 型字段的键保持原样。
fn canon_keys(obj: &mut serde_json::Map<String, serde_json::Value>, names: &[&str]) {
    for k in obj.keys().cloned().collect::<Vec<_>>() {
        if names.contains(&k.as_str()) {
            continue;
        }
        let Some(c) = names.iter().find(|n| n.eq_ignore_ascii_case(&k)) else {
            continue;
        };
        if obj.contains_key(*c) {
            continue;
        }
        if let Some(v) = obj.remove(&k) {
            obj.insert((*c).to_string(), v);
        }
    }
}

/// 解析官方 `conf.Int32Range` 的文本形态，返回 `(from, to)`；非法返回 `None`。
fn parse_int_range(s: &str) -> Option<(i64, i64)> {
    if let Ok(v) = s.parse::<i64>() {
        return Some((v, v));
    }
    for (i, ch) in s.char_indices() {
        if ch == '-' && i > 0 {
            let (a, b) = (&s[..i], &s[i + 1..]);
            return match (a.parse::<i64>(), b.parse::<i64>()) {
                (Ok(x), Ok(y)) => Some((x, y)),
                _ => None,
            };
        }
    }
    None
}

/// 取某个 `Int32Range` 节点的 `(from, to)`；官方 `ensureOrder` 会把它们排好序。
fn node_range_pair(raw: &str, n: &Node) -> Option<(i64, i64)> {
    let pair = match &n.kind {
        Kind::Leaf("string") => parse_int_range(&node_str(raw, n)?)?,
        Kind::Leaf("number") => {
            let v = raw[n.start..n.end].trim().parse::<i64>().ok().or_else(|| {
                raw[n.start..n.end]
                    .trim()
                    .parse::<f64>()
                    .ok()
                    .map(|v| v as i64)
            })?;
            (v, v)
        }
        _ => return None,
    };
    Some((pair.0.min(pair.1), pair.0.max(pair.1)))
}

fn node_range_min(raw: &str, n: &Node) -> Option<i64> {
    node_range_pair(raw, n).map(|(from, _)| from)
}

fn node_range_max(raw: &str, n: &Node) -> Option<i64> {
    node_range_pair(raw, n).map(|(_, to)| to)
}

/// 官方 `noiseExpPattern`：`<\s*([a-z]+)(?:\s+([^>]*?))?\s*>`。
fn noise_exp_pattern() -> &'static regex::Regex {
    static PAT: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    PAT.get_or_init(|| regex::Regex::new(r"<\s*([a-z]+)(?:\s+([^>]*?))?\s*>").unwrap())
}

/// 官方 `parseNoiseExp`：整串只能由若干 `<key arg>` 组成，末段不允许残留非空白。
fn check_noise_exp(exp: &str) -> Result<(), String> {
    let mut last = 0usize;
    let mut count = 0usize;
    for c in noise_exp_pattern().captures_iter(exp) {
        let whole = c.get(0).unwrap();
        if !exp[last..whole.start()].trim().is_empty() {
            return Err(format!(
                "invalid noise exp near {}",
                &exp[last..whole.start()]
            ));
        }
        last = whole.end();
        let key = c.get(1).map(|m| m.as_str()).unwrap_or("");
        let arg = c.get(2).map(|m| m.as_str()).unwrap_or("");
        check_noise_segment(key, arg)?;
        count += 1;
    }
    if !exp[last..].trim().is_empty() {
        return Err(format!("invalid noise exp near {}", &exp[last..]));
    }
    if count == 0 {
        return Err(format!("empty noise exp: {exp}"));
    }
    Ok(())
}

/// 官方 `buildNoiseSegment` 的各 key 校验。
fn check_noise_segment(key: &str, arg: &str) -> Result<(), String> {
    let size = || -> Result<(), String> {
        if arg.is_empty() {
            return Err(format!("<{key}> in noise exp needs a size"));
        }
        let Some((lo, hi)) = parse_int_range(arg) else {
            return Err(
                "Invalid integer range, expected either string of form \"1-2\" or plain integer."
                    .to_string(),
            );
        };
        if lo < 0 || hi < lo || hi > 65535 {
            return Err(format!("invalid size in noise exp: {arg}"));
        }
        Ok(())
    };
    let no_arg = || -> Result<(), String> {
        if arg.is_empty() {
            Ok(())
        } else {
            Err(format!("<{key}> in noise exp takes no argument"))
        }
    };
    match key {
        "b" => {
            let joined: String = arg.split_whitespace().collect();
            let hexstr = joined
                .strip_prefix("0x")
                .or_else(|| joined.strip_prefix("0X"))
                .unwrap_or(&joined);
            if hexstr.is_empty() {
                return Err("empty bytes in noise exp".to_string());
            }
            if let Err(e) = crate::app::validate::go_hex_check(hexstr) {
                return Err(format!("invalid hex in noise exp: {arg} > {e}"));
            }
            Ok(())
        }
        "r" | "rc" | "rd" => size(),
        "t" | "c" | "n" => no_arg(),
        _ => Err(format!("unknown <{key}> in noise exp")),
    }
}

/// 官方 `conf.Int32Range` 只接受 `12` 或 `1-2` 这类文本（可带负号）。
fn valid_int_range(s: &str) -> bool {
    let digits = |t: &str| {
        let t = t.strip_prefix('-').unwrap_or(t);
        !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit())
    };
    let body = s.strip_prefix('-').unwrap_or(s);
    match body.split_once('-') {
        None => digits(s),
        Some((a, b)) => digits(a) && digits(b),
    }
}

fn as_obj(v: &mut serde_json::Value) -> Option<&mut serde_json::Map<String, serde_json::Value>> {
    match v {
        serde_json::Value::Object(m) => Some(m),
        _ => None,
    }
}

/// 批次 354：把「Go 结构体」位置的键名规范成官方标签（大小写不敏感匹配）。
/// `settings`/`streamSettings`/`hosts`/`env` 的 map 值、`routing.rules` 元素内的键都不动，
/// 它们的键是用户数据或另有独立的解码路径。
/// 官方 `StreamConfig` 把 `xhttpSettings` / `splithttpSettings` 当同一个字段的两个入口，
/// 两者同时出现时不报错（我们这边是 serde 的 alias，会撞 `duplicate field`）。
/// 统一在解码前只保留 `xhttpSettings`（新名），丢掉的 `splithttpSettings` 视为同一份配置。
pub fn dedupe_xhttp_alias(v: &mut serde_json::Value) {
    match v {
        serde_json::Value::Object(m) => {
            for val in m.values_mut() {
                dedupe_xhttp_alias(val);
            }
            if m.contains_key("xhttpSettings") {
                m.remove("splithttpSettings");
            }
        }
        serde_json::Value::Array(items) => {
            for it in items {
                dedupe_xhttp_alias(it);
            }
        }
        _ => {}
    }
}

pub fn normalize_struct_keys(v: &mut serde_json::Value) {
    const CONFIG: &[&str] = &[
        "transport",
        "env",
        "log",
        "routing",
        "dns",
        "inbounds",
        "outbounds",
        "policy",
        "api",
        "metrics",
        "stats",
        "reverse",
        "fakeDns",
        "observatory",
        "burstObservatory",
        "version",
        "geodata",
    ];
    const LOG: &[&str] = &["access", "error", "logLevel", "dnsLog", "maskAddress"];
    const ROUTER: &[&str] = &["rules", "domainStrategy", "balancers", "script"];
    const DNS: &[&str] = &[
        "servers",
        "script",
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
        "useSystemHosts",
    ];
    const NAME_SERVER: &[&str] = &[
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
    ];
    const INBOUND: &[&str] = &[
        "protocol",
        "port",
        "listen",
        "settings",
        "tag",
        "streamSettings",
        "sniffing",
    ];
    const OUTBOUND: &[&str] = &[
        "protocol",
        "sendThrough",
        "tag",
        "settings",
        "streamSettings",
        "proxySettings",
        "mux",
        "targetStrategy",
    ];
    const POLICY: &[&str] = &["levels", "system"];
    const SYSTEM_POLICY: &[&str] = &[
        "statsInboundUplink",
        "statsInboundDownlink",
        "statsOutboundUplink",
        "statsOutboundDownlink",
    ];
    const API: &[&str] = &["tag", "listen", "services"];
    const METRICS: &[&str] = &["tag", "listen"];
    const REVERSE: &[&str] = &["bridges", "portals"];
    const OBSERVATORY: &[&str] = &[
        "subjectSelector",
        "probeURL",
        "probeInterval",
        "enableConcurrency",
    ];
    const BURST_OBSERVATORY: &[&str] = &["subjectSelector", "pingConfig"];
    const VERSION: &[&str] = &["min", "max"];
    const GEODATA: &[&str] = &["cron", "outbound", "assets"];
    const BALANCER: &[&str] = &["tag", "selector", "strategy", "fallbackTag"];
    const SNIFFING: &[&str] = &[
        "enabled",
        "destOverride",
        "domainsExcluded",
        "ipsExcluded",
        "metadataOnly",
        "routeOnly",
    ];
    // 批次 355：传输层与路由规则的字段表（官方 `infra/conf` struct tag）。
    const STREAM: &[&str] = &[
        "address",
        "port",
        "method",
        "network",
        "security",
        "finalmask",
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
        "hysteriaSettings",
        "masqueSettings",
        "xdriveSettings",
        "sockopt",
    ];
    const TLS: &[&str] = &[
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
    ];
    const REALITY: &[&str] = &[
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
    ];
    // `headers` 是用户数据（header 名），不递归。
    const WS: &[&str] = &[
        "host",
        "path",
        "headers",
        "acceptProxyProtocol",
        "heartbeatPeriod",
    ];
    const GRPC: &[&str] = &[
        "authority",
        "serviceName",
        "multiMode",
        "idle_timeout",
        "health_check_timeout",
        "permit_without_stream",
        "initial_windows_size",
        "user_agent",
    ];
    const KCP: &[&str] = &[
        "mtu",
        "tti",
        "uplinkCapacity",
        "downlinkCapacity",
        "cwndMultiplier",
        "maxSendingWindow",
        "header",
        "seed",
    ];
    const TCP: &[&str] = &["header", "acceptProxyProtocol"];
    const HTTPUPGRADE: &[&str] = &["host", "path", "headers", "acceptProxyProtocol"];
    const XHTTP: &[&str] = &[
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
    ];
    const HYSTERIA: &[&str] = &["version", "auth", "udpIdleTimeout", "masquerade"];
    const SOCKOPT: &[&str] = &[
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
    ];
    // 批次 471：`sockopt.customSockopt[]` 元素的结构体字段（官方 `CustomSockoptConfig`，
    // infra/conf/transport_sockopt.go:12-19，六字段均为 string）。元素键属于**结构体字段名层**，
    // 官方 encoding/json 大小写不敏感，必须递归规范化；它不是用户数据 map，内层没有需逐字保留的键。
    const CUSTOM_SOCKOPT: &[&str] = &["system", "network", "level", "opt", "value", "type"];
    // 官方 `RawFieldRule`（`attrs`/`webhook.headers` 的值是用户数据，不递归）。
    const RULE: &[&str] = &[
        "type",
        "ruleTag",
        "outboundTag",
        "balancerTag",
        "domain",
        "domains",
        "ip",
        "port",
        "network",
        "sourceIP",
        "source",
        "sourcePort",
        "user",
        "vlessRoute",
        "inboundTag",
        "protocol",
        "attrs",
        "localIP",
        "localPort",
        "process",
        "localOS",
        "webhook",
    ];
    // 批次 356：各协议 `settings` 内部的字段表（官方 `infra/conf` 里 vmess/vless/trojan/
    // shadowsocks/socks/http/dokodemo/freedom/blackhole/dns/loopback/wireguard/hysteria/
    // masque/tun 的 settings 结构体标签合并成一张并集表，rxray 侧只用一个 `InSettings`）。
    const SETTINGS: &[&str] = &[
        "address",
        "port",
        "level",
        "email",
        "id",
        "security",
        "experiments",
        "users",
        "clients",
        "default",
        "decryption",
        "fallbacks",
        "flow",
        "testseed",
        "testpre",
        "seed",
        "encryption",
        "reverse",
        "vnext",
        "password",
        "method",
        "network",
        "auth",
        "accounts",
        "udp",
        "ip",
        "userLevel",
        "user",
        "pass",
        "servers",
        "allowTransparent",
        "allowedNetwork",
        "rewriteNetwork",
        "rewriteAddress",
        "rewritePort",
        "followRedirect",
        "portMap",
        // 批次 471：http 出站 settings 的结构体字段名 `headers`（官方 HTTPClientConfig.Headers，
        // Go 字段匹配大小写不敏感，`HEADERS` 也要认）。注意只规范这个**字段名**，其值是
        // `map[string]string` 用户数据，内层键（如 `X-Foo`/`x-foo`）逐字保留、绝不折叠。
        "headers",
        "targetStrategy",
        "domainStrategy",
        "redirect",
        "fragment",
        "noise",
        "noises",
        "proxyProtocol",
        "ipsBlocked",
        "finalRules",
        "response",
        "inboundTag",
        "sniffing",
        "noKernelTun",
        "secretKey",
        "peers",
        "mtu",
        "reserved",
        "remoteDNS",
        "version",
        "name",
        "desc",
        "gateway",
        "dns",
        "autoSystemRoutingTable",
        "autoOutboundsInterface",
        "autoSystemDnsToGateway",
        "autoSystemWfpBlockLeak",
        "rules",
        "nonIPQuery",
        "blockTypes",
    ];
    const FRAGMENT_CFG: &[&str] = &["packets", "length", "interval", "maxSplit"];
    const NOISE_CFG: &[&str] = &["type", "packet", "delay", "applyTo"];
    const FINAL_RULE_CFG: &[&str] = &[
        "action",
        "network",
        "port",
        "ip",
        "delay",
        "logLevel",
        "blockDelay",
    ];
    const PEER_CFG: &[&str] = &[
        "publicKey",
        "preSharedKey",
        "endpoint",
        "keepAlive",
        "allowedIPs",
        "level",
        "email",
    ];
    const FALLBACK_CFG: &[&str] = &["name", "alpn", "path", "type", "dest", "xver"];
    const RESPONSE_CFG: &[&str] = &["type", "customResponseData"];
    // `vnext[]` / `servers[]` 的元素（含 vmess/vless 出站与 ss/trojan/socks/http 出站）。
    const REMOTE_CFG: &[&str] = &[
        "address",
        "port",
        "users",
        "level",
        "email",
        "id",
        "flow",
        "seed",
        "encryption",
        "security",
        "experiments",
        "password",
        "method",
        "reverse",
        "testpre",
        "testseed",
        "user",
        "pass",
    ];
    // `users[]` / `clients[]` / `accounts[]` 的元素。
    const ACCOUNT_CFG: &[&str] = &[
        "id",
        "email",
        "level",
        "security",
        "experiments",
        "flow",
        "encryption",
        "password",
        "auth",
        "pass",
        "user",
        "method",
        "address",
        "port",
        "seed",
        "testpre",
        "testseed",
    ];
    // 出站 `settings.rules[]`（官方 `DNSOutboundRuleConfig`）。
    const DNS_OUT_RULE: &[&str] = &["action", "qType", "domain", "rCode"];

    fn objects(v: &mut serde_json::Value) -> Vec<&mut serde_json::Value> {
        match v {
            serde_json::Value::Array(items) => items.iter_mut().collect(),
            _ => vec![v],
        }
    }

    let Some(root) = as_obj(v) else {
        return;
    };
    canon_keys(root, CONFIG);

    for (key, names) in [
        ("log", LOG),
        ("routing", ROUTER),
        ("dns", DNS),
        ("policy", POLICY),
        ("api", API),
        ("metrics", METRICS),
        ("reverse", REVERSE),
        ("observatory", OBSERVATORY),
        ("burstObservatory", BURST_OBSERVATORY),
        ("version", VERSION),
        ("geodata", GEODATA),
    ] {
        let Some(child) = root.get_mut(key) else {
            continue;
        };
        if let Some(m) = as_obj(child) {
            canon_keys(m, names);
        }
    }
    // `routing.balancers[]`、`dns.servers[]` 的元素都是结构体。
    if let Some(routing) = root.get_mut("routing").and_then(as_obj) {
        // 批次 355：`routing.rules[]` 的元素（官方 `RawFieldRule`）。
        if let Some(rules) = routing.get_mut("rules") {
            for item in objects(rules) {
                if let Some(m) = as_obj(item) {
                    canon_keys(m, RULE);
                }
            }
        }
        if let Some(b) = routing.get_mut("balancers") {
            for item in objects(b) {
                if let Some(m) = as_obj(item) {
                    canon_keys(m, BALANCER);
                }
            }
        }
    }
    if let Some(dns) = root.get_mut("dns").and_then(as_obj) {
        if let Some(srv) = dns.get_mut("servers") {
            for item in objects(srv) {
                if let Some(m) = as_obj(item) {
                    canon_keys(m, NAME_SERVER);
                }
            }
        }
    }
    for key in ["inbounds", "outbounds"] {
        let names = if key == "inbounds" { INBOUND } else { OUTBOUND };
        let Some(list) = root.get_mut(key) else {
            continue;
        };
        for item in objects(list) {
            let Some(m) = as_obj(item) else { continue };
            canon_keys(m, names);
            if let Some(sn) = m.get_mut("sniffing").and_then(as_obj) {
                canon_keys(sn, SNIFFING);
            }
            // 批次 355：`streamSettings` 及其传输子对象。
            if let Some(ss) = m.get_mut("streamSettings").and_then(as_obj) {
                canon_keys(ss, STREAM);
                for (sub, table) in [
                    ("tlsSettings", TLS),
                    ("realitySettings", REALITY),
                    ("wsSettings", WS),
                    ("grpcSettings", GRPC),
                    ("kcpSettings", KCP),
                    ("tcpSettings", TCP),
                    ("rawSettings", TCP),
                    ("httpupgradeSettings", HTTPUPGRADE),
                    ("xhttpSettings", XHTTP),
                    ("splithttpSettings", XHTTP),
                    ("sockopt", SOCKOPT),
                    ("hysteriaSettings", HYSTERIA),
                ] {
                    if let Some(o) = ss.get_mut(sub).and_then(as_obj) {
                        canon_keys(o, table);
                    }
                }
                // 批次 471：`sockopt.customSockopt[]` 元素对象不递归时，`SYSTEM`/`NETWORK`
                // 等大写元素键会在 serde 精确匹配下落空（de_lenient_custom_vec 的 `.ok()` 静默吞掉）。
                // 这里把元素六字段规范成小写，与官方 `-dump` 重序列化形态一致。
                if let Some(sockopt) = ss.get_mut("sockopt").and_then(as_obj) {
                    if let Some(cs) = sockopt.get_mut("customSockopt") {
                        for item in objects(cs) {
                            if let Some(o) = as_obj(item) {
                                canon_keys(o, CUSTOM_SOCKOPT);
                            }
                        }
                    }
                }
            }
            // 批次 356：`settings` 及其结构体子对象（`portMap`/`headers`/`hosts` 是用户数据，不递归）。
            if let Some(st) = m.get_mut("settings").and_then(as_obj) {
                canon_keys(st, SETTINGS);
                for (sub, table) in [
                    ("fragment", FRAGMENT_CFG),
                    ("noise", NOISE_CFG),
                    ("response", RESPONSE_CFG),
                    ("default", &["level"][..]),
                ] {
                    if let Some(o) = st.get_mut(sub).and_then(as_obj) {
                        canon_keys(o, table);
                    }
                }
                for (sub, table) in [
                    ("noises", NOISE_CFG),
                    ("finalRules", FINAL_RULE_CFG),
                    ("peers", PEER_CFG),
                    ("fallbacks", FALLBACK_CFG),
                    ("vnext", REMOTE_CFG),
                    ("servers", REMOTE_CFG),
                    ("users", ACCOUNT_CFG),
                    ("clients", ACCOUNT_CFG),
                    ("accounts", ACCOUNT_CFG),
                    ("rules", DNS_OUT_RULE),
                ] {
                    if let Some(list) = st.get_mut(sub) {
                        for item in objects(list) {
                            if let Some(o) = as_obj(item) {
                                canon_keys(o, table);
                            }
                        }
                    }
                }
            }
        }
    }
    // `policy.levels.<n>` 的元素、`policy.system` 都是结构体。
    if let Some(policy) = root.get_mut("policy").and_then(as_obj) {
        if let Some(system) = policy.get_mut("system").and_then(as_obj) {
            canon_keys(system, SYSTEM_POLICY);
        }
    }
}

/// 把错误文案里 `Config.a.b.0.c` 这样的结构体路径按**输入里的键名**重新拼一遍
/// （官方 `encoding/json` 回显原文键，大小写保持用户写法）。键名匹配不到就保留原名。
pub fn recase_path(raw: &str, msg: &str) -> String {
    let Some(root) = parse(raw) else {
        return msg.to_string();
    };
    let Some(start) = msg.find("Config.") else {
        return msg.to_string();
    };
    let bytes = msg.as_bytes();
    let mut end = start;
    while end < bytes.len() {
        let c = bytes[end] as char;
        if c.is_ascii_alphanumeric() || c == '.' || c == '_' {
            end += 1;
        } else {
            break;
        }
    }
    // 结尾可能是路径后的句点，退回来。
    while end > start && bytes[end - 1] == b'.' {
        end -= 1;
    }
    let token = &msg[start..end];
    let mut node = &root;
    let mut out: Vec<String> = Vec::new();
    for (i, part) in token.split('.').enumerate() {
        if i == 0 {
            out.push(part.to_string());
            continue;
        }
        if let Kind::Array(items) = &node.kind {
            if let Ok(idx) = part.parse::<usize>() {
                if let Some(child) = items.get(idx) {
                    node = child;
                    out.push(part.to_string());
                    continue;
                }
            }
            out.push(part.to_string());
            continue;
        }
        let actual = key_of(node, part);
        if let Some(child) = field(node, &actual) {
            node = child;
        }
        out.push(actual);
    }
    format!("{}{}{}", &msg[..start], out.join("."), &msg[end..])
}

/// 官方 `json.UnmarshalTypeError.Offset`：标量是值末尾，复合值（`[`/`{`）是开括号之后
/// 一个字节（Go 在读到分隔符时就报类型不符，不再往里读）。
fn err_offset(n: &Node) -> usize {
    match n.kind {
        Kind::Leaf(_) => n.end,
        Kind::Array(_) | Kind::Object(_) => n.start + 1,
    }
}

fn kind_name(k: &Kind) -> &'static str {
    match k {
        Kind::Object(_) => "object",
        Kind::Array(_) => "array",
        Kind::Leaf(n) => n,
    }
}

/// 官方 `encoding/json` 的字段匹配：先精确，再大小写不敏感（批次 354）。
/// 因此 `PROTOCOL`/`RULES`/`PORT` 这类大写键与官方一样能被认出来。
fn field<'n>(node: &'n Node, key: &str) -> Option<&'n Node> {
    let Kind::Object(fields) = &node.kind else {
        return None;
    };
    fields
        .iter()
        .find(|f| f.key == key)
        .or_else(|| fields.iter().find(|f| f.key.eq_ignore_ascii_case(key)))
        .map(|f| &f.value)
}

/// 官方错误路径里回显的是**输入里写的键名**（`encoding/json` 在匹配到字段时
/// 记的是原文键）。这里按大小写不敏感找到实际键，找不到就退回规范名。
fn key_of(node: &Node, canonical: &str) -> String {
    if let Kind::Object(fields) = &node.kind {
        if let Some(f) = fields
            .iter()
            .find(|f| f.key.eq_ignore_ascii_case(canonical))
        {
            return f.key.clone();
        }
    }
    canonical.to_string()
}

fn is_null(n: &Node) -> bool {
    matches!(n.kind, Kind::Leaf("null"))
}

fn type_err(node: &Node, path: &str, go_type: &str, struct_prefix: bool) -> (usize, String) {
    (
        err_offset(node),
        format!(
            "json: cannot unmarshal {} into {}{} of type {}",
            kind_name(&node.kind),
            if struct_prefix {
                "Go struct field "
            } else {
                ""
            },
            path,
            go_type
        ),
    )
}

/// 数字字面量是否整型（Go 对 `5.5` 这类浮点会报 `number 5.5`）。
fn is_int_text(t: &str) -> bool {
    !t.contains('.') && !t.contains('e') && !t.contains('E')
}

fn kind_matches(raw: &str, n: &Node, expect: &str) -> bool {
    match expect {
        "string" => matches!(n.kind, Kind::Leaf("string")),
        "bool" => matches!(n.kind, Kind::Leaf("bool")),
        "array" => matches!(n.kind, Kind::Array(_)),
        "map" => matches!(n.kind, Kind::Object(_)),
        "int32" | "int64" => match n.kind {
            Kind::Leaf("number") => int_fits(&raw[n.start..n.end], expect),
            _ => false,
        },
        // 无符号整数：负数在 Go 的 `json.Unmarshal` 里同样是类型错（批次 279）。
        "uint8" | "uint16" | "uint32" | "uint64" => match n.kind {
            Kind::Leaf("number") => {
                let t = &raw[n.start..n.end];
                if !is_int_text(t) || t.starts_with('-') {
                    return false;
                }
                match expect {
                    "uint8" => t.parse::<u64>().map(|v| v <= 255).unwrap_or(false),
                    "uint16" => t.parse::<u64>().map(|v| v <= 65535).unwrap_or(false),
                    "uint32" => t
                        .parse::<u64>()
                        .map(|v| v <= u32::MAX as u64)
                        .unwrap_or(false),
                    // 超过 u64 的整数（如 2^64）在 Go 里也是 `of type uint64` 的类型错。
                    _ => t.parse::<u64>().is_ok(),
                }
            }
            _ => false,
        },
        _ => true,
    }
}

/// 整数字面量能否装进目标整型（越界为 Go 的 `UnmarshalTypeError`，不是语法错）。
fn int_fits(t: &str, go_type: &str) -> bool {
    if !is_int_text(t) {
        return false;
    }
    let Ok(v) = t.parse::<i128>() else {
        return false;
    };
    match go_type {
        "int32" => (i32::MIN as i128..=i32::MAX as i128).contains(&v),
        "int64" => (i64::MIN as i128..=i64::MAX as i128).contains(&v),
        _ => true,
    }
}

/// 与 `kind_name` 相同，但浮点数字带上字面量（`number 5.5`）。
/// Go `encoding/json` 报错里的值形态：整型目标带字面量（`number 2.5`）、无符号整型连整数也带。
fn go_kind_text(raw: &str, node: &Node, go_type: &str) -> String {
    match node.kind {
        Kind::Leaf("number") => {
            let t = &raw[node.start..node.end];
            // Go 只在目标是整数类型时把字面量带上（`number 2.5 into … of type int32`）；
            // 目标是 string/bool/… 时只报 `number`（批次 318）。
            let integer_target = go_type.starts_with("int") || go_type.starts_with("uint");
            // 越界整数官方也把值带出来（`number 2147483648 into … of type int32`）。
            let over = integer_target
                && !go_type.starts_with("uint")
                && is_int_text(t)
                && !int_fits(t, go_type);
            if integer_target && (!is_int_text(t) || go_type.starts_with("uint") || over) {
                format!("number {t}")
            } else {
                "number".to_string()
            }
        }
        _ => kind_name(&node.kind).to_string(),
    }
}

/// 整型目标专用：数字字面量一律连值带出（Go 对越界整数也报 `number 70000`）。
fn type_err_int(raw: &str, node: &Node, path: &str, go_type: &str) -> (usize, String) {
    let kind = match node.kind {
        Kind::Leaf("number") => format!("number {}", &raw[node.start..node.end]),
        _ => kind_name(&node.kind).to_string(),
    };
    (
        err_offset(node),
        format!("json: cannot unmarshal {kind} into Go struct field {path} of type {go_type}"),
    )
}

fn type_err_raw(raw: &str, node: &Node, path: &str, go_type: &str) -> (usize, String) {
    let kind = go_kind_text(raw, node, go_type);
    (
        err_offset(node),
        format!("json: cannot unmarshal {kind} into Go struct field {path} of type {go_type}"),
    )
}

fn string_list_field(
    raw: &str,
    parent: &Node,
    key: &str,
    path: &str,
    out: &mut Vec<(usize, String)>,
) {
    let Some(f) = field(parent, key).filter(|f| !is_null(f)) else {
        return;
    };
    match &f.kind {
        Kind::Array(items) => {
            for (i, it) in items.iter().enumerate() {
                if is_null(it) || matches!(it.kind, Kind::Leaf("string")) {
                    continue;
                }
                out.push((
                    err_offset(it),
                    format!(
                        "json: cannot unmarshal {} into {path}.{i} of type string",
                        kind_name(&it.kind)
                    ),
                ));
            }
        }
        _ => out.push(type_err_raw(raw, f, path, "[]string")),
    }
}

/// `log` / `api` / `stats` / `policy.system` / `burstObservatory` 的解码期类型错误（批次 250）。
pub fn misc_decode_error(raw: &str) -> Vec<(usize, String)> {
    let mut out: Vec<(usize, String)> = Vec::new();
    let Some(root) = parse(raw) else {
        return out;
    };
    if let Some(log) = field(&root, "log").filter(|n| matches!(n.kind, Kind::Object(_))) {
        for (k, gotype, expect) in [
            ("access", "string", "string"),
            ("error", "string", "string"),
            ("maskAddress", "string", "string"),
            ("dnsLog", "bool", "bool"),
        ] {
            if let Some(f) = field(log, k).filter(|f| !is_null(f)) {
                if !kind_matches(raw, f, expect) {
                    out.push(type_err_raw(raw, f, &format!("Config.log.{k}"), gotype));
                }
            }
        }
    }
    if let Some(api) = field(&root, "api").filter(|n| matches!(n.kind, Kind::Object(_))) {
        if let Some(f) = field(api, "tag").filter(|f| !is_null(f)) {
            if !matches!(f.kind, Kind::Leaf("string")) {
                out.push(type_err_raw(raw, f, "Config.api.tag", "string"));
            }
        }
        if let Some(f) = field(api, "listen").filter(|f| !is_null(f)) {
            if !matches!(f.kind, Kind::Leaf("string")) {
                out.push(type_err_raw(raw, f, "Config.api.listen", "string"));
            }
        }
        if let Some(f) = field(api, "services").filter(|f| !is_null(f)) {
            match &f.kind {
                Kind::Array(items) => {
                    for (i, it) in items.iter().enumerate() {
                        if is_null(it) || matches!(it.kind, Kind::Leaf("string")) {
                            continue;
                        }
                        out.push((
                            err_offset(it),
                            format!(
                                "json: cannot unmarshal {} into Config.api.services.{i} of type string",
                                kind_name(&it.kind)
                            ),
                        ));
                    }
                }
                _ => out.push(type_err_raw(raw, f, "Config.api.services", "[]string")),
            }
        }
    }
    if let Some(f) = field(&root, "stats").filter(|f| !is_null(f)) {
        if !matches!(f.kind, Kind::Object(_)) {
            out.push(type_err_raw(raw, f, "Config.stats", "conf.StatsConfig"));
        }
    }
    if let Some(p) = field(&root, "policy").filter(|n| matches!(n.kind, Kind::Object(_))) {
        if let Some(f) = field(p, "system").filter(|f| !is_null(f)) {
            if !matches!(f.kind, Kind::Object(_)) {
                out.push(type_err_raw(
                    raw,
                    f,
                    "Config.policy.system",
                    "conf.SystemPolicy",
                ));
            } else if let Kind::Object(sf) = &f.kind {
                for k in [
                    "statsInboundUplink",
                    "statsInboundDownlink",
                    "statsOutboundUplink",
                    "statsOutboundDownlink",
                ] {
                    if let Some(g) = sf
                        .iter()
                        .find(|g| g.key.eq_ignore_ascii_case(k))
                        .filter(|g| !is_null(&g.value))
                    {
                        if !kind_matches(raw, &g.value, "bool") {
                            out.push(type_err_raw(
                                raw,
                                &g.value,
                                &format!("Config.policy.system.{k}"),
                                "bool",
                            ));
                        }
                    }
                }
            }
        }
    }
    if let Some(b) = field(&root, "burstObservatory").filter(|f| !is_null(f)) {
        if !matches!(b.kind, Kind::Object(_)) {
            out.push(type_err_raw(
                raw,
                b,
                "Config.burstObservatory",
                "conf.BurstObservatoryConfig",
            ));
        } else {
            string_list_field(
                raw,
                b,
                "subjectSelector",
                "Config.burstObservatory.subjectSelector",
                &mut out,
            );
            if let Kind::Object(bf) = &b.kind {
                if let Some(f) = bf
                    .iter()
                    .find(|f| f.key.eq_ignore_ascii_case("pingConfig"))
                    .filter(|f| !is_null(&f.value))
                {
                    match &f.value.kind {
                        Kind::Object(inner) => {
                            // 官方 `HealthCheckSettings` 的 string 字段在解码期逐个报类型错，
                            // 路径用 json tag 名（`httpMethod` 等）。
                            for k in ["destination", "connectivity", "httpMethod", "outboundTag"] {
                                if let Some(g) = inner
                                    .iter()
                                    .find(|g| g.key.eq_ignore_ascii_case(k))
                                    .filter(|g| !is_null(&g.value))
                                {
                                    if !matches!(g.value.kind, Kind::Leaf("string")) {
                                        out.push(type_err_raw(
                                            raw,
                                            &g.value,
                                            &format!("Config.burstObservatory.pingConfig.{k}"),
                                            "string",
                                        ));
                                    }
                                }
                            }
                        }
                        _ => out.push(type_err_raw(
                            raw,
                            &f.value,
                            "Config.burstObservatory.pingConfig",
                            "conf.HealthCheckSettings",
                        )),
                    }
                }
            }
        }
    }
    if let Some(o) = field(&root, "observatory").filter(|f| !is_null(f)) {
        if !matches!(o.kind, Kind::Object(_)) {
            out.push(type_err_raw(
                raw,
                o,
                "Config.observatory",
                "conf.ObservatoryConfig",
            ));
        } else {
            string_list_field(
                raw,
                o,
                "subjectSelector",
                "Config.observatory.subjectSelector",
                &mut out,
            );
            for (k, go, is_str) in [
                ("probeUrl", "string", true),
                ("enableConcurrency", "bool", false),
            ] {
                if let Some(f) = field(o, k).filter(|f| !is_null(f)) {
                    let ok = if is_str {
                        matches!(f.kind, Kind::Leaf("string"))
                    } else {
                        matches!(f.kind, Kind::Leaf("bool"))
                    };
                    if !ok {
                        out.push(type_err_raw(raw, f, &format!("Config.observatory.{k}"), go));
                    }
                }
            }
        }
    }
    out
}

/// `dns` 顶层字段与 `routing.balancers` 的解码期错误（批次 249）。
/// 返回 (pos, char_override, use_doc, msg)，交由 `Config::load` 统一取最小位置。
pub fn dns_routing_decode_error(raw: &str) -> Vec<(usize, Option<u32>, bool, String)> {
    let mut out: Vec<(usize, Option<u32>, bool, String)> = Vec::new();
    let Some(root) = parse(raw) else {
        return out;
    };
    if let Some(dns) = field(&root, "dns").filter(|n| matches!(n.kind, Kind::Object(_))) {
        for (k, gotype, expect) in [
            ("tag", "string", "string"),
            ("disableCache", "bool", "bool"),
            ("disableFallback", "bool", "bool"),
            ("queryStrategy", "string", "string"),
            ("enableParallelQuery", "bool", "bool"),
            ("useSystemHosts", "bool", "bool"),
            ("script", "string", "string"),
        ] {
            if let Some(f) = field(dns, k).filter(|f| !is_null(f)) {
                if !kind_matches(raw, f, expect) {
                    out.push((
                        err_offset(f),
                        None,
                        true,
                        type_err_raw(raw, f, &format!("Config.dns.{k}"), gotype).1,
                    ));
                }
            }
        }
        // `clientIP` 走地址解析：`at line 1 char 1` 固定，无 `Config` 路径。
        // `clientIp`（NameServerConfig 以外的大写变体见下）同属 `*Address`，文案一致。
        for key in ["clientIP", "clientIp"] {
            if let Some(f) = field(dns, key).filter(|f| !is_null(f)) {
                if !matches!(f.kind, Kind::Leaf("string")) {
                    out.push((
                    0,
                    Some(addr_char(raw, f)),
                    false,
                    format!(
                        "infra/conf: invalid address: {} > json: cannot unmarshal {} into Go value of type string",
                        &raw[f.start..f.end],
                        kind_name(&f.kind)
                    ),
                ));
                }
            }
        }
        // `hosts`：非对象时 char 是「该 token 的长度」（标量）或 1（数组）；值非法时无 at。
        if let Some(f) = field(dns, "hosts").filter(|f| !is_null(f)) {
            if !matches!(f.kind, Kind::Object(_)) {
                let c = match f.kind {
                    Kind::Array(_) => 1,
                    _ => (f.end - f.start).min(u32::MAX as usize) as u32,
                };
                out.push((
                    0,
                    Some(c),
                    false,
                    format!(
                        "infra/conf: invalid DNS hosts > json: cannot unmarshal {} into Go value of type map[string]*conf.HostAddress",
                        kind_name(&f.kind)
                    ),
                ));
            } else if let Kind::Object(entries) = &f.kind {
                for e in entries {
                    let ok = match &e.value.kind {
                        Kind::Leaf("string") | Kind::Leaf("null") => true,
                        // `[]string` 里 `null` 解成空串（批次 319）
                        Kind::Array(it) => it
                            .iter()
                            .all(|x| is_null(x) || matches!(x.kind, Kind::Leaf("string"))),
                        _ => false,
                    };
                    if !ok {
                        out.push((
                            0,
                            None,
                            false,
                            "infra/conf: invalid DNS hosts > infra/conf: invalid address"
                                .to_string(),
                        ));
                        break;
                    }
                }
            }
        }
    }
    if let Some(rt) = field(&root, "routing").filter(|n| matches!(n.kind, Kind::Object(_))) {
        if let Some(f) = field(rt, "domainStrategy").filter(|f| !is_null(f)) {
            if !matches!(f.kind, Kind::Leaf("string")) {
                out.push((
                    err_offset(f),
                    None,
                    true,
                    type_err_raw(raw, f, "Config.routing.domainStrategy", "string").1,
                ));
            }
        }
        if let Some(f) = field(rt, "script").filter(|f| !is_null(f)) {
            if !matches!(f.kind, Kind::Leaf("string")) {
                out.push((
                    err_offset(f),
                    None,
                    true,
                    type_err_raw(raw, f, "Config.routing.script", "string").1,
                ));
            }
        }
        if let Some(f) = field(rt, "balancers").filter(|f| !is_null(f)) {
            match &f.kind {
                Kind::Array(items) => {
                    for (i, it) in items.iter().enumerate() {
                        // 元素不是对象：官方报 `into Config.routing.balancers.{i} of type conf.BalancingRule`
                        // （没有 `Go struct field` 前缀，批次 353）。
                        if !is_null(it) && !matches!(it.kind, Kind::Object(_)) {
                            out.push((
                                err_offset(it),
                                None,
                                true,
                                format!(
                                    "json: cannot unmarshal {} into Config.routing.balancers.{i} of type conf.BalancingRule",
                                    kind_name(&it.kind)
                                ),
                            ));
                            continue;
                        }
                        let Kind::Object(ef) = &it.kind else {
                            continue;
                        };
                        if let Some(t) = ef
                            .iter()
                            .find(|x| x.key.eq_ignore_ascii_case("tag"))
                            .filter(|x| !is_null(&x.value))
                        {
                            if !matches!(t.value.kind, Kind::Leaf("string")) {
                                out.push((
                                    err_offset(&t.value),
                                    None,
                                    true,
                                    type_err_raw(
                                        raw,
                                        &t.value,
                                        &format!("Config.routing.balancers.{i}.tag"),
                                        "string",
                                    )
                                    .1,
                                ));
                            }
                        }
                        if let Some(se) = ef
                            .iter()
                            .find(|x| x.key.eq_ignore_ascii_case("selector"))
                            .filter(|x| !is_null(&x.value))
                        {
                            // `[]string` 里的 `null` 解成空串（批次 319/320）
                            // 官方 `StringList.UnmarshalJSON` 同时接受裸字符串（当单元素列表）
                            let ok = matches!(se.value.kind, Kind::Leaf("string"))
                                || matches!(&se.value.kind, Kind::Array(it)
                                    if it
                                        .iter()
                                        .all(|x| is_null(x) || matches!(x.kind, Kind::Leaf("string"))));
                            if !ok {
                                out.push((
                                    err_offset(&se.value),
                                    None,
                                    false,
                                    format!(
                                        "infra/conf: unknown format of a string list: {}",
                                        &raw[se.value.start..se.value.end]
                                    ),
                                ));
                            }
                        }
                    }
                }
                _ => out.push((
                    err_offset(f),
                    None,
                    true,
                    type_err_raw(raw, f, "Config.routing.balancers", "[]*conf.BalancingRule").1,
                )),
            }
        }
    }
    out
}

/// 官方指针形态的 `Int32Range` 字段在解码期就校验，`-test` 与 `-dump` 共用
/// `serial.DecodeJSONConfig`。本仓 `-test` 走 typed `Config` 解码能撞上，`-dump` 只解
/// `Value`，所以按这些键名定点补一次（键名大小写不敏感，与 `encoding/json` 一致）。
///
/// 合法形态：数字（i32 范围内）或字符串（`"114"`、`""`、`"-114-514"`、`"1-2"`、
/// 反序的 `"200-100"` 也合法——官方 `ensureOrder` 会自己排）。其余报
/// `infra/conf: Invalid integer range, expected either string of form "1-2" or plain integer.`
/// 把 AST 节点按官方 `json.Indent` 的口径重排空白：4 空格一级缩进，
/// 但所有 token（键名、字符串、数字、`true/false/null`）用**输入原文切片**，
/// 因此重复键、数字指数写法（`1e999`、大写 `E`）、字符串转义序列都原样保留。
///
/// `indent` 是该值首行之前的缩进层级（首行不加缩进，由调用方拼）。
pub fn reprint_pretty(raw: &str, node: &Node, indent: usize) -> String {
    let mut out = String::new();
    write_node(raw, node, indent, &mut out);
    out
}

fn write_node(raw: &str, node: &Node, indent: usize, out: &mut String) {
    match &node.kind {
        Kind::Leaf(_) => out.push_str(raw.get(node.start..node.end).unwrap_or("null")),
        Kind::Array(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push_str("[\n");
            for (i, it) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(",\n");
                }
                out.push_str(&" ".repeat(indent + 4));
                write_node(raw, it, indent + 4, out);
            }
            out.push('\n');
            out.push_str(&" ".repeat(indent));
            out.push(']');
        }
        Kind::Object(fields) => {
            if fields.is_empty() {
                out.push_str("{}");
                return;
            }
            out.push_str("{\n");
            for (i, f) in fields.iter().enumerate() {
                if i > 0 {
                    out.push_str(",\n");
                }
                out.push_str(&" ".repeat(indent + 4));
                out.push_str(raw.get(f.key_start..f.key_end).unwrap_or("\"\""));
                out.push_str(": ");
                write_node(raw, &f.value, indent + 4, out);
            }
            out.push('\n');
            out.push_str(&" ".repeat(indent));
            out.push('}');
        }
    }
}

/// `inbounds[]` 里重复 `port` 键的合并结果。官方 `PortList.UnmarshalJSON` 对每个同名键
/// 依次 append 区间，所以 `"port": 10800, "port": 10801` 变成 `"10800,10801"`。
/// 这里返回 (数组下标, 合并后的输出文本)；有任一段看不懂就跳过该元素（保守回退）。
pub fn inbound_port_appends(raw: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let Some(root) = parse(raw) else {
        return out;
    };
    let Kind::Object(fields) = &root.kind else {
        return out;
    };
    let Some(inb) = fields
        .iter()
        .find(|f| f.key.eq_ignore_ascii_case("inbounds"))
    else {
        return out;
    };
    let Kind::Array(items) = &inb.value.kind else {
        return out;
    };
    for (i, item) in items.iter().enumerate() {
        let Kind::Object(fs) = &item.kind else {
            continue;
        };
        let ports: Vec<&Field> = fs
            .iter()
            .filter(|f| f.key.eq_ignore_ascii_case("port"))
            .collect();
        // 只有一个 port 键时走原有的 `norm_port`（它已对齐单值语义）。
        if ports.len() < 2 {
            continue;
        }
        let mut segs: Vec<(u64, u64)> = Vec::new();
        let mut ok = true;
        for f in ports {
            let text = raw.get(f.value.start..f.value.end).unwrap_or("");
            if !append_port(text, &mut segs) {
                ok = false;
                break;
            }
        }
        if ok && !segs.is_empty() {
            out.push((i, render_port_segs(&segs)));
        }
    }
    out
}

/// 把一处 `port` 原文按 `PortList` 语义追加到区间表。数字 `0` 不追加（官方按
/// `number != 0` 判断）；字符串按逗号切分后逐段追加，`"null"` 解成 `{0,0}`。
fn append_port(text: &str, segs: &mut Vec<(u64, u64)>) -> bool {
    let t = text.trim();
    if let Some(inner) = t.strip_prefix('"').and_then(|x| x.strip_suffix('"')) {
        if inner.trim().is_empty() {
            return true;
        }
        for part in inner.split(',') {
            if !append_port_one(part.trim(), segs) {
                return false;
            }
        }
        return true;
    }
    match t.parse::<u64>() {
        Ok(n) => {
            if n != 0 {
                segs.push((n, n));
            }
            true
        }
        Err(_) => false,
    }
}

fn append_port_one(t: &str, segs: &mut Vec<(u64, u64)>) -> bool {
    if t.is_empty() {
        return true;
    }
    if t == "null" {
        segs.push((0, 0));
        return true;
    }
    if let Some((a, b)) = t.split_once('-') {
        if let (Ok(x), Ok(y)) = (a.trim().parse::<u64>(), b.trim().parse::<u64>()) {
            segs.push((x, y));
            return true;
        }
    }
    match t.parse::<u64>() {
        Ok(n) => {
            segs.push((n, n));
            true
        }
        Err(_) => false,
    }
}

/// `PortList` 的输出形态：逐段输出（同端口就一个数字，否则 `a-b`），逗号连接。
fn render_port_segs(segs: &[(u64, u64)]) -> String {
    segs.iter()
        .map(|(a, b)| {
            if a == b {
                a.to_string()
            } else {
                format!("{a}-{b}")
            }
        })
        .collect::<Vec<_>>()
        .join(",")
}

/// 取 `routing.rules` 每个元素的原文保真回显（元素首行前的 12 空格缩进由调用方拼）。
/// 官方 `RoutingConfig.RuleList` 是 `[]json.RawMessage`，dump 时整段原样回显。
pub fn routing_rules_reprint(raw: &str) -> Option<Vec<String>> {
    let root = parse(raw)?;
    let Kind::Object(fields) = &root.kind else {
        return None;
    };
    // 官方 `Config.routing.RULES` 是 `[]json.RawMessage`：重复键时 `encoding/json`
    // 第二段解码会先截断再 append，即**最后一次出现**的数组胜出（`routing` 自身重复键
    // 也按字段合并，只有出现 `rules` 的那段才覆盖）。
    let mut found: Option<Vec<String>> = None;
    for routing in fields.iter().filter(|f| f.key == "routing") {
        let Kind::Object(rfields) = &routing.value.kind else {
            return None;
        };
        for rules in rfields.iter().filter(|f| f.key == "rules") {
            let Kind::Array(items) = &rules.value.kind else {
                return None;
            };
            found = Some(items.iter().map(|n| reprint_pretty(raw, n, 12)).collect());
        }
    }
    found
}

pub fn int_range_decode_error(raw: &str) -> Option<String> {
    const KEYS: [&str; 8] = [
        "xPaddingBytes",
        "scMaxEachPostBytes",
        "scMinPostsIntervalMs",
        "cMaxReuseTimes",
        "maxConcurrency",
        "maxConnections",
        "hMaxRequestTimes",
        "hMaxReusableSecs",
    ];
    let root = parse(raw)?;
    fn walk(n: &Node, keys: &[&str], raw: &str) -> Option<String> {
        match &n.kind {
            Kind::Object(entries) => {
                for f in entries {
                    let hit = keys.iter().any(|k| f.key.eq_ignore_ascii_case(k));
                    if hit && !matches!(f.value.kind, Kind::Leaf("null")) {
                        let text = raw.get(f.value.start..f.value.end).unwrap_or("");
                        let ok = match &f.value.kind {
                            Kind::Leaf("string") => {
                                let inner = text
                                    .strip_prefix('"')
                                    .and_then(|t| t.strip_suffix('"'))
                                    .unwrap_or(text);
                                crate::config::parse_range_string(inner).is_some()
                            }
                            Kind::Leaf("number") => text
                                .parse::<i64>()
                                .map(|v| (i32::MIN as i64..=i32::MAX as i64).contains(&v))
                                .unwrap_or(false),
                            // 对象 / 数组 / 布尔：官方先试 string 再试 int32，都失败。
                            _ => false,
                        };
                        if !ok {
                            return Some(crate::config::INVALID_INT_RANGE.to_string());
                        }
                    }
                    if let Some(e) = walk(&f.value, keys, raw) {
                        return Some(e);
                    }
                }
                None
            }
            Kind::Array(items) => items.iter().find_map(|i| walk(i, keys, raw)),
            Kind::Leaf(_) => None,
        }
    }
    walk(&root, &KEYS, raw)
}

/// `Config` 顶层与常见子字段的解码期类型错误（官方 `serial.DecodeJSONConfig` 的
/// `json.UnmarshalTypeError`）。前缀口径与实测一致：
/// - 顶层/嵌套 struct 字段：`Go struct field Config.<path>`；
/// - 数组元素：`Config.inbounds.0`（**没有** `Go struct field `）；
/// - `null` 一律放行（Go 零值 / nil slice）。
pub fn schema_decode_error(raw: &str) -> Option<(usize, String)> {
    let root = parse(raw)?;
    if !matches!(root.kind, Kind::Object(_)) {
        return None;
    }
    let mut errs: Vec<(usize, String)> = Vec::new();

    if let Some(n) = field(&root, "log").filter(|n| !is_null(n)) {
        if !matches!(n.kind, Kind::Object(_)) {
            errs.push(type_err(n, "Config.log", "conf.LogConfig", true));
        } else if let Kind::Object(entries) = &n.kind {
            // 官方标签是 `logLevel`，`encoding/json` 键名大小写不敏感，错误路径里的键名
            // 取的是**输入里写的那个**（批次 353：`logLevel`/`LOGLEVEL` 都要认）。
            for e in entries {
                if !e.key.eq_ignore_ascii_case("loglevel") || is_null(&e.value) {
                    continue;
                }
                if !matches!(e.value.kind, Kind::Leaf("string")) {
                    errs.push(type_err(
                        &e.value,
                        &format!("Config.log.{}", e.key),
                        "string",
                        true,
                    ));
                }
            }
        }
    }

    // `env`（`EnvConfig = map[string]string`）：非对象报 `conf.EnvConfig`，值非字符串
    // 报 `Config.env.<key>`（官方 `encoding/json` 的 map 元素路径用**实际键名**；
    // 早期误判成固定的 `.vars`，是因为当时探测用的键恰好叫 `vars`）。
    if let Some(n) = field(&root, "env").filter(|n| !is_null(n)) {
        if !matches!(n.kind, Kind::Object(_)) {
            errs.push(type_err(n, "Config.env", "conf.EnvConfig", true));
        } else if let Kind::Object(entries) = &n.kind {
            for e in entries {
                if is_null(&e.value) || matches!(e.value.kind, Kind::Leaf("string")) {
                    continue;
                }
                errs.push(type_err(
                    &e.value,
                    &format!("Config.env.{}", e.key),
                    "string",
                    true,
                ));
            }
        }
    }

    for (key, go_elem) in [
        ("inbounds", "conf.InboundDetourConfig"),
        ("outbounds", "conf.OutboundDetourConfig"),
    ] {
        let Some(n) = field(&root, key).filter(|n| !is_null(n)) else {
            continue;
        };
        let slice_type = if key == "inbounds" {
            "[]conf.InboundDetourConfig"
        } else {
            "[]conf.OutboundDetourConfig"
        };
        let Kind::Array(items) = &n.kind else {
            errs.push(type_err(n, &format!("Config.{key}"), slice_type, true));
            continue;
        };
        for (i, item) in items.iter().enumerate() {
            if is_null(item) {
                continue;
            }
            if !matches!(item.kind, Kind::Object(_)) {
                errs.push(type_err(item, &format!("Config.{key}.{i}"), go_elem, false));
                continue;
            }
            if let Some(p) = field(item, "protocol").filter(|p| !is_null(p)) {
                if !matches!(p.kind, Kind::Leaf("string")) {
                    errs.push(type_err(
                        p,
                        &format!("Config.{key}.{i}.protocol"),
                        "string",
                        true,
                    ));
                }
            }
            if let Some(v) = field(item, "tag").filter(|v| !is_null(v)) {
                if !matches!(v.kind, Kind::Leaf("string")) {
                    errs.push(type_err(
                        v,
                        &format!("Config.{key}.{i}.tag"),
                        "string",
                        true,
                    ));
                }
            }
            if key == "outbounds" {
                for fname in ["sendThrough", "targetStrategy"] {
                    if let Some(v) = field(item, fname).filter(|v| !is_null(v)) {
                        if !matches!(v.kind, Kind::Leaf("string")) {
                            errs.push(type_err(
                                v,
                                &format!("Config.outbounds.{i}.{fname}"),
                                "string",
                                true,
                            ));
                        }
                    }
                }
            }
            if let Some(v) = field(item, "streamSettings").filter(|v| !is_null(v)) {
                if !matches!(v.kind, Kind::Object(_)) {
                    errs.push(type_err(
                        v,
                        &format!("Config.{key}.{i}.streamSettings"),
                        "conf.StreamConfig",
                        true,
                    ));
                } else if let Some(ms) = field(v, "masqueSettings").filter(|n| !is_null(n)) {
                    // 官方 `conf.MasqueWarpConfig`：`privateKey`/`publicKey` 是 string，
                    // `address` 是 `[]string`（元素报错不带 `Go struct field`）。
                    if matches!(ms.kind, Kind::Object(_)) {
                        if let Some(w) = field(ms, "warp").filter(|n| !is_null(n)) {
                            let path =
                                format!("Config.{key}.{i}.streamSettings.masqueSettings.warp");
                            if !matches!(w.kind, Kind::Object(_)) {
                                errs.push(type_err(w, &path, "conf.MasqueWarpConfig", true));
                            } else if let Kind::Object(wf) = &w.kind {
                                for g in wf {
                                    match g.key.as_str() {
                                        "privateKey" | "publicKey" => {
                                            if !is_null(&g.value)
                                                && !matches!(g.value.kind, Kind::Leaf("string"))
                                            {
                                                errs.push(type_err(
                                                    &g.value,
                                                    &format!("{path}.{}", g.key),
                                                    "string",
                                                    true,
                                                ));
                                            }
                                        }
                                        "address" => {
                                            if is_null(&g.value) {
                                                continue;
                                            }
                                            if let Kind::Array(parts) = &g.value.kind {
                                                for (j, one) in parts.iter().enumerate() {
                                                    if is_null(one)
                                                        || matches!(one.kind, Kind::Leaf("string"))
                                                    {
                                                        continue;
                                                    }
                                                    errs.push((
                                                        err_offset(one),
                                                        format!(
                                                            "json: cannot unmarshal {} into {path}.address.{j} of type string",
                                                            kind_name(&one.kind)
                                                        ),
                                                    ));
                                                }
                                            } else {
                                                errs.push(type_err(
                                                    &g.value,
                                                    &format!("{path}.address"),
                                                    "[]string",
                                                    true,
                                                ));
                                            }
                                        }
                                        _ => {}
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if key == "inbounds" {
                if let Some(v) = field(item, "sniffing").filter(|v| !is_null(v)) {
                    if !matches!(v.kind, Kind::Object(_)) {
                        errs.push(type_err(
                            v,
                            &format!("Config.inbounds.{i}.sniffing"),
                            "conf.SniffingConfig",
                            true,
                        ));
                    } else {
                        if let Some(e) = field(v, "enabled").filter(|e| !is_null(e)) {
                            if !matches!(e.kind, Kind::Leaf("bool")) {
                                errs.push(type_err(
                                    e,
                                    &format!("Config.inbounds.{i}.sniffing.enabled"),
                                    "bool",
                                    true,
                                ));
                            }
                        }
                        for k in ["destOverride", "domainsExcluded", "ipsExcluded"] {
                            if let Some(f) = field(v, k).filter(|f| !is_null(f)) {
                                // 同上：裸字符串等价于单元素列表；`null` 元素解成空串。
                                let ok = matches!(f.kind, Kind::Leaf("string"))
                                    || matches!(&f.kind, Kind::Array(items)
                                        if items.iter().all(|x| is_null(x) || matches!(x.kind, Kind::Leaf("string"))));
                                if !ok {
                                    errs.push((
                                        err_offset(f),
                                        format!(
                                            "infra/conf: unknown format of a string list: {}",
                                            &raw[f.start..f.end]
                                        ),
                                    ));
                                }
                            }
                        }
                        for k in ["metadataOnly", "routeOnly"] {
                            if let Some(f) = field(v, k).filter(|f| !is_null(f)) {
                                if !matches!(f.kind, Kind::Leaf("bool")) {
                                    errs.push(type_err(
                                        f,
                                        &format!("Config.inbounds.{i}.sniffing.{k}"),
                                        "bool",
                                        true,
                                    ));
                                }
                            }
                        }
                    }
                }
            } else if let Some(v) = field(item, "mux").filter(|v| !is_null(v)) {
                if !matches!(v.kind, Kind::Object(_)) {
                    errs.push(type_err(
                        v,
                        &format!("Config.outbounds.{i}.mux"),
                        "conf.MuxConfig",
                        true,
                    ));
                } else {
                    if let Some(e) = field(v, "enabled").filter(|e| !is_null(e)) {
                        if !matches!(e.kind, Kind::Leaf("bool")) {
                            errs.push(type_err(
                                e,
                                &format!("Config.outbounds.{i}.mux.enabled"),
                                "bool",
                                true,
                            ));
                        }
                    }
                    for mk in ["concurrency", "xudpConcurrency"] {
                        let Some(c) = field(v, mk).filter(|c| !is_null(c)) else {
                            continue;
                        };
                        // 官方是 `int16`：浮点与越界都报 `number <字面量>`（批次 330）
                        if !int16_ok(raw, c) {
                            errs.push(type_err_int(
                                raw,
                                c,
                                &format!("Config.outbounds.{i}.mux.{mk}"),
                                "int16",
                            ));
                        }
                    }
                    if let Some(f) = field(v, "xudpProxyUDP443").filter(|f| !is_null(f)) {
                        if !matches!(f.kind, Kind::Leaf("string")) {
                            errs.push(type_err(
                                f,
                                &format!("Config.outbounds.{i}.mux.xudpProxyUDP443"),
                                "string",
                                true,
                            ));
                        }
                    }
                }
            }
        }
    }

    if let Some(n) = field(&root, "routing").filter(|n| !is_null(n)) {
        if !matches!(n.kind, Kind::Object(_)) {
            errs.push(type_err(n, "Config.routing", "conf.RouterConfig", true));
        } else if let Some(v) = field(n, "rules").filter(|v| !is_null(v)) {
            if !matches!(v.kind, Kind::Array(_)) {
                errs.push(type_err(
                    v,
                    "Config.routing.rules",
                    "[]jsontext.Value",
                    true,
                ));
            }
        }
    }

    if let Some(n) = field(&root, "dns").filter(|n| !is_null(n)) {
        if !matches!(n.kind, Kind::Object(_)) {
            errs.push(type_err(n, "Config.dns", "conf.DNSConfig", true));
        } else if let Some(v) = field(n, "servers").filter(|v| !is_null(v)) {
            if !matches!(v.kind, Kind::Array(_)) {
                errs.push(type_err(
                    v,
                    "Config.dns.servers",
                    "[]*conf.NameServerConfig",
                    true,
                ));
            }
        }
    }

    errs.into_iter().min_by_key(|(pos, _)| *pos)
}

enum TErr {
    /// Go json 包的错误：文本 + 片段内 1-based 字节位置
    Json(String, u32),
    /// common/net 的范围错误：只有 token
    Range(String),
}

fn scan_number(seg: &str) -> Result<u64, TErr> {
    let b = seg.as_bytes();
    if b.is_empty() {
        return Ok(0);
    }
    let mut i = 0usize;
    let neg = b[0] == b'-';
    if neg {
        i += 1;
        if i >= b.len() {
            return Err(TErr::Json(
                "invalid character '-' looking for beginning of value".into(),
                i as u32,
            ));
        }
    }
    if !b[i].is_ascii_digit() {
        return Err(TErr::Json(
            format!(
                "invalid character '{}' looking for beginning of value",
                go_rune_lit(b[i])
            ),
            (i + 1) as u32,
        ));
    }
    if b[i] == b'0' && i + 1 < b.len() && b[i + 1].is_ascii_digit() {
        return Err(TErr::Json(
            format!(
                "invalid character '{}' after top-level value",
                go_rune_lit(b[i + 1])
            ),
            (i + 2) as u32,
        ));
    }
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    let mut float = false;
    if i < b.len() && b[i] == b'.' {
        float = true;
        i += 1;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
    }
    if i < b.len() && (b[i] == b'e' || b[i] == b'E') {
        float = true;
        i += 1;
        if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
            i += 1;
        }
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
    }
    if i < b.len() {
        return Err(TErr::Json(
            format!("invalid character '{}' after top-level value", b[i] as char),
            (i + 1) as u32,
        ));
    }
    if float || neg {
        return Err(TErr::Json(
            format!("json: cannot unmarshal number {seg} into Go value of type uint32"),
            i as u32,
        ));
    }
    let n: u64 = seg.parse().unwrap_or(u64::MAX);
    if n > u32::MAX as u64 {
        return Err(TErr::Json(
            format!("json: cannot unmarshal number {seg} into Go value of type uint32"),
            i as u32,
        ));
    }
    Ok(n)
}

/// 官方 `platform.EnvFlag.GetValue`：先按原名查，再按 `NormalizeEnvName`
/// （`strings.ToUpper(strings.TrimSpace(name))` 且 `.` 换成 `_`）查，都没有就是空串。
fn env_flag_value(name: &str) -> String {
    if let Ok(v) = std::env::var(name) {
        return v;
    }
    let alt = name.trim().to_uppercase().replace('.', "_");
    if !alt.is_empty() {
        if let Ok(v) = std::env::var(&alt) {
            return v;
        }
    }
    String::new()
}

/// Go `fmt` 的 `%q` 对单个字节/rune 的转义表（不含外层引号）。`encoding/json` 的
/// `invalid character %q ...` 就用它，控制字符会写成 `\x00` 这类短转义。
fn go_rune_lit(c: u8) -> String {
    match c {
        b'\'' => "\\'".to_string(),
        b'\\' => "\\\\".to_string(),
        0x07 => "\\a".to_string(),
        0x08 => "\\b".to_string(),
        b'\t' => "\\t".to_string(),
        b'\n' => "\\n".to_string(),
        0x0b => "\\v".to_string(),
        0x0c => "\\f".to_string(),
        b'\r' => "\\r".to_string(),
        c if c < 0x20 || c == 0x7f => format!("\\x{c:02x}"),
        c => (c as char).to_string(),
    }
}

/// JSON 字符串体（不含外层引号）的转义还原。官方 `PortList.UnmarshalJSON` 先把字节
/// `json.Unmarshal` 成 `string`，后续拆段用的都是**还原后**的文本（`"\\u0000"` 取到 NUL）。
fn json_unescape(body: &str) -> String {
    let mut out = String::new();
    let mut it = body.chars().peekable();
    while let Some(c) = it.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match it.next() {
            Some('"') => out.push('"'),
            Some('\\') => out.push('\\'),
            Some('/') => out.push('/'),
            Some('b') => out.push('\u{8}'),
            Some('f') => out.push('\u{c}'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('u') => {
                let mut hex = String::new();
                for _ in 0..4 {
                    match it.next() {
                        Some(h) => hex.push(h),
                        None => break,
                    }
                }
                match u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32) {
                    Some(ch) => out.push(ch),
                    None => {
                        out.push_str("\\u");
                        out.push_str(&hex);
                    }
                }
            }
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    out
}

/// 单段（不含逗号）的 PortRange 解析，返回官方外层文案 + 内层文案 + 可选 char。
///
/// 官方 `PortList.UnmarshalJSON` 对含 `env:` 的段走 `parseStringPort`（`env:` 先解析成
/// 环境变量值，再按 `-` 拆区间，每段用 `PortFromString`），外层文案固定是
/// `invalid port range: <原段>`；其余段走 `parseIntPort`（JSON 解 `uint32`）。
fn parse_port_seg(seg: &str) -> Result<(), (String, String, Option<u32>)> {
    if let Some(rest) = seg.strip_prefix("env:") {
        let resolved = env_flag_value(rest);
        return parse_string_port(&resolved)
            .map_err(|inner| (format!("invalid port range: {seg}"), inner, None));
    }
    parse_port_seg_literal(seg)
}

/// 官方 `parseStringPort` 的错误口径：`PortFromString` 对非数字 / 越界 / 空串 / 含 `-`
/// 一律报 `common/net: invalid port range: <该段>`。
fn parse_string_port(resolved: &str) -> Result<(), String> {
    let bad = |part: &str| format!("common/net: invalid port range: {part}");
    let mut it = resolved.splitn(2, '-');
    let first = it.next().unwrap_or("");
    match it.next() {
        None => {
            // `resolved` 为空串时 `PortFromString("")` 同样失败，内层文案是空段。
            port_from_string(first).ok_or_else(|| bad(first))?;
            Ok(())
        }
        Some(second) => {
            port_from_string(first).ok_or_else(|| bad(first))?;
            port_from_string(second).ok_or_else(|| bad(second))?;
            Ok(())
        }
    }
}

/// 官方 `common/net.PortFromString`：`strconv.Atoi` + 0..=65535 区间，失败即 None。
fn port_from_string(s: &str) -> Option<u16> {
    if s.contains('-') {
        return None;
    }
    s.parse::<i64>()
        .ok()
        .filter(|n| (0..=65535).contains(n))
        .map(|n| n as u16)
}

/// 不含 `env:` 的单段：官方走 `parseIntPort`（`json.Unmarshal` 到 `uint32`）。
fn parse_port_seg_literal(seg: &str) -> Result<(), (String, String, Option<u32>)> {
    if seg.is_empty() {
        return Ok(());
    }
    // 官方单段用 `parseIntPort`（`json.Unmarshal` 到 uint32）：字面量 `null` 解成 0，
    // 于是 `"port": "null"` 是合法的（`-dump` 里显示 0）；range 段则走 `strconv.Atoi`。
    if seg == "null" {
        return Ok(());
    }
    // 同样来自 `json.Unmarshal`：`true` / `false` 报的是 bool 类型错，不是词法错。
    if seg == "true" || seg == "false" {
        return Err((
            format!("invalid port: {seg}"),
            "json: cannot unmarshal bool into Go value of type uint32".into(),
            Some(seg.len() as u32),
        ));
    }
    if seg.contains('-') {
        let mut it = seg.splitn(2, '-');
        let a = it.next().unwrap_or("");
        let b = it.next().unwrap_or("");
        for part in [a, b] {
            if part.is_empty() {
                return Err((
                    format!("invalid port range: {seg}"),
                    "common/net: invalid port range: ".into(),
                    None,
                ));
            }
            match scan_number(part) {
                Ok(n) if n <= 65535 => {}
                Ok(n) => {
                    return Err((
                        format!("invalid port range: {seg}"),
                        format!("common/net: invalid port range: {n}"),
                        None,
                    ))
                }
                Err(TErr::Json(_, _)) => {
                    return Err((
                        format!("invalid port range: {seg}"),
                        format!("common/net: invalid port range: {part}"),
                        None,
                    ))
                }
                Err(TErr::Range(_)) => unreachable!(),
            }
        }
        return Ok(());
    }
    match scan_number(seg) {
        Ok(n) if n <= 65535 => Ok(()),
        Ok(n) => Err((
            format!("invalid port: {seg}"),
            format!("common/net: invalid port range: {n}"),
            None,
        )),
        Err(TErr::Json(msg, c)) => Err((format!("invalid port: {seg}"), msg, Some(c))),
        Err(TErr::Range(_)) => unreachable!(),
    }
}

/// 官方 `PortList` 的字符串形态：逗号分隔多段，逐段解析。
fn parse_port_string(s: &str) -> Result<(), (String, String, Option<u32>)> {
    for part in s.split(',') {
        // 官方 `PortList.UnmarshalJSON` 对每段先 `strings.TrimSpace`。
        parse_port_seg(part.trim())?;
    }
    if s.is_empty() {
        return Ok(());
    }
    Ok(())
}

fn port_kind_issue(v: &Node, raw: &str) -> Option<(String, Option<u32>)> {
    match &v.kind {
        Kind::Leaf("null") => None,
        Kind::Leaf("string") => None,
        // 官方 `json.Unmarshal` 的 offset 就是字面量长度（`false` 是 5，`true` 是 4）。
        Kind::Leaf("bool") => Some((
            "json: cannot unmarshal bool into Go value of type uint32".into(),
            Some((v.end - v.start) as u32),
        )),
        Kind::Array(_) => Some((
            "json: cannot unmarshal array into Go value of type uint32".into(),
            Some(1),
        )),
        Kind::Object(_) => Some((
            "json: cannot unmarshal object into Go value of type uint32".into(),
            Some(1),
        )),
        Kind::Leaf(other) => {
            let raw = &raw[v.start..v.end];
            if other.starts_with("number") {
                // 官方 `PortList` 对数字不做 65535 上限校验（`65536` 也 Configuration OK）
                let bad = raw.trim_start().starts_with('-')
                    || raw.contains('.')
                    || raw.contains('e')
                    || raw.contains('E')
                    || raw
                        .parse::<u64>()
                        .map(|n| n > u32::MAX as u64)
                        .unwrap_or(true);
                bad.then(|| {
                    (
                        format!("json: cannot unmarshal number {raw} into Go value of type uint32"),
                        Some(raw.len() as u32),
                    )
                })
            } else {
                None
            }
        }
    }
}

/// `inbounds[].listen` 非字符串：官方走地址解析，文案是 `invalid address: <原文>`，
/// 且 char 固定在片段首字符（1）。
pub fn inbound_listen_error(raw: &str) -> Option<(usize, u32, String)> {
    let root = parse(raw)?;
    let inbounds = field(&root, "inbounds")?;
    let Kind::Array(items) = &inbounds.kind else {
        return None;
    };
    for item in items {
        let Kind::Object(fields) = &item.kind else {
            continue;
        };
        if let Some(f) = fields.iter().find(|f| f.key.eq_ignore_ascii_case("listen")) {
            if !is_null(&f.value) && !matches!(f.value.kind, Kind::Leaf("string")) {
                return Some((
                    f.value.start,
                    addr_char(raw, &f.value),
                    format!(
                        "infra/conf: invalid address: {} > json: cannot unmarshal {} into Go value of type string",
                        &raw[f.value.start..f.value.end],
                        kind_name(&f.value.kind)
                    ),
                ));
            }
        }
    }
    None
}

/// `inbounds[].port` 的 serial 解码期错误；`char` 是片段内的 1-based 位置。
pub fn inbound_port_error(raw: &str) -> Option<(usize, Option<u32>, String)> {
    let root = parse(raw)?;
    let inbounds = field(&root, "inbounds")?;
    let Kind::Array(items) = &inbounds.kind else {
        return None;
    };
    for item in items {
        let Kind::Object(fields) = &item.kind else {
            continue;
        };
        let Some(f) = fields.iter().find(|f| f.key.eq_ignore_ascii_case("port")) else {
            continue;
        };
        match &f.value.kind {
            Kind::Leaf("string") => {
                let s = json_unescape(&raw[f.value.start + 1..f.value.end - 1]);
                if let Err((outer, inner, c)) = parse_port_string(&s) {
                    return Some((f.value.start, c, format!("infra/conf: {outer} > {inner}")));
                }
            }
            Kind::Leaf("null") => {}
            _ => {
                if let Some((inner, c)) = port_kind_issue(&f.value, raw) {
                    let rawv = &raw[f.value.start..f.value.end];
                    return Some((
                        f.value.start,
                        c,
                        format!("infra/conf: invalid port: {rawv} > {inner}"),
                    ));
                }
            }
        }
    }
    None
}

fn string_like(n: &Node) -> bool {
    matches!(n.kind, Kind::Leaf("string") | Kind::Leaf("null"))
}

fn string_list_like(n: &Node) -> bool {
    match &n.kind {
        Kind::Leaf("string") | Kind::Leaf("null") => true,
        Kind::Array(items) => items
            .iter()
            .all(|x| is_null(x) || matches!(x.kind, Kind::Leaf("string"))),
        _ => false,
    }
}

/// 数字字面量是否为整数（Go 解 `int64` 时 `1.5` 会失败）。
fn int_literal(raw: &str, n: &Node) -> bool {
    match n.kind {
        Kind::Leaf("number") => {
            let t = &raw[n.start..n.end];
            !t.contains('.') && !t.contains('e') && !t.contains('E')
        }
        _ => false,
    }
}

fn port_number_like(n: &Node, raw: &str) -> bool {
    match n.kind {
        Kind::Leaf("null") => true,
        Kind::Leaf("number") => {
            let t = &raw[n.start..n.end];
            !t.contains('.')
                && !t.contains('e')
                && !t.contains('E')
                && !t.starts_with('-')
                && t.parse::<u64>().map(|v| v <= 65535).unwrap_or(false)
        }
        _ => false,
    }
}

/// `dns.servers[]` 元素在官方是「未类型化」解析：任何字段形态不对都只报
/// `infra/conf: failed to parse name server: <元素原文>`（serial 解码期，无 line/char）。
pub fn dns_server_error(raw: &str) -> Option<(usize, String)> {
    let root = parse(raw)?;
    let dns = field(&root, "dns")?;
    let servers = field(dns, "servers")?;
    let Kind::Array(items) = &servers.kind else {
        return None;
    };
    for item in items {
        match &item.kind {
            // 字符串地址、`null`（官方此处 nil 解引用 panic，rxray 放行）都不报
            Kind::Leaf("string") | Kind::Leaf("null") => {}
            Kind::Object(fields) => {
                let bad = fields.iter().any(|f| {
                    let ok = match f.key.as_str() {
                        "address" => string_like(&f.value),
                        "port" => port_number_like(&f.value, raw),
                        "domains" | "expectIPs" | "expectedIPs" => string_list_like(&f.value),
                        "skipFallback" | "disableCache" | "finalQuery" => {
                            matches!(f.value.kind, Kind::Leaf("bool") | Kind::Leaf("null"))
                        }
                        "clientIP" | "queryStrategy" | "tag" => string_like(&f.value),
                        _ => true,
                    };
                    !ok
                });
                if bad {
                    return Some((
                        item.start,
                        format!(
                            "infra/conf: failed to parse name server: {}",
                            &raw[item.start..item.end]
                        ),
                    ));
                }
            }
            _ => {
                return Some((
                    item.start,
                    format!(
                        "infra/conf: failed to parse name server: {}",
                        &raw[item.start..item.end]
                    ),
                ))
            }
        }
    }
    None
}

fn outbound_settings_type(proto: &str) -> Option<&'static str> {
    Some(match proto {
        "freedom" => "conf.FreedomConfig",
        "blackhole" => "conf.BlackholeConfig",
        "vless" => "conf.VLessOutboundConfig",
        "vmess" => "conf.VMessOutboundConfig",
        "trojan" => "conf.TrojanClientConfig",
        "shadowsocks" => "conf.ShadowsocksClientConfig",
        "socks" => "conf.SocksClientConfig",
        "http" => "conf.HTTPClientConfig",
        "loopback" => "conf.LoopbackConfig",
        "dns" => "conf.DNSOutboundConfig",
        "wireguard" => "conf.WireGuardConfig",
        "hysteria" => "conf.HysteriaClientConfig",
        "masque" => "conf.MasqueClientConfig",
        _ => return None,
    })
}

fn inbound_settings_type(proto: &str) -> Option<&'static str> {
    Some(match proto {
        "socks" => "conf.SocksServerConfig",
        "http" => "conf.HTTPServerConfig",
        "mixed" => "conf.SocksServerConfig",
        "dokodemo-door" | "tunnel" => "conf.DokodemoConfig",
        "vless" => "conf.VLessInboundConfig",
        "vmess" => "conf.VMessInboundConfig",
        "trojan" => "conf.TrojanServerConfig",
        "shadowsocks" => "conf.ShadowsocksServerConfig",
        "hysteria" => "conf.HysteriaServerConfig",
        "masque" => "conf.MasqueServerConfig",
        "wireguard" => "conf.WireGuardConfig",
        _ => return None,
    })
}

fn node_str(raw: &str, n: &Node) -> Option<String> {
    if matches!(n.kind, Kind::Leaf("string")) {
        // 官方解出来的是**反转义后**的 string（`"\\n"` 是换行、`"\\u0000"` 是 NUL），
        // 后续比较与错误回显都基于它，所以这里统一还原转义。
        Some(json_unescape(&raw[n.start + 1..n.end - 1]))
    } else {
        None
    }
}

/// 官方 `Int32Range`：接受整数或 `"a-b"` 字符串（批次 327）。
fn int32_range_ok(raw: &str, n: &Node) -> bool {
    let digits = |t: &str| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit());
    match &n.kind {
        Kind::Leaf("number") => {
            let t = &raw[n.start..n.end];
            !t.contains(['.', 'e', 'E'])
        }
        Kind::Leaf("string") => {
            let t = raw[n.start + 1..n.end - 1].to_string();
            if t.is_empty() {
                return true;
            }
            match t.split_once('-') {
                Some((a, b)) => digits(a) && digits(b),
                None => digits(&t),
            }
        }
        _ => false,
    }
}

/// 取节点上的整数值（用于端口 0 判定）。
fn node_num(raw: &str, n: &Node) -> Option<i64> {
    match &n.kind {
        Kind::Leaf("number") => raw[n.start..n.end].parse::<i64>().ok(),
        _ => None,
    }
}

/// `int16` 字面量是否合法（整数且在 i16 范围内）。
fn int16_ok(raw: &str, n: &Node) -> bool {
    if !matches!(n.kind, Kind::Leaf("number")) {
        return false;
    }
    let t = &raw[n.start..n.end];
    is_int_text(t)
        && t.parse::<i64>()
            .map(|v| (-32768..=32767).contains(&v))
            .unwrap_or(false)
}

/// 地址解析特例的 `char`：官方取**值文本长度**（容器固定 1）。
fn addr_char(raw: &str, n: &Node) -> u32 {
    match n.kind {
        Kind::Object(_) | Kind::Array(_) => 1,
        _ => raw[n.start..n.end].chars().count() as u32,
    }
}

/// `streamSettings` 及其子对象的解码期类型错误（官方 StreamConfig 字段）。
pub fn stream_settings_error(raw: &str) -> Option<(usize, String)> {
    let root = parse(raw)?;
    let mut errs: Vec<(usize, String)> = Vec::new();
    const FIELDS: &[(&str, &str)] = &[
        ("network", "conf.TransportProtocol"),
        ("security", "string"),
        ("tlsSettings", "conf.TLSConfig"),
        ("realitySettings", "conf.REALITYConfig"),
        ("sockopt", "conf.SocketConfig"),
        ("wsSettings", "conf.WebSocketConfig"),
        ("httpupgradeSettings", "conf.HttpUpgradeConfig"),
        ("grpcSettings", "conf.GRPCConfig"),
        ("tcpSettings", "conf.TCPConfig"),
        ("xhttpSettings", "conf.SplitHTTPConfig"),
        ("splithttpSettings", "conf.SplitHTTPConfig"),
        ("kcpSettings", "conf.KCPConfig"),
        ("finalmask", "conf.FinalMask"),
        ("xdriveSettings", "conf.XDriveConfig"),
        ("masqueSettings", "conf.MasqueConfig"),
        ("hysteriaSettings", "conf.HysteriaConfig"),
        ("rawSettings", "conf.TCPConfig"),
    ];
    // 子对象字段（批次 245）：(子对象, 字段, Go 类型, 期望形态)。
    // 期望形态：string / bool / array / map / int32 / uint32。
    const DEEP: &[(&str, &[(&str, &str, &str)])] = &[
        (
            "tlsSettings",
            &[
                ("serverName", "string", "string"),
                ("minVersion", "string", "string"),
                ("maxVersion", "string", "string"),
                ("cipherSuites", "string", "string"),
                ("curvePreferences", "[]string", "list"),
                ("rejectUnknownSni", "bool", "bool"),
                ("pinnedPeerCertSha256", "string", "string"),
                ("verifyPeerCertByName", "string", "string"),
                ("alpn", "[]string", "list"),
                ("allowInsecure", "bool", "bool"),
                ("fingerprint", "string", "string"),
                ("enableSessionResumption", "bool", "bool"),
                ("disableSystemRoot", "bool", "bool"),
                ("useSystemCA", "bool", "bool"),
                ("masterKeyLog", "string", "string"),
                ("echServerKeys", "string", "string"),
                ("echConfigList", "string", "string"),
                ("certificates", "[]*conf.TLSCertConfig", "array"),
            ],
        ),
        (
            "wsSettings",
            &[
                ("path", "string", "string"),
                ("host", "string", "string"),
                ("headers", "map[string]string", "mapstr"),
                // 批次 326：官方 `heartbeatPeriod` 是 uint32、`acceptProxyProtocol` 是 bool
                ("heartbeatPeriod", "uint32", "uint32"),
                ("acceptProxyProtocol", "bool", "bool"),
            ],
        ),
        (
            "httpupgradeSettings",
            &[
                ("path", "string", "string"),
                ("host", "string", "string"),
                ("headers", "map[string]string", "mapstr"),
                ("acceptProxyProtocol", "bool", "bool"),
            ],
        ),
        (
            "grpcSettings",
            &[
                ("serviceName", "string", "string"),
                // 批次 331：此前漏检
                ("authority", "string", "string"),
                ("multiMode", "bool", "bool"),
                ("permit_without_stream", "bool", "bool"),
                ("user_agent", "string", "string"),
                ("initial_windows_size", "int32", "int32"),
                // 批次 327：官方 `int32`，解码期报错
                ("idle_timeout", "int32", "int32"),
                ("health_check_timeout", "int32", "int32"),
            ],
        ),
        ("tcpSettings", &[("acceptProxyProtocol", "bool", "bool")]),
        (
            "xhttpSettings",
            &[
                ("path", "string", "string"),
                ("mode", "string", "string"),
                ("host", "string", "string"),
                ("headers", "map[string]string", "mapstr"),
                ("noGRPCHeader", "bool", "bool"),
                ("noSSEHeader", "bool", "bool"),
                ("sessionIDPlacement", "string", "string"),
                ("sessionIDKey", "string", "string"),
                ("seqPlacement", "string", "string"),
                ("seqKey", "string", "string"),
                ("uplinkDataPlacement", "string", "string"),
                ("uplinkDataKey", "string", "string"),
                ("uplinkHTTPMethod", "string", "string"),
                ("xPaddingPlacement", "string", "string"),
                ("xPaddingKey", "string", "string"),
                ("xPaddingHeader", "string", "string"),
                ("xPaddingMethod", "string", "string"),
                ("xPaddingObfsMode", "bool", "bool"),
                ("serverMaxHeaderBytes", "int32", "int32"),
                ("scMaxBufferedPosts", "int64", "int64"),
                ("scMaxEachPostBytes", "conf.RangeConfig", "range"),
                ("scMinPostsIntervalMs", "conf.RangeConfig", "range"),
                ("scStreamUpServerSecs", "conf.RangeConfig", "range"),
                ("uplinkChunkSize", "conf.RangeConfig", "range"),
                ("xPaddingBytes", "conf.RangeConfig", "range"),
            ],
        ),
        (
            "splithttpSettings",
            &[
                ("path", "string", "string"),
                ("mode", "string", "string"),
                ("host", "string", "string"),
                ("headers", "map[string]string", "mapstr"),
                ("noGRPCHeader", "bool", "bool"),
                ("noSSEHeader", "bool", "bool"),
                ("sessionIDPlacement", "string", "string"),
                ("sessionIDKey", "string", "string"),
                ("seqPlacement", "string", "string"),
                ("seqKey", "string", "string"),
                ("uplinkDataPlacement", "string", "string"),
                ("uplinkDataKey", "string", "string"),
                ("uplinkHTTPMethod", "string", "string"),
                ("xPaddingPlacement", "string", "string"),
                ("xPaddingKey", "string", "string"),
                ("xPaddingHeader", "string", "string"),
                ("xPaddingMethod", "string", "string"),
                ("xPaddingObfsMode", "bool", "bool"),
                ("serverMaxHeaderBytes", "int32", "int32"),
                ("scMaxBufferedPosts", "int64", "int64"),
                ("scMaxEachPostBytes", "conf.RangeConfig", "range"),
                ("scMinPostsIntervalMs", "conf.RangeConfig", "range"),
                ("scStreamUpServerSecs", "conf.RangeConfig", "range"),
                ("uplinkChunkSize", "conf.RangeConfig", "range"),
                ("xPaddingBytes", "conf.RangeConfig", "range"),
            ],
        ),
        (
            "realitySettings",
            &[
                ("serverName", "string", "string"),
                ("publicKey", "string", "string"),
                ("shortId", "string", "string"),
                ("spiderX", "string", "string"),
                ("fingerprint", "string", "string"),
                ("privateKey", "string", "string"),
                ("mldsa65Verify", "string", "string"),
                ("maxTimeDiff", "uint64", "uint64"),
                ("show", "bool", "bool"),
                ("type", "string", "string"),
                ("xver", "uint64", "uint64"),
                ("masterKeyLog", "string", "string"),
                ("minClientVer", "string", "string"),
                ("maxClientVer", "string", "string"),
                ("mldsa65Seed", "string", "string"),
                ("password", "string", "string"),
                ("serverNames", "[]string", "strlist"),
                ("shortIds", "[]string", "strlist"),
            ],
        ),
        (
            "kcpSettings",
            &[
                ("mtu", "uint32", "uint32"),
                ("tti", "uint32", "uint32"),
                ("seed", "string", "string"),
                ("uplinkCapacity", "uint32", "uint32"),
                ("downlinkCapacity", "uint32", "uint32"),
                // 批次 331
                ("cwndMultiplier", "uint32", "uint32"),
                ("maxSendingWindow", "uint32", "uint32"),
            ],
        ),
        // 官方 `XDriveConfig`：字符串、`[]string`、一串 uint32 窗口参数，
        // `template` 是 `json.RawMessage`（任意形态都合法，不校验）。
        (
            "xdriveSettings",
            &[
                ("service", "string", "string"),
                ("remoteFolder", "string", "string"),
                ("secrets", "[]string", "strlist"),
                ("segmentBytes", "uint32", "uint32"),
                ("flushIntervalMs", "uint32", "uint32"),
                ("pollIntervalMs", "uint32", "uint32"),
                ("maxPollIntervalMs", "uint32", "uint32"),
                ("sessionTtlSeconds", "uint32", "uint32"),
                ("concurrency", "uint32", "uint32"),
                ("eagerWindowMs", "uint32", "uint32"),
                ("holeTimeoutMs", "uint32", "uint32"),
            ],
        ),
        (
            "hysteriaSettings",
            &[
                ("version", "int32", "int32"),
                ("auth", "string", "string"),
                ("udpIdleTimeout", "int64", "int64"),
            ],
        ),
        (
            "masqueSettings",
            &[
                ("host", "string", "string"),
                ("path", "string", "string"),
                ("user", "string", "string"),
                ("pass", "string", "string"),
                ("headers", "map[string]string", "mapstr"),
                ("warp", "conf.MasqueWarpConfig", "map"),
                ("xmux", "conf.XmuxConfig", "map"),
            ],
        ),
        (
            "sockopt",
            &[
                ("mark", "int32", "int32"),
                ("tcpMptcp", "bool", "bool"),
                ("domainStrategy", "string", "string"),
                ("dialerProxy", "string", "string"),
                ("interface", "string", "string"),
                ("tcpCongestion", "string", "string"),
                // 官方 JSON tag 是全小写（文档与报错都是 `tcpcongestion`，批次 326）
                ("tcpcongestion", "string", "string"),
                ("tproxy", "string", "string"),
                ("v6only", "bool", "bool"),
                ("trustedXForwardedFor", "[]string", "strlist"),
                ("tcpKeepAliveIdle", "int32", "int32"),
                ("tcpKeepAliveInterval", "int32", "int32"),
                ("tcpUserTimeout", "int32", "int32"),
                ("tcpWindowClamp", "int32", "int32"),
                ("tcpMaxSeg", "int32", "int32"),
                ("acceptProxyProtocol", "bool", "bool"),
                ("penetrate", "bool", "bool"),
                ("addressPortStrategy", "string", "string"),
                (
                    "customSockopt",
                    "[]*conf.CustomSockoptConfig",
                    "customsockopt",
                ),
                ("happyEyeballs", "conf.HappyEyeballsConfig", "happy"),
            ],
        ),
    ];
    for (key, prefix) in [
        ("inbounds", "Config.inbounds"),
        ("outbounds", "Config.outbounds"),
    ] {
        let Some(n) = field(&root, key).filter(|n| !is_null(n)) else {
            continue;
        };
        let Kind::Array(items) = &n.kind else {
            continue;
        };
        for (i, item) in items.iter().enumerate() {
            let Kind::Object(fields) = &item.kind else {
                continue;
            };
            let Some(ss) = fields
                .iter()
                .find(|f| f.key.eq_ignore_ascii_case("streamSettings"))
            else {
                continue;
            };
            if !matches!(ss.value.kind, Kind::Object(_)) {
                continue;
            }
            let Kind::Object(ss_fields) = &ss.value.kind else {
                unreachable!()
            };
            for (fname, gotype) in FIELDS {
                let Some(f) = ss_fields.iter().find(|f| f.key.eq_ignore_ascii_case(fname)) else {
                    continue;
                };
                if is_null(&f.value) {
                    continue;
                }
                let ok = if *gotype == "string" || *gotype == "conf.TransportProtocol" {
                    matches!(f.value.kind, Kind::Leaf("string"))
                } else {
                    matches!(f.value.kind, Kind::Object(_))
                };
                if !ok {
                    errs.push(type_err(
                        &f.value,
                        &format!("{prefix}.{i}.streamSettings.{fname}"),
                        gotype,
                        true,
                    ));
                }
            }
            // `xhttpSettings.downloadSettings` 是嵌套的 `*StreamConfig`：官方解码期就校验
            // 它的字段类型，路径要继续往下拼。
            for sub in ["xhttpSettings", "splithttpSettings"] {
                let Some(obj) = ss_fields.iter().find(|f| f.key.eq_ignore_ascii_case(sub)) else {
                    continue;
                };
                let Kind::Object(sub_fields) = &obj.value.kind else {
                    continue;
                };
                let Some(dl) = sub_fields
                    .iter()
                    .find(|f| f.key.eq_ignore_ascii_case("downloadSettings"))
                else {
                    continue;
                };
                if is_null(&dl.value) {
                    continue;
                }
                let Kind::Object(dl_fields) = &dl.value.kind else {
                    errs.push(type_err(
                        &dl.value,
                        &format!("{prefix}.{i}.streamSettings.{sub}.downloadSettings"),
                        "conf.StreamConfig",
                        true,
                    ));
                    continue;
                };
                if let Some(nw) = dl_fields
                    .iter()
                    .find(|f| f.key.eq_ignore_ascii_case("network"))
                {
                    if !is_null(&nw.value) && !matches!(nw.value.kind, Kind::Leaf("string")) {
                        errs.push(type_err(
                            &nw.value,
                            &format!("{prefix}.{i}.streamSettings.{sub}.downloadSettings.network"),
                            "conf.TransportProtocol",
                            true,
                        ));
                    }
                }
                // 再下一层：`downloadSettings.xhttpSettings` 也是 `*SplitHTTPConfig`，
                // 它的 string 字段同样在解码期报（路径继续往下拼）。
                for inner in ["xhttpSettings", "splithttpSettings"] {
                    let Some(ih) = dl_fields.iter().find(|f| f.key.eq_ignore_ascii_case(inner))
                    else {
                        continue;
                    };
                    if is_null(&ih.value) {
                        continue;
                    }
                    let Kind::Object(ih_fields) = &ih.value.kind else {
                        errs.push(type_err(
                            &ih.value,
                            &format!("{prefix}.{i}.streamSettings.{sub}.downloadSettings.{inner}"),
                            "conf.SplitHTTPConfig",
                            true,
                        ));
                        continue;
                    };
                    for (fname, gotype) in
                        [("path", "string"), ("host", "string"), ("mode", "string")]
                    {
                        if let Some(fld) =
                            ih_fields.iter().find(|f| f.key.eq_ignore_ascii_case(fname))
                        {
                            if !is_null(&fld.value)
                                && !matches!(fld.value.kind, Kind::Leaf("string"))
                            {
                                errs.push(type_err(
                                    &fld.value,
                                    &format!(
                                        "{prefix}.{i}.streamSettings.{sub}.downloadSettings.{inner}.{fname}"
                                    ),
                                    gotype,
                                    true,
                                ));
                            }
                        }
                    }
                }
            }
            // `xdriveSettings.s3` 是 `*conf.XDriveS3Config`：字段类型在解码期就校验，
            // 路径拼到 `…streamSettings.xdriveSettings.s3.<field>`。
            if let Some(xd) = ss_fields
                .iter()
                .find(|f| f.key.eq_ignore_ascii_case("xdriveSettings"))
            {
                if let Kind::Object(xd_fields) = &xd.value.kind {
                    if let Some(s3) = xd_fields.iter().find(|f| f.key.eq_ignore_ascii_case("s3")) {
                        if !is_null(&s3.value) {
                            if let Kind::Object(s3_fields) = &s3.value.kind {
                                for (fname, gotype, expect) in [
                                    ("endpoint", "string", "string"),
                                    ("region", "string", "string"),
                                    ("bucket", "string", "string"),
                                    ("pathStyle", "bool", "bool"),
                                ] {
                                    let Some(f) = s3_fields
                                        .iter()
                                        .find(|f| f.key.eq_ignore_ascii_case(fname))
                                    else {
                                        continue;
                                    };
                                    if is_null(&f.value) {
                                        continue;
                                    }
                                    let ok = if expect == "bool" {
                                        matches!(f.value.kind, Kind::Leaf("bool"))
                                    } else {
                                        matches!(f.value.kind, Kind::Leaf("string"))
                                    };
                                    if !ok {
                                        errs.push(type_err(
                                            &f.value,
                                            &format!(
                                                "{prefix}.{i}.streamSettings.xdriveSettings.s3.{fname}"
                                            ),
                                            gotype,
                                            true,
                                        ));
                                    }
                                }
                            } else {
                                errs.push(type_err(
                                    &s3.value,
                                    &format!("{prefix}.{i}.streamSettings.xdriveSettings.s3"),
                                    "conf.XDriveS3Config",
                                    true,
                                ));
                            }
                        }
                    }
                }
            }
            for (sub, fields) in DEEP {
                let Some(obj) = ss_fields.iter().find(|f| f.key.eq_ignore_ascii_case(sub)) else {
                    continue;
                };
                if !matches!(obj.value.kind, Kind::Object(_)) {
                    continue;
                }
                let Kind::Object(sub_fields) = &obj.value.kind else {
                    unreachable!()
                };
                for (fname, gotype, expect) in *fields {
                    let Some(f) = sub_fields
                        .iter()
                        .find(|f| f.key.eq_ignore_ascii_case(fname))
                    else {
                        continue;
                    };
                    if is_null(&f.value) {
                        continue;
                    }
                    // RangeConfig：合法是整数或 "a-b"/"a" 形式的字符串，错误文案不带 `at`。
                    if *expect == "range" {
                        let ok = match &f.value.kind {
                            Kind::Leaf("number") => is_int_text(&raw[f.value.start..f.value.end]),
                            Kind::Leaf("string") => {
                                let t = &raw[f.value.start..f.value.end];
                                crate::config::parse_range_string(t.trim_matches('"')).is_some()
                            }
                            _ => false,
                        };
                        if !ok {
                            errs.push((
                                err_offset(&f.value),
                                "infra/conf: Invalid integer range, expected either string of form \"1-2\" or plain integer."
                                    .to_string(),
                            ));
                        }
                        continue;
                    }
                    // `headers` 这类 map：除对象本身，还要校验每个值的类型（路径带 key）。
                    if *expect == "mapstr" {
                        if !matches!(f.value.kind, Kind::Object(_)) {
                            errs.push(type_err_raw(
                                raw,
                                &f.value,
                                &format!("{prefix}.{i}.streamSettings.{sub}.{fname}"),
                                gotype,
                            ));
                            continue;
                        }
                        if let Kind::Object(entries) = &f.value.kind {
                            for ent in entries {
                                if matches!(ent.value.kind, Kind::Leaf("string"))
                                    || is_null(&ent.value)
                                {
                                    continue;
                                }
                                errs.push(type_err_raw(
                                    raw,
                                    &ent.value,
                                    &format!(
                                        "{prefix}.{i}.streamSettings.{sub}.{fname}.{}",
                                        ent.key
                                    ),
                                    "string",
                                ));
                            }
                        }
                        continue;
                    }
                    // `[]string`（serverNames / shortIds）：元素错误路径不带 `Go struct field `。
                    if *expect == "strlist" {
                        match &f.value.kind {
                            Kind::Array(items) => {
                                for (j, it) in items.iter().enumerate() {
                                    if is_null(it) || matches!(it.kind, Kind::Leaf("string")) {
                                        continue;
                                    }
                                    errs.push((
                                        err_offset(it),
                                        format!(
                                            "json: cannot unmarshal {} into {prefix}.{i}.streamSettings.{sub}.{fname}.{j} of type string",
                                            kind_name(&it.kind)
                                        ),
                                    ));
                                }
                            }
                            _ => errs.push(type_err_raw(
                                raw,
                                &f.value,
                                &format!("{prefix}.{i}.streamSettings.{sub}.{fname}"),
                                "[]string",
                            )),
                        }
                        continue;
                    }
                    // `alpn` 走官方 `parseStringList`，错误文案不带 `at`/`Config` 路径。
                    if *expect == "list" {
                        let ok = match &f.value.kind {
                            // 官方 `StringList.UnmarshalJSON` 接受裸字符串（当单元素列表）。
                            Kind::Leaf("string") => true,
                            // `[]string` 里的 null 按空串处理（官方 `parseStringList`，批次 324）
                            Kind::Array(items) => items
                                .iter()
                                .all(|x| is_null(x) || matches!(x.kind, Kind::Leaf("string"))),
                            _ => false,
                        };
                        if !ok {
                            errs.push((
                                err_offset(&f.value),
                                format!(
                                    "infra/conf: unknown format of a string list: {}",
                                    &raw[f.value.start..f.value.end]
                                ),
                            ));
                        }
                        continue;
                    }
                    // `customSockopt` 元素是 `conf.CustomSockoptConfig`，六个字段全 string（批次 330）
                    if *expect == "customsockopt" {
                        let Kind::Array(items) = &f.value.kind else {
                            errs.push(type_err_raw(
                                raw,
                                &f.value,
                                &format!("{prefix}.{i}.streamSettings.{sub}.{fname}"),
                                gotype,
                            ));
                            continue;
                        };
                        for (j, it) in items.iter().enumerate() {
                            // 元素为 null 时官方解引用崩溃（rc=2），不复刻
                            if is_null(it) {
                                continue;
                            }
                            let base = format!("{prefix}.{i}.streamSettings.{sub}.{fname}.{j}");
                            let Kind::Object(ef) = &it.kind else {
                                errs.push((
                                    err_offset(it),
                                    format!(
                                        "json: cannot unmarshal {} into {base} of type conf.CustomSockoptConfig",
                                        kind_name(&it.kind)
                                    ),
                                ));
                                continue;
                            };
                            for cf in ef {
                                if is_null(&cf.value)
                                    || matches!(cf.value.kind, Kind::Leaf("string"))
                                {
                                    continue;
                                }
                                errs.push(type_err_raw(
                                    raw,
                                    &cf.value,
                                    &format!("{base}.{}", cf.key),
                                    "string",
                                ));
                            }
                        }
                        continue;
                    }
                    // `happyEyeballs` 是匿名结构体：内层错误路径只有 `.字段`，char 相对子对象起算（批次 330）
                    if *expect == "happy" {
                        let Kind::Object(ef) = &f.value.kind else {
                            continue; // 非对象由上面的 struct 文案分支处理
                        };
                        for (hf, htype) in [
                            ("prioritizeIPv6", "bool"),
                            ("tryDelayMs", "uint64"),
                            ("interleave", "uint32"),
                            ("maxConcurrentTry", "uint32"),
                        ] {
                            let Some(hv) = ef.iter().find(|x| x.key.eq_ignore_ascii_case(hf))
                            else {
                                continue;
                            };
                            if is_null(&hv.value) || kind_matches(raw, &hv.value, htype) {
                                continue;
                            }
                            let rel = err_offset(&hv.value).saturating_sub(f.value.start);
                            errs.push((
                                rel,
                                format!(
                                    "json: cannot unmarshal {} into Go struct field .{hf} of type {htype}",
                                    go_kind_text(raw, &hv.value, htype)
                                ),
                            ));
                        }
                        continue;
                    }
                    if !kind_matches(raw, &f.value, expect) {
                        errs.push(type_err_raw(
                            raw,
                            &f.value,
                            &format!("{prefix}.{i}.streamSettings.{sub}.{fname}"),
                            gotype,
                        ));
                    }
                }
            }
            // `hysteriaSettings.masquerade` 是第二层的**值** struct（`conf.Masquerade`，批次 318）：
            // 字段 `type/dir/url/content` string、`rewriteHost/xForwarded/insecure` bool、
            // `headers` map[string]string、`statusCode` int32。
            if let Some(h) = ss_fields
                .iter()
                .find(|f| f.key.eq_ignore_ascii_case("hysteriaSettings"))
            {
                if let Kind::Object(hf) = &h.value.kind {
                    if let Some(m) = hf
                        .iter()
                        .find(|f| f.key.eq_ignore_ascii_case("masquerade"))
                        .filter(|f| !is_null(&f.value))
                    {
                        let mp = format!("{prefix}.{i}.streamSettings.hysteriaSettings.masquerade");
                        if !matches!(m.value.kind, Kind::Object(_)) {
                            errs.push(type_err_raw(raw, &m.value, &mp, "conf.Masquerade"));
                        } else if let Kind::Object(mf) = &m.value.kind {
                            for (fname, gotype, expect) in [
                                ("type", "string", "string"),
                                ("dir", "string", "string"),
                                ("url", "string", "string"),
                                ("rewriteHost", "bool", "bool"),
                                ("xForwarded", "bool", "bool"),
                                ("insecure", "bool", "bool"),
                                ("content", "string", "string"),
                                ("statusCode", "int32", "int32"),
                            ] {
                                let Some(f) = mf.iter().find(|f| f.key.eq_ignore_ascii_case(fname))
                                else {
                                    continue;
                                };
                                if is_null(&f.value) {
                                    continue;
                                }
                                if !kind_matches(raw, &f.value, expect) {
                                    errs.push(type_err_raw(
                                        raw,
                                        &f.value,
                                        &format!("{mp}.{fname}"),
                                        gotype,
                                    ));
                                }
                            }
                            if let Some(f) = mf
                                .iter()
                                .find(|f| f.key.eq_ignore_ascii_case("headers"))
                                .filter(|f| !is_null(&f.value))
                            {
                                if !matches!(f.value.kind, Kind::Object(_)) {
                                    errs.push(type_err_raw(
                                        raw,
                                        &f.value,
                                        &format!("{mp}.headers"),
                                        "map[string]string",
                                    ));
                                } else if let Kind::Object(entries) = &f.value.kind {
                                    for ent in entries {
                                        if matches!(ent.value.kind, Kind::Leaf("string"))
                                            || is_null(&ent.value)
                                        {
                                            continue;
                                        }
                                        errs.push(type_err_raw(
                                            raw,
                                            &ent.value,
                                            &format!("{mp}.headers.{}", ent.key),
                                            "string",
                                        ));
                                    }
                                }
                            }
                        }
                    }
                }
            }
            // `tlsSettings.certificates` 是 `[]*conf.TLSCertConfig`（批次 318）：
            // 元素错不带 `Go struct field `，元素内字段（certificateFile/keyFile/usage/…
            // 与 `certificate`/`key` 两个 []string）带。
            if let Some(tls) = ss_fields
                .iter()
                .find(|f| f.key.eq_ignore_ascii_case("tlsSettings"))
                .filter(|f| matches!(f.value.kind, Kind::Object(_)))
            {
                if let Kind::Object(tf) = &tls.value.kind {
                    if let Some(certs) = tf
                        .iter()
                        .find(|f| f.key.eq_ignore_ascii_case("certificates"))
                    {
                        if !is_null(&certs.value) {
                            if let Kind::Array(items) = &certs.value.kind {
                                for (j, it) in items.iter().enumerate() {
                                    let cp = format!(
                                        "{prefix}.{i}.streamSettings.tlsSettings.certificates.{j}"
                                    );
                                    if is_null(it) {
                                        continue;
                                    }
                                    let Kind::Object(cf) = &it.kind else {
                                        errs.push((
                                            err_offset(it),
                                            format!(
                                                "json: cannot unmarshal {} into {cp} of type conf.TLSCertConfig",
                                                kind_name(&it.kind)
                                            ),
                                        ));
                                        continue;
                                    };
                                    for (fname, gotype, expect) in [
                                        ("certificateFile", "string", "string"),
                                        ("keyFile", "string", "string"),
                                        ("usage", "string", "string"),
                                        ("ocspStapling", "uint64", "uint64"),
                                        ("oneTimeLoading", "bool", "bool"),
                                        ("buildChain", "bool", "bool"),
                                    ] {
                                        let Some(f) =
                                            cf.iter().find(|f| f.key.eq_ignore_ascii_case(fname))
                                        else {
                                            continue;
                                        };
                                        if is_null(&f.value) {
                                            continue;
                                        }
                                        if !kind_matches(raw, &f.value, expect) {
                                            errs.push(type_err_raw(
                                                raw,
                                                &f.value,
                                                &format!("{cp}.{fname}"),
                                                gotype,
                                            ));
                                        }
                                    }
                                    for fname in ["certificate", "key"] {
                                        let Some(f) =
                                            cf.iter().find(|f| f.key.eq_ignore_ascii_case(fname))
                                        else {
                                            continue;
                                        };
                                        if is_null(&f.value) {
                                            continue;
                                        }
                                        let Kind::Array(parts) = &f.value.kind else {
                                            errs.push(type_err_raw(
                                                raw,
                                                &f.value,
                                                &format!("{cp}.{fname}"),
                                                "[]string",
                                            ));
                                            continue;
                                        };
                                        for (k, part) in parts.iter().enumerate() {
                                            if is_null(part)
                                                || matches!(part.kind, Kind::Leaf("string"))
                                            {
                                                continue;
                                            }
                                            errs.push((
                                                err_offset(part),
                                                format!(
                                                    "json: cannot unmarshal {} into {cp}.{fname}.{k} of type string",
                                                    kind_name(&part.kind)
                                                ),
                                            ));
                                        }
                                    }
                                }
                            } else {
                                errs.push(type_err_raw(
                                    raw,
                                    &certs.value,
                                    &format!(
                                        "{prefix}.{i}.streamSettings.tlsSettings.certificates"
                                    ),
                                    "[]*conf.TLSCertConfig",
                                ));
                            }
                        }
                    }
                }
            }
            // `xmux` 是 xhttp 下的第二层对象（批次 247）。
            for key in ["xhttpSettings", "splithttpSettings", "masqueSettings"] {
                let Some(obj) = ss_fields.iter().find(|f| f.key.eq_ignore_ascii_case(key)) else {
                    continue;
                };
                let Kind::Object(sub_fields) = &obj.value.kind else {
                    continue;
                };
                let Some(xm) = sub_fields
                    .iter()
                    .find(|f| f.key.eq_ignore_ascii_case("xmux"))
                else {
                    continue;
                };
                if is_null(&xm.value) {
                    continue;
                }
                if !matches!(xm.value.kind, Kind::Object(_)) {
                    errs.push(type_err_raw(
                        raw,
                        &xm.value,
                        &format!("{prefix}.{i}.streamSettings.{key}.xmux"),
                        "conf.XmuxConfig",
                    ));
                    continue;
                }
                let Kind::Object(xf) = &xm.value.kind else {
                    unreachable!()
                };
                for (fname, gotype, expect) in [
                    ("maxConcurrency", "conf.RangeConfig", "range"),
                    ("maxConnections", "conf.RangeConfig", "range"),
                    ("cMaxReuseTimes", "conf.RangeConfig", "range"),
                    ("hMaxRequestTimes", "conf.RangeConfig", "range"),
                    ("hMaxReusableSecs", "conf.RangeConfig", "range"),
                    ("hKeepAlivePeriod", "int64", "int64"),
                ] {
                    let Some(f) = xf.iter().find(|f| f.key.eq_ignore_ascii_case(fname)) else {
                        continue;
                    };
                    if is_null(&f.value) {
                        continue;
                    }
                    if expect == "range" {
                        // 官方 `Int32Range`：整数、`"114"`、`""`、`"-1"`、`"-10--5"`、`"1-2"` 都合法（批次 332）
                        let ok = match &f.value.kind {
                            Kind::Leaf("number") => is_int_text(&raw[f.value.start..f.value.end]),
                            Kind::Leaf("string") => {
                                let t = &raw[f.value.start..f.value.end];
                                crate::config::parse_range_string(t.trim_matches('"')).is_some()
                            }
                            _ => false,
                        };
                        if !ok {
                            errs.push((
                                err_offset(&f.value),
                                "infra/conf: Invalid integer range, expected either string of form \"1-2\" or plain integer."
                                    .to_string(),
                            ));
                        }
                    } else if !kind_matches(raw, &f.value, expect) {
                        errs.push(type_err_raw(
                            raw,
                            &f.value,
                            &format!("{prefix}.{i}.streamSettings.{key}.xmux.{fname}"),
                            gotype,
                        ));
                    }
                }
            }
            // `realitySettings.limitFallbackUpload` / `.limitFallbackDownload`（`conf.LimitFallback`）：
            // 三个字段都是 `uint64`，负数/字符串/浮点在解码期就被拒。
            if let Some(obj) = ss_fields
                .iter()
                .find(|f| f.key.eq_ignore_ascii_case("realitySettings"))
            {
                if let Kind::Object(rf) = &obj.value.kind {
                    for lf in ["limitFallbackUpload", "limitFallbackDownload"] {
                        let Some(f) = rf.iter().find(|f| f.key.eq_ignore_ascii_case(lf)) else {
                            continue;
                        };
                        if is_null(&f.value) {
                            continue;
                        }
                        if !matches!(f.value.kind, Kind::Object(_)) {
                            errs.push(type_err_raw(
                                raw,
                                &f.value,
                                &format!("{prefix}.{i}.streamSettings.realitySettings.{lf}"),
                                "conf.LimitFallback",
                            ));
                            continue;
                        }
                        let Kind::Object(sub) = &f.value.kind else {
                            unreachable!()
                        };
                        for name in ["afterBytes", "bytesPerSec", "burstBytesPerSec"] {
                            let Some(x) = sub.iter().find(|x| x.key.eq_ignore_ascii_case(name))
                            else {
                                continue;
                            };
                            if is_null(&x.value) {
                                continue;
                            }
                            if !kind_matches(raw, &x.value, "uint64") {
                                errs.push(type_err_raw(
                                    raw,
                                    &x.value,
                                    &format!(
                                        "{prefix}.{i}.streamSettings.realitySettings.{lf}.{name}"
                                    ),
                                    "uint64",
                                ));
                            }
                        }
                    }
                }
            }
            // `sockopt.happyEyeballs` 是匿名结构体，Go 的错误文案直接把 struct 打印在
            // `Go value of type` 后、且不带 `Go struct field `；`at line/char` 是 char 1。
            if let Some(obj) = ss_fields
                .iter()
                .find(|f| f.key.eq_ignore_ascii_case("sockopt"))
            {
                if let Kind::Object(sf) = &obj.value.kind {
                    if let Some(he) = sf
                        .iter()
                        .find(|f| f.key.eq_ignore_ascii_case("happyEyeballs"))
                        .filter(|f| !is_null(&f.value))
                        .filter(|f| !matches!(f.value.kind, Kind::Object(_)))
                    {
                        let ch = if matches!(he.value.kind, Kind::Array(_)) {
                            1
                        } else {
                            raw[he.value.start..he.value.end].len()
                        };
                        errs.push((
                            ch,
                            format!(
                                "json: cannot unmarshal {} into Go value of type struct {{ PrioritizeIPv6 bool \"json:\\\"prioritizeIPv6\\\"\"; TryDelayMs uint64 \"json:\\\"tryDelayMs\\\"\"; Interleave uint32 \"json:\\\"interleave\\\"\"; MaxConcurrentTry uint32 \"json:\\\"maxConcurrentTry\\\"\" }}",
                                kind_name(&he.value.kind)
                            ),
                        ));
                    }
                }
            }
            // `finalmask.tcp` / `.udp` 是 `[]conf.Mask`，元素错误路径不带 `Go struct field `。
            if let Some(fm) = ss_fields
                .iter()
                .find(|f| f.key.eq_ignore_ascii_case("finalmask"))
                .filter(|f| matches!(f.value.kind, Kind::Object(_)))
            {
                if let Kind::Object(ff) = &fm.value.kind {
                    for (fname, gotype) in [("tcp", "[]conf.Mask"), ("udp", "[]conf.Mask")] {
                        let Some(f) = ff.iter().find(|f| f.key.eq_ignore_ascii_case(fname)) else {
                            continue;
                        };
                        if is_null(&f.value) {
                            continue;
                        }
                        let Kind::Array(items) = &f.value.kind else {
                            errs.push(type_err_raw(
                                raw,
                                &f.value,
                                &format!("{prefix}.{i}.streamSettings.finalmask.{fname}"),
                                gotype,
                            ));
                            continue;
                        };
                        for (j, item) in items.iter().enumerate() {
                            if is_null(item) {
                                continue;
                            }
                            let Kind::Object(ef) = &item.kind else {
                                errs.push((
                                    err_offset(item),
                                    format!(
                                        "json: cannot unmarshal {} into {prefix}.{i}.streamSettings.finalmask.{fname}.{j} of type conf.Mask",
                                        kind_name(&item.kind)
                                    ),
                                ));
                                continue;
                            };
                            // 元素内的 `type` 是普通 struct 字段（带 Go struct field 前缀）。
                            if let Some(t) = ef.iter().find(|f| f.key.eq_ignore_ascii_case("type"))
                            {
                                if !is_null(&t.value)
                                    && !matches!(t.value.kind, Kind::Leaf("string"))
                                {
                                    errs.push(type_err_raw(
                                        raw,
                                        &t.value,
                                        &format!(
                                            "{prefix}.{i}.streamSettings.finalmask.{fname}.{j}.type"
                                        ),
                                        "string",
                                    ));
                                }
                            }
                        }
                    }
                    if let Some(f) = ff
                        .iter()
                        .find(|f| f.key.eq_ignore_ascii_case("quicParams"))
                        .filter(|f| !is_null(&f.value))
                    {
                        if !matches!(f.value.kind, Kind::Object(_)) {
                            errs.push(type_err_raw(
                                raw,
                                &f.value,
                                &format!("{prefix}.{i}.streamSettings.finalmask.quicParams"),
                                "conf.QuicParamsConfig",
                            ));
                        } else if let Kind::Object(qp) = &f.value.kind {
                            // `QuicParamsConfig`：`brutalUp`/`brutalDown` 是 `type Bandwidth string`，
                            // 纯字符串类型（数字也算类型错误），类型名报 `conf.Bandwidth`。
                            for (fname, gotype, expect) in [
                                ("congestion", "string", "string"),
                                ("bbrProfile", "string", "string"),
                                ("brutalUp", "conf.Bandwidth", "string"),
                                ("brutalDown", "conf.Bandwidth", "string"),
                                ("maxIdleTimeout", "int64", "int64"),
                                ("keepAlivePeriod", "int64", "int64"),
                                ("maxIncomingStreams", "int64", "int64"),
                                ("initStreamReceiveWindow", "uint64", "uint64"),
                                ("maxStreamReceiveWindow", "uint64", "uint64"),
                                ("initConnectionReceiveWindow", "uint64", "uint64"),
                                ("maxConnectionReceiveWindow", "uint64", "uint64"),
                                ("debug", "bool", "bool"),
                                ("disablePathMTUDiscovery", "bool", "bool"),
                                ("disableChromeParrot", "bool", "bool"),
                                ("disableGSO", "bool", "bool"),
                                ("disableStatelessReset", "bool", "bool"),
                            ] {
                                let Some(v) = qp.iter().find(|x| x.key.eq_ignore_ascii_case(fname))
                                else {
                                    continue;
                                };
                                if is_null(&v.value) {
                                    continue;
                                }
                                if !kind_matches(raw, &v.value, expect) {
                                    errs.push(type_err_raw(
                                        raw,
                                        &v.value,
                                        &format!(
                                            "{prefix}.{i}.streamSettings.finalmask.quicParams.{fname}"
                                        ),
                                        gotype,
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    errs.into_iter().min_by_key(|(pos, _)| *pos)
}

/// 顶层 `xhttpSettings` 的枚举取值校验（官方 `SplitHTTPConfig.Build`）。
/// 这一段必须留在 `stream build` 里：官方先建 stream settings 再建协议 handler，
/// 所以 co​nfig 里同时有 `seqPlacement` 非法与 vless `vnext.users` 缺失时，
/// 报的是前者。取值集合与 `app::checks::xhttp_build_check` 保持一致。
fn xhttp_top_enum_error(raw: &str, tf: &[Field], head: &str) -> Option<String> {
    let get = |k: &str| -> Option<String> {
        tf.iter()
            .find(|f| f.key.eq_ignore_ascii_case(k))
            .and_then(|f| node_str(raw, &f.value))
    };
    let fail = |what: &str, v: &str| -> Option<String> {
        Some(format!(
            "{head}infra/conf: Failed to build XHTTP config. > infra/conf: unsupported {what}: {v}"
        ))
    };
    // 官方顺序：mode → xPaddingBytes → padding placement → padding method
    // → uplinkDataPlacement → uplinkHTTPMethod → sessionIDPlacement → seqPlacement。
    let mode = get("mode").unwrap_or_default();
    if !(mode.is_empty()
        || matches!(
            mode.as_str(),
            "auto" | "packet-up" | "stream-up" | "stream-one"
        ))
    {
        return fail("mode", &mode);
    }
    let pad_place = get("xPaddingPlacement").unwrap_or_default();
    let pad_place = if pad_place.is_empty() {
        "queryInHeader".to_string()
    } else {
        pad_place
    };
    if !matches!(
        pad_place.as_str(),
        "cookie" | "header" | "query" | "queryInHeader"
    ) {
        return fail("padding placement", &pad_place);
    }
    let pad_method = get("xPaddingMethod").unwrap_or_default();
    let pad_method = if pad_method.is_empty() {
        "repeat-x".to_string()
    } else {
        pad_method
    };
    if !matches!(pad_method.as_str(), "repeat-x" | "tokenish") {
        return fail("padding method", &pad_method);
    }
    let uplink = get("uplinkDataPlacement").unwrap_or_default();
    let uplink = if uplink.is_empty() {
        "auto".to_string()
    } else {
        uplink
    };
    match uplink.as_str() {
        "auto" | "body" => {}
        "cookie" | "header" if mode == "packet-up" => {}
        "cookie" | "header" => {
            return Some(format!(
                "{head}infra/conf: Failed to build XHTTP config. > infra/conf: UplinkDataPlacement can be {uplink} only in packet-up mode"
            ))
        }
        _ => return fail("uplink data placement", &uplink),
    }
    let method = get("uplinkHTTPMethod").unwrap_or_default();
    let method = if method.is_empty() {
        "POST".to_string()
    } else {
        method.to_uppercase()
    };
    if method == "GET" && mode != "packet-up" {
        return Some(format!(
            "{head}infra/conf: Failed to build XHTTP config. > infra/conf: uplinkHTTPMethod can be GET only in packet-up mode"
        ));
    }
    // 官方只校验 `sessionIDPlacement`；旧字段 `sessionPlacement` 任意取值都放行（实测）。
    for (key, what) in [
        ("sessionIDPlacement", "session placement"),
        ("seqPlacement", "seq placement"),
    ] {
        let Some(v) = get(key) else { continue };
        let v = if v.is_empty() { "path".to_string() } else { v };
        if !matches!(v.as_str(), "path" | "cookie" | "header" | "query") {
            return fail(what, &v);
        }
    }
    // `serverMaxHeaderBytes` 负数在枚举校验之后。
    if let Some(f) = tf
        .iter()
        .find(|f| f.key.eq_ignore_ascii_case("serverMaxHeaderBytes"))
    {
        if matches!(f.value.kind, Kind::Leaf("number"))
            && raw[f.value.start..f.value.end].starts_with('-')
        {
            return Some(format!(
                "{head}infra/conf: Failed to build XHTTP config. > infra/conf: invalid negative value of maxHeaderBytes"
            ));
        }
    }
    None
}

/// `inbounds[]` 的 Build 期错误：端口缺失/null（AnyIP / specific ip）先于 settings 解析。
/// `streamSettings` 的 **Build 期**三项校验（批次 245）。官方顺序：
/// 入站「端口/listen → streamSettings → 协议 → settings」，出站「streamSettings → 协议 settings」，
/// stream 内部顺序 `tcpSettings.header`(RAW) → `xhttpSettings.extra`(XHTTP) → `sockopt.tcpFastOpen`。
/// 官方 `SplitHTTPConfig.Build` 的 `headers` 检查：不允许出现 `host`（大小写不敏感）。
///
/// `extra` 是 `json.RawMessage`，官方先把它整体解成新 config 再覆盖 Host/Path/Mode，
/// 所以 `extra` 存在时顶层 `headers` 完全不参与校验（实测）。
fn xhttp_headers_host_error(tf: &[Field], head: &str) -> Option<String> {
    let chain = format!("{head}infra/conf: Failed to build XHTTP config. > infra/conf: ");
    let extra = tf
        .iter()
        .find(|f| f.key.eq_ignore_ascii_case("extra"))
        .filter(|f| !is_null(&f.value));
    let headers = match extra {
        Some(e) => match &e.value.kind {
            Kind::Object(ef) => ef
                .iter()
                .find(|f| f.key.eq_ignore_ascii_case("headers"))
                .map(|f| &f.value),
            _ => None,
        },
        None => tf
            .iter()
            .find(|f| f.key.eq_ignore_ascii_case("headers"))
            .map(|f| &f.value),
    };
    let h = headers?;
    let Kind::Object(hf) = &h.kind else {
        return None;
    };
    if hf.iter().any(|f| f.key.eq_ignore_ascii_case("host")) {
        return Some(format!("{chain}\"headers\" can't contain \"host\""));
    }
    None
}

fn stream_build_for(raw: &str, fields: &[Field], tag: &str, inbound: bool) -> Option<String> {
    let msg = stream_build_for_inner(raw, fields, tag, inbound);
    // 官方 `StreamConfig.Build` 的第一步是 `TransportProtocol.Build()`：`ws` / `grpc` /
    // `httpupgrade` 的弃用提示在**任何**后续 stream 错误之前就已打出（实测 errors 也会
    // flush 这条 warn）。成功路径由 `app::log::warn_transport` 打，避免重复。
    if msg.is_some() {
        if let Some(ss) = fields
            .iter()
            .find(|f| f.key.eq_ignore_ascii_case("streamSettings"))
        {
            if let Kind::Object(ss_fields) = &ss.value.kind {
                if let Some(net) = ss_fields
                    .iter()
                    .find(|f| f.key.eq_ignore_ascii_case("network"))
                    .filter(|f| matches!(f.value.kind, Kind::Leaf("string")))
                    .and_then(|f| node_str(raw, &f.value))
                {
                    crate::app::log::warn_network(&net);
                }
            }
        }
    }
    msg
}

fn stream_build_for_inner(raw: &str, fields: &[Field], tag: &str, inbound: bool) -> Option<String> {
    let ss = fields
        .iter()
        .find(|f| f.key.eq_ignore_ascii_case("streamSettings"))?;
    let Kind::Object(ss_fields) = &ss.value.kind else {
        return None;
    };
    let head = if inbound {
        format!("infra/conf: failed to build inbound config with tag {tag} > ")
    } else {
        format!(
            "infra/conf: failed to build outbound config with tag {tag} > infra/conf: failed to build stream settings for outbound detour > "
        )
    };
    // 批次 255：network 值校验（官方在 Build 期，`infra/conf: failed to build ...` 之下、无 at）。
    if let Some(f) = ss_fields
        .iter()
        .find(|f| f.key.eq_ignore_ascii_case("network"))
    {
        if let Kind::Leaf("string") = f.value.kind {
            let v = node_str(raw, &f.value).unwrap_or_default();
            let lv = v.to_ascii_lowercase();
            match lv.as_str() {
                "raw" | "tcp" | "xhttp" | "splithttp" | "kcp" | "mkcp" | "grpc" | "ws"
                | "websocket" | "httpupgrade" | "hysteria" | "masque" | "xdrive" => {}
                "http" | "h2" => {
                    return Some(format!(
                        "{head}common/errors: The feature HTTP transport (without header padding, etc.) has been removed and migrated to XHTTP stream-one H2 & H3. Please update your config(s) according to release note and documentation."
                    ))
                }
                "quic" => {
                    return Some(format!(
                        "{head}common/errors: The feature QUIC transport (without web service, etc.) has been removed and migrated to XHTTP stream-one H3. Please update your config(s) according to release note and documentation."
                    ))
                }
                other => {
                    return Some(format!("{head}infra/conf: Config: unknown transport protocol: {other}"))
                }
            }
        }
    }
    // 批次 324：`security: reality` 只允许 RAW/XHTTP/gRPC（官方在 security 构建期报错）。
    {
        let sec = ss_fields
            .iter()
            .find(|f| f.key.eq_ignore_ascii_case("security"))
            .and_then(|f| node_str(raw, &f.value))
            .unwrap_or_default()
            .to_ascii_lowercase();
        if sec == "reality" {
            let net = ss_fields
                .iter()
                .find(|f| f.key.eq_ignore_ascii_case("network"))
                .and_then(|f| node_str(raw, &f.value))
                .unwrap_or_default()
                .to_ascii_lowercase();
            let norm = match net.as_str() {
                "" | "raw" | "tcp" => "tcp",
                "xhttp" | "splithttp" => "splithttp",
                "grpc" => "grpc",
                _ => "",
            };
            if norm.is_empty() {
                // 官方这条路径上 transport 弃用提示的可见性是竞态（录制样本里没有），
                // 按回放样本不补（批次 328）。
                return Some(format!(
                    "{head}infra/conf: REALITY only supports RAW, XHTTP and gRPC for now."
                ));
            }
            // 官方 `REALITYConfig.Build` 的字段校验也在 stream 构建期（早于 handler），
            // 复用 `confpb` 的同一套文案：`privateKey` / `shortIds` 缺失、`shortId` 混用等。
            let rs = ss_fields
                .iter()
                .find(|f| f.key.eq_ignore_ascii_case("realitySettings"));
            let rs = match rs {
                None => {
                    return Some(format!(
                        "{head}infra/conf: REALITY: Empty \"realitySettings\"."
                    ))
                }
                Some(f) if is_null(&f.value) => {
                    return Some(format!(
                        "{head}infra/conf: REALITY: Empty \"realitySettings\"."
                    ))
                }
                Some(f) => f,
            };
            if let Kind::Object(_) = rs.value.kind {
                let text = &raw[rs.value.start..rs.value.end];
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(text) {
                    if let Err(e) = crate::confpb::build_reality_config(&v) {
                        return Some(format!(
                            "{head}infra/conf: Failed to build REALITY config. > infra/conf: {e}"
                        ));
                    }
                }
            }
        }
        // 官方 `StreamConfig.Build` 的 security 分派：空 / `none` / `tls` / `reality` / `xtls`
        // 之外一律 `Unknown security`，且属于 streamSettings 构建期，早于协议层 settings。
        if !matches!(sec.as_str(), "" | "none" | "tls" | "reality" | "xtls") {
            return Some(format!("{head}infra/conf: Unknown security \"{sec}\"."));
        }
    }
    // 官方 `StreamConfig.Build` 在 `RAWSettings != nil` 时把它赋给 `TCPSettings`，
    // 两者走同一段 RAW 构建；都出现时以 rawSettings 为准。
    let raw_like = ss_fields
        .iter()
        .find(|f| f.key.eq_ignore_ascii_case("rawSettings"))
        .or_else(|| {
            ss_fields
                .iter()
                .find(|f| f.key.eq_ignore_ascii_case("tcpSettings"))
        });
    if let Some(obj) = raw_like {
        if let Kind::Object(tf) = &obj.value.kind {
            if let Some(h) = tf.iter().find(|f| f.key.eq_ignore_ascii_case("header")) {
                let raw_tcp = format!("{head}infra/conf: Failed to build RAW config. > infra/conf: invalid TCP header config > ");
                if is_null(&h.value) {
                    return Some(format!(
                        "{raw_tcp}infra/conf: type not found in JSON context"
                    ));
                }
                let Kind::Object(hf) = &h.value.kind else {
                    return Some(format!(
                        "{raw_tcp}json: cannot unmarshal {} into Go value of type map[string]jsontext.Value",
                        kind_name(&h.value.kind)
                    ));
                };
                let Some(t) = hf.iter().find(|f| f.key.eq_ignore_ascii_case("type")) else {
                    return Some(format!(
                        "{raw_tcp}infra/conf: type not found in JSON context"
                    ));
                };
                if is_null(&t.value) {
                    return Some(format!("{raw_tcp}infra/conf: unknown config id: "));
                }
                if !matches!(t.value.kind, Kind::Leaf("string")) {
                    return Some(format!(
                        "{raw_tcp}json: cannot unmarshal {} into Go value of type string",
                        kind_name(&t.value.kind)
                    ));
                }
                let kind = &raw[t.value.start..t.value.end];
                let kind = kind.trim_matches('"');
                match kind {
                    "none" => {}
                    "http" => {
                        // 官方 `Authenticator` 的 request/response 都按文档顺序解码；headers 的
                        // 每个值是 `*conf.StringList`（批次 331）。
                        let sl_ok = |n: &Node| match &n.kind {
                            Kind::Leaf("string") => true,
                            Kind::Array(items) => items
                                .iter()
                                .all(|x| is_null(x) || matches!(x.kind, Kind::Leaf("string"))),
                            _ => false,
                        };
                        for sect in ["request", "response"] {
                            let Some(sec) = hf
                                .iter()
                                .find(|f| f.key.eq_ignore_ascii_case(sect))
                                .filter(|f| !is_null(&f.value))
                            else {
                                continue;
                            };
                            let sec_ty = if sect == "request" {
                                "conf.AuthenticatorRequest"
                            } else {
                                "conf.AuthenticatorResponse"
                            };
                            let Kind::Object(sf) = &sec.value.kind else {
                                return Some(format!(
                                    "{raw_tcp}json: cannot unmarshal {} into Go struct field Authenticator.{sect} of type {sec_ty}",
                                    kind_name(&sec.value.kind)
                                ));
                            };
                            for f in sf {
                                match f.key.as_str() {
                                    "version" | "method" | "status" | "reason" => {
                                        if !is_null(&f.value)
                                            && !matches!(f.value.kind, Kind::Leaf("string"))
                                        {
                                            return Some(format!(
                                                "{raw_tcp}json: cannot unmarshal {} into Go struct field Authenticator.{sect}.{} of type string",
                                                kind_name(&f.value.kind),
                                                f.key
                                            ));
                                        }
                                    }
                                    "path" => {
                                        if !is_null(&f.value) && !sl_ok(&f.value) {
                                            return Some(format!(
                                                "{raw_tcp}infra/conf: unknown format of a string list: {}",
                                                &raw[f.value.start..f.value.end]
                                            ));
                                        }
                                    }
                                    "headers" => {
                                        if is_null(&f.value) {
                                            continue;
                                        }
                                        let Kind::Object(hv) = &f.value.kind else {
                                            return Some(format!(
                                                "{raw_tcp}json: cannot unmarshal {} into Go struct field Authenticator.{sect}.headers of type map[string]*conf.StringList",
                                                kind_name(&f.value.kind)
                                            ));
                                        };
                                        for ent in hv {
                                            if is_null(&ent.value) || sl_ok(&ent.value) {
                                                continue;
                                            }
                                            return Some(format!(
                                                "{raw_tcp}infra/conf: unknown format of a string list: {}",
                                                &raw[ent.value.start..ent.value.end]
                                            ));
                                        }
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                    other => {
                        return Some(format!("{raw_tcp}infra/conf: unknown config id: {other}"))
                    }
                }
            }
        }
    }
    for key in ["xhttpSettings", "splithttpSettings"] {
        if let Some(obj) = ss_fields.iter().find(|f| f.key.eq_ignore_ascii_case(key)) {
            if let Kind::Object(tf) = &obj.value.kind {
                // 顶层枚举取值：官方在 stream settings 构建期就报，早于协议 handler。
                if let Some(msg) = xhttp_top_enum_error(raw, tf, &head) {
                    return Some(msg);
                }
                // 官方 `SplitHTTPConfig.Build`：`extra` 存在时整个 config 被 extra 覆盖，
                // 于是只有 extra 里的 `headers` 参与校验；否则看顶层 `headers`。
                // `httpupgradeSettings` 同理（`HttpUpgradeConfig.Build` 直接遍历 Headers）。
                if let Some(msg) = xhttp_headers_host_error(tf, &head) {
                    return Some(msg);
                }
                if let Some(e) = tf.iter().find(|f| f.key.eq_ignore_ascii_case("extra")) {
                    if !is_null(&e.value) && !matches!(e.value.kind, Kind::Object(_)) {
                        return Some(format!(
                        "{head}infra/conf: Failed to build XHTTP config. > \
infra/conf: Failed to unmarshal \"extra\". > json: cannot unmarshal {} into Go value of type conf.SplitHTTPConfig",
                        kind_name(&e.value.kind)
                    ));
                    }
                    // 批次 327：`extra` 是按 `SplitHTTPConfig` 自身反序列化的，字段类型错误
                    // 走 Build 期 `Failed to unmarshal "extra".` 链（不是解码期）。
                    if let Kind::Object(ef) = &e.value.kind {
                        let ex_head = format!(
                            "{head}infra/conf: Failed to build XHTTP config. > \
infra/conf: Failed to unmarshal \"extra\". > "
                        );
                        for f in ef {
                            if is_null(&f.value) {
                                continue;
                            }
                            let key = f.key.as_str();
                            let want = match key {
                                "noGRPCHeader" | "noSSEHeader" | "xPaddingObfsMode" => Some("bool"),
                                "xPaddingPlacement"
                                | "xPaddingMethod"
                                | "xPaddingKey"
                                | "xPaddingHeader"
                                | "seqPlacement"
                                | "uplinkDataPlacement" => Some("string"),
                                "serverMaxHeaderBytes" => Some("int32"),
                                "scMaxBufferedPosts" => Some("int64"),
                                "xmux" => {
                                    if matches!(f.value.kind, Kind::Object(_)) {
                                        None
                                    } else {
                                        return Some(format!(
                                        "{ex_head}json: cannot unmarshal {} into Go struct field SplitHTTPConfig.xmux of type conf.XmuxConfig",
                                        kind_name(&f.value.kind)
                                    ));
                                    }
                                }
                                "downloadSettings" => {
                                    if matches!(f.value.kind, Kind::Object(_)) {
                                        None
                                    } else {
                                        return Some(format!(
                                        "{ex_head}json: cannot unmarshal {} into Go struct field SplitHTTPConfig.downloadSettings of type conf.StreamConfig",
                                        kind_name(&f.value.kind)
                                    ));
                                    }
                                }
                                "xPaddingBytes"
                                | "scMaxEachPostBytes"
                                | "scMinPostsIntervalMs"
                                | "scStreamUpServerSecs"
                                | "uplinkChunkSize" => {
                                    if !int32_range_ok(raw, &f.value) {
                                        return Some(format!(
                                        "{ex_head}infra/conf: Invalid integer range, expected either string of form \"1-2\" or plain integer."
                                    ));
                                    }
                                    None
                                }
                                _ => None,
                            };
                            if let Some(want) = want {
                                let ok = match want {
                                    "bool" => matches!(f.value.kind, Kind::Leaf("bool")),
                                    "string" => matches!(f.value.kind, Kind::Leaf("string")),
                                    "int32" | "int64" => {
                                        matches!(f.value.kind, Kind::Leaf("number"))
                                            && !raw[f.value.start..f.value.end]
                                                .contains(['.', 'e', 'E'])
                                    }
                                    _ => true,
                                };
                                if !ok {
                                    return Some(format!(
                                    "{ex_head}json: cannot unmarshal {} into Go struct field SplitHTTPConfig.{key} of type {want}",
                                    kind_name(&f.value.kind)
                                ));
                                }
                            }
                        }
                        // 类型都通过后再验 placement/method 的取值白名单。
                        for (key, what) in [
                            ("xPaddingPlacement", "padding placement"),
                            ("xPaddingMethod", "padding method"),
                            ("seqPlacement", "seq placement"),
                            ("uplinkDataPlacement", "uplink data placement"),
                        ] {
                            let Some(f) = ef.iter().find(|f| f.key.eq_ignore_ascii_case(key))
                            else {
                                continue;
                            };
                            let Some(v) = node_str(raw, &f.value) else {
                                continue;
                            };
                            let ok = match key {
                                "xPaddingPlacement" | "seqPlacement" | "uplinkDataPlacement" => {
                                    matches!(v.as_str(), "" | "query" | "cookie" | "header")
                                }
                                _ => matches!(v.as_str(), "" | "repeat-x" | "tokenish"),
                            };
                            if !ok {
                                return Some(format!(
                                "{head}infra/conf: Failed to build XHTTP config. > infra/conf: unsupported {what}: {v}"
                            ));
                            }
                        }
                    }
                }
                // 顶层 `mode` / `xPaddingBytes` 属 `SplitHTTPConfig.Build`，在协议
                // settings 之前构建，所以 settings 自身的类型错会被它们压过。
                if let Some(m) = tf.iter().find(|f| f.key.eq_ignore_ascii_case("mode")) {
                    if let Kind::Leaf("string") = m.value.kind {
                        let v = node_str(raw, &m.value).unwrap_or_default();
                        let ok = v.is_empty()
                            || matches!(
                                v.as_str(),
                                "auto" | "packet-up" | "stream-up" | "stream-one"
                            );
                        if !ok {
                            return Some(format!(
                                "{head}infra/conf: Failed to build XHTTP config. > infra/conf: unsupported mode: {v}"
                            ));
                        }
                    }
                }
                if let Some(b) = tf
                    .iter()
                    .find(|f| f.key.eq_ignore_ascii_case("xPaddingBytes"))
                {
                    let nums = match (&b.value.kind, node_num(raw, &b.value)) {
                        // 单个数字等价于 `from == to == n`（官方 Int32Range 的标量形式）。
                        (Kind::Leaf("number"), Some(n)) => Some((n, n)),
                        (Kind::Leaf("string"), _) => node_str(raw, &b.value).and_then(|t| {
                            if t.is_empty() {
                                return Some((0, 0));
                            }
                            match t.split_once('-') {
                                Some((a, c)) => Some((a.parse().ok()?, c.parse().ok()?)),
                                None => {
                                    let n = t.parse().ok()?;
                                    Some((n, n))
                                }
                            }
                        }),
                        _ => None,
                    };
                    if let Some((from, to)) = nums {
                        if (from, to) != (0, 0) && (from <= 0 || to <= 0) {
                            return Some(format!(
                                "{head}infra/conf: Failed to build XHTTP config. > infra/conf: xPaddingBytes cannot be disabled"
                            ));
                        }
                    }
                }
            }
        }
    }
    if let Some(obj) = ss_fields
        .iter()
        .find(|f| f.key.eq_ignore_ascii_case("sockopt"))
    {
        if let Kind::Object(tf) = &obj.value.kind {
            if let Some(t) = tf
                .iter()
                .find(|f| f.key.eq_ignore_ascii_case("tcpFastOpen"))
            {
                let ok = matches!(t.value.kind, Kind::Leaf("bool") | Kind::Leaf("number"))
                    || is_null(&t.value);
                if !ok {
                    return Some(format!(
                        "{head}infra/conf: Failed to build sockopt. > infra/conf: tcpFastOpen: only boolean and integer value is acceptable"
                    ));
                }
            }
            if let Some(t) = tf
                .iter()
                .find(|f| f.key.eq_ignore_ascii_case("domainStrategy"))
                .filter(|f| !is_null(&f.value))
            {
                let v = node_str(raw, &t.value).unwrap_or_default();
                let ok = matches!(
                    v.to_ascii_lowercase().as_str(),
                    "" | "asis"
                        | "useip"
                        | "useipv4"
                        | "useipv6"
                        | "useipv4v6"
                        | "useipv6v4"
                        | "forceip"
                        | "forceipv4"
                        | "forceipv6"
                        | "forceipv4v6"
                        | "forceipv6v4"
                );
                if !ok {
                    return Some(format!(
                        "{head}infra/conf: Failed to build sockopt. > infra/conf: unsupported domain strategy: {v}"
                    ));
                }
            }
        }
    }
    // finalmask 的 mask 构建在 sockopt 之后（实测顺序）。
    if let Some(fm) = ss_fields
        .iter()
        .find(|f| f.key.eq_ignore_ascii_case("finalmask"))
    {
        if let Kind::Object(ff) = &fm.value.kind {
            for (fname, table) in [
                (
                    "tcp",
                    &[
                        ("fragment", "conf.FragmentMask"),
                        ("sudoku", "conf.Sudoku"),
                        ("header-custom", "conf.HeaderCustomTCP"),
                        ("filter", "conf.Filter"),
                        ("xmc", "conf.XMC"),
                    ][..],
                ),
                (
                    "udp",
                    &[
                        ("noise", "conf.NoiseMask"),
                        ("sudoku", "conf.Sudoku"),
                        ("xdns", "conf.XDNS"),
                        ("header-custom", "conf.HeaderCustomUDP"),
                        ("mkcp-legacy", "conf.MkcpLegacy"),
                        ("realm", "conf.Realm"),
                        ("salamander", "conf.Salamander"),
                        ("xicmp", "conf.Xicmp"),
                        ("filter", "conf.Filter"),
                        // 官方 `udpmaskLoader` 还注册了 udphop（`conf.UDPHop`）。
                        // 漏掉这项时，settings 非对象的 udphop 会被误报成
                        // `unknown config id: udphop`，而官方报的是 json 类型错。
                        ("udphop", "conf.UDPHop"),
                    ][..],
                ),
            ] {
                let Some(arr) = ff.iter().find(|f| f.key.eq_ignore_ascii_case(fname)) else {
                    continue;
                };
                let Kind::Array(items) = &arr.value.kind else {
                    continue;
                };
                for item in items {
                    let Kind::Object(ef) = &item.kind else {
                        continue;
                    };
                    let ty = ef
                        .iter()
                        .find(|f| f.key.eq_ignore_ascii_case("type"))
                        .filter(|f| !is_null(&f.value))
                        .and_then(|f| node_str(raw, &f.value))
                        .unwrap_or_default();
                    let mask_head =
                        format!("{head}infra/conf: failed to build mask with type {ty} > ");
                    // type 缺失/null：官方一律 `unknown config id:`（尾空格）。
                    if ty.is_empty() {
                        return Some(format!("{mask_head}infra/conf: unknown config id: "));
                    }
                    // 不在本 loader 注册表里的 type：官方同样报 `unknown config id`。
                    // tcp/udp 两张表的差异（xmc 只在 tcp、fragment 只在 tcp 等）由此natural
                    // 覆盖，不能只看“是否为已知类型”。
                    if !table.iter().any(|(t, _)| *t == ty.as_str()) {
                        return Some(format!("{mask_head}infra/conf: unknown config id: {ty}"));
                    }
                    // settings 是对象/缺失时交给协议侧的 mask 构建逻辑（filter/xmc/mkcp 等内部校验在那里）；
                    // 只有 settings 形态非法时，官方才在反序列化这一步失败。
                    let Some(st) = ef
                        .iter()
                        .find(|f| f.key.eq_ignore_ascii_case("settings"))
                        .filter(|f| !is_null(&f.value))
                    else {
                        // 官方 `Mask.Build` 对缺失/null 的 settings 当 `{}`：udphop 的 `mode`
                        // 空串经 `strings.Split(mode, ",")` 得到空段，落 default 报
                        // `invalid mode `（带尾随空格）。这条属于该元素自身的 Build，
                        // 必须在遍历到下一个元素之前报出。
                        if ty.eq_ignore_ascii_case("udphop") {
                            return Some(format!("{mask_head}infra/conf: invalid mode "));
                        }
                        // 官方 `Mask.Build` 对缺失/null 的 settings 传 `{}`：xmc 先判
                        // `len(Profiles)==0`，于是直接报 `minecraft profiles are required`。
                        // 注意 xmc 只注册在 tcp loader 上，udp 侧是 `unknown config id`。
                        if fname == "tcp" && ty == "xmc" {
                            return Some(format!("{mask_head}minecraft profiles are required"));
                        }
                        // realm 的 url 缺失即空串：`url.Parse("")` 的 scheme 为空，报 invalid scheme。
                        if fname == "udp" && ty == "realm" {
                            return Some(format!("{mask_head}infra/conf: invalid scheme"));
                        }
                        continue;
                    };
                    if let Kind::Object(sf) = &st.value.kind {
                        // settings 内部字段（批次 252）：各 mask 的 unmarshal 层类型错误。
                        let sub = |k: &str| {
                            sf.iter()
                                .find(|f| f.key.eq_ignore_ascii_case(k))
                                .filter(|f| !is_null(&f.value))
                        };
                        // 各 mask 的 `Build` 期校验（官方 `Mask.Build` 先跑它们，早于协议
                        // settings 的解码），不覆盖这些时会被 settings 的解码错抢在前面。
                        match (fname, ty.as_str()) {
                            ("udp", "noise") => {
                                // 官方 `NoiseMask.Build`：脚本走 xlua 编译，否则逐个 item 校验。
                                let script = sub("script")
                                    .filter(|f| !is_null(&f.value))
                                    .and_then(|f| node_str(raw, &f.value))
                                    .unwrap_or_default();
                                let items: Vec<&Node> = match sub("noise").map(|f| &f.value.kind) {
                                    Some(Kind::Array(v)) => v.iter().collect(),
                                    _ => Vec::new(),
                                };
                                if !script.is_empty() {
                                    if !items.is_empty() {
                                        return Some(format!(
                                            "{mask_head}infra/conf: \"script\" and \"noise\" can't be used together"
                                        ));
                                    }
                                    // 官方 `filesystem.ResolveLuaFile`：先看扩展名，绝对路径直接用，
                                    // 相对路径依次在 CONFDIR、CONFIG、当前目录、可执行文件目录里找。
                                    // 找到后官方会真编译 Lua；rxray 没有 Lua 前端，沿用既有的兜底文案。
                                    let ext = std::path::Path::new(&script)
                                        .extension()
                                        .and_then(|e| e.to_str())
                                        .is_some_and(|e| e.eq_ignore_ascii_case("lua"));
                                    let path = std::path::Path::new(&script);
                                    let found = if !ext {
                                        false
                                    } else if path.is_absolute() {
                                        path.exists()
                                    } else {
                                        let dirs = [
                                            std::env::var("XRAY_LOCATION_CONFDIR")
                                                .unwrap_or_default(),
                                            std::env::var("XRAY_LOCATION_CONFIG")
                                                .unwrap_or_default(),
                                            ".".to_string(),
                                            std::env::current_exe()
                                                .ok()
                                                .and_then(|p| {
                                                    p.parent().map(|d| d.display().to_string())
                                                })
                                                .unwrap_or_default(),
                                        ];
                                        dirs.iter()
                                            .filter(|d| !d.is_empty())
                                            .any(|d| std::path::Path::new(d).join(&script).exists())
                                    };
                                    let err = if !ext {
                                        "Lua file extension must be .lua".to_string()
                                    } else if found {
                                        "rxray has no Lua runtime".to_string()
                                    } else if path.is_absolute() {
                                        format!("open {script}: no such file or directory")
                                    } else {
                                        "file does not exist".to_string()
                                    };
                                    return Some(format!(
                                        "{mask_head}infra/conf: failed to compile the noise script > {err}"
                                    ));
                                }
                                for it in items {
                                    let Kind::Object(of) = &it.kind else { continue };
                                    let g =
                                        |k: &str| of.iter().find(|f| f.key.eq_ignore_ascii_case(k));
                                    // 解码期：`rand` / `randRange` / `delay` 都是 `conf.Int32Range`。
                                    for k in ["rand", "randRange", "delay"] {
                                        let Some(f) = g(k).filter(|f| !is_null(&f.value)) else {
                                            continue;
                                        };
                                        let ok = match &f.value.kind {
                                            Kind::Leaf("number") => true,
                                            Kind::Leaf("string") => parse_int_range(
                                                &node_str(raw, &f.value).unwrap_or_default(),
                                            )
                                            .is_some(),
                                            _ => false,
                                        };
                                        if !ok {
                                            return Some(format!(
                                                "{mask_head}infra/conf: Invalid integer range, expected either string of form \"1-2\" or plain integer."
                                            ));
                                        }
                                    }
                                    let packet = g("packet").filter(|f| !is_null(&f.value));
                                    let rand_to = g("rand")
                                        .filter(|f| !is_null(&f.value))
                                        .and_then(|f| node_range_max(raw, &f.value))
                                        .unwrap_or(0);
                                    if packet.is_some() && rand_to > 0 {
                                        return Some(format!(
                                            "{mask_head}infra/conf: len(item.Packet) > 0 && item.Rand.To > 0"
                                        ));
                                    }
                                    let ty = g("type")
                                        .filter(|f| !is_null(&f.value))
                                        .and_then(|f| node_str(raw, &f.value))
                                        .unwrap_or_default();
                                    if ty.eq_ignore_ascii_case("exp") {
                                        let Some(p) = packet else {
                                            return Some(format!(
                                                "{mask_head}infra/conf: \"packet\" of noise \"type\": \"exp\" must be a string > unexpected end of JSON input"
                                            ));
                                        };
                                        if !matches!(p.value.kind, Kind::Leaf("string")) {
                                            return Some(format!(
                                                "{mask_head}infra/conf: \"packet\" of noise \"type\": \"exp\" must be a string > json: cannot unmarshal {} into Go value of type string",
                                                kind_name(&p.value.kind)
                                            ));
                                        }
                                        let exp = node_str(raw, &p.value).unwrap_or_default();
                                        if let Err(e) = check_noise_exp(&exp) {
                                            return Some(format!("{mask_head}infra/conf: {e}"));
                                        }
                                        continue;
                                    }
                                    // `randRange` 缺省时是 0-255，越界即 `invalid randRange`。
                                    let (mut lo, mut hi) = (0i64, 255i64);
                                    if let Some(f) = g("randRange").filter(|f| !is_null(&f.value)) {
                                        if let Some(pair) = node_range_pair(raw, &f.value) {
                                            lo = pair.0;
                                            hi = pair.1;
                                        }
                                    }
                                    if lo < 0 || hi > 255 {
                                        return Some(format!(
                                            "{mask_head}infra/conf: invalid randRange"
                                        ));
                                    }
                                    // `PraseByteSlice`：按 type 解 packet。
                                    let Some(p) = packet else { continue };
                                    let ty_l = ty.to_ascii_lowercase();
                                    match ty_l.as_str() {
                                        "" | "array" => {
                                            if matches!(p.value.kind, Kind::Leaf("string")) {
                                                let txt =
                                                    node_str(raw, &p.value).unwrap_or_default();
                                                if let Err(e) =
                                                    crate::app::validate::go_base64_check(&txt)
                                                {
                                                    return Some(format!("{mask_head}{e}"));
                                                }
                                            }
                                        }
                                        "str" | "hex" | "base64" => {
                                            if !matches!(p.value.kind, Kind::Leaf("string")) {
                                                return Some(format!(
                                                    "{mask_head}json: cannot unmarshal {} into Go value of type string",
                                                    kind_name(&p.value.kind)
                                                ));
                                            }
                                            let txt = node_str(raw, &p.value).unwrap_or_default();
                                            let check = if ty_l == "hex" {
                                                crate::app::validate::go_hex_check(&txt)
                                            } else if ty_l == "base64" {
                                                crate::app::validate::go_base64_check(&txt)
                                            } else {
                                                Ok(())
                                            };
                                            if let Err(e) = check {
                                                return Some(format!("{mask_head}{e}"));
                                            }
                                        }
                                        _ => {
                                            return Some(format!(
                                                "{mask_head}infra/conf: unknown type"
                                            ))
                                        }
                                    }
                                }
                            }
                            ("tcp", "fragment") => {
                                // `lengths` / `delays` / `length` / `interval` / `maxSplit`
                                // 都是 `conf.Int32Range`，解码期就校验，所以这些错误要先于
                                // Build 期的 packets / lengths 末项检查报，且彼此按字段在 JSON
                                // 里的出现顺序取第一个。
                                let range_err = format!(
                                    "{mask_head}infra/conf: Invalid integer range, expected either string of form \"1-2\" or plain integer."
                                );
                                let mut decode_errs: Vec<(usize, String)> = Vec::new();
                                for key in ["lengths", "delays"] {
                                    let Some(f) = sub(key) else { continue };
                                    if is_null(&f.value) {
                                        continue;
                                    }
                                    // 官方字段是 `[]conf.Int32Range`，非数组（非 null）直接解码失败。
                                    let Kind::Array(items) = &f.value.kind else {
                                        decode_errs.push((
                                            f.value.start,
                                            format!(
                                                "{mask_head}json: cannot unmarshal {} into Go struct field FragmentMask.{key} of type []conf.Int32Range",
                                                kind_name(&f.value.kind)
                                            ),
                                        ));
                                        continue;
                                    };
                                    for it in items {
                                        let ok = match &it.kind {
                                            Kind::Leaf("number") | Kind::Leaf("null") => true,
                                            Kind::Leaf("string") => valid_int_range(
                                                &node_str(raw, it).unwrap_or_default(),
                                            ),
                                            _ => false,
                                        };
                                        if !ok {
                                            decode_errs.push((it.start, range_err.clone()));
                                            break;
                                        }
                                    }
                                }
                                for key in ["length", "maxSplit"] {
                                    let Some(f) = sub(key) else { continue };
                                    if is_null(&f.value) {
                                        continue;
                                    }
                                    let ok = match &f.value.kind {
                                        Kind::Leaf("number") => true,
                                        Kind::Leaf("string") => valid_int_range(
                                            &node_str(raw, &f.value).unwrap_or_default(),
                                        ),
                                        _ => false,
                                    };
                                    if !ok {
                                        decode_errs.push((f.value.start, range_err.clone()));
                                    }
                                }
                                if !decode_errs.is_empty() {
                                    decode_errs.sort_by_key(|(pos, _)| *pos);
                                    return Some(decode_errs.remove(0).1);
                                }
                                // Build 期：packets 走 ParseRangeString，非法是
                                // `invalid range string: X`，解析出 0 则是 `PacketsFrom can't be 0`。
                                let packets = sub("packets")
                                    .and_then(|f| node_str(raw, &f.value))
                                    .unwrap_or_default();
                                if !packets.is_empty() && !packets.eq_ignore_ascii_case("tlshello")
                                {
                                    match parse_int_range(&packets) {
                                        None => {
                                            return Some(format!(
                                                "{mask_head}infra/conf: Invalid PacketsFrom > infra/conf: invalid range string: {packets}"
                                            ))
                                        }
                                        Some((0, _)) => {
                                            return Some(format!(
                                                "{mask_head}infra/conf: PacketsFrom can't be 0"
                                            ))
                                        }
                                        Some(_) => {}
                                    }
                                }
                                // Build 期：`lengths` 非空时取末项的 min，否则取 `length` 的
                                // min（缺省即 0）；为 0 就报这条。
                                let last_min = match sub("lengths") {
                                    Some(f) => match &f.value.kind {
                                        Kind::Array(items) => {
                                            items.last().and_then(|it| node_range_min(raw, it))
                                        }
                                        _ => None,
                                    },
                                    None => None,
                                };
                                let min_is_zero = match last_min {
                                    Some(v) => v == 0,
                                    None => match sub("length") {
                                        Some(f) => node_range_min(raw, &f.value)
                                            .map(|v| v == 0)
                                            .unwrap_or(false),
                                        None => true,
                                    },
                                };
                                if min_is_zero {
                                    return Some(format!(
                                        "{mask_head}infra/conf: last lengths entry min can't be 0"
                                    ));
                                }
                            }
                            ("tcp", "header-custom") => {
                                // 官方 `HeaderCustomTCP.Servers [][]TCPItem`：每个槽位是一组 item，
                                // 传对象（而不是数组）时解成 `[]conf.TCPItem` 失败。
                                if let Some(f) = sub("servers") {
                                    if let Kind::Array(items) = &f.value.kind {
                                        for (i, it) in items.iter().enumerate() {
                                            let Kind::Array(pair) = &it.kind else {
                                                if matches!(it.kind, Kind::Leaf("null")) {
                                                    continue;
                                                }
                                                return Some(format!(
                                                    "{mask_head}json: cannot unmarshal {} into HeaderCustomTCP.servers.{i} of type []conf.TCPItem",
                                                    kind_name(&it.kind)
                                                ));
                                            };
                                            for inner in pair {
                                                let Kind::Object(of) = &inner.kind else {
                                                    continue;
                                                };
                                                let t = of
                                                    .iter()
                                                    .find(|f| f.key.eq_ignore_ascii_case("type"))
                                                    .filter(|f| !is_null(&f.value))
                                                    .and_then(|f| node_str(raw, &f.value))
                                                    .unwrap_or_default();
                                                let has_packet = of.iter().any(|f| {
                                                    f.key.eq_ignore_ascii_case("packet")
                                                        && !is_null(&f.value)
                                                });
                                                // hex 缺 packet：官方把空串当 JSON 解析，报这个。
                                                if t == "hex" && !has_packet {
                                                    return Some(format!(
                                                        "{mask_head}unexpected end of JSON input"
                                                    ));
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            ("udp", "xicmp") => {
                                if let Some(f) = sub("ips") {
                                    if let Kind::Array(items) = &f.value.kind {
                                        for it in items {
                                            let Kind::Leaf("string") = &it.kind else {
                                                continue;
                                            };
                                            let ip = node_str(raw, it).unwrap_or_default();
                                            if ip.parse::<std::net::IpAddr>().is_err() {
                                                return Some(format!(
                                                    "{mask_head}ParseAddr({ip:?}): unable to parse IP"
                                                ));
                                            }
                                        }
                                    }
                                }
                            }
                            ("udp", "udphop") => {
                                let mode = sub("mode")
                                    .and_then(|f| node_str(raw, &f.value))
                                    .unwrap_or_default();
                                // 官方按 `,` 切段后逐段查（不 trim），报错时给的是出错的那一段。
                                for seg in mode.split(',') {
                                    if !matches!(
                                        seg.to_ascii_lowercase().as_str(),
                                        "intervallocal" | "intervalremote" | "perconnremote"
                                    ) {
                                        return Some(format!(
                                            "{mask_head}infra/conf: invalid mode {seg}"
                                        ));
                                    }
                                }
                            }
                            ("udp", "realm") => {
                                let url = sub("url")
                                    .and_then(|f| node_str(raw, &f.value))
                                    .unwrap_or_default();
                                let (scheme, rest) = match url.split_once("://") {
                                    Some((a, b)) => (a, b),
                                    None => ("", url.as_str()),
                                };
                                // 官方 `errors.New("invalid scheme", u.Scheme)` 是可变参数拼接，
                                // 不插空格，所以空 scheme 时末尾没有内容。
                                if scheme != "realm" && scheme != "realm+http" {
                                    return Some(format!(
                                        "{mask_head}infra/conf: invalid scheme{scheme}"
                                    ));
                                }
                                let (authority, path) = match rest.split_once('/') {
                                    Some((a, p)) => (a, p),
                                    None => (rest, ""),
                                };
                                let token = authority
                                    .rsplit_once('@')
                                    .map(|(u, _)| u)
                                    .unwrap_or_default();
                                if token.is_empty() {
                                    return Some(format!("{mask_head}infra/conf: invalid token"));
                                }
                                if path.is_empty() {
                                    return Some(format!("{mask_head}infra/conf: invalid id"));
                                }
                            }
                            _ => {}
                        }
                        // xmc（minecraft）的 `Build` 只做结构内校验，不依赖 Go 的字段级
                        // 解码文案，直接复用 confpb 的实现：官方顺序是 profiles 空 →
                        // password 空 → 逐个 profile（username / UUID / textures）。
                        if fname == "tcp" && ty == "xmc" {
                            // 官方 `encoding/json` 阶段先报字段级类型错，报错顺序按 JSON 里
                            // 字段出现的先后（一次解码遇到第一个类型不符即停）。
                            for f in sf {
                                match f.key.to_ascii_lowercase().as_str() {
                                    "hostname" | "password" => {
                                        if !is_null(&f.value)
                                            && !matches!(f.value.kind, Kind::Leaf("string"))
                                        {
                                            let go = f.key.to_ascii_lowercase();
                                            return Some(format!(
                                                "{mask_head}json: cannot unmarshal {} into Go struct field XMC.{go} of type string",
                                                kind_name(&f.value.kind)
                                            ));
                                        }
                                    }
                                    "profiles" => {
                                        if is_null(&f.value) {
                                            continue;
                                        }
                                        let Kind::Array(items) = &f.value.kind else {
                                            return Some(format!(
                                                "{mask_head}json: cannot unmarshal {} into Go struct field XMC.profiles of type []conf.XMCProfile",
                                                kind_name(&f.value.kind)
                                            ));
                                        };
                                        for (i, it) in items.iter().enumerate() {
                                            // `[]XMCProfile` 是值切片：`null` 元素解成零值结构体。
                                            if matches!(it.kind, Kind::Leaf("null")) {
                                                continue;
                                            }
                                            let Kind::Object(pf) = &it.kind else {
                                                return Some(format!(
                                                    "{mask_head}json: cannot unmarshal {} into XMC.profiles.{i} of type conf.XMCProfile",
                                                    kind_name(&it.kind)
                                                ));
                                            };
                                            for g in pf {
                                                let gk = g.key.to_ascii_lowercase();
                                                if !matches!(
                                                    gk.as_str(),
                                                    "username"
                                                        | "uuid"
                                                        | "texturesvalue"
                                                        | "texturessignature"
                                                ) {
                                                    continue;
                                                }
                                                if !is_null(&g.value)
                                                    && !matches!(g.value.kind, Kind::Leaf("string"))
                                                {
                                                    let go = match gk.as_str() {
                                                        "texturesvalue" => "texturesValue",
                                                        "texturessignature" => "texturesSignature",
                                                        o => o,
                                                    };
                                                    return Some(format!(
                                                        "{mask_head}json: cannot unmarshal {} into Go struct field XMC.profiles.{i}.{go} of type string",
                                                        kind_name(&g.value.kind)
                                                    ));
                                                }
                                            }
                                        }
                                    }
                                    _ => {}
                                }
                            }
                            if let Ok(mut v) = serde_json::from_str::<serde_json::Value>(
                                &raw[st.value.start..st.value.end],
                            ) {
                                if let serde_json::Value::Object(obj) = &mut v {
                                    canon_keys(obj, &["hostname", "profiles", "password"]);
                                    if let Some(serde_json::Value::Array(ps)) =
                                        obj.get_mut("profiles")
                                    {
                                        for p in ps.iter_mut() {
                                            if let serde_json::Value::Object(po) = p {
                                                canon_keys(
                                                    po,
                                                    &[
                                                        "username",
                                                        "uuid",
                                                        "texturesValue",
                                                        "texturesSignature",
                                                    ],
                                                );
                                            }
                                        }
                                    }
                                }
                                if let Some(obj) = v.as_object() {
                                    if let Err(e) = crate::conf::confpb::build_xmc_mask(obj) {
                                        return Some(format!("{mask_head}{e}"));
                                    }
                                }
                            }
                        }
                        match ty.as_str() {
                            "fragment" => {
                                if let Some(f) = sub("lengths") {
                                    if !matches!(f.value.kind, Kind::Array(_)) {
                                        return Some(format!(
                                            "{mask_head}json: cannot unmarshal {} into Go struct field FragmentMask.lengths of type []conf.Int32Range",
                                            kind_name(&f.value.kind)
                                        ));
                                    }
                                    if let Kind::Array(items) = &f.value.kind {
                                        for it in items {
                                            let ok = matches!(
                                                it.kind,
                                                Kind::Leaf("string") | Kind::Leaf("number")
                                            );
                                            if !ok {
                                                return Some(format!(
                                                    "{mask_head}infra/conf: Invalid integer range, expected either string of form \"1-2\" or plain integer."
                                                ));
                                            }
                                        }
                                    }
                                }
                                if let Some(f) = sub("delays") {
                                    if !matches!(f.value.kind, Kind::Array(_)) {
                                        return Some(format!(
                                            "{mask_head}json: cannot unmarshal {} into Go struct field FragmentMask.delays of type []conf.Int32Range",
                                            kind_name(&f.value.kind)
                                        ));
                                    }
                                    if let Kind::Array(items) = &f.value.kind {
                                        for it in items {
                                            let ok = matches!(
                                                it.kind,
                                                Kind::Leaf("string") | Kind::Leaf("number")
                                            );
                                            if !ok {
                                                return Some(format!(
                                                    "{mask_head}infra/conf: Invalid integer range, expected either string of form \"1-2\" or plain integer."
                                                ));
                                            }
                                        }
                                    }
                                }
                            }
                            // `filter` 在 tcp / udp 两张表里都注册，官方 `Filter.Build`
                            // 先把两组 IP 规则整体解析，任一非法就整体报错。
                            "filter" => {
                                for key in ["blockedSourceIPs", "allowedSourceIPs"] {
                                    let Some(f) = sub(key) else { continue };
                                    let Kind::Array(items) = &f.value.kind else {
                                        continue;
                                    };
                                    for (i, it) in items.iter().enumerate() {
                                        let Kind::Leaf("string") = &it.kind else {
                                            return Some(format!(
                                                "{mask_head}json: cannot unmarshal {} into Filter.{key}.{i} of type string",
                                                kind_name(&it.kind)
                                            ));
                                        };
                                        let txt = node_str(raw, it).unwrap_or_default();
                                        if let Err(e) =
                                            crate::app::validate::check_geodata_ip_rule(&txt)
                                        {
                                            return Some(format!(
                                                "{mask_head}infra/conf: invalid \"{key}\" > {e}"
                                            ));
                                        }
                                    }
                                }
                            }
                            "sudoku" => {
                                if let Some(f) = sub("password") {
                                    if !matches!(f.value.kind, Kind::Leaf("string")) {
                                        return Some(format!(
                                            "{mask_head}json: cannot unmarshal {} into Go struct field Sudoku.password of type string",
                                            kind_name(&f.value.kind)
                                        ));
                                    }
                                }
                                // `Sudoku` 其余字段（官方 `transport_finalmask.go:789`）：
                                // 表名是字符串、表名列表是字符串数组、padding 是无符号 32 位。
                                for k in ["ascii", "customTable", "custom_table"] {
                                    if let Some(f) = sub(k) {
                                        if !matches!(f.value.kind, Kind::Leaf("string")) {
                                            return Some(format!(
                                                "{mask_head}json: cannot unmarshal {} into Go struct field Sudoku.{k} of type string",
                                                kind_name(&f.value.kind)
                                            ));
                                        }
                                    }
                                }
                                for k in ["customTables", "custom_tables"] {
                                    let Some(f) = sub(k) else { continue };
                                    match &f.value.kind {
                                        Kind::Array(items) => {
                                            for (i, it) in items.iter().enumerate() {
                                                if is_null(it)
                                                    || matches!(it.kind, Kind::Leaf("string"))
                                                {
                                                    continue;
                                                }
                                                return Some(format!(
                                                    "{mask_head}json: cannot unmarshal {} into Sudoku.{k}.{i} of type string",
                                                    kind_name(&it.kind)
                                                ));
                                            }
                                        }
                                        other => {
                                            return Some(format!(
                                                "{mask_head}json: cannot unmarshal {} into Go struct field Sudoku.{k} of type []string",
                                                kind_name(other)
                                            ))
                                        }
                                    }
                                }
                                for k in ["paddingMin", "padding_min", "paddingMax", "padding_max"]
                                {
                                    let Some(f) = sub(k) else { continue };
                                    let ok = matches!(f.value.kind, Kind::Leaf("number")) && {
                                        let t = &raw[f.value.start..f.value.end];
                                        is_int_text(t)
                                            && t.parse::<u64>()
                                                .map(|v| v <= u32::MAX as u64)
                                                .unwrap_or(false)
                                    };
                                    if ok {
                                        continue;
                                    }
                                    // 数字类错官方会带上原值（`number -1`），其余只报类型名。
                                    let desc = match &f.value.kind {
                                        Kind::Leaf("number") => {
                                            format!("number {}", &raw[f.value.start..f.value.end])
                                        }
                                        other => kind_name(other).to_string(),
                                    };
                                    return Some(format!(
                                        "{mask_head}json: cannot unmarshal {desc} into Go struct field Sudoku.{k} of type uint32"
                                    ));
                                }
                            }
                            "salamander" => {
                                if let Some(f) = sub("password") {
                                    if !matches!(f.value.kind, Kind::Leaf("string")) {
                                        return Some(format!(
                                            "{mask_head}json: cannot unmarshal {} into Go struct field Salamander.password of type string",
                                            kind_name(&f.value.kind)
                                        ));
                                    }
                                }
                            }
                            "mkcp-legacy" => {
                                if let Some(f) = sub("header") {
                                    if !matches!(f.value.kind, Kind::Leaf("string")) {
                                        return Some(format!(
                                            "{mask_head}json: cannot unmarshal {} into Go struct field MkcpLegacy.header of type string",
                                            kind_name(&f.value.kind)
                                        ));
                                    }
                                    let v = node_str(raw, &f.value).unwrap_or_default();
                                    let lv = v.to_ascii_lowercase();
                                    let ok = lv.is_empty()
                                        || matches!(
                                            lv.as_str(),
                                            "srtp"
                                                | "dtls"
                                                | "utp"
                                                | "wireguard"
                                                | "dns"
                                                | "wechat"
                                        );
                                    if !ok {
                                        return Some(format!(
                                            "{mask_head}infra/conf: invalid header {v}"
                                        ));
                                    }
                                }
                            }
                            "xdns" => {
                                if let Some(f) = sub("domains") {
                                    match &f.value.kind {
                                        Kind::Array(items) => {
                                            for (i, it) in items.iter().enumerate() {
                                                if is_null(it) {
                                                    continue;
                                                }
                                                let Kind::Object(cf) = &it.kind else {
                                                    return Some(format!(
                                                        "{mask_head}json: cannot unmarshal {} into XDNS.domains.{i} of type conf.XDNSDomain",
                                                        kind_name(&it.kind)
                                                    ));
                                                };
                                                // 官方按 JSON 键序解 `XDNSDomain` 各字段：
                                                // `names []string`、`types []int32`、
                                                // `lenLimit`/`labelLimit`/`edns0` int32。
                                                for c in cf {
                                                    if is_null(&c.value) {
                                                        continue;
                                                    }
                                                    let low = c.key.to_ascii_lowercase();
                                                    let (tag, scalar_ty, elem_ty) = match low.as_str()
                                                    {
                                                        "names" => ("names", "[]string", Some("string")),
                                                        "types" => ("types", "[]int32", Some("int32")),
                                                        "lenlimit" => ("lenLimit", "int32", None),
                                                        "labellimit" => ("labelLimit", "int32", None),
                                                        "edns0" => ("edns0", "int32", None),
                                                        _ => continue,
                                                    };
                                                    let Some(et) = elem_ty else {
                                                        if kind_matches(raw, &c.value, "int32") {
                                                            continue;
                                                        }
                                                        return Some(format!(
                                                            "{mask_head}json: cannot unmarshal {} into Go struct field XDNS.domains.{i}.{tag} of type int32",
                                                            go_kind_text(raw, &c.value, "int32")
                                                        ));
                                                    };
                                                    let Kind::Array(xs) = &c.value.kind else {
                                                        return Some(format!(
                                                            "{mask_head}json: cannot unmarshal {} into Go struct field XDNS.domains.{i}.{tag} of type {scalar_ty}",
                                                            kind_name(&c.value.kind)
                                                        ));
                                                    };
                                                    for (j, x) in xs.iter().enumerate() {
                                                        if is_null(x) || kind_matches(raw, x, et) {
                                                            continue;
                                                        }
                                                        // `[]string` 元素错不带字面量（`number`），
                                                        // `[]int32` 元素错带（`number 2.5`）。
                                                        let shown = if et == "string" {
                                                            kind_name(&x.kind).to_string()
                                                        } else {
                                                            go_kind_text(raw, x, et)
                                                        };
                                                        return Some(format!(
                                                            "{mask_head}json: cannot unmarshal {shown} into XDNS.domains.{i}.{tag}.{j} of type {et}"
                                                        ));
                                                    }
                                                }
                                            }
                                        }
                                        _ => {
                                            return Some(format!(
                                                "{mask_head}json: cannot unmarshal {} into Go struct field XDNS.domains of type []conf.XDNSDomain",
                                                kind_name(&f.value.kind)
                                            ))
                                        }
                                    }
                                }
                            }
                            _ => {}
                        }
                        continue;
                    }
                    let Some(go) = table.iter().find(|(t, _)| *t == ty).map(|(_, g)| *g) else {
                        return Some(format!("{mask_head}infra/conf: unknown config id: {ty}"));
                    };
                    return Some(format!(
                        "{mask_head}json: cannot unmarshal {} into Go value of type {go}",
                        kind_name(&st.value.kind)
                    ));
                }
            }
        }
    }
    let _ = raw;
    if !inbound {
        // 官方 `SplitHTTPConfig.Build` 收尾那条：`stream-one` 不允许 `downloadSettings`。
        for key in ["xhttpSettings", "splithttpSettings"] {
            let Some(o) = ss_fields.iter().find(|f| f.key.eq_ignore_ascii_case(key)) else {
                continue;
            };
            let Kind::Object(of) = &o.value.kind else {
                continue;
            };
            let mode = of
                .iter()
                .find(|f| f.key.eq_ignore_ascii_case("mode"))
                .and_then(|f| node_str(raw, &f.value))
                .unwrap_or_default();
            if mode != "stream-one" {
                continue;
            }
            if let Some(d) = of
                .iter()
                .find(|f| f.key.eq_ignore_ascii_case("downloadSettings"))
            {
                if !is_null(&d.value) {
                    return Some(format!(
                        "{head}infra/conf: Failed to build XHTTP config. > infra/conf: Can not use \"downloadSettings\" in \"stream-one\" mode."
                    ));
                }
            }
        }
    }
    // 官方 `HttpUpgradeConfig.Build`：`headers` 里不允许 `host`（大小写不敏感）。
    // 与 network 无关，`HTTPUPGRADESettings != nil` 就会建（位置在 XHTTP / WS 之后）。
    if let Some(obj) = ss_fields
        .iter()
        .find(|f| f.key.eq_ignore_ascii_case("httpupgradeSettings"))
    {
        if let Kind::Object(tf) = &obj.value.kind {
            let chain =
                format!("{head}infra/conf: Failed to build HTTPUpgrade config. > infra/conf: ");
            if let Some(h) = tf.iter().find(|f| f.key.eq_ignore_ascii_case("headers")) {
                if let Kind::Object(hf) = &h.value.kind {
                    if hf.iter().any(|f| f.key.eq_ignore_ascii_case("host")) {
                        return Some(format!("{chain}\"headers\" can't contain \"host\""));
                    }
                }
            }
        }
    }
    // 官方 `StreamConfig.Build` 里 `hysteriaSettings` 的 `HysteriaConfig.Build` 是
    // stream 层校验（TLS/RAW 之后、协议 settings 之前）：version 必须为 2，
    // `udpIdleTimeout` 只能 0 或 2..=600。入站链路无「stream settings」中段。
    {
        if let Some(h) = ss_fields
            .iter()
            .find(|x| x.key.eq_ignore_ascii_case("hysteriaSettings"))
            .filter(|x| !is_null(&x.value))
        {
            let hy_err = |e: &str| {
                Some(format!(
                    "{head}infra/conf: Failed to build Hysteria config. > infra/conf: {e}"
                ))
            };
            let mut version: i64 = 0;
            let mut idle: Option<i64> = None;
            if let Kind::Object(hf) = &h.value.kind {
                for f in hf.iter() {
                    let k = f.key.to_ascii_lowercase();
                    if k == "version" || k == "udpidletimeout" {
                        if let Kind::Leaf("number") = f.value.kind {
                            if let Ok(n) = raw[f.value.start..f.value.end].parse::<i64>() {
                                if k == "version" {
                                    version = n;
                                } else {
                                    idle = Some(n);
                                }
                            }
                        }
                    }
                }
            }
            if version != 2 {
                return hy_err("version != 2");
            }
            if let Some(t) = idle {
                if t != 0 && !(2..=600).contains(&t) {
                    return hy_err("UdpIdleTimeout must be between 2 and 600");
                }
            }
        }
    }
    None
}

/// 官方 `net.ParseAddress` 的入参规范化，用于 `clientIp` 这类 `*Address` 字段的报错回显：
/// 先按 JSON 规则解转义，再去 `[v6]` 方括号；首尾不是字母数字时 `TrimSpace`。
fn node_address_text(raw: &str, n: &Node) -> String {
    let text = serde_json::from_str::<String>(&raw[n.start..n.end])
        .unwrap_or_else(|_| raw[n.start + 1..n.end.saturating_sub(1)].to_string());
    // 官方 `conf.Address.UnmarshalJSON` 先处理 `env:` 前缀（未设置取空串），再走 `net.ParseAddress`。
    let resolved = match text.strip_prefix("env:") {
        Some(name) => std::env::var(name).unwrap_or_default(),
        None => text,
    };
    normalize_address_text(&resolved)
}

fn normalize_address_text(text: &str) -> String {
    let mut addr = text;
    if addr.len() > 1 && addr.starts_with('[') && addr.ends_with(']') {
        addr = &addr[1..addr.len() - 1];
    }
    let alnum = |c: char| c.is_ascii_alphanumeric();
    let head_ok = addr.chars().next().map(alnum).unwrap_or(false);
    let tail_ok = addr.chars().last().map(alnum).unwrap_or(false);
    if !head_ok || !tail_ok {
        return addr.trim().to_string();
    }
    addr.to_string()
}

/// 官方 `StringList`：字符串、`null` 或字符串数组。
fn string_list_ok(raw: &str, n: &Node) -> bool {
    let _ = raw;
    match &n.kind {
        Kind::Leaf("string") | Kind::Leaf("null") => true,
        Kind::Array(items) => items
            .iter()
            .all(|x| is_null(x) || matches!(x.kind, Kind::Leaf("string"))),
        _ => false,
    }
}

/// 批次 356：`settings` 二次反序列化的**类型**错误（官方 `json.Unmarshal` 文案）。
/// 官方顺序是「先把 settings 解成各协议结构体」，任何类型错都在 Build 之前抛。
fn settings_shape_error(
    raw: &str,
    sf: &[Field],
    proto: &str,
    head: &str,
    detour: &str,
) -> Option<String> {
    // 形态：arr / obj / str / bool / num / strlist / map
    let (ty, specs): (&str, &[(&str, &str, &str)]) = match proto {
        "vmess" => (
            "VMessInboundConfig",
            &[
                ("users", "arr", "[]jsontext.Value"),
                ("clients", "arr", "[]jsontext.Value"),
                ("default", "obj", "conf.VMessDefaultConfig"),
            ],
        ),
        "vless" => (
            "VLessInboundConfig",
            &[
                ("users", "arr", "[]jsontext.Value"),
                ("clients", "arr", "[]jsontext.Value"),
                ("fallbacks", "arr", "[]*conf.VLessInboundFallback"),
                ("flow", "str", "string"),
                ("testseed", "arr", "[]uint32"),
            ],
        ),
        "trojan" => (
            "TrojanServerConfig",
            &[
                ("users", "arr", "[]jsontext.Value"),
                ("clients", "arr", "[]*conf.TrojanUserConfig"),
                ("fallbacks", "arr", "[]*conf.TrojanInboundFallback"),
            ],
        ),
        "shadowsocks" => (
            "ShadowsocksServerConfig",
            &[
                ("users", "arr", "[]*conf.ShadowsocksUserConfig"),
                ("clients", "arr", "[]*conf.ShadowsocksUserConfig"),
                ("network", "strlist", "conf.StringList"),
            ],
        ),
        "socks" => (
            "SocksServerConfig",
            &[
                ("users", "arr", "[]jsontext.Value"),
                ("accounts", "arr", "[]*conf.SocksAccount"),
                ("auth", "str", "string"),
                ("udp", "bool", "bool"),
                ("ip", "str", "string"),
                ("userLevel", "num", "uint32"),
            ],
        ),
        "http" => (
            "HTTPServerConfig",
            &[
                ("users", "arr", "[]jsontext.Value"),
                ("accounts", "arr", "[]*conf.HTTPAccount"),
                ("allowTransparent", "bool", "bool"),
                ("userLevel", "num", "uint32"),
            ],
        ),
        "masque" => (
            "MasqueServerConfig",
            &[
                ("address", "strarr", "[]string"),
                ("users", "arr", "[]*conf.MasqueUserConfig"),
                ("clients", "arr", "[]*conf.MasqueUserConfig"),
                ("mtu", "num", "uint32"),
            ],
        ),
        // 官方 `infra/conf/hysteria.go`：`version` 是 int32，`users`/`clients` 是
        // `[]*HysteriaUserConfig`（auth / level / email）。
        "hysteria" => (
            "HysteriaServerConfig",
            &[
                ("version", "num", "int32"),
                ("users", "arr", "[]*conf.HysteriaUserConfig"),
                ("clients", "arr", "[]*conf.HysteriaUserConfig"),
            ],
        ),
        "dokodemo-door" => (
            "DokodemoConfig",
            &[
                ("address", "addr", "string"),
                ("port", "num", "uint16"),
                ("portMap", "map", "map[string]string"),
                ("network", "strlist", "conf.StringList"),
                ("allowedNetwork", "strlist", "conf.StringList"),
                ("followRedirect", "bool", "bool"),
                ("userLevel", "num", "uint32"),
            ],
        ),
        // 官方 `infra/conf/tun.go:16-27`：`gateway` / `dns` / `autoSystemRoutingTable` /
        // `autoSystemWfpBlockLeak` 都是 `[]string`，`autoOutboundsInterface` 是 `*string`。
        "tun" => (
            "TunConfig",
            &[
                ("name", "str", "string"),
                ("desc", "str", "string"),
                ("mtu", "num", "uint32"),
                // `[]string` 的元素也要查：官方报 `TunConfig.dns.{i} of type string`，
                // 只查外层会让容器元素漏到 serde 层报成 `invalid type: map, ...`。
                ("gateway", "strarr", "[]string"),
                ("dns", "strarr", "[]string"),
                ("userLevel", "num", "uint32"),
                ("autoSystemRoutingTable", "strarr", "[]string"),
                // 官方字段是 `*string`，但 `encoding/json` 报错文案只写元素类型 `string`。
                ("autoOutboundsInterface", "str", "string"),
                ("autoSystemDnsToGateway", "bool", "bool"),
                // 元素是 `string`：元素错报 `TunConfig.autoSystemWfpBlockLeak.{i} of type string`。
                ("autoSystemWfpBlockLeak", "strarr", "[]string"),
            ],
        ),
        _ => return None,
    };
    // 数组元素的字段类型（`{结构体}.{数组}.{i}.{字段}`）。
    let elems: &[(&str, &[(&str, &str)])] = match proto {
        "shadowsocks" => &[
            (
                "users",
                &[
                    ("method", "string"),
                    ("password", "string"),
                    ("address", "string"),
                    ("email", "string"),
                    // 官方 `Level byte`：类型名报 uint8。
                    ("level", "uint8"),
                    ("port", "uint16"),
                ],
            ),
            (
                "clients",
                &[
                    ("method", "string"),
                    ("password", "string"),
                    ("address", "string"),
                    ("email", "string"),
                    ("level", "uint8"),
                    ("port", "uint16"),
                ],
            ),
        ],
        "socks" | "http" => &[("accounts", &[("user", "string"), ("pass", "string")])],
        "hysteria" => &[
            (
                "users",
                &[("auth", "string"), ("level", "uint32"), ("email", "string")],
            ),
            (
                "clients",
                &[("auth", "string"), ("level", "uint32"), ("email", "string")],
            ),
        ],
        "masque" => &[
            (
                "users",
                &[("pass", "string"), ("level", "uint32"), ("email", "string")],
            ),
            (
                "clients",
                &[("pass", "string"), ("level", "uint32"), ("email", "string")],
            ),
        ],
        "trojan" => &[(
            "clients",
            &[
                ("password", "string"),
                ("email", "string"),
                ("flow", "string"),
                // 官方 `Level byte`：类型名报 uint8。
                ("level", "uint8"),
            ],
        )],
        _ => &[],
    };
    // 官方按 JSON 文档顺序解码 settings：逐字段解码，遇错即停。元素级错误
    // （accounts 元素不是对象、用户列表元素的列类型、testseed 元素）都属于该字段
    // 自身的解码过程，因此要跟字段一起按出现顺序检查。
    let elem_err = |f: &Field| -> Option<String> {
        if matches!(proto, "socks" | "http") && f.key.eq_ignore_ascii_case("accounts") {
            let acct = if proto == "socks" {
                "SocksAccount"
            } else {
                "HTTPAccount"
            };
            if let Kind::Array(items) = &f.value.kind {
                for (i, it) in items.iter().enumerate() {
                    if is_null(it) || matches!(it.kind, Kind::Object(_)) {
                        continue;
                    }
                    return Some(format!(
                        "{head}{detour}json: cannot unmarshal {} into {ty}.accounts.{i} of type conf.{acct}",
                        kind_name(&it.kind)
                    ));
                }
            }
        }
        if let Some((_, cols)) = elems.iter().find(|(k, _)| f.key.eq_ignore_ascii_case(k)) {
            if let Kind::Array(items) = &f.value.kind {
                for (i, it) in items.iter().enumerate() {
                    let Kind::Object(cf) = &it.kind else { continue };
                    for (col, want) in cols.iter() {
                        let Some(c) = cf.iter().find(|c| c.key.eq_ignore_ascii_case(col)) else {
                            continue;
                        };
                        if is_null(&c.value) {
                            continue;
                        }
                        let ok = match *want {
                            // 整型列要判浮点与越界（官方 `number 1.5 into … of type uint32`）。
                            "uint32" | "uint16" | "uint8" => {
                                if !matches!(c.value.kind, Kind::Leaf("number")) {
                                    false
                                } else {
                                    let max: u64 = match *want {
                                        "uint32" => u32::MAX as u64,
                                        "uint16" => 65535,
                                        _ => 255,
                                    };
                                    match raw[c.value.start..c.value.end].parse::<i64>() {
                                        Ok(n) => n >= 0 && (n as u64) <= max,
                                        Err(_) => false,
                                    }
                                }
                            }
                            _ => matches!(c.value.kind, Kind::Leaf("string")),
                        };
                        if !ok {
                            // 整数目标带字面量（`number 1.5`），其余只报类型名。
                            let kind = if want.starts_with("uint") {
                                go_kind_text(raw, &c.value, want)
                            } else {
                                kind_name(&c.value.kind).to_string()
                            };
                            return Some(format!(
                                "{head}{detour}json: cannot unmarshal {kind} into Go struct field {ty}.{}.{i}.{} of type {want}",
                                f.key,
                                c.key
                            ));
                        }
                    }
                }
            }
        }
        // masque 的 `users`/`clients` 元素不是对象：官方路径 `MasqueServerConfig.users.0`，
        // 不带 `Go struct field`。
        let user_elem_ty = match proto {
            "masque" => Some(("MasqueServerConfig", "conf.MasqueUserConfig")),
            "hysteria" => Some(("HysteriaServerConfig", "conf.HysteriaUserConfig")),
            _ => None,
        };
        if let Some((e_ty, e_conf)) = user_elem_ty {
            if f.key.eq_ignore_ascii_case("users") || f.key.eq_ignore_ascii_case("clients") {
                if let Kind::Array(items) = &f.value.kind {
                    for (i, it) in items.iter().enumerate() {
                        if is_null(it) || matches!(it.kind, Kind::Object(_)) {
                            continue;
                        }
                        return Some(format!(
                            "{head}{detour}json: cannot unmarshal {} into {e_ty}.{}.{i} of type {e_conf}",
                            kind_name(&it.kind),
                            f.key
                        ));
                    }
                }
            }
        }
        // `vless.settings.testseed` 的元素是 `uint32`，官方案案不带 `Go struct field`。
        if proto == "vless" && f.key.eq_ignore_ascii_case("testseed") {
            if let Kind::Array(items) = &f.value.kind {
                for (i, it) in items.iter().enumerate() {
                    if is_null(it) {
                        continue;
                    }
                    if !matches!(it.kind, Kind::Leaf("number")) {
                        return Some(format!(
                            "{head}{detour}json: cannot unmarshal {} into VLessInboundConfig.{}.{i} of type uint32",
                            kind_name(&it.kind),
                            f.key
                        ));
                    }
                }
            }
        }
        None
    };
    for f in sf {
        let Some((_, form, want)) = specs.iter().find(|(k, _, _)| f.key.eq_ignore_ascii_case(k))
        else {
            continue;
        };
        if is_null(&f.value) {
            continue;
        }
        // 整数目标类型（uint8/16/32）越界时官方连字面量一起报（`number -1`）。
        let kind = go_kind_text(raw, &f.value, want);
        let bad = match *form {
            "arr" => !matches!(f.value.kind, Kind::Array(_)),
            "obj" => !matches!(f.value.kind, Kind::Object(_)),
            "str" | "addr" => !matches!(f.value.kind, Kind::Leaf("string")),
            "bool" => !matches!(f.value.kind, Kind::Leaf("bool")),
            "num" => {
                if !matches!(f.value.kind, Kind::Leaf("number")) {
                    true
                } else {
                    // `int32`（如 hysteria `version`）负数合法，只判区间；浮点一律算错。
                    if *want == "int32" {
                        match raw[f.value.start..f.value.end].parse::<i64>() {
                            Ok(n) => n < i32::MIN as i64 || n > i32::MAX as i64,
                            Err(_) => true,
                        }
                    } else {
                        let max: u64 = match *want {
                            "uint8" => 255,
                            "uint16" => 65535,
                            "uint32" => u32::MAX as u64,
                            _ => 0,
                        };
                        if max == 0 {
                            false
                        } else {
                            match raw[f.value.start..f.value.end].parse::<i64>() {
                                Ok(n) => n < 0 || (n as u64) > max,
                                Err(_) => true,
                            }
                        }
                    }
                }
            }
            "map" => !matches!(f.value.kind, Kind::Object(_)),
            "strlist" => !string_list_ok(raw, &f.value),
            "b64orarr" => !matches!(f.value.kind, Kind::Array(_) | Kind::Leaf("string")),
            "strarr" => !matches!(f.value.kind, Kind::Array(_)),
            _ => false,
        };
        // `[]string` 的元素：官方路径 `{ty}.{key}.{i}`，不带 `Go struct field`。
        if *form == "strarr" {
            if let Kind::Array(items) = &f.value.kind {
                for (j, it) in items.iter().enumerate() {
                    if is_null(it) || matches!(it.kind, Kind::Leaf("string")) {
                        continue;
                    }
                    return Some(format!(
                        "{head}{detour}json: cannot unmarshal {} into {ty}.{}.{j} of type string",
                        kind_name(&it.kind),
                        f.key
                    ));
                }
            }
        }
        if *form == "map" {
            if let Kind::Object(m) = &f.value.kind {
                for sub in m {
                    if !is_null(&sub.value) && !matches!(sub.value.kind, Kind::Leaf("string")) {
                        return Some(format!(
                            "{head}{detour}json: cannot unmarshal {} into {ty}.{}.{} of type string",
                            kind_name(&sub.value.kind),
                            f.key,
                            sub.key
                        ));
                    }
                }
                continue;
            }
        }
        if let Some(msg) = elem_err(f) {
            return Some(msg);
        }
        if !bad {
            continue;
        }
        if *form == "addr" {
            // 官方 `DokodemoConfig.address *Address`：解码期报 `invalid address: <原文>`。
            return Some(format!(
                "{head}{detour}infra/conf: invalid address: {} > json: cannot unmarshal {kind} into Go value of type string",
                &raw[f.value.start..f.value.end]
            ));
        }
        if *form == "strlist" {
            return Some(format!(
                "{head}{detour}infra/conf: unknown format of a string list: {}",
                &raw[f.value.start..f.value.end]
            ));
        }
        if *form == "map" {
            if let Kind::Object(m) = &f.value.kind {
                for sub in m {
                    if !is_null(&sub.value) && !matches!(sub.value.kind, Kind::Leaf("string")) {
                        return Some(format!(
                            "{head}{detour}json: cannot unmarshal {} into {ty}.{}.{} of type string",
                            kind_name(&sub.value.kind),
                            f.key,
                            sub.key
                        ));
                    }
                }
            }
            continue;
        }
        return Some(format!(
            "{head}{detour}json: cannot unmarshal {kind} into Go struct field {ty}.{} of type {want}",
            f.key
        ));
    }
    None
}

/// `inbounds[]` 的 settings 字段级 Build 期错误（批次 322）。
/// 官方顺序：先解析 settings（`failed to load inbound detour config for protocol X`），
/// 再建 handler（`failed to build inbound handler for protocol X`）。
fn inbound_settings_fields_error(
    raw: &str,
    fields: &[Field],
    tag: &str,
    proto: &str,
) -> Option<String> {
    // 官方 `InboundDetourConfig.Settings` 为 nil（缺键或 null）时，`Build` 拿到的就是
    // 零值结构体，照样要跑协议级必填校验（例如 shadowsocks 报
    // `Shadowsocks password is not specified.`）。这里用空对象兜底；
    // 数字/字符串/数组等真类型错留给函数末尾的 `inbound_settings_type` 分支。
    let empty = Node {
        kind: Kind::Object(Vec::new()),
        start: 0,
        end: 0,
    };
    let st = fields
        .iter()
        .find(|f| f.key.eq_ignore_ascii_case("settings"));
    let st_value = match st {
        Some(f) => match &f.value.kind {
            Kind::Object(_) => &f.value,
            _ if is_null(&f.value) => &empty,
            _ => return None,
        },
        None => &empty,
    };
    let Kind::Object(sf) = &st_value.kind else {
        return None;
    };
    let head = format!("infra/conf: failed to build inbound config with tag {tag} > ");
    let detour =
        format!("infra/conf: failed to load inbound detour config for protocol {proto} > ");
    let handler = format!("infra/conf: failed to build inbound handler for protocol {proto} > ");
    if let Some(msg) = settings_shape_error(raw, sf, proto, &head, &detour) {
        return Some(msg);
    }
    match proto {
        "vless" | "vmess" => {
            let (users_label, account) = if proto == "vless" {
                ("VLESS users: invalid user", "Account")
            } else {
                ("invalid VMess user", "VMessAccount")
            };
            // 解码期（detour 反序列化）按 settings 键序报字段类型错：`clients` / `users`
            // 元素是 `jsontext.Value`（任何类型都收），因此只有 `decryption` 与
            // `fallbacks` 会在这里出错；这些错都早于 Build 期的用户解码。
            if proto == "vless" {
                for f in sf {
                    if f.key.eq_ignore_ascii_case("decryption") {
                        if is_null(&f.value) {
                            continue;
                        }
                        if !matches!(f.value.kind, Kind::Leaf("string")) {
                            return Some(format!(
                                "{head}{detour}json: cannot unmarshal {} into Go struct field VLessInboundConfig.decryption of type string",
                                kind_name(&f.value.kind)
                            ));
                        }
                    } else if f.key.eq_ignore_ascii_case("fallbacks") {
                        if is_null(&f.value) {
                            continue;
                        }
                        let Kind::Array(items) = &f.value.kind else {
                            continue;
                        };
                        for (i, it) in items.iter().enumerate() {
                            if !is_null(it) && !matches!(it.kind, Kind::Object(_)) {
                                return Some(format!(
                                    "{head}{detour}json: cannot unmarshal {} into VLessInboundConfig.fallbacks.{i} of type conf.VLessInboundFallback",
                                    kind_name(&it.kind)
                                ));
                            }
                            let Kind::Object(cf) = &it.kind else { continue };
                            for c in cf {
                                let tag = if c.key.eq_ignore_ascii_case("xver") {
                                    "xver"
                                } else if c.key.eq_ignore_ascii_case("path") {
                                    "path"
                                } else if c.key.eq_ignore_ascii_case("alpn") {
                                    "alpn"
                                } else if c.key.eq_ignore_ascii_case("name") {
                                    "name"
                                } else if c.key.eq_ignore_ascii_case("type") {
                                    "type"
                                } else {
                                    continue;
                                };
                                let want = if tag == "xver" { "uint64" } else { "string" };
                                if is_null(&c.value) {
                                    continue;
                                }
                                let ok = if want == "string" {
                                    matches!(c.value.kind, Kind::Leaf("string"))
                                } else {
                                    matches!(c.value.kind, Kind::Leaf("number"))
                                        && raw[c.value.start..c.value.end].parse::<u64>().is_ok()
                                };
                                if ok {
                                    continue;
                                }
                                let kind = if want == "string" {
                                    kind_name(&c.value.kind).to_string()
                                } else {
                                    match c.value.kind {
                                        Kind::Leaf("number") => {
                                            format!("number {}", &raw[c.value.start..c.value.end])
                                        }
                                        ref other => kind_name(other).to_string(),
                                    }
                                };
                                return Some(format!(
                                    "{head}{detour}json: cannot unmarshal {kind} into Go struct field VLessInboundConfig.fallbacks.{i}.{tag} of type {want}"
                                ));
                            }
                        }
                    }
                }
            }
            // account 层（`flow` / `encryption`）的错误要等整个 `clients` 数组解完再报。
            let mut deferred: Option<String> = None;
            if let Some(cl) = sf.iter().find(|f| f.key.eq_ignore_ascii_case("clients")) {
                if let Kind::Array(items) = &cl.value.kind {
                    for it in items {
                        // `null` 元素：官方解成 nil 用户，走到 handler 层才报 uuid。
                        if is_null(it) {
                            // vmess 在解析用户前就打了弃用提示（同步 logger，通常可见）。
                            if proto == "vmess" {
                                crate::deprecation(
                                    "VMess (with no Forward Secrecy, etc.)",
                                    "VLESS Encryption",
                                );
                            }
                            return Some(format!("{head}{handler}common/uuid: invalid UUID: "));
                        }
                        // 元素不是对象：官方报 handler 层的 `Go value of type protocol.User`。
                        if !matches!(it.kind, Kind::Object(_)) && !is_null(it) {
                            return Some(format!(
                                "{head}{handler}infra/conf: {users_label} > json: cannot unmarshal {} into Go value of type protocol.User",
                                kind_name(&it.kind)
                            ));
                        }
                        let Kind::Object(cf) = &it.kind else { continue };
                        // 缺 `id` 键：官方解出 Account 但 uuid 为空，handler 层报 `invalid UUID: `。
                        let Some(id) = cf.iter().find(|f| f.key.eq_ignore_ascii_case("id")) else {
                            if proto == "vmess" {
                                crate::deprecation(
                                    "VMess (with no Forward Secrecy, etc.)",
                                    "VLESS Encryption",
                                );
                            }
                            return Some(format!("{head}{handler}common/uuid: invalid UUID: "));
                        };
                        // 官方解析 vmess 用户前就打了弃用提示；该提示走异步 logger，
                        // 失败退出时是否可见存在竞态（实测 6 次里 0–1 次可见），保持输出。
                        if proto == "vmess"
                            && (is_null(&id.value)
                                || !matches!(id.value.kind, Kind::Leaf("string")))
                        {
                            crate::deprecation(
                                "VMess (with no Forward Secrecy, etc.)",
                                "VLESS Encryption",
                            );
                        }
                        if is_null(&id.value) {
                            return Some(format!("{head}{handler}common/uuid: invalid UUID: "));
                        }
                        if !matches!(id.value.kind, Kind::Leaf("string")) {
                            return Some(format!(
                                "{head}{handler}infra/conf: {users_label} > json: cannot unmarshal {} into Go struct field {account}.{} of type string",
                                kind_name(&id.value.kind),
                                id.key
                            ));
                        }
                        // 官方 `uuid.ParseString` 接受任意非空字符串，只有空串报
                        // `common/uuid: invalid UUID: `（批次 462）。
                        if node_str(raw, &id.value)
                            .map(|t| t.is_empty())
                            .unwrap_or(false)
                        {
                            if proto == "vmess" {
                                crate::deprecation(
                                    "VMess (with no Forward Secrecy, etc.)",
                                    "VLESS Encryption",
                                );
                            }
                            return Some(format!("{head}{handler}common/uuid: invalid UUID: "));
                        }
                        // 用户对象的其余字段。官方先把整个 `clients` 解成
                        // `[]*protocol.User`（`level` / `email` 属于这一层），再逐用户
                        // 解 account（`flow` / `encryption`），所以后者要延后报。
                        for f in cf.iter() {
                            if is_null(&f.value) {
                                continue;
                            }
                            let k = f.key.to_ascii_lowercase();
                            match k.as_str() {
                                "level" => {
                                    let ok = matches!(f.value.kind, Kind::Leaf("number"))
                                        && raw[f.value.start..f.value.end].parse::<u32>().is_ok();
                                    if !ok {
                                        let kind = match f.value.kind {
                                            Kind::Leaf("number") => {
                                                format!(
                                                    "number {}",
                                                    &raw[f.value.start..f.value.end]
                                                )
                                            }
                                            ref other => kind_name(other).to_string(),
                                        };
                                        return Some(format!(
                                            "{head}{handler}infra/conf: {users_label} > json: cannot unmarshal {kind} into Go struct field User.{} of type uint32",
                                            f.key
                                        ));
                                    }
                                }
                                "email" => {
                                    if !matches!(f.value.kind, Kind::Leaf("string")) {
                                        return Some(format!(
                                            "{head}{handler}infra/conf: {users_label} > json: cannot unmarshal {} into Go struct field User.{} of type string",
                                            kind_name(&f.value.kind),
                                            f.key
                                        ));
                                    }
                                }
                                // account 层字段：vless 是 `flow` / `encryption`，
                                // vmess 是 `security`。
                                "security" | "flow" | "encryption"
                                    if (proto == "vmess" && k == "security")
                                        || (proto == "vless"
                                            && (k == "flow" || k == "encryption")) =>
                                {
                                    if matches!(f.value.kind, Kind::Leaf("string"))
                                        || deferred.is_some()
                                    {
                                        continue;
                                    }
                                    deferred = Some(format!(
                                        "{head}{handler}infra/conf: {users_label} > json: cannot unmarshal {} into Go struct field {account}.{} of type string",
                                        kind_name(&f.value.kind),
                                        f.key
                                    ));
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
            if let Some(msg) = deferred {
                return Some(msg);
            }
            // 官方 `VLessInboundConfig.Build` 先跑完 clients 的用户解码，再检查
            // `decryption`，所以 users 层的错误优先于 decryption 缺失/类型错。
            if let Some(d) = sf.iter().find(|f| f.key.eq_ignore_ascii_case("decryption")) {
                if is_null(&d.value) {
                    return Some(format!(
                        "{head}{handler}infra/conf: VLESS settings: please add/set \"decryption\":\"none\" to every settings"
                    ));
                }
                if !matches!(d.value.kind, Kind::Leaf("string")) {
                    return Some(format!(
                        "{head}{detour}json: cannot unmarshal {} into Go struct field VLessInboundConfig.decryption of type string",
                        kind_name(&d.value.kind)
                    ));
                }
            }
            // `decryption` 值域：官方 inbound handler 层用 `parse_mlkem` 判定，
            // 只接受 `none` 与可解析的 `mlkem768x25519plus.<xor>.<ttl>.<padding…>`。
            if let Some(d) = sf.iter().find(|f| f.key.eq_ignore_ascii_case("decryption")) {
                if let Some(dec) = node_str(raw, &d.value) {
                    if dec != "none" && crate::confpb::parse_mlkem(&dec, true).is_none() {
                        let e = if dec.is_empty() {
                            "VLESS settings: please add/set \"decryption\":\"none\" to every settings"
                                .to_string()
                        } else {
                            format!("VLESS settings: unsupported \"decryption\": {dec}")
                        };
                        return Some(format!("{head}{handler}infra/conf: {e}"));
                    }
                }
            }
            // `fallbacks[i].dest` 缺失或越界：官方在 build 期统一报这一句；
            // `null` / 0..65535 数字 / 字符串（地址）均视为合法。
            if let Some(fb) = sf.iter().find(|f| f.key.eq_ignore_ascii_case("fallbacks")) {
                if let Kind::Array(items) = &fb.value.kind {
                    for it in items {
                        let Kind::Object(cf) = &it.kind else { continue };
                        // 显式写 `type`（`unix` / `tcp` / `serve`…）时官方只判 `Type == ""`：
                        // 不再按 `dest` 推断，`dest` 缺失也放行（`infra/conf/vless.go`）。
                        let type_given = cf
                            .iter()
                            .find(|f| f.key.eq_ignore_ascii_case("type"))
                            .and_then(|f| node_str(raw, &f.value))
                            .is_some_and(|t| !t.is_empty());
                        if type_given {
                            continue;
                        }
                        let ok = match cf.iter().find(|f| f.key.eq_ignore_ascii_case("dest")) {
                            None => false,
                            Some(f) if is_null(&f.value) => true,
                            Some(f) => match f.value.kind {
                                Kind::Leaf("string") => true,
                                Kind::Leaf("number") => raw[f.value.start..f.value.end]
                                    .parse::<i64>()
                                    .map(|n| (0..=65535).contains(&n))
                                    .unwrap_or(false),
                                _ => false,
                            },
                        };
                        if !ok {
                            return Some(format!(
                                "{head}{handler}infra/conf: VLESS fallbacks: please fill in a valid value for every \"dest\""
                            ));
                        }
                    }
                }
            }
            // `decryption` 键完全缺席：官方 handler 层要求 `decryption == "none"`，
            // 零值空串即报错。这条属入站构建期，必须早于后续出站解析。
            if proto == "vless" && !sf.iter().any(|f| f.key.eq_ignore_ascii_case("decryption")) {
                return Some(format!(
                    "{head}{handler}infra/conf: VLESS settings: please add/set \"decryption\":\"none\" to every settings"
                ));
            }
        }
        "trojan" => {
            if let Some(cl) = sf.iter().find(|f| f.key.eq_ignore_ascii_case("clients")) {
                if let Kind::Array(items) = &cl.value.kind {
                    for (i, it) in items.iter().enumerate() {
                        if !matches!(it.kind, Kind::Object(_)) && !is_null(it) {
                            return Some(format!(
                                "{head}{detour}json: cannot unmarshal {} into TrojanServerConfig.clients.{i} of type conf.TrojanUserConfig",
                                kind_name(&it.kind)
                            ));
                        }
                        let Kind::Object(cf) = &it.kind else { continue };
                        if let Some(pw) = cf.iter().find(|f| f.key.eq_ignore_ascii_case("password"))
                        {
                            if !is_null(&pw.value) && !matches!(pw.value.kind, Kind::Leaf("string"))
                            {
                                return Some(format!(
                                    "{head}{detour}json: cannot unmarshal {} into Go struct field TrojanServerConfig.clients.{i}.{} of type string",
                                    kind_name(&pw.value.kind),
                                    pw.key
                                ));
                            }
                        }
                    }
                }
            }
        }
        "shadowsocks" => {
            // `network` 是 `StringList`：字符串或字符串数组；否则 `unknown format of a string list`
            if let Some(nw) = sf.iter().find(|f| f.key.eq_ignore_ascii_case("network")) {
                let ok = match &nw.value.kind {
                    Kind::Leaf("string") | Kind::Leaf("null") => true,
                    Kind::Array(items) => items
                        .iter()
                        .all(|x| is_null(x) || matches!(x.kind, Kind::Leaf("string"))),
                    _ => false,
                };
                if !ok {
                    return Some(format!(
                        "{head}{detour}infra/conf: unknown format of a string list: {}",
                        &raw[nw.value.start..nw.value.end]
                    ));
                }
            }
            for key in ["method", "password"] {
                if let Some(f) = sf.iter().find(|f| f.key.eq_ignore_ascii_case(key)) {
                    if !is_null(&f.value) && !matches!(f.value.kind, Kind::Leaf("string")) {
                        return Some(format!(
                            "{head}{detour}json: cannot unmarshal {} into Go struct field ShadowsocksServerConfig.{} of type string",
                            kind_name(&f.value.kind),
                            f.key
                        ));
                    }
                }
            }
            if let Some(cl) = sf.iter().find(|f| f.key.eq_ignore_ascii_case("clients")) {
                if let Kind::Array(items) = &cl.value.kind {
                    for (i, it) in items.iter().enumerate() {
                        if !matches!(it.kind, Kind::Object(_)) && !is_null(it) {
                            return Some(format!(
                                "{head}{detour}json: cannot unmarshal {} into ShadowsocksServerConfig.clients.{i} of type conf.ShadowsocksUserConfig",
                                kind_name(&it.kind)
                            ));
                        }
                    }
                }
            }
        }
        "wireguard" => {
            // 官方 detour 阶段就是一次 `encoding/json` 解码，错误顺序跟着文档里键的出现顺序。
            for f in sf {
                if is_null(&f.value) {
                    continue;
                }
                // `secretKey` / `noKernelTun` / `reserved` 与出站同一份 `WireGuardConfig`：
                // 类型错都在 detour 阶段报，`reserved`（`[]byte`）只认 base64 字符串或数字数组。
                if f.key.eq_ignore_ascii_case("secretKey")
                    || f.key.eq_ignore_ascii_case("noKernelTun")
                    || f.key.eq_ignore_ascii_case("reserved")
                {
                    let want = if f.key.eq_ignore_ascii_case("secretKey") {
                        "string"
                    } else if f.key.eq_ignore_ascii_case("noKernelTun") {
                        "bool"
                    } else {
                        "[]uint8"
                    };
                    // 官方回显的是 struct tag 名（`secretKey`），不是输入里的大小写形态。
                    let canonical = if f.key.eq_ignore_ascii_case("secretKey") {
                        "secretKey"
                    } else if f.key.eq_ignore_ascii_case("noKernelTun") {
                        "noKernelTun"
                    } else {
                        "reserved"
                    };
                    let ok = matches!(
                        (want, &f.value.kind),
                        ("string", Kind::Leaf("string"))
                            | ("bool", Kind::Leaf("bool"))
                            | ("[]uint8", Kind::Leaf("string"))
                            | ("[]uint8", Kind::Array(_))
                    );
                    if !ok {
                        return Some(format!(
                            "{head}{detour}json: cannot unmarshal {} into Go struct field WireGuardConfig.{} of type {want}",
                            kind_name(&f.value.kind),
                            canonical
                        ));
                    }
                    continue;
                }
                // `address` 是 `StringList`（字符串等价单元素数组）；`remoteDNS` 是纯 `[]string`，
                // 写成字符串会直接报 `of type []string`。
                if f.key.eq_ignore_ascii_case("address") || f.key.eq_ignore_ascii_case("remoteDNS")
                {
                    let allow_str = f.key.eq_ignore_ascii_case("address");
                    match (&f.value.kind, allow_str) {
                        (Kind::Leaf("string"), true) => {}
                        (Kind::Array(items), _) => {
                            if let Some(j) = items.iter().position(|x| {
                                !is_null(x) && !matches!(x.kind, Kind::Leaf("string"))
                            }) {
                                return Some(format!(
                                    "{head}{detour}json: cannot unmarshal {} into WireGuardConfig.{}.{j} of type string",
                                    kind_name(&items[j].kind),
                                    f.key
                                ));
                            }
                        }
                        (other, _) => {
                            return Some(format!(
                                "{head}{detour}json: cannot unmarshal {} into Go struct field WireGuardConfig.{} of type []string",
                                kind_name(other),
                                f.key
                            ));
                        }
                    }
                    continue;
                }
                // `mtu` 是 `int32`：浮点/越界/非数字都带原字面量。
                if f.key.eq_ignore_ascii_case("mtu") {
                    let ok = matches!(f.value.kind, Kind::Leaf("number"))
                        && raw[f.value.start..f.value.end]
                            .parse::<i64>()
                            .map(|n| n >= i32::MIN as i64 && n <= i32::MAX as i64)
                            .unwrap_or(false);
                    if !ok {
                        let kind = match f.value.kind {
                            Kind::Leaf("number") => {
                                format!("number {}", &raw[f.value.start..f.value.end])
                            }
                            ref other => kind_name(other).to_string(),
                        };
                        return Some(format!(
                            "{head}{detour}json: cannot unmarshal {kind} into Go struct field WireGuardConfig.mtu of type int32"
                        ));
                    }
                    continue;
                }
                // `IsClient` 是 `bool`，字段名按输入原样回显。
                if f.key.eq_ignore_ascii_case("IsClient") {
                    if !matches!(f.value.kind, Kind::Leaf("bool")) {
                        return Some(format!(
                            "{head}{detour}json: cannot unmarshal {} into Go struct field WireGuardConfig.{} of type bool",
                            kind_name(&f.value.kind),
                            f.key
                        ));
                    }
                    continue;
                }
                // `peers` 元素本身不是对象、`allowedIPs` 元素不是字符串同样由 detour 阶段报出。
                if !f.key.eq_ignore_ascii_case("peers") {
                    continue;
                }
                // `peers` 本身不是数组：官方 detour 阶段直接报字段类型（不带下标）。
                if !matches!(f.value.kind, Kind::Array(_)) {
                    return Some(format!(
                        "{head}{detour}json: cannot unmarshal {} into Go struct field WireGuardConfig.{} of type []*conf.WireGuardPeerConfig",
                        kind_name(&f.value.kind),
                        f.key
                    ));
                }
                if let Kind::Array(items) = &f.value.kind {
                    for (i, it) in items.iter().enumerate() {
                        if !matches!(it.kind, Kind::Object(_)) && !is_null(it) {
                            return Some(format!(
                                "{head}{detour}json: cannot unmarshal {} into WireGuardConfig.peers.{i} of type conf.WireGuardPeerConfig",
                                kind_name(&it.kind)
                            ));
                        }
                        let Kind::Object(cf) = &it.kind else { continue };
                        // 官方 `WireGuardPeerConfig`：publicKey / preSharedKey / endpoint / email
                        // 是 string，keepAlive / level 是 uint32，allowedIPs 是 []string。
                        // Go 按 JSON 键出现顺序解码，先撞上哪个报哪个。
                        for c in cf {
                            let want = if c.key.eq_ignore_ascii_case("keepAlive")
                                || c.key.eq_ignore_ascii_case("level")
                            {
                                "uint32"
                            } else if c.key.eq_ignore_ascii_case("publicKey")
                                || c.key.eq_ignore_ascii_case("preSharedKey")
                                || c.key.eq_ignore_ascii_case("endpoint")
                                || c.key.eq_ignore_ascii_case("email")
                            {
                                "string"
                            } else {
                                if c.key.eq_ignore_ascii_case("allowedIPs") {
                                    if let Kind::Array(ips) = &c.value.kind {
                                        for (j, one) in ips.iter().enumerate() {
                                            if is_null(one)
                                                || matches!(one.kind, Kind::Leaf("string"))
                                            {
                                                continue;
                                            }
                                            return Some(format!(
                                                "{head}{detour}json: cannot unmarshal {} into WireGuardConfig.peers.{i}.allowedIPs.{j} of type string",
                                                kind_name(&one.kind)
                                            ));
                                        }
                                    } else if !is_null(&c.value) {
                                        // `allowedIPs` 本身不是数组：官方 detour 阶段报字段类型
                                        // `WireGuardConfig.peers.{i}.allowedIPs of type []string`。
                                        return Some(format!(
                                            "{head}{detour}json: cannot unmarshal {} into Go struct field WireGuardConfig.peers.{i}.allowedIPs of type []string",
                                            kind_name(&c.value.kind)
                                        ));
                                    }
                                }
                                continue;
                            };
                            if is_null(&c.value) {
                                continue;
                            }
                            let ok = if want == "string" {
                                matches!(c.value.kind, Kind::Leaf("string"))
                            } else {
                                matches!(c.value.kind, Kind::Leaf("number"))
                                    && raw[c.value.start..c.value.end].parse::<u32>().is_ok()
                            };
                            if ok {
                                continue;
                            }
                            let kind = if want == "string" {
                                kind_name(&c.value.kind).to_string()
                            } else {
                                match c.value.kind {
                                    Kind::Leaf("number") => {
                                        format!("number {}", &raw[c.value.start..c.value.end])
                                    }
                                    ref other => kind_name(other).to_string(),
                                }
                            };
                            return Some(format!(
                                "{head}{detour}json: cannot unmarshal {kind} into Go struct field WireGuardConfig.peers.{i}.{} of type {want}",
                                c.key
                            ));
                        }
                    }
                }
            }
        }
        _ => {}
    }
    let _ = raw;
    None
}

/// 批次 326：官方在 stream 构建成功那一刻就打了 transport 弃用提示，之后
/// 协议/settings 阶段失败时这条 Warning 依然留在 stderr。jsonspan 的失败
/// 快路径必须补同一条提示，否则与官方输出少一行。
fn emit_stream_warning(raw: &str, fields: &[Field]) {
    let net = fields
        .iter()
        .find(|f| f.key.eq_ignore_ascii_case("streamSettings"))
        .and_then(|f| match &f.value.kind {
            Kind::Object(sf) => sf
                .iter()
                .find(|g| g.key.eq_ignore_ascii_case("network"))
                .and_then(|g| node_str(raw, &g.value)),
            _ => None,
        })
        .unwrap_or_else(|| "tcp".to_string());
    crate::warn_network(&net);
}

/// 入站 REALITY 在 TLS 构建期打的两条告警（`REALITYConfig.Build`）。官方 TLS 构建早于
/// 协议 handler，所以 handler 报错（如 vless 空 uuid）时这两行已经在输出里；jsonspan 的
/// 失败快速路径必须自己补一遍，否则失败用例整段丢行（fuzz 991003 等）。
fn emit_reality_warnings(raw: &str, fields: &[Field]) {
    let Some(ss) = fields
        .iter()
        .find(|f| f.key.eq_ignore_ascii_case("streamSettings"))
    else {
        return;
    };
    let Kind::Object(sf) = &ss.value.kind else {
        return;
    };
    let get = |k: &str| {
        sf.iter()
            .find(|f| f.key.eq_ignore_ascii_case(k))
            .and_then(|f| node_str(raw, &f.value))
    };
    if !get("security")
        .map(|v| v.eq_ignore_ascii_case("reality"))
        .unwrap_or(false)
    {
        return;
    }
    let Some(rs) = sf
        .iter()
        .find(|f| f.key.eq_ignore_ascii_case("realitySettings"))
        .and_then(|f| match &f.value.kind {
            Kind::Object(m) => Some(m),
            _ => None,
        })
    else {
        return;
    };
    // 服务端分支（`dest`/`target` 存在）才有 Choosing 告警；目标含苹果/微软域名或
    // 国家后缀（.ru/.ir/.cn）时逐条提示，回显转小写后的 serverNames 元素。
    let server_side = rs.iter().any(|f| {
        (f.key.eq_ignore_ascii_case("dest") || f.key.eq_ignore_ascii_case("target"))
            && !is_null(&f.value)
    });
    if server_side {
        if let Some(names) = rs
            .iter()
            .find(|f| f.key.eq_ignore_ascii_case("serverNames"))
            .and_then(|f| match &f.value.kind {
                Kind::Array(items) => Some(items),
                _ => None,
            })
        {
            for item in names {
                let Some(name) = node_str(raw, item) else {
                    continue;
                };
                let lower = name.to_ascii_lowercase();
                if [".ru", ".ir", ".cn"].iter().any(|sfx| lower.ends_with(sfx))
                    || ["apple", "microsoft", "icloud"]
                        .iter()
                        .any(|k| lower.contains(k))
                {
                    crate::warn_pending(format!(
                        "infra/conf: REALITY: Choosing \"{lower}\" as the target will increase the likelihood of your server's IP being blocked by the GFW"
                    ));
                }
            }
        }
    }
    // 端口不是唯一 443 时的提示。
    let ports: Vec<String> = fields
        .iter()
        .filter(|f| f.key.eq_ignore_ascii_case("port"))
        .filter_map(|f| match &f.value.kind {
            Kind::Leaf("string") => node_str(raw, &f.value),
            Kind::Leaf("number") => Some(raw[f.value.start..f.value.end].to_string()),
            _ => None,
        })
        .flat_map(|v| {
            v.split(',')
                .map(|x| x.trim().to_string())
                .collect::<Vec<_>>()
        })
        .collect();
    if ports.iter().any(|p| p != "443") {
        crate::warn_pending(
            "infra/conf: REALITY: Listening on non-443 ports will increase the likelihood of your server's IP being blocked by the GFW".to_string(),
        );
    }
}

/// 入站 `tlsSettings.certificates` 的文件类错误（官方 `Failed to build TLS config.`）。
/// 解析失败（形态非法）时返回 `None`，交给后续的形态检查报错。
fn inbound_tls_cert_error(raw: &str, fields: &[Field], tag: &str) -> Option<String> {
    let ss = fields
        .iter()
        .find(|f| f.key.eq_ignore_ascii_case("streamSettings"))?;
    let Kind::Object(sf) = &ss.value.kind else {
        return None;
    };
    // 官方 `StreamConfig.Build` 只在 `security == "tls"` 时构建 TLS 配置（读证书）；
    // `security` 空 / `none` / `reality` 时 `tlsSettings` 整段被忽略，证书文件不打开。
    let security = sf
        .iter()
        .find(|f| f.key.eq_ignore_ascii_case("security"))
        .and_then(|f| node_str(raw, &f.value))
        .unwrap_or_default()
        .to_ascii_lowercase();
    // `reality` 走独立的 REALITY 分支，官方完全不碰 `tlsSettings`（连证书都不读）。
    if security.is_empty() || security == "none" || security == "reality" {
        return None;
    }
    let ts = sf
        .iter()
        .find(|f| f.key.eq_ignore_ascii_case("tlsSettings"))?;
    let Kind::Object(_) = &ts.value.kind else {
        return None;
    };
    let parsed: crate::conf::config::TlsSettings =
        serde_json::from_str(&raw[ts.value.start..ts.value.end]).ok()?;
    let err = crate::app::transport::check_out_tls_build(&parsed).err()?;
    Some(format!(
        "infra/conf: failed to build inbound config with tag {tag} > infra/conf: Failed to build TLS config. > {err}"
    ))
}

/// 官方 `Config.Build` 里 `api` 是**最先**构建的配置段（xray.go）：`APIConfig.Build`
/// 只校验 `tag` 不为空，`services` 写未知服务反而放行。
pub fn api_build_error(raw: &str) -> Option<String> {
    let root = parse(raw)?;
    let api = field(&root, "api")?;
    if is_null(api) {
        return None;
    }
    let Kind::Object(fields) = &api.kind else {
        return None;
    };
    let tag = fields
        .iter()
        .find(|f| f.key.eq_ignore_ascii_case("tag"))
        .and_then(|f| node_str(raw, &f.value))
        .unwrap_or_default();
    if tag.is_empty() {
        return Some(
            "infra/conf: failed to build API configuration > infra/conf: API tag can't be empty."
                .to_string(),
        );
    }
    None
}

/// 官方已知的入站协议 id（`infra/conf` 的 inbound 注册表）。
const KNOWN_INBOUND: [&str; 13] = [
    "vless",
    "vmess",
    "trojan",
    "shadowsocks",
    "socks",
    "http",
    "mixed",
    "dokodemo-door",
    "tunnel",
    "tun",
    "wireguard",
    "masque",
    "hysteria",
];

/// 官方 `common/net.ParseAddress` 的解析结果，按 `infra/conf/xray.go` 的用途分档：
/// 空（AnyIP）、IP（含 `localhost`）、Unix Domain Socket（绝对路径或 `@` 开头）、其余域名。
pub(crate) enum ListenKind {
    Empty,
    Ip,
    UnixSocket,
    Domain(String),
}

/// 复刻官方 `ParseAddress`：`[v6]` 去方括号；首字符或末字符不是 ASCII 字母数字时
/// `TrimSpace`（所以 `" "` 归一成空串、`" localhost "` 归一成 `localhost`）；
/// 之后能 `net.ParseIP` 就是 IP，否则是域名。官方随后在 `xray.go` 里按
/// `IsIP() || Domain()=="localhost"` 判 IP、`filepath.IsAbs || Domain()[0]=='@'`
/// 判 Unix Domain Socket。
pub(crate) fn classify_listen(raw: &str) -> ListenKind {
    let mut s = raw;
    if !s.is_empty() && s.starts_with('[') && s.ends_with(']') && s.len() >= 2 {
        s = &s[1..s.len() - 1];
    }
    if let (Some(&f), Some(&l)) = (s.as_bytes().first(), s.as_bytes().last()) {
        if !f.is_ascii_alphanumeric() || !l.is_ascii_alphanumeric() {
            s = s.trim();
        }
    }
    if s.is_empty() {
        return ListenKind::Empty;
    }
    // 官方 `ParseAddress` 里 `env:` 前缀走环境变量分支，取不到就退回 AnyIP；
    // 无论变量是否存在，都不会落到「域名地址」那条报错。
    if s.starts_with("env:") {
        return ListenKind::Empty;
    }
    if s.parse::<std::net::IpAddr>().is_ok() || s == "localhost" {
        return ListenKind::Ip;
    }
    if s.starts_with('/') || s.starts_with('@') {
        return ListenKind::UnixSocket;
    }
    ListenKind::Domain(s.to_string())
}

pub fn inbound_build_error(raw: &str) -> Option<String> {
    let root = parse(raw)?;
    let inbounds = field(&root, "inbounds")?;
    let Kind::Array(items) = &inbounds.kind else {
        return None;
    };
    // 官方 `[]InboundDetourConfig` 里 `null` 元素解成零值结构体（不是跳过），
    // 于是它照样进 Build，先报 `Listen on AnyIP but no Port(s) set in InboundDetour.`。
    let empty: Vec<Field> = Vec::new();
    for (idx, item) in items.iter().enumerate() {
        let fields: &[Field] = match &item.kind {
            Kind::Object(f) => f,
            Kind::Leaf("null") => &empty,
            _ => continue,
        };
        let proto = fields
            .iter()
            .find(|f| f.key.eq_ignore_ascii_case("protocol"))
            .and_then(|f| node_str(raw, &f.value))
            .unwrap_or_default();
        // 官方 `Protocol.Build` 用 `strings.ToLower` 查表（`SOCKS` 也认），但报错回显用原文。
        let proto_lc = proto.to_ascii_lowercase();
        let tag = fields
            .iter()
            .find(|f| f.key.eq_ignore_ascii_case("tag"))
            .and_then(|f| node_str(raw, &f.value))
            .unwrap_or_default();
        if proto_lc != "tun" {
            // 官方先解析 `listen`，再判端口是否缺失：非 IP、非 `localhost` 的域名地址
            // 直接报 `unable to listen on domain address`（比缺端口更早）。
            let listen = fields
                .iter()
                .find(|f| f.key.eq_ignore_ascii_case("listen"))
                .and_then(|f| node_str(raw, &f.value))
                .unwrap_or_default();
            // 官方 `ParseAddress` 规范化（方括号、TrimSpace）后再分类：域名先报，
            // Unix Domain Socket（绝对路径 / `@` 开头）不要求 port。
            let kind = classify_listen(&listen);
            if let ListenKind::Domain(d) = &kind {
                return Some(format!(
                    "infra/conf: failed to build inbound config with tag {tag} > \
infra/conf: unable to listen on domain address: {d}"
                ));
            }
            let port_missing = fields
                .iter()
                .find(|f| f.key.eq_ignore_ascii_case("port"))
                .map(|f| is_null(&f.value))
                .unwrap_or(true);
            if port_missing && !matches!(kind, ListenKind::UnixSocket) {
                let msg = if matches!(kind, ListenKind::Empty) {
                    "infra/conf: Listen on AnyIP but no Port(s) set in InboundDetour."
                } else {
                    "infra/conf: Listen on specific ip without port in InboundDetour."
                };
                return Some(format!(
                    "infra/conf: failed to build inbound config with tag {tag} > {msg}"
                ));
            }
        }
        // 官方 `StreamConfig.Build` 会先把 `tlsSettings` 建成 TLS 配置（读证书文件），
        // 再处理 `tcpSettings.header` / `xhttpSettings.extra` / `sockopt`。所以证书文件
        // 类错误要排在这三项之前报。
        if let Some(msg) = inbound_tls_cert_error(raw, fields, &tag) {
            return Some(msg);
        }
        if let Some(msg) = stream_build_for(raw, fields, &tag, true) {
            return Some(msg);
        }
        // 官方 `tun` 的 settings 反序列化成 `*conf.TunConfig`：非对象在 detour 阶段报
        // `json: cannot unmarshal <kind> into Go value of type conf.TunConfig`（批次 464）。
        if proto_lc == "tun" {
            if let Some(st) = fields
                .iter()
                .find(|f| f.key.eq_ignore_ascii_case("settings"))
            {
                if !is_null(&st.value) && !matches!(st.value.kind, Kind::Object(_)) {
                    return Some(format!(
                        "infra/conf: failed to build inbound config with tag {tag} > \
infra/conf: failed to load inbound detour config for protocol tun > \
json: cannot unmarshal {} into Go value of type conf.TunConfig",
                        kind_name(&st.value.kind)
                    ));
                }
            }
        }
        // 官方 `infra/conf/tun.go` 的 Build 期平台校验：Linux/FreeBSD 下
        // `autoSystemDnsToGateway` 为真却没给 `gateway` 直接报错，压过后面 outbound 的错。
        if proto_lc == "tun" {
            if let Some(st) = fields
                .iter()
                .rfind(|f| f.key.eq_ignore_ascii_case("settings"))
            {
                if let Kind::Object(tf) = &st.value.kind {
                    let flag = tf
                        .iter()
                        .rfind(|f| f.key.eq_ignore_ascii_case("autoSystemDnsToGateway"))
                        .map(|f| {
                            matches!(f.value.kind, Kind::Leaf("bool"))
                                && &raw[f.value.start..f.value.end] == "true"
                        })
                        .unwrap_or(false);
                    let gw_empty = tf
                        .iter()
                        .rfind(|f| f.key.eq_ignore_ascii_case("gateway"))
                        .map(|f| match &f.value.kind {
                            Kind::Array(items) => items.is_empty(),
                            Kind::Leaf("null") => true,
                            _ => false,
                        })
                        .unwrap_or(true);
                    if flag
                        && gw_empty
                        && (cfg!(target_os = "linux") || cfg!(target_os = "freebsd"))
                    {
                        return Some(format!(
                            "infra/conf: failed to build inbound config with tag {tag} > \
infra/conf: failed to build inbound handler for protocol tun > \
infra/conf: autoSystemDnsToGateway needs gateway to be set"
                        ));
                    }
                }
            }
        }
        // `protocol` 为 null/缺失：detour 解析阶段（stream 之后）找不到配置 id（批次 324 调整顺序）
        let proto_null = fields
            .iter()
            .find(|f| f.key.eq_ignore_ascii_case("protocol"))
            .map(|f| is_null(&f.value))
            .unwrap_or(proto.is_empty());
        if proto_null {
            emit_stream_warning(raw, fields);
            return Some(format!(
                "infra/conf: failed to build inbound config with tag {tag} > infra/conf: failed to load inbound detour config for protocol  > infra/conf: unknown config id: "
            ));
        }
        // 未知协议：官方 detour 阶段按 protocol 找配置 id，找不到即 `unknown config id`。
        // 这条属入站段，必须早于出站段；前置入站已完整构建，其弃用提示先输出。
        if !KNOWN_INBOUND.contains(&proto_lc.as_str()) {
            for prev in &items[..idx] {
                if let Kind::Object(pf) = &prev.kind {
                    if let Some(p) = pf
                        .iter()
                        .find(|f| f.key.eq_ignore_ascii_case("protocol"))
                        .and_then(|f| node_str(raw, &f.value))
                    {
                        crate::app::log::warn_protocol(&p);
                    }
                }
            }
            emit_stream_warning(raw, fields);
            return Some(format!(
                "infra/conf: failed to build inbound config with tag {tag} > \
infra/conf: failed to load inbound detour config for protocol {proto} > \
infra/conf: unknown config id: {proto_lc}"
            ));
        }
        if let Some(msg) = inbound_settings_fields_error(raw, fields, &tag, &proto_lc) {
            emit_stream_warning(raw, fields);
            emit_reality_warnings(raw, fields);
            return Some(msg);
        }
        // 批次 257：xdrive / masque transport 的协议限制（Build 期，紧跟 stream 构建之后）。
        if let Some(ss) = fields
            .iter()
            .find(|f| f.key.eq_ignore_ascii_case("streamSettings"))
        {
            if let Kind::Object(sf) = &ss.value.kind {
                if let Some(n) = sf
                    .iter()
                    .find(|f| f.key.eq_ignore_ascii_case("network"))
                    .and_then(|f| node_str(raw, &f.value))
                {
                    let nw = n.to_ascii_lowercase();
                    if nw == "xdrive" && proto_lc != "vless" {
                        return Some(format!(
                            "infra/conf: failed to build inbound config with tag {tag} > infra/conf: the xdrive transport can only be used by VLESS"
                        ));
                    }
                    // masque 的协议限制**不**在这里抢跑：官方先 `buildStreamSettings`
                    // （其中会校验 `masqueSettings.warp` 的密钥与地址），通过后才判
                    // 「只能用于 masque 入站」。这里的预检会掩盖 warp 的报错，故留给
                    // `confpb::build_inbound` 按官方顺序处理。
                }
            }
        }
        if let Some(go) = inbound_settings_type(&proto_lc) {
            // 同上：重复键以最后一个为准。
            if let Some(f) = fields
                .iter()
                .rfind(|f| f.key.eq_ignore_ascii_case("settings"))
            {
                if !is_null(&f.value) && !matches!(f.value.kind, Kind::Object(_)) {
                    return Some(format!(
                        "infra/conf: failed to build inbound config with tag {tag} > \
infra/conf: failed to load inbound detour config for protocol {proto} > \
json: cannot unmarshal {} into Go value of type {go}",
                        kind_name(&f.value.kind)
                    ));
                }
            }
        }
        // 官方 `InboundDetourConfig.Build` 在 detour 解析完立刻 build handler；
        // `settings` 缺省/为 null 时是零值结构体，必填字段照样报错。这条必须落在
        // 入站循环内，才能保证「入站 handler 错」早于「出站 Build 错」
        // （出站段统一在 `outbound_settings_error` 里后置）。
        if let Some(msg) = inbound_handler_required_error(raw, fields, &tag, &proto_lc) {
            return Some(msg);
        }
    }
    None
}

/// `settings` 缺省时的 handler 期必填字段（目前只有 shadowsocks 的 `password`）。
/// trojan 是**不**校验顶层口令的（`TrojanServerConfig.Build` 空口令照样 `Configuration OK.`），
/// SS2022 的空口令官方落 `bad key`（还要打协议告警），两者都不在这里抢跑。
fn inbound_handler_required_error(
    raw: &str,
    fields: &[Field],
    tag: &str,
    proto: &str,
) -> Option<String> {
    if !proto.eq_ignore_ascii_case("shadowsocks") {
        return None;
    }
    let empty = Node {
        kind: Kind::Object(Vec::new()),
        start: 0,
        end: 0,
    };
    let st_value = match fields
        .iter()
        .find(|f| f.key.eq_ignore_ascii_case("settings"))
    {
        Some(f) => match &f.value.kind {
            Kind::Object(_) => &f.value,
            _ if is_null(&f.value) => &empty,
            _ => return None,
        },
        None => &empty,
    };
    let Kind::Object(sf) = &st_value.kind else {
        return None;
    };
    // 多用户形态（`clients`/`users`）的顶层口令不是必填，逐个用户校验。
    let non_empty_list = |key: &str| {
        sf.iter()
            .find(|f| f.key.eq_ignore_ascii_case(key))
            .map(|f| matches!(&f.value.kind, Kind::Array(items) if !items.is_empty()))
            .unwrap_or(false)
    };
    if non_empty_list("clients") || non_empty_list("users") {
        return None;
    }
    let password = sf
        .iter()
        .find(|f| f.key.eq_ignore_ascii_case("password"))
        .and_then(|f| node_str(raw, &f.value))
        .unwrap_or_default();
    let method = sf
        .iter()
        .find(|f| f.key.eq_ignore_ascii_case("method"))
        .and_then(|f| node_str(raw, &f.value))
        .unwrap_or_default();
    let is_2022 = crate::ss2022::Method::parse(&method).is_some();
    let head = format!("infra/conf: failed to build inbound config with tag {tag} > ");
    let handler = "infra/conf: failed to build inbound handler for protocol shadowsocks > ";
    if password.is_empty() {
        // 2022 的空口令走 `bad key`（还要打协议告警），不在这里抢跑。
        if is_2022 {
            return None;
        }
        return Some(format!(
            "{head}{handler}infra/conf: Shadowsocks password is not specified."
        ));
    }
    // 官方单密码形态：口令检查在前，`CipherType == UNKNOWN` 在后。
    if !is_2022 && crate::shadowsocks::Method::parse(&method).is_none() {
        return Some(format!(
            "{head}{handler}infra/conf: unknown cipher method: {method}"
        ));
    }
    None
}

/// `outbounds[]` 的 handler 级必填校验（官方 `outboundBuild` 里 detour → handler，
/// 且按出站顺序逐项做，所以出站 0 的 handler 错要先于出站 1 的 `protocol` 缺失）。
fn outbound_handler_required_error(
    raw: &str,
    fields: &[Field],
    tag: &str,
    proto: &str,
) -> Option<String> {
    let st = fields
        .iter()
        .find(|f| f.key.eq_ignore_ascii_case("settings"))?;
    let Kind::Object(sf) = &st.value.kind else {
        return None;
    };
    if proto == "vless" || proto == "vmess" {
        // 官方 `VLessOutboundConfig.Build`：每个 vnext 的每个 user 都要有
        // `encryption: "none"`（或缺省时由顶层补齐）。
        let top_enc = sf
            .iter()
            .find(|f| f.key.eq_ignore_ascii_case("encryption"))
            .and_then(|f| node_str(raw, &f.value))
            .unwrap_or_default();
        let mut users: Vec<&Node> = Vec::new();
        if let Some(v) = sf.iter().find(|f| f.key.eq_ignore_ascii_case("vnext")) {
            if let Kind::Array(items) = &v.value.kind {
                for it in items {
                    if let Kind::Object(vf) = &it.kind {
                        if let Some(u) = vf.iter().find(|f| f.key.eq_ignore_ascii_case("users")) {
                            if let Kind::Array(us) = &u.value.kind {
                                users.extend(us.iter());
                            }
                        }
                    }
                }
            }
        }
        if let Some(u) = sf.iter().find(|f| f.key.eq_ignore_ascii_case("users")) {
            if let Kind::Array(us) = &u.value.kind {
                users.extend(us.iter());
            }
        }
        // 成员数不为 1 时官方的报错是「users should have one and only one member」，
        // 那条由 validate 负责，这里不抢跑。
        if users.len() != 1 {
            return None;
        }
        for u in users {
            // 官方 handler 先把每个成员 `json.Unmarshal` 成 `protocol.User`：非对象（非 null）
            // 直接报类型错，早于 uuid 解析与用户级 encryption 检查。
            if proto == "vless" && !is_null(u) && !matches!(u.kind, Kind::Object(_)) {
                return Some(format!(
                    "infra/conf: failed to build outbound config with tag {tag} > \
infra/conf: failed to build outbound handler for protocol vless > \
infra/conf: VLESS users: invalid user > json: cannot unmarshal {} into Go value of type protocol.User",
                    kind_name(&u.kind)
                ));
            }
            // 官方 handler 先按 `Account.ID` 做 uuid 解析：`id` 缺席即空串，
            // 报空 UUID，早于用户级 encryption 检查。
            if let Kind::Object(uf) = &u.kind {
                if !uf.iter().any(|f| f.key.eq_ignore_ascii_case("id")) {
                    return Some(format!(
                        "infra/conf: failed to build outbound config with tag {tag} > \
infra/conf: failed to build outbound handler for protocol {proto} > \
common/uuid: invalid UUID: "
                    ));
                }
            }
            let enc = match &u.kind {
                Kind::Object(uf) => uf
                    .iter()
                    .find(|f| f.key.eq_ignore_ascii_case("encryption"))
                    .and_then(|f| node_str(raw, &f.value))
                    .unwrap_or_else(|| top_enc.clone()),
                _ => top_enc.clone(),
            };
            if enc.is_empty() && proto == "vless" {
                return Some(format!(
                    "infra/conf: failed to build outbound config with tag {tag} > \
infra/conf: failed to build outbound handler for protocol vless > \
infra/conf: VLESS users: please add/set \"encryption\":\"none\" for every user"
                ));
            }
        }
        return None;
    }
    if proto != "shadowsocks" {
        return None;
    }
    // 两种形态：`servers: [{address,port,method,password}]` 与扁平写法。
    let target: Vec<&Field> = match sf.iter().find(|f| f.key.eq_ignore_ascii_case("servers")) {
        Some(s) => match &s.value.kind {
            Kind::Array(items) => match items.first().map(|i| &i.kind) {
                Some(Kind::Object(f)) => f.iter().collect(),
                _ => return None,
            },
            _ => return None,
        },
        None => sf.iter().collect(),
    };
    let get = |k: &str| {
        target
            .iter()
            .find(|f| f.key.eq_ignore_ascii_case(k))
            .and_then(|f| node_str(raw, &f.value))
            .unwrap_or_default()
    };
    let method = get("method");
    let password = get("password");
    // 口令缺失有独立文案，这里只接「口令在、cipher 认不出」这条。
    if password.is_empty() {
        return None;
    }
    if crate::ss2022::Method::parse(&method).is_none()
        && crate::shadowsocks::Method::parse(&method).is_none()
    {
        return Some(format!(
            "infra/conf: failed to build outbound config with tag {tag} > \
infra/conf: failed to build outbound handler for protocol shadowsocks > \
infra/conf: unknown cipher method: {method}"
        ));
    }
    None
}

/// `outbounds[]` 的 Build 期 settings 类型错误（官方在 inbounds 之后处理 outbounds）。
/// 批次 357：wireguard / hysteria / masque 出站 `settings` 的二次反序列化类型错。
/// 官方结构体：`WireGuardConfig` / `HysteriaClientConfig` / `MasqueClientConfig`。
fn outbound_settings_shape_error(
    raw: &str,
    settings: &Node,
    proto: &str,
    tag: &str,
) -> Option<String> {
    let Kind::Object(sf) = &settings.kind else {
        return None;
    };
    // 形态：arr / obj / str / bool / num / strlist / addr（官方 `SimpAddress` 自定义解码）
    let (ty, specs): (&str, &[(&str, &str, &str)]) = match proto {
        "wireguard" => (
            "WireGuardConfig",
            &[
                ("secretKey", "str", "string"),
                // 官方 `IsClient` 的 tag 是 `json:""`（按字段名大小写不敏感匹配），
                // 出站 loader 先塞 `IsClient: true` 再解，类型错在 detour 阶段报。
                ("IsClient", "bool", "bool"),
                ("noKernelTun", "bool", "bool"),
                ("address", "arr", "[]string"),
                ("mtu", "num", "int32"),
                ("peers", "arr", "[]*conf.WireGuardPeerConfig"),
                // 官方 `WireGuardConfig.reserved` 是 protobuf `bytes`，JSON 侧
                // `encoding/json` 对 `[]byte` 只认 base64 字符串；数组形式（数字）同样可解，
                // 长度不是 3 时才在 build handler 阶段报 `"reserved" should be empty or 3 bytes`。
                ("reserved", "b64orarr", "[]uint8"),
                ("remoteDNS", "arr", "[]string"),
            ],
        ),
        "hysteria" => (
            "HysteriaClientConfig",
            &[
                ("version", "num", "int32"),
                ("address", "addr", "string"),
                ("port", "num", "uint16"),
            ],
        ),
        "masque" => (
            "MasqueClientConfig",
            &[
                ("address", "addr", "string"),
                ("port", "num", "uint16"),
                ("remoteDNS", "arr", "[]string"),
            ],
        ),
        "socks" => (
            "SocksClientConfig",
            &[
                ("address", "addr", "string"),
                ("port", "num", "uint16"),
                ("level", "num", "uint32"),
                ("email", "str", "string"),
                ("user", "str", "string"),
                ("pass", "str", "string"),
                ("servers", "arr", "[]*conf.SocksRemoteConfig"),
            ],
        ),
        "http" => (
            "HTTPClientConfig",
            &[
                ("address", "addr", "string"),
                ("port", "num", "uint16"),
                ("level", "num", "uint32"),
                ("email", "str", "string"),
                ("user", "str", "string"),
                ("pass", "str", "string"),
                ("servers", "arr", "[]*conf.HTTPRemoteConfig"),
            ],
        ),
        "loopback" => (
            "LoopbackConfig",
            &[
                ("inboundTag", "str", "string"),
                ("sniffing", "obj", "conf.SniffingConfig"),
            ],
        ),
        _ => return None,
    };
    let head = format!("infra/conf: failed to build outbound config with tag {tag} > ");
    let detour =
        format!("infra/conf: failed to load outbound detour config for protocol {proto} > ");
    for f in sf {
        let Some((_, form, want)) = specs.iter().find(|(k, _, _)| f.key.eq_ignore_ascii_case(k))
        else {
            continue;
        };
        if is_null(&f.value) {
            continue;
        }
        // 整数目标带原字面量（`number -1`），其余只报类型名。
        let kind = go_kind_text(raw, &f.value, want);
        let bad = match *form {
            "arr" => !matches!(f.value.kind, Kind::Array(_)),
            "b64orarr" => !matches!(f.value.kind, Kind::Array(_) | Kind::Leaf("string")),
            "obj" => !matches!(f.value.kind, Kind::Object(_)),
            "str" | "addr" => !matches!(f.value.kind, Kind::Leaf("string")),
            "bool" => !matches!(f.value.kind, Kind::Leaf("bool")),
            "num" => {
                if !matches!(f.value.kind, Kind::Leaf("number")) {
                    true
                } else if *want == "int32" {
                    match raw[f.value.start..f.value.end].parse::<i64>() {
                        Ok(n) => n < i32::MIN as i64 || n > i32::MAX as i64,
                        Err(_) => true,
                    }
                } else {
                    let max: u64 = match *want {
                        "uint8" => 255,
                        "uint16" => 65535,
                        "uint32" => u32::MAX as u64,
                        _ => 0,
                    };
                    if max == 0 {
                        false
                    } else {
                        match raw[f.value.start..f.value.end].parse::<i64>() {
                            Ok(n) => n < 0 || (n as u64) > max,
                            Err(_) => true,
                        }
                    }
                }
            }
            "strlist" => !string_list_ok(raw, &f.value),
            _ => false,
        };
        // `[]string` 的元素：官方路径带下标（`WireGuardConfig.remoteDNS.0`），不带 `Go struct field`。
        // 只有数组才可能走到元素校验；非数组已由 `bad` 报整字段类型。
        if *form == "arr" && *want == "[]string" && !bad {
            if let Kind::Array(items) = &f.value.kind {
                for (j, it) in items.iter().enumerate() {
                    if is_null(it) || matches!(it.kind, Kind::Leaf("string")) {
                        continue;
                    }
                    return Some(format!(
                        "{head}{detour}json: cannot unmarshal {} into {ty}.{}.{j} of type string",
                        kind_name(&it.kind),
                        f.key
                    ));
                }
            }
            continue;
        }
        if !bad {
            continue;
        }
        if *form == "addr" {
            return Some(format!(
                "{head}{detour}infra/conf: invalid address: {} > json: cannot unmarshal {kind} into Go value of type string",
                &raw[f.value.start..f.value.end]
            ));
        }
        return Some(format!(
            "{head}{detour}json: cannot unmarshal {kind} into Go struct field {ty}.{} of type {want}",
            f.key
        ));
    }
    // 官方 `infra/conf/wireguard.go` 在 build handler 阶段校验保留位长度：
    // `"reserved" should be empty or 3 bytes`（base64 字符串与数字数组两种写法都常见）。
    if proto == "wireguard" {
        if let Some(f) = sf.iter().find(|f| f.key.eq_ignore_ascii_case("reserved")) {
            if !is_null(&f.value) {
                use base64::Engine as _;
                let n: Option<usize> = match &f.value.kind {
                    // 元素类型不对时交给后面 `reserved.0 of type uint8` 那条报错，
                    // 这里只数「全都是数字」的数组。
                    Kind::Array(items) => items
                        .iter()
                        .all(|it| is_null(it) || matches!(it.kind, Kind::Leaf("number")))
                        .then_some(items.len()),
                    Kind::Leaf("string") => node_str(raw, &f.value)
                        .and_then(|t| {
                            base64::engine::general_purpose::STANDARD
                                .decode(t.trim())
                                .ok()
                        })
                        .map(|b| b.len()),
                    _ => None,
                };
                if let Some(n) = n {
                    if n != 0 && n != 3 {
                        return Some(format!(
                            "{head}infra/conf: failed to build outbound handler for protocol wireguard > infra/conf: \"reserved\" should be empty or 3 bytes"
                        ));
                    }
                }
            }
        }
    }
    // 批次 358：`socks`/`http` 出站 `servers[]` 元素的字段类型（官方 `SocksRemoteConfig` / `HTTPRemoteConfig`）。
    if proto == "socks" || proto == "http" {
        if let Some(f) = sf.iter().find(|f| f.key.eq_ignore_ascii_case("servers")) {
            if let Kind::Array(items) = &f.value.kind {
                let elem_ty = ty.replace("ClientConfig", "RemoteConfig");
                for (i, it) in items.iter().enumerate() {
                    // 元素本身不是对象：官方 `encoding/json` 直接报结构体名（不带 `Go struct field`）。
                    if !matches!(it.kind, Kind::Object(_)) && !is_null(it) {
                        return Some(format!(
                            "{head}{detour}json: cannot unmarshal {} into {ty}.{}.{i} of type conf.{elem_ty}",
                            kind_name(&it.kind),
                            f.key
                        ));
                    }
                    let Kind::Object(ef) = &it.kind else { continue };
                    // 字段顺序同官方结构体：address → port → users。
                    if let Some(a) = ef.iter().find(|c| c.key.eq_ignore_ascii_case("address")) {
                        if !is_null(&a.value) && !matches!(a.value.kind, Kind::Leaf("string")) {
                            return Some(format!(
                                "{head}{detour}infra/conf: invalid address: {} > json: cannot unmarshal {} into Go value of type string",
                                &raw[a.value.start..a.value.end],
                                kind_name(&a.value.kind)
                            ));
                        }
                    }
                    if let Some(pp) = ef.iter().find(|c| c.key.eq_ignore_ascii_case("port")) {
                        if !is_null(&pp.value) && !matches!(pp.value.kind, Kind::Leaf("number")) {
                            return Some(format!(
                                "{head}{detour}json: cannot unmarshal {} into Go struct field {ty}.{}.{i}.{} of type uint16",
                                kind_name(&pp.value.kind),
                                f.key,
                                pp.key
                            ));
                        }
                    }
                    if let Some(u) = ef.iter().find(|c| c.key.eq_ignore_ascii_case("users")) {
                        if !is_null(&u.value) && !matches!(u.value.kind, Kind::Array(_)) {
                            return Some(format!(
                                "{head}{detour}json: cannot unmarshal {} into Go struct field {ty}.{}.{i}.{} of type []jsontext.Value",
                                kind_name(&u.value.kind),
                                f.key,
                                u.key
                            ));
                        }
                    }
                }
            }
        }
    }
    // 批次 359：`socks`/`http` 出站 `servers[].users[]` 元素内部字段。
    // 官方 `Build` 里先 `json.Unmarshal(rawUser, &protocol.User)`，再解成
    // `SocksAccount`/`HTTPAccount`，因此两遍各自按 JSON 键顺序报错。
    if proto == "socks" || proto == "http" {
        // 官方文案：`Socks user` / `socks account`、`HTTP user` / `HTTP account`。
        let (label, acct_label, acct_ty) = if proto == "socks" {
            ("Socks", "socks", "SocksAccount")
        } else {
            ("HTTP", "HTTP", "HTTPAccount")
        };
        let handler =
            format!("{head}infra/conf: failed to build outbound handler for protocol {proto} > ");
        let user_pref = format!("{handler}infra/conf: failed to parse {label} user > ");
        let acct_pref = format!("{handler}infra/conf: failed to parse {acct_label} account > ");
        // 顶层 `address` 非空时官方直接覆盖 `servers`，`users` 里写什么都不解。
        let simplified = sf
            .iter()
            .find(|f| f.key.eq_ignore_ascii_case("address"))
            .map(|f| !is_null(&f.value))
            .unwrap_or(false);
        if !simplified {
            let servers = sf
                .iter()
                .find(|f| f.key.eq_ignore_ascii_case("servers"))
                .map(|f| &f.value);
            if let Some(Kind::Array(items)) = servers.map(|n| &n.kind) {
                if items.len() == 1 {
                    if let Kind::Object(rf) = &items[0].kind {
                        let users = rf
                            .iter()
                            .find(|f| f.key.eq_ignore_ascii_case("users"))
                            .map(|f| &f.value);
                        // `users` 多于一个成员时官方先报成员数错，不再逐元素解析。
                        let one =
                            matches!(users.map(|n| &n.kind), Some(Kind::Array(u)) if u.len() == 1);
                        if let (true, Some(Kind::Array(ul))) = (one, users.map(|n| &n.kind)) {
                            let u = &ul[0];
                            match &u.kind {
                                Kind::Object(uf) => {
                                    // 第一遍：`protocol.User`（level / email / account）。
                                    for f in uf {
                                        if f.key.eq_ignore_ascii_case("level") {
                                            if is_null(&f.value) {
                                                continue;
                                            }
                                            let ok = matches!(f.value.kind, Kind::Leaf("number"))
                                                && {
                                                    let t = &raw[f.value.start..f.value.end];
                                                    is_int_text(t)
                                                        && !t.starts_with('-')
                                                        && t.parse::<u64>()
                                                            .map(|v| v <= u32::MAX as u64)
                                                            .unwrap_or(false)
                                                };
                                            if !ok {
                                                return Some(format!(
                                                    "{user_pref}json: cannot unmarshal {} into Go struct field User.{} of type uint32",
                                                    go_kind_text(raw, &f.value, "uint32"),
                                                    f.key
                                                ));
                                            }
                                        } else if f.key.eq_ignore_ascii_case("email") {
                                            if is_null(&f.value) {
                                                continue;
                                            }
                                            if !kind_matches(raw, &f.value, "string") {
                                                return Some(format!(
                                                    "{user_pref}json: cannot unmarshal {} into Go struct field User.{} of type string",
                                                    kind_name(&f.value.kind),
                                                    f.key
                                                ));
                                            }
                                        } else if f.key.eq_ignore_ascii_case("account") {
                                            if is_null(&f.value) {
                                                continue;
                                            }
                                            let Kind::Object(af) = &f.value.kind else {
                                                return Some(format!(
                                                    "{user_pref}json: cannot unmarshal {} into Go struct field User.{} of type serial.TypedMessage",
                                                    kind_name(&f.value.kind),
                                                    f.key
                                                ));
                                            };
                                            // `serial.TypedMessage` 只有 `value []uint8` 参与 JSON 解码
                                            // （`@type`/`type_url` 在官方这一层被忽略）。
                                            for g in af {
                                                if !g.key.eq_ignore_ascii_case("value")
                                                    || is_null(&g.value)
                                                {
                                                    continue;
                                                }
                                                if !kind_matches(raw, &g.value, "string") {
                                                    return Some(format!(
                                                        "{user_pref}json: cannot unmarshal {} into Go struct field User.{}.{} of type []uint8",
                                                        kind_name(&g.value.kind),
                                                        f.key,
                                                        g.key
                                                    ));
                                                }
                                            }
                                        }
                                    }
                                    // 第二遍：`SocksAccount`/`HTTPAccount`（user / pass）。
                                    for f in uf {
                                        if !(f.key.eq_ignore_ascii_case("user")
                                            || f.key.eq_ignore_ascii_case("pass"))
                                            || is_null(&f.value)
                                        {
                                            continue;
                                        }
                                        if !kind_matches(raw, &f.value, "string") {
                                            return Some(format!(
                                                "{acct_pref}json: cannot unmarshal {} into Go struct field {acct_ty}.{} of type string",
                                                kind_name(&f.value.kind),
                                                f.key
                                            ));
                                        }
                                    }
                                }
                                Kind::Leaf("null") => {}
                                other => {
                                    return Some(format!(
                                        "{user_pref}json: cannot unmarshal {} into Go value of type protocol.User",
                                        kind_name(other)
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    // `wireguard.settings.peers[]` 的字段与 `address[]` / `reserved[]` 的元素类型。
    if proto == "wireguard" {
        let peer_cols: &[(&str, &str)] = &[
            ("publicKey", "string"),
            ("preSharedKey", "string"),
            ("endpoint", "string"),
            ("keepAlive", "uint32"),
            ("allowedIPs", "[]string"),
            ("level", "uint32"),
            ("email", "string"),
        ];
        if let Some(f) = sf.iter().find(|f| f.key.eq_ignore_ascii_case("peers")) {
            if let Kind::Array(items) = &f.value.kind {
                for (i, it) in items.iter().enumerate() {
                    if !matches!(it.kind, Kind::Object(_)) && !is_null(it) {
                        return Some(format!(
                            "{head}{detour}json: cannot unmarshal {} into {ty}.{}.{i} of type conf.WireGuardPeerConfig",
                            kind_name(&it.kind),
                            f.key
                        ));
                    }
                    let Kind::Object(cf) = &it.kind else { continue };
                    for (col, want) in peer_cols {
                        let Some(c) = cf.iter().find(|c| c.key.eq_ignore_ascii_case(col)) else {
                            continue;
                        };
                        if is_null(&c.value) {
                            continue;
                        }
                        // `uint32` 要走严格判定：浮点/负数/越界都算类型错，且官方会带上
                        // 原字面量（如 `number 1.5`）。
                        let ok = match *want {
                            "uint32" => {
                                matches!(c.value.kind, Kind::Leaf("number"))
                                    && raw[c.value.start..c.value.end].parse::<u32>().is_ok()
                            }
                            "[]string" => matches!(c.value.kind, Kind::Array(_)),
                            _ => matches!(c.value.kind, Kind::Leaf("string")),
                        };
                        if !ok {
                            // 只有目标类型是数值时官方才带原字面量；目标是
                            // string / []string 时仅报值类型。
                            let kind = match (&c.value.kind, *want) {
                                (Kind::Leaf("number"), "uint32") => {
                                    format!("number {}", &raw[c.value.start..c.value.end])
                                }
                                (other, _) => kind_name(other).to_string(),
                            };
                            return Some(format!(
                                "{head}{detour}json: cannot unmarshal {kind} into Go struct field {ty}.{}.{i}.{} of type {want}",
                                f.key,
                                c.key
                            ));
                        }
                        // `allowedIPs` 是 `[]string`：元素类型错时官方报元素级路径。
                        if *want == "[]string" {
                            if let Kind::Array(ips) = &c.value.kind {
                                for (j, one) in ips.iter().enumerate() {
                                    if is_null(one) || matches!(one.kind, Kind::Leaf("string")) {
                                        continue;
                                    }
                                    return Some(format!(
                                        "{head}{detour}json: cannot unmarshal {} into {ty}.{}.{i}.{}.{} of type string",
                                        kind_name(&one.kind),
                                        f.key,
                                        c.key,
                                        j
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        }
        if let Some(f) = sf.iter().find(|f| f.key.eq_ignore_ascii_case("address")) {
            if let Kind::Array(items) = &f.value.kind {
                for (i, it) in items.iter().enumerate() {
                    if is_null(it) {
                        continue;
                    }
                    if !matches!(it.kind, Kind::Leaf("string")) {
                        return Some(format!(
                            "{head}{detour}json: cannot unmarshal {} into {ty}.{}.{i} of type string",
                            kind_name(&it.kind),
                            f.key
                        ));
                    }
                }
            }
        }
        if let Some(f) = sf.iter().find(|f| f.key.eq_ignore_ascii_case("reserved")) {
            if let Kind::Array(items) = &f.value.kind {
                for (i, it) in items.iter().enumerate() {
                    if is_null(it) {
                        continue;
                    }
                    if !matches!(it.kind, Kind::Leaf("number")) {
                        return Some(format!(
                            "{head}{detour}json: cannot unmarshal {} into {ty}.{}.{i} of type uint8",
                            kind_name(&it.kind),
                            f.key
                        ));
                    }
                }
            }
        }
    }
    None
}

/// 出站段报错时，官方早已逐个 build 完所有入站，所以入站的
/// transport（含 TLS/REALITY）与协议弃用 Warning 都已在输出里；jsonspan 的失败快速
/// 路径要在返回错误前按入站顺序补一遍（fuzz 990031 / 990181 等）。
fn emit_prior_inbound_warnings(raw: &str) {
    let Some(root) = parse(raw) else {
        return;
    };
    let Some(inb) = field(&root, "inbounds") else {
        return;
    };
    let Kind::Array(items) = &inb.kind else {
        return;
    };
    for prev in items {
        let Kind::Object(pf) = &prev.kind else {
            continue;
        };
        emit_stream_warning(raw, pf);
        emit_reality_warnings(raw, pf);
        if let Some(p) = pf
            .iter()
            .find(|f| f.key.eq_ignore_ascii_case("protocol"))
            .and_then(|f| node_str(raw, &f.value))
        {
            crate::app::log::warn_protocol(&p);
        }
    }
}

pub fn outbound_settings_error(raw: &str) -> Option<String> {
    let err = outbound_settings_error_inner(raw)?;
    emit_prior_inbound_warnings(raw);
    Some(err)
}

fn outbound_settings_error_inner(raw: &str) -> Option<String> {
    let root = parse(raw)?;
    let outbounds = field(&root, "outbounds")?;
    let Kind::Array(items) = &outbounds.kind else {
        return None;
    };
    for item in items {
        let fields = match &item.kind {
            Kind::Object(f) => f,
            _ => continue,
        };
        let proto = fields
            .iter()
            .find(|f| f.key.eq_ignore_ascii_case("protocol"))
            .and_then(|f| node_str(raw, &f.value))
            .unwrap_or_default();
        let tag = fields
            .iter()
            .find(|f| f.key.eq_ignore_ascii_case("tag"))
            .and_then(|f| node_str(raw, &f.value))
            .unwrap_or_default();
        // 与入站同：查表用 ToLower，回显用原文。
        let proto_lc = proto.to_ascii_lowercase();
        if let Some(msg) = stream_build_for(raw, fields, &tag, false) {
            return Some(msg);
        }
        let proto_null = fields
            .iter()
            .find(|f| f.key.eq_ignore_ascii_case("protocol"))
            .map(|f| is_null(&f.value))
            .unwrap_or(proto.is_empty());
        if proto_null {
            emit_stream_warning(raw, fields);
            return Some(format!(
                "infra/conf: failed to build outbound config with tag {tag} > infra/conf: failed to load outbound detour config for protocol  > infra/conf: unknown config id: "
            ));
        }
        // 官方 detour 解析按 `protocol` 找配置 id：未注册的出站协议一律
        // `unknown config id`（`xdrive` / `mixed` 都不是出站协议），且这一步早于
        // handler 层的 transport 限制与 settings 反序列化。
        if outbound_settings_type(&proto_lc).is_none() {
            emit_stream_warning(raw, fields);
            return Some(format!(
                "infra/conf: failed to build outbound config with tag {tag} > \
infra/conf: failed to load outbound detour config for protocol {proto} > \
infra/conf: unknown config id: {proto_lc}"
            ));
        }
        // settings 缺失 / null：官方按 `{}` 二次 unmarshal，协议 Build 期照样报
        // （vless/vmess/trojan/shadowsocks 的成员数断言），这条早于后续 outbound。
        let settings_absent = fields
            .iter()
            .find(|f| f.key.eq_ignore_ascii_case("settings"))
            .map(|f| is_null(&f.value))
            .unwrap_or(true);
        if settings_absent {
            let empty = parse("{}")?;
            if let Some(msg) = proto_settings_error(raw, &empty, &proto_lc, &tag) {
                return Some(msg);
            }
        }
        if let Some(f) = fields
            .iter()
            .find(|f| f.key.eq_ignore_ascii_case("settings"))
        {
            if !is_null(&f.value) && matches!(f.value.kind, Kind::Object(_)) {
                if let Some(msg) = proto_settings_error(raw, &f.value, &proto_lc, &tag) {
                    return Some(msg);
                }
                if let Some(msg) = outbound_settings_shape_error(raw, &f.value, &proto_lc, &tag) {
                    return Some(msg);
                }
                if proto_lc == "dns" {
                    if let Some(msg) = dns_settings_error(raw, &f.value, &tag) {
                        return Some(msg);
                    }
                }
                if proto_lc == "blackhole" {
                    if let Some(msg) = blackhole_settings_error(raw, &f.value, &tag) {
                        return Some(msg);
                    }
                }
                if proto_lc == "freedom" {
                    if let Some(msg) = freedom_settings_error(raw, &f.value, &tag) {
                        return Some(msg);
                    }
                }
            }
        }
        // settings 不是对象时，官方只对**已注册**的出站协议报 `cannot unmarshal`；
        // 未注册的协议（含 `null` / `nope` / `xdrive` / `mixed`）根本不解析 settings，
        // 一律 `unknown config id`，settings 里写字符串、数组都放行（实测）。
        if let Some(f) = fields
            .iter()
            .find(|f| f.key.eq_ignore_ascii_case("settings"))
        {
            if !is_null(&f.value)
                && !matches!(f.value.kind, Kind::Object(_))
                && outbound_settings_type(&proto_lc).is_none()
            {
                return Some(format!(
                    "infra/conf: failed to build outbound config with tag {tag} > \
infra/conf: failed to load outbound detour config for protocol {proto} > \
infra/conf: unknown config id: {proto_lc}"
                ));
            }
        }
        // 顺序上的最后一道：官方按出站顺序做 handler 级检查，出站 0 的这项必须早于
        // 出站 1 的 `protocol` 缺失（否则空元素会抢跑真正的 cipher 错）。
        if let Some(msg) = outbound_handler_required_error(raw, fields, &tag, &proto_lc) {
            return Some(msg);
        }
        if let Some(go) = outbound_settings_type(&proto_lc) {
            // 重复键（如同时写 `settings` 与 `SETTINGS`）时 Go 是后者覆盖，取最后一个。
            if let Some(f) = fields
                .iter()
                .rfind(|f| f.key.eq_ignore_ascii_case("settings"))
            {
                if !is_null(&f.value) && !matches!(f.value.kind, Kind::Object(_)) {
                    emit_stream_warning(raw, fields);
                    return Some(format!(
                        "infra/conf: failed to build outbound config with tag {tag} > \
infra/conf: failed to load outbound detour config for protocol {proto} > \
json: cannot unmarshal {} into Go value of type {go}",
                        kind_name(&f.value.kind)
                    ));
                }
            }
        }
    }
    None
}

/// dns outbound settings：官方 `DNSOutboundConfig`，字段二次反序列化（load 期）
/// 后 `Build()` 校验 action / rCode / legacy 与 rules 互斥（handler 期，批次 335）。
fn dns_settings_error(raw: &str, settings: &Node, tag: &str) -> Option<String> {
    let load = |inner: &str| {
        format!(
            "infra/conf: failed to build outbound config with tag {tag} > \
infra/conf: failed to load outbound detour config for protocol dns > {inner}"
        )
    };
    let handler = |inner: &str| {
        format!(
            "infra/conf: failed to build outbound config with tag {tag} > \
infra/conf: failed to build outbound handler for protocol dns > {inner}"
        )
    };
    let Kind::Object(sf) = &settings.kind else {
        return None;
    };
    let net_field = |f: &Field| -> Option<String> {
        if is_null(&f.value) || matches!(f.value.kind, Kind::Leaf("string")) {
            None
        } else {
            Some(load(&format!(
                "json: cannot unmarshal {} into Go struct field DNSOutboundConfig.{} of type conf.Network",
                kind_name(&f.value.kind),
                f.key
            )))
        }
    };
    let u16_field = |f: &Field| -> Option<String> {
        if is_null(&f.value) || kind_matches(raw, &f.value, "uint16") {
            None
        } else {
            Some(load(&format!(
                "json: cannot unmarshal {} into Go struct field DNSOutboundConfig.{} of type uint16",
                go_kind_text(raw, &f.value, "uint16"),
                f.key
            )))
        }
    };
    let u32_field = |f: &Field| -> Option<String> {
        if is_null(&f.value) || kind_matches(raw, &f.value, "uint32") {
            None
        } else {
            Some(load(&format!(
                "json: cannot unmarshal {} into Go struct field DNSOutboundConfig.{} of type uint32",
                go_kind_text(raw, &f.value, "uint32"),
                f.key
            )))
        }
    };
    let addr_field = |f: &Field| -> Option<String> {
        if is_null(&f.value) || matches!(f.value.kind, Kind::Leaf("string")) {
            None
        } else {
            Some(load(&format!(
                "infra/conf: invalid address: {} > json: cannot unmarshal {} into Go value of type string",
                &raw[f.value.start..f.value.end],
                kind_name(&f.value.kind)
            )))
        }
    };
    // 语义阶段（Build）
    let mut legacy = false;
    for f in sf {
        match f.key.as_str() {
            "network" | "rewriteNetwork" => {
                if let Some(e) = net_field(f) {
                    return Some(e);
                }
            }
            "address" | "rewriteAddress" => {
                if let Some(e) = addr_field(f) {
                    return Some(e);
                }
            }
            "port" | "rewritePort" => {
                if let Some(e) = u16_field(f) {
                    return Some(e);
                }
            }
            "userLevel" => {
                if let Some(e) = u32_field(f) {
                    return Some(e);
                }
            }
            "nonIPQuery" => {
                if !is_null(&f.value) {
                    legacy = true;
                    if !matches!(f.value.kind, Kind::Leaf("string")) {
                        return Some(load(&format!(
                            "json: cannot unmarshal {} into Go struct field DNSOutboundConfig.nonIPQuery of type string",
                            go_kind_text(raw, &f.value, "string")
                        )));
                    }
                }
            }
            "blockTypes" => {
                if is_null(&f.value) {
                    continue;
                }
                legacy = true;
                let Kind::Array(items) = &f.value.kind else {
                    return Some(load(&format!(
                        "json: cannot unmarshal {} into Go struct field DNSOutboundConfig.blockTypes of type []int32",
                        kind_name(&f.value.kind)
                    )));
                };
                for (i, it) in items.iter().enumerate() {
                    if is_null(it) || kind_matches(raw, it, "int32") {
                        continue;
                    }
                    return Some(load(&format!(
                        "json: cannot unmarshal {} into DNSOutboundConfig.blockTypes.{i} of type int32",
                        go_kind_text(raw, it, "int32")
                    )));
                }
            }
            "rules" => {
                if is_null(&f.value) {
                    continue;
                }
                let Kind::Array(items) = &f.value.kind else {
                    return Some(load(&format!(
                        "json: cannot unmarshal {} into Go struct field DNSOutboundConfig.rules of type []*conf.DNSOutboundRuleConfig",
                        kind_name(&f.value.kind)
                    )));
                };
                for (i, it) in items.iter().enumerate() {
                    if is_null(it) {
                        continue;
                    }
                    let Kind::Object(rf) = &it.kind else {
                        return Some(load(&format!(
                            "json: cannot unmarshal {} into DNSOutboundConfig.rules.{i} of type conf.DNSOutboundRuleConfig",
                            kind_name(&it.kind)
                        )));
                    };
                    for g in rf {
                        match g.key.as_str() {
                            "action" => {
                                if is_null(&g.value) {
                                    continue;
                                }
                                if !matches!(g.value.kind, Kind::Leaf("string")) {
                                    return Some(load(&format!(
                                        "json: cannot unmarshal {} into Go struct field DNSOutboundConfig.rules.{i}.action of type string",
                                        go_kind_text(raw, &g.value, "string")
                                    )));
                                }
                            }
                            "rCode" => {
                                if is_null(&g.value) {
                                    continue;
                                }
                                if !kind_matches(raw, &g.value, "uint32") {
                                    return Some(load(&format!(
                                        "json: cannot unmarshal {} into Go struct field DNSOutboundConfig.rules.{i}.rCode of type uint32",
                                        go_kind_text(raw, &g.value, "uint32")
                                    )));
                                }
                            }
                            "qType" => {
                                if is_null(&g.value) {
                                    continue;
                                }
                                match &g.value.kind {
                                    Kind::Leaf("number") => {
                                        if !is_int_text(&raw[g.value.start..g.value.end]) {
                                            return Some(load(&format!(
                                                "infra/conf: invalid port: {} > json: cannot unmarshal number {} into Go value of type uint32",
                                                &raw[g.value.start..g.value.end],
                                                &raw[g.value.start..g.value.end]
                                            )));
                                        }
                                    }
                                    Kind::Leaf("string") => {
                                        // 官方 `PortList.UnmarshalJSON`：按逗号切分，每段
                                        // trim 后是空（跳过）、单个 uint32、或 `a-b` 的
                                        // `common/net.PortRange`。失败文案三种形态，见
                                        // `dns_qtype_string_error`。
                                        let text = node_str(raw, &g.value).unwrap_or_default();
                                        if let Some(err) = dns_qtype_string_error(&text) {
                                            return Some(load(&err));
                                        }
                                        continue;
                                    }
                                    _ => {
                                        return Some(load(&format!(
                                            "infra/conf: invalid port: {} > json: cannot unmarshal {} into Go value of type uint32",
                                            &raw[g.value.start..g.value.end],
                                            kind_name(&g.value.kind)
                                        )));
                                    }
                                }
                            }
                            "domain" => {
                                if is_null(&g.value) {
                                    continue;
                                }
                                let ok = match &g.value.kind {
                                    Kind::Leaf("string") => true,
                                    Kind::Array(list) => list.iter().all(|x| {
                                        is_null(x) || matches!(x.kind, Kind::Leaf("string"))
                                    }),
                                    _ => false,
                                };
                                if !ok {
                                    return Some(load(&format!(
                                        "infra/conf: unknown format of a string list: {}",
                                        &raw[g.value.start..g.value.end]
                                    )));
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            _ => {}
        }
    }
    // Build 阶段：legacy 与 rules 互斥 → 弃用提示 → 逐条规则校验
    let rules_node = sf
        .iter()
        .find(|f| f.key.eq_ignore_ascii_case("rules"))
        .map(|f| &f.value);
    let has_rules = rules_node.map(|n| !is_null(n)).unwrap_or(false);
    if legacy {
        if has_rules {
            return Some(handler(
                "infra/conf: legacy nonIPQuery and blockTypes cannot be mixed with rules",
            ));
        }
        if let Some(f) = sf.iter().find(|f| f.key.eq_ignore_ascii_case("nonIPQuery")) {
            if let Some(s) = node_str(raw, &f.value) {
                if !matches!(s.as_str(), "" | "reject" | "drop" | "skip") {
                    return Some(handler(&format!("infra/conf: unknown nonIPQuery: {s}")));
                }
            }
        }
    }
    if let Some(Kind::Array(items)) = rules_node.map(|n| &n.kind) {
        for it in items {
            let Kind::Object(rf) = &it.kind else { continue };
            // 官方 `DNSOutboundRuleConfig.Build` 无条件 switch `c.Action`：字段缺省时
            // `Action` 是空串，同样落到 `unknown action: `。
            let action = rf
                .iter()
                .find(|f| f.key.eq_ignore_ascii_case("action"))
                .map(|f| node_str(raw, &f.value).unwrap_or_default())
                .unwrap_or_default();
            let ok = matches!(
                action.to_ascii_lowercase().as_str(),
                "direct" | "drop" | "return" | "hijack"
            );
            if !ok {
                return Some(handler(&format!("infra/conf: unknown action: {action}")));
            }
            if let Some(f) = rf.iter().find(|f| f.key.eq_ignore_ascii_case("rCode")) {
                if let Some(n) = node_num(raw, &f.value) {
                    if n > 65535 {
                        return Some(handler(&format!("infra/conf: rCode out of range: {n}")));
                    }
                }
            }
        }
    }
    None
}

/// 官方 `dns` 出站 `rules[].qType` 的类型是 `*PortList`，字符串写法既可以是单个数
/// 字（`"28"`），也可以是 `from-to`（`"1-2"`）。
/// 官方 dns 规则 `qType` 是 `PortList`：按逗号切分，每段 **trim 后**处理——
/// 空段直接跳过（`""`、`" "`、`"1,,2"` 都算合法），非空段依次尝试
/// 「单个 uint32 → `common/net.PortRange`」两种解析。返回 `None` 表示整串合法，
/// 否则给出与 Go 逐字一致的 `infra/conf: invalid port…` / `invalid port range…` 消息。
fn dns_qtype_string_error(text: &str) -> Option<String> {
    for item in text.split(',') {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        if let Some(err) = dns_qtype_item_error(item) {
            return Some(err);
        }
    }
    None
}

/// 单段 `qType` 的解析失败文案。实测口径（`xray run -test`，2026-12-25）：
///
/// | 输入 | 官方输出 |
/// |---|---|
/// | `1.5` / `1e3` / `4294967296` | `invalid port: <原串> > json: cannot unmarshal number <原串> into Go value of type uint32` |
/// | `65536` | `invalid port: 65536 > common/net: invalid port range: 65536` |
/// | `abc` | `invalid port: abc > invalid character 'a' looking for beginning of value` |
/// | `2x` | `invalid port: 2x > invalid character 'x' after top-level value` |
/// | `1-70000` | `invalid port range: 1-70000 > common/net: invalid port range: 70000` |
/// | `1-2-3` | `invalid port range: 1-2-3 > common/net: invalid port range: 2-3` |
/// | `-5` / `1-` | `invalid port range: <原串> > common/net: invalid port range: `（末尾带空格） |
/// | `1 - 2` | `invalid port range: 1 - 2 > common/net: invalid port range: 1 `（区间端点**不** trim） |
fn dns_qtype_item_error(item: &str) -> Option<String> {
    if let Some((from, to)) = item.split_once('-') {
        let bad = match (port_range_end(from), port_range_end(to)) {
            (Some(_), Some(_)) => return None,
            (None, _) => from,
            (Some(_), None) => to,
        };
        return Some(format!(
            "infra/conf: invalid port range: {item} > common/net: invalid port range: {bad}"
        ));
    }
    if let Ok(n) = item.parse::<u32>() {
        if n <= 65535 {
            return None;
        }
        return Some(format!(
            "infra/conf: invalid port: {item} > common/net: invalid port range: {item}"
        ));
    }
    // 看起来是 JSON 数字字面量（小数点、指数、超出 uint32）时走 `json.Unmarshal` 的文案。
    if is_json_number_text(item) {
        return Some(format!(
            "infra/conf: invalid port: {item} > json: cannot unmarshal number {item} into Go value of type uint32"
        ));
    }
    let (c, stage) = dns_qtype_bad_char(item);
    Some(format!(
        "infra/conf: invalid port: {item} > invalid character '{c}' {stage}"
    ))
}

/// 区间端点：十进制整数且落在 0..=65535，超出或非数字都算坏（`common/net.PortRange`）。
fn port_range_end(text: &str) -> Option<u32> {
    let n: u32 = text.parse().ok()?;
    (n <= 65535).then_some(n)
}

/// 形如 JSON 数字的字面量（可能带符号、小数点、指数），用于区分「数字但越界/带小数」
/// 与「根本不是数字」两类报错。
fn is_json_number_text(text: &str) -> bool {
    let mut chars = text.chars();
    match chars.next() {
        Some(c) if c.is_ascii_digit() || c == '-' => {}
        _ => return false,
    }
    text.chars()
        .all(|c| c.is_ascii_digit() || matches!(c, '-' | '+' | '.' | 'e' | 'E'))
        && text.chars().any(|c| c.is_ascii_digit())
}

/// 复刻 Go `encoding/json` 对非法数字字面量的报错：非数字首字符是
/// `looking for beginning of value`，数字之后的坏字符是 `after top-level value`。
fn dns_qtype_bad_char(text: &str) -> (char, &'static str) {
    let mut seen_digit = false;
    for c in text.chars() {
        if c.is_ascii_digit() || (c == '-' && !seen_digit) {
            seen_digit = seen_digit || c.is_ascii_digit();
            continue;
        }
        return (
            c,
            if seen_digit {
                "after top-level value"
            } else {
                "looking for beginning of value"
            },
        );
    }
    ('\0', "looking for beginning of value")
}

/// blackhole outbound settings：官方 `BlackholeConfig{Response *ResponseConfig}`，
/// `response.type` / `response.customResponseData` 为 string（批次 334）。
fn blackhole_settings_error(raw: &str, settings: &Node, tag: &str) -> Option<String> {
    let load = |inner: &str| {
        format!(
            "infra/conf: failed to build outbound config with tag {tag} > \
infra/conf: failed to load outbound detour config for protocol blackhole > {inner}"
        )
    };
    let Kind::Object(sf) = &settings.kind else {
        return None;
    };
    let f = sf.iter().find(|f| f.key.eq_ignore_ascii_case("response"))?;
    if is_null(&f.value) {
        return None;
    }
    let Kind::Object(rf) = &f.value.kind else {
        return Some(load(&format!(
            "json: cannot unmarshal {} into Go struct field BlackholeConfig.response of type conf.ResponseConfig",
            kind_name(&f.value.kind)
        )));
    };
    for g in rf {
        if !matches!(g.key.as_str(), "type" | "customResponseData") || is_null(&g.value) {
            continue;
        }
        if !matches!(g.value.kind, Kind::Leaf("string")) {
            return Some(load(&format!(
                "json: cannot unmarshal {} into Go struct field BlackholeConfig.response.{} of type string",
                go_kind_text(raw, &g.value, "string"),
                g.key
            )));
        }
    }
    None
}

/// freedom outbound settings：官方 `infra/conf/freedom.go` 先把 `settings` 二次
/// 反序列化成 `FreedomConfig`（解码期错），再 `Build()` 做语义校验（批次 334）。
fn freedom_settings_error(raw: &str, settings: &Node, tag: &str) -> Option<String> {
    let load = |inner: &str| {
        format!(
            "infra/conf: failed to build outbound config with tag {tag} > \
infra/conf: failed to load outbound detour config for protocol freedom > {inner}"
        )
    };
    let range_err =
        "infra/conf: Invalid integer range, expected either string of form \"1-2\" or plain integer.";
    let Kind::Object(sf) = &settings.kind else {
        return None;
    };
    // 单个字段的 string / uint32 / Int32Range 检查
    let scalar = |f: &Field, path: &str, ty: &str| -> Option<String> {
        if is_null(&f.value) {
            return None;
        }
        match ty {
            "range" => {
                if range_ok(raw, &f.value) {
                    None
                } else {
                    Some(load(range_err))
                }
            }
            _ => {
                let ok = if ty == "string" {
                    matches!(f.value.kind, Kind::Leaf("string"))
                } else {
                    kind_matches(raw, &f.value, ty)
                };
                if ok {
                    None
                } else {
                    Some(load(&format!(
                        "json: cannot unmarshal {} into Go struct field FreedomConfig.{path} of type {ty}",
                        go_kind_text(raw, &f.value, ty)
                    )))
                }
            }
        }
    };
    // StringList / NetworkList：字符串、字符串数组，否则 `unknown format of a string list`
    let list_ok = |n: &Node| match &n.kind {
        Kind::Leaf("string") => true,
        Kind::Array(items) => items
            .iter()
            .all(|i| is_null(i) || matches!(i.kind, Kind::Leaf("string"))),
        _ => false,
    };
    let list_err = |n: &Node| {
        load(&format!(
            "infra/conf: unknown format of a string list: {}",
            &raw[n.start..n.end]
        ))
    };
    // PortList：数字（整数）或字符串；数组/布尔/对象/浮点按元素报 uint32 解码错
    let port_check = |n: &Node| -> Option<String> {
        if is_null(n) {
            return None;
        }
        match &n.kind {
            Kind::Leaf("number") => {
                if is_int_text(&raw[n.start..n.end]) {
                    None
                } else {
                    Some(load(&format!(
                        "infra/conf: invalid port: {} > json: cannot unmarshal number {} into Go value of type uint32",
                        &raw[n.start..n.end],
                        &raw[n.start..n.end]
                    )))
                }
            }
            Kind::Leaf("string") => None,
            _ => Some(load(&format!(
                "infra/conf: invalid port: {} > json: cannot unmarshal {} into Go value of type uint32",
                &raw[n.start..n.end],
                kind_name(&n.kind)
            ))),
        }
    };
    for f in sf {
        match f.key.as_str() {
            "domainStrategy" | "targetStrategy" | "redirect" => {
                if let Some(e) = scalar(f, &f.key, "string") {
                    return Some(e);
                }
            }
            "userLevel" | "proxyProtocol" => {
                if let Some(e) = scalar(f, &f.key, "uint32") {
                    return Some(e);
                }
            }
            "fragment" => {
                if is_null(&f.value) {
                    continue;
                }
                let Kind::Object(ff) = &f.value.kind else {
                    return Some(load(&format!(
                        "json: cannot unmarshal {} into Go struct field FreedomConfig.fragment of type conf.Fragment",
                        kind_name(&f.value.kind)
                    )));
                };
                for g in ff {
                    let ty = match g.key.as_str() {
                        "packets" => "string",
                        "length" | "interval" | "maxSplit" => "range",
                        _ => continue,
                    };
                    if let Some(e) = scalar(g, &format!("fragment.{}", g.key), ty) {
                        return Some(e);
                    }
                }
            }
            // 已移除的 `noise`：官方 `FreedomConfig.noise` 是 `*conf.Noise`，
            // 非对象（含字符串/数字/数组）在解码期就报 `of type conf.Noise`；
            // `null` 与对象才进 Build 期（对象报 removed feature）。
            "noise" => {
                if is_null(&f.value) {
                    continue;
                }
                if !matches!(f.value.kind, Kind::Object(_)) {
                    return Some(load(&format!(
                        "json: cannot unmarshal {} into Go struct field FreedomConfig.noise of type conf.Noise",
                        kind_name(&f.value.kind)
                    )));
                }
            }
            "noises" => {
                if is_null(&f.value) {
                    continue;
                }
                let Kind::Array(items) = &f.value.kind else {
                    return Some(load(&format!(
                        "json: cannot unmarshal {} into Go struct field FreedomConfig.noises of type []*conf.Noise",
                        kind_name(&f.value.kind)
                    )));
                };
                for (i, it) in items.iter().enumerate() {
                    let Kind::Object(ef) = &it.kind else { continue };
                    for g in ef {
                        let (ty, p) = match g.key.as_str() {
                            "type" => ("string", format!("noises.{i}.type")),
                            "packet" => ("string", format!("noises.{i}.packet")),
                            "applyTo" => ("string", format!("noises.{i}.applyTo")),
                            "delay" => ("range", format!("noises.{i}.delay")),
                            _ => continue,
                        };
                        if let Some(e) = scalar(g, &p, ty) {
                            return Some(e);
                        }
                    }
                }
            }
            "finalRules" => {
                if is_null(&f.value) {
                    continue;
                }
                let Kind::Array(items) = &f.value.kind else {
                    return Some(load(&format!(
                        "json: cannot unmarshal {} into Go struct field FreedomConfig.finalRules of type []*conf.FreedomFinalRuleConfig",
                        kind_name(&f.value.kind)
                    )));
                };
                for (i, it) in items.iter().enumerate() {
                    // 元素不是对象：官方 `encoding/json` 直接报结构体名（不带 `Go struct field`）。
                    if !matches!(it.kind, Kind::Object(_)) && !is_null(it) {
                        return Some(load(&format!(
                            "json: cannot unmarshal {} into FreedomConfig.finalRules.{i} of type conf.FreedomFinalRuleConfig",
                            kind_name(&it.kind)
                        )));
                    }
                    let Kind::Object(ef) = &it.kind else { continue };
                    for g in ef {
                        let path = format!("finalRules.{i}.{}", g.key);
                        match g.key.as_str() {
                            "action" | "logLevel" => {
                                if let Some(e) = scalar(g, &path, "string") {
                                    return Some(e);
                                }
                            }
                            "delay" | "blockDelay" => {
                                if let Some(e) = scalar(g, &path, "range") {
                                    return Some(e);
                                }
                            }
                            "network" | "ip" => {
                                if is_null(&g.value) {
                                    continue;
                                }
                                if !list_ok(&g.value) {
                                    return Some(list_err(&g.value));
                                }
                            }
                            "port" => {
                                if let Some(e) = port_check(&g.value) {
                                    return Some(e);
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            "ipsBlocked" => {
                if is_null(&f.value) {
                    continue;
                }
                if !list_ok(&f.value) {
                    return Some(list_err(&f.value));
                }
            }
            _ => {}
        }
    }
    None
}

/// `Int32Range` / `Int32Range` 字符串形式是否合法（官方 `ParseRangeString`）。
fn range_ok(raw: &str, n: &Node) -> bool {
    match &n.kind {
        Kind::Leaf("number") => is_int_text(&raw[n.start..n.end]),
        Kind::Leaf("string") => {
            crate::config::parse_range_string(raw[n.start..n.end].trim_matches('"')).is_some()
        }
        _ => false,
    }
}

/// vmess/vless（`vnext`）与 shadowsocks/trojan（`servers`）的 outbound settings：
/// 官方先用 `jsontext.Value` 存 `settings`，再按协议结构体二次反序列化（解码错），
/// 随后 `Build` 做地址/端口/用户的语义校验（批次 333）。
fn proto_settings_error(raw: &str, settings: &Node, proto: &str, tag: &str) -> Option<String> {
    let (key, struct_ty, elem_ty) = match proto {
        "vmess" => ("vnext", "VMessOutboundConfig", "conf.VMessOutboundTarget"),
        "vless" => ("vnext", "VLessOutboundConfig", "conf.VLessOutboundVnext"),
        "shadowsocks" => (
            "servers",
            "ShadowsocksClientConfig",
            "conf.ShadowsocksServerTarget",
        ),
        "trojan" => ("servers", "TrojanClientConfig", "conf.TrojanServerTarget"),
        _ => return None,
    };
    let load = |inner: &str| {
        format!(
            "infra/conf: failed to build outbound config with tag {tag} > \
infra/conf: failed to load outbound detour config for protocol {proto} > {inner}"
        )
    };
    let handler = |inner: &str| {
        format!(
            "infra/conf: failed to build outbound config with tag {tag} > \
infra/conf: failed to build outbound handler for protocol {proto} > {inner}"
        )
    };
    let user_prefix = match proto {
        "vmess" => "infra/conf: invalid VMess user > ",
        "vless" => "infra/conf: VLESS users: invalid user > ",
        _ => "",
    };
    let Kind::Object(sf) = &settings.kind else {
        return None;
    };
    // 批次 471（官方 k6b）：vless 出站 `settings.reverse` 是 VLESS Reverse Proxy 的简化写法
    // （官方 `infra/conf/vless.go:217-220,254`），与顶层已移除的 legacy `reverse`（main.rs 守卫）
    // 不是同一对象。官方把 settings 二次 unmarshal 进 `VLessOutboundConfig` 时校验 `reverse.TAG`
    // 为 string，类型错回显**规范结构体路径** `VLessOutboundConfig.reverse.TAG`（不回显输入键大小写）。
    // `sniffing` 子字段的类型错未在本批 33 例 oracle 取证，按「只收实测差异」原则不扩散。
    if proto == "vless" {
        // `VLessOutboundConfig` 的顶层字段（`infra/conf/vless.go:245`）。官方按 JSON
        // 文档顺序解码、遇错即停，这里同样按 `sf` 顺序遍历。
        for f in sf {
            if is_null(&f.value) {
                continue;
            }
            let key_lc = f.key.to_ascii_lowercase();
            // Go 的 `UnmarshalTypeError.Field` 用**输入键原文**（`VNEXT`、`PORT`、`USERS`
            // 各回显自己），只有 `match` 查表用规范小写。
            let key_text = f.key.clone();
            let num_lit = |want_u: &str| -> Option<String> {
                let ok = matches!(f.value.kind, Kind::Leaf("number"))
                    && match want_u {
                        "uint32" => raw[f.value.start..f.value.end].parse::<u32>().is_ok(),
                        _ => kind_matches(raw, &f.value, want_u),
                    };
                if ok {
                    return None;
                }
                let shown = match (&f.value.kind, want_u) {
                    (Kind::Leaf("number"), "uint32") => {
                        format!("number {}", &raw[f.value.start..f.value.end])
                    }
                    (other, _) => kind_name(other).to_string(),
                };
                Some(load(&format!(
                    "json: cannot unmarshal {shown} into Go struct field VLessOutboundConfig.{key_text} of type {want_u}"
                )))
            };
            let str_err = || {
                if matches!(f.value.kind, Kind::Leaf("string")) {
                    None
                } else {
                    Some(load(&format!(
                        "json: cannot unmarshal {} into Go struct field VLessOutboundConfig.{key_text} of type string",
                        kind_name(&f.value.kind)
                    )))
                }
            };
            match key_lc.as_str() {
                "reverse" => {
                    if !matches!(f.value.kind, Kind::Object(_)) {
                        return Some(load(&format!(
                            "json: cannot unmarshal {} into Go struct field VLessOutboundConfig.reverse of type conf.VLessReverseConfig",
                            kind_name(&f.value.kind)
                        )));
                    }
                    if let Kind::Object(rf) = &f.value.kind {
                        for g in rf {
                            if is_null(&g.value) {
                                continue;
                            }
                            if g.key.eq_ignore_ascii_case("tag")
                                && !matches!(g.value.kind, Kind::Leaf("string"))
                            {
                                // Go 的 `UnmarshalTypeError.Field` 用的是**输入键**原文
                                // （`TAG`/`Tag`/`tag` 各回显自己），不是结构体字段名。
                                return Some(load(&format!(
                                    "json: cannot unmarshal {} into Go struct field VLessOutboundConfig.reverse.{} of type string",
                                    kind_name(&g.value.kind),
                                    g.key
                                )));
                            }
                            // 官方 `VLessReverseConfig.sniffing *SniffingConfig`：非对象报
                            // `... reverse.sniffing of type conf.SniffingConfig`；内层
                            // `enabled`/`metadataOnly`/`routeOnly` 是 bool（回显**输入键**大小写），
                            // `destOverride`/`domainsExcluded`/`ipsExcluded` 是 `StringList`，
                            // 元素不是字符串时报 `unknown format of a string list: <原文>`（批次 460）。
                            if g.key.eq_ignore_ascii_case("sniffing") {
                                if !matches!(g.value.kind, Kind::Object(_)) {
                                    return Some(load(&format!(
                                        "json: cannot unmarshal {} into Go struct field VLessOutboundConfig.reverse.sniffing of type conf.SniffingConfig",
                                        kind_name(&g.value.kind)
                                    )));
                                }
                                if let Kind::Object(snf) = &g.value.kind {
                                    for h in snf {
                                        if is_null(&h.value) {
                                            continue;
                                        }
                                        let hkey = h.key.to_ascii_lowercase();
                                        if ["enabled", "metadataonly", "routeonly"].contains(&hkey.as_str())
                                            && !matches!(h.value.kind, Kind::Leaf("bool"))
                                        {
                                            return Some(load(&format!(
                                                "json: cannot unmarshal {} into Go struct field VLessOutboundConfig.reverse.sniffing.{} of type bool",
                                                kind_name(&h.value.kind),
                                                h.key
                                            )));
                                        }
                                        if !["destoverride", "domainsexcluded", "ipsexcluded"]
                                            .contains(&hkey.as_str())
                                        {
                                            continue;
                                        }
                                        let ok = matches!(h.value.kind, Kind::Leaf("string"))
                                            || matches!(&h.value.kind, Kind::Array(items)
                                                if items.iter().all(|x| is_null(x) || matches!(x.kind, Kind::Leaf("string"))));
                                        if !ok {
                                            return Some(load(&format!(
                                                "infra/conf: unknown format of a string list: {}",
                                                &raw[h.value.start..h.value.end]
                                            )));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                // 官方 `VLessOutboundConfig.Address *Address`：顶层 `address` 也走
                // `SimpAddress` 解码，非字符串报 `invalid address: <原文>`。
                "address" => {
                    if !matches!(f.value.kind, Kind::Leaf("string")) {
                        return Some(load(&format!(
                            "infra/conf: invalid address: {} > json: cannot unmarshal {} into Go value of type string",
                            &raw[f.value.start..f.value.end],
                            kind_name(&f.value.kind)
                        )));
                    }
                }
                "level" | "testpre" => {
                    if let Some(e) = num_lit("uint32") {
                        return Some(e);
                    }
                }
                "port" => {
                    if let Some(e) = num_lit("uint16") {
                        return Some(e);
                    }
                }
                "email" | "id" | "flow" | "seed" | "encryption" => {
                    if let Some(e) = str_err() {
                        return Some(e);
                    }
                }
                "testseed" => match &f.value.kind {
                    Kind::Array(items) => {
                        for (j, it) in items.iter().enumerate() {
                            if is_null(it)
                                || (matches!(it.kind, Kind::Leaf("number"))
                                    && raw[it.start..it.end].parse::<u32>().is_ok())
                            {
                                continue;
                            }
                            let shown = match it.kind {
                                Kind::Leaf("number") => {
                                    format!("number {}", &raw[it.start..it.end])
                                }
                                ref other => kind_name(other).to_string(),
                            };
                            return Some(load(&format!(
                                "json: cannot unmarshal {shown} into VLessOutboundConfig.{key_text}.{j} of type uint32"
                            )));
                        }
                    }
                    other => {
                        return Some(load(&format!(
                            "json: cannot unmarshal {} into Go struct field VLessOutboundConfig.{key_text} of type []uint32",
                            kind_name(other)
                        )))
                    }
                },
                _ => {}
            }
        }
    }
    let found = sf.iter().find(|f| f.key.eq_ignore_ascii_case(key));
    let key_text = found
        .map(|f| f.key.clone())
        .unwrap_or_else(|| key.to_string());
    let Some(node) = found.filter(|f| !is_null(&f.value)).map(|f| &f.value) else {
        // 简化写法（顶层 `address` 非 null）下官方把 receivers 覆盖成单个 target，
        // `vnext` / `servers` 不参与校验。
        let simplified = sf
            .iter()
            .find(|f| f.key.eq_ignore_ascii_case("address"))
            .map(|f| !is_null(&f.value))
            .unwrap_or(false);
        if simplified {
            return None;
        }
        // `vnext` / `servers` 缺失或 null：官方解成空切片，Build 期断言成员数。
        let label = match proto {
            "vmess" => "VMess",
            "vless" => "VLESS",
            "shadowsocks" => "Shadowsocks",
            _ => "Trojan",
        };
        let what = if matches!(proto, "shadowsocks" | "trojan") {
            "servers"
        } else {
            "vnext"
        };
        return Some(handler(&format!(
            "infra/conf: {label} settings: \"{what}\" should have one and only one member. \
Multiple endpoints in \"{what}\" should use multiple {label} outbounds and routing balancer instead"
        )));
    };
    let Kind::Array(items) = &node.kind else {
        return Some(load(&format!(
            "json: cannot unmarshal {} into Go struct field {struct_ty}.{key_text} of type []*{elem_ty}",
            kind_name(&node.kind)
        )));
    };
    // 官方解码阶段先把 `vnext` 逐元素解成 `[]*Vnext`（元素非对象即类型错），
    // 之后 `Build` 才判成员数——所以元素形态检查要排在数量检查之前。
    for (i, item) in items.iter().enumerate() {
        if !is_null(item) && !matches!(item.kind, Kind::Object(_)) {
            return Some(load(&format!(
                "json: cannot unmarshal {} into {struct_ty}.{key_text}.{i} of type {elem_ty}",
                kind_name(&item.kind)
            )));
        }
        // 官方 detour 阶段按 JSON 键序逐字段解 vnext 元素：`address`（`*Address`）、
        // `port`（uint16）、`users`（`[]jsontext.Value`）谁先出错报谁，且都早于
        // handler 的成员数校验。
        if matches!(proto, "vmess" | "vless") {
            if let Kind::Object(ef) = &item.kind {
                for f in ef {
                    if is_null(&f.value) {
                        continue;
                    }
                    match f.key.to_ascii_lowercase().as_str() {
                        "address" => {
                            if !matches!(f.value.kind, Kind::Leaf("string")) {
                                return Some(load(&format!(
                                    "infra/conf: invalid address: {} > json: cannot unmarshal {} into Go value of type string",
                                    &raw[f.value.start..f.value.end],
                                    kind_name(&f.value.kind)
                                )));
                            }
                        }
                        "port" => {
                            if !kind_matches(raw, &f.value, "uint16") {
                                return Some(load(&format!(
                                    "json: cannot unmarshal {} into Go struct field {struct_ty}.{key_text}.{i}.{} of type uint16",
                                    go_kind_text(raw, &f.value, "uint16"),
                                    f.key
                                )));
                            }
                        }
                        "users" if !matches!(f.value.kind, Kind::Array(_)) => {
                            return Some(load(&format!(
                                "json: cannot unmarshal {} into Go struct field {struct_ty}.{key_text}.{i}.{} of type []jsontext.Value",
                                kind_name(&f.value.kind),
                                f.key
                            )));
                        }
                        _ => {}
                    }
                }
            }
        } else if let Kind::Object(ef) = &item.kind {
            // `servers`（shadowsocks / trojan）：`address` 非字符串即报 `invalid address`。
            if let Some(f) = ef
                .iter()
                .find(|f| f.key.eq_ignore_ascii_case("address"))
                .filter(|f| !is_null(&f.value))
            {
                if !matches!(f.value.kind, Kind::Leaf("string")) {
                    return Some(load(&format!(
                        "infra/conf: invalid address: {} > json: cannot unmarshal {} into Go value of type string",
                        &raw[f.value.start..f.value.end],
                        kind_name(&f.value.kind)
                    )));
                }
            }
        }
    }
    // 官方 `VMess/VLessOutboundConfig.Build` 先判 `vnext` 成员数，再逐成员解 users：
    // 成员数不为 1 时，users 里的类型错根本不会露出来。
    if matches!(proto, "vmess" | "vless") && items.len() != 1 {
        let label = if proto == "vmess" { "VMess" } else { "VLESS" };
        return Some(handler(&format!(
            "infra/conf: {label} settings: \"vnext\" should have one and only one member. \
Multiple endpoints in \"vnext\" should use multiple {label} outbounds and routing balancer instead"
        )));
    }
    for (i, item) in items.iter().enumerate() {
        if is_null(item) {
            continue; // 官方 nil 解引用崩溃，不复刻
        }
        let Kind::Object(ef) = &item.kind else {
            return Some(load(&format!(
                "json: cannot unmarshal {} into {struct_ty}.{key_text}.{i} of type {elem_ty}",
                kind_name(&item.kind)
            )));
        };
        for f in ef {
            match f.key.as_str() {
                "address" => {
                    if is_null(&f.value) {
                        continue;
                    }
                    if !matches!(f.value.kind, Kind::Leaf("string")) {
                        return Some(load(&format!(
                            "infra/conf: invalid address: {} > json: cannot unmarshal {} into Go value of type string",
                            &raw[f.value.start..f.value.end],
                            kind_name(&f.value.kind)
                        )));
                    }
                }
                "port" => {
                    if is_null(&f.value) {
                        continue;
                    }
                    let ok = kind_matches(raw, &f.value, "uint16");
                    if !ok {
                        return Some(load(&format!(
                            "json: cannot unmarshal {} into Go struct field {struct_ty}.{key_text}.{i}.{} of type uint16",
                            go_kind_text(raw, &f.value, "uint16"),
                            f.key
                        )));
                    }
                }
                "method" | "password" if proto == "shadowsocks" => {
                    if !is_null(&f.value) && !matches!(f.value.kind, Kind::Leaf("string")) {
                        return Some(load(&format!(
                            "json: cannot unmarshal {} into Go struct field {struct_ty}.{key_text}.{i}.{} of type string",
                            kind_name(&f.value.kind),
                            f.key
                        )));
                    }
                }
                "password" | "email" if proto == "trojan" => {
                    if !is_null(&f.value) && !matches!(f.value.kind, Kind::Leaf("string")) {
                        return Some(load(&format!(
                            "json: cannot unmarshal {} into Go struct field {struct_ty}.{key_text}.{i}.{} of type string",
                            kind_name(&f.value.kind),
                            f.key
                        )));
                    }
                }
                "email" if proto == "shadowsocks" => {
                    if !is_null(&f.value) && !matches!(f.value.kind, Kind::Leaf("string")) {
                        return Some(load(&format!(
                            "json: cannot unmarshal {} into Go struct field {struct_ty}.{key_text}.{i}.{} of type string",
                            kind_name(&f.value.kind),
                            f.key
                        )));
                    }
                }
                "level" if matches!(proto, "shadowsocks" | "trojan") => {
                    if !is_null(&f.value) && !kind_matches(raw, &f.value, "uint8") {
                        return Some(load(&format!(
                            "json: cannot unmarshal {} into Go struct field {struct_ty}.{key_text}.{i}.{} of type uint8",
                            go_kind_text(raw, &f.value, "uint8"),
                            f.key
                        )));
                    }
                }
                "users" if matches!(proto, "vmess" | "vless") => {
                    if is_null(&f.value) {
                        continue;
                    }
                    // `users` 非数组是官方二次 unmarshal 的类型错（解码期），比 Build 期的
                    // address 检查更早；address 前置只用来压过 `users[].id` 这类 Build 期错误。
                    let Kind::Array(users) = &f.value.kind else {
                        return Some(load(&format!(
                            "json: cannot unmarshal {} into Go struct field {struct_ty}.{key_text}.{i}.{} of type []jsontext.Value",
                            kind_name(&f.value.kind),
                            f.key
                        )));
                    };
                    // 两个协议的 Build 顺序不同：vmess 先断言 `len(Users) == 1` 再判
                    // `Address == nil`；vless 先判地址再断言成员数。两者都排在逐个
                    // unmarshal 成员之前，所以成员形状错（`users[0] = false`）会被压过。
                    let simplified = sf
                        .iter()
                        .find(|f| f.key.eq_ignore_ascii_case("address"))
                        .map(|f| !is_null(&f.value))
                        .unwrap_or(false);
                    if proto == "vmess" && !simplified && users.len() != 1 {
                        return Some(handler("infra/conf: VMess vnext: \"users\" should have one and only one member. Multiple members in \"users\" should use multiple VMess outbounds and routing balancer instead"));
                    }
                    let bad = ef
                        .iter()
                        .find(|f| f.key.eq_ignore_ascii_case("address"))
                        .map(|f| is_null(&f.value))
                        .unwrap_or(true);
                    if bad {
                        let msg = if proto == "vmess" {
                            "infra/conf: VMess vnext: \"address\" is not set"
                        } else {
                            "infra/conf: VLESS vnext: \"address\" is not set"
                        };
                        return Some(handler(msg));
                    }
                    if proto == "vless" && !simplified && users.len() != 1 {
                        return Some(handler("infra/conf: VLESS vnext: \"users\" should have one and only one member. Multiple members in \"users\" should use multiple VLESS outbounds and routing balancer instead"));
                    }
                    for u in users {
                        if is_null(u) {
                            return Some(handler("common/uuid: invalid UUID: "));
                        }
                        let Kind::Object(uf) = &u.kind else {
                            return Some(handler(&format!(
                                "{user_prefix}json: cannot unmarshal {} into Go value of type protocol.User",
                                kind_name(&u.kind)
                            )));
                        };
                        for k in uf {
                            let (ftype, fname) = match (proto, k.key.as_str()) {
                                ("vmess", "level") | ("vless", "level") => ("uint32", "level"),
                                ("vmess", "id") => ("string", "id"),
                                ("vmess", "security") => ("string", "security"),
                                ("vmess", "experiments") => ("string", "experiments"),
                                ("vless", "id") => ("string", "id"),
                                ("vless", "flow") => ("string", "flow"),
                                ("vless", "encryption") => ("string", "encryption"),
                                _ => continue,
                            };
                            if is_null(&k.value) {
                                if fname == "id" {
                                    return Some(handler("common/uuid: invalid UUID: "));
                                }
                                continue;
                            }
                            let ok = if ftype == "string" {
                                matches!(k.value.kind, Kind::Leaf("string"))
                            } else {
                                kind_matches(raw, &k.value, ftype)
                            };
                            if ok {
                                continue;
                            }
                            let owner = if proto == "vmess" {
                                "VMessAccount"
                            } else {
                                "Account"
                            };
                            let path = if fname == "level" {
                                "User.level".to_string()
                            } else {
                                format!("{owner}.{fname}")
                            };
                            return Some(handler(&format!(
                                "{user_prefix}json: cannot unmarshal {} into Go struct field {path} of type {ftype}",
                                go_kind_text(raw, &k.value, ftype)
                            )));
                        }
                    }
                }
                _ => {}
            }
        }
    }
    // Build 期：成员个数先查。官方 `Build` 在逐个 unmarshal 成员**之前**就断言
    // `len(members) == 1`，所以「多写一个成员」报的是成员数文案，而不是第一个
    // 缺字段成员的具体错误。
    if items.len() != 1 {
        let msg = match proto {
            "vmess" => "infra/conf: VMess settings: \"vnext\" should have one and only one member. Multiple endpoints in \"vnext\" should use multiple VMess outbounds and routing balancer instead",
            "vless" => "infra/conf: VLESS settings: \"vnext\" should have one and only one member. Multiple endpoints in \"vnext\" should use multiple VLESS outbounds and routing balancer instead",
            "shadowsocks" => "infra/conf: Shadowsocks settings: \"servers\" should have one and only one member. Multiple endpoints in \"servers\" should use multiple Shadowsocks outbounds and routing balancer instead",
            _ => "infra/conf: Trojan settings: \"servers\" should have one and only one member. Multiple endpoints in \"servers\" should use multiple Trojan outbounds and routing balancer instead",
        };
        return Some(handler(msg));
    }
    // Build 期：地址缺失 / ss、trojan 端口非法（vmess、vless 一律先查地址）。
    for item in items.iter() {
        let Kind::Object(ef) = &item.kind else {
            continue;
        };
        // 官方 `VMessOutboundConfig.Build` 的每个 vnext 成员先断言 `len(Users) == 1`，
        // 再判 `Address == nil`；VLESS 相反（先地址后用户）。顶层 `address` 非空时
        // 官方把 receivers 覆盖成单个 target，`users` 固定 1 个，不参与校验。
        // 这段属于 Build 期，必须排在解码期的字段类型检查之后。
        if proto == "vmess" {
            let simplified = sf
                .iter()
                .find(|f| f.key.eq_ignore_ascii_case("address"))
                .map(|f| !is_null(&f.value))
                .unwrap_or(false);
            if !simplified {
                let count = match ef
                    .iter()
                    .find(|f| f.key.eq_ignore_ascii_case("users"))
                    .map(|f| &f.value.kind)
                {
                    None => Some(0usize),
                    Some(Kind::Array(u)) => Some(u.len()),
                    _ => None,
                };
                if let Some(n) = count {
                    if n != 1 {
                        return Some(handler("infra/conf: VMess vnext: \"users\" should have one and only one member. Multiple members in \"users\" should use multiple VMess outbounds and routing balancer instead"));
                    }
                }
            }
        }
        let addr = ef.iter().find(|f| f.key.eq_ignore_ascii_case("address"));
        let addr_missing = addr.map(|f| is_null(&f.value)).unwrap_or(true);
        if addr_missing {
            let msg = match proto {
                "vmess" => "infra/conf: VMess vnext: \"address\" is not set",
                "vless" => "infra/conf: VLESS vnext: \"address\" is not set",
                "shadowsocks" => "infra/conf: Shadowsocks server address is not set.",
                _ => "infra/conf: Trojan server address is not set.",
            };
            return Some(handler(msg));
        }
        // VLESS 的 `users` 成员数在地址之后判：官方 `VLessOutboundConfig.Build` 先断言
        // `Address`，再逐个成员检查 `len(Users) == 1`；这条要早于 users 内的 uuid 解析。
        if proto == "vless" {
            let simplified = sf
                .iter()
                .find(|f| f.key.eq_ignore_ascii_case("address"))
                .map(|f| !is_null(&f.value))
                .unwrap_or(false);
            if !simplified {
                let count = match ef
                    .iter()
                    .find(|f| f.key.eq_ignore_ascii_case("users"))
                    .map(|f| &f.value.kind)
                {
                    None => Some(0usize),
                    Some(Kind::Array(u)) => Some(u.len()),
                    _ => None,
                };
                if let Some(n) = count {
                    if n != 1 {
                        return Some(handler("infra/conf: VLESS vnext: \"users\" should have one and only one member. Multiple members in \"users\" should use multiple VLESS outbounds and routing balancer instead"));
                    }
                }
            }
        }
        if matches!(proto, "shadowsocks" | "trojan") {
            let bad_port = ef
                .iter()
                .find(|f| f.key.eq_ignore_ascii_case("port"))
                .map(|f| {
                    is_null(&f.value) || node_num(raw, &f.value).map(|n| n == 0).unwrap_or(false)
                })
                .unwrap_or(true);
            if bad_port {
                let msg = if proto == "shadowsocks" {
                    "infra/conf: Invalid Shadowsocks port."
                } else {
                    "infra/conf: Invalid Trojan port."
                };
                return Some(handler(msg));
            }
        }
    }
    None
}

/// `dns.servers[].clientIP` 是非法 IP 时的 Build 期错误（无 line/char）。
/// `routing.balancers[]` 的 Build 期错误：tag 为空/缺失（批次 249）。
pub fn balancer_build_error(raw: &str) -> Option<String> {
    let root = parse(raw)?;
    let rt = field(&root, "routing")?;
    let b = field(rt, "balancers")?;
    let Kind::Array(items) = &b.kind else {
        return None;
    };
    for item in items {
        let Kind::Object(fields) = &item.kind else {
            continue;
        };
        let tag = fields
            .iter()
            .find(|f| f.key.eq_ignore_ascii_case("tag"))
            .and_then(|f| node_str(raw, &f.value))
            .unwrap_or_default();
        if tag.is_empty() {
            return Some(
                "infra/conf: failed to build routing configuration > infra/conf: empty balancer tag"
                    .to_string(),
            );
        }
        // 官方 `BalancingRule.Build` 紧接着判 selector 非空（缺失 / null / 空串 / 空数组）。
        let sel = fields
            .iter()
            .find(|f| f.key.eq_ignore_ascii_case("selector"));
        let sel_empty = match sel {
            None => true,
            Some(f) => match &f.value.kind {
                Kind::Leaf("null") => true,
                Kind::Array(a) => a.is_empty(),
                // 官方 `StringList.UnmarshalJSON` 对字符串走 `strings.Split(s, ",")`，
                // 空串也会得到一项，长度不会是 0，所以字符串形式一律放行。
                Kind::Leaf("string") => false,
                _ => false,
            },
        };
        if sel_empty {
            return Some(
                "infra/conf: failed to build routing configuration > infra/conf: empty selector list"
                    .to_string(),
            );
        }
        // 再判 strategy：type 小写化后必须在白名单里，合法时按对应 settings 类型解码。
        let Some(st) = fields
            .iter()
            .find(|f| f.key.eq_ignore_ascii_case("strategy"))
        else {
            continue;
        };
        let Kind::Object(sf) = &st.value.kind else {
            continue;
        };
        let ty = sf
            .iter()
            .find(|f| f.key.eq_ignore_ascii_case("type"))
            .and_then(|f| node_str(raw, &f.value))
            .unwrap_or_default()
            .to_ascii_lowercase();
        let settings = sf
            .iter()
            .find(|f| f.key.eq_ignore_ascii_case("settings"))
            .map(|f| &f.value);
        match ty.as_str() {
            "leastload" => {
                if let Some(v) = settings {
                    // settings 原文切片交给 typed 校验（复用 `validate_least_load_settings`
                    // 的逐字段 Go 文案）。
                    if let Ok(j) = serde_json::from_str::<serde_json::Value>(&raw[v.start..v.end]) {
                        if let Err(e) = crate::app::validate::validate_least_load_settings(Some(&j))
                        {
                            return Some(e);
                        }
                    }
                }
            }
            "" | "random" | "leastping" | "roundrobin" => {
                if let Some(v) = settings {
                    if !matches!(v.kind, Kind::Object(_) | Kind::Leaf("null")) {
                        return Some(crate::app::validate::strategy_parse_err(&format!(
                            "json: cannot unmarshal {} into Go value of type conf.strategyEmptyConfig",
                            kind_name(&v.kind)
                        )));
                    }
                }
            }
            other => {
                return Some(format!(
                    "infra/conf: failed to build routing configuration > \
infra/conf: unknown balancing strategy: {other}"
                ))
            }
        }
    }
    None
}

/// `geodata.ParseDomainRules` 里单条规则的错误文案（`illegal domain rule: <原值>` 之后的 inner）。
fn domain_rule_error(rule: &str) -> Option<String> {
    let rewritten;
    let rest: &str = if let Some(x) = rule.strip_prefix("geosite:") {
        rewritten = format!("geosite.dat:{x}");
        &rewritten
    } else {
        match ["ext:", "ext-domain:", "ext-site:"]
            .iter()
            .find_map(|p| rule.strip_prefix(p))
        {
            Some(x) => x,
            None => {
                // 自定义规则里只有 `dotless:` 会报错（`parseCustomDomainRule`）。
                if let Some(sub) = rule.strip_prefix("dotless:") {
                    if sub.contains('.') {
                        return Some("substr in dotless rule should not contain a dot".to_string());
                    }
                }
                return None;
            }
        }
    };
    let Some((file, code_with_attrs)) = rest.split_once(':') else {
        return Some("syntax error".to_string());
    };
    if file.is_empty() {
        return Some("empty file".to_string());
    }
    // 官方 `parseGeoSiteRule`：`@` 结尾或含 `@@` 都是空属性。
    if code_with_attrs.ends_with('@') || code_with_attrs.contains("@@") {
        return Some("empty attr".to_string());
    }
    let code = match code_with_attrs.split_once('@') {
        Some((c, _)) => c,
        None => code_with_attrs,
    };
    if code.is_empty() {
        return Some("empty code".to_string());
    }
    crate::geosite::check_code(file, code).err()
}

/// `geodata.ParseIPRules` 里单条规则的错误文案（`!` 反向前缀先剥掉）。
fn ip_rule_error(rule: &str) -> Option<String> {
    let mut r = rule;
    while let Some(rest) = r.strip_prefix('!') {
        r = rest;
    }
    // 官方 `ParseIPRules` → `parseGeoIPRule`：`geoip:<code>` 先改写成
    // `ext:geoip.dat:<code>`，再在 Build 期就 `checkFile` 校验 code 是否存在。
    if r.starts_with("geoip:") {
        r = &r["geoip:".len()..];
        let mut rest = r;
        let mut code_rev = false;
        while let Some(next) = rest.strip_prefix('!') {
            rest = next;
            code_rev = !code_rev;
        }
        let _ = code_rev;
        if rest.is_empty() {
            return Some("empty code".to_string());
        }
        return crate::geoip::check_code("geoip.dat", rest).err();
    }
    if let Some(rest) = r.strip_prefix("ext:").or_else(|| r.strip_prefix("ext-ip:")) {
        let Some((file, code)) = rest.split_once(':') else {
            return Some("syntax error".to_string());
        };
        if file.is_empty() {
            return Some("empty file".to_string());
        }
        let mut code = code;
        while let Some(next) = code.strip_prefix('!') {
            code = next;
        }
        if code.is_empty() {
            return Some("empty code".to_string());
        }
        return crate::geoip::check_code(file, code).err();
    }
    let (ip_str, prefix) = match r.split_once('/') {
        Some((a, b)) => (a, Some(b)),
        None => (r, None),
    };
    // 官方 `net.ParseAddress` 会 trim IP 段的空白（`" 1.2.3.0/24"` 合法），
    // 但 CIDR 前缀段不 trim（`"1.2.3.0/ 24"` 报 `invalid CIDR prefix length:  24`）。
    let ip: std::net::IpAddr = match ip_str.trim().parse() {
        Ok(ip) => ip,
        Err(_) => return Some("unsupported address family".to_string()),
    };
    let max = if ip.is_ipv4() { 32u32 } else { 128u32 };
    let p = prefix?;
    if p.is_empty() {
        return None;
    }
    let bits: u32 = match p.parse::<u32>() {
        Ok(b) => b,
        Err(_) => {
            return Some(format!(
            "invalid CIDR prefix length: {p} > strconv.ParseUint: parsing \"{p}\": invalid syntax"
        ))
        }
    };
    if bits > max {
        return Some(format!("CIDR prefix length {bits} exceeds max {max}"));
    }
    None
}

pub fn dns_build_error(raw: &str) -> Option<String> {
    let root = parse(raw)?;
    let dns = field(&root, "dns")?;
    // 批次 351：官方 `DNSConfig.Build` 第一段就是 `dns.script` 的互斥校验（两条文案，第二条带
    // server 下标），比 `clientIP` / `servers[]` 的地址校验更早。
    if let Some(f) = field(dns, "script").filter(|f| !is_null(f)) {
        let script = node_str(raw, f).unwrap_or_default();
        if !script.is_empty() {
            let flag = |k: &str| {
                field(dns, k)
                    .filter(|f| !is_null(f))
                    .map(|f| match &f.kind {
                        Kind::Leaf("bool") => &raw[f.start..f.end] == "true",
                        _ => false,
                    })
                    .unwrap_or(false)
            };
            if flag("disableFallback")
                || flag("disableFallbackIfMatch")
                || flag("enableParallelQuery")
            {
                return Some(
                    "infra/conf: failed to build DNS configuration > infra/conf: DNS script cannot be \
used with disableFallback, disableFallbackIfMatch or enableParallelQuery"
                        .to_string(),
                );
            }
            if let Some(servers) = field(dns, "servers") {
                if let Kind::Array(items) = &servers.kind {
                    for (i, item) in items.iter().enumerate() {
                        let Kind::Object(fields) = &item.kind else {
                            continue;
                        };
                        let has_domains = fields
                            .iter()
                            .find(|f| f.key.eq_ignore_ascii_case("domains"))
                            .map(|f| match &f.value.kind {
                                Kind::Array(a) => !a.is_empty(),
                                Kind::Leaf("string") => !node_str(raw, &f.value)
                                    .map(|v| v.is_empty())
                                    .unwrap_or(true),
                                _ => false,
                            })
                            .unwrap_or(false);
                        let on = |k: &str| {
                            fields
                                .iter()
                                .find(|f| f.key.eq_ignore_ascii_case(k))
                                .map(|f| {
                                    matches!(&f.value.kind, Kind::Leaf("bool"))
                                        && &raw[f.value.start..f.value.end] == "true"
                                })
                                .unwrap_or(false)
                        };
                        if has_domains || on("skipFallback") || on("finalQuery") {
                            return Some(format!(
                                "infra/conf: failed to build DNS configuration > infra/conf: DNS script \
cannot be used with domains, skipFallback or finalQuery in server {i}"
                            ));
                        }
                    }
                }
            }
        }
    }
    // 顶层 `clientIP`/`clientIp` 同样走 IP 校验，但错误链少一层 nameserver（批次 249）；
    // `clientIp` 这个拼写在批次 343 补上（官方 JSON 键名大小写不敏感）。
    if let Some(f) = field(dns, "clientIP").or_else(|| field(dns, "clientIp")) {
        if let Kind::Leaf("string") = f.kind {
            let ip = node_address_text(raw, f);
            if ip.parse::<std::net::IpAddr>().is_err() {
                return Some(format!(
                    "infra/conf: failed to build DNS configuration > infra/conf: not an IP address:{ip}"
                ));
            }
        }
    }
    let servers = field(dns, "servers")?;
    let Kind::Array(items) = &servers.kind else {
        return None;
    };
    for item in items {
        let Kind::Object(fields) = &item.kind else {
            continue;
        };
        // 官方 `NameServerConfig.Build` 第一段就是 `geodata.ParseDomainRules(c.Domains, ...)`，
        // `domains` 是 `StringList`（字符串按 `,` 拆），每条都要过 geosite code 校验。
        if let Some(f) = fields
            .iter()
            .find(|f| f.key.eq_ignore_ascii_case("domains"))
            .filter(|f| !is_null(&f.value))
        {
            let rules: Vec<String> = match &f.value.kind {
                Kind::Array(items) => items.iter().filter_map(|x| node_str(raw, x)).collect(),
                Kind::Leaf("string") => node_str(raw, &f.value)
                    .map(|v| v.split(',').map(str::to_string).collect())
                    .unwrap_or_default(),
                _ => Vec::new(),
            };
            for v in rules {
                if let Some(err) = domain_rule_error(&v) {
                    return Some(format!(
                        "infra/conf: failed to build DNS configuration > \
infra/conf: failed to build nameserver > common/geodata: illegal domain rule: {v} > \
common/geodata: {err}"
                    ));
                }
            }
        }
        // 批次 329：expectedIPs/unexpectedIPs 的元素 null 或空串 → geodata 报错。
        for f in fields
            .iter()
            .filter(|f| matches!(f.key.as_str(), "expectedIPs" | "unexpectedIPs"))
        {
            let empty = match &f.value.kind {
                Kind::Array(items) => items
                    .iter()
                    .any(|x| is_null(x) || node_str(raw, x).map(|v| v.is_empty()).unwrap_or(false)),
                _ => false,
            };
            if empty {
                return Some(
                    "infra/conf: failed to build DNS configuration > \
infra/conf: failed to build nameserver > common/geodata: illegal ip rule:  > \
common/geodata: unsupported address family"
                        .to_string(),
                );
            }
        }
        // 批次 339：`expectedIPs`/`unexpectedIPs`/`expectIPs` 里的每条规则都过
        // `geodata.ParseIPRules`；`*` 先被摘掉（`actPrior`/`actUnprior`），其余必须是
        // IP 或 CIDR（`geoip:`/`ext:` 形式 rxray 不校验）。
        let expected_empty = fields
            .iter()
            .find(|f| f.key.eq_ignore_ascii_case("expectedIPs"))
            .filter(|f| !is_null(&f.value))
            .map(|f| match &f.value.kind {
                Kind::Array(items) => items.is_empty(),
                // 字符串形态按 `,` 拆后至少一个元素（空串会拆出一个空元素），故不算空。
                Kind::Leaf("string") => false,
                _ => true,
            })
            .unwrap_or(true);
        let lists: Vec<&str> = if expected_empty {
            vec!["expectIPs", "unexpectedIPs"]
        } else {
            vec!["expectedIPs", "unexpectedIPs"]
        };
        for key in lists {
            let Some(f) = fields.iter().find(|f| f.key.eq_ignore_ascii_case(key)) else {
                continue;
            };
            let rules: Vec<String> = match &f.value.kind {
                Kind::Array(items) => items
                    .iter()
                    .filter_map(|item| node_str(raw, item))
                    .collect(),
                Kind::Leaf("string") => node_str(raw, &f.value)
                    .map(|v| v.split(',').map(str::to_string).collect())
                    .unwrap_or_default(),
                _ => continue,
            };
            for v in rules {
                if v == "*" {
                    continue;
                }
                if let Some(err) = ip_rule_error(&v) {
                    return Some(format!(
                        "infra/conf: failed to build DNS configuration > \
infra/conf: failed to build nameserver > common/geodata: illegal ip rule: {v} > \
common/geodata: {err}"
                    ));
                }
            }
        }
        let Some(f) = fields.iter().find(|f| {
            f.key.eq_ignore_ascii_case("clientIP") || f.key.eq_ignore_ascii_case("clientIp")
        }) else {
            continue;
        };
        let Kind::Leaf("string") = f.value.kind else {
            continue;
        };
        let ip = node_address_text(raw, &f.value);
        if ip.parse::<std::net::IpAddr>().is_err() {
            return Some(format!(
                "infra/conf: failed to build DNS configuration > \
infra/conf: failed to build nameserver > infra/conf: not an IP address:{ip}"
            ));
        }
    }
    None
}

/// `routing.rules[]` 的 Build 期字段错误（官方 rules 是 `[]jsontext.Value`，元素在
/// `infra/conf/routing.go` 里逐条解析）。顺序按官方：先 tag 字段，再 string list 字段。
/// 这些错误**没有** `at line L char C`。
pub fn rules_build_error(raw: &str) -> Option<String> {
    let root = parse(raw)?;
    let routing = field(&root, "routing")?;
    if !matches!(routing.kind, Kind::Object(_)) {
        return None;
    }
    let rules = field(routing, "rules")?;
    let Kind::Array(items) = &rules.kind else {
        return None;
    };
    let empty_rule: Vec<Field> = Vec::new();
    for item in items {
        // 官方 `rules` 是 `[]jsontext.Value`，逐条 `json.Unmarshal` 进 `RouterRule`：
        // 元素不是对象时落到 `invalid router rule`；`null` 解成空规则，继续走字段校验
        // （两个 tag 都空 → `neither outboundTag nor balancerTag`）。
        let fields: &[Field] = match &item.kind {
            Kind::Object(f) => f,
            Kind::Leaf("null") => &empty_rule,
            _ => {
                return Some(format!(
                    "infra/conf: failed to build routing configuration > \
infra/conf: invalid router rule > json: cannot unmarshal {} into Go value of type \
conf.RouterRule",
                    go_kind_text(raw, item, "conf.RouterRule")
                ));
            }
        };
        // 批次 256：`attrs` 是非对象时，官方在规则 unmarshal 阶段就报（文案无任何前缀、无 at）。
        if let Some(f) = fields
            .iter()
            .find(|f| f.key.eq_ignore_ascii_case("attrs"))
            .filter(|f| !is_null(&f.value))
        {
            if !matches!(f.value.kind, Kind::Object(_)) {
                return Some(format!(
                    "infra/conf: failed to build routing configuration > \
infra/conf: invalid field rule > json: cannot unmarshal {} into Go struct field \
RawFieldRule.attrs of type map[string]string",
                    kind_name(&f.value.kind)
                ));
            } else if let Kind::Object(inner) = &f.value.kind {
                for g in inner {
                    if is_null(&g.value) || matches!(g.value.kind, Kind::Leaf("string")) {
                        continue;
                    }
                    return Some(format!(
                        "infra/conf: failed to build routing configuration > \
infra/conf: invalid field rule > json: cannot unmarshal {} into Go struct field \
RawFieldRule.attrs.{} of type string",
                        kind_name(&g.value.kind),
                        g.key
                    ));
                }
            }
        }
        for f in fields {
            if (f.key.eq_ignore_ascii_case("outboundTag")
                || f.key.eq_ignore_ascii_case("balancerTag")
                || f.key.eq_ignore_ascii_case("ruleTag"))
                && !is_null(&f.value)
                && !matches!(f.value.kind, Kind::Leaf("string"))
            {
                return Some(format!(
                    "infra/conf: failed to build routing configuration > \
infra/conf: invalid router rule > json: cannot unmarshal {} into Go struct field \
RouterRule.{} of type string",
                    kind_name(&f.value.kind),
                    f.key
                ));
            }
        }
        // 批次 364：`webhook` 走独立结构体 `conf.WebhookRuleConfig`（url/deduplication/headers），
        // 官方在 `parseFieldRule` 的第二次 unmarshal 里先报字段类型错，再去判「有没有有效字段」。
        if let Some(f) = fields
            .iter()
            .find(|f| f.key.eq_ignore_ascii_case("webhook"))
            .filter(|f| !is_null(&f.value))
        {
            let wrap = |inner: String| {
                format!(
                    "infra/conf: failed to build routing configuration > \
infra/conf: invalid field rule > {inner}"
                )
            };
            if !matches!(f.value.kind, Kind::Object(_)) {
                return Some(wrap(format!(
                    "json: cannot unmarshal {} into Go struct field RawFieldRule.webhook of type conf.WebhookRuleConfig",
                    kind_name(&f.value.kind)
                )));
            }
            if let Kind::Object(inner) = &f.value.kind {
                for g in inner {
                    if is_null(&g.value) {
                        continue;
                    }
                    if g.key.eq_ignore_ascii_case("url") {
                        if !matches!(g.value.kind, Kind::Leaf("string")) {
                            return Some(wrap(format!(
                                "json: cannot unmarshal {} into Go struct field RawFieldRule.webhook.{} of type string",
                                kind_name(&g.value.kind),
                                g.key
                            )));
                        }
                    } else if g.key.eq_ignore_ascii_case("deduplication") {
                        // `uint32`：负数/小数/字符串都带字面量回显
                        let bad = match &g.value.kind {
                            Kind::Leaf("number") => {
                                raw[g.value.start..g.value.end].parse::<u32>().is_err()
                            }
                            _ => true,
                        };
                        if bad {
                            // Go 的 `UnmarshalTypeError.Value` 对数字是 `number <字面量>`，
                            // 其它类型只写类型名（如 `string`）。
                            let val = match &g.value.kind {
                                Kind::Leaf("number") => {
                                    format!("number {}", &raw[g.value.start..g.value.end])
                                }
                                k => kind_name(k).to_string(),
                            };
                            return Some(wrap(format!(
                                "json: cannot unmarshal {} into Go struct field RawFieldRule.webhook.{} of type uint32",
                                val, g.key
                            )));
                        }
                    } else if g.key.eq_ignore_ascii_case("headers") {
                        if !matches!(g.value.kind, Kind::Object(_)) {
                            return Some(wrap(format!(
                                "json: cannot unmarshal {} into Go struct field RawFieldRule.webhook.headers of type map[string]string",
                                kind_name(&g.value.kind)
                            )));
                        }
                        if let Kind::Object(hm) = &g.value.kind {
                            for h in hm {
                                if is_null(&h.value) || matches!(h.value.kind, Kind::Leaf("string"))
                                {
                                    continue;
                                }
                                return Some(wrap(format!(
                                    "json: cannot unmarshal {} into Go struct field RawFieldRule.webhook.headers.{} of type string",
                                    kind_name(&h.value.kind),
                                    h.key
                                )));
                            }
                        }
                    }
                }
            }
        }
        for port_key in ["port", "sourcePort"] {
            let Some(f) = fields.iter().find(|f| f.key.eq_ignore_ascii_case(port_key)) else {
                continue;
            };
            let msg = match &f.value.kind {
                Kind::Leaf("null") => None,
                Kind::Leaf("string") => {
                    let sv = json_unescape(&raw[f.value.start + 1..f.value.end - 1]);
                    parse_port_string(&sv)
                        .err()
                        .map(|(outer, inner, _)| format!("infra/conf: {outer} > {inner}"))
                }
                _ => port_kind_issue(&f.value, raw).map(|(inner, _)| {
                    format!(
                        "infra/conf: invalid port: {} > {inner}",
                        &raw[f.value.start..f.value.end]
                    )
                }),
            };
            if let Some(m) = msg {
                return Some(format!(
                    "infra/conf: failed to build routing configuration > \
infra/conf: invalid field rule > {m}"
                ));
            }
        }
        for f in fields {
            if matches!(
                f.key.as_str(),
                "domain" | "ip" | "network" | "inboundTag" | "source" | "user" | "protocol"
            ) && !is_null(&f.value)
            {
                let ok = match &f.value.kind {
                    Kind::Leaf("string") => true,
                    // `[]string` 里 null 解成空串（官方 `StringList`，批次 325）
                    Kind::Array(items) => items
                        .iter()
                        .all(|x| is_null(x) || matches!(x.kind, Kind::Leaf("string"))),
                    _ => false,
                };
                if !ok {
                    return Some(format!(
                        "infra/conf: failed to build routing configuration > \
infra/conf: invalid field rule > infra/conf: unknown format of a string list: {}",
                        &raw[f.value.start..f.value.end]
                    ));
                }
            }
        }
        // 官方 `RouterRule.Build`（`infra/conf/router.go` 的 `switch`）在 `json.Unmarshal`
        // 之后第一件事就是定 TargetTag：outboundTag 优先、其次 balancerTag，两个都空直接报。
        // 所以这条判定必须早于 domain / ip 等字段的 Build 期解析（decode 期的类型错仍在它之前）。
        // 同时保持它在 routing 段内，好让出站构建阶段的错误排在后面。
        let tag_of = |k: &str| {
            fields
                .iter()
                .find(|f| f.key.eq_ignore_ascii_case(k))
                .and_then(|f| node_str(raw, &f.value))
                .unwrap_or_default()
        };
        if tag_of("outboundTag").is_empty() && tag_of("balancerTag").is_empty() {
            return Some(
                "infra/conf: failed to build routing configuration > \
infra/conf: invalid field rule > \
infra/conf: neither outboundTag nor balancerTag is specified in routing rule"
                    .to_string(),
            );
        }
        // 批次 329：`ip` / `source` 走 geodata 解析，空规则报 unsupported address family。
        for f in fields
            .iter()
            .filter(|f| matches!(f.key.as_str(), "ip" | "source"))
        {
            let empty = match &f.value.kind {
                Kind::Leaf("string") => node_str(raw, &f.value)
                    .map(|v| v.is_empty())
                    .unwrap_or(false),
                Kind::Array(items) => items
                    .iter()
                    .any(|x| is_null(x) || node_str(raw, x).map(|v| v.is_empty()).unwrap_or(false)),
                _ => false,
            };
            if empty {
                return Some(
                    "infra/conf: failed to build routing configuration > \
infra/conf: invalid field rule > common/geodata: illegal ip rule:  > \
common/geodata: unsupported address family"
                        .to_string(),
                );
            }
        }
        // 批次 345：`domain`/`domains` 的每条规则走 `geodata.ParseDomainRules`，
        // `geosite:`/`ext:` 在 Build 期就要 `checkFile`，`dotless:` 也会校验。
        for f in fields
            .iter()
            .filter(|f| matches!(f.key.as_str(), "domain" | "domains"))
        {
            let items: Vec<&Node> = match &f.value.kind {
                Kind::Leaf("string") => vec![&f.value],
                Kind::Array(items) => items.iter().collect(),
                _ => continue,
            };
            for item in items {
                let Some(v) = node_str(raw, item) else {
                    continue;
                };
                if let Some(inner) = domain_rule_error(&v) {
                    return Some(format!(
                        "infra/conf: failed to build routing configuration > \
infra/conf: invalid field rule > common/geodata: illegal domain rule: {v} > \
common/geodata: {inner}"
                    ));
                }
            }
        }
        // 批次 344：`ip`/`sourceIP` 的每条规则走 `geodata.ParseIPRules`，
        // `geoip:`/`ext:` 在 Build 期就要 `checkFile`。
        for f in fields
            .iter()
            .filter(|f| matches!(f.key.as_str(), "ip" | "source" | "sourceIP" | "localIP"))
        {
            let items: Vec<&Node> = match &f.value.kind {
                Kind::Leaf("string") => vec![&f.value],
                Kind::Array(items) => items.iter().collect(),
                _ => continue,
            };
            for item in items {
                let Some(v) = node_str(raw, item) else {
                    continue;
                };
                if v.is_empty() {
                    continue;
                }
                if let Some(inner) = ip_rule_error(&v) {
                    return Some(format!(
                        "infra/conf: failed to build routing configuration > \
infra/conf: invalid field rule > common/geodata: illegal ip rule: {v} > \
common/geodata: {inner}"
                    ));
                }
            }
        }
    }
    None
}

/// 反序列化期 `strategy` / `strategy.type` 的类型错误（官方
/// `Config.routing.balancers.N.strategy`，`type` 报 `conf.StrategyConfig` / `string`）。
/// 返回 `(偏移, 官方报错正文)`。
pub fn balancer_strategy_decode_error(raw: &str) -> Option<(usize, String)> {
    let root = parse(raw)?;
    let routing = field(&root, "routing")?;
    let balancers = field(routing, "balancers")?;
    let Kind::Array(items) = &balancers.kind else {
        return None;
    };
    for (idx, bal) in items.iter().enumerate() {
        let Some(st) = field(bal, "strategy") else {
            continue;
        };
        match &st.kind {
            Kind::Leaf("null") => {}
            Kind::Object(fields) => {
                if let Some(f) = fields.iter().find(|f| f.key.eq_ignore_ascii_case("type")) {
                    let ty = &f.value;
                    if !matches!(ty.kind, Kind::Leaf("string") | Kind::Leaf("null")) {
                        return Some((
                            err_offset(ty),
                            format!(
                                "json: cannot unmarshal {} into Go struct field \
Config.routing.balancers.{idx}.strategy.type of type string",
                                kind_name(&ty.kind)
                            ),
                        ));
                    }
                }
            }
            other => {
                return Some((
                    err_offset(st),
                    format!(
                        "json: cannot unmarshal {} into Go struct field \
Config.routing.balancers.{idx}.strategy of type conf.StrategyConfig",
                        kind_name(other)
                    ),
                ))
            }
        }
    }
    None
}

/// `policy.levels` 相关类型错误。官方口径：
/// - `policy` / `policy.levels` 非对象 → `Go struct field Config.policy[.levels]`；
/// - 每个 level 的值非对象（null 允许）→ `into Config.policy.levels.N of type conf.Policy`（**没有** `Go struct field`）；
/// - 键不是 uint32 → `cannot unmarshal number KEY into … of type uint32`，位置取键 token 的结尾。
pub fn policy_decode_error(raw: &str) -> Option<(usize, String)> {
    let root = parse(raw)?;
    let policy = field(&root, "policy")?;
    match &policy.kind {
        Kind::Leaf("null") => return None,
        Kind::Object(_) => {}
        other => {
            return Some((
                err_offset(policy),
                format!(
                    "json: cannot unmarshal {} into Go struct field Config.policy of type conf.PolicyConfig",
                    kind_name(other)
                ),
            ))
        }
    }
    // `policy.system`（`conf.SystemPolicy`）：四个 stats* 都是 bool（批次 354）。
    let policy_key = key_of(&root, "policy");
    if let Some(system) = field(policy, "system").filter(|n| !is_null(n)) {
        let system_key = key_of(policy, "system");
        if !matches!(system.kind, Kind::Object(_)) {
            return Some((
                err_offset(system),
                format!(
                    "json: cannot unmarshal {} into Go struct field Config.{policy_key}.{system_key} of type conf.SystemPolicy",
                    kind_name(&system.kind)
                ),
            ));
        }
        if let Kind::Object(entries) = &system.kind {
            for e in entries {
                let hit = [
                    "statsInboundUplink",
                    "statsInboundDownlink",
                    "statsOutboundUplink",
                    "statsOutboundDownlink",
                ]
                .iter()
                .any(|k| e.key.eq_ignore_ascii_case(k));
                if !hit || is_null(&e.value) || matches!(e.value.kind, Kind::Leaf("bool")) {
                    continue;
                }
                return Some((
                    err_offset(&e.value),
                    format!(
                        "json: cannot unmarshal {} into Go struct field Config.{policy_key}.{system_key}.{} of type bool",
                        kind_name(&e.value.kind),
                        e.key
                    ),
                ));
            }
        }
    }
    let levels = field(policy, "levels")?;
    let Kind::Object(entries) = &levels.kind else {
        if matches!(levels.kind, Kind::Leaf("null")) {
            return None;
        }
        return Some((
            err_offset(levels),
            format!(
                "json: cannot unmarshal {} into Go struct field Config.policy.levels of type map[uint32]*conf.Policy",
                kind_name(&levels.kind)
            ),
        ));
    };
    for e in entries {
        if e.key.parse::<u32>().is_err() {
            let digits = e.key.chars().all(|c| c.is_ascii_digit()) && !e.key.is_empty();
            // 官方实测：纯数字但超 uint32 上限、以及带小数点（如 "1.5"）的键，
            // 报错不带 `Go struct field ` 前缀；非数字键（"abc"、"‑1"）则带。
            let prefix = if digits || e.key.contains('.') {
                ""
            } else {
                "Go struct field "
            };
            return Some((
                e.key_end,
                format!(
                    "json: cannot unmarshal number {} into {prefix}Config.policy.levels.{} of type uint32",
                    e.key, e.key
                ),
            ));
        }
        match &e.value.kind {
            Kind::Leaf("null") | Kind::Object(_) => {}
            other => {
                return Some((
                    err_offset(&e.value),
                    format!(
                    "json: cannot unmarshal {} into Config.policy.levels.{} of type conf.Policy",
                    kind_name(other),
                    e.key
                ),
                ))
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routing_rules_reprint_takes_last_duplicate() {
        // 官方 `[]json.RawMessage`：第二段解码先截断再 append，最后一次出现的数组胜出。
        let got =
            routing_rules_reprint(r#"{"routing":{"rules":[{"a":1},{"b":2}],"rules":[{"c":3}]}}"#)
                .expect("应取到 rules");
        assert_eq!(got.len(), 1);
        assert!(got[0].contains("\"c\""), "应为最后一段: {got:?}");
        // `routing` 自身重复键按字段合并：后段没有 `rules` 时保留前段。
        let got = routing_rules_reprint(
            r#"{"routing":{"rules":[{"a":1}]},"routing":{"domainStrategy":"IPIfNonMatch"}}"#,
        )
        .expect("应取到 rules");
        assert_eq!(got.len(), 1);
        assert!(got[0].contains("\"a\""), "应保留前段: {got:?}");
        // 后段 `rules` 不是数组：官方解码期报类型错，这里交回 Value 渲染。
        assert!(routing_rules_reprint(r#"{"routing":{"rules":[],"rules":1}}"#).is_none());
    }

    #[test]
    fn inbound_port_appends_merges_duplicate_keys() {
        let f = |raw: &str| inbound_port_appends(raw);
        // 两个同端口：逐段输出，不折叠。
        assert_eq!(
            f(r#"{"inbounds":[{"port":10800,"port":10801}]}"#),
            vec![(0, "10800,10801".to_string())]
        );
        // 区间 + 单点。
        assert_eq!(
            f(r#"{"inbounds":[{"port":"100-200","port":10800}]}"#),
            vec![(0, "100-200,10800".to_string())]
        );
        // 数字 0 不追加，剩下单段。
        assert_eq!(
            f(r#"{"inbounds":[{"port":0,"port":10801}]}"#),
            vec![(0, "10801".to_string())]
        );
        // 列表串逐段展开后再接下一段。
        assert_eq!(
            f(r#"{"inbounds":[{"port":"10800,10801","port":10802}]}"#),
            vec![(0, "10800,10801,10802".to_string())]
        );
        // 键名大小写不敏感。
        assert_eq!(
            f(r#"{"inbounds":[{"port":1,"Port":2}]}"#),
            vec![(0, "1,2".to_string())]
        );
        // 两个空串都不追加 → 不产出合并结果（交给原有单值语义）。
        assert!(f(r#"{"inbounds":[{"port":"","port":""}]}"#).is_empty());
        // 单值走原逻辑，不进合并。
        assert!(f(r#"{"inbounds":[{"port":10800}]}"#).is_empty());
        // 下标按 inbounds 数组位置给出。
        assert_eq!(
            f(r#"{"inbounds":[{"port":1},{"port":2,"port":3}]}"#),
            vec![(1, "2,3".to_string())]
        );
    }

    #[test]
    fn int_range_decode_error_covers_range_fields() {
        let bad = crate::config::INVALID_INT_RANGE;
        // 合法：数字（i32 内）、数字串、空串、区间串、反序区间串、null。
        for ok in [
            r#"{"xhttpSettings":{"xPaddingBytes":114}}"#,
            r#"{"xhttpSettings":{"xPaddingBytes":"114"}}"#,
            r#"{"xhttpSettings":{"xPaddingBytes":""}}"#,
            r#"{"xhttpSettings":{"xPaddingBytes":"1-2"}}"#,
            r#"{"xhttpSettings":{"xPaddingBytes":"200-100"}}"#,
            r#"{"xhttpSettings":{"xPaddingBytes":null}}"#,
            r#"{"xhttpSettings":{"xPaddingBytes":"-114-514"}}"#,
            r#"{"xhttpSettings":{"xPaddingBytes":2147483647}}"#,
            r#"{"xhttpSettings":{"xPaddingBytes":-2147483648}}"#,
            r#"{"streamSettings":{"network":"xhttp"}}"#,
        ] {
            assert_eq!(int_range_decode_error(ok), None, "{ok}");
        }
        // 非法：非数字串、超 i32、布尔、数组、对象、浮点。
        for (case, raw) in [
            ("非数字串", r#"{"xhttpSettings":{"xPaddingBytes":"abc"}}"#),
            (
                "超 i32 上界",
                r#"{"xhttpSettings":{"xPaddingBytes":2147483648}}"#,
            ),
            (
                "超 i32 下界",
                r#"{"xhttpSettings":{"xPaddingBytes":-2147483649}}"#,
            ),
            ("布尔", r#"{"xhttpSettings":{"xPaddingBytes":true}}"#),
            ("数组", r#"{"xhttpSettings":{"xPaddingBytes":[]}}"#),
            ("对象", r#"{"xhttpSettings":{"xPaddingBytes":{}}}"#),
            ("浮点", r#"{"xhttpSettings":{"xPaddingBytes":1.5}}"#),
            ("xmux 键", r#"{"xmux":{"cMaxReuseTimes":"x"}}"#),
            ("大小写不敏感", r#"{"xpaddingbytes":"x"}"#),
            ("深层嵌套", r#"{"a":[{"b":{"maxConnections":"x"}}]}"#),
        ] {
            assert_eq!(int_range_decode_error(raw), Some(bad.to_string()), "{case}");
        }
    }

    #[test]
    fn offsets_match_official_sample() {
        // 与官方 `-test` 实测的两条样例逐字节一致。
        let a = r#"{"routing":{"balancers":[{"tag":"b1","selector":["proxy"],"strategy":5}]},"outbounds":[{"protocol":"freedom","tag":"proxy"}]}"#;
        let (end, msg) = balancer_strategy_decode_error(a).unwrap();
        assert_eq!(line_char(a, end), Some((1, 70)));
        assert_eq!(
            msg,
            "json: cannot unmarshal number into Go struct field \
Config.routing.balancers.0.strategy of type conf.StrategyConfig"
        );

        let b = r#"{"routing":{"balancers":[{"tag":"b1","selector":["proxy"],"strategy":{"type":5}}]},"outbounds":[{"protocol":"freedom","tag":"proxy"}]}"#;
        let (end, msg) = balancer_strategy_decode_error(b).unwrap();
        assert_eq!(line_char(b, end), Some((1, 78)));
        assert_eq!(
            msg,
            "json: cannot unmarshal number into Go struct field \
Config.routing.balancers.0.strategy.type of type string"
        );
    }

    #[test]
    fn vless_vmess_user_without_id_reports_empty_uuid() {
        // 官方把 users 元素解成零值 Account（`id` 缺席即空串），出站 handler 先做
        // uuid 解析，报 `invalid UUID: `；这条早于用户级 encryption 等检查。
        let h = "infra/conf: failed to build outbound config with tag  > infra/conf: failed to build outbound handler for protocol ";
        for (proto, users) in [("vless", r#"[{"level":0}]"#), ("vmess", r#"[{"level":0}]"#)] {
            let cfg = format!(
                r#"{{"outbounds":[{{"protocol":"{proto}","settings":{{"vnext":[{{"address":"1.2.3.4","port":443,"users":{users}}}]}}}}]}}"#
            );
            assert_eq!(
                outbound_settings_error(&cfg).unwrap(),
                format!("{h}{proto} > common/uuid: invalid UUID: ")
            );
        }
    }

    #[test]
    fn vless_fallbacks_shape_precedes_decryption_in_key_order() {
        // Go 按 JSON 键出现顺序解码，先撞上哪个错报哪个。
        let fb_first = r#"{"inbounds":[{"tag":"t","protocol":"vless","port":443,"settings":{"users":[],"fallbacks":[{},{"dest":80},[]],"decryption":true}}]}"#;
        let m = inbound_build_error(fb_first).unwrap();
        assert!(
            m.ends_with(
                "json: cannot unmarshal array into VLessInboundConfig.fallbacks.2 of type conf.VLessInboundFallback"
            ),
            "{m}"
        );
        let dec_first = r#"{"inbounds":[{"tag":"t","protocol":"vless","port":443,"settings":{"users":[],"decryption":true,"fallbacks":[{},{"dest":80},[]]}}]}"#;
        let m = inbound_build_error(dec_first).unwrap();
        assert!(
            m.ends_with(
                "json: cannot unmarshal bool into Go struct field VLessInboundConfig.decryption of type string"
            ),
            "{m}"
        );
    }

    #[test]
    fn vless_fallback_field_type_precedes_user_decode() {
        // `clients` 元素是 `jsontext.Value`，解码期不报错；`fallbacks[i].path` 的类型错
        // 属 detour 反序列化阶段，早于 Build 期的用户解码。
        let cfg = r#"{"inbounds":[{"tag":"t","protocol":"vless","port":443,"settings":{"clients":[1.5],"fallbacks":[{"xver":0,"path":false}],"decryption":"none"}}]}"#;
        let m = inbound_build_error(cfg).unwrap();
        assert!(
            m.ends_with(
                "json: cannot unmarshal bool into Go struct field VLessInboundConfig.fallbacks.0.path of type string"
            ),
            "{m}"
        );
        // `clients` 里 id 非字符串属 Build 期；fallbacks 类型错仍优先。
        let cfg = r#"{"inbounds":[{"tag":"t","protocol":"vless","port":443,"settings":{"clients":[{"id":1.5}],"fallbacks":[{"dest":80,"alpn":1}],"decryption":"none"}}]}"#;
        let m = inbound_build_error(cfg).unwrap();
        assert!(
            m.ends_with(
                "json: cannot unmarshal number into Go struct field VLessInboundConfig.fallbacks.0.alpn of type string"
            ),
            "{m}"
        );
    }

    #[test]
    fn vless_inbound_missing_decryption_errors_before_outbound() {
        // decryption 键缺席即 handler 层空串，属入站构建期，早于出站解析。
        let cfg = r#"{"inbounds":[{"tag":"t","protocol":"vless","port":443,"settings":{"users":[]}}],"outbounds":[{"protocol":"freedom","settings":{"finalRules":[{"ip":[{"xUnknownKey":1}]}]}}]}"#;
        let m = inbound_build_error(cfg).unwrap();
        assert!(
            m.ends_with(
                "infra/conf: VLESS settings: please add/set \"decryption\":\"none\" to every settings"
            ),
            "{m}"
        );
    }

    #[test]
    fn rules_null_element_reports_neither_tag() {
        // `rules[null]` 官方解成空规则，两个 tag 都空 → neither。
        let m = rules_build_error(r#"{"routing":{"rules":[null]}}"#).unwrap();
        assert!(
            m.ends_with(
                "infra/conf: neither outboundTag nor balancerTag is specified in routing rule"
            ),
            "{m}"
        );
    }

    #[test]
    fn inbound_domain_listen_precedes_missing_port() {
        // 域名 listen 的解析早于「缺端口」判定。
        let m =
            inbound_build_error(r#"{"inbounds":[{"tag":"t","protocol":"socks","listen":"abc"}]}"#)
                .unwrap();
        assert!(
            m.ends_with("infra/conf: unable to listen on domain address: abc"),
            "{m}"
        );
        // 空 listen + 缺端口仍是 AnyIP 文案。
        let m = inbound_build_error(r#"{"inbounds":[{"tag":"t","protocol":"socks"}]}"#).unwrap();
        assert!(
            m.ends_with("infra/conf: Listen on AnyIP but no Port(s) set in InboundDetour."),
            "{m}"
        );
    }

    #[test]
    fn classify_listen_mirrors_parse_address() {
        // `[v6]` 去方括号后按 IP 处理。
        assert!(matches!(classify_listen("[::1]"), ListenKind::Ip));
        assert!(matches!(classify_listen("[1.2.3.4]"), ListenKind::Ip));
        // 首/末字符非字母数字时 TrimSpace：`" "` 归一成空（AnyIP）。
        assert!(matches!(classify_listen(" "), ListenKind::Empty));
        // `env:` 前缀走环境变量分支，取不到就退回 AnyIP，不按域名报错。
        assert!(matches!(classify_listen("env:"), ListenKind::Empty));
        assert!(matches!(classify_listen("env:NOPE"), ListenKind::Empty));
        assert!(matches!(classify_listen("env: NOPE"), ListenKind::Empty));
        assert!(matches!(classify_listen("::"), ListenKind::Ip));
        assert!(matches!(classify_listen(" localhost "), ListenKind::Ip));
        // 域名按 trim/去括号后的串报。
        match classify_listen(" abc ") {
            ListenKind::Domain(d) => assert_eq!(d, "abc"),
            _ => panic!("expected domain"),
        }
        match classify_listen("[abc]") {
            ListenKind::Domain(d) => assert_eq!(d, "abc"),
            _ => panic!("expected domain"),
        }
        // Unix Domain Socket：绝对路径与 `@` 开头，不要求 port；相对路径仍是域名。
        assert!(matches!(
            classify_listen("/tmp/x.sock"),
            ListenKind::UnixSocket
        ));
        assert!(matches!(classify_listen("@abs"), ListenKind::UnixSocket));
        match classify_listen("./rel.sock") {
            ListenKind::Domain(d) => assert_eq!(d, "./rel.sock"),
            _ => panic!("expected domain"),
        }
    }

    #[test]
    fn batch359_socks_http_users_shape() {
        let h = "infra/conf: failed to build outbound config with tag  > infra/conf: failed to build outbound handler for protocol ";
        let a = r#"{"outbounds":[{"protocol":"socks","settings":{"servers":[{"address":"a.com","port":1080,"users":[1]}]}}]}"#;
        assert_eq!(
            outbound_settings_error(a).unwrap(),
            format!("{h}socks > infra/conf: failed to parse Socks user > json: cannot unmarshal number into Go value of type protocol.User")
        );
        let b = r#"{"outbounds":[{"protocol":"socks","settings":{"servers":[{"address":"a.com","port":1080,"users":[{"level":"x"}]}]}}]}"#;
        assert_eq!(
            outbound_settings_error(b).unwrap(),
            format!("{h}socks > infra/conf: failed to parse Socks user > json: cannot unmarshal string into Go struct field User.level of type uint32")
        );
        let c = r#"{"outbounds":[{"protocol":"socks","settings":{"servers":[{"address":"a.com","port":1080,"users":[{"level":4294967296}]}]}}]}"#;
        assert_eq!(
            outbound_settings_error(c).unwrap(),
            format!("{h}socks > infra/conf: failed to parse Socks user > json: cannot unmarshal number 4294967296 into Go struct field User.level of type uint32")
        );
        let d = r#"{"outbounds":[{"protocol":"socks","settings":{"servers":[{"address":"a.com","port":1080,"users":[{"account":{"value":1}}]}]}}]}"#;
        assert_eq!(
            outbound_settings_error(d).unwrap(),
            format!("{h}socks > infra/conf: failed to parse Socks user > json: cannot unmarshal number into Go struct field User.account.value of type []uint8")
        );
        let f = r#"{"outbounds":[{"protocol":"socks","settings":{"servers":[{"address":"a.com","port":1080,"users":[{"account":1}]}]}}]}"#;
        assert_eq!(
            outbound_settings_error(f).unwrap(),
            format!("{h}socks > infra/conf: failed to parse Socks user > json: cannot unmarshal number into Go struct field User.account of type serial.TypedMessage")
        );
        // 第二遍用 `Socks/HTTPAccount`；socks 的 account 文案是小写 `socks`。
        let g = r#"{"outbounds":[{"protocol":"socks","settings":{"servers":[{"address":"a.com","port":1080,"users":[{"user":1}]}]}}]}"#;
        assert_eq!(
            outbound_settings_error(g).unwrap(),
            format!("{h}socks > infra/conf: failed to parse socks account > json: cannot unmarshal number into Go struct field SocksAccount.user of type string")
        );
        let i = r#"{"outbounds":[{"protocol":"http","settings":{"servers":[{"address":"a.com","port":80,"users":[true]}]}}]}"#;
        assert_eq!(
            outbound_settings_error(i).unwrap(),
            format!("{h}http > infra/conf: failed to parse HTTP user > json: cannot unmarshal bool into Go value of type protocol.User")
        );
        // `servers[]` 元素本身不是对象：解构体名，不带 `Go struct field`。
        let j = r#"{"outbounds":[{"protocol":"socks","settings":{"servers":["x"]}}]}"#;
        assert_eq!(
            outbound_settings_error(j).unwrap(),
            "infra/conf: failed to build outbound config with tag  > infra/conf: failed to load outbound detour config for protocol socks > json: cannot unmarshal string into SocksClientConfig.servers.0 of type conf.SocksRemoteConfig"
        );
        // 合法与 `null` 形态放行。
        let ok = r#"{"outbounds":[{"protocol":"socks","settings":{"servers":[{"address":"a.com","port":1080,"users":[null]}]}}]}"#;
        assert!(outbound_settings_error(ok).is_none());
        // 顶层 `address` 存在时 `users` 完全不解析。
        let ok2 = r#"{"outbounds":[{"protocol":"socks","settings":{"address":"a.com","port":1080,"users":[{"level":"x"}]}}]}"#;
        assert!(outbound_settings_error(ok2).is_none());
    }

    #[test]
    fn batch358_socks_http_outbound_shapes() {
        let a = r#"{"outbounds":[{"protocol":"socks","settings":{"SERVERS":1}}]}"#;
        let e = outbound_settings_error(a).expect("socks servers type");
        assert!(
            e.ends_with("failed to load outbound detour config for protocol socks > json: cannot unmarshal number into Go struct field SocksClientConfig.SERVERS of type []*conf.SocksRemoteConfig"),
            "{e}"
        );
        let b = r#"{"outbounds":[{"protocol":"socks","settings":{"address":1,"port":1080}}]}"#;
        let e = outbound_settings_error(b).expect("socks top address type");
        assert!(
            e.ends_with("protocol socks > infra/conf: invalid address: 1 > json: cannot unmarshal number into Go value of type string"),
            "{e}"
        );
        let c = r#"{"outbounds":[{"protocol":"socks","settings":{"servers":[{"address":"a.com","port":"1"}]}}]}"#;
        let e = outbound_settings_error(c).expect("socks server port type");
        assert!(
            e.ends_with("json: cannot unmarshal string into Go struct field SocksClientConfig.servers.0.port of type uint16"),
            "{e}"
        );
        let d = r#"{"outbounds":[{"protocol":"http","settings":{"servers":1}}]}"#;
        let e = outbound_settings_error(d).expect("http servers type");
        assert!(
            e.ends_with("json: cannot unmarshal number into Go struct field HTTPClientConfig.servers of type []*conf.HTTPRemoteConfig"),
            "{e}"
        );
        let f = r#"{"outbounds":[{"protocol":"http","settings":{"servers":[{"address":"a.com","port":80,"users":1}]}}]}"#;
        let e = outbound_settings_error(f).expect("http server users type");
        assert!(
            e.ends_with("json: cannot unmarshal number into Go struct field HTTPClientConfig.servers.0.users of type []jsontext.Value"),
            "{e}"
        );
        // 合法形态放行（`servers` 只有一个成员）。
        let ok = r#"{"outbounds":[{"protocol":"socks","settings":{"servers":[{"address":"a.com","port":1080,"users":[]}]}}]}"#;
        assert!(outbound_settings_error(ok).is_none());
    }

    #[test]
    fn batch357_outbound_settings_shapes() {
        // wireguard：`address` 必须是 `[]string`，`reserved` 是 `[]uint8`，peers 元素逐字段校验。
        let a = r#"{"outbounds":[{"protocol":"wireguard","settings":{"SECRETKEY":"aGVsbG8=","ADDRESS":"10.0.0.1/32"}}]}"#;
        let e = outbound_settings_error(a).expect("wg address type");
        assert!(
            e.ends_with("failed to load outbound detour config for protocol wireguard > json: cannot unmarshal string into Go struct field WireGuardConfig.ADDRESS of type []string"),
            "{e}"
        );
        let p = r#"{"outbounds":[{"protocol":"wireguard","settings":{"secretKey":"aGVsbG8=","peers":[{"endpoint":1}]}}]}"#;
        let e = outbound_settings_error(p).expect("wg peer endpoint type");
        assert!(
            e.ends_with("json: cannot unmarshal number into Go struct field WireGuardConfig.peers.0.endpoint of type string"),
            "{e}"
        );
        let r = r#"{"outbounds":[{"protocol":"wireguard","settings":{"secretKey":"aGVsbG8=","reserved":["x"]}}]}"#;
        let e = outbound_settings_error(r).expect("wg reserved element type");
        assert!(
            e.ends_with(
                "json: cannot unmarshal string into WireGuardConfig.reserved.0 of type uint8"
            ),
            "{e}"
        );
        // Go 的 []uint8 同时接受字节数组和 base64 字符串。
        let reserved_b64 =
            r#"{"outbounds":[{"protocol":"wireguard","settings":{"reserved":"I0q+"}}]}"#;
        assert!(outbound_settings_error(reserved_b64).is_none());
        let reserved_array =
            r#"{"outbounds":[{"protocol":"wireguard","settings":{"reserved":[35,74,190]}}]}"#;
        assert!(outbound_settings_error(reserved_array).is_none());
        let reserved_bool =
            r#"{"outbounds":[{"protocol":"wireguard","settings":{"reserved":true}}]}"#;
        assert!(outbound_settings_error(reserved_bool).is_some());

        // hysteria / masque：`address` 走官方 `SimpAddress` 的 `invalid address:` 前缀。
        let h = r#"{"outbounds":[{"protocol":"hysteria","settings":{"version":2,"address":1}}]}"#;
        let e = outbound_settings_error(h).expect("hysteria address type");
        assert!(
            e.ends_with("failed to load outbound detour config for protocol hysteria > infra/conf: invalid address: 1 > json: cannot unmarshal number into Go value of type string"),
            "{e}"
        );
        let v = r#"{"outbounds":[{"protocol":"hysteria","settings":{"VERSION":"2","address":"a.com","port":443}}]}"#;
        let e = outbound_settings_error(v).expect("hysteria version type");
        assert!(
            e.ends_with("json: cannot unmarshal string into Go struct field HysteriaClientConfig.VERSION of type int32"),
            "{e}"
        );
        let m = r#"{"outbounds":[{"protocol":"masque","settings":{"address":"a.com","port":443,"remoteDNS":1}}]}"#;
        let e = outbound_settings_error(m).expect("masque remoteDNS type");
        assert!(
            e.ends_with("json: cannot unmarshal number into Go struct field MasqueClientConfig.remoteDNS of type []string"),
            "{e}"
        );
        // 合法形态放行。
        let ok = r#"{"outbounds":[{"protocol":"wireguard","settings":{"secretKey":"aGVsbG8=","address":["10.0.0.1/32"],"peers":[{"publicKey":"aGVsbG8=","endpoint":"1.2.3.4:51820","allowedIPs":["0.0.0.0/0"]}]}}]}"#;
        assert!(outbound_settings_error(ok).is_none());
    }

    #[test]
    fn tun_auto_system_dns_to_gateway_needs_gateway() {
        // 官方 `infra/conf/tun.go` 的 Linux 分支：`autoSystemDnsToGateway` 为真但
        // `gateway` 空 → Build 期报错，且这层错误压过出站的错。
        let bad = r#"{"inbounds":[{"tag":"tun-in","protocol":"tun","settings":{"autoSystemDnsToGateway":true,"gateway":[]}}],"outbounds":[{"settings":5}]}"#;
        let e = inbound_build_error(bad).expect("tun gateway");
        assert!(
            e.ends_with(
                "failed to build inbound handler for protocol tun > infra/conf: autoSystemDnsToGateway needs gateway to be set"
            ),
            "{e}"
        );
        // `gateway` 缺失同样算空。
        let absent =
            r#"{"inbounds":[{"protocol":"tun","settings":{"AUTOSYSTEMDNSTOGATEWAY":true}}]}"#;
        assert!(inbound_build_error(absent)
            .expect("gateway absent")
            .contains("needs gateway to be set"));
        // 给了 gateway 就放行；flag 为假也放行。
        let ok = r#"{"inbounds":[{"protocol":"tun","settings":{"autoSystemDnsToGateway":true,"gateway":["10.10.0.1"]}}]}"#;
        assert!(inbound_build_error(ok).is_none());
        let ok2 = r#"{"inbounds":[{"protocol":"tun","settings":{"autoSystemDnsToGateway":false,"gateway":[]}}]}"#;
        assert!(inbound_build_error(ok2).is_none());
    }

    #[test]
    fn batch356_settings_inner_keys() {
        // `settings` 内部（含 vnext/servers/clients/accounts 元素与 fragment/noises/peers）也按官方标签规范化。
        let mut v: serde_json::Value = serde_json::from_str(
            r#"{"inbounds":[{"port":1080,"protocol":"socks","settings":{"AUTH":"password","ACCOUNTS":[{"USER":"a","PASS":"b"}],"PORTMAP":{"80":"1.1.1.1:80"}}}],"outbounds":[{"protocol":"wireguard","settings":{"SECRETKEY":"aGVsbG8=","PEERS":[{"PUBLICKEY":"aGVsbG8=","ENDPOINT":"1.2.3.4:51820","ALLOWEDIPS":["0.0.0.0/0"]}]}}]}"#,
        )
        .unwrap();
        normalize_struct_keys(&mut v);
        let st = &v["inbounds"][0]["settings"];
        assert_eq!(st["auth"], "password");
        assert_eq!(st["accounts"][0]["user"], "a");
        assert_eq!(st["accounts"][0]["pass"], "b");
        // `portMap` 的键是端口号（用户数据），值表也不需要递归。
        assert_eq!(st["portMap"]["80"], "1.1.1.1:80");
        let wg = &v["outbounds"][0]["settings"];
        assert_eq!(wg["secretKey"], "aGVsbG8=");
        assert_eq!(wg["peers"][0]["publicKey"], "aGVsbG8=");
        assert_eq!(wg["peers"][0]["allowedIPs"][0], "0.0.0.0/0");

        // `settings` 二次反序列化的类型错误（官方 `json.Unmarshal` 文案）。键名回显输入写法。
        let vm = r#"{"inbounds":[{"port":1080,"protocol":"vmess","settings":{"CLIENTS":1}}]}"#;
        let e = inbound_build_error(vm).expect("vmess clients type");
        assert!(
            e.ends_with("failed to load inbound detour config for protocol vmess > json: cannot unmarshal number into Go struct field VMessInboundConfig.CLIENTS of type []jsontext.Value"),
            "{e}"
        );
        let dk = r#"{"inbounds":[{"port":1080,"protocol":"dokodemo-door","settings":{"ADDRESS":"1.1.1.1","PORT":80,"PORTMAP":{"80":1}}}]}"#;
        let e = inbound_build_error(dk).expect("portMap value type");
        assert!(
            e.ends_with(
                "json: cannot unmarshal number into DokodemoConfig.PORTMAP.80 of type string"
            ),
            "{e}"
        );
        let nd = r#"{"inbounds":[{"port":1080,"protocol":"dokodemo-door","settings":{"ADDRESS":"1.1.1.1","PORT":80,"NETWORK":1}}]}"#;
        let e = inbound_build_error(nd).expect("network string list");
        assert!(
            e.ends_with("infra/conf: unknown format of a string list: 1"),
            "{e}"
        );
        let tun = r#"{"inbounds":[{"protocol":"tun","settings":{"NAME":1}}]}"#;
        let e = inbound_build_error(tun).expect("tun name type");
        assert!(
            e.ends_with(
                "json: cannot unmarshal number into Go struct field TunConfig.NAME of type string"
            ),
            "{e}"
        );
        let seed = r#"{"inbounds":[{"port":1080,"protocol":"vless","settings":{"DECRYPTION":"none","TESTSEED":["a"]}}]}"#;
        let e = inbound_build_error(seed).expect("testseed element type");
        assert!(
            e.ends_with(
                "json: cannot unmarshal string into VLessInboundConfig.TESTSEED.0 of type uint32"
            ),
            "{e}"
        );
    }

    #[test]
    fn batch355_stream_and_rule_keys() {
        // 传输层子对象与路由规则元素同样按官方标签规范化。
        let mut v: serde_json::Value = serde_json::from_str(
            r#"{"inbounds":[{"port":1080,"PROTOCOL":"vless","STREAMSETTINGS":{"NETWORK":"tcp","SECURITY":"tls","TLSSETTINGS":{"SERVERNAME":"a.com","ALLOWINSECURE":true}},"SETTINGS":{"clients":[],"decryption":"none"}}],"routing":{"RULES":[{"OUTBOUNDTAG":"direct","DOMAIN":["a.com"],"ATTRS":{"Foo":"bar"}}]}}"#,
        )
        .unwrap();
        normalize_struct_keys(&mut v);
        let ss = &v["inbounds"][0]["streamSettings"];
        assert_eq!(ss["network"], "tcp");
        assert_eq!(ss["security"], "tls");
        assert_eq!(ss["tlsSettings"]["serverName"], "a.com");
        assert_eq!(ss["tlsSettings"]["allowInsecure"], true);
        let rule = &v["routing"]["rules"][0];
        assert_eq!(rule["outboundTag"], "direct");
        assert!(rule["domain"].is_array());
        // `attrs` 的键是用户数据，保持原样。
        assert_eq!(rule["attrs"]["Foo"], "bar");

        // 大写写法在 Build 期同样被识别（端口字符串非法）。
        let raw = r#"{"routing":{"rules":[{"OUTBOUNDTAG":"direct","PORT":"x"}]}}"#;
        let e = rules_build_error(raw).expect("uppercase PORT must be validated");
        assert!(e.contains("infra/conf: invalid port: x"), "{e}");

        // `streamSettings.tlsSettings` 的字符串字段类型错误，路径回显输入大小写。
        let raw2 = r#"{"inbounds":[{"port":1080,"protocol":"vless","settings":{},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"SERVERNAME":1}}}]}"#;
        let (pos, msg) =
            stream_settings_error(raw2).expect("uppercase serverName must be validated");
        assert!(
            msg.contains("tlsSettings.serverName of type string"),
            "{msg}"
        );
        assert_eq!(
            recase_path(raw2, &msg),
            "json: cannot unmarshal number into Go struct field Config.inbounds.0.streamSettings.tlsSettings.SERVERNAME of type string",
            "{pos}"
        );
    }

    #[test]
    fn batch354_normalize_and_recase() {
        // 结构体位置的键按官方标签规范化；map 型字段的键保持原样。
        let mut v: serde_json::Value = serde_json::from_str(
            r#"{"outbounds":[{"PROTOCOL":"freedom","SETTINGS":{"Foo":1}}],"ROUTING":{"RULES":1},"env":{"vars":{"Foo":"bar"}}}"#,
        )
        .unwrap();
        normalize_struct_keys(&mut v);
        assert_eq!(v["outbounds"][0]["protocol"], "freedom");
        assert!(v["outbounds"][0]["settings"]["Foo"].is_number());
        assert!(v["routing"]["rules"].is_number());
        assert_eq!(v["env"]["vars"]["Foo"], "bar");

        // 错误路径回显输入键名（官方 `encoding/json` 语义）。
        let raw = r#"{"routing":{"RULES":1}}"#;
        assert_eq!(
            recase_path(raw, "json: cannot unmarshal number into Go struct field Config.routing.rules of type []jsontext.Value"),
            "json: cannot unmarshal number into Go struct field Config.routing.RULES of type []jsontext.Value"
        );
        let raw2 = r#"{"env":{"VARS":{"A":1}}}"#;
        assert!(recase_path(
            raw2,
            "json: cannot unmarshal object into Go struct field Config.env.vars of type string"
        )
        .contains("Config.env.VARS"));
        // 数组下标也能穿过。
        let raw3 = r#"{"outbounds":[{"protocol":"freedom","TARGETSTRATEGY":1}]}"#;
        assert!(recase_path(
            raw3,
            "json: cannot unmarshal number into Go struct field Config.outbounds.0.targetStrategy of type string"
        )
        .contains("Config.outbounds.0.TARGETSTRATEGY"));
    }

    #[test]
    fn batch353_type_table_round_two() {
        // 批次 353：五条解码期类型补齐。位置与文案照官方 `-test` 实测（配置文件与这里逐字节一致）。
        let a = r#"{"log": {"logLevel": 1}, "inbounds": [{"port": 1080, "protocol": "socks", "settings": {}}], "outbounds": [{"protocol": "freedom"}]}"#;
        let (pos, msg) = schema_decode_error(a).unwrap();
        assert_eq!(line_char(a, pos), Some((1, 22)));
        assert_eq!(
            msg,
            "json: cannot unmarshal number into Go struct field Config.log.logLevel of type string"
        );
        // 驼峰/全大写都认，路径里保留输入写的键名。
        let a2 = r#"{"log": {"LOGLEVEL": 1}}"#;
        let (pos2, msg2) = schema_decode_error(a2).unwrap();
        assert_eq!(line_char(a2, pos2), Some((1, 22)));
        assert!(msg2.contains("Config.log.LOGLEVEL of type string"));

        let b = r#"{"routing": {"script": 1}, "inbounds": [{"port": 1080, "protocol": "socks", "settings": {}}], "outbounds": [{"protocol": "freedom"}]}"#;
        let (pos, _, _, msg) = dns_routing_decode_error(b).into_iter().next().unwrap();
        assert_eq!(line_char(b, pos), Some((1, 24)));
        assert_eq!(
            msg,
            "json: cannot unmarshal number into Go struct field Config.routing.script of type string"
        );

        let c = r#"{"inbounds": [{"port": 1080, "protocol": "socks", "settings": {}}], "outbounds": [{"protocol": "freedom", "targetStrategy": 1}]}"#;
        let (pos, msg) = schema_decode_error(c).unwrap();
        assert_eq!(line_char(c, pos), Some((1, 125)));
        assert_eq!(
            msg,
            "json: cannot unmarshal number into Go struct field Config.outbounds.0.targetStrategy of type string"
        );

        let d = r#"{"routing": {"balancers": [1]}, "inbounds": [{"port": 1080, "protocol": "socks", "settings": {}}], "outbounds": [{"protocol": "freedom"}]}"#;
        let (pos, _, _, msg) = dns_routing_decode_error(d).into_iter().next().unwrap();
        assert_eq!(line_char(d, pos), Some((1, 28)));
        assert_eq!(
            msg,
            "json: cannot unmarshal number into Config.routing.balancers.0 of type conf.BalancingRule"
        );

        let e = r#"{"env": {"vars": {"A": 1}}, "inbounds": [{"port": 1080, "protocol": "socks", "settings": {}}], "outbounds": [{"protocol": "freedom"}]}"#;
        let (pos, msg) = schema_decode_error(e).unwrap();
        assert_eq!(line_char(e, pos), Some((1, 18)));
        assert_eq!(
            msg,
            "json: cannot unmarshal object into Go struct field Config.env.vars of type string"
        );
        // 路径里是**输入的实际键名**，不是固定的 `.vars`（官方 map 元素语义）。
        let e2 = r#"{"env": {"RXX": 1}}"#;
        let (pos, msg) = schema_decode_error(e2).unwrap();
        // 位置是出错值的起点（`1` 在第 17 列）。
        assert_eq!(line_char(e2, pos), Some((1, 17)));
        assert_eq!(
            msg,
            "json: cannot unmarshal number into Go struct field Config.env.RXX of type string"
        );
        let f = r#"{"env": 1}"#;
        let (_, msg) = schema_decode_error(f).unwrap();
        assert_eq!(
            msg,
            "json: cannot unmarshal number into Go struct field Config.env of type conf.EnvConfig"
        );
    }

    #[test]
    fn null_and_valid_strategies_pass() {
        let c = r#"{"routing":{"balancers":[{"tag":"b","selector":["p"],"strategy":null}],"rules":[]}}"#;
        assert!(balancer_strategy_decode_error(c).is_none());
        let d = r#"{"routing":{"balancers":[{"tag":"b","selector":["p"],"strategy":{"type":"random"}}]}}"#;
        assert!(balancer_strategy_decode_error(d).is_none());
    }

    #[test]
    fn second_balancer_index_and_array_kind() {
        let e = r#"{"routing":{"balancers":[
  {"tag":"b0","selector":["p"],"strategy":{}},
  {"tag":"b1","selector":["p"],"strategy":[]}
]}}"#;
        let (end, msg) = balancer_strategy_decode_error(e).unwrap();
        assert_eq!(msg, "json: cannot unmarshal array into Go struct field Config.routing.balancers.1.strategy of type conf.StrategyConfig");
        let (_l, _c) = line_char(e, end).unwrap();
        assert!(msg.contains("balancers.1"));
    }

    /// `policy` 解码期类型错误：文案与 `line/char` 都按录制用例的官方真值钉住
    /// （差分 `policy-decode-*`，批次 238）。
    #[test]
    fn policy_decode_errors_match_official() {
        const HEAD: &str =
            r#"{"log":{"loglevel":"warning"},"outbounds":[{"protocol":"freedom","tag":"proxy"}],"#;
        let cases: [(&str, usize, &str); 7] = [
            (
                r#""policy":5}"#,
                91,
                "json: cannot unmarshal number into Go struct field Config.policy of type conf.PolicyConfig",
            ),
            (
                r#""policy":{"levels":7}}"#,
                101,
                "json: cannot unmarshal number into Go struct field Config.policy.levels of type map[uint32]*conf.Policy",
            ),
            (
                r#""policy":{"levels":{"0":5}}}"#,
                106,
                "json: cannot unmarshal number into Config.policy.levels.0 of type conf.Policy",
            ),
            (
                r#""policy":{"levels":{"abc":{}}}}"#,
                106,
                "json: cannot unmarshal number abc into Go struct field Config.policy.levels.abc of type uint32",
            ),
            (
                r#""policy":{"levels":{"-1":{}}}}"#,
                105,
                "json: cannot unmarshal number -1 into Go struct field Config.policy.levels.-1 of type uint32",
            ),
            (
                r#""policy":{"levels":{"1.5":{}}}}"#,
                106,
                "json: cannot unmarshal number 1.5 into Config.policy.levels.1.5 of type uint32",
            ),
            (
                r#""policy":{"levels":{"4294967296":{}}}}"#,
                113,
                "json: cannot unmarshal number 4294967296 into Config.policy.levels.4294967296 of type uint32",
            ),
        ];
        for (tail, char_col, want) in cases {
            let raw = format!("{HEAD}{tail}");
            let (end, msg) = policy_decode_error(&raw).unwrap();
            assert_eq!(line_char(&raw, end), Some((1, char_col)), "tail={tail}");
            assert_eq!(msg, want, "tail={tail}");
        }
    }

    /// `null` 与合法形态都放行：map 值 `null`、`levels` 自身 `null`、`policy` 自身 `null`。
    #[test]
    fn policy_null_forms_pass() {
        for raw in [
            r#"{"policy":{"levels":{"0":null}}}"#,
            r#"{"policy":{"levels":null}}"#,
            r#"{"policy":null}"#,
            r#"{"policy":{"levels":{"0":{"statsUserUplink":true}}}}"#,
            r#"{"policy":{}}"#,
        ] {
            assert!(policy_decode_error(raw).is_none(), "raw={raw}");
        }
    }

    /// 顶层字段的解码期类型错误：文案与 `line/char` 按 `decode-*` 差分用例的官方真值钉住
    /// （批次 239）。数组元素（`Config.inbounds.0`）不带 `Go struct field ` 前缀。
    #[test]
    fn schema_decode_errors_match_official() {
        let cases: [(&str, usize, &str); 13] = [
            (
                r#"{"log":5,"outbounds":[{"protocol":"freedom"}]}"#,
                8,
                "json: cannot unmarshal number into Go struct field Config.log of type conf.LogConfig",
            ),
            (
                r#"{"log":{"loglevel":5},"outbounds":[{"protocol":"freedom"}]}"#,
                20,
                "json: cannot unmarshal number into Go struct field Config.log.loglevel of type string",
            ),
            (
                r#"{"inbounds":{},"outbounds":[{"protocol":"freedom"}]}"#,
                13,
                "json: cannot unmarshal object into Go struct field Config.inbounds of type []conf.InboundDetourConfig",
            ),
            (
                r#"{"inbounds":[5],"outbounds":[{"protocol":"freedom"}]}"#,
                14,
                "json: cannot unmarshal number into Config.inbounds.0 of type conf.InboundDetourConfig",
            ),
            (
                r#"{"inbounds":[{"listen":"127.0.0.1","port":1,"protocol":5}],"outbounds":[{"protocol":"freedom"}]}"#,
                56,
                "json: cannot unmarshal number into Go struct field Config.inbounds.0.protocol of type string",
            ),
            (
                r#"{"inbounds":[{"port":1,"protocol":true}],"outbounds":[{"protocol":"freedom"}]}"#,
                38,
                "json: cannot unmarshal bool into Go struct field Config.inbounds.0.protocol of type string",
            ),
            (
                r#"{"outbounds":"x"}"#,
                16,
                "json: cannot unmarshal string into Go struct field Config.outbounds of type []conf.OutboundDetourConfig",
            ),
            (
                r#"{"outbounds":[5]}"#,
                15,
                "json: cannot unmarshal number into Config.outbounds.0 of type conf.OutboundDetourConfig",
            ),
            (
                r#"{"outbounds":[{"protocol":5}]}"#,
                27,
                "json: cannot unmarshal number into Go struct field Config.outbounds.0.protocol of type string",
            ),
            (
                r#"{"outbounds":[{"protocol":"freedom"}],"routing":5}"#,
                49,
                "json: cannot unmarshal number into Go struct field Config.routing of type conf.RouterConfig",
            ),
            (
                r#"{"outbounds":[{"protocol":"freedom"}],"routing":{"rules":{}}}"#,
                58,
                "json: cannot unmarshal object into Go struct field Config.routing.rules of type []jsontext.Value",
            ),
            (
                r#"{"outbounds":[{"protocol":"freedom"}],"dns":5}"#,
                45,
                "json: cannot unmarshal number into Go struct field Config.dns of type conf.DNSConfig",
            ),
            (
                r#"{"outbounds":[{"protocol":"freedom"}],"dns":{"servers":{}}}"#,
                56,
                "json: cannot unmarshal object into Go struct field Config.dns.servers of type []*conf.NameServerConfig",
            ),
        ];
        for (raw, char_col, want) in cases {
            let (end, msg) = schema_decode_error(raw).unwrap();
            assert_eq!(line_char(raw, end), Some((1, char_col)), "raw={raw}");
            assert_eq!(msg, want, "raw={raw}");
        }
        // 第一个错误优先：多个坏字段时取位置最靠前的那个。
        let multi = r#"{"log":5,"inbounds":5}"#;
        let (_, msg) = schema_decode_error(multi).unwrap();
        assert!(msg.contains("Config.log"), "msg={msg}");
    }

    /// `null` 与合法形态放行：顶层 `log`/`inbounds`/`outbounds`/`routing`/`dns` 及子字段。
    #[test]
    fn schema_null_forms_pass() {
        for raw in [
            r#"{"log":null,"outbounds":null}"#,
            r#"{"inbounds":null,"outbounds":null}"#,
            r#"{"outbounds":[null,{"protocol":"freedom"}]}"#,
            r#"{"routing":{"rules":null},"dns":{"servers":null}}"#,
            r#"{"inbounds":[{"protocol":null}],"outbounds":[{"protocol":null}]}"#,
            r#"{"log":{"loglevel":null}}"#,
            r#"{"routing":null,"dns":null}"#,
        ] {
            assert!(schema_decode_error(raw).is_none(), "raw={raw}");
        }
    }
}

/// 顶层 section（dns/policy/observatory/burstObservatory/geodata/metrics/version/reverse）
/// 的解码期类型错误（批次 319）。返回 `(pos, 是否用文档位置, 文案)`。
pub fn sections_decode_error(raw: &str) -> Vec<(usize, bool, String)> {
    let mut out: Vec<(usize, bool, String)> = Vec::new();
    let Some(root) = parse(raw) else {
        return out;
    };

    // dns：`servers[]` 是自定义 UnmarshalJSON，失败时官方只报
    // `infra/conf: failed to parse name server: <原样片段>`（不带 `at line/char`）。
    if let Some(dns) = field(&root, "dns").filter(|n| matches!(n.kind, Kind::Object(_))) {
        for (k, gotype, expect) in [
            ("script", "string", "string"),
            ("tag", "string", "string"),
            ("queryStrategy", "string", "string"),
            ("disableCache", "bool", "bool"),
            ("serveStale", "bool", "bool"),
            ("serveExpiredTTL", "uint32", "uint32"),
            ("disableFallback", "bool", "bool"),
            ("disableFallbackIfMatch", "bool", "bool"),
            ("enableParallelQuery", "bool", "bool"),
            ("useSystemHosts", "bool", "bool"),
        ] {
            if let Some(f) = field(dns, k).filter(|f| !is_null(f)) {
                if !kind_matches(raw, f, expect) {
                    out.push((
                        err_offset(f),
                        true,
                        type_err_raw(raw, f, &format!("Config.dns.{k}"), gotype).1,
                    ));
                }
            }
        }
        // `clientIp` 是 `*Address`：自定义 UnmarshalJSON 的错不带 struct 路径。
        if let Some(f) = field(dns, "clientIp").filter(|f| !is_null(f)) {
            if !matches!(f.kind, Kind::Leaf("string")) {
                // 官方 `Address.UnmarshalJSON` 包一层 `invalid address: <原文>`，
                // 且自定义 unmarshal 丢失偏移 → 恒为 char 1。
                out.push((
                    0,
                    true,
                    format!(
                        "infra/conf: invalid address: {} > json: cannot unmarshal {} into Go value of type string",
                        &raw[f.start..f.end],
                        kind_name(&f.kind)
                    ),
                ));
            }
        }
        if let Some(h) = field(dns, "hosts").filter(|f| !is_null(f)) {
            if let Kind::Object(entries) = &h.kind {
                for ent in entries {
                    let ok = match &ent.value.kind {
                        // nil HostAddress：官方解成 nil 指针，dump 时整条丢掉，不报错
                        Kind::Leaf("string") | Kind::Leaf("null") => true,
                        Kind::Array(items) => items
                            .iter()
                            .all(|x| is_null(x) || matches!(x.kind, Kind::Leaf("string"))),
                        _ => false,
                    };
                    if !ok {
                        out.push((
                            err_offset(&ent.value),
                            false,
                            "infra/conf: invalid DNS hosts > infra/conf: invalid address"
                                .to_string(),
                        ));
                        break;
                    }
                }
            }
        }
        if let Some(servers) = field(dns, "servers") {
            if let Kind::Array(items) = &servers.kind {
                for it in items.iter().filter(|x| !is_null(x)) {
                    if matches!(it.kind, Kind::Leaf("string")) {
                        continue;
                    }
                    let bad = match &it.kind {
                        Kind::Object(sf) => {
                            const NS: &[(&str, &str, &str)] = &[
                                ("id", "string", "string"),
                                ("address", "Address", "addr"),
                                ("clientIp", "Address", "addr"),
                                ("port", "uint16", "uint16"),
                                ("skipFallback", "bool", "bool"),
                                ("domains", "StringList", "strlistflex"),
                                ("expectedIPs", "StringList", "strlistflex"),
                                ("expectIPs", "StringList", "strlistflex"),
                                ("unexpectedIPs", "StringList", "strlistflex"),
                                ("queryStrategy", "string", "string"),
                                ("tag", "string", "string"),
                                ("timeoutMs", "uint64", "uint64"),
                                ("disableCache", "bool", "bool"),
                                ("serveStale", "bool", "bool"),
                                ("serveExpiredTTL", "uint32", "uint32"),
                                ("finalQuery", "bool", "bool"),
                            ];
                            NS.iter().any(|(k, _, expect)| {
                                sf.iter()
                                    .find(|f| f.key.eq_ignore_ascii_case(k) && !is_null(&f.value))
                                    .is_some_and(|f| !flex_matches(raw, &f.value, expect))
                            })
                        }
                        _ => true,
                    };
                    if bad {
                        out.push((
                            err_offset(it),
                            false,
                            format!(
                                "infra/conf: failed to parse name server: {}",
                                &raw[it.start..it.end]
                            ),
                        ));
                    }
                }
            } else if !is_null(servers) {
                out.push((
                    err_offset(servers),
                    true,
                    type_err_raw(
                        raw,
                        servers,
                        "Config.dns.servers",
                        "[]*conf.NameServerConfig",
                    )
                    .1,
                ));
            }
        }
    }

    // 顶层 section 自身非对象/null：官方 `cannot unmarshal <kind> into Go struct field
    // Config.<key> of type conf.<Type>`（批次 321）。
    for (key, gotype) in [
        // `Config.Transport` 是 `map[string]jsontext.Value`，非对象在解码期就报错
        // （`cannot unmarshal string into Go struct field Config.transport of type
        // map[string]jsontext.Value`）。
        ("transport", "map[string]jsontext.Value"),
        ("api", "conf.APIConfig"),
        ("geodata", "conf.GeodataConfig"),
        ("metrics", "conf.MetricsConfig"),
        ("version", "conf.VersionConfig"),
        ("reverse", "conf.ReverseConfig"),
        ("stats", "conf.StatsConfig"),
        ("log", "conf.LogConfig"),
    ] {
        if let Some(f) = field(&root, key).filter(|f| !is_null(f)) {
            if !matches!(f.kind, Kind::Object(_)) {
                out.push((
                    err_offset(f),
                    true,
                    type_err_raw(raw, f, &format!("Config.{key}"), gotype).1,
                ));
            }
        }
    }

    // fakeDns：`FakeDNSConfig.UnmarshalJSON` 先试 pool（对象）、再试 pools（数组），
    // 两支都失败 → `invalid fakedns config`（无 at）。
    if let Some(f) = field(&root, "fakeDns").filter(|f| !is_null(f)) {
        fn pool_ok(raw: &str, n: &Node) -> bool {
            let Kind::Object(fs) = &n.kind else {
                return false;
            };
            fs.iter().all(|x| match x.key.as_str() {
                "ipPool" => is_null(&x.value) || matches!(x.value.kind, Kind::Leaf("string")),
                "poolSize" => is_null(&x.value) || int_literal(raw, &x.value),
                _ => true,
            })
        }
        let ok = match &f.kind {
            Kind::Object(_) => pool_ok(raw, f),
            Kind::Array(items) => items.iter().all(|x| is_null(x) || pool_ok(raw, x)),
            _ => false,
        };
        if !ok {
            out.push((
                err_offset(f),
                false,
                "infra/conf: invalid fakedns config".to_string(),
            ));
        }
    }

    // policy.levels：`map[uint32]*Policy`，键是数字字符串，路径按字面键展开。
    if let Some(pol) = field(&root, "policy").filter(|n| matches!(n.kind, Kind::Object(_))) {
        if let Some(levels) = field(pol, "levels").filter(|f| !is_null(f)) {
            if let Kind::Object(entries) = &levels.kind {
                for ent in entries {
                    let Kind::Object(pf) = &ent.value.kind else {
                        if !is_null(&ent.value) {
                            out.push((
                                err_offset(&ent.value),
                                true,
                                // 官方这里没有 `Go struct field `（批次 319 复核）
                                format!(
                                    "json: cannot unmarshal {} into Config.policy.levels.{} of type conf.Policy",
                                    kind_name(&ent.value.kind),
                                    ent.key
                                ),
                            ));
                        }
                        continue;
                    };
                    for (k, gotype, expect) in [
                        ("handshake", "uint32", "uint32"),
                        ("connIdle", "uint32", "uint32"),
                        ("uplinkOnly", "uint32", "uint32"),
                        ("downlinkOnly", "uint32", "uint32"),
                        ("statsUserUplink", "bool", "bool"),
                        ("statsUserDownlink", "bool", "bool"),
                        ("statsUserOnline", "bool", "bool"),
                        ("bufferSize", "int32", "int32"),
                    ] {
                        let Some(f) = pf.iter().find(|f| f.key.eq_ignore_ascii_case(k)) else {
                            continue;
                        };
                        if is_null(&f.value) || kind_matches(raw, &f.value, expect) {
                            continue;
                        }
                        out.push((
                            err_offset(&f.value),
                            true,
                            type_err_raw(
                                raw,
                                &f.value,
                                &format!("Config.policy.levels.{}.{k}", ent.key),
                                gotype,
                            )
                            .1,
                        ));
                    }
                }
            }
        }
    }

    // observatory / burstObservatory（interval 类字段由 `observatory_decode_error` 另管）。
    if let Some(obs) = field(&root, "observatory").filter(|n| matches!(n.kind, Kind::Object(_))) {
        if let Some(f) = field(obs, "subjectSelector").filter(|f| !is_null(f)) {
            if !flex_matches(raw, f, "strlist") {
                for (pos, msg) in strlist_err(raw, f, "Config.observatory.subjectSelector") {
                    out.push((pos, true, msg));
                }
            }
        }
        for (k, gotype, expect) in [
            ("probeURL", "string", "string"),
            ("enableConcurrency", "bool", "bool"),
        ] {
            if let Some(f) = field(obs, k).filter(|f| !is_null(f)) {
                if !flex_matches(raw, f, expect) {
                    out.push((
                        err_offset(f),
                        true,
                        simple_type_err(raw, f, &format!("Config.observatory.{k}"), gotype),
                    ));
                }
            }
        }
    }
    if let Some(b) = field(&root, "burstObservatory").filter(|n| matches!(n.kind, Kind::Object(_)))
    {
        if let Some(f) = field(b, "subjectSelector").filter(|f| !is_null(f)) {
            if !flex_matches(raw, f, "strlist") {
                for (pos, msg) in strlist_err(raw, f, "Config.burstObservatory.subjectSelector") {
                    out.push((pos, true, msg));
                }
            }
        }
        if let Some(pc) = field(b, "pingConfig").filter(|f| !is_null(f)) {
            if !matches!(pc.kind, Kind::Object(_)) {
                out.push((
                    err_offset(pc),
                    true,
                    simple_type_err(
                        raw,
                        pc,
                        "Config.burstObservatory.pingConfig",
                        "conf.HealthCheckSettings",
                    ),
                ));
            } else if let Kind::Object(pf) = &pc.kind {
                for (k, gotype, expect) in [
                    ("destination", "string", "string"),
                    ("connectivity", "string", "string"),
                    ("sampling", "int", "int32"),
                ] {
                    let Some(f) = pf.iter().find(|f| f.key.eq_ignore_ascii_case(k)) else {
                        continue;
                    };
                    if is_null(&f.value) || kind_matches(raw, &f.value, expect) {
                        continue;
                    }
                    out.push((
                        err_offset(&f.value),
                        true,
                        simple_type_err(
                            raw,
                            &f.value,
                            &format!("Config.burstObservatory.pingConfig.{k}"),
                            gotype,
                        ),
                    ));
                }
            }
        }
    }

    // geodata / metrics / version 都是平铺标量。
    if let Some(g) = field(&root, "geodata").filter(|n| matches!(n.kind, Kind::Object(_))) {
        for (k, gotype, expect) in [
            ("cron", "string", "string"),
            ("outbound", "string", "string"),
        ] {
            if let Some(f) = field(g, k).filter(|f| !is_null(f)) {
                if !kind_matches(raw, f, expect) {
                    out.push((
                        err_offset(f),
                        true,
                        simple_type_err(raw, f, &format!("Config.geodata.{k}"), gotype),
                    ));
                }
            }
        }
        if let Some(assets) = field(g, "assets").filter(|f| !is_null(f)) {
            match &assets.kind {
                Kind::Array(items) => {
                    for (i, it) in items.iter().enumerate() {
                        if is_null(it) {
                            continue;
                        }
                        let Kind::Object(af) = &it.kind else {
                            out.push((
                                err_offset(it),
                                true,
                                format!(
                                    "json: cannot unmarshal {} into Config.geodata.assets.{i} of type conf.GeodataAssetConfig",
                                    kind_name(&it.kind)
                                ),
                            ));
                            continue;
                        };
                        for k in ["url", "file"] {
                            let Some(f) = af.iter().find(|f| f.key.eq_ignore_ascii_case(k)) else {
                                continue;
                            };
                            if is_null(&f.value) || matches!(f.value.kind, Kind::Leaf("string")) {
                                continue;
                            }
                            out.push((
                                err_offset(&f.value),
                                true,
                                simple_type_err(
                                    raw,
                                    &f.value,
                                    &format!("Config.geodata.assets.{i}.{k}"),
                                    "string",
                                ),
                            ));
                        }
                    }
                }
                _ => out.push((
                    err_offset(assets),
                    true,
                    simple_type_err(
                        raw,
                        assets,
                        "Config.geodata.assets",
                        "[]*conf.GeodataAssetConfig",
                    ),
                )),
            }
        }
    }
    if let Some(m) = field(&root, "metrics").filter(|n| matches!(n.kind, Kind::Object(_))) {
        for k in ["tag", "listen"] {
            if let Some(f) = field(m, k).filter(|f| !is_null(f)) {
                if !matches!(f.kind, Kind::Leaf("string")) {
                    out.push((
                        err_offset(f),
                        true,
                        simple_type_err(raw, f, &format!("Config.metrics.{k}"), "string"),
                    ));
                }
            }
        }
    }
    if let Some(v) = field(&root, "version").filter(|n| matches!(n.kind, Kind::Object(_))) {
        for k in ["min", "max"] {
            if let Some(f) = field(v, k).filter(|f| !is_null(f)) {
                if !matches!(f.kind, Kind::Leaf("string")) {
                    out.push((
                        err_offset(f),
                        true,
                        simple_type_err(raw, f, &format!("Config.version.{k}"), "string"),
                    ));
                }
            }
        }
    }
    if let Some(r) = field(&root, "reverse").filter(|n| matches!(n.kind, Kind::Object(_))) {
        for (key, gotype) in [
            ("bridges", "[]conf.BridgeConfig"),
            ("portals", "[]conf.PortalConfig"),
        ] {
            let Some(list) = field(r, key).filter(|f| !is_null(f)) else {
                continue;
            };
            let Kind::Array(items) = &list.kind else {
                out.push((
                    err_offset(list),
                    true,
                    simple_type_err(raw, list, &format!("Config.reverse.{key}"), gotype),
                ));
                continue;
            };
            for (i, it) in items.iter().enumerate() {
                if is_null(it) {
                    continue;
                }
                let Kind::Object(rf) = &it.kind else {
                    out.push((
                        err_offset(it),
                        true,
                        format!(
                            "json: cannot unmarshal {} into Config.reverse.{key}.{i} of type conf.{}",
                            kind_name(&it.kind),
                            if key == "bridges" {
                                "BridgeConfig"
                            } else {
                                "PortalConfig"
                            }
                        ),
                    ));
                    continue;
                };
                for k in ["tag", "domain"] {
                    let Some(f) = rf.iter().find(|f| f.key.eq_ignore_ascii_case(k)) else {
                        continue;
                    };
                    if is_null(&f.value) || matches!(f.value.kind, Kind::Leaf("string")) {
                        continue;
                    }
                    out.push((
                        err_offset(&f.value),
                        true,
                        simple_type_err(
                            raw,
                            &f.value,
                            &format!("Config.reverse.{key}.{i}.{k}"),
                            "string",
                        ),
                    ));
                }
            }
        }
    }

    out
}

/// 与官方 `UnmarshalTypeError` 同形的文案（不带 `at line/char` 由调用方处理）。
fn simple_type_err(raw: &str, node: &Node, path: &str, go_type: &str) -> String {
    type_err_raw(raw, node, path, go_type).1
}

/// `[]string` 元素/整体的官方文案：元素错不带 `Go struct field`（批次 319）。
fn strlist_err(raw: &str, node: &Node, path: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    match &node.kind {
        Kind::Array(items) => {
            for (i, it) in items.iter().enumerate() {
                if is_null(it) || matches!(it.kind, Kind::Leaf("string")) {
                    continue;
                }
                out.push((
                    err_offset(it),
                    format!(
                        "json: cannot unmarshal {} into {path}.{i} of type string",
                        kind_name(&it.kind)
                    ),
                ));
            }
        }
        _ => out.push(type_err_raw(raw, node, path, "[]string")),
    }
    out
}

/// `flex` 形态的匹配：strlist（[]string 或 "a,b"）、addr（字符串或数字）、strlistflex。
fn flex_matches(raw: &str, n: &Node, expect: &str) -> bool {
    match expect {
        "strlist" => match &n.kind {
            Kind::Array(items) => items
                .iter()
                .all(|x| is_null(x) || matches!(x.kind, Kind::Leaf("string"))),
            _ => false,
        },
        "strlistflex" => match &n.kind {
            Kind::Array(items) => items
                .iter()
                .all(|x| is_null(x) || matches!(x.kind, Kind::Leaf("string"))),
            Kind::Leaf("string") => true,
            _ => false,
        },
        "addr" => matches!(n.kind, Kind::Leaf("string")),
        _ => kind_matches(raw, n, expect),
    }
}

#[cfg(test)]
mod batch318_tests {
    use super::*;

    fn ss(ss: &str) -> String {
        format!(r#"{{"inbounds":[{{"protocol":"vless","port":1,"streamSettings":{ss}}}]}}"#)
    }

    #[test]
    fn float_literal_only_for_integer_targets() {
        // `string` 目标：Go 只报 `number`；`int32` 目标：带字面量（批次 318）。
        let a = ss(r#"{"network":"xhttp","xhttpSettings":{"mode":1.5}}"#);
        let (_, m) = stream_settings_error(&a).unwrap();
        assert!(m.ends_with("xhttpSettings.mode of type string"), "{m}");
        assert!(m.contains("cannot unmarshal number into"), "{m}");

        let b = ss(r#"{"hysteriaSettings":{"version":1.5}}"#);
        let (_, m) = stream_settings_error(&b).unwrap();
        assert!(m.contains("cannot unmarshal number 1.5 into"), "{m}");
        assert!(m.ends_with("hysteriaSettings.version of type int32"), "{m}");
    }

    #[test]
    fn masquerade_and_certificates_paths() {
        let a = ss(r#"{"hysteriaSettings":{"masquerade":{"headers":{"a":1}}}}"#);
        let (_, m) = stream_settings_error(&a).unwrap();
        assert!(
            m.ends_with("hysteriaSettings.masquerade.headers.a of type string"),
            "{m}"
        );
        assert!(m.contains("Go struct field "), "{m}");

        let b = ss(r#"{"security":"tls","tlsSettings":{"certificates":[5]}}"#);
        let (_, m) = stream_settings_error(&b).unwrap();
        assert!(
            m.ends_with("tlsSettings.certificates.0 of type conf.TLSCertConfig"),
            "{m}"
        );
        assert!(!m.contains("Go struct field "), "{m}");

        let c = ss(r#"{"security":"tls","tlsSettings":{"certificates":[{"keyFile":true}]}}"#);
        let (_, m) = stream_settings_error(&c).unwrap();
        assert!(
            m.ends_with("tlsSettings.certificates.0.keyFile of type string"),
            "{m}"
        );
    }

    #[test]
    fn string_list_elements_and_ranges() {
        let a = ss(r#"{"security":"reality","realitySettings":{"shortIds":[1]}}"#);
        let (_, m) = stream_settings_error(&a).unwrap();
        assert!(
            m == "json: cannot unmarshal number into Config.inbounds.0.streamSettings.realitySettings.shortIds.0 of type string",
            "{m}"
        );

        // RangeConfig 只接受整数或 "a-b"：浮点走 `Invalid integer range`。
        let b = ss(r#"{"network":"xhttp","xhttpSettings":{"scMinPostsIntervalMs":1.5}}"#);
        let (_, m) = stream_settings_error(&b).unwrap();
        assert!(m.starts_with("infra/conf: Invalid integer range"), "{m}");

        let c = ss(r#"{"network":"xhttp","xhttpSettings":{"scMinPostsIntervalMs":"100-200"}}"#);
        assert!(stream_settings_error(&c).is_none());
    }
}

#[cfg(test)]
mod rules_tests {
    use super::*;

    fn err(rule: &str) -> String {
        rules_build_error(&format!(r#"{{"routing":{{"rules":[{rule}]}}}}"#)).unwrap_or_default()
    }

    #[test]
    fn batch364_webhook_field_types() {
        // `webhook` 是独立的 `conf.WebhookRuleConfig`，类型错走 `invalid field rule > json: …`。
        let e = rules_build_error(
            r#"{"routing":{"rules":[{"type":"field","outboundTag":"d","webhook":{"URL":5}}]}}"#,
        )
        .unwrap();
        assert!(
            e.ends_with("invalid field rule > json: cannot unmarshal number into Go struct field RawFieldRule.webhook.URL of type string"),
            "{e}"
        );
        // uint32 越界带 `number <字面量>`。
        let e = rules_build_error(
            r#"{"routing":{"rules":[{"type":"field","webhook":{"deduplication":-1}}]}}"#,
        )
        .unwrap();
        assert!(
            e.ends_with("json: cannot unmarshal number -1 into Go struct field RawFieldRule.webhook.deduplication of type uint32"),
            "{e}"
        );
        // headers 元素值非字符串。
        let e = rules_build_error(
            r#"{"routing":{"rules":[{"type":"field","webhook":{"headers":{"k":1}}}]}}"#,
        )
        .unwrap();
        assert!(
            e.ends_with("RawFieldRule.webhook.headers.k of type string"),
            "{e}"
        );
    }

    #[test]
    fn rules_build_errors_match_official() {
        assert!(err(r#"{"outboundTag": 5}"#).ends_with(
            "infra/conf: failed to build routing configuration > infra/conf: invalid router rule > \
json: cannot unmarshal number into Go struct field RouterRule.outboundTag of type string"
        ));
        assert!(err(r#"{"balancerTag": {}}"#).contains("RouterRule.balancerTag of type string"));
        assert!(err(r#"{"domain": 5}"#).ends_with(
            "infra/conf: invalid field rule > infra/conf: unknown format of a string list: 5"
        ));
        assert!(
            err(r#"{"domain": ["x", 5]}"#).ends_with("unknown format of a string list: [\"x\", 5]")
        );
        // tag 字段整体先于 string list
        assert!(err(r#"{"domain": 5, "outboundTag": 5}"#).contains("invalid router rule"));
        // 多个字段违规时按文档顺序取首个
        assert!(err(r#"{"ip": [1], "domain": [5]}"#).ends_with("a string list: [1]"));
        // 非字符串 type 与数字 port 都放行；null tag 交给 Build 期「neither」逻辑
        assert!(err(r#"{"type": 5, "domain": ["x"], "outboundTag": "proxy"}"#).is_empty());
        assert!(err(r#"{"port": 5, "outboundTag": "proxy"}"#).is_empty());
        // null tag 现在由前移过来的 tag 校验当场报（官方 Build 期同文案）
        assert!(err(r#"{"outboundTag": null}"#).contains("neither outboundTag nor balancerTag"));
        assert!(err(r#"{"network": ["tcp", "udp"], "outboundTag": "proxy"}"#).is_empty());
    }
}

#[cfg(test)]
mod port_tests {
    use super::*;

    fn e(cfg: &str) -> String {
        inbound_port_error(cfg)
            .map(|(_, c, m)| match c {
                Some(ch) => format!("[char {ch}] {m}"),
                None => format!("[nochar] {m}"),
            })
            .unwrap_or_default()
    }

    fn inbound(port: &str) -> String {
        format!(r#"{{"inbounds":[{{"port":{port},"protocol":"socks"}}]}}"#)
    }

    #[test]
    fn inbound_port_errors_match_official() {
        assert_eq!(
            e(&inbound(r#""x""#)),
            r#"[char 1] infra/conf: invalid port: x > invalid character 'x' looking for beginning of value"#
        );
        assert_eq!(
            e(&inbound(r#""53.5""#)),
            r#"[char 4] infra/conf: invalid port: 53.5 > json: cannot unmarshal number 53.5 into Go value of type uint32"#
        );
        assert_eq!(
            e(&inbound(r#""01""#)),
            r#"[char 2] infra/conf: invalid port: 01 > invalid character '1' after top-level value"#
        );
        assert_eq!(
            e(&inbound(r#""65536""#)),
            "[nochar] infra/conf: invalid port: 65536 > common/net: invalid port range: 65536"
        );
        assert_eq!(
            e(&inbound(r#""-1""#)),
            "[nochar] infra/conf: invalid port range: -1 > common/net: invalid port range: "
        );
        assert_eq!(
            e(&inbound(r#""1 - 2""#)),
            "[nochar] infra/conf: invalid port range: 1 - 2 > common/net: invalid port range: 1 "
        );
        assert_eq!(
            e(&inbound(r#"[53]"#)),
            r#"[char 1] infra/conf: invalid port: [53] > json: cannot unmarshal array into Go value of type uint32"#
        );
        // 合法形态
        assert!(e(&inbound(r#""53""#)).is_empty());
        assert!(e(&inbound(r#""1000-2000""#)).is_empty());
        assert!(e(&inbound(r#""2000-1000""#)).is_empty());
        assert!(e(&inbound(r#""1,2-3""#)).is_empty());
        assert!(e(&inbound(r#""0""#)).is_empty());
        assert!(e(&inbound(r#"""#)).is_empty());
        assert!(e(&inbound("65536")).is_empty());
    }
}

#[cfg(test)]
mod dns_tests {
    use super::*;

    fn cfg(s: &str) -> String {
        format!(r#"{{"dns":{{"servers":[{s}]}},"outbounds":[{{"protocol":"freedom"}}]}}"#)
    }

    #[test]
    fn dns_server_errors_match_official() {
        // 原文整段保留（含内部空格），无 at
        let (_, m) = dns_server_error(&cfg(r#"{"address":"8.8.8.8",  "port":"53"}"#)).unwrap();
        assert_eq!(
            m,
            r#"infra/conf: failed to parse name server: {"address":"8.8.8.8",  "port":"53"}"#
        );
        assert!(dns_server_error(&cfg(r#"{"address":5}"#)).is_some());
        assert!(dns_server_error(&cfg(r#"{"address":"8.8.8.8","port":65536}"#)).is_some());
        assert!(dns_server_error(&cfg(r#"{"address":"8.8.8.8","domains":[5]}"#)).is_some());
        assert!(dns_server_error(&cfg(r#"{"address":"8.8.8.8","expectIPs":{"a":1}}"#)).is_some());
        assert!(dns_server_error(&cfg(r#"{"address":"8.8.8.8","skipFallback":"yes"}"#)).is_some());
        assert!(dns_server_error(&cfg(r#"{"address":"8.8.8.8","tag":5}"#)).is_some());
        assert!(dns_server_error(&cfg("5")).is_some());
        assert!(dns_server_error(&cfg("true")).is_some());
        // 放行：字符串地址、合法字段、未知字段、null 元素
        assert!(dns_server_error(&cfg(r#""8.8.8.8""#)).is_none());
        assert!(dns_server_error(&cfg(r#"{"address":"8.8.8.8","port":53,"port":0}"#)).is_none());
        assert!(
            dns_server_error(&cfg(r#"{"address":"8.8.8.8","domains":"example.com"}"#)).is_none()
        );
        assert!(dns_server_error(&cfg(r#"{"address":"8.8.8.8","unknownX":1}"#)).is_none());
        assert!(dns_server_error(&cfg("null")).is_none());
        // clientIP 非法 IP 是 Build 期错误
        assert_eq!(
            dns_build_error(&cfg(r#"{"address":"8.8.8.8","clientIP":"not-ip"}"#)).unwrap(),
            "infra/conf: failed to build DNS configuration > infra/conf: failed to build nameserver > infra/conf: not an IP address:not-ip"
        );
        assert!(dns_build_error(&cfg(r#"{"address":"8.8.8.8","clientIP":"1.2.3.4"}"#)).is_none());
    }
}

#[cfg(test)]
mod elem_tests {
    use super::*;

    #[test]
    fn element_field_errors_match_official() {
        let cfg = r#"{"outbounds":[{"protocol":"freedom","tag":5}]}"#;
        let (pos, msg) = schema_decode_error(cfg).unwrap();
        assert_eq!(pos, 43);
        assert_eq!(
            msg,
            "json: cannot unmarshal number into Go struct field Config.outbounds.0.tag of type string"
        );
        assert!(schema_decode_error(
            r#"{"outbounds":[{"protocol":"freedom","streamSettings":5}]}"#
        )
        .unwrap()
        .1
        .contains("Config.outbounds.0.streamSettings of type conf.StreamConfig"));
        assert!(schema_decode_error(
            r#"{"outbounds":[{"protocol":"freedom","mux":{"enabled":5}}]}"#
        )
        .unwrap()
        .1
        .contains("Config.outbounds.0.mux.enabled of type bool"));
        assert!(schema_decode_error(
            r#"{"outbounds":[{"protocol":"freedom","mux":{"concurrency":"x"}}]}"#
        )
        .unwrap()
        .1
        .contains("Config.outbounds.0.mux.concurrency of type int16"));
        // 批次 330：mux 的 int16 越界/浮点、sockopt 的 customSockopt 与 happyEyeballs
        assert!(schema_decode_error(
            r#"{"outbounds":[{"protocol":"freedom","mux":{"xudpConcurrency":"x"}}]}"#
        )
        .unwrap()
        .1
        .contains("Config.outbounds.0.mux.xudpConcurrency of type int16"));
        assert!(schema_decode_error(
            r#"{"outbounds":[{"protocol":"freedom","mux":{"concurrency":70000}}]}"#
        )
        .unwrap()
        .1
        .contains("cannot unmarshal number 70000 into Go struct field Config.outbounds.0.mux.concurrency of type int16"));
        assert!(stream_settings_error(
            r#"{"outbounds":[{"protocol":"freedom","streamSettings":{"sockopt":{"trustedXForwardedFor":[1]}}}]}"#
        )
        .unwrap()
        .1
        .contains("into Config.outbounds.0.streamSettings.sockopt.trustedXForwardedFor.0 of type string"));
        assert!(stream_settings_error(
            r#"{"outbounds":[{"protocol":"freedom","streamSettings":{"sockopt":{"customSockopt":[{"opt":5}]}}}]}"#
        )
        .unwrap()
        .1
        .contains("Config.outbounds.0.streamSettings.sockopt.customSockopt.0.opt of type string"));
        assert!(stream_settings_error(
            r#"{"outbounds":[{"protocol":"freedom","streamSettings":{"sockopt":{"happyEyeballs":{"interleave":5.5}}}}]}"#
        )
        .unwrap()
        .1
        .contains("cannot unmarshal number 5.5 into Go struct field .interleave of type uint32"));
        assert!(schema_decode_error(
            r#"{"inbounds":[{"port":1080,"sniffing":{"enabled":"yes"}}]}"#
        )
        .unwrap()
        .1
        .contains("Config.inbounds.0.sniffing.enabled of type bool"));

        // listen 非字符串走地址解析：固定 char 1、不带 Config.<路径>
        let (_, _, msg) =
            inbound_listen_error(r#"{"inbounds":[{"protocol":"socks","port":1080,"listen":5}]}"#)
                .unwrap();
        assert_eq!(
            msg,
            "infra/conf: invalid address: 5 > json: cannot unmarshal number into Go value of type string"
        );
    }

    #[test]
    fn api_and_inbound_protocol_checks_come_first() {
        // `api` 是官方 Config.Build 的第一个配置段，只要 tag 空就报，压过入站/出站。
        assert_eq!(
            api_build_error(r#"{"api":{}}"#).unwrap(),
            "infra/conf: failed to build API configuration > infra/conf: API tag can't be empty."
        );
        assert!(api_build_error(r#"{"api":null}"#).is_none());
        assert!(api_build_error(r#"{"api":{"tag":"t","services":["HandlerService"]}}"#).is_none());
        assert!(api_build_error(r#"{}"#).is_none());
        // 口令有值但 cipher 非法：官方在口令检查之后报 `unknown cipher method: `（含尾随空格）。
        assert_eq!(
            inbound_build_error(
                r#"{"inbounds":[{"tag":"a","port":1,"protocol":"shadowsocks","settings":{"method":"","password":"p"}}]}"#
            )
            .unwrap(),
            "infra/conf: failed to build inbound config with tag a > infra/conf: failed to build inbound handler for protocol shadowsocks > infra/conf: unknown cipher method: "
        );
    }

    #[test]
    fn inbound_null_element_builds_as_zero_value() {
        // 官方 `[]InboundDetourConfig` 里的 `null` 元素解成零值结构体，照样进 Build，
        // 先报「AnyIP 无端口」，不会被跳过而让出站段抢先。
        assert_eq!(
            inbound_build_error(r#"{"inbounds":[null]}"#).unwrap(),
            "infra/conf: failed to build inbound config with tag  > infra/conf: Listen on AnyIP but no Port(s) set in InboundDetour."
        );
    }

    #[test]
    fn inbound_handler_required_fields_when_settings_missing() {
        // 官方 `InboundDetourConfig.Build`：detour 之后立刻 build handler，`settings`
        // 缺省时是零值结构体，必填口令照样报错——这条要早于出站段。
        assert_eq!(
            inbound_build_error(r#"{"inbounds":[{"tag":"a","port":1,"protocol":"shadowsocks"}]}"#)
                .unwrap(),
            "infra/conf: failed to build inbound config with tag a > infra/conf: failed to build inbound handler for protocol shadowsocks > infra/conf: Shadowsocks password is not specified."
        );
        // `clients` 形态下顶层口令不是必填。
        assert!(inbound_build_error(
            r#"{"inbounds":[{"tag":"a","port":1,"protocol":"shadowsocks","settings":{"clients":[{"password":"p"}]}}]}"#
        )
        .is_none());
        // trojan 顶层口令不是必填：空口令官方照样 `Configuration OK.`。
        assert!(
            inbound_build_error(r#"{"inbounds":[{"tag":"t","port":1,"protocol":"trojan"}]}"#)
                .is_none()
        );
        // SS2022 的空口令官方落 `bad key`（带协议告警），这里不抢跑。
        assert!(inbound_build_error(
            r#"{"inbounds":[{"tag":"a","port":1,"protocol":"shadowsocks","settings":{"method":"2022-blake3-aes-128-gcm"}}]}"#
        )
        .is_none());
    }

    #[test]
    fn build_chain_errors_match_official() {
        // inbounds：端口缺失先于 settings
        assert_eq!(
            inbound_build_error(r#"{"inbounds":[{"protocol":"socks","settings":5}]}"#).unwrap(),
            "infra/conf: failed to build inbound config with tag  > infra/conf: Listen on AnyIP but no Port(s) set in InboundDetour."
        );
        assert_eq!(
            inbound_build_error(
                r#"{"inbounds":[{"protocol":"socks","port":1080,"settings":5}]}"#
            )
            .unwrap(),
            "infra/conf: failed to build inbound config with tag  > infra/conf: failed to load inbound detour config for protocol socks > json: cannot unmarshal number into Go value of type conf.SocksServerConfig"
        );
        // outbounds settings 按协议映射类型名
        assert_eq!(
            outbound_settings_error(r#"{"outbounds":[{"protocol":"freedom","settings":5}]}"#)
                .unwrap(),
            "infra/conf: failed to build outbound config with tag  > infra/conf: failed to load outbound detour config for protocol freedom > json: cannot unmarshal number into Go value of type conf.FreedomConfig"
        );
        assert!(
            outbound_settings_error(r#"{"outbounds":[{"protocol":"freedom","settings":{}}]}"#)
                .is_none()
        );
        // `tun` 的 settings 非对象：detour 阶段报 `conf.TunConfig`。
        let e = inbound_build_error(r#"{"inbounds":[{"protocol":"tun","settings":5}]}"#)
            .expect("tun settings shape");
        assert!(
            e.ends_with(
                "protocol tun > json: cannot unmarshal number into Go value of type conf.TunConfig"
            ),
            "{e}"
        );
    }
}

#[cfg(test)]
mod stream_tests {
    use super::*;
    fn e(ss: &str) -> String {
        stream_settings_error(&format!(
            r#"{{"outbounds":[{{"protocol":"freedom","streamSettings":{ss}}}]}}"#
        ))
        .map(|(_, m)| m)
        .unwrap_or_default()
    }

    #[test]
    fn stream_settings_errors_match_official() {
        assert_eq!(
            e(r#"{"network":5}"#),
            "json: cannot unmarshal number into Go struct field Config.outbounds.0.streamSettings.network of type conf.TransportProtocol"
        );
        assert!(e(r#"{"security":5}"#)
            .ends_with("Config.outbounds.0.streamSettings.security of type string"));
        assert!(e(r#"{"tlsSettings":5}"#)
            .ends_with("Config.outbounds.0.streamSettings.tlsSettings of type conf.TLSConfig"));
        assert!(e(r#"{"sockopt":5}"#)
            .ends_with("Config.outbounds.0.streamSettings.sockopt of type conf.SocketConfig"));
        assert!(e(r#"{"xhttpSettings":5}"#).ends_with(
            "Config.outbounds.0.streamSettings.xhttpSettings of type conf.SplitHTTPConfig"
        ));
        assert!(e(r#"{"finalmask":5}"#)
            .ends_with("Config.outbounds.0.streamSettings.finalmask of type conf.FinalMask"));
        assert!(e(r#"{"tlsSettings":{"serverName":5}}"#)
            .ends_with("Config.outbounds.0.streamSettings.tlsSettings.serverName of type string"));
        assert!(e(r#"{"httpupgradeSettings":5}"#).ends_with(
            "Config.outbounds.0.streamSettings.httpupgradeSettings of type conf.HttpUpgradeConfig"
        ));
        assert!(e(r#"{"sockopt":{"mark":"x"}}"#)
            .ends_with("Config.outbounds.0.streamSettings.sockopt.mark of type int32"));
        // 放行：字符串 network、null、httpSettings 未知字段
        assert!(e(r#"{"network":"tcp"}"#).is_empty());
        assert!(e(r#"{"network":null,"tlsSettings":null}"#).is_empty());
        assert!(e(r#"{"httpSettings":5}"#).is_empty());
    }
}

#[cfg(test)]
mod deep_stream_tests {
    use super::*;

    /// `int32` / `uint32` 目标超界时按 Go 的 `UnmarshalTypeError` 报，并把字面量带出来。
    #[test]
    fn integer_overflow_is_type_error_with_literal() {
        assert!(int_fits("2147483647", "int32"));
        assert!(!int_fits("2147483648", "int32"));
        assert!(int_fits("-2147483648", "int32"));
        assert!(!int_fits("-2147483649", "int32"));
        assert!(!int_fits("5.5", "int32"));
        assert!(int_fits("9007199254740993", "int64"));

        let raw = r#"{"outbounds":[{"protocol":"freedom","streamSettings":{"network":"tcp","sockopt":{"mark":2147483648}}}]}"#;
        let (pos, msg) = stream_settings_error(raw).expect("越界要报错");
        assert_eq!(
            msg,
            "json: cannot unmarshal number 2147483648 into Go struct field Config.outbounds.0.streamSettings.sockopt.mark of type int32"
        );
        // char 位置 = 数字字面量最后一个字节（1 起）。
        let end = raw.find("2147483648").unwrap() + "2147483648".len();
        assert_eq!(pos, end);

        // uint32 同理（`happyEyeballs` 是匿名结构体，路径只有 `.字段`）。
        let raw = r#"{"outbounds":[{"protocol":"freedom","streamSettings":{"network":"tcp","sockopt":{"happyEyeballs":{"interleave":4294967296}}}}]}"#;
        let (_, msg) = stream_settings_error(raw).expect("uint32 越界要报错");
        assert!(
            msg.ends_with("into Go struct field .interleave of type uint32"),
            "{msg}"
        );
        assert!(msg.contains("number 4294967296"), "{msg}");
    }
    fn d(c: &str) -> String {
        let (pos, msg) = stream_settings_error(&format!(
            r#"{{"outbounds":[{{"protocol":"freedom","streamSettings":{c}}}]}}"#
        ))
        .unwrap();
        let _ = pos;
        msg
    }

    #[test]
    fn deep_stream_fields_match_official() {
        assert!(d(r#"{"tlsSettings":{"allowInsecure":"x"}}"#)
            .ends_with("streamSettings.tlsSettings.allowInsecure of type bool"));
        assert!(d(r#"{"tlsSettings":{"fingerprint":5}}"#)
            .ends_with("streamSettings.tlsSettings.fingerprint of type string"));
        assert!(d(r#"{"tlsSettings":{"enableSessionResumption":"x"}}"#)
            .ends_with("streamSettings.tlsSettings.enableSessionResumption of type bool"));
        assert!(d(r#"{"tlsSettings":{"certificates":"x"}}"#)
            .ends_with("streamSettings.tlsSettings.certificates of type []*conf.TLSCertConfig"));
        assert!(d(r#"{"wsSettings":{"path":5}}"#)
            .ends_with("streamSettings.wsSettings.path of type string"));
        assert!(d(r#"{"wsSettings":{"headers":"x"}}"#)
            .ends_with("streamSettings.wsSettings.headers of type map[string]string"));
        assert!(d(r#"{"grpcSettings":{"multiMode":"x"}}"#)
            .ends_with("streamSettings.grpcSettings.multiMode of type bool"));
        assert!(d(r#"{"tcpSettings":{"acceptProxyProtocol":"x"}}"#)
            .ends_with("streamSettings.tcpSettings.acceptProxyProtocol of type bool"));
        assert!(d(r#"{"xhttpSettings":{"mode":5}}"#)
            .ends_with("streamSettings.xhttpSettings.mode of type string"));
        assert!(d(r#"{"kcpSettings":{"mtu":"x"}}"#)
            .ends_with("streamSettings.kcpSettings.mtu of type uint32"));
        assert!(d(r#"{"sockopt":{"domainStrategy":5}}"#)
            .ends_with("streamSettings.sockopt.domainStrategy of type string"));
        // 浮点到 int32 保留字面量
        assert!(
            d(r#"{"sockopt":{"mark":5.5}}"#).ends_with(
                "Go struct field Config.outbounds.0.streamSettings.sockopt.mark of type int32"
            ) && d(r#"{"sockopt":{"mark":5.5}}"#).contains("number 5.5")
        );
        // alpn 走 string list 文案（无 at / 无 Config 路径）
        assert_eq!(
            d(r#"{"tlsSettings":{"alpn":5}}"#),
            "infra/conf: unknown format of a string list: 5"
        );
        // 放行
        assert!(stream_settings_error(r#"{"outbounds":[{"protocol":"freedom","streamSettings":{"kcpSettings":{"header":"x"},"tlsSettings":{"verifyServerCertificate":"x"}}}]}"#).is_none());
    }

    #[test]
    fn stream_build_order_matches_official() {
        let e = |c: &str| {
            inbound_build_error(&format!(
                r#"{{"inbounds":[{{"port":10000,"protocol":"zzz","streamSettings":{c}}}]}}"#
            ))
            .unwrap_or_default()
        };
        assert!(e(r#"{"tcpSettings":{"header":"x"}}"#).ends_with(
            "infra/conf: Failed to build RAW config. > infra/conf: invalid TCP header config > \
json: cannot unmarshal string into Go value of type map[string]jsontext.Value"
        ));
        assert!(e(r#"{"tcpSettings":{"header":null}}"#)
            .ends_with("infra/conf: type not found in JSON context"));
        assert!(e(r#"{"xhttpSettings":{"extra":[]}}"#).ends_with(
            "infra/conf: Failed to build XHTTP config. > infra/conf: Failed to unmarshal \"extra\". > \
json: cannot unmarshal array into Go value of type conf.SplitHTTPConfig"
        ));
        assert!(e(r#"{"sockopt":{"tcpFastOpen":"x"}}"#).ends_with(
            "infra/conf: Failed to build sockopt. > infra/conf: tcpFastOpen: only boolean and integer value is acceptable"
        ));
        // 入站无 detour 中间层；出站有
        let o = outbound_settings_error(r#"{"outbounds":[{"protocol":"freedom","streamSettings":{"tcpSettings":{"header":"x"}}}]}"#).unwrap();
        assert!(o.contains("failed to build stream settings for outbound detour"));
        assert!(!e(r#"{"tcpSettings":{"header":"x"}}"#)
            .contains("failed to build stream settings for outbound detour"));
    }
}

#[cfg(test)]
mod header_tests {
    use super::*;
    fn b(c: &str) -> String {
        outbound_settings_error(&format!(
            r#"{{"outbounds":[{{"protocol":"freedom","streamSettings":{c}}}]}}"#
        ))
        .unwrap_or_default()
    }

    #[test]
    fn tcp_header_and_split_http_match_official() {
        // type 缺失 / null / 非字符串 / 未知
        assert!(b(r#"{"tcpSettings":{"header":{}}}"#).ends_with(
            "infra/conf: invalid TCP header config > infra/conf: type not found in JSON context"
        ));
        assert!(b(r#"{"tcpSettings":{"header":{"type":null}}}"#)
            .ends_with("infra/conf: unknown config id: "));
        assert!(b(r#"{"tcpSettings":{"header":{"type":5}}}"#)
            .ends_with("cannot unmarshal number into Go value of type string"));
        assert!(b(r#"{"tcpSettings":{"header":{"type":"srtp"}}}"#)
            .ends_with("infra/conf: unknown config id: srtp"));
        assert!(b(r#"{"tcpSettings":{"header":{"type":"http"}}}"#).is_empty());
        // http 分支 request
        assert!(
            b(r#"{"tcpSettings":{"header":{"type":"http","request":5}}}"#).ends_with(
                "Go struct field Authenticator.request of type conf.AuthenticatorRequest"
            )
        );
        assert!(
            b(r#"{"tcpSettings":{"header":{"type":"http","request":{"method":5}}}}"#)
                .ends_with("Go struct field Authenticator.request.method of type string")
        );
        assert!(
            b(r#"{"tcpSettings":{"header":{"type":"http","request":{"headers":"x"}}}}"#).ends_with(
                "Go struct field Authenticator.request.headers of type map[string]*conf.StringList"
            )
        );
        assert!(
            b(r#"{"tcpSettings":{"header":{"type":"http","request":{"path":5}}}}"#)
                .ends_with("infra/conf: unknown format of a string list: 5")
        );
        // 批次 331：response 分支与 headers 值（*conf.StringList）
        assert!(
            b(r#"{"tcpSettings":{"header":{"type":"http","response":{"status":5}}}}"#)
                .ends_with("Go struct field Authenticator.response.status of type string")
        );
        assert!(b(
            r#"{"tcpSettings":{"header":{"type":"http","request":{"headers":{"Host":[1]}}}}}"#
        )
        .ends_with("infra/conf: unknown format of a string list: [1]"));
        assert!(
            b(r#"{"tcpSettings":{"header":{"type":"http","response":{"headers":{"X":5}}}}}"#)
                .ends_with("infra/conf: unknown format of a string list: 5")
        );
        // `[]string` 里 null 解成空串
        assert!(
            b(r#"{"tcpSettings":{"header":{"type":"http","request":{"path":[null]}}}}"#).is_empty()
        );
        // splithttp 的 extra 与 xhttp 同链路
        assert!(b(r#"{"splithttpSettings":{"extra":"x"}}"#)
            .ends_with("infra/conf: Failed to unmarshal \"extra\". > json: cannot unmarshal string into Go value of type conf.SplitHTTPConfig"));
        // RangeConfig 文案无 at
        assert_eq!(
            stream_settings_error(r#"{"outbounds":[{"protocol":"freedom","streamSettings":{"splithttpSettings":{"scMaxEachPostBytes":"x"}}}]}"#)
            .unwrap()
            .1,
            "infra/conf: Invalid integer range, expected either string of form \"1-2\" or plain integer."
        );
        assert!(stream_settings_error(r#"{"outbounds":[{"protocol":"freedom","streamSettings":{"splithttpSettings":{"scMaxEachPostBytes":"1-100"}}}]}"#)
        .is_none());
    }

    #[test]
    fn map_values_and_reality_fields() {
        let d = |c: &str| {
            stream_settings_error(&format!(
                r#"{{"outbounds":[{{"protocol":"freedom","streamSettings":{c}}}]}}"#
            ))
            .map(|(_, m)| m)
            .unwrap_or_default()
        };
        assert!(d(r#"{"splithttpSettings":{"headers":{"Host":5}}}"#)
            .ends_with("streamSettings.splithttpSettings.headers.Host of type string"));
        assert!(d(r#"{"xhttpSettings":{"headers":{"Host":5}}}"#)
            .ends_with("streamSettings.xhttpSettings.headers.Host of type string"));
        assert!(d(r#"{"realitySettings":{"maxTimeDiff":"x"}}"#)
            .ends_with("streamSettings.realitySettings.maxTimeDiff of type uint64"));
        assert!(d(r#"{"realitySettings":{"spiderX":5}}"#)
            .ends_with("streamSettings.realitySettings.spiderX of type string"));
        assert!(stream_settings_error(r#"{"outbounds":[{"protocol":"freedom","streamSettings":{"realitySettings":{"dest":5,"maxTimeDiff":5}}}]}"#)
        .is_none());
    }
}

#[cfg(test)]
mod xhttp_finalmask_tests {
    use super::*;
    fn d(c: &str) -> String {
        stream_settings_error(&format!(
            r#"{{"outbounds":[{{"protocol":"freedom","streamSettings":{c}}}]}}"#
        ))
        .map(|(_, m)| m)
        .unwrap_or_default()
    }

    #[test]
    fn xhttp_session_and_xmux_match_official() {
        assert!(d(r#"{"xhttpSettings":{"seqPlacement":5}}"#)
            .ends_with("streamSettings.xhttpSettings.seqPlacement of type string"));
        assert!(d(r#"{"xhttpSettings":{"uplinkDataKey":5}}"#)
            .ends_with("streamSettings.xhttpSettings.uplinkDataKey of type string"));
        assert!(d(r#"{"xhttpSettings":{"xPaddingHeader":5}}"#)
            .ends_with("streamSettings.xhttpSettings.xPaddingHeader of type string"));
        assert!(d(r#"{"xhttpSettings":{"xPaddingObfsMode":5}}"#)
            .ends_with("streamSettings.xhttpSettings.xPaddingObfsMode of type bool"));
        assert!(d(r#"{"xhttpSettings":{"serverMaxHeaderBytes":"x"}}"#)
            .ends_with("streamSettings.xhttpSettings.serverMaxHeaderBytes of type int32"));
        assert!(d(r#"{"xhttpSettings":{"scMaxBufferedPosts":"x"}}"#)
            .ends_with("streamSettings.xhttpSettings.scMaxBufferedPosts of type int64"));
        assert!(d(r#"{"xhttpSettings":{"xmux":5}}"#)
            .ends_with("streamSettings.xhttpSettings.xmux of type conf.XmuxConfig"));
        assert!(d(r#"{"xhttpSettings":{"xmux":{"hKeepAlivePeriod":"x"}}}"#)
            .ends_with("streamSettings.xhttpSettings.xmux.hKeepAlivePeriod of type int64"));
        assert_eq!(
            d(r#"{"xhttpSettings":{"xmux":{"maxConcurrency":"x"}}}"#),
            "infra/conf: Invalid integer range, expected either string of form \"1-2\" or plain integer."
        );
        // 官方放行：sessionPlacement / sessionKey / httpVersion 任意形态
        assert!(stream_settings_error(r#"{"outbounds":[{"protocol":"freedom","streamSettings":{"xhttpSettings":{"sessionPlacement":5,"sessionKey":5,"httpVersion":5}}}]}"#)
        .is_none());
    }

    #[test]
    fn finalmask_mask_arrays_match_official() {
        let path = "Config.outbounds.0.streamSettings.finalmask";
        assert_eq!(
            d(r#"{"finalmask":{"tcp":5}}"#),
            format!(
                "json: cannot unmarshal number into Go struct field {path}.tcp of type []conf.Mask"
            )
        );
        // 元素：路径不带 `Go struct field `
        assert_eq!(
            d(r#"{"finalmask":{"tcp":[5]}}"#),
            format!("json: cannot unmarshal number into {path}.tcp.0 of type conf.Mask")
        );
        assert!(d(r#"{"finalmask":{"udp":5}}"#)
            .ends_with("streamSettings.finalmask.udp of type []conf.Mask"));
        assert!(d(r#"{"finalmask":{"quicParams":5}}"#)
            .ends_with("streamSettings.finalmask.quicParams of type conf.QuicParamsConfig"));
        assert!(stream_settings_error(r#"{"outbounds":[{"protocol":"freedom","streamSettings":{"finalmask":{"quicParams":{},"zzz":5}}}]}"#)
        .is_none());
    }
}

#[cfg(test)]
mod mask_tests {
    use super::*;
    fn d(c: &str) -> String {
        stream_settings_error(&format!(
            r#"{{"outbounds":[{{"protocol":"freedom","streamSettings":{c}}}]}}"#
        ))
        .map(|(_, m)| m)
        .unwrap_or_default()
    }
    fn b(c: &str) -> String {
        outbound_settings_error(&format!(
            r#"{{"outbounds":[{{"protocol":"freedom","streamSettings":{c}}}]}}"#
        ))
        .unwrap_or_default()
    }

    #[test]
    fn xhttp_top_enum_values_match_official() {
        // 合法值集合：path / query / header / cookie（缺省按 path）。
        for p in ["path", "query", "header", "cookie", ""] {
            assert!(
                b(&format!(r#"{{"xhttpSettings":{{"seqPlacement":"{p}"}}}}"#)).is_empty(),
                "seqPlacement={p} 应放行"
            );
        }
        assert!(
            b(r#"{"xhttpSettings":{"seqPlacement":"bogus"}}"#).ends_with(
                "Failed to build XHTTP config. > infra/conf: unsupported seq placement: bogus"
            )
        );
        assert!(
            b(r#"{"xhttpSettings":{"sessionIDPlacement":"bogus"}}"#).ends_with(
                "Failed to build XHTTP config. > infra/conf: unsupported session placement: bogus"
            )
        );
        // 旧字段 `sessionPlacement` 官方不校验，任意取值都放行。
        assert!(
            b(r#"{"xhttpSettings":{"sessionPlacement":"bogus","sessionKey":"bogus"}}"#).is_empty()
        );
        assert!(b(r#"{"xhttpSettings":{"mode":"bogus"}}"#)
            .ends_with("Failed to build XHTTP config. > infra/conf: unsupported mode: bogus"));
        // padding placement 的缺省值是 queryInHeader，必须与 cookie/header/query 一起放行。
        for p in ["queryInHeader", "cookie", "header", "query", ""] {
            assert!(
                b(&format!(
                    r#"{{"xhttpSettings":{{"xPaddingPlacement":"{p}"}}}}"#
                ))
                .is_empty(),
                "xPaddingPlacement={p} 应放行"
            );
        }
        assert!(
            b(r#"{"xhttpSettings":{"xPaddingPlacement":"bogus"}}"#).ends_with(
                "Failed to build XHTTP config. > infra/conf: unsupported padding placement: bogus"
            )
        );
        assert!(
            b(r#"{"xhttpSettings":{"xPaddingMethod":"bogus"}}"#).ends_with(
                "Failed to build XHTTP config. > infra/conf: unsupported padding method: bogus"
            )
        );
        // cookie/header 的 uplink 位置与 GET 方法都只在 packet-up 模式下合法。
        assert!(b(r#"{"xhttpSettings":{"uplinkDataPlacement":"cookie"}}"#)
            .ends_with("infra/conf: UplinkDataPlacement can be cookie only in packet-up mode"));
        assert!(
            b(r#"{"xhttpSettings":{"mode":"packet-up","uplinkDataPlacement":"cookie"}}"#)
                .is_empty()
        );
        assert!(b(r#"{"xhttpSettings":{"uplinkHTTPMethod":"GET"}}"#)
            .ends_with("infra/conf: uplinkHTTPMethod can be GET only in packet-up mode"));
        assert!(b(r#"{"xhttpSettings":{"mode":"packet-up","uplinkHTTPMethod":"get"}}"#).is_empty());
        assert!(b(r#"{"xhttpSettings":{"serverMaxHeaderBytes":-1}}"#)
            .ends_with("infra/conf: invalid negative value of maxHeaderBytes"));
        // 枚举错必须压过协议 handler 错（官方先建 stream settings 再建 handler）。
        let both = outbound_settings_error(
            r#"{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"1.2.3.4","port":443}]},"streamSettings":{"network":"xhttp","xhttpSettings":{"seqPlacement":"bogus"}}}]}"#,
        )
        .unwrap_or_default();
        assert!(both.contains("unsupported seq placement: bogus"), "{both}");
        assert!(!both.contains("VLESS vnext"), "{both}");
    }

    #[test]
    fn unknown_outbound_protocol_settings_shape() {
        let e = |json: &str| outbound_settings_error(json).unwrap_or_default();
        // 未注册的出站协议根本不解析 settings：任意形态都报 unknown config id。
        assert!(
            e(r#"{"outbounds":[{"protocol":"nope","settings":"oops"}]}"#)
                .ends_with("protocol nope > infra/conf: unknown config id: nope")
        );
        assert!(e(r#"{"outbounds":[{"protocol":"null","settings":[1,2]}]}"#)
            .ends_with("protocol null > infra/conf: unknown config id: null"));
        // 已注册协议仍报 `cannot unmarshal ... into Go value of type conf.XConfig`。
        assert!(e(r#"{"outbounds":[{"protocol":"freedom","settings":"oops"}]}"#).ends_with(
            "protocol freedom > json: cannot unmarshal string into Go value of type conf.FreedomConfig"
        ));
        // stream settings 的错仍然更早。
        assert!(e(
            r#"{"outbounds":[{"protocol":"nope","settings":"x","streamSettings":{"xhttpSettings":{"seqPlacement":"bogus"}}}]}"#
        )
        .contains("unsupported seq placement: bogus"));
    }

    #[test]
    fn mask_fields_match_official() {
        assert!(d(r#"{"finalmask":{"tcp":[{"type":5}]}}"#)
            .ends_with("streamSettings.finalmask.tcp.0.type of type string"));
        assert!(d(r#"{"finalmask":{"udp":[{"type":5}]}}"#)
            .ends_with("streamSettings.finalmask.udp.0.type of type string"));
        // type 缺失/null → Build 期 unknown config id（尾空格）
        assert!(b(r#"{"finalmask":{"tcp":[{"type":null}]}}"#).ends_with(
            "infra/conf: failed to build mask with type  > infra/conf: unknown config id: "
        ));
        assert!(b(r#"{"finalmask":{"tcp":[{}]}}"#).ends_with(
            "infra/conf: failed to build mask with type  > infra/conf: unknown config id: "
        ));
        // settings 非对象：按类型表映射到 conf.<X>
        assert!(b(r#"{"finalmask":{"tcp":[{"type":"fragment","settings":"x"}]}}"#)
            .ends_with("failed to build mask with type fragment > json: cannot unmarshal string into Go value of type conf.FragmentMask"));
        assert!(
            b(r#"{"finalmask":{"udp":[{"type":"xdns","settings":"x"}]}}"#)
                .ends_with("of type conf.XDNS")
        );
        assert!(
            b(r#"{"finalmask":{"udp":[{"type":"mkcp-legacy","settings":"x"}]}}"#)
                .ends_with("of type conf.MkcpLegacy")
        );
        assert!(
            b(r#"{"finalmask":{"tcp":[{"type":"filter","settings":"x"}]}}"#)
                .ends_with("of type conf.Filter")
        );
        assert!(
            b(r#"{"finalmask":{"tcp":[{"type":"sni","settings":"x"}]}}"#).ends_with(
                "failed to build mask with type sni > infra/conf: unknown config id: sni"
            )
        );
        // udphop 也在官方 udpmaskLoader 里：settings 非对象报 json 类型错，
        // 不是 `unknown config id`（该文案只给表里真没有的类型，如 tcp 链的 udphop）。
        assert!(
            b(r#"{"finalmask":{"udp":[{"type":"udphop","settings":5}]}}"#)
                .ends_with("of type conf.UDPHop")
        );
        assert!(
            b(r#"{"finalmask":{"udp":[{"type":"udphop","settings":"x"}]}}"#)
                .ends_with("failed to build mask with type udphop > json: cannot unmarshal string into Go value of type conf.UDPHop")
        );
        assert!(
            b(r#"{"finalmask":{"tcp":[{"type":"udphop","settings":5}]}}"#).ends_with(
                "failed to build mask with type udphop > infra/conf: unknown config id: udphop"
            )
        );
        // settings 是对象：不在这里抢跑内部校验
        assert!(b(r#"{"finalmask":{"tcp":[{"type":"filter","settings":{}}]}}"#).is_empty());
        // udphop 缺 settings：官方 `Mask.Build` 当 `{}`，`mode` 空串经 split 落 default，
        // 报 `invalid mode `（带尾随空格）。这条属于该元素自身，必须按数组顺序先报，
        // 不能等后面元素的 type 空抢跑。
        assert!(
            b(r#"{"finalmask":{"udp":[{"type":"udphop"},{"xUnknownKey":1}]}}"#)
                .ends_with("failed to build mask with type udphop > infra/conf: invalid mode ")
        );
    }

    #[test]
    fn quic_params_fields_match_official() {
        assert!(d(r#"{"finalmask":{"quicParams":{"congestion":5}}}"#)
            .ends_with("streamSettings.finalmask.quicParams.congestion of type string"));
        assert!(d(r#"{"finalmask":{"quicParams":{"bbrProfile":5}}}"#)
            .ends_with("streamSettings.finalmask.quicParams.bbrProfile of type string"));
        assert!(d(r#"{"finalmask":{"quicParams":{"maxIdleTimeout":"x"}}}"#)
            .ends_with("streamSettings.finalmask.quicParams.maxIdleTimeout of type int64"));
        assert!(d(r#"{"finalmask":{"quicParams":{"debug":"x"}}}"#)
            .ends_with("streamSettings.finalmask.quicParams.debug of type bool"));
        assert!(stream_settings_error(r#"{"outbounds":[{"protocol":"freedom","streamSettings":{"finalmask":{"quicParams":{"handshakeTimeout":"x","zzz":5}}}}]}"#)
        .is_none());
    }
}

#[cfg(test)]
mod dns_routing_tests {
    use super::*;
    fn d(c: &str) -> Vec<String> {
        dns_routing_decode_error(c)
            .into_iter()
            .map(|(_, _, _, m)| m)
            .collect()
    }

    #[test]
    fn dns_top_fields_match_official() {
        assert!(
            d(r#"{"dns":{"tag":5}}"#)[0].ends_with("Go struct field Config.dns.tag of type string")
        );
        assert!(d(r#"{"dns":{"disableCache":"x"}}"#)[0]
            .ends_with("Go struct field Config.dns.disableCache of type bool"));
        assert!(d(r#"{"dns":{"disableFallback":"x"}}"#)[0]
            .ends_with("Go struct field Config.dns.disableFallback of type bool"));
        assert_eq!(
            d(r#"{"dns":{"clientIP":5}}"#)[0],
            "infra/conf: invalid address: 5 > json: cannot unmarshal number into Go value of type string"
        );
        assert_eq!(
            d(r#"{"dns":{"hosts":"x"}}"#)[0],
            "infra/conf: invalid DNS hosts > json: cannot unmarshal string into Go value of type map[string]*conf.HostAddress"
        );
        assert_eq!(
            d(r#"{"dns":{"hosts":{"a.com":5}}}"#)[0],
            "infra/conf: invalid DNS hosts > infra/conf: invalid address"
        );
        assert!(d(r#"{"dns":{"hosts":{"a.com":["1.2.3.4"]}}}"#).is_empty());
        assert!(d(r#"{"dns":{"hosts":null,"clientIP":null}}"#).is_empty());
    }

    #[test]
    fn balancers_and_client_ip_build() {
        assert!(d(r#"{"routing":{"balancers":"x"}}"#)[0]
            .ends_with("Go struct field Config.routing.balancers of type []*conf.BalancingRule"));
        assert!(d(r#"{"routing":{"balancers":[{"tag":5}]}}"#)[0]
            .ends_with("Go struct field Config.routing.balancers.0.tag of type string"));
        assert_eq!(
            d(r#"{"routing":{"balancers":[{"selector":5}]}}"#)[0],
            "infra/conf: unknown format of a string list: 5"
        );
        assert_eq!(
            dns_build_error(r#"{"dns":{"clientIP":"abc"}}"#).unwrap(),
            "infra/conf: failed to build DNS configuration > infra/conf: not an IP address:abc"
        );
        assert_eq!(
            balancer_build_error(r#"{"routing":{"balancers":[{"selector":["a"]}]}}"#).unwrap(),
            "infra/conf: failed to build routing configuration > infra/conf: empty balancer tag"
        );
    }
}

#[cfg(test)]
mod misc_tests {
    use super::*;

    #[test]
    fn log_and_api_types() {
        let got = misc_decode_error(
            r#"{"log":{"access":5,"dnsLog":"x","maskAddress":5},"api":{"tag":5,"services":[5]}}"#,
        );
        let msgs: Vec<String> = got.iter().map(|(_, m)| m.clone()).collect();
        assert!(msgs
            .iter()
            .any(|m| m.contains("Config.log.access of type string")));
        assert!(msgs
            .iter()
            .any(|m| m.contains("Config.log.dnsLog of type bool")));
        assert!(msgs
            .iter()
            .any(|m| m.contains("Config.log.maskAddress of type string")));
        assert!(msgs
            .iter()
            .any(|m| m.contains("Config.api.tag of type string")));
        assert!(msgs
            .iter()
            .any(|m| m.contains("Config.api.services.0 of type string")));
    }

    #[test]
    fn stats_policy_burst() {
        let got = misc_decode_error(
            r#"{"stats":5,"policy":{"system":5},"burstObservatory":{"pingConfig":"x"}}"#,
        );
        let msgs: Vec<String> = got.iter().map(|(_, m)| m.clone()).collect();
        assert!(msgs
            .iter()
            .any(|m| m.contains("Config.stats of type conf.StatsConfig")));
        assert!(msgs
            .iter()
            .any(|m| m.contains("Config.policy.system of type conf.SystemPolicy")));
        assert!(msgs
            .iter()
            .any(|m| m
                .contains("Config.burstObservatory.pingConfig of type conf.HealthCheckSettings")));
    }

    #[test]
    fn misc_ok_configs() {
        assert!(
            misc_decode_error(r#"{"api":{"tag":"a","services":["StatsService"]},"stats":{}}"#)
                .is_empty()
        );
    }
}

#[cfg(test)]
mod observatory_tests {
    use super::*;

    #[test]
    fn burst_observatory_fields() {
        let got = misc_decode_error(
            r#"{"burstObservatory":{"subjectSelector":5,"pingConfig":{"destination":5}}}"#,
        );
        let msgs: Vec<String> = got.iter().map(|(_, m)| m.clone()).collect();
        assert!(msgs
            .iter()
            .any(|m| m.contains("Config.burstObservatory.subjectSelector of type []string")));
        assert!(msgs
            .iter()
            .any(|m| m.contains("Config.burstObservatory.pingConfig.destination of type string")));
    }

    #[test]
    fn burst_observatory_ping_config_string_fields() {
        // 官方 `HealthCheckSettings` 的 string 字段在解码期逐个报，路径用 json tag 名。
        let got = misc_decode_error(
            r#"{"burstObservatory":{"pingConfig":{"httpMethod":123,"connectivity":true,"outboundTag":[1]}}}"#,
        );
        let msgs: Vec<String> = got.iter().map(|(_, m)| m.clone()).collect();
        for k in ["httpMethod", "connectivity", "outboundTag"] {
            let want = format!("Config.burstObservatory.pingConfig.{k} of type string");
            assert!(
                msgs.iter().any(|m| m.contains(&want)),
                "缺 {want}: {msgs:?}"
            );
        }
    }

    #[test]
    fn observatory_fields() {
        let got = misc_decode_error(
            r#"{"observatory":{"subjectSelector":[5],"probeUrl":5,"enableConcurrency":"x"}}"#,
        );
        let msgs: Vec<String> = got.iter().map(|(_, m)| m.clone()).collect();
        assert!(msgs
            .iter()
            .any(|m| m.contains("Config.observatory.subjectSelector.0 of type string")));
        assert!(msgs
            .iter()
            .any(|m| m.contains("Config.observatory.probeUrl of type string")));
        assert!(msgs
            .iter()
            .any(|m| m.contains("Config.observatory.enableConcurrency of type bool")));
        assert!(!msgs
            .iter()
            .any(|m| m.contains("Go struct field") && m.contains("subjectSelector.0")));
    }

    #[test]
    fn observatory_ok() {
        assert!(misc_decode_error(
            r#"{"observatory":{"subjectSelector":["a"],"probeUrl":"https://x","enableConcurrency":true}}"#
        )
        .is_empty());
    }
}

#[cfg(test)]
mod mask_settings_tests {
    use super::*;
    fn tcp(s: &str) -> String {
        format!(
            r#"{{"inbounds":[{{"port":10000,"protocol":"dokodemo-door","settings":{{}},"streamSettings":{{"finalmask":{{"tcp":[{{"type":"fragment","settings":{s}}}]}}}}}}]}}"#
        )
    }
    fn udp(t: &str, s: &str) -> String {
        format!(
            r#"{{"inbounds":[{{"port":10000,"protocol":"dokodemo-door","settings":{{"network":"udp"}},"streamSettings":{{"finalmask":{{"udp":[{{"type":"{t}","settings":{s}}}]}}}}}}]}}"#
        )
    }

    #[test]
    fn addr_char_is_value_len() {
        let (_, ch, _) = inbound_listen_error(
            r#"{"inbounds":[{"port":1,"protocol":"dokodemo-door","settings":{},"listen":true}]}"#,
        )
        .unwrap();
        assert_eq!(ch, 4);
        let (_, ch2, _) = inbound_listen_error(
            r#"{"inbounds":[{"port":1,"protocol":"dokodemo-door","settings":{},"listen":123}]}"#,
        )
        .unwrap();
        assert_eq!(ch2, 3);
    }

    #[test]
    fn attrs_and_strategy_fields() {
        let e = rules_build_error(r#"{"routing":{"rules":[{"attrs":7}]}}"#).unwrap_or_default();
        assert!(e.contains("infra/conf: invalid field rule > json: cannot unmarshal number into Go struct field RawFieldRule.attrs of type map[string]string"), "{}", e);
        let d = dns_routing_decode_error(
            r#"{"dns":{"queryStrategy":7},"routing":{"domainStrategy":7}}"#,
        );
        let msgs: Vec<String> = d.into_iter().map(|(_, _, _, m)| m).collect();
        assert!(msgs
            .iter()
            .any(|m| m.contains("Config.dns.queryStrategy of type string")));
        assert!(msgs
            .iter()
            .any(|m| m.contains("Config.routing.domainStrategy of type string")));
    }

    #[test]
    fn network_value_whitelist() {
        let cfg = r#"{"inbounds":[{"port":10000,"protocol":"dokodemo-door","settings":{},"streamSettings":{"network":"bogus"}}]}"#;
        let got = inbound_build_error(cfg).unwrap_or_default();
        assert!(
            got.contains("infra/conf: Config: unknown transport protocol: bogus"),
            "{}",
            got
        );
        let cfg2 = r#"{"inbounds":[{"port":10000,"protocol":"dokodemo-door","settings":{},"streamSettings":{"network":"h2"}}]}"#;
        let got2 = inbound_build_error(cfg2).unwrap_or_default();
        assert!(
            got2.contains("has been removed and migrated to XHTTP stream-one H2 & H3"),
            "{}",
            got2
        );
    }

    #[test]
    fn fragment_settings() {
        let got = inbound_build_error(&tcp(r#"{"lengths":"1-3"}"#)).unwrap_or_default();
        assert!(got.ends_with("cannot unmarshal string into Go struct field FragmentMask.lengths of type []conf.Int32Range"));
        // maxSplit 的 RangeConfig 文案由 fragment 构建链（fragment_stream）负责，差分用例覆盖。
    }

    #[test]
    fn sudoku_salamander_xdns() {
        assert!(inbound_build_error(&udp("sudoku", r#"{"password":5}"#))
            .unwrap_or_default()
            .ends_with("into Go struct field Sudoku.password of type string"));
        assert!(inbound_build_error(&udp("salamander", r#"{"password":5}"#))
            .unwrap_or_default()
            .ends_with("into Go struct field Salamander.password of type string"));
        assert!(
            inbound_build_error(&tcp(r#"{"lengths":["1-3"],"delays":"x"}"#))
                .unwrap_or_default()
                .ends_with("into Go struct field FragmentMask.delays of type []conf.Int32Range")
        );
        assert!(inbound_build_error(&udp("mkcp-legacy", r#"{"header":5}"#))
            .unwrap_or_default()
            .ends_with("into Go struct field MkcpLegacy.header of type string"));
        assert!(
            inbound_build_error(&udp("mkcp-legacy", r#"{"header":"wechat-video"}"#))
                .unwrap_or_default()
                .ends_with("infra/conf: invalid header wechat-video")
        );
        assert!(inbound_build_error(&udp("xdns", r#"{"domains":[5]}"#))
            .unwrap_or_default()
            .ends_with("into XDNS.domains.0 of type conf.XDNSDomain"));
    }
}

#[cfg(test)]
mod batch319_tests {
    use super::*;

    fn msgs(raw: &str) -> Vec<String> {
        sections_decode_error(raw)
            .into_iter()
            .map(|(_, _, m)| m)
            .collect()
    }

    #[test]
    fn dns_client_ip_uses_address_error_chain() {
        // `*Address` 自定义 unmarshal：`invalid address: <原文>` + 原文为数字时不带字面量类型名
        let out = sections_decode_error(r#"{"dns":{"clientIp":5}}"#);
        assert_eq!(out.len(), 1);
        // 位置由 `dns_routing_decode_error` 的 char 覆盖分支兜底（恒为 char 1），
        // 这里只校验文案链。
        assert_eq!(
            out[0].2,
            "infra/conf: invalid address: 5 > json: cannot unmarshal number into Go value of type string"
        );
    }

    #[test]
    fn policy_level_value_has_no_struct_field_prefix() {
        assert_eq!(
            msgs(r#"{"policy":{"levels":{"0":5}}}"#),
            vec!["json: cannot unmarshal number into Config.policy.levels.0 of type conf.Policy"]
        );
        assert!(msgs(r#"{"policy":{"levels":{"0":{"bufferSize":"4"}}}}"#)
            .iter()
            .any(
                |m| m.contains("Config.policy.levels.0.bufferSize of type int32")
                    && m.contains("Go struct field ")
            ));
    }

    #[test]
    fn string_list_elements_report_without_prefix() {
        assert_eq!(
            msgs(r#"{"observatory":{"subjectSelector":[1]}}"#),
            vec!["json: cannot unmarshal number into Config.observatory.subjectSelector.0 of type string"]
        );
        assert_eq!(
            msgs(r#"{"burstObservatory":{"subjectSelector":[1]}}"#),
            vec![
                "json: cannot unmarshal number into Config.burstObservatory.subjectSelector.0 of type string"
            ]
        );
        // `null` 元素解成空串，不报
        assert!(msgs(r#"{"observatory":{"subjectSelector":[null,"a"]}}"#).is_empty());
    }

    #[test]
    fn dns_hosts_values_accept_only_strings_and_string_arrays() {
        assert_eq!(
            msgs(r#"{"dns":{"hosts":{"a.com":{"x":1}}}}"#),
            vec!["infra/conf: invalid DNS hosts > infra/conf: invalid address"]
        );
        assert!(msgs(r#"{"dns":{"hosts":{"a.com":["1.2.3.4",null]}}}"#).is_empty());
        assert!(msgs(r#"{"dns":{"hosts":{"a.com":"1.2.3.4"}}}"#).is_empty());
    }

    #[test]
    fn section_type_names_match_official() {
        assert!(msgs(r#"{"dns":{"servers":{}}}"#).iter().any(|m| m
            .contains("into Go struct field Config.dns.servers of type []*conf.NameServerConfig")));
        assert!(msgs(r#"{"version":{"min":5}}"#)
            .iter()
            .any(|m| m.contains("Config.version.min of type string")));
        assert!(msgs(r#"{"metrics":{"listen":[]}}"#)
            .iter()
            .any(|m| m.contains("Config.metrics.listen of type string")));
    }
}

#[cfg(test)]
mod batch321_tests {
    use super::*;
    use crate::dumpnorm;

    fn msgs(raw: &str) -> Vec<String> {
        sections_decode_error(raw)
            .into_iter()
            .map(|(_, _, m)| m)
            .collect()
    }

    #[test]
    fn section_containers_report_struct_field_types() {
        assert_eq!(
            msgs(r#"{"api":1}"#),
            vec!["json: cannot unmarshal number into Go struct field Config.api of type conf.APIConfig"]
        );
        assert!(msgs(r#"{"geodata":[]}"#)
            .iter()
            .any(|m| m.ends_with("Config.geodata of type conf.GeodataConfig")));
        assert!(msgs(r#"{"reverse":1.5}"#)
            .iter()
            .any(|m| m.ends_with("Config.reverse of type conf.ReverseConfig")));
        // `null` 一律放行
        assert!(msgs(r#"{"api":null,"geodata":null}"#).is_empty());
    }

    #[test]
    fn fakedns_invalid_configs_are_rejected() {
        for raw in [
            r#"{"fakeDns":{"poolSize":"5"}}"#,
            r#"{"fakeDns":{"poolSize":1.5}}"#,
            r#"{"fakeDns":[5]}"#,
            r#"{"fakeDns":5}"#,
            r#"{"fakeDns":"x"}"#,
        ] {
            assert_eq!(
                msgs(raw),
                vec!["infra/conf: invalid fakedns config"],
                "{raw}"
            );
        }
        for raw in [
            r#"{"fakeDns":{}}"#,
            r#"{"fakeDns":[]}"#,
            r#"{"fakeDns":[{"ipPool":"10.0.0.0/8","poolSize":10}]}"#,
            r#"{"fakeDns":{"ipPool":"10.0.0.0/8","poolSize":10}}"#,
        ] {
            assert!(msgs(raw).is_empty(), "{raw}");
        }
    }

    #[test]
    fn dns_hosts_nil_value_is_allowed() {
        assert!(msgs(r#"{"dns":{"hosts":{"a.com":null}}}"#).is_empty());
        let out = dumpnorm::normalize(
            &serde_json::json!({"dns":{"hosts":{"a.com":null,"b.com":"1.2.3.4"}}}),
        );
        assert_eq!(out["dns"]["hosts"]["Hosts"]["b.com"], serde_json::json!({}));
        assert!(out["dns"]["hosts"]["Hosts"].get("a.com").is_none());
    }
}

#[cfg(test)]
mod batch322_tests {
    use super::*;

    const UUID: &str = "b2c3d4e5-6789-4abc-8def-0123456789ab";

    fn ib(proto: &str, settings: &str) -> String {
        format!(
            r#"{{"inbounds":[{{"tag":"in","protocol":"{proto}","port":1234,"settings":{settings}}}]}}"#
        )
    }

    #[test]
    fn vless_settings_field_errors_use_official_chains() {
        assert!(inbound_build_error(&ib("vless", r#"{"decryption":1}"#))
            .unwrap()
            .ends_with("failed to load inbound detour config for protocol vless > json: cannot unmarshal number into Go struct field VLessInboundConfig.decryption of type string"));
        assert!(inbound_build_error(&ib("vless", r#"{"decryption":null}"#))
            .unwrap()
            .ends_with("failed to build inbound handler for protocol vless > infra/conf: VLESS settings: please add/set \"decryption\":\"none\" to every settings"));
        assert!(inbound_build_error(r#"{"inbounds":[{"tag":"in","protocol":"vless","port":1,"settings":{"decryption":"none","clients":[{"id":1}]}}]}"#)
            .unwrap()
            .ends_with("failed to build inbound handler for protocol vless > infra/conf: VLESS users: invalid user > json: cannot unmarshal number into Go struct field Account.id of type string"));
        assert!(inbound_build_error(r#"{"inbounds":[{"tag":"in","protocol":"vless","port":1,"settings":{"clients":[{"id":null}]}}]}"#)
            .unwrap()
            .ends_with("failed to build inbound handler for protocol vless > common/uuid: invalid UUID: "));
    }

    #[test]
    fn trojan_and_shadowsocks_field_errors() {
        assert!(inbound_build_error(&ib("trojan", r#"{"clients":[{"password":1}]}"#))
            .unwrap()
            .ends_with("failed to load inbound detour config for protocol trojan > json: cannot unmarshal number into Go struct field TrojanServerConfig.clients.0.password of type string"));
        assert!(inbound_build_error(&ib("shadowsocks", r#"{"method":true,"password":"p"}"#))
            .unwrap()
            .ends_with("failed to load inbound detour config for protocol shadowsocks > json: cannot unmarshal bool into Go struct field ShadowsocksServerConfig.method of type string"));
        assert!(inbound_build_error(&ib("shadowsocks", r#"{"method":"aes-128-gcm","password":"p","network":1}"#))
            .unwrap()
            .ends_with("failed to load inbound detour config for protocol shadowsocks > infra/conf: unknown format of a string list: 1"));
        // `network` 数组/字符串合法
        assert!(inbound_build_error(&ib(
            "shadowsocks",
            r#"{"method":"aes-128-gcm","password":"p","network":["tcp","udp"]}"#
        ))
        .is_none());
        assert!(inbound_build_error(&ib("vless", r#"{"decryption":"none"}"#)).is_none());
    }

    #[test]
    fn proto_outbound_settings_match_official() {
        let u = "27848739-7e62-4138-9fd3-098a63964b6b";
        // 地址非字符串：先 error 链的 `invalid address`，再 Go 的解码错
        assert_eq!(
            outbound_settings_error(&format!(
                r#"{{"outbounds":[{{"tag":"out","protocol":"vmess","settings":{{"vnext":[{{"address":1,"port":443,"users":[{{"id":"{u}"}}]}}]}}}}]}}"#
            ))
            .unwrap(),
            "infra/conf: failed to build outbound config with tag out > infra/conf: failed to load outbound detour config for protocol vmess > infra/conf: invalid address: 1 > json: cannot unmarshal number into Go value of type string"
        );
        // 端口：`uint16` 位宽 + 字面量
        assert_eq!(
            outbound_settings_error(&format!(
                r#"{{"outbounds":[{{"tag":"out","protocol":"vmess","settings":{{"vnext":[{{"address":"1.2.3.4","port":70000,"users":[{{"id":"{u}"}}]}}]}}}}]}}"#
            ))
            .unwrap(),
            "infra/conf: failed to build outbound config with tag out > infra/conf: failed to load outbound detour config for protocol vmess > json: cannot unmarshal number 70000 into Go struct field VMessOutboundConfig.vnext.0.port of type uint16"
        );
        assert_eq!(
            outbound_settings_error(
                r#"{"outbounds":[{"tag":"out","protocol":"shadowsocks","settings":{"servers":[{"address":"1.2.3.4","port":8388,"method":"aes-128-gcm","password":"p","level":256}]}}]}"#
            )
            .unwrap(),
            "infra/conf: failed to build outbound config with tag out > infra/conf: failed to load outbound detour config for protocol shadowsocks > json: cannot unmarshal number 256 into Go struct field ShadowsocksClientConfig.servers.0.level of type uint8"
        );
        // 用户字段：`VMessAccount` / `Account`
        assert_eq!(
            outbound_settings_error(&format!(
                r#"{{"outbounds":[{{"tag":"out","protocol":"vmess","settings":{{"vnext":[{{"address":"1.2.3.4","port":443,"users":[{{"id":"{u}","security":5}}]}}]}}}}]}}"#
            ))
            .unwrap(),
            "infra/conf: failed to build outbound config with tag out > infra/conf: failed to build outbound handler for protocol vmess > infra/conf: invalid VMess user > json: cannot unmarshal number into Go struct field VMessAccount.security of type string"
        );
        assert!(outbound_settings_error(&format!(
            r#"{{"outbounds":[{{"tag":"out","protocol":"vless","settings":{{"vnext":[{{"address":"10.0.0.1","port":443,"users":[{{"id":"{u}","level":"x"}}]}}]}}}}]}}"#
        ))
        .unwrap()
        .ends_with("User.level of type uint32"));
        // `users` 非数组 / 元素 null / `id: null`
        assert!(outbound_settings_error(r#"{"outbounds":[{"protocol":"vmess","settings":{"vnext":[{"address":"1.2.3.4","port":443,"users":5}]}}]}"#)
        .unwrap()
        .ends_with("VMessOutboundConfig.vnext.0.users of type []jsontext.Value"));
        // `users` 非数组属解码期错，必须压过 Build 期的 address 缺失
        assert!(outbound_settings_error(
            r#"{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"users":1.5}]}}]}"#
        )
        .unwrap()
        .ends_with("VLessOutboundConfig.vnext.0.users of type []jsontext.Value"));
        // vnext 成员数不为 1：官方 Build 先判数量、再逐成员解 users，
        // 后面成员里的 users 类型错不会露头
        assert!(
            outbound_settings_error(
                r#"{"outbounds":[{"protocol":"vmess","settings":{"vnext":[{"address":"1.2.3.4","port":443,"users":[]},{"address":"1.2.3.4","port":443,"users":[5]}]}}]}"#
            )
            .unwrap()
            .contains("VMess settings: \"vnext\" should have one and only one member")
        );
        assert!(outbound_settings_error(
            r#"{"outbounds":[{"protocol":"vmess","settings":{"vnext":[{"address":"1.2.3.4","port":443,"users":[null]}]}}]}"#
        )
        .unwrap()
        .ends_with("failed to build outbound handler for protocol vmess > common/uuid: invalid UUID: "));
        assert!(outbound_settings_error(
            r#"{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"10.0.0.1","port":443,"users":[{"id":null}]}]}}]}"#
        )
        .unwrap()
        .ends_with("failed to build outbound handler for protocol vless > common/uuid: invalid UUID: "));
        // 端口 0 / address 缺失
        assert!(outbound_settings_error(
            r#"{"outbounds":[{"protocol":"shadowsocks","settings":{"servers":[{"address":"1.2.3.4","port":0,"method":"aes-128-gcm","password":"p"}]}}]}"#
        )
        .unwrap()
        .ends_with("failed to build outbound handler for protocol shadowsocks > infra/conf: Invalid Shadowsocks port."));
        assert!(outbound_settings_error(
            r#"{"outbounds":[{"protocol":"trojan","settings":{"servers":[{"port":443,"password":"p"}]}}]}"#
        )
        .unwrap()
        .ends_with("failed to build outbound handler for protocol trojan > infra/conf: Trojan server address is not set."));
        // 合法配置不报错
        assert!(outbound_settings_error(&format!(
            r#"{{"outbounds":[{{"protocol":"vmess","settings":{{"vnext":[{{"address":"1.2.3.4","port":443,"users":[{{"id":"{u}","alterId":"zz"}}]}}]}}}}]}}"#
        ))
        .is_none());
    }

    #[test]
    fn freedom_and_blackhole_settings_match_official() {
        let load = "infra/conf: failed to build outbound config with tag out > \
infra/conf: failed to load outbound detour config for protocol freedom > ";
        assert_eq!(
            outbound_settings_error(
                r#"{"outbounds":[{"tag":"out","protocol":"freedom","settings":{"domainStrategy":1}}]}"#
            )
            .unwrap(),
            format!("{load}json: cannot unmarshal number into Go struct field FreedomConfig.domainStrategy of type string")
        );
        assert_eq!(
            outbound_settings_error(
                r#"{"outbounds":[{"tag":"out","protocol":"freedom","settings":{"userLevel":1.5}}]}"#
            )
            .unwrap(),
            format!("{load}json: cannot unmarshal number 1.5 into Go struct field FreedomConfig.userLevel of type uint32")
        );
        // fragment / noises 走同一套二次反序列化错
        assert!(outbound_settings_error(
            r#"{"outbounds":[{"tag":"out","protocol":"freedom","settings":{"fragment":{"packets":1}}}]}"#
        )
        .unwrap()
        .ends_with("FreedomConfig.fragment.packets of type string"));
        assert!(outbound_settings_error(
            r#"{"outbounds":[{"tag":"out","protocol":"freedom","settings":{"noises":[{"type":1}]}}]}"#
        )
        .unwrap()
        .ends_with("FreedomConfig.noises.0.type of type string"));
        // finalRules：action/logLevel 是 string，network/ip 是 StringList，port 是 PortList
        assert!(outbound_settings_error(
            r#"{"outbounds":[{"tag":"out","protocol":"freedom","settings":{"finalRules":[{"action":1}]}}]}"#
        )
        .unwrap()
        .ends_with("FreedomConfig.finalRules.0.action of type string"));
        assert_eq!(
            outbound_settings_error(
                r#"{"outbounds":[{"tag":"out","protocol":"freedom","settings":{"finalRules":[{"network":1}]}}]}"#
            )
            .unwrap(),
            format!("{load}infra/conf: unknown format of a string list: 1")
        );
        assert_eq!(
            outbound_settings_error(
                r#"{"outbounds":[{"tag":"out","protocol":"freedom","settings":{"finalRules":[{"port":true}]}}]}"#
            )
            .unwrap(),
            format!("{load}infra/conf: invalid port: true > json: cannot unmarshal bool into Go value of type uint32")
        );
        // 合法配置不报错（含 70000 数字端口：官方按 uint32 放行）
        assert!(outbound_settings_error(
            r#"{"outbounds":[{"tag":"out","protocol":"freedom","settings":{"domainStrategy":"AsIs","userLevel":0,"proxyProtocol":1,"fragment":{"packets":"tlshello","length":"10-20","interval":"5-10"},"noises":[{"type":"rand","packet":"10-20","delay":"1-2"}],"finalRules":[{"action":"allow","network":"tcp","port":70000}]}}]}"#
        )
        .is_none());
        // blackhole：response.type / customResponseData 为 string
        assert!(outbound_settings_error(
            r#"{"outbounds":[{"tag":"out","protocol":"blackhole","settings":{"response":{"type":1}}}]}"#
        )
        .unwrap()
        .ends_with("BlackholeConfig.response.type of type string"));
        assert!(outbound_settings_error(
            r#"{"outbounds":[{"tag":"out","protocol":"blackhole","settings":{"response":1}}]}"#
        )
        .unwrap()
        .ends_with("BlackholeConfig.response of type conf.ResponseConfig"));
    }

    #[test]
    fn dns_outbound_settings_match_official() {
        let load = "infra/conf: failed to build outbound config with tag out > \
infra/conf: failed to load outbound detour config for protocol dns > ";
        let handler = "infra/conf: failed to build outbound config with tag out > \
infra/conf: failed to build outbound handler for protocol dns > ";
        let ob = |s: &str| {
            format!(r#"{{"outbounds":[{{"tag":"out","protocol":"dns","settings":{s}}}]}}"#)
        };
        assert_eq!(
            outbound_settings_error(&ob(r#"{"address":"1.1.1.1","network":1}"#)).unwrap(),
            format!("{load}json: cannot unmarshal number into Go struct field DNSOutboundConfig.network of type conf.Network")
        );
        assert_eq!(
            outbound_settings_error(&ob(r#"{"address":true}"#)).unwrap(),
            format!("{load}infra/conf: invalid address: true > json: cannot unmarshal bool into Go value of type string")
        );
        assert_eq!(
            outbound_settings_error(&ob(r#"{"address":"1.1.1.1","port":1.5}"#)).unwrap(),
            format!("{load}json: cannot unmarshal number 1.5 into Go struct field DNSOutboundConfig.port of type uint16")
        );
        assert!(
            outbound_settings_error(&ob(r#"{"address":"1.1.1.1","blockTypes":["x"]}"#))
                .unwrap()
                .ends_with("into DNSOutboundConfig.blockTypes.0 of type int32")
        );
        assert!(
            outbound_settings_error(&ob(r#"{"address":"1.1.1.1","rules":1}"#))
                .unwrap()
                .ends_with("DNSOutboundConfig.rules of type []*conf.DNSOutboundRuleConfig")
        );
        assert!(
            outbound_settings_error(&ob(r#"{"address":"1.1.1.1","rules":[1]}"#))
                .unwrap()
                .ends_with("into DNSOutboundConfig.rules.0 of type conf.DNSOutboundRuleConfig")
        );
        // `rCode: 70000` 是合法 uint32，留给 Build 阶段的 `rCode out of range`
        assert_eq!(
            outbound_settings_error(&ob(
                r#"{"address":"1.1.1.1","rules":[{"action":"drop","rCode":70000}]}"#
            ))
            .unwrap(),
            format!("{handler}infra/conf: rCode out of range: 70000")
        );
        // 语义阶段
        assert_eq!(
            outbound_settings_error(&ob(
                r#"{"address":"1.1.1.1","rules":[{"action":"reject"}]}"#
            ))
            .unwrap(),
            format!("{handler}infra/conf: unknown action: reject")
        );
        assert_eq!(
            outbound_settings_error(&ob(
                r#"{"address":"1.1.1.1","rules":[{"action":"drop","rCode":70000}]}"#
            ))
            .unwrap(),
            format!("{handler}infra/conf: rCode out of range: 70000")
        );
        assert_eq!(
            outbound_settings_error(&ob(
                r#"{"address":"1.1.1.1","nonIPQuery":"reject","rules":[{"action":"drop"}]}"#
            ))
            .unwrap(),
            format!(
                "{handler}infra/conf: legacy nonIPQuery and blockTypes cannot be mixed with rules"
            )
        );
        assert_eq!(
            outbound_settings_error(&ob(r#"{"address":"1.1.1.1","nonIPQuery":"zzz"}"#)).unwrap(),
            format!("{handler}infra/conf: unknown nonIPQuery: zzz")
        );
        assert!(outbound_settings_error(&ob(
            r#"{"network":"tcp","address":"1.1.1.1","port":53,"userLevel":0,"rules":[{"action":"drop","qType":"28","domain":["a.com"]}]}"#
        ))
        .is_none());
    }

    #[test]
    fn null_protocol_reports_unknown_config_id() {
        let in_null =
            inbound_build_error(r#"{"inbounds":[{"tag":"in","protocol":null,"port":1}]}"#).unwrap();
        assert_eq!(
            in_null,
            "infra/conf: failed to build inbound config with tag in > infra/conf: failed to load inbound detour config for protocol  > infra/conf: unknown config id: "
        );
        let out_null =
            outbound_settings_error(r#"{"outbounds":[{"tag":"d","protocol":null}]}"#).unwrap();
        assert_eq!(
            out_null,
            "infra/conf: failed to build outbound config with tag d > infra/conf: failed to load outbound detour config for protocol  > infra/conf: unknown config id: "
        );
    }
}

#[test]
fn dns_script_conflicts() {
    // 批次 351：官方 `DNSConfig.Build` 的两条互斥文案（第二条带 server 下标）。
    let a = r#"{"dns":{"script":"a.lua","servers":["1.1.1.1"],"disableFallbackIfMatch":true}}"#;
    assert_eq!(
            dns_build_error(a).unwrap(),
            "infra/conf: failed to build DNS configuration > infra/conf: DNS script cannot be used with disableFallback, disableFallbackIfMatch or enableParallelQuery"
        );
    let b = r#"{"dns":{"script":"a.lua","servers":[{"address":"1.1.1.1"},"2.2.2.2",{"address":"3.3.3.3","finalQuery":true}]}}"#;
    assert_eq!(
            dns_build_error(b).unwrap(),
            "infra/conf: failed to build DNS configuration > infra/conf: DNS script cannot be used with domains, skipFallback or finalQuery in server 2"
        );
    // `script` 为空串时不做任何互斥校验。
    let c = r#"{"dns":{"script":"","servers":["1.1.1.1"],"disableFallback":true}}"#;
    assert!(dns_build_error(c).is_none());
}

#[cfg(test)]
mod tun_shape_tests {
    use super::inbound_build_error;

    #[test]
    fn tun_array_fields_match_official() {
        // 官方 `TunConfig.gateway` 是 `[]string`，写字符串要报 unmarshal 错。
        let e = inbound_build_error(
            r#"{"inbounds":[{"protocol":"tun","settings":{"gateway":"10.0.0.1/24"}}]}"#,
        )
        .expect("gateway type");
        assert!(
            e.ends_with(
                "json: cannot unmarshal string into Go struct field TunConfig.gateway of type []string"
            ),
            "{e}"
        );
        let e = inbound_build_error(
            r#"{"inbounds":[{"protocol":"tun","settings":{"autoSystemRoutingTable":true}}]}"#,
        )
        .expect("autoSystemRoutingTable type");
        assert!(
            e.ends_with(
                "json: cannot unmarshal bool into Go struct field TunConfig.autoSystemRoutingTable of type []string"
            ),
            "{e}"
        );
        // 官方形状（数组）不报错。
        assert!(inbound_build_error(
            r#"{"inbounds":[{"protocol":"tun","settings":{"gateway":["10.0.0.1/24"],"autoSystemRoutingTable":["10.0.0.0/24"],"autoOutboundsInterface":"eth0","dns":["1.1.1.1"]}}]}"#
        )
        .is_none());
    }
}

#[cfg(test)]
mod port_scan_tests {
    use super::*;

    #[test]
    fn scan_number_accepts_empty_zero_and_u32_max() {
        let ok = |s: &str| match scan_number(s) {
            Ok(n) => n,
            Err(_) => panic!("期望 Ok：{s}"),
        };
        assert_eq!(ok(""), 0);
        assert_eq!(ok("0"), 0);
        assert_eq!(ok("123"), 123);
        assert_eq!(ok("4294967295"), u32::MAX as u64);
    }

    #[test]
    fn scan_number_rejects_malformed_and_out_of_range() {
        let json_msg = |s: &str| match scan_number(s) {
            Err(TErr::Json(m, _)) => m,
            _ => panic!("期望 Json 错误：{s}"),
        };
        assert!(json_msg("-").contains("invalid character '-'"));
        assert!(json_msg("abc").contains("invalid character 'a'"));
        assert!(json_msg("01").contains("invalid character '1' after top-level value"));
        assert!(json_msg("12x").contains("invalid character 'x' after top-level value"));
        assert!(json_msg("+1").contains("invalid character '+'"));
        // 浮点、科学计数、负数都按 uint32 反序列化失败。
        assert!(json_msg("1.5").contains("cannot unmarshal number 1.5"));
        assert!(json_msg("1e3").contains("cannot unmarshal number 1e3"));
        assert!(json_msg("-5").contains("cannot unmarshal number -5"));
        // 超过 u32 上限（含 parse 失败回退 u64::MAX）。
        assert!(json_msg("4294967296").contains("cannot unmarshal number 4294967296"));
        assert!(json_msg("99999999999999999999999").contains("cannot unmarshal number"));
    }

    #[test]
    fn parse_port_seg_accepts_single_and_range() {
        assert!(parse_port_seg("").is_ok());
        assert!(parse_port_seg("80").is_ok());
        assert!(parse_port_seg("65535").is_ok());
        assert!(parse_port_seg("1000-2000").is_ok());
        // 不校验起止大小顺序，只校验每段数值上限。
        assert!(parse_port_seg("2000-1000").is_ok());
    }

    /// 官方 `PortList.UnmarshalJSON` + `parseStringPort` 的 `env:` 插值：
    /// 先查原名、再查 `NormalizeEnvName`（大写、`.` 换 `_`），都没有就是空串。
    #[test]
    fn parse_port_seg_resolves_env_prefix() {
        const HIT: &str = "RXRAY_TEST_PORT_SEG_ENV_HIT";
        const DOTTED: &str = "RXRAY_TEST_PORT_SEG_ENV_DOTTED";
        std::env::set_var(HIT, "3000-3001");
        std::env::set_var("RXRAY_TEST_PORT_SEG_ENV_DOTTED_UP", "1080");
        let _ = DOTTED;
        assert!(parse_port_seg(&format!("env:{HIT}")).is_ok());
        // 全大写 + 点换下划线的归一化名也命中。
        assert!(parse_port_seg("env:rxray.test.port.seg.env.dotted.up").is_ok());
        std::env::remove_var(HIT);
        std::env::remove_var("RXRAY_TEST_PORT_SEG_ENV_DOTTED_UP");

        // 未设置 → 空串 → `PortFromString("")` 失败，外层固定 `invalid port range: <原段>`。
        let missing = "RXRAY_TEST_PORT_SEG_ENV_MISSING";
        assert!(std::env::var(missing).is_err());
        let (outer, inner, ch) = parse_port_seg(&format!("env:{missing}")).unwrap_err();
        assert_eq!(outer, format!("invalid port range: env:{missing}"));
        assert_eq!(inner, "common/net: invalid port range: ");
        assert_eq!(ch, None);

        // 非数字 / 越界：内层是 `PortFromString` 的文案（不是 JSON 词法错）。
        const BAD: &str = "RXRAY_TEST_PORT_SEG_ENV_BAD";
        for (value, part) in [("abc", "abc"), ("70000", "70000"), ("1-x", "x")] {
            std::env::set_var(BAD, value);
            let (outer, inner, _) = parse_port_seg(&format!("env:{BAD}")).unwrap_err();
            assert_eq!(outer, format!("invalid port range: env:{BAD}"));
            assert_eq!(inner, format!("common/net: invalid port range: {part}"));
        }
        std::env::remove_var(BAD);
    }

    #[test]
    fn parse_port_seg_reports_outer_and_inner_messages() {
        let err = |s: &str| match parse_port_seg(s) {
            Err(e) => e,
            Ok(()) => panic!("期望错误：{s}"),
        };
        // 单段超 65535。
        let (outer, inner, ch) = err("65536");
        assert_eq!(outer, "invalid port: 65536");
        assert_eq!(inner, "common/net: invalid port range: 65536");
        assert_eq!(ch, None);
        // 非数字单段：内层透传 scan_number 文案与 char（首字符位置 1）。
        let (outer, inner, ch) = err("abc");
        assert_eq!(outer, "invalid port: abc");
        assert!(inner.contains("invalid character 'a'"));
        assert_eq!(ch, Some(1));
        // 范围缺端点。
        let (outer, inner, _) = err("1000-");
        assert_eq!(outer, "invalid port range: 1000-");
        assert_eq!(inner, "common/net: invalid port range: ");
        let (outer, inner, _) = err("-2000");
        assert_eq!(outer, "invalid port range: -2000");
        assert_eq!(inner, "common/net: invalid port range: ");
        // 范围端点超 65535。
        let (outer, inner, _) = err("1000-70000");
        assert_eq!(outer, "invalid port range: 1000-70000");
        assert_eq!(inner, "common/net: invalid port range: 70000");
        // 范围端点非数字。
        let (outer, inner, _) = err("abc-2000");
        assert_eq!(outer, "invalid port range: abc-2000");
        assert_eq!(inner, "common/net: invalid port range: abc");
        // 第二段含非法字符。
        let (outer, inner, _) = err("1-2-3");
        assert_eq!(outer, "invalid port range: 1-2-3");
        assert_eq!(inner, "common/net: invalid port range: 2-3");
    }

    #[test]
    fn parse_port_string_splits_comma_separated_segments() {
        assert!(parse_port_string("").is_ok());
        assert!(parse_port_string("80,443").is_ok());
        // 空段被容忍（与单段空串一致）。
        assert!(parse_port_string("80,,443").is_ok());
        assert!(parse_port_string("1000-2000,3000").is_ok());
        let err = parse_port_string("80,70000").unwrap_err();
        assert_eq!(err.0, "invalid port: 70000");
        assert_eq!(err.1, "common/net: invalid port range: 70000");
    }
}

#[cfg(test)]
mod settings_type_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn canon_keys_normalizes_case_insensitive_names() {
        let mut m = serde_json::Map::new();
        m.insert("LogLevel".into(), json!(1));
        canon_keys(&mut m, &["logLevel"]);
        assert_eq!(m.get("logLevel"), Some(&json!(1)));
        assert!(m.get("LogLevel").is_none());

        // 全小写也规范化。
        let mut m2 = serde_json::Map::new();
        m2.insert("loglevel".into(), json!("warn"));
        canon_keys(&mut m2, &["logLevel"]);
        assert_eq!(m2.get("logLevel"), Some(&json!("warn")));

        // 目标规范键已存在时不覆盖、不删除旧键。
        let mut m3 = serde_json::Map::new();
        m3.insert("logLevel".into(), json!(1));
        m3.insert("LOGLEVEL".into(), json!(2));
        canon_keys(&mut m3, &["logLevel"]);
        assert_eq!(m3.get("logLevel"), Some(&json!(1)));
        assert_eq!(m3.get("LOGLEVEL"), Some(&json!(2)));

        // 不匹配的键原样保留。
        let mut m4 = serde_json::Map::new();
        m4.insert("other".into(), json!(true));
        canon_keys(&mut m4, &["logLevel"]);
        assert_eq!(m4.get("other"), Some(&json!(true)));

        // 多个候选名按大小写不敏感匹配。
        let mut m5 = serde_json::Map::new();
        m5.insert("HOST".into(), json!("a"));
        canon_keys(&mut m5, &["host", "port"]);
        assert_eq!(m5.get("host"), Some(&json!("a")));
    }

    #[test]
    fn outbound_settings_type_maps_known_protocols() {
        assert_eq!(
            outbound_settings_type("freedom"),
            Some("conf.FreedomConfig")
        );
        assert_eq!(
            outbound_settings_type("blackhole"),
            Some("conf.BlackholeConfig")
        );
        assert_eq!(
            outbound_settings_type("vless"),
            Some("conf.VLessOutboundConfig")
        );
        assert_eq!(
            outbound_settings_type("vmess"),
            Some("conf.VMessOutboundConfig")
        );
        assert_eq!(
            outbound_settings_type("trojan"),
            Some("conf.TrojanClientConfig")
        );
        assert_eq!(
            outbound_settings_type("shadowsocks"),
            Some("conf.ShadowsocksClientConfig")
        );
        assert_eq!(
            outbound_settings_type("socks"),
            Some("conf.SocksClientConfig")
        );
        assert_eq!(
            outbound_settings_type("http"),
            Some("conf.HTTPClientConfig")
        );
        assert_eq!(
            outbound_settings_type("loopback"),
            Some("conf.LoopbackConfig")
        );
        assert_eq!(
            outbound_settings_type("dns"),
            Some("conf.DNSOutboundConfig")
        );
        assert_eq!(
            outbound_settings_type("wireguard"),
            Some("conf.WireGuardConfig")
        );
        assert_eq!(
            outbound_settings_type("hysteria"),
            Some("conf.HysteriaClientConfig")
        );
        assert_eq!(
            outbound_settings_type("masque"),
            Some("conf.MasqueClientConfig")
        );
        assert_eq!(outbound_settings_type("unknown"), None);
    }

    /// 官方先把 `vnext[].users` 的每个成员 `json.Unmarshal` 成 `protocol.User`：非对象
    /// （null 除外）直接报类型错，早于 uuid 与 encryption 检查；vless 与 vmess 文案前缀不同。
    #[test]
    fn vnext_users_element_type_error() {
        let vl = r#"{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"a.com","port":443,"USERS":[[]]}]}}]}"#;
        let msg = outbound_settings_error(vl).unwrap();
        assert!(
            msg.ends_with("failed to build outbound handler for protocol vless > infra/conf: VLESS users: invalid user > json: cannot unmarshal array into Go value of type protocol.User"),
            "{msg}"
        );
        let vm = r#"{"outbounds":[{"protocol":"vmess","settings":{"vnext":[{"address":"a.com","port":443,"users":["x"]}]}}]}"#;
        let msg = outbound_settings_error(vm).unwrap();
        assert!(
            msg.contains("invalid VMess user > json: cannot unmarshal string"),
            "{msg}"
        );
        // null 成员按 Go 语义解成零值用户，落到空 UUID 报错。
        let nul = r#"{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"a.com","port":443,"users":[null]}]}}]}"#;
        let msg = outbound_settings_error(nul).unwrap();
        assert!(msg.ends_with("common/uuid: invalid UUID: "), "{msg}");
    }

    /// 结构体路径里的字段名回显**输入键原文**（Go `UnmarshalTypeError.Field` 用
    /// `FieldStack` 拼接），`match` 仍按小写查表。
    #[test]
    fn struct_field_path_keeps_input_key_case() {
        let e = outbound_settings_error(
            r#"{"outbounds":[{"tag":"t","protocol":"vless","settings":{"VNEXT":[{"address":"a.com","PORT":"x"}]}}]}"#,
        )
        .unwrap();
        assert!(
            e.ends_with("VLessOutboundConfig.VNEXT.0.PORT of type uint16"),
            "{e}"
        );
        let e = outbound_settings_error(
            r#"{"outbounds":[{"tag":"t","protocol":"vmess","settings":{"VNext":true}}]}"#,
        )
        .unwrap();
        assert!(
            e.ends_with("VMessOutboundConfig.VNext of type []*conf.VMessOutboundTarget"),
            "{e}"
        );
        // 小写输入照旧回显小写
        let e = outbound_settings_error(
            r#"{"outbounds":[{"tag":"t","protocol":"vless","settings":{"vnext":[{"address":"a.com","port":443,"USERS":1}]}}]}"#,
        )
        .unwrap();
        assert!(
            e.ends_with("VLessOutboundConfig.vnext.0.USERS of type []jsontext.Value"),
            "{e}"
        );
    }

    /// port 段用 JSON 还原后的文本：`"\u0000"` 取到 NUL，报错按 Go `%q` 写 `\x00`。
    #[test]
    fn port_segment_uses_unescaped_text() {
        assert_eq!(json_unescape(r"a\u0000b"), "a\0b");
        assert_eq!(json_unescape(r#"q\"q"#), "q\"q");
        assert_eq!(go_rune_lit(0), "\\x00");
        assert_eq!(go_rune_lit(b'\n'), "\\n");
        let cfg = "{\"inbounds\":[{\"port\":\"\\u0000\",\"protocol\":\"socks\",\"settings\":{}}]}";
        let e = inbound_port_error(cfg).unwrap().2;
        assert_eq!(
            e,
            "infra/conf: invalid port: \u{0} > invalid character '\\x00' looking for beginning of value"
        );
    }

    /// 官方 `Protocol.Build` 查表用 `strings.ToLower`，所以 `SOCKS` / `Socks` 都能过
    /// detour 解析；报错回显用原文，只有 `unknown config id:` 后面是小写。
    #[test]
    fn protocol_case_is_insensitive_for_lookup() {
        let ok = r#"{"inbounds":[{"port":1080,"protocol":"SOCKS","settings":{"udp":true}}]}"#;
        assert_eq!(inbound_build_error(ok), None);
        let ok2 = r#"{"inbounds":[{"port":1080,"protocol":"Mixed","settings":{}}]}"#;
        assert_eq!(inbound_build_error(ok2), None);
        let out_ok = r#"{"outbounds":[{"protocol":"FREEDOM"}]}"#;
        assert_eq!(outbound_settings_error(out_ok), None);
        // settings 类型错：回显原文大小写
        let bad = r#"{"inbounds":[{"port":1080,"protocol":"Socks","settings":1}]}"#;
        let msg = inbound_build_error(bad).unwrap();
        assert!(
            msg.ends_with("for protocol Socks > json: cannot unmarshal number into Go value of type conf.SocksServerConfig"),
            "{msg}"
        );
        // 未注册协议：detour 段回显原文，unknown config id 用小写
        let unk = r#"{"inbounds":[{"port":1080,"protocol":"NoSuchProto","settings":{}}]}"#;
        let msg = inbound_build_error(unk).unwrap();
        assert!(
            msg.ends_with("for protocol NoSuchProto > infra/conf: unknown config id: nosuchproto"),
            "{msg}"
        );
    }

    fn inbound_settings_type_maps_known_protocols() {
        assert_eq!(
            inbound_settings_type("socks"),
            Some("conf.SocksServerConfig")
        );
        assert_eq!(inbound_settings_type("http"), Some("conf.HTTPServerConfig"));
        assert_eq!(
            inbound_settings_type("mixed"),
            Some("conf.SocksServerConfig")
        );
        assert_eq!(
            inbound_settings_type("dokodemo-door"),
            Some("conf.DokodemoConfig")
        );
        assert_eq!(inbound_settings_type("tunnel"), Some("conf.DokodemoConfig"));
        assert_eq!(
            inbound_settings_type("vless"),
            Some("conf.VLessInboundConfig")
        );
        assert_eq!(
            inbound_settings_type("vmess"),
            Some("conf.VMessInboundConfig")
        );
        assert_eq!(
            inbound_settings_type("trojan"),
            Some("conf.TrojanServerConfig")
        );
        assert_eq!(
            inbound_settings_type("shadowsocks"),
            Some("conf.ShadowsocksServerConfig")
        );
        assert_eq!(
            inbound_settings_type("hysteria"),
            Some("conf.HysteriaServerConfig")
        );
        assert_eq!(
            inbound_settings_type("masque"),
            Some("conf.MasqueServerConfig")
        );
        assert_eq!(inbound_settings_type("unknown"), None);
    }
}

#[cfg(test)]
mod node_helper_tests {
    use super::*;

    /// 解析 `{"v":<value>}` 并取出字段 v 的节点。
    fn value_node(raw: &str) -> Node {
        let root = parse(raw).expect("合法 JSON");
        match root.kind {
            Kind::Object(fields) => fields
                .into_iter()
                .find(|f| f.key == "v")
                .map(|f| f.value)
                .expect("缺少字段 v"),
            _ => panic!("根节点应为对象"),
        }
    }

    #[test]
    fn node_str_unquotes_string_leaf() {
        let raw = r#"{"v":"hello"}"#;
        assert_eq!(node_str(raw, &value_node(raw)), Some("hello".to_string()));

        let raw = r#"{"v":"a-b"}"#;
        assert_eq!(node_str(raw, &value_node(raw)), Some("a-b".to_string()));

        let raw = r#"{"v":""}"#;
        assert_eq!(node_str(raw, &value_node(raw)), Some(String::new()));

        // JSON 转义按官方口径还原：`\n` 是换行、`\u0000` 是 NUL、`\"` 是引号。
        let raw = r#"{"v":"a\nb"}"#;
        assert_eq!(node_str(raw, &value_node(raw)), Some("a\nb".to_string()));
        let raw = r#"{"v":"\u0000"}"#;
        assert_eq!(node_str(raw, &value_node(raw)), Some("\u{0}".to_string()));
        let raw = r#"{"v":"q\"q"}"#;
        assert_eq!(node_str(raw, &value_node(raw)), Some("q\"q".to_string()));

        // 非字符串叶子返回 None。
        let raw = r#"{"v":123}"#;
        assert_eq!(node_str(raw, &value_node(raw)), None);
        let raw = r#"{"v":null}"#;
        assert_eq!(node_str(raw, &value_node(raw)), None);
    }

    #[test]
    fn node_num_parses_integer_leaf() {
        let raw = r#"{"v":42}"#;
        assert_eq!(node_num(raw, &value_node(raw)), Some(42));
        let raw = r#"{"v":-7}"#;
        assert_eq!(node_num(raw, &value_node(raw)), Some(-7));

        // 字符串不按数字解析。
        let raw = r#"{"v":"42"}"#;
        assert_eq!(node_num(raw, &value_node(raw)), None);
        // 浮点与溢出整数 parse i64 失败。
        let raw = r#"{"v":1.5}"#;
        assert_eq!(node_num(raw, &value_node(raw)), None);
        let raw = r#"{"v":99999999999999999999}"#;
        assert_eq!(node_num(raw, &value_node(raw)), None);
    }

    #[test]
    fn int32_range_ok_accepts_number_and_range_string() {
        // 数字整数（含负号）放行，浮点/科学计数拒绝。
        let raw = r#"{"v":123}"#;
        assert!(int32_range_ok(raw, &value_node(raw)));
        let raw = r#"{"v":-5}"#;
        assert!(int32_range_ok(raw, &value_node(raw)));
        let raw = r#"{"v":1.5}"#;
        assert!(!int32_range_ok(raw, &value_node(raw)));
        let raw = r#"{"v":1e3}"#;
        assert!(!int32_range_ok(raw, &value_node(raw)));

        // 字符串：纯数字、a-b 范围、空串放行。
        let raw = r#"{"v":"123"}"#;
        assert!(int32_range_ok(raw, &value_node(raw)));
        let raw = r#"{"v":"1-100"}"#;
        assert!(int32_range_ok(raw, &value_node(raw)));
        let raw = r#"{"v":""}"#;
        assert!(int32_range_ok(raw, &value_node(raw)));

        // 非法字符串。
        let raw = r#"{"v":"abc"}"#;
        assert!(!int32_range_ok(raw, &value_node(raw)));
        let raw = r#"{"v":"1-abc"}"#;
        assert!(!int32_range_ok(raw, &value_node(raw)));
        let raw = r#"{"v":"1-2-3"}"#;
        assert!(!int32_range_ok(raw, &value_node(raw)));
        let raw = r#"{"v":"-5"}"#;
        assert!(!int32_range_ok(raw, &value_node(raw)));

        // 非 number/string 叶子拒绝。
        let raw = r#"{"v":true}"#;
        assert!(!int32_range_ok(raw, &value_node(raw)));
        let raw = r#"{"v":null}"#;
        assert!(!int32_range_ok(raw, &value_node(raw)));
    }

    #[test]
    fn int16_ok_enforces_i16_range() {
        let raw = r#"{"v":32767}"#;
        assert!(int16_ok(raw, &value_node(raw)));
        let raw = r#"{"v":-32768}"#;
        assert!(int16_ok(raw, &value_node(raw)));
        let raw = r#"{"v":0}"#;
        assert!(int16_ok(raw, &value_node(raw)));
        let raw = r#"{"v":32768}"#;
        assert!(!int16_ok(raw, &value_node(raw)));
        let raw = r#"{"v":-32769}"#;
        assert!(!int16_ok(raw, &value_node(raw)));

        // 浮点/科学计数/非整数文本拒绝。
        let raw = r#"{"v":1.5}"#;
        assert!(!int16_ok(raw, &value_node(raw)));
        let raw = r#"{"v":1e3}"#;
        assert!(!int16_ok(raw, &value_node(raw)));
        let raw = r#"{"v":"abc"}"#;
        assert!(!int16_ok(raw, &value_node(raw)));

        // 非 number 叶子拒绝。
        let raw = r#"{"v":"123"}"#;
        assert!(!int16_ok(raw, &value_node(raw)));
        let raw = r#"{"v":true}"#;
        assert!(!int16_ok(raw, &value_node(raw)));
    }
}

#[cfg(test)]
mod type_like_tests {
    use super::*;

    /// 解析 `{"v":<value>}` 并取出字段 v 的节点。
    fn value_node(raw: &str) -> Node {
        let root = parse(raw).expect("合法 JSON");
        match root.kind {
            Kind::Object(fields) => fields
                .into_iter()
                .find(|f| f.key == "v")
                .map(|f| f.value)
                .expect("缺少字段 v"),
            _ => panic!("根节点应为对象"),
        }
    }

    #[test]
    fn string_like_accepts_string_and_null() {
        assert!(string_like(&value_node(r#"{"v":"x"}"#)));
        assert!(string_like(&value_node(r#"{"v":null}"#)));
        assert!(!string_like(&value_node(r#"{"v":1}"#)));
        assert!(!string_like(&value_node(r#"{"v":true}"#)));
        assert!(!string_like(&value_node(r#"{"v":[]}"#)));
        assert!(!string_like(&value_node(r#"{"v":{}}"#)));
    }

    #[test]
    fn string_list_like_accepts_string_null_and_string_array() {
        // 标量 string/null。
        assert!(string_list_like(&value_node(r#"{"v":"x"}"#)));
        assert!(string_list_like(&value_node(r#"{"v":null}"#)));
        // 字符串数组，含 null 元素与空数组。
        assert!(string_list_like(&value_node(r#"{"v":["a","b"]}"#)));
        assert!(string_list_like(&value_node(r#"{"v":["a",null]}"#)));
        assert!(string_list_like(&value_node(r#"{"v":[]}"#)));
        // 数组含非字符串元素。
        assert!(!string_list_like(&value_node(r#"{"v":["a",1]}"#)));
        assert!(!string_list_like(&value_node(r#"{"v":[true]}"#)));
        assert!(!string_list_like(&value_node(r#"{"v":[{}]}"#)));
        // 非数组/字符串/null 标量。
        assert!(!string_list_like(&value_node(r#"{"v":1}"#)));
        assert!(!string_list_like(&value_node(r#"{"v":{}}"#)));
    }

    #[test]
    fn port_number_like_enforces_u16_non_negative_integer() {
        // null 放行（端口可缺省）。
        let raw = r#"{"v":null}"#;
        assert!(port_number_like(&value_node(raw), raw));
        // 合法端口边界。
        for raw in [r#"{"v":0}"#, r#"{"v":80}"#, r#"{"v":65535}"#] {
            let n = value_node(raw);
            assert!(port_number_like(&n, raw), "{}", raw);
        }
        // 超 65535。
        let raw = r#"{"v":65536}"#;
        assert!(!port_number_like(&value_node(raw), raw));
        // 负数。
        let raw = r#"{"v":-1}"#;
        assert!(!port_number_like(&value_node(raw), raw));
        // 浮点/科学计数。
        let raw = r#"{"v":80.5}"#;
        assert!(!port_number_like(&value_node(raw), raw));
        let raw = r#"{"v":1e3}"#;
        assert!(!port_number_like(&value_node(raw), raw));
        // 字符串/布尔/数组拒绝。
        let raw = r#"{"v":"80"}"#;
        assert!(!port_number_like(&value_node(raw), raw));
        let raw = r#"{"v":true}"#;
        assert!(!port_number_like(&value_node(raw), raw));
        let raw = r#"{"v":[80]}"#;
        assert!(!port_number_like(&value_node(raw), raw));
    }

    #[test]
    fn as_obj_returns_map_only_for_object() {
        let mut obj = serde_json::json!({"a": 1});
        assert!(as_obj(&mut obj).is_some());
        let mut arr = serde_json::json!([1, 2]);
        assert!(as_obj(&mut arr).is_none());
        let mut num = serde_json::json!(1);
        assert!(as_obj(&mut num).is_none());
        let mut s = serde_json::json!("x");
        assert!(as_obj(&mut s).is_none());
        let mut null = serde_json::Value::Null;
        assert!(as_obj(&mut null).is_none());
        // 可变借用可写入。
        let mut v = serde_json::json!({});
        as_obj(&mut v)
            .unwrap()
            .insert("k".into(), serde_json::json!(1));
        assert_eq!(v, serde_json::json!({"k": 1}));
    }
}

#[cfg(test)]
mod misc_helpers_tests {
    use super::*;

    /// 解析 `{"v":<value>}` 并取出字段 v 的节点。
    fn value_node(raw: &str) -> Node {
        let root = parse(raw).expect("合法 JSON");
        match root.kind {
            Kind::Object(fields) => fields
                .into_iter()
                .find(|f| f.key == "v")
                .map(|f| f.value)
                .expect("缺少字段 v"),
            _ => panic!("根节点应为对象"),
        }
    }

    #[test]
    fn dns_qtype_string_accepts_list_and_ranges() {
        // 合法：空串、纯空白、单个 uint32、区间、逗号列表（段间 trim）。
        for ok in [
            "", " ", "123", "0", "1-100", "0-65535", "1-0", "28,65", "1, 2", "1,,2",
        ] {
            assert_eq!(dns_qtype_string_error(ok), None, "{ok}");
        }
        // 非法形态的文案逐字对齐官方（见 `dns_qtype_item_error` 的表格）。
        let cases = [
            ("1.5", "infra/conf: invalid port: 1.5 > json: cannot unmarshal number 1.5 into Go value of type uint32"),
            ("1e3", "infra/conf: invalid port: 1e3 > json: cannot unmarshal number 1e3 into Go value of type uint32"),
            (
                "4294967296",
                "infra/conf: invalid port: 4294967296 > json: cannot unmarshal number 4294967296 into Go value of type uint32",
            ),
            ("65536", "infra/conf: invalid port: 65536 > common/net: invalid port range: 65536"),
            (
                "abc",
                "infra/conf: invalid port: abc > invalid character 'a' looking for beginning of value",
            ),
            (
                "2x",
                "infra/conf: invalid port: 2x > invalid character 'x' after top-level value",
            ),
            (
                "1-70000",
                "infra/conf: invalid port range: 1-70000 > common/net: invalid port range: 70000",
            ),
            (
                "1-2-3",
                "infra/conf: invalid port range: 1-2-3 > common/net: invalid port range: 2-3",
            ),
            (
                "-5",
                "infra/conf: invalid port range: -5 > common/net: invalid port range: ",
            ),
            (
                "1-",
                "infra/conf: invalid port range: 1- > common/net: invalid port range: ",
            ),
            (
                "1 - 2",
                "infra/conf: invalid port range: 1 - 2 > common/net: invalid port range: 1 ",
            ),
            (
                "1,2x",
                "infra/conf: invalid port: 2x > invalid character 'x' after top-level value",
            ),
        ];
        for (text, want) in cases {
            assert_eq!(
                dns_qtype_string_error(text).as_deref(),
                Some(want),
                "{text}"
            );
        }
    }

    #[test]
    fn dns_qtype_bad_char_reports_position_and_stage() {
        // 合法数字与前导负号无坏字符。
        assert_eq!(
            dns_qtype_bad_char("123"),
            ('\0', "looking for beginning of value")
        );
        assert_eq!(
            dns_qtype_bad_char("-1"),
            ('\0', "looking for beginning of value")
        );
        assert_eq!(
            dns_qtype_bad_char(""),
            ('\0', "looking for beginning of value")
        );
        // 数字之前的坏字符归为 beginning。
        assert_eq!(
            dns_qtype_bad_char("abc"),
            ('a', "looking for beginning of value")
        );
        assert_eq!(
            dns_qtype_bad_char(" 1"),
            (' ', "looking for beginning of value")
        );
        // 数字之后的坏字符归为 after top-level value。
        assert_eq!(dns_qtype_bad_char("12x"), ('x', "after top-level value"));
        assert_eq!(dns_qtype_bad_char("1.5"), ('.', "after top-level value"));
        // 数字之后的 '-' 不再被当作合法前导负号。
        assert_eq!(dns_qtype_bad_char("1-"), ('-', "after top-level value"));
        // 前导 '-' 后仍无数字时，坏字符仍归为 beginning（seen_digit 未置位）。
        assert_eq!(
            dns_qtype_bad_char("-x"),
            ('x', "looking for beginning of value")
        );
    }

    #[test]
    fn key_of_returns_actual_key_or_canonical() {
        // 大小写不敏感命中时返回原文键名。
        let raw = r#"{"v":{"Host":"x"}}"#;
        let obj = value_node(raw);
        assert_eq!(key_of(&obj, "host"), "Host");

        let raw = r#"{"v":{"host":"x"}}"#;
        assert_eq!(key_of(&value_node(raw), "host"), "host");

        let raw = r#"{"v":{"HOST":"x"}}"#;
        assert_eq!(key_of(&value_node(raw), "host"), "HOST");

        // 未命中返回规范名。
        let raw = r#"{"v":{"other":1}}"#;
        assert_eq!(key_of(&value_node(raw), "host"), "host");

        // 非对象节点同样回落到规范名。
        let raw = r#"{"v":"x"}"#;
        assert_eq!(key_of(&value_node(raw), "host"), "host");
    }

    #[test]
    fn go_kind_text_distinguishes_integer_targets() {
        // 整数目标 + 合法整数字面量：不带字面量。
        let raw = r#"{"v":123}"#;
        assert_eq!(go_kind_text(raw, &value_node(raw), "int32"), "number");
        // 整数目标 + 浮点字面量：带上原文。
        let raw = r#"{"v":1.5}"#;
        assert_eq!(go_kind_text(raw, &value_node(raw), "int32"), "number 1.5");
        // uint 目标即使是整数也带字面量。
        let raw = r#"{"v":123}"#;
        assert_eq!(go_kind_text(raw, &value_node(raw), "uint32"), "number 123");
        // 非整数目标（string）不带字面量。
        let raw = r#"{"v":123}"#;
        assert_eq!(go_kind_text(raw, &value_node(raw), "string"), "number");
        // 非 number 叶子走类型名。
        let raw = r#"{"v":"x"}"#;
        assert_eq!(go_kind_text(raw, &value_node(raw), "int32"), "string");
        let raw = r#"{"v":true}"#;
        assert_eq!(go_kind_text(raw, &value_node(raw), "int32"), "bool");
        let raw = r#"{"v":[]}"#;
        assert_eq!(go_kind_text(raw, &value_node(raw), "int32"), "array");
    }

    #[test]
    fn type_err_int_builds_message_and_offset() {
        let raw = r#"{"v":1.5}"#;
        let (off, msg) = type_err_int(raw, &value_node(raw), "F.Port", "int32");
        assert_eq!(
            msg,
            "json: cannot unmarshal number 1.5 into Go struct field F.Port of type int32"
        );
        assert_eq!(off, raw.len() - 1);

        let raw = r#"{"v":"x"}"#;
        let (off, msg) = type_err_int(raw, &value_node(raw), "F.Port", "int32");
        assert_eq!(
            msg,
            "json: cannot unmarshal string into Go struct field F.Port of type int32"
        );
        assert_eq!(off, raw.len() - 1);

        let raw = r#"{"v":true}"#;
        let (_, msg) = type_err_int(raw, &value_node(raw), "F.Port", "int32");
        assert!(msg.contains("cannot unmarshal bool into Go struct field F.Port of type int32"));
    }
}

#[cfg(test)]
mod port_stringlist_tests {
    use super::*;

    /// 解析 `{"v":<value>}` 并取出字段 v 的节点。
    fn value_node(raw: &str) -> Node {
        let root = parse(raw).expect("合法 JSON");
        match root.kind {
            Kind::Object(fields) => fields
                .into_iter()
                .find(|f| f.key == "v")
                .map(|f| f.value)
                .expect("缺少字段 v"),
            _ => panic!("根节点应为对象"),
        }
    }

    #[test]
    fn port_kind_issue_accepts_null_string_and_valid_numbers() {
        // null 与字符串端口不在此判错（字符串走地址解析）。
        assert!(port_kind_issue(&value_node(r#"{"v":null}"#), r#"{"v":null}"#).is_none());
        assert!(port_kind_issue(&value_node(r#"{"v":"80"}"#), r#"{"v":"80"}"#).is_none());
        // 合法非负整数，含 65536 与 u32::MAX（官方 PortList 不做 65535 上限）。
        for raw in [r#"{"v":80}"#, r#"{"v":65536}"#, r#"{"v":4294967295}"#] {
            assert!(port_kind_issue(&value_node(raw), raw).is_none(), "{}", raw);
        }
    }

    #[test]
    fn port_kind_issue_rejects_bool_array_object_and_bad_numbers() {
        let (msg, ch) = port_kind_issue(&value_node(r#"{"v":true}"#), r#"{"v":true}"#).unwrap();
        assert!(msg.contains("cannot unmarshal bool into Go value of type uint32"));
        assert_eq!(ch, Some(4));

        let (msg, ch) = port_kind_issue(&value_node(r#"{"v":[80]}"#), r#"{"v":[80]}"#).unwrap();
        assert!(msg.contains("cannot unmarshal array into Go value of type uint32"));
        assert_eq!(ch, Some(1));

        let (msg, ch) =
            port_kind_issue(&value_node(r#"{"v":{"a":1}}"#), r#"{"v":{"a":1}}"#).unwrap();
        assert!(msg.contains("cannot unmarshal object into Go value of type uint32"));
        assert_eq!(ch, Some(1));

        // 负数、浮点、科学计数、超 u32、超 u64 均报错，char 为数字文本长度。
        let cases: &[(&str, &str, u32)] = &[
            (r#"{"v":-1}"#, "number -1", 2),
            (r#"{"v":80.5}"#, "number 80.5", 4),
            (r#"{"v":1e3}"#, "number 1e3", 3),
            (r#"{"v":4294967296}"#, "number 4294967296", 10),
            (
                r#"{"v":99999999999999999999}"#,
                "number 99999999999999999999",
                20,
            ),
        ];
        for (raw, needle, len) in cases {
            let (msg, ch) =
                port_kind_issue(&value_node(raw), raw).unwrap_or_else(|| panic!("{}", raw));
            assert!(msg.contains(needle), "{} => {}", raw, msg);
            assert_eq!(ch, Some(*len), "{}", raw);
        }
    }

    #[test]
    fn string_list_field_skips_valid_elements() {
        let mut out = Vec::new();
        // 正常字符串数组。
        let raw = r#"{"tags":["a","b"]}"#;
        let root = parse(raw).unwrap();
        string_list_field(raw, &root, "tags", "Config.Tags", &mut out);
        assert!(out.is_empty());

        // 含 null 元素也跳过。
        let raw = r#"{"tags":["a",null]}"#;
        let root = parse(raw).unwrap();
        string_list_field(raw, &root, "tags", "Config.Tags", &mut out);
        assert!(out.is_empty());

        // 字段缺失或为 null 时直接返回。
        let raw = r#"{"other":[]}"#;
        let root = parse(raw).unwrap();
        string_list_field(raw, &root, "tags", "Config.Tags", &mut out);
        assert!(out.is_empty());
        let raw = r#"{"tags":null}"#;
        let root = parse(raw).unwrap();
        string_list_field(raw, &root, "tags", "Config.Tags", &mut out);
        assert!(out.is_empty());
    }

    #[test]
    fn string_list_field_reports_bad_array_elements() {
        // 数字元素带索引与节点偏移。
        let raw = r#"{"tags":["a",42]}"#;
        let root = parse(raw).unwrap();
        let mut out = Vec::new();
        string_list_field(raw, &root, "tags", "Config.Tags", &mut out);
        assert_eq!(out.len(), 1);
        assert!(
            out[0]
                .1
                .contains("number into Config.Tags.1 of type string"),
            "{}",
            out[0].1
        );
        assert_eq!(out[0].0, raw.find("42").unwrap() + 2);

        // 布尔元素索引 0。
        let raw = r#"{"tags":[true]}"#;
        let root = parse(raw).unwrap();
        let mut out = Vec::new();
        string_list_field(raw, &root, "tags", "Config.Tags", &mut out);
        assert_eq!(out.len(), 1);
        assert!(
            out[0].1.contains("bool into Config.Tags.0 of type string"),
            "{}",
            out[0].1
        );

        // 对象元素偏移为 start+1。
        let raw = r#"{"tags":[{}]}"#;
        let root = parse(raw).unwrap();
        let mut out = Vec::new();
        string_list_field(raw, &root, "tags", "Config.Tags", &mut out);
        assert_eq!(out.len(), 1);
        assert!(
            out[0]
                .1
                .contains("object into Config.Tags.0 of type string"),
            "{}",
            out[0].1
        );
        assert_eq!(out[0].0, raw.find("{}").unwrap() + 1);
    }

    #[test]
    fn string_list_field_rejects_non_array_scalar() {
        // 字符串标量走 []string 类型错误。
        let raw = r#"{"tags":"x"}"#;
        let root = parse(raw).unwrap();
        let mut out = Vec::new();
        string_list_field(raw, &root, "tags", "Config.Tags", &mut out);
        assert_eq!(out.len(), 1);
        assert!(
            out[0].1.contains(
                "cannot unmarshal string into Go struct field Config.Tags of type []string"
            ),
            "{}",
            out[0].1
        );

        // 数字标量同样报 []string。
        let raw = r#"{"tags":123}"#;
        let root = parse(raw).unwrap();
        let mut out = Vec::new();
        string_list_field(raw, &root, "tags", "Config.Tags", &mut out);
        assert_eq!(out.len(), 1);
        assert!(
            out[0].1.contains(
                "cannot unmarshal number into Go struct field Config.Tags of type []string"
            ),
            "{}",
            out[0].1
        );
    }
}

#[cfg(test)]
mod lowlevel_helpers_tests {
    use super::*;

    /// 解析 `{"v":<value>}` 并取出字段 v 的节点。
    fn value_node(raw: &str) -> Node {
        let root = parse(raw).expect("合法 JSON");
        match root.kind {
            Kind::Object(fields) => fields
                .into_iter()
                .find(|f| f.key == "v")
                .map(|f| f.value)
                .expect("缺少字段 v"),
            _ => panic!("根节点应为对象"),
        }
    }

    #[test]
    fn string_end_finds_closing_quote_and_escapes() {
        let mut p = Parser {
            b: b"\"abc\"",
            i: 0,
        };
        assert_eq!(p.string_end(), Some(5));

        let mut p = Parser { b: b"\"\"", i: 0 };
        assert_eq!(p.string_end(), Some(2));

        // 转义引号不提前结束。
        let mut p = Parser {
            b: r#""a\"b""#.as_bytes(),
            i: 0,
        };
        assert_eq!(p.string_end(), Some(6));

        // 无闭合引号返回 None。
        let mut p = Parser { b: b"\"abc", i: 0 };
        assert_eq!(p.string_end(), None);

        // 起始位置不是引号返回 None。
        let mut p = Parser { b: b"abc", i: 0 };
        assert_eq!(p.string_end(), None);
    }

    #[test]
    fn is_int_text_excludes_float_and_exponent() {
        assert!(is_int_text("123"));
        assert!(is_int_text("-5"));
        assert!(is_int_text("0"));
        // 该函数只做字符排除，空串与非数字文本也返回 true。
        assert!(is_int_text(""));
        assert!(is_int_text("abc"));
        assert!(!is_int_text("1.5"));
        assert!(!is_int_text("1e3"));
        assert!(!is_int_text("1E3"));
        assert!(!is_int_text("1e"));
    }

    #[test]
    fn is_null_matches_only_null_leaf() {
        assert!(is_null(&value_node(r#"{"v":null}"#)));
        assert!(!is_null(&value_node(r#"{"v":"x"}"#)));
        assert!(!is_null(&value_node(r#"{"v":0}"#)));
        assert!(!is_null(&value_node(r#"{"v":[]}"#)));
        assert!(!is_null(&value_node(r#"{"v":{}}"#)));
    }

    #[test]
    fn kind_name_maps_all_variants() {
        assert_eq!(kind_name(&Kind::Leaf("string")), "string");
        assert_eq!(kind_name(&Kind::Leaf("number")), "number");
        assert_eq!(kind_name(&Kind::Leaf("bool")), "bool");
        assert_eq!(kind_name(&Kind::Leaf("null")), "null");
        assert_eq!(kind_name(&Kind::Array(Vec::new())), "array");
        assert_eq!(kind_name(&Kind::Object(Vec::new())), "object");
    }

    #[test]
    fn err_offset_leaf_uses_end_container_uses_start_plus_one() {
        // 叶子节点偏移为值结束位置（紧凑 JSON 中即闭合花括号前）。
        let raw = r#"{"v":42}"#;
        let n = value_node(raw);
        assert_eq!(err_offset(&n), raw.len() - 1);

        let raw = r#"{"v":"x"}"#;
        let n = value_node(raw);
        assert_eq!(err_offset(&n), raw.len() - 1);

        // 容器节点偏移为起始字符 +1。
        let raw = r#"{"v":[1]}"#;
        let n = value_node(raw);
        assert_eq!(err_offset(&n), raw.find('[').unwrap() + 1);

        let raw = r#"{"v":{}}"#;
        let n = value_node(raw);
        // 根对象与 v 值各有一个 '{'，取最后一个（v 的内层对象）。
        assert_eq!(err_offset(&n), raw.rfind('{').unwrap() + 1);
    }

    #[test]
    fn field_finds_exact_then_case_insensitive() {
        let root = parse(r#"{"Host":"x","port":80}"#).unwrap();
        // 精确命中。
        let f = field(&root, "Host").unwrap();
        assert!(matches!(f.kind, Kind::Leaf("string")));
        // 大小写不敏感命中。
        assert!(field(&root, "host").is_some());
        assert!(field(&root, "PORT").is_some());
        // 缺失返回 None。
        assert!(field(&root, "missing").is_none());

        // 非对象根节点返回 None。
        let arr = parse(r#"[1,2]"#).unwrap();
        assert!(field(&arr, "Host").is_none());
    }
}

#[cfg(test)]
mod blackhole_settings_tests {
    use super::*;

    /// 以 settings 子对象文本直接解析为节点（偏移相对该文本）。
    fn settings(raw: &str) -> Node {
        parse(raw).expect("合法 JSON")
    }

    #[test]
    fn blackhole_returns_none_for_absent_or_valid_response() {
        // settings 非对象。
        assert!(blackhole_settings_error(r#""x""#, &settings(r#""x""#), "t").is_none());
        assert!(blackhole_settings_error(r#"[1]"#, &settings(r#"[1]"#), "t").is_none());
        // 无 response 字段。
        assert!(
            blackhole_settings_error(r#"{"other":1}"#, &settings(r#"{"other":1}"#), "t").is_none()
        );
        // response 为 null。
        assert!(blackhole_settings_error(
            r#"{"response":null}"#,
            &settings(r#"{"response":null}"#),
            "t"
        )
        .is_none());
        // response 对象合法：空对象、字符串字段、null 字段、未知字段均放行。
        for raw in [
            r#"{"response":{}}"#,
            r#"{"response":{"type":"http"}}"#,
            r#"{"response":{"type":"http","customResponseData":"abc"}}"#,
            r#"{"response":{"type":null}}"#,
            r#"{"response":{"unknown":1}}"#,
        ] {
            assert!(
                blackhole_settings_error(raw, &settings(raw), "t").is_none(),
                "{}",
                raw
            );
        }
    }

    #[test]
    fn blackhole_rejects_non_object_response() {
        for (raw, kind) in [
            (r#"{"response":"x"}"#, "string"),
            (r#"{"response":[1]}"#, "array"),
            (r#"{"response":123}"#, "number"),
            (r#"{"response":true}"#, "bool"),
        ] {
            let err = blackhole_settings_error(raw, &settings(raw), "mytag")
                .unwrap_or_else(|| panic!("{}", raw));
            assert!(
                err.contains("failed to build outbound config with tag mytag"),
                "{}",
                err
            );
            assert!(err.contains("protocol blackhole"), "{}", err);
            assert!(
                err.contains(&format!(
                    "cannot unmarshal {kind} into Go struct field BlackholeConfig.response of type conf.ResponseConfig"
                )),
                "{}",
                err
            );
        }
    }

    #[test]
    fn blackhole_rejects_non_string_response_fields() {
        // type 非字符串。
        let raw = r#"{"response":{"type":123}}"#;
        let err = blackhole_settings_error(raw, &settings(raw), "t").unwrap();
        assert!(
            err.contains("cannot unmarshal number into Go struct field BlackholeConfig.response.type of type string"),
            "{}",
            err
        );

        let raw = r#"{"response":{"type":true}}"#;
        let err = blackhole_settings_error(raw, &settings(raw), "t").unwrap();
        assert!(
            err.contains("cannot unmarshal bool into Go struct field BlackholeConfig.response.type of type string"),
            "{}",
            err
        );

        // customResponseData 非字符串。
        let raw = r#"{"response":{"customResponseData":42}}"#;
        let err = blackhole_settings_error(raw, &settings(raw), "t").unwrap();
        assert!(
            err.contains("cannot unmarshal number into Go struct field BlackholeConfig.response.customResponseData of type string"),
            "{}",
            err
        );
    }
}

#[cfg(test)]
mod freedom_settings_tests {
    use super::*;

    fn settings(raw: &str) -> Node {
        parse(raw).expect("合法 JSON")
    }

    fn err_of(raw: &str, tag: &str) -> String {
        freedom_settings_error(raw, &settings(raw), tag)
            .unwrap_or_else(|| panic!("期望报错: {}", raw))
    }

    #[test]
    fn freedom_accepts_empty_null_and_full_valid() {
        // 非对象 settings 与空对象放行。
        assert!(freedom_settings_error(r#""x""#, &settings(r#""x""#), "t").is_none());
        assert!(freedom_settings_error(r#"{}"#, &settings(r#"{}"#), "t").is_none());
        // 各字段为 null 时跳过。
        let nulls = r#"{"domainStrategy":null,"userLevel":null,"fragment":null,"noises":null,"finalRules":null,"ipsBlocked":null}"#;
        assert!(freedom_settings_error(nulls, &settings(nulls), "t").is_none());
        // 完整合法配置。
        let full = r#"{
            "domainStrategy":"UseIPv4","targetStrategy":"UseIPv4","redirect":"127.0.0.1:8080",
            "userLevel":1,"proxyProtocol":2,
            "fragment":{"packets":"tlshello","length":"1-2","interval":3,"maxSplit":"2-4"},
            "noises":[{"type":"rand","packet":"abc","applyTo":"ip","delay":"1-3"}],
            "finalRules":[{"action":"block","logLevel":"info","delay":"1-2","blockDelay":3,
                          "network":["tcp","udp"],"ip":["1.1.1.1"],"port":80}],
            "ipsBlocked":["1.1.1.1","2.2.2.2"]
        }"#;
        assert!(freedom_settings_error(full, &settings(full), "t").is_none());
        // 字符串形式的 list 与字符串端口也合法。
        let loose = r#"{"ipsBlocked":"1.1.1.1","finalRules":[{"network":"tcp","ip":"1.1.1.1","port":"80"}]}"#;
        assert!(freedom_settings_error(loose, &settings(loose), "t").is_none());
    }

    #[test]
    fn freedom_rejects_top_level_string_and_uint32() {
        let e = err_of(r#"{"domainStrategy":123}"#, "mytag");
        assert!(
            e.contains("failed to build outbound config with tag mytag"),
            "{}",
            e
        );
        assert!(
            e.contains("FreedomConfig.domainStrategy of type string"),
            "{}",
            e
        );

        let e = err_of(r#"{"targetStrategy":true}"#, "t");
        assert!(
            e.contains("FreedomConfig.targetStrategy of type string"),
            "{}",
            e
        );

        let e = err_of(r#"{"redirect":[1]}"#, "t");
        assert!(e.contains("FreedomConfig.redirect of type string"), "{}", e);

        let e = err_of(r#"{"userLevel":"x"}"#, "t");
        assert!(
            e.contains("FreedomConfig.userLevel of type uint32"),
            "{}",
            e
        );

        let e = err_of(r#"{"proxyProtocol":-1}"#, "t");
        assert!(
            e.contains("FreedomConfig.proxyProtocol of type uint32"),
            "{}",
            e
        );
    }

    #[test]
    fn freedom_validates_fragment() {
        let e = err_of(r#"{"fragment":"x"}"#, "t");
        assert!(
            e.contains("FreedomConfig.fragment of type conf.Fragment"),
            "{}",
            e
        );

        let e = err_of(r#"{"fragment":{"packets":1}}"#, "t");
        assert!(
            e.contains("FreedomConfig.fragment.packets of type string"),
            "{}",
            e
        );

        let e = err_of(r#"{"fragment":{"length":"bad"}}"#, "t");
        assert!(e.contains("Invalid integer range"), "{}", e);

        let e = err_of(r#"{"fragment":{"interval":1.5}}"#, "t");
        assert!(e.contains("Invalid integer range"), "{}", e);

        let e = err_of(r#"{"fragment":{"maxSplit":[1]}}"#, "t");
        assert!(e.contains("Invalid integer range"), "{}", e);

        // 未知子字段忽略。
        assert!(freedom_settings_error(
            r#"{"fragment":{"unknown":1}}"#,
            &settings(r#"{"fragment":{"unknown":1}}"#),
            "t"
        )
        .is_none());
    }

    #[test]
    fn freedom_validates_noises() {
        let e = err_of(r#"{"noises":"x"}"#, "t");
        assert!(
            e.contains("FreedomConfig.noises of type []*conf.Noise"),
            "{}",
            e
        );

        // 数组元素非对象时跳过。
        assert!(freedom_settings_error(
            r#"{"noises":[123]}"#,
            &settings(r#"{"noises":[123]}"#),
            "t"
        )
        .is_none());

        let e = err_of(r#"{"noises":[{"type":1}]}"#, "t");
        assert!(
            e.contains("FreedomConfig.noises.0.type of type string"),
            "{}",
            e
        );

        let e = err_of(r#"{"noises":[{"delay":"bad"}]}"#, "t");
        assert!(e.contains("Invalid integer range"), "{}", e);

        // 多元素索引。
        let e = err_of(r#"{"noises":[{},{"applyTo":false}]}"#, "t");
        assert!(
            e.contains("FreedomConfig.noises.1.applyTo of type string"),
            "{}",
            e
        );
    }

    #[test]
    fn freedom_validates_final_rules() {
        let e = err_of(r#"{"finalRules":"x"}"#, "t");
        assert!(
            e.contains("FreedomConfig.finalRules of type []*conf.FreedomFinalRuleConfig"),
            "{}",
            e
        );

        let e = err_of(r#"{"finalRules":[{"action":1}]}"#, "t");
        assert!(
            e.contains("FreedomConfig.finalRules.0.action of type string"),
            "{}",
            e
        );

        let e = err_of(r#"{"finalRules":[{"logLevel":false}]}"#, "t");
        assert!(
            e.contains("FreedomConfig.finalRules.0.logLevel of type string"),
            "{}",
            e
        );

        let e = err_of(r#"{"finalRules":[{"delay":"x"}]}"#, "t");
        assert!(e.contains("Invalid integer range"), "{}", e);

        let e = err_of(r#"{"finalRules":[{"blockDelay":2.5}]}"#, "t");
        assert!(e.contains("Invalid integer range"), "{}", e);

        // network/ip 必须是字符串或字符串数组。
        let e = err_of(r#"{"finalRules":[{"network":123}]}"#, "t");
        assert!(e.contains("unknown format of a string list"), "{}", e);

        let e = err_of(r#"{"finalRules":[{"ip":{"a":1}}]}"#, "t");
        assert!(e.contains("unknown format of a string list"), "{}", e);

        // port：浮点与复合类型报错，字符串/整数放行。
        let e = err_of(r#"{"finalRules":[{"port":1.5}]}"#, "t");
        assert!(e.contains("invalid port: 1.5"), "{}", e);
        assert!(e.contains("cannot unmarshal number"), "{}", e);

        let e = err_of(r#"{"finalRules":[{"port":[80]}]}"#, "t");
        assert!(e.contains("invalid port: [80]"), "{}", e);
        assert!(
            e.contains("cannot unmarshal array into Go value of type uint32"),
            "{}",
            e
        );

        // 元素非对象：官方解 `FreedomFinalRuleConfig` 失败并报元素路径。
        let e = freedom_settings_error(
            r#"{"finalRules":[123]}"#,
            &settings(r#"{"finalRules":[123]}"#),
            "t",
        )
        .expect("应报错");
        assert!(
            e.contains("FreedomConfig.finalRules.0 of type conf.FreedomFinalRuleConfig"),
            "{e}"
        );
    }

    #[test]
    fn freedom_validates_ips_blocked_list() {
        let e = err_of(r#"{"ipsBlocked":123}"#, "t");
        assert!(e.contains("unknown format of a string list: 123"), "{}", e);

        let e = err_of(r#"{"ipsBlocked":{"a":1}}"#, "t");
        assert!(e.contains("unknown format of a string list"), "{}", e);

        // 字符串数组（含 null 元素）合法。
        let ok = r#"{"ipsBlocked":["1.1.1.1",null,"2.2.2.2"]}"#;
        assert!(freedom_settings_error(ok, &settings(ok), "t").is_none());
    }
}

#[cfg(test)]
mod proto_settings_tests {
    use super::*;

    fn settings(raw: &str) -> Node {
        parse(raw).expect("合法 JSON")
    }

    fn err(raw: &str, proto: &str, tag: &str) -> String {
        proto_settings_error(raw, &settings(raw), proto, tag)
            .unwrap_or_else(|| panic!("期望报错: {} / {}", proto, raw))
    }

    #[test]
    fn proto_unknown_and_non_object_settings() {
        // 未知协议直接放行。
        assert!(proto_settings_error(
            r#"{"vnext":[]}"#,
            &settings(r#"{"vnext":[]}"#),
            "unknown",
            "t"
        )
        .is_none());
        // settings 非对象放行。
        assert!(proto_settings_error(r#""x""#, &settings(r#""x""#), "vmess", "t").is_none());
    }

    #[test]
    fn proto_array_shape_errors() {
        let e = err(r#"{"vnext":"x"}"#, "vmess", "t");
        assert!(
            e.contains("VMessOutboundConfig.vnext of type []*conf.VMessOutboundTarget"),
            "{}",
            e
        );
        assert!(
            e.contains("failed to load outbound detour config for protocol vmess"),
            "{}",
            e
        );

        let e = err(r#"{"vnext":123}"#, "vless", "t");
        assert!(
            e.contains("VLessOutboundConfig.vnext of type []*conf.VLessOutboundVnext"),
            "{}",
            e
        );

        let e = err(r#"{"servers":{}}"#, "shadowsocks", "t");
        assert!(
            e.contains("ShadowsocksClientConfig.servers of type []*conf.ShadowsocksServerTarget"),
            "{}",
            e
        );

        let e = err(r#"{"servers":true}"#, "trojan", "t");
        assert!(
            e.contains("TrojanClientConfig.servers of type []*conf.TrojanServerTarget"),
            "{}",
            e
        );

        // 数组元素非对象。
        let e = err(r#"{"vnext":[123]}"#, "vmess", "t");
        assert!(
            e.contains("VMessOutboundConfig.vnext.0 of type conf.VMessOutboundTarget"),
            "{}",
            e
        );

        // 元素为 null 时解码期跳过、Build 期也跳过，最终放行。
        assert!(proto_settings_error(
            r#"{"vnext":[null]}"#,
            &settings(r#"{"vnext":[null]}"#),
            "vmess",
            "t"
        )
        .is_none());
    }

    #[test]
    fn proto_address_port_and_field_decode_errors() {
        // address 非字符串。
        let e = err(r#"{"vnext":[{"address":123,"port":443}]}"#, "vmess", "t");
        assert!(e.contains("invalid address: 123"), "{}", e);
        assert!(
            e.contains("cannot unmarshal number into Go value of type string"),
            "{}",
            e
        );

        // port 超出 uint16 / 负数。
        let e = err(r#"{"vnext":[{"address":"a","port":70000}]}"#, "vmess", "t");
        assert!(
            e.contains("VMessOutboundConfig.vnext.0.port of type uint16"),
            "{}",
            e
        );
        let e = err(
            r#"{"servers":[{"address":"a","port":-1}]}"#,
            "shadowsocks",
            "t",
        );
        assert!(
            e.contains("ShadowsocksClientConfig.servers.0.port of type uint16"),
            "{}",
            e
        );

        // shadowsocks method/password/email。
        let e = err(
            r#"{"servers":[{"address":"a","port":8388,"method":1}]}"#,
            "shadowsocks",
            "t",
        );
        assert!(e.contains("servers.0.method of type string"), "{}", e);
        let e = err(
            r#"{"servers":[{"address":"a","port":8388,"password":false}]}"#,
            "shadowsocks",
            "t",
        );
        assert!(e.contains("servers.0.password of type string"), "{}", e);
        let e = err(
            r#"{"servers":[{"address":"a","port":8388,"email":1}]}"#,
            "shadowsocks",
            "t",
        );
        assert!(e.contains("servers.0.email of type string"), "{}", e);

        // trojan password/email。
        let e = err(
            r#"{"servers":[{"address":"a","port":443,"password":1}]}"#,
            "trojan",
            "t",
        );
        assert!(e.contains("servers.0.password of type string"), "{}", e);
        let e = err(
            r#"{"servers":[{"address":"a","port":443,"email":false}]}"#,
            "trojan",
            "t",
        );
        assert!(e.contains("servers.0.email of type string"), "{}", e);

        // ss/trojan level 为 uint8。
        let e = err(
            r#"{"servers":[{"address":"a","port":8388,"level":256}]}"#,
            "shadowsocks",
            "t",
        );
        assert!(e.contains("servers.0.level of type uint8"), "{}", e);
        let e = err(
            r#"{"servers":[{"address":"a","port":443,"level":-1}]}"#,
            "trojan",
            "t",
        );
        assert!(e.contains("servers.0.level of type uint8"), "{}", e);
    }

    #[test]
    fn proto_build_address_missing() {
        // vmess 的 `Build` 先断言 users 数量，再判 address。
        let e = err(r#"{"vnext":[{}]}"#, "vmess", "t");
        assert!(
            e.contains("VMess vnext: \"users\" should have one and only one member"),
            "{}",
            e
        );
        let e = err(
            r#"{"vnext":[{"users":[{"id":"11111111-1111-1111-1111-111111111111"}]}]}"#,
            "vmess",
            "t",
        );
        assert!(e.contains("VMess vnext: \"address\" is not set"), "{}", e);
        assert!(
            e.contains("failed to build outbound handler for protocol vmess"),
            "{}",
            e
        );

        let e = err(r#"{"vnext":[{"address":null}]}"#, "vless", "t");
        assert!(e.contains("VLESS vnext: \"address\" is not set"), "{}", e);

        let e = err(r#"{"servers":[{}]}"#, "shadowsocks", "t");
        assert!(
            e.contains("Shadowsocks server address is not set."),
            "{}",
            e
        );

        let e = err(r#"{"servers":[{}]}"#, "trojan", "t");
        assert!(e.contains("Trojan server address is not set."), "{}", e);
    }

    #[test]
    fn proto_build_ss_trojan_port() {
        // ss/trojan 缺端口、端口为 0 或 null 均报 Build 期错误。
        let e = err(r#"{"servers":[{"address":"a"}]}"#, "shadowsocks", "t");
        assert!(e.contains("Invalid Shadowsocks port."), "{}", e);
        let e = err(
            r#"{"servers":[{"address":"a","port":0}]}"#,
            "shadowsocks",
            "t",
        );
        assert!(e.contains("Invalid Shadowsocks port."), "{}", e);
        let e = err(
            r#"{"servers":[{"address":"a","port":null}]}"#,
            "trojan",
            "t",
        );
        assert!(e.contains("Invalid Trojan port."), "{}", e);

        // vmess/vless 不校验端口，仅有地址即放行。
        assert!(proto_settings_error(
            r#"{"vnext":[{"address":"a","users":[{"id":"11111111-1111-1111-1111-111111111111"}]}]}"#,
            &settings(
                r#"{"vnext":[{"address":"a","users":[{"id":"11111111-1111-1111-1111-111111111111"}]}]}"#
            ),
            "vmess",
            "t"
        )
        .is_none());
        // vless `vnext` 成员没有 `users`：Build 期 members 数为 0，报「只有一个成员」。
        let e = proto_settings_error(
            r#"{"vnext":[{"address":"a"}]}"#,
            &settings(r#"{"vnext":[{"address":"a"}]}"#),
            "vless",
            "t",
        )
        .expect("缺 users 要报错");
        assert!(
            e.ends_with(
                "infra/conf: VLESS vnext: \"users\" should have one and only one member. Multiple members in \"users\" should use multiple VLESS outbounds and routing balancer instead"
            ),
            "{e}"
        );

        // ss 合法端口放行。
        assert!(proto_settings_error(
            r#"{"servers":[{"address":"a","port":8388}]}"#,
            &settings(r#"{"servers":[{"address":"a","port":8388}]}"#),
            "shadowsocks",
            "t"
        )
        .is_none());
    }

    #[test]
    fn proto_vmess_vless_users() {
        // users 非数组。
        let e = err(
            r#"{"vnext":[{"address":"a","port":443,"users":"x"}]}"#,
            "vmess",
            "t",
        );
        assert!(
            e.contains("VMessOutboundConfig.vnext.0.users of type []jsontext.Value"),
            "{}",
            e
        );

        // user 为 null / 非对象。
        let e = err(
            r#"{"vnext":[{"address":"a","port":443,"users":[null]}]}"#,
            "vmess",
            "t",
        );
        assert!(e.contains("common/uuid: invalid UUID: "), "{}", e);
        let e = err(
            r#"{"vnext":[{"address":"a","port":443,"users":[123]}]}"#,
            "vless",
            "t",
        );
        assert!(
            e.contains("cannot unmarshal number into Go value of type protocol.User"),
            "{}",
            e
        );
        assert!(e.contains("VLESS users: invalid user > "), "{}", e);

        // vmess user 字段类型。
        let e = err(
            r#"{"vnext":[{"address":"a","port":443,"users":[{"id":123}]}]}"#,
            "vmess",
            "t",
        );
        assert!(e.contains("VMessAccount.id of type string"), "{}", e);
        let e = err(
            r#"{"vnext":[{"address":"a","port":443,"users":[{"level":"x"}]}]}"#,
            "vmess",
            "t",
        );
        assert!(e.contains("User.level of type uint32"), "{}", e);
        let e = err(
            r#"{"vnext":[{"address":"a","port":443,"users":[{"security":1}]}]}"#,
            "vmess",
            "t",
        );
        assert!(e.contains("VMessAccount.security of type string"), "{}", e);
        let e = err(
            r#"{"vnext":[{"address":"a","port":443,"users":[{"experiments":false}]}]}"#,
            "vmess",
            "t",
        );
        assert!(
            e.contains("VMessAccount.experiments of type string"),
            "{}",
            e
        );

        // vless user 字段类型。
        let e = err(
            r#"{"vnext":[{"address":"a","port":443,"users":[{"id":123}]}]}"#,
            "vless",
            "t",
        );
        assert!(e.contains("Account.id of type string"), "{}", e);
        let e = err(
            r#"{"vnext":[{"address":"a","port":443,"users":[{"flow":1}]}]}"#,
            "vless",
            "t",
        );
        assert!(e.contains("Account.flow of type string"), "{}", e);
        let e = err(
            r#"{"vnext":[{"address":"a","port":443,"users":[{"encryption":false}]}]}"#,
            "vless",
            "t",
        );
        assert!(e.contains("Account.encryption of type string"), "{}", e);
        let e = err(
            r#"{"vnext":[{"address":"a","port":443,"users":[{"level":-1}]}]}"#,
            "vless",
            "t",
        );
        assert!(e.contains("User.level of type uint32"), "{}", e);

        // user id 为 null 报 UUID 错。
        let e = err(
            r#"{"vnext":[{"address":"a","port":443,"users":[{"id":null}]}]}"#,
            "vless",
            "t",
        );
        assert!(e.contains("common/uuid: invalid UUID: "), "{}", e);

        // 合法 user 放行。
        let vmess = r#"{"vnext":[{"address":"a","port":443,"users":[{"id":"u","level":1,"security":"auto","experiments":""}]}]}"#;
        assert!(proto_settings_error(vmess, &settings(vmess), "vmess", "t").is_none());
        let vless = r#"{"vnext":[{"address":"a","port":443,"users":[{"id":"u","level":1,"flow":"xtls-rprx-vision","encryption":"none"}]}]}"#;
        assert!(proto_settings_error(vless, &settings(vless), "vless", "t").is_none());
    }

    #[test]
    fn proto_vless_reverse_and_full_valid() {
        // vless reverse 非对象 / tag 非字符串。
        let e = err(r#"{"reverse":"x"}"#, "vless", "t");
        assert!(
            e.contains("VLessOutboundConfig.reverse of type conf.VLessReverseConfig"),
            "{}",
            e
        );
        // Go 的 `UnmarshalTypeError.Field` 回显**输入键**原文（`tag` 就报 `tag`）。
        let e = err(r#"{"reverse":{"tag":123}}"#, "vless", "t");
        assert!(
            e.contains("VLessOutboundConfig.reverse.tag of type string"),
            "{}",
            e
        );
        let e = err(r#"{"reverse":{"TAG":123}}"#, "vless", "t");
        assert!(
            e.contains("VLessOutboundConfig.reverse.TAG of type string"),
            "{}",
            e
        );
        // reverse 为 null 本身不报错（vnext 缺失仍按成员数断言，见官方 Build）。
        let e = err(r#"{"reverse":null}"#, "vless", "t");
        assert!(
            e.contains("VLESS settings: \"vnext\" should have one and only one member"),
            "{}",
            e
        );

        // 四协议完整合法配置。
        let vmess =
            r#"{"vnext":[{"address":"1.2.3.4","port":443,"users":[{"id":"u","level":0}]}]}"#;
        assert!(proto_settings_error(vmess, &settings(vmess), "vmess", "t").is_none());
        let vless = r#"{"vnext":[{"address":"1.2.3.4","port":443,"users":[{"id":"u","encryption":"none"}]}],"reverse":{"tag":"r"}}"#;
        assert!(proto_settings_error(vless, &settings(vless), "vless", "t").is_none());
        let ss = r#"{"servers":[{"address":"1.2.3.4","port":8388,"method":"aes-256-gcm","password":"p","email":"e","level":1}]}"#;
        assert!(proto_settings_error(ss, &settings(ss), "shadowsocks", "t").is_none());
        let trojan = r#"{"servers":[{"address":"1.2.3.4","port":443,"password":"p","email":"e","level":1}]}"#;
        assert!(proto_settings_error(trojan, &settings(trojan), "trojan", "t").is_none());
        // 未知字段忽略。
        let extra = r#"{"servers":[{"address":"a","port":443,"unknown":1}]}"#;
        assert!(proto_settings_error(extra, &settings(extra), "trojan", "t").is_none());
    }
}

#[cfg(test)]
mod dns_settings_tests {
    use super::*;

    fn settings(raw: &str) -> Node {
        parse(raw).expect("合法 JSON")
    }

    fn err(raw: &str, tag: &str) -> String {
        dns_settings_error(raw, &settings(raw), tag).unwrap_or_else(|| panic!("期望报错: {}", raw))
    }

    #[test]
    fn dns_accepts_empty_null_and_valid_groups() {
        // 非对象与空对象放行。
        assert!(dns_settings_error(r#""x""#, &settings(r#""x""#), "t").is_none());
        assert!(dns_settings_error(r#"{}"#, &settings(r#"{}"#), "t").is_none());
        // 基础标量字段合法。
        let base = r#"{
            "network":"tcp","address":"1.1.1.1","port":53,"userLevel":1,
            "rewriteNetwork":"udp","rewriteAddress":"2.2.2.2","rewritePort":5353
        }"#;
        assert!(dns_settings_error(base, &settings(base), "t").is_none());
        // null 字段放行。
        let nulls = r#"{"network":null,"address":null,"port":null,"userLevel":null,"nonIPQuery":null,"blockTypes":null,"rules":null}"#;
        assert!(dns_settings_error(nulls, &settings(nulls), "t").is_none());
        // legacy 组（nonIPQuery + blockTypes，无 rules）。
        let legacy = r#"{"nonIPQuery":"drop","blockTypes":[1,2]}"#;
        assert!(dns_settings_error(legacy, &settings(legacy), "t").is_none());
        // rules 组（无 legacy），qType 数字/范围、domain 字符串数组、action 大写。
        let rules = r#"{"rules":[{"action":"DIRECT","rCode":65535,"qType":"1-3","domain":["a.com","b.com"]}]}"#;
        assert!(dns_settings_error(rules, &settings(rules), "t").is_none());
        let rules2 = r#"{"rules":[{"action":"hijack","qType":28,"domain":"example.com"}]}"#;
        assert!(dns_settings_error(rules2, &settings(rules2), "t").is_none());
    }

    #[test]
    fn dns_rejects_scalar_field_types() {
        let e = err(r#"{"network":123}"#, "mytag");
        assert!(
            e.contains("failed to build outbound config with tag mytag"),
            "{}",
            e
        );
        assert!(
            e.contains("DNSOutboundConfig.network of type conf.Network"),
            "{}",
            e
        );

        let e = err(r#"{"rewriteNetwork":true}"#, "t");
        assert!(
            e.contains("DNSOutboundConfig.rewriteNetwork of type conf.Network"),
            "{}",
            e
        );

        let e = err(r#"{"address":123}"#, "t");
        assert!(e.contains("invalid address: 123"), "{}", e);
        let e = err(r#"{"rewriteAddress":[1]}"#, "t");
        assert!(e.contains("invalid address"), "{}", e);

        let e = err(r#"{"port":70000}"#, "t");
        assert!(e.contains("DNSOutboundConfig.port of type uint16"), "{}", e);
        let e = err(r#"{"rewritePort":"53"}"#, "t");
        assert!(
            e.contains("DNSOutboundConfig.rewritePort of type uint16"),
            "{}",
            e
        );

        let e = err(r#"{"userLevel":-1}"#, "t");
        assert!(
            e.contains("DNSOutboundConfig.userLevel of type uint32"),
            "{}",
            e
        );

        let e = err(r#"{"nonIPQuery":123}"#, "t");
        assert!(
            e.contains("DNSOutboundConfig.nonIPQuery of type string"),
            "{}",
            e
        );
    }

    #[test]
    fn dns_validates_block_types() {
        let e = err(r#"{"blockTypes":"x"}"#, "t");
        assert!(
            e.contains("DNSOutboundConfig.blockTypes of type []int32"),
            "{}",
            e
        );

        let e = err(r#"{"blockTypes":[1,"x"]}"#, "t");
        assert!(
            e.contains("DNSOutboundConfig.blockTypes.1 of type int32"),
            "{}",
            e
        );

        let e = err(r#"{"blockTypes":[1.5]}"#, "t");
        assert!(
            e.contains("DNSOutboundConfig.blockTypes.0 of type int32"),
            "{}",
            e
        );

        // null 元素与整数合法。
        let ok = r#"{"blockTypes":[null,1,2]}"#;
        assert!(dns_settings_error(ok, &settings(ok), "t").is_none());
    }

    #[test]
    fn dns_validates_rules_shape_and_fields() {
        let e = err(r#"{"rules":"x"}"#, "t");
        assert!(
            e.contains("DNSOutboundConfig.rules of type []*conf.DNSOutboundRuleConfig"),
            "{}",
            e
        );

        let e = err(r#"{"rules":[123]}"#, "t");
        assert!(
            e.contains("DNSOutboundConfig.rules.0 of type conf.DNSOutboundRuleConfig"),
            "{}",
            e
        );

        let e = err(r#"{"rules":[{"action":1}]}"#, "t");
        assert!(
            e.contains("DNSOutboundConfig.rules.0.action of type string"),
            "{}",
            e
        );

        let e = err(r#"{"rules":[{"rCode":"x"}]}"#, "t");
        assert!(
            e.contains("DNSOutboundConfig.rules.0.rCode of type uint32"),
            "{}",
            e
        );

        // qType 浮点 / 复合类型 / 非法字符串。
        let e = err(r#"{"rules":[{"qType":1.5}]}"#, "t");
        assert!(e.contains("invalid port: 1.5"), "{}", e);
        let e = err(r#"{"rules":[{"qType":[1]}]}"#, "t");
        assert!(e.contains("invalid port"), "{}", e);
        assert!(
            e.contains("cannot unmarshal array into Go value of type uint32"),
            "{}",
            e
        );
        let e = err(r#"{"rules":[{"qType":"A"}]}"#, "t");
        assert!(e.contains("invalid port: A"), "{}", e);

        // domain 必须是字符串或字符串数组。
        let e = err(r#"{"rules":[{"domain":123}]}"#, "t");
        assert!(e.contains("unknown format of a string list"), "{}", e);
        let e = err(r#"{"rules":[{"domain":[1]}]}"#, "t");
        assert!(e.contains("unknown format of a string list"), "{}", e);
        let e = err(r#"{"rules":[{"domain":{"a":1}}]}"#, "t");
        assert!(e.contains("unknown format of a string list"), "{}", e);

        // 规则元素为 null 跳过。
        let ok = r#"{"rules":[null]}"#;
        assert!(dns_settings_error(ok, &settings(ok), "t").is_none());
    }

    #[test]
    fn dns_build_legacy_rules_mutex_and_nonipquery_value() {
        // legacy 与 rules 互斥。
        let e = err(
            r#"{"nonIPQuery":"reject","rules":[{"action":"direct"}]}"#,
            "t",
        );
        assert!(
            e.contains("legacy nonIPQuery and blockTypes cannot be mixed with rules"),
            "{}",
            e
        );
        let e = err(r#"{"blockTypes":[],"rules":[{"action":"direct"}]}"#, "t");
        assert!(e.contains("cannot be mixed with rules"), "{}", e);

        // nonIPQuery 非法枚举值。
        let e = err(r#"{"nonIPQuery":"foo"}"#, "t");
        assert!(e.contains("unknown nonIPQuery: foo"), "{}", e);

        // 合法枚举值（含空串）放行。
        for v in ["", "reject", "drop", "skip"] {
            let raw = format!(r#"{{"nonIPQuery":"{v}"}}"#);
            assert!(
                dns_settings_error(&raw, &settings(&raw), "t").is_none(),
                "{}",
                raw
            );
        }
    }

    #[test]
    fn dns_build_rules_action_and_rcode() {
        // action 缺失 / 非法 / null 均报 unknown action。
        let e = err(r#"{"rules":[{}]}"#, "t");
        assert!(e.contains("unknown action: "), "{}", e);
        let e = err(r#"{"rules":[{"action":"block"}]}"#, "t");
        assert!(e.contains("unknown action: block"), "{}", e);
        let e = err(r#"{"rules":[{"action":null}]}"#, "t");
        assert!(e.contains("unknown action: "), "{}", e);

        // rCode 超 65535 在 Build 期报错（解码期按 uint32 放行）。
        let e = err(r#"{"rules":[{"action":"direct","rCode":70000}]}"#, "t");
        assert!(e.contains("rCode out of range: 70000"), "{}", e);

        // 合法 action 与 rCode 边界。
        let ok = r#"{"rules":[{"action":"return","rCode":65535},{"action":"drop","rCode":0}]}"#;
        assert!(dns_settings_error(ok, &settings(ok), "t").is_none());
    }
}

#[cfg(test)]
mod outbound_shape_tests {
    use super::*;

    fn settings(raw: &str) -> Node {
        parse(raw).expect("合法 JSON")
    }

    fn err(raw: &str, proto: &str, tag: &str) -> String {
        outbound_settings_shape_error(raw, &settings(raw), proto, tag)
            .unwrap_or_else(|| panic!("期望报错: {} / {}", proto, raw))
    }

    #[test]
    fn shape_loopback_fields() {
        // 官方 `LoopbackConfig{InboundTag string; Sniffing *SniffingConfig}`：
        // 字段类型错在 detour 阶段报 `Go struct field LoopbackConfig.<字段>`。
        let e = err(r#"{"inboundTag":{"a":null}}"#, "loopback", "lb");
        assert!(
            e.ends_with(
                "failed to load outbound detour config for protocol loopback > \
json: cannot unmarshal object into Go struct field LoopbackConfig.inboundTag of type string"
            ),
            "{e}"
        );
        let e = err(r#"{"inboundTag":5}"#, "loopback", "lb");
        assert!(
            e.ends_with("LoopbackConfig.inboundTag of type string"),
            "{e}"
        );
        let e = err(r#"{"sniffing":"x"}"#, "loopback", "lb");
        assert!(
            e.ends_with("LoopbackConfig.sniffing of type conf.SniffingConfig"),
            "{e}"
        );
        // 合法形态不拦：null 与字符串都放行。
        assert!(outbound_settings_shape_error(
            r#"{"inboundTag":"in","sniffing":null}"#,
            &settings(r#"{"inboundTag":"in","sniffing":null}"#),
            "loopback",
            "lb"
        )
        .is_none());
    }

    #[test]
    fn shape_unknown_proto_and_non_object() {
        assert!(
            outbound_settings_shape_error(r#"{}"#, &settings(r#"{}"#), "unknown", "t").is_none()
        );
        assert!(
            outbound_settings_shape_error(r#""x""#, &settings(r#""x""#), "wireguard", "t")
                .is_none()
        );
    }

    #[test]
    fn shape_wireguard_top_level_forms() {
        let e = err(r#"{"secretKey":123}"#, "wireguard", "mytag");
        assert!(
            e.contains("failed to build outbound config with tag mytag"),
            "{}",
            e
        );
        assert!(
            e.contains("WireGuardConfig.secretKey of type string"),
            "{}",
            e
        );

        let e = err(r#"{"noKernelTun":"yes"}"#, "wireguard", "t");
        assert!(
            e.contains("WireGuardConfig.noKernelTun of type bool"),
            "{}",
            e
        );

        let e = err(r#"{"address":"x"}"#, "wireguard", "t");
        assert!(
            e.contains("WireGuardConfig.address of type []string"),
            "{}",
            e
        );

        let e = err(r#"{"mtu":"1400"}"#, "wireguard", "t");
        assert!(e.contains("WireGuardConfig.mtu of type int32"), "{}", e);

        let e = err(r#"{"peers":{}}"#, "wireguard", "t");
        assert!(
            e.contains("WireGuardConfig.peers of type []*conf.WireGuardPeerConfig"),
            "{}",
            e
        );

        let e = err(r#"{"reserved":123}"#, "wireguard", "t");
        assert!(
            e.contains("WireGuardConfig.reserved of type []uint8"),
            "{}",
            e
        );

        let e = err(r#"{"remoteDNS":123}"#, "wireguard", "t");
        assert!(
            e.contains("WireGuardConfig.remoteDNS of type []string"),
            "{}",
            e
        );

        // 合法顶层字段（reserved 用空 base64，长度 0）。
        let ok = r#"{"secretKey":"k","noKernelTun":true,"address":["1.2.3.4/32"],"mtu":1420,"peers":[],"reserved":"","remoteDNS":["8.8.8.8"]}"#;
        assert!(outbound_settings_shape_error(ok, &settings(ok), "wireguard", "t").is_none());
    }

    #[test]
    fn shape_hysteria_masque_socks_http_forms() {
        // hysteria。
        let e = err(r#"{"version":"x"}"#, "hysteria", "t");
        assert!(
            e.contains("HysteriaClientConfig.version of type int32"),
            "{}",
            e
        );
        let e = err(r#"{"address":123}"#, "hysteria", "t");
        assert!(e.contains("invalid address: 123"), "{}", e);
        let e = err(r#"{"port":"443"}"#, "hysteria", "t");
        assert!(
            e.contains("HysteriaClientConfig.port of type uint16"),
            "{}",
            e
        );

        // masque。
        let e = err(r#"{"address":123}"#, "masque", "t");
        assert!(e.contains("invalid address"), "{}", e);
        let e = err(r#"{"port":"x"}"#, "masque", "t");
        assert!(
            e.contains("MasqueClientConfig.port of type uint16"),
            "{}",
            e
        );
        let e = err(r#"{"remoteDNS":123}"#, "masque", "t");
        assert!(
            e.contains("MasqueClientConfig.remoteDNS of type []string"),
            "{}",
            e
        );

        // socks / http 共用字段。
        for (proto, ty) in [("socks", "SocksClientConfig"), ("http", "HTTPClientConfig")] {
            let e = err(r#"{"address":123}"#, proto, "t");
            assert!(e.contains("invalid address"), "{}", e);
            let e = err(r#"{"port":"x"}"#, proto, "t");
            assert!(e.contains(&format!("{ty}.port of type uint16")), "{}", e);
            let e = err(r#"{"level":"x"}"#, proto, "t");
            assert!(e.contains(&format!("{ty}.level of type uint32")), "{}", e);
            let e = err(r#"{"email":1}"#, proto, "t");
            assert!(e.contains(&format!("{ty}.email of type string")), "{}", e);
            let e = err(r#"{"user":1}"#, proto, "t");
            assert!(e.contains(&format!("{ty}.user of type string")), "{}", e);
            let e = err(r#"{"pass":1}"#, proto, "t");
            assert!(e.contains(&format!("{ty}.pass of type string")), "{}", e);
            let e = err(r#"{"servers":{}}"#, proto, "t");
            assert!(
                e.contains(&format!("{ty}.servers of type []*conf.")),
                "{}",
                e
            );
        }
    }

    #[test]
    fn shape_wireguard_reserved_length() {
        // 纯数字数组长度非 0/3 在 Build 期报错。
        let e = err(r#"{"reserved":[1,2]}"#, "wireguard", "t");
        assert!(
            e.contains("\"reserved\" should be empty or 3 bytes"),
            "{}",
            e
        );
        assert!(
            e.contains("failed to build outbound handler for protocol wireguard"),
            "{}",
            e
        );

        // base64 字符串解码后长度非 0/3。
        let e = err(r#"{"reserved":"AA=="}"#, "wireguard", "t");
        assert!(e.contains("should be empty or 3 bytes"), "{}", e);

        // 合法：空数组、3 元素数组、空串、3 字节 base64。
        for raw in [
            r#"{"reserved":[]}"#,
            r#"{"reserved":[1,2,3]}"#,
            r#"{"reserved":""}"#,
            r#"{"reserved":"AAAA"}"#,
        ] {
            assert!(
                outbound_settings_shape_error(raw, &settings(raw), "wireguard", "t").is_none(),
                "{}",
                raw
            );
        }
        // null 跳过。
        assert!(outbound_settings_shape_error(
            r#"{"reserved":null}"#,
            &settings(r#"{"reserved":null}"#),
            "wireguard",
            "t"
        )
        .is_none());
    }

    #[test]
    fn shape_socks_http_servers_elements() {
        for (proto, ty, elem) in [
            ("socks", "SocksClientConfig", "SocksRemoteConfig"),
            ("http", "HTTPClientConfig", "HTTPRemoteConfig"),
        ] {
            // 元素非对象。
            let e = err(r#"{"servers":[123]}"#, proto, "t");
            assert!(
                e.contains(&format!("{ty}.servers.0 of type conf.{elem}")),
                "{}",
                e
            );

            // 元素字段类型。
            let e = err(r#"{"servers":[{"address":123}]}"#, proto, "t");
            assert!(e.contains("invalid address"), "{}", e);
            let e = err(r#"{"servers":[{"port":"x"}]}"#, proto, "t");
            assert!(
                e.contains(&format!("{ty}.servers.0.port of type uint16")),
                "{}",
                e
            );
            let e = err(r#"{"servers":[{"users":"x"}]}"#, proto, "t");
            assert!(
                e.contains(&format!("{ty}.servers.0.users of type []jsontext.Value")),
                "{}",
                e
            );

            // null 元素跳过；合法元素（不带 users，避开深度解析）。
            let ok = r#"{"servers":[null,{"address":"a","port":1080}]}"#.to_string();
            assert!(outbound_settings_shape_error(&ok, &settings(&ok), proto, "t").is_none());
        }
    }

    #[test]
    fn shape_wireguard_peers_address_reserved_elements() {
        let e = err(r#"{"peers":[{"publicKey":1}]}"#, "wireguard", "t");
        assert!(
            e.contains("WireGuardConfig.peers.0.publicKey of type string"),
            "{}",
            e
        );
        let e = err(r#"{"peers":[{"keepAlive":"x"}]}"#, "wireguard", "t");
        assert!(
            e.contains("WireGuardConfig.peers.0.keepAlive of type uint32"),
            "{}",
            e
        );
        let e = err(r#"{"peers":[{"allowedIPs":"x"}]}"#, "wireguard", "t");
        assert!(
            e.contains("WireGuardConfig.peers.0.allowedIPs of type []string"),
            "{}",
            e
        );
        let e = err(r#"{"peers":[{"endpoint":1}]}"#, "wireguard", "t");
        assert!(
            e.contains("WireGuardConfig.peers.0.endpoint of type string"),
            "{}",
            e
        );

        let e = err(r#"{"address":["ok",1]}"#, "wireguard", "t");
        assert!(
            e.contains("WireGuardConfig.address.1 of type string"),
            "{}",
            e
        );

        let e = err(r#"{"reserved":[1,"x"]}"#, "wireguard", "t");
        assert!(
            e.contains("WireGuardConfig.reserved.1 of type uint8"),
            "{}",
            e
        );

        // 合法 peers 与 address。
        let ok = r#"{
            "peers":[{"publicKey":"k","preSharedKey":"p","endpoint":"e","keepAlive":1,
                      "allowedIPs":["0.0.0.0/0"],"level":1,"email":"e"}],
            "address":["1.2.3.4/32"]
        }"#;
        assert!(outbound_settings_shape_error(ok, &settings(ok), "wireguard", "t").is_none());
    }

    #[test]
    fn shape_full_valid_configs() {
        let wg = r#"{
            "secretKey":"k","noKernelTun":true,"address":["1.2.3.4/32"],"mtu":1420,
            "peers":[{"publicKey":"k","endpoint":"e","allowedIPs":["0.0.0.0/0"]}],
            "reserved":[1,2,3],"remoteDNS":["8.8.8.8"]
        }"#;
        assert!(outbound_settings_shape_error(wg, &settings(wg), "wireguard", "t").is_none());

        // 顶层 address 简化形式，跳过 servers users 深度解析。
        let socks =
            r#"{"address":"1.2.3.4","port":1080,"level":1,"email":"e","user":"u","pass":"p"}"#;
        assert!(outbound_settings_shape_error(socks, &settings(socks), "socks", "t").is_none());
        let http = r#"{"address":"1.2.3.4","port":8080,"level":1,"user":"u","pass":"p"}"#;
        assert!(outbound_settings_shape_error(http, &settings(http), "http", "t").is_none());

        let hy = r#"{"version":1,"address":"1.2.3.4","port":443}"#;
        assert!(outbound_settings_shape_error(hy, &settings(hy), "hysteria", "t").is_none());
        let masque = r#"{"address":"1.2.3.4","port":443,"remoteDNS":["8.8.8.8"]}"#;
        assert!(outbound_settings_shape_error(masque, &settings(masque), "masque", "t").is_none());
    }
}

#[cfg(test)]
mod inbound_fields_tests {
    use super::*;

    /// 解析完整 inbound 对象，取其顶层字段切片。
    fn inbound_fields(raw: &str) -> Vec<Field> {
        let root = parse(raw).expect("合法 JSON");
        match root.kind {
            Kind::Object(f) => f,
            _ => panic!("inbound 根必须是对象"),
        }
    }

    fn err(raw: &str, proto: &str, tag: &str) -> String {
        let fields = inbound_fields(raw);
        inbound_settings_fields_error(raw, &fields, tag, proto)
            .unwrap_or_else(|| panic!("期望报错: {} / {}", proto, raw))
    }

    fn ok(raw: &str, proto: &str) -> bool {
        let fields = inbound_fields(raw);
        inbound_settings_fields_error(raw, &fields, "t", proto).is_none()
    }

    #[test]
    fn inbound_missing_or_non_object_settings_and_other_proto() {
        // 无 settings 字段。
        assert!(ok(r#"{"protocol":"vmess"}"#, "vmess"));
        // settings 非对象。
        assert!(ok(r#"{"protocol":"vmess","settings":"x"}"#, "vmess"));
        // 其他协议走 match 兜底，形状合法即放行。
        assert!(ok(
            r#"{"protocol":"socks","settings":{"users":[]}}"#,
            "socks"
        ));
        assert!(ok(r#"{"protocol":"unknown","settings":{}}"#, "unknown"));
    }

    #[test]
    fn inbound_vless_vmess_decryption() {
        // decryption 为 null：Build 期提示必须显式 none。
        let e = err(
            r#"{"protocol":"vless","tag":"in1","settings":{"decryption":null}}"#,
            "vless",
            "in1",
        );
        assert!(
            e.contains("failed to build inbound config with tag in1"),
            "{}",
            e
        );
        assert!(
            e.contains("please add/set \"decryption\":\"none\""),
            "{}",
            e
        );
        assert!(
            e.contains("failed to build inbound handler for protocol vless"),
            "{}",
            e
        );

        // vmess 分支同样复用该提示（实现不区分协议）。
        let e = err(
            r#"{"protocol":"vmess","settings":{"decryption":null}}"#,
            "vmess",
            "t",
        );
        assert!(
            e.contains("please add/set \"decryption\":\"none\""),
            "{}",
            e
        );

        // decryption 非字符串：解码期类型错。
        let e = err(
            r#"{"protocol":"vless","settings":{"decryption":123}}"#,
            "vless",
            "t",
        );
        assert!(
            e.contains("VLessInboundConfig.decryption of type string"),
            "{}",
            e
        );

        // 合法字符串与字段缺失均放行。
        assert!(ok(
            r#"{"protocol":"vless","settings":{"decryption":"none"}}"#,
            "vless"
        ));
        assert!(ok(
            r#"{"protocol":"vmess","settings":{"decryption":"none"}}"#,
            "vmess"
        ));
        assert!(ok(
            r#"{"protocol":"vmess","settings":{"clients":[]}}"#,
            "vmess"
        ));
    }

    #[test]
    fn inbound_vless_vmess_clients_id() {
        // id 为 null：UUID 错。
        let e = err(
            r#"{"protocol":"vless","settings":{"clients":[{"id":null}]}}"#,
            "vless",
            "t",
        );
        assert!(e.contains("common/uuid: invalid UUID: "), "{}", e);

        // vless id 非字符串。
        let e = err(
            r#"{"protocol":"vless","settings":{"clients":[{"id":123}]}}"#,
            "vless",
            "t",
        );
        assert!(e.contains("VLESS users: invalid user"), "{}", e);
        assert!(e.contains("Account.id of type string"), "{}", e);

        // vmess id 非字符串（同时触发弃用提示，仅入队不影响结果）。
        let e = err(
            r#"{"protocol":"vmess","settings":{"clients":[{"id":false}]}}"#,
            "vmess",
            "t",
        );
        assert!(e.contains("invalid VMess user"), "{}", e);
        assert!(e.contains("VMessAccount.id of type string"), "{}", e);

        // vmess id 为 null。
        let e = err(
            r#"{"protocol":"vmess","settings":{"clients":[{"id":null}]}}"#,
            "vmess",
            "t",
        );
        assert!(e.contains("common/uuid: invalid UUID: "), "{}", e);

        // 合法 id 字符串放行（不校验 UUID 格式）。
        assert!(ok(
            r#"{"protocol":"vless","settings":{"clients":[{"id":"u"}],"decryption":"none"}}"#,
            "vless"
        ));
        assert!(ok(
            r#"{"protocol":"vmess","settings":{"clients":[{"id":"u"}]}}"#,
            "vmess"
        ));

        // 缺 `id` 键：官方 handler 层报 `invalid UUID: `。
        let e = err(
            r#"{"protocol":"vless","settings":{"clients":[{"email":"x"}]}}"#,
            "vless",
            "t",
        );
        assert!(e.contains("common/uuid: invalid UUID: "), "{}", e);
        // 非对象元素：官方报 `Go value of type protocol.User`。
        let e = err(
            r#"{"protocol":"vless","settings":{"clients":[123]}}"#,
            "vless",
            "t",
        );
        assert!(e.contains("into Go value of type protocol.User"), "{}", e);
    }

    #[test]
    fn inbound_trojan_and_shadowsocks() {
        // trojan clients[].password 非字符串（前置 settings_shape_error 覆盖，入口集成断言）。
        let e = err(
            r#"{"protocol":"trojan","settings":{"clients":[{"password":123}]}}"#,
            "trojan",
            "t",
        );
        assert!(
            e.contains("TrojanServerConfig.clients.0.password of type string"),
            "{}",
            e
        );

        // shadowsocks 顶层 method/password（本函数独有，数组元素字段由前置校验）。
        let e = err(
            r#"{"protocol":"shadowsocks","settings":{"method":123}}"#,
            "shadowsocks",
            "t",
        );
        assert!(
            e.contains("ShadowsocksServerConfig.method of type string"),
            "{}",
            e
        );
        let e = err(
            r#"{"protocol":"shadowsocks","settings":{"password":false}}"#,
            "shadowsocks",
            "t",
        );
        assert!(
            e.contains("ShadowsocksServerConfig.password of type string"),
            "{}",
            e
        );

        // ss network 非法列表（前置 strlist 校验，入口集成断言）。
        let e = err(
            r#"{"protocol":"shadowsocks","settings":{"network":123}}"#,
            "shadowsocks",
            "t",
        );
        assert!(e.contains("unknown format of a string list"), "{}", e);

        // 合法 ss 顶层字段。
        assert!(ok(
            r#"{"protocol":"shadowsocks","settings":{"method":"aes-256-gcm","password":"p","network":["tcp","udp"]}}"#,
            "shadowsocks"
        ));
        assert!(ok(
            r#"{"protocol":"shadowsocks","settings":{"network":"tcp"}}"#,
            "shadowsocks"
        ));
    }

    #[test]
    fn inbound_full_valid_configs() {
        let vless = r#"{
            "protocol":"vless","tag":"in1",
            "settings":{"decryption":"none","clients":[{"id":"u"}],
                        "fallbacks":[],"flow":"xtls-rprx-vision","testseed":[1]}
        }"#;
        assert!(ok(vless, "vless"));

        let vmess = r#"{
            "protocol":"vmess","tag":"in2",
            "settings":{"clients":[{"id":"u"}],"users":[],"default":{}}
        }"#;
        assert!(ok(vmess, "vmess"));

        let trojan = r#"{
            "protocol":"trojan",
            "settings":{"clients":[{"password":"p","email":"e","flow":"f","level":1}],
                        "users":[],"fallbacks":[]}
        }"#;
        assert!(ok(trojan, "trojan"));

        let ss = r#"{
            "protocol":"shadowsocks",
            "settings":{"method":"m","password":"p","network":["tcp"],
                        "clients":[{"method":"m","password":"p","address":"a","email":"e","level":1,"port":8388}]}
        }"#;
        assert!(ok(ss, "shadowsocks"));
    }
}

#[cfg(test)]
mod settings_shape_tests {
    use super::*;

    /// raw 直接是 settings 对象文本，取其字段切片。
    fn fields(raw: &str) -> Vec<Field> {
        let root = parse(raw).expect("合法 JSON");
        match root.kind {
            Kind::Object(f) => f,
            _ => panic!("settings 根必须是对象"),
        }
    }

    fn err(raw: &str, proto: &str) -> String {
        let f = fields(raw);
        settings_shape_error(raw, &f, proto, "HEAD> ", "DETOUR> ")
            .unwrap_or_else(|| panic!("期望报错: {} / {}", proto, raw))
    }

    fn ok(raw: &str, proto: &str) -> bool {
        let f = fields(raw);
        settings_shape_error(raw, &f, proto, "HEAD> ", "DETOUR> ").is_none()
    }

    #[test]
    fn shape_unknown_proto_and_null_fields() {
        // 未知协议直接放行。
        assert!(ok(r#"{"users":"x"}"#, "unknown"));
        // 各协议字段为 null 时跳过。
        assert!(ok(
            r#"{"users":null,"clients":null,"default":null}"#,
            "vmess"
        ));
        assert!(ok(r#"{"network":null}"#, "shadowsocks"));
    }

    #[test]
    fn shape_vmess_vless() {
        let e = err(r#"{"users":"x"}"#, "vmess");
        assert!(
            e.contains("VMessInboundConfig.users of type []jsontext.Value"),
            "{}",
            e
        );
        let e = err(r#"{"default":123}"#, "vmess");
        assert!(
            e.contains("VMessInboundConfig.default of type conf.VMessDefaultConfig"),
            "{}",
            e
        );

        let e = err(r#"{"clients":{}}"#, "vless");
        assert!(
            e.contains("VLessInboundConfig.clients of type []jsontext.Value"),
            "{}",
            e
        );
        let e = err(r#"{"fallbacks":"x"}"#, "vless");
        assert!(
            e.contains("VLessInboundConfig.fallbacks of type []*conf.VLessInboundFallback"),
            "{}",
            e
        );
        let e = err(r#"{"flow":123}"#, "vless");
        assert!(
            e.contains("VLessInboundConfig.flow of type string"),
            "{}",
            e
        );
        let e = err(r#"{"testseed":"x"}"#, "vless");
        assert!(
            e.contains("VLessInboundConfig.testseed of type []uint32"),
            "{}",
            e
        );
        // testseed 元素类型错（无 Go struct field 前缀）。
        let e = err(r#"{"testseed":[1,"x"]}"#, "vless");
        assert!(
            e.contains("VLessInboundConfig.testseed.1 of type uint32"),
            "{}",
            e
        );

        assert!(ok(r#"{"users":[],"clients":[],"default":{}}"#, "vmess"));
        assert!(ok(
            r#"{"users":[],"clients":[],"fallbacks":[],"flow":"xtls-rprx-vision","testseed":[1,2]}"#,
            "vless"
        ));
    }

    #[test]
    fn shape_trojan() {
        let e = err(r#"{"users":"x"}"#, "trojan");
        assert!(
            e.contains("TrojanServerConfig.users of type []jsontext.Value"),
            "{}",
            e
        );
        let e = err(r#"{"clients":{}}"#, "trojan");
        assert!(
            e.contains("TrojanServerConfig.clients of type []*conf.TrojanUserConfig"),
            "{}",
            e
        );
        let e = err(r#"{"fallbacks":123}"#, "trojan");
        assert!(
            e.contains("TrojanServerConfig.fallbacks of type []*conf.TrojanInboundFallback"),
            "{}",
            e
        );

        // clients 元素字段。
        let e = err(r#"{"clients":[{"password":1}]}"#, "trojan");
        assert!(
            e.contains("TrojanServerConfig.clients.0.password of type string"),
            "{}",
            e
        );
        let e = err(r#"{"clients":[{"email":false}]}"#, "trojan");
        assert!(
            e.contains("TrojanServerConfig.clients.0.email of type string"),
            "{}",
            e
        );
        let e = err(r#"{"clients":[{"flow":1}]}"#, "trojan");
        assert!(
            e.contains("TrojanServerConfig.clients.0.flow of type string"),
            "{}",
            e
        );
        let e = err(r#"{"clients":[{"level":"x"}]}"#, "trojan");
        assert!(
            e.contains("TrojanServerConfig.clients.0.level of type uint8"),
            "{}",
            e
        );

        assert!(ok(
            r#"{"users":[],"clients":[{"password":"p","email":"e","flow":"f","level":1}],"fallbacks":[]}"#,
            "trojan"
        ));
    }

    #[test]
    fn shape_shadowsocks() {
        let e = err(r#"{"users":"x"}"#, "shadowsocks");
        assert!(
            e.contains("ShadowsocksServerConfig.users of type []*conf.ShadowsocksUserConfig"),
            "{}",
            e
        );
        let e = err(r#"{"clients":{}}"#, "shadowsocks");
        assert!(
            e.contains("ShadowsocksServerConfig.clients of type []*conf.ShadowsocksUserConfig"),
            "{}",
            e
        );
        let e = err(r#"{"network":123}"#, "shadowsocks");
        assert!(e.contains("unknown format of a string list: 123"), "{}", e);

        // users 元素字段。
        let e = err(r#"{"users":[{"method":1}]}"#, "shadowsocks");
        assert!(
            e.contains("ShadowsocksServerConfig.users.0.method of type string"),
            "{}",
            e
        );
        let e = err(r#"{"users":[{"password":false}]}"#, "shadowsocks");
        assert!(
            e.contains("ShadowsocksServerConfig.users.0.password of type string"),
            "{}",
            e
        );
        let e = err(r#"{"users":[{"address":1}]}"#, "shadowsocks");
        assert!(
            e.contains("ShadowsocksServerConfig.users.0.address of type string"),
            "{}",
            e
        );
        let e = err(r#"{"users":[{"email":1}]}"#, "shadowsocks");
        assert!(
            e.contains("ShadowsocksServerConfig.users.0.email of type string"),
            "{}",
            e
        );
        let e = err(r#"{"users":[{"level":"x"}]}"#, "shadowsocks");
        assert!(
            e.contains("ShadowsocksServerConfig.users.0.level of type uint8"),
            "{}",
            e
        );
        let e = err(r#"{"users":[{"port":"x"}]}"#, "shadowsocks");
        assert!(
            e.contains("ShadowsocksServerConfig.users.0.port of type uint16"),
            "{}",
            e
        );

        // clients 元素字段。
        let e = err(r#"{"clients":[{"method":1}]}"#, "shadowsocks");
        assert!(
            e.contains("ShadowsocksServerConfig.clients.0.method of type string"),
            "{}",
            e
        );

        assert!(ok(
            r#"{"network":["tcp","udp"],"users":[{"method":"m","password":"p","address":"a","email":"e","level":1,"port":8388}],"clients":[]}"#,
            "shadowsocks"
        ));
    }

    #[test]
    fn shape_socks_http() {
        for (proto, ty, acct) in [
            ("socks", "SocksServerConfig", "SocksAccount"),
            ("http", "HTTPServerConfig", "HTTPAccount"),
        ] {
            let e = err(r#"{"users":"x"}"#, proto);
            assert!(
                e.contains(&format!("{ty}.users of type []jsontext.Value")),
                "{}",
                e
            );
            let e = err(r#"{"accounts":{}}"#, proto);
            assert!(
                e.contains(&format!("{ty}.accounts of type []*conf.{acct}")),
                "{}",
                e
            );

            // accounts 元素。
            let e = err(r#"{"accounts":[{"user":1}]}"#, proto);
            assert!(
                e.contains(&format!("{ty}.accounts.0.user of type string")),
                "{}",
                e
            );
            let e = err(r#"{"accounts":[{"pass":false}]}"#, proto);
            assert!(
                e.contains(&format!("{ty}.accounts.0.pass of type string")),
                "{}",
                e
            );
        }

        // socks 独有标量。
        let e = err(r#"{"auth":123}"#, "socks");
        assert!(e.contains("SocksServerConfig.auth of type string"), "{}", e);
        let e = err(r#"{"udp":"yes"}"#, "socks");
        assert!(e.contains("SocksServerConfig.udp of type bool"), "{}", e);
        let e = err(r#"{"ip":123}"#, "socks");
        assert!(e.contains("SocksServerConfig.ip of type string"), "{}", e);
        let e = err(r#"{"userLevel":"x"}"#, "socks");
        assert!(
            e.contains("SocksServerConfig.userLevel of type uint32"),
            "{}",
            e
        );

        // http 独有标量。
        let e = err(r#"{"allowTransparent":"yes"}"#, "http");
        assert!(
            e.contains("HTTPServerConfig.allowTransparent of type bool"),
            "{}",
            e
        );
        let e = err(r#"{"userLevel":"x"}"#, "http");
        assert!(
            e.contains("HTTPServerConfig.userLevel of type uint32"),
            "{}",
            e
        );

        assert!(ok(
            r#"{"users":[],"accounts":[{"user":"u","pass":"p"}],"auth":"noauth","udp":true,"ip":"127.0.0.1","userLevel":1}"#,
            "socks"
        ));
        assert!(ok(
            r#"{"users":[],"accounts":[{"user":"u","pass":"p"}],"allowTransparent":false,"userLevel":1}"#,
            "http"
        ));
    }

    #[test]
    fn shape_dokodemo() {
        let e = err(r#"{"address":123}"#, "dokodemo-door");
        assert!(e.contains("invalid address: 123"), "{}", e);
        assert!(
            e.contains("cannot unmarshal number into Go value of type string"),
            "{}",
            e
        );
        let e = err(r#"{"port":"x"}"#, "dokodemo-door");
        assert!(e.contains("DokodemoConfig.port of type uint16"), "{}", e);
        let e = err(r#"{"network":123}"#, "dokodemo-door");
        assert!(e.contains("unknown format of a string list"), "{}", e);
        let e = err(r#"{"allowedNetwork":123}"#, "dokodemo-door");
        assert!(e.contains("unknown format of a string list"), "{}", e);
        let e = err(r#"{"followRedirect":"yes"}"#, "dokodemo-door");
        assert!(
            e.contains("DokodemoConfig.followRedirect of type bool"),
            "{}",
            e
        );
        let e = err(r#"{"userLevel":"x"}"#, "dokodemo-door");
        assert!(
            e.contains("DokodemoConfig.userLevel of type uint32"),
            "{}",
            e
        );

        // portMap 是 map，子字段值必须为字符串。
        let e = err(r#"{"portMap":{"80":"http","bad":123}}"#, "dokodemo-door");
        assert!(
            e.contains("DokodemoConfig.portMap.bad of type string"),
            "{}",
            e
        );

        // 合法配置（portMap 全字符串值）。
        assert!(ok(
            r#"{"address":"1.2.3.4","port":80,"portMap":{"80":"http"},"network":["tcp"],"allowedNetwork":["tcp","udp"],"followRedirect":true,"userLevel":1}"#,
            "dokodemo-door"
        ));
    }

    #[test]
    fn shape_tun() {
        let e = err(r#"{"name":123}"#, "tun");
        assert!(e.contains("TunConfig.name of type string"), "{}", e);
        let e = err(r#"{"desc":123}"#, "tun");
        assert!(e.contains("TunConfig.desc of type string"), "{}", e);
        let e = err(r#"{"mtu":"x"}"#, "tun");
        assert!(e.contains("TunConfig.mtu of type uint32"), "{}", e);
        let e = err(r#"{"gateway":"x"}"#, "tun");
        assert!(e.contains("TunConfig.gateway of type []string"), "{}", e);
        let e = err(r#"{"dns":{}}"#, "tun");
        assert!(e.contains("TunConfig.dns of type []string"), "{}", e);
        let e = err(r#"{"userLevel":"x"}"#, "tun");
        assert!(e.contains("TunConfig.userLevel of type uint32"), "{}", e);
        let e = err(r#"{"autoSystemRoutingTable":123}"#, "tun");
        assert!(
            e.contains("TunConfig.autoSystemRoutingTable of type []string"),
            "{}",
            e
        );
        let e = err(r#"{"autoOutboundsInterface":123}"#, "tun");
        assert!(
            e.contains("TunConfig.autoOutboundsInterface of type string"),
            "{}",
            e
        );
        let e = err(r#"{"autoSystemDnsToGateway":"yes"}"#, "tun");
        assert!(
            e.contains("TunConfig.autoSystemDnsToGateway of type bool"),
            "{}",
            e
        );
        let e = err(r#"{"autoSystemWfpBlockLeak":{}}"#, "tun");
        assert!(
            e.contains("TunConfig.autoSystemWfpBlockLeak of type []string"),
            "{}",
            e
        );

        assert!(ok(
            r#"{"name":"tun0","desc":"d","mtu":1500,"gateway":["10.0.0.1"],"dns":["1.1.1.1"],"userLevel":1,"autoSystemRoutingTable":[],"autoOutboundsInterface":"eth0","autoSystemDnsToGateway":true,"autoSystemWfpBlockLeak":[]}"#,
            "tun"
        ));
    }
}

#[cfg(test)]
mod inbound_build_tests {
    use super::*;

    /// 把单个 inbound 对象包成完整配置 `{"inbounds":[...]}`。
    fn wrap(inbound: &str) -> String {
        format!(r#"{{"inbounds":[{inbound}]}}"#)
    }

    fn err(inbound: &str) -> String {
        let raw = wrap(inbound);
        inbound_build_error(&raw).unwrap_or_else(|| panic!("期望报错: {}", raw))
    }

    fn ok(inbound: &str) -> bool {
        let raw = wrap(inbound);
        inbound_build_error(&raw).is_none()
    }

    #[test]
    fn inbound_empty_and_non_array() {
        // 完整配置层面：无 inbounds、inbounds 非数组、元素非对象均放行。
        assert!(inbound_build_error(r#"{}"#).is_none());
        assert!(inbound_build_error(r#"{"inbounds":"x"}"#).is_none());
        assert!(inbound_build_error(r#"{"inbounds":[123]}"#).is_none());
    }

    #[test]
    fn inbound_missing_port() {
        // 无 listen：AnyIP 文案，带 tag。
        let e = err(r#"{"protocol":"socks","tag":"in1"}"#);
        assert!(
            e.contains("failed to build inbound config with tag in1"),
            "{}",
            e
        );
        assert!(e.contains("Listen on AnyIP but no Port(s) set"), "{}", e);

        // 有 listen：指定 IP 文案。
        let e = err(r#"{"protocol":"socks","tag":"in2","listen":"127.0.0.1"}"#);
        assert!(e.contains("Listen on specific ip without port"), "{}", e);

        // port 为 null 视为缺失。
        let e = err(r#"{"protocol":"socks","port":null}"#);
        assert!(e.contains("Listen on AnyIP but no Port(s) set"), "{}", e);

        // tun 协议跳过端口检查。
        assert!(ok(r#"{"protocol":"tun","tag":"t","settings":{}}"#));
        // 有端口即通过该检查。
        assert!(ok(
            r#"{"protocol":"socks","tag":"t","port":1080,"settings":{"auth":"noauth","udp":true}}"#
        ));
    }

    #[test]
    fn inbound_stream_errors_propagate() {
        let e = err(r#"{"protocol":"socks","port":1080,"streamSettings":{"network":"http"}}"#);
        assert!(e.contains("HTTP transport"), "{}", e);
        assert!(e.contains("failed to build inbound config"), "{}", e);

        let e = err(r#"{"protocol":"socks","port":1080,"streamSettings":{"network":"quic"}}"#);
        assert!(e.contains("QUIC transport"), "{}", e);

        let e = err(r#"{"protocol":"socks","port":1080,"streamSettings":{"network":"foo"}}"#);
        assert!(e.contains("unknown transport protocol: foo"), "{}", e);

        // reality 仅允许 RAW/XHTTP/gRPC。
        let e = err(
            r#"{"protocol":"vless","port":443,"streamSettings":{"security":"reality","network":"ws"}}"#,
        );
        assert!(
            e.contains("REALITY only supports RAW, XHTTP and gRPC"),
            "{}",
            e
        );
    }

    #[test]
    fn inbound_protocol_missing_and_settings_error() {
        // protocol 为 null / 缺失：unknown config id。
        let e = err(r#"{"protocol":null,"port":1080}"#);
        assert!(e.contains("unknown config id: "), "{}", e);
        let e = err(r#"{"port":1080}"#);
        assert!(e.contains("unknown config id: "), "{}", e);

        // inbound settings 字段错误透传。
        let e = err(r#"{"protocol":"vless","port":443,"settings":{"decryption":null}}"#);
        assert!(
            e.contains("please add/set \"decryption\":\"none\""),
            "{}",
            e
        );
    }

    #[test]
    fn inbound_xdrive_and_masque_protocol_restriction() {
        // xdrive 仅允许 VLESS。
        let e = err(r#"{"protocol":"socks","port":1080,"streamSettings":{"network":"xdrive"}}"#);
        assert!(
            e.contains("the xdrive transport can only be used by VLESS"),
            "{}",
            e
        );
        // VLESS 侧还要求 mlkem 形式的 decryption，这里只验证协议限制不误伤 VLESS。
        let e = err(r#"{"protocol":"vless","port":443,"streamSettings":{"network":"xdrive"}}"#);
        assert!(
            !e.contains("the xdrive transport can only be used by VLESS"),
            "{}",
            e
        );

        // masque 的协议限制不在这一层抢跑：官方要先把 streamSettings 里的 warp 解完，
        // 由 `confpb::build_inbound` 按 build 顺序报错，所以这里两种协议都放行。
        // VLESS 侧先撞上缺 decryption；masque 侧留给 handler 的 address 校验。
        let e = err(r#"{"protocol":"vless","port":443,"streamSettings":{"network":"masque"}}"#);
        assert!(
            e.contains("please add/set \"decryption\":\"none\""),
            "{}",
            e
        );
        assert!(ok(
            r#"{"protocol":"masque","port":443,"streamSettings":{"network":"masque"}}"#
        ));
        assert!(ok(
            r#"{"protocol":"masque","port":443,"streamSettings":{"network":"masque"}}"#
        ));
    }

    #[test]
    fn inbound_settings_wrong_type_and_valid() {
        // settings 非对象：按协议 Go 类型报错。
        let e = err(r#"{"protocol":"socks","port":1080,"settings":"x"}"#);
        assert!(
            e.contains("cannot unmarshal string into Go value of type conf.SocksServerConfig"),
            "{}",
            e
        );

        // settings 为 null 放行。
        assert!(ok(r#"{"protocol":"socks","port":1080,"settings":null}"#));

        // 合法 vless inbound（decryption + clients）。
        let vless = r#"{
            "protocol":"vless","tag":"in","port":443,
            "settings":{"decryption":"none","clients":[{"id":"u"}]},
            "streamSettings":{"network":"tcp"}
        }"#;
        assert!(ok(vless));

        // 合法 socks inbound。
        let socks = r#"{"protocol":"socks","tag":"s","port":1080,"settings":{"auth":"noauth","udp":true,"userLevel":1}}"#;
        assert!(ok(socks));
    }

    #[test]
    fn inbound_settings_errors_follow_json_order() {
        // 官方按 JSON 文档顺序逐字段解码、遇错即停；`clients` 在前就先报它的元素列，
        // `address` 在前就先报它。字段表顺序不能替代文档顺序。
        let e = err(
            r#"{"protocol":"masque","port":443,"settings":{"clients":[{"email":true,"pass":"p1"}],"address":-1}}"#,
        );
        assert!(
            e.contains("MasqueServerConfig.clients.0.email of type string"),
            "{}",
            e
        );
        let e = err(
            r#"{"protocol":"masque","port":443,"settings":{"address":-1,"clients":[{"email":true,"pass":"p1"}]}}"#,
        );
        assert!(
            e.contains("MasqueServerConfig.address of type []string"),
            "{}",
            e
        );
        // accounts 元素不是对象时同样按出现顺序抢在后续顶层字段前面。
        let e = err(r#"{"protocol":"socks","port":1080,"settings":{"accounts":[1],"auth":2}}"#);
        assert!(
            e.contains("SocksServerConfig.accounts.0 of type conf.SocksAccount"),
            "{}",
            e
        );
    }
}

#[cfg(test)]
mod outbound_build_tests {
    use super::*;

    /// 把单个 outbound 对象包成完整配置 `{"outbounds":[...]}`。
    fn wrap(outbound: &str) -> String {
        format!(r#"{{"outbounds":[{outbound}]}}"#)
    }

    fn err(outbound: &str) -> String {
        let raw = wrap(outbound);
        outbound_settings_error(&raw).unwrap_or_else(|| panic!("期望报错: {}", raw))
    }

    fn ok(outbound: &str) -> bool {
        let raw = wrap(outbound);
        outbound_settings_error(&raw).is_none()
    }

    #[test]
    fn outbound_empty_and_non_array() {
        assert!(outbound_settings_error(r#"{}"#).is_none());
        assert!(outbound_settings_error(r#"{"outbounds":"x"}"#).is_none());
        assert!(outbound_settings_error(r#"{"outbounds":[123]}"#).is_none());
    }

    #[test]
    fn outbound_stream_errors_propagate() {
        let e = err(r#"{"protocol":"freedom","tag":"t","streamSettings":{"network":"http"}}"#);
        assert!(e.contains("HTTP transport"), "{}", e);
        assert!(
            e.contains("failed to build stream settings for outbound detour"),
            "{}",
            e
        );

        let e = err(r#"{"protocol":"freedom","streamSettings":{"network":"quic"}}"#);
        assert!(e.contains("QUIC transport"), "{}", e);

        let e = err(r#"{"protocol":"freedom","streamSettings":{"network":"foo"}}"#);
        assert!(e.contains("unknown transport protocol: foo"), "{}", e);

        let e =
            err(r#"{"protocol":"vless","streamSettings":{"security":"reality","network":"ws"}}"#);
        assert!(
            e.contains("REALITY only supports RAW, XHTTP and gRPC"),
            "{}",
            e
        );
    }

    #[test]
    fn outbound_protocol_missing() {
        let e = err(r#"{"protocol":null,"tag":"t"}"#);
        assert!(e.contains("unknown config id: "), "{}", e);
        assert!(
            e.contains("failed to load outbound detour config for protocol"),
            "{}",
            e
        );

        let e = err(r#"{"tag":"t"}"#);
        assert!(e.contains("unknown config id: "), "{}", e);
    }

    #[test]
    fn outbound_settings_dispatch() {
        // vmess → proto_settings_error。
        let e = err(r#"{"protocol":"vmess","tag":"t","settings":{"vnext":"x"}}"#);
        assert!(
            e.contains("VMessOutboundConfig.vnext of type []*conf.VMessOutboundTarget"),
            "{}",
            e
        );

        // freedom → freedom_settings_error。
        let e = err(r#"{"protocol":"freedom","settings":{"domainStrategy":123}}"#);
        assert!(
            e.contains("FreedomConfig.domainStrategy of type string"),
            "{}",
            e
        );

        // blackhole → blackhole_settings_error。
        let e = err(r#"{"protocol":"blackhole","settings":{"response":123}}"#);
        assert!(
            e.contains("BlackholeConfig.response of type conf.ResponseConfig"),
            "{}",
            e
        );

        // dns → dns_settings_error。
        let e = err(r#"{"protocol":"dns","settings":{"port":70000}}"#);
        assert!(e.contains("DNSOutboundConfig.port of type uint16"), "{}", e);

        // wireguard → outbound_settings_shape_error。
        let e = err(r#"{"protocol":"wireguard","settings":{"mtu":"x"}}"#);
        assert!(e.contains("WireGuardConfig.mtu of type int32"), "{}", e);
    }

    #[test]
    fn outbound_settings_wrong_type() {
        // settings 非对象：按协议 Go 类型报错。
        let e = err(r#"{"protocol":"freedom","tag":"t","settings":"x"}"#);
        assert!(
            e.contains("cannot unmarshal string into Go value of type conf."),
            "{}",
            e
        );

        // settings 为 null 放行。
        assert!(ok(r#"{"protocol":"freedom","settings":null}"#));
    }

    #[test]
    fn outbound_valid_configs() {
        assert!(ok(
            r#"{"protocol":"freedom","tag":"f","settings":{"domainStrategy":"UseIPv4","userLevel":1}}"#
        ));
        assert!(ok(
            r#"{"protocol":"blackhole","settings":{"response":{"type":"http"}}}"#
        ));
        assert!(ok(
            r#"{"protocol":"dns","settings":{"port":53,"network":"udp"}}"#
        ));
        assert!(ok(
            r#"{"protocol":"vmess","settings":{"vnext":[{"address":"1.2.3.4","port":443,"users":[{"id":"u"}]}]}}"#
        ));
        assert!(ok(
            r#"{"protocol":"socks","settings":{"address":"1.2.3.4","port":1080,"user":"u","pass":"p"}}"#
        ));
        // 无 settings 字段的简单 outbound。
        assert!(ok(r#"{"protocol":"freedom","tag":"f"}"#));
    }
}

#[cfg(test)]
mod ip_rule_tests {
    use super::*;

    fn err(rule: &str) -> String {
        ip_rule_error(rule).unwrap_or_else(|| panic!("期望报错: {}", rule))
    }

    #[test]
    fn ip_rule_plain_ip_and_cidr() {
        // 普通 IP 与合法 CIDR 放行。
        for rule in [
            "1.2.3.4",
            "2001:db8::1",
            "1.2.3.0/24",
            "1.2.3.4/32",
            "2001:db8::/128",
            "1.2.3.4/",
        ] {
            assert!(ip_rule_error(rule).is_none(), "{}", rule);
        }

        // 前缀超界。
        let e = err("1.2.3.0/33");
        assert!(e.contains("CIDR prefix length 33 exceeds max 32"), "{}", e);
        let e = err("2001:db8::/129");
        assert!(
            e.contains("CIDR prefix length 129 exceeds max 128"),
            "{}",
            e
        );

        // 非法前缀长度。
        let e = err("1.2.3.0/ab");
        assert!(e.contains("invalid CIDR prefix length: ab"), "{}", e);
        assert!(e.contains("invalid syntax"), "{}", e);
        let e = err("1.2.3.0/-1");
        assert!(e.contains("invalid CIDR prefix length: -1"), "{}", e);

        // 非法 IP 地址。
        let e = err("notanip");
        assert!(e.contains("unsupported address family"), "{}", e);
        let e = err("notanip/24");
        assert!(e.contains("unsupported address family"), "{}", e);
    }

    #[test]
    fn ip_rule_reverse_prefix_stripped() {
        // 前导 `!` 反复剥离后按普通 IP/CIDR 处理。
        for rule in ["!1.2.3.4", "!!1.2.3.4", "!1.2.3.0/24", "!2001:db8::/64"] {
            assert!(ip_rule_error(rule).is_none(), "{}", rule);
        }
        // 反向不影响 CIDR 超界判定。
        let e = err("!1.2.3.0/33");
        assert!(e.contains("exceeds max 32"), "{}", e);
    }

    // IP 段两侧空白被 trim（官方 `net.ParseAddress`），前缀段原样参与解析。
    #[test]
    fn ip_rule_trims_ip_segment_only() {
        for rule in [
            " 1.2.3.0/24",
            "\t1.2.3.0/24",
            "1.2.3.0 /24",
            " 1.2.3.0 /24",
            "1.2.3.4 ",
            " ::1/128",
            "! 1.2.3.0/24",
        ] {
            assert!(ip_rule_error(rule).is_none(), "{:?}", rule);
        }
        // 前缀段的空白不 trim：报错文案里的前缀保持原样。
        let e = err("1.2.3.0/ 24");
        assert!(e.contains("invalid CIDR prefix length:  24"), "{:?}", e);
        assert!(e.contains("parsing \" 24\""), "{:?}", e);
        let e = err("\t1.2.3.0/24\t");
        assert!(e.contains("invalid CIDR prefix length: 24\t"), "{:?}", e);
        // IP 段 trim 后仍然非法 → 报不支持（文案由调用方补原文）。
        let e = err(" 1.2.3.999");
        assert!(e.contains("unsupported address family"), "{:?}", e);
        // `geoip:` 前缀匹配用未 trim 的原文，前导空格时落到 IP 解析。
        let e = err(" geoip:zzz");
        assert!(e.contains("unsupported address family"), "{:?}", e);
    }

    #[test]
    fn ip_rule_geoip_empty_code() {
        // geoip: 后为空 code（含仅反向符号）在 check_code 前报错。
        let e = err("geoip:");
        assert_eq!(e, "empty code");
        let e = err("geoip:!");
        assert_eq!(e, "empty code");
    }

    #[test]
    fn ip_rule_ext_syntax() {
        // 缺少 file:code 分隔。
        let e = err("ext:geoip.dat");
        assert_eq!(e, "syntax error");
        let e = err("ext:");
        assert_eq!(e, "syntax error");

        // 空 file。
        let e = err("ext::code");
        assert_eq!(e, "empty file");

        // 空 code（含反向符号剥离后为空）。
        let e = err("ext:geoip.dat:");
        assert_eq!(e, "empty code");
        let e = err("ext-ip:geoip.dat:");
        assert_eq!(e, "empty code");
        let e = err("ext:geoip.dat:!");
        assert_eq!(e, "empty code");
    }
}

#[cfg(test)]
mod domain_rule_tests {
    use super::*;

    fn err(rule: &str) -> String {
        domain_rule_error(rule).unwrap_or_else(|| panic!("期望报错: {}", rule))
    }

    #[test]
    fn domain_rule_plain_and_dotless() {
        // 无特殊前缀的普通规则直接放行。
        for rule in [
            "example.com",
            "domain:example.com",
            "regexp:^a",
            "full:example.com",
        ] {
            assert!(domain_rule_error(rule).is_none(), "{}", rule);
        }
        // dotless 不含点合法（含空 sub）。
        for rule in ["dotless:example", "dotless:", "dotless:abc123"] {
            assert!(domain_rule_error(rule).is_none(), "{}", rule);
        }
        // dotless 含点报错。
        let e = err("dotless:example.com");
        assert_eq!(e, "substr in dotless rule should not contain a dot");
        let e = err("dotless:a.b.c");
        assert_eq!(e, "substr in dotless rule should not contain a dot");
    }

    #[test]
    fn domain_rule_geosite_syntax() {
        // geosite: 后空 code（rewritten 为 geosite.dat:，code 为空）。
        let e = err("geosite:");
        assert_eq!(e, "empty code");
        // code 以 @ 结尾或含 @@ 均为空属性。
        let e = err("geosite:cn@");
        assert_eq!(e, "empty attr");
        let e = err("geosite:cn@@attr");
        assert_eq!(e, "empty attr");
    }

    #[test]
    fn domain_rule_ext_syntax() {
        // ext / ext-domain / ext-site 缺少 file:code 分隔。
        for rule in [
            "ext:geoip.dat",
            "ext:",
            "ext-domain:geoip.dat",
            "ext-site:geoip.dat",
        ] {
            assert_eq!(err(rule), "syntax error", "{}", rule);
        }

        // 空 file（冒号前为空）。
        let e = err("ext::code");
        assert_eq!(e, "empty file");
        let e = err("ext-domain::code");
        assert_eq!(e, "empty file");
        let e = err("ext-site::");
        assert_eq!(e, "empty file");

        // 空 code。
        let e = err("ext:geoip.dat:");
        assert_eq!(e, "empty code");

        // 空属性（@ 结尾 / @@）。
        let e = err("ext:geoip.dat:cn@");
        assert_eq!(e, "empty attr");
        let e = err("ext-site:geoip.dat:cn@@x");
        assert_eq!(e, "empty attr");
    }
}

#[cfg(test)]
mod balancer_build_tests {
    use super::*;

    const EMPTY_TAG: &str =
        "infra/conf: failed to build routing configuration > infra/conf: empty balancer tag";

    fn err(raw: &str) -> String {
        balancer_build_error(raw).unwrap_or_else(|| panic!("期望报错: {}", raw))
    }

    #[test]
    fn balancer_missing_or_wrong_shape_silent() {
        // 无 routing / routing 无 balancers 均静默放行（? 提前返回 None）。
        assert!(balancer_build_error(r#"{}"#).is_none());
        assert!(balancer_build_error(r#"{"routing":{}}"#).is_none());
        assert!(balancer_build_error(r#"{"routing":{"balancers":{}}}"#).is_none());
        assert!(balancer_build_error(r#"{"routing":{"balancers":"x"}}"#).is_none());
        assert!(balancer_build_error(r#"{"routing":{"balancers":123}}"#).is_none());
        // 空数组放行。
        assert!(balancer_build_error(r#"{"routing":{"balancers":[]}}"#).is_none());
    }

    #[test]
    fn tls_cert_not_read_unless_security_tls() {
        // 官方 `StreamConfig.Build` 只有 `security: "tls"` 才构建 TLS 配置；`none` /
        // 缺省 / `reality` 都整段忽略 `tlsSettings`，证书文件不打开。
        let tls = r#""tlsSettings":{"certificates":[{"certificateFile":"/nope.crt","keyFile":"/nope.key"}]}"#;
        let vless_clients = r#""clients":[{"id":"8f5a3b1c-0000-4000-8000-000000000001"}]"#;
        let mk_in = |sec: &str| {
            format!(
                r#"{{"inbounds":[{{"protocol":"vless","port":443,"settings":{{{vless_clients}}},"streamSettings":{{{sec}{tls}}}}}],"outbounds":[{{"protocol":"freedom"}}]}}"#
            )
        };
        // security 缺省 / none：不读证书（后续报 vless decryption 之类，反正不是证书错）。
        for sec in ["", r#""security":"none","#] {
            let m = inbound_build_error(&mk_in(sec)).unwrap_or_default();
            assert!(!m.contains("Failed to build TLS config"), "{sec}: {m}");
        }
        // reality：走 REALITY 分支，同样不读证书。
        let reality = r#""security":"reality","realitySettings":{"dest":"b.com:443","serverNames":["b.com"],"privateKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","shortIds":[""]},"#;
        let m = inbound_build_error(&mk_in(reality)).unwrap_or_default();
        assert!(!m.contains("Failed to build TLS config"), "reality: {m}");
        // security tls：证书读不到照常报。
        let m = inbound_build_error(&mk_in(r#""security":"tls","#)).unwrap_or_default();
        assert!(m.contains("Failed to build TLS config"), "{m}");
    }

    #[test]
    fn balancer_selector_and_strategy_build_errors() {
        const EMPTY_SEL: &str =
            "infra/conf: failed to build routing configuration > infra/conf: empty selector list";
        // selector 缺失 / null / 空数组都报 empty selector list。
        for raw in [
            r#"{"routing":{"balancers":[{"tag":"b1"}]}}"#,
            r#"{"routing":{"balancers":[{"tag":"b1","selector":null}]}}"#,
            r#"{"routing":{"balancers":[{"tag":"b1","selector":[]}]}}"#,
        ] {
            assert_eq!(err(raw), EMPTY_SEL, "{raw}");
        }
        // 字符串形式走 `strings.Split`，空串也有一项，放行。
        assert!(
            balancer_build_error(r#"{"routing":{"balancers":[{"tag":"b1","selector":""}]}}"#)
                .is_none()
        );
        // tag 空比 selector 空更早报。
        assert_eq!(
            err(r#"{"routing":{"balancers":[{"selector":[]}]}}"#),
            EMPTY_TAG
        );
        // strategy.type 小写化后不在白名单：报小写化后的值。
        assert_eq!(
            err(
                r#"{"routing":{"balancers":[{"tag":"b1","selector":["x"],"strategy":{"type":"BoGus"}}]}}"#
            ),
            "infra/conf: failed to build routing configuration > \
infra/conf: unknown balancing strategy: bogus"
        );
        // 合法 type 时 settings 按空结构体解码：非对象报 strategyEmptyConfig。
        assert_eq!(
            err(
                r#"{"routing":{"balancers":[{"tag":"b1","selector":["x"],"strategy":{"type":"roundRobin","settings":5}}]}}"#
            ),
            "infra/conf: failed to build routing configuration > \
infra/conf: failed to parse to strategy config. > \
json: cannot unmarshal number into Go value of type conf.strategyEmptyConfig"
        );
        // leastLoad 的 settings 逐字段校验（复用 typed 实现）。
        assert!(err(r#"{"routing":{"balancers":[{"tag":"b1","selector":["x"],"strategy":{"type":"leastLoad","settings":{"costs":[1]}}}]}}"#)
            .contains("strategyLeastLoadConfig.costs.0"));
        // 合法 leastLoad settings 放行。
        assert!(balancer_build_error(
            r#"{"routing":{"balancers":[{"tag":"b1","selector":["x"],"strategy":{"type":"leastLoad","settings":{"baselines":["1s"],"expected":2}}}]}}"#
        )
        .is_none());
    }

    #[test]
    fn balancer_non_object_items_skipped() {
        // 数组元素非对象时 continue 跳过，不报错。
        assert!(balancer_build_error(r#"{"routing":{"balancers":["a",1,true,null]}}"#).is_none());
        // 混合：非对象元素被跳过，合法对象通过。
        assert!(balancer_build_error(
            r#"{"routing":{"balancers":["x",{"tag":"b1","selector":["a"]}]}}"#
        )
        .is_none());
    }

    #[test]
    fn balancer_empty_tag_variants() {
        // 对象缺 tag 字段。
        assert_eq!(
            err(r#"{"routing":{"balancers":[{"selector":["a"]}]}}"#),
            EMPTY_TAG
        );
        // tag 为空字符串。
        assert_eq!(err(r#"{"routing":{"balancers":[{"tag":""}]}}"#), EMPTY_TAG);
        // tag 为 null / 数字 / 布尔：node_str 取不到字符串，按空 tag 处理。
        for tag in ["null", "123", "true", "[]", "{}"] {
            let raw = format!(r#"{{"routing":{{"balancers":[{{"tag":{tag}}}]}}}}"#);
            assert_eq!(err(&raw), EMPTY_TAG, "tag={}", tag);
        }
    }

    #[test]
    fn balancer_multiple_items_order() {
        // 第一个合法、第二个空 tag：遍历到第二个报错（顺序敏感）。
        let raw = r#"{"routing":{"balancers":[{"tag":"ok","selector":["a"]},{"tag":""}]}}"#;
        assert_eq!(err(raw), EMPTY_TAG);
        // 第一个空 tag 立即报错，即使后面有合法项。
        let raw = r#"{"routing":{"balancers":[{"tag":""},{"tag":"ok","selector":["a"]}]}}"#;
        assert_eq!(err(raw), EMPTY_TAG);
        // 全部合法放行。
        assert!(
            balancer_build_error(
                r#"{"routing":{"balancers":[{"tag":"b1","selector":["a"]},{"tag":"b2","selector":["b"]}]}}"#
            )
            .is_none()
        );
    }

    #[test]
    fn balancer_tag_case_insensitive_and_valid() {
        // tag 键大小写不敏感。
        for key in ["tag", "TAG", "Tag", "tAg"] {
            let raw =
                format!(r#"{{"routing":{{"balancers":[{{"{key}":"b1","selector":["a"]}}]}}}}"#);
            assert!(balancer_build_error(&raw).is_none(), "key={}", key);
        }
        // 完整合法 balancer（含 selector/strategy 等其它字段）。
        let raw = r#"{"routing":{"balancers":[{"tag":"b1","selector":["a"],"strategy":{"type":"random"}}]}}"#;
        assert!(balancer_build_error(raw).is_none());
    }
}

#[cfg(test)]
mod rules_build_gap_tests {
    use super::*;

    fn wrap(rule: &str) -> String {
        // 官方 `RoutingConfig.Build` 要求每条规则都有 outboundTag 或 balancerTag。
        // 这些片段单测只关心字段级错误，缺 tag 时补一个默认出站，免得被 tag 校验拦下。
        let rule = if rule.contains("outboundTag") || rule.contains("balancerTag") {
            rule.to_string()
        } else if let Some(rest) = rule.trim_start().strip_prefix('{') {
            let rest = rest.trim_start();
            let body = if rest.starts_with('}') {
                format!(r#""outboundTag":"d"{rest}"#)
            } else {
                format!(r#""outboundTag":"d",{rest}"#)
            };
            format!("{{{body}")
        } else {
            rule.to_string()
        };
        format!(r#"{{"routing":{{"rules":[{rule}]}}}}"#)
    }

    fn err(rule: &str) -> String {
        rules_build_error(&wrap(rule)).unwrap_or_else(|| panic!("期望报错: {}", rule))
    }

    /// 官方 `RouterRule.Build` 的 `switch` 在字段 Build 之前：没有 tag 时先报 neither，
    /// 哪怕同一条规则里的 `ip` / `domain` 也不合法。
    #[test]
    fn tag_switch_precedes_field_build() {
        let e = rules_build_error(r#"{"routing":{"rules":[{"ip":"zzz"}]}}"#).unwrap();
        assert!(
            e.ends_with("neither outboundTag nor balancerTag is specified in routing rule"),
            "{e}"
        );
        let e = rules_build_error(r#"{"routing":{"rules":[{"domain":"geosite:zzz"}]}}"#).unwrap();
        assert!(
            e.ends_with("neither outboundTag nor balancerTag is specified in routing rule"),
            "{e}"
        );
        // 有出站 tag 之后才轮到字段解析报错。
        let e =
            rules_build_error(r#"{"routing":{"rules":[{"outboundTag":"d","ip":"zzz"}]}}"#).unwrap();
        assert!(e.contains("illegal ip rule: zzz"), "{e}");
    }

    fn ok(rule: &str) -> bool {
        rules_build_error(&wrap(rule)).is_none()
    }

    #[test]
    fn rules_top_level_and_item_shape_silent() {
        // 无 routing / routing 非对象 / 无 rules / rules 非数组均静默放行。
        assert!(rules_build_error(r#"{}"#).is_none());
        assert!(rules_build_error(r#"{"routing":5}"#).is_none());
        assert!(rules_build_error(r#"{"routing":{}}"#).is_none());
        assert!(rules_build_error(r#"{"routing":{"rules":5}}"#).is_none());
        assert!(rules_build_error(r#"{"routing":{"rules":"x"}}"#).is_none());
        // 空规则数组放行。
        assert!(rules_build_error(r#"{"routing":{"rules":[]}}"#).is_none());
        // 元素非对象时官方 `json.Unmarshal` 落 `invalid router rule`；`null` 解成空规则，
        // 继续走字段校验并因两个 tag 都空报 neither。
        let e = rules_build_error(r#"{"routing":{"rules":[null]}}"#).expect("null 规则要报错");
        assert!(
            e.ends_with(
                "infra/conf: neither outboundTag nor balancerTag is specified in routing rule"
            ),
            "{e}"
        );
        for item in ["\"x\"", "1", "true", "[1]"] {
            let raw = format!(r#"{{"routing":{{"rules":[{item}]}}}}"#);
            let e = rules_build_error(&raw).expect("非对象元素要报错");
            assert!(
                e.contains("infra/conf: invalid router rule"),
                "item={item} e={e}"
            );
            assert!(e.contains("of type conf.RouterRule"), "item={item} e={e}");
        }
        // 非对象元素与合法对象混合：前面的非法元素先报。
        assert!(rules_build_error(r#"{"routing":{"rules":["x",{"outboundTag":"d"}]}}"#).is_some());
    }

    #[test]
    fn rules_rule_tag_type() {
        // ruleTag 与 outboundTag/balancerTag 同循环，非字符串报错。
        let e = err(r#"{"ruleTag":5}"#);
        assert!(e.contains("RouterRule.ruleTag of type string"), "{}", e);
        let e = err(r#"{"ruleTag":{"a":1}}"#);
        assert!(e.contains("RouterRule.ruleTag of type string"), "{}", e);
        // 合法字符串与 null 放行。
        assert!(ok(r#"{"ruleTag":"r1"}"#));
        assert!(ok(r#"{"ruleTag":null}"#));
    }

    #[test]
    fn rules_attrs_inner_value_type() {
        // attrs 内层对象值非字符串报错（null 与字符串放行）。
        let e = err(r#"{"attrs":{"k":5}}"#);
        assert!(e.contains("RawFieldRule.attrs.k of type string"), "{}", e);
        let e = err(r#"{"attrs":{"k":true}}"#);
        assert!(e.contains("RawFieldRule.attrs.k of type string"), "{}", e);
        assert!(ok(r#"{"attrs":{"k":null}}"#));
        assert!(ok(r#"{"attrs":{"k":"v"}}"#));
        assert!(ok(r#"{"attrs":{}}"#));
    }

    #[test]
    fn rules_port_fields_integration() {
        // 非法字符串端口。
        let e = err(r#"{"port":"abc"}"#);
        assert!(e.contains("invalid port"), "{}", e);
        assert!(e.contains("abc"), "{}", e);
        // sourcePort 布尔 / 数组走 port_kind_issue。
        let e = err(r#"{"sourcePort":true}"#);
        assert!(
            e.contains("cannot unmarshal bool into Go value of type uint32"),
            "{}",
            e
        );
        let e = err(r#"{"port":[53]}"#);
        assert!(
            e.contains("cannot unmarshal array into Go value of type uint32"),
            "{}",
            e
        );
        // 合法字符串端口区间、数字、null 放行。
        assert!(ok(r#"{"port":"53"}"#));
        assert!(ok(r#"{"port":"1-100"}"#));
        assert!(ok(r#"{"sourcePort":"1000-2000"}"#));
        assert!(ok(r#"{"port":53}"#));
        assert!(ok(r#"{"port":null}"#));
    }

    #[test]
    fn rules_string_list_fields() {
        // inboundTag/source/user/protocol/network 非字符串列表形态报错。
        for rule in [
            r#"{"inboundTag":5}"#,
            r#"{"source":[1]}"#,
            r#"{"user":true}"#,
            r#"{"protocol":{"a":1}}"#,
            r#"{"network":5}"#,
        ] {
            let e = err(rule);
            assert!(
                e.contains("unknown format of a string list"),
                "{} => {}",
                rule,
                e
            );
        }
        // 合法字符串与字符串数组放行。
        assert!(ok(r#"{"inboundTag":"in1"}"#));
        assert!(ok(r#"{"source":["10.0.0.1","10.0.0.2"]}"#));
        assert!(ok(r#"{"user":["u1"]}"#));
        assert!(ok(r#"{"protocol":["tcp","udp"]}"#));
        assert!(ok(r#"{"network":"tcp"}"#));
    }

    #[test]
    fn rules_empty_ip_source_blocked() {
        // 空 ip/source（字符串或数组含空/null 元素）在 geodata 解析前拦截。
        let e = err(r#"{"ip":""}"#);
        assert!(
            e.contains("illegal ip rule:  > common/geodata: unsupported address family"),
            "{}",
            e
        );
        let e = err(r#"{"source":[""]}"#);
        assert!(e.contains("unsupported address family"), "{}", e);
        let e = err(r#"{"ip":[null]}"#);
        assert!(e.contains("unsupported address family"), "{}", e);
        // 空数组无元素，放行。
        assert!(ok(r#"{"ip":[]}"#));
    }

    #[test]
    fn rules_domain_integration() {
        // dotless 含点、geosite 空 code 走 domain_rule_error。
        let e = err(r#"{"domain":"dotless:a.b"}"#);
        assert!(e.contains("illegal domain rule: dotless:a.b"), "{}", e);
        assert!(
            e.contains("substr in dotless rule should not contain a dot"),
            "{}",
            e
        );
        let e = err(r#"{"domains":["geosite:"]}"#);
        assert!(e.contains("illegal domain rule: geosite:"), "{}", e);
        assert!(e.contains("empty code"), "{}", e);
        // 普通域名与 full/regexp 规则不触发 geodata 校验，放行。
        assert!(ok(r#"{"domain":"example.com"}"#));
        assert!(ok(r#"{"domains":["example.com","full:test.local"]}"#));
    }

    #[test]
    fn rules_ip_integration() {
        // 非法 IP 与超界 CIDR 走 ip_rule_error。
        let e = err(r#"{"ip":"999.1.1.1"}"#);
        assert!(e.contains("illegal ip rule: 999.1.1.1"), "{}", e);
        assert!(e.contains("unsupported address family"), "{}", e);
        let e = err(r#"{"sourceIP":["1.2.3.0/99"]}"#);
        assert!(e.contains("CIDR prefix length 99 exceeds max 32"), "{}", e);
        let e = err(r#"{"localIP":"2001:db8::/129"}"#);
        assert!(
            e.contains("CIDR prefix length 129 exceeds max 128"),
            "{}",
            e
        );
        // 合法普通 IP/CIDR 不调 geodata，放行。
        assert!(ok(r#"{"ip":"1.2.3.4"}"#));
        assert!(ok(r#"{"sourceIP":["10.0.0.0/8"]}"#));
        assert!(ok(r#"{"localIP":"2001:db8::1"}"#));
    }

    #[test]
    fn rules_multiple_items_order_and_full_valid() {
        // 第一条合法、第二条 domain 非法：遍历到第二条报错。
        let raw = r#"{"routing":{"rules":[{"outboundTag":"d"},{"outboundTag":"d","domain":"dotless:a.b"}]}}"#;
        let e = rules_build_error(raw).unwrap();
        assert!(e.contains("illegal domain rule: dotless:a.b"), "{}", e);

        // tag 判定前移：无 outboundTag/balancerTag 的规则先报 neither。
        let raw = r#"{"routing":{"rules":[{"outboundTag":"d"},{"domain":"dotless:a.b"}]}}"#;
        let e = rules_build_error(raw).unwrap();
        assert!(
            e.contains("neither outboundTag nor balancerTag is specified"),
            "{}",
            e
        );

        // 完整合法 field rule：各字段均为合法形态（避开 geodata 成功路径）。
        let rule = r#"{
            "type":"field",
            "outboundTag":"d",
            "balancerTag":"b",
            "ruleTag":"r",
            "network":["tcp","udp"],
            "inboundTag":"in1",
            "source":["10.0.0.1"],
            "user":["u1"],
            "protocol":["tcp"],
            "port":"53",
            "sourcePort":"1000-2000",
            "domain":["example.com"],
            "ip":["1.2.3.4"],
            "attrs":{"k":"v"},
            "webhook":{"url":"https://example.com/hook","deduplication":100,"headers":{"X-Token":"t"}}
        }"#;
        assert!(ok(rule));
    }
}

#[cfg(test)]
mod dns_build_gap_tests {
    use super::*;

    fn dns(body: &str) -> String {
        format!(r#"{{"dns":{body}}}"#)
    }

    fn err(body: &str) -> String {
        dns_build_error(&dns(body)).unwrap_or_else(|| panic!("期望报错: {}", body))
    }

    fn ok(body: &str) -> bool {
        dns_build_error(&dns(body)).is_none()
    }

    #[test]
    fn dns_top_level_shape_silent() {
        // 无 dns / 无 servers / servers 非数组均静默放行。
        assert!(dns_build_error(r#"{}"#).is_none());
        assert!(ok(r#"{}"#));
        assert!(ok(r#"{"servers":5}"#));
        assert!(ok(r#"{"servers":"x"}"#));
        assert!(ok(r#"{"servers":[]}"#));
        // 非对象 server 元素（字符串/数字/null）continue 跳过。
        assert!(ok(r#"{"servers":["1.1.1.1",1,null,true]}"#));
    }

    #[test]
    fn dns_top_level_client_ip_spelling() {
        // 顶层 clientIP 非法 IP：错误链少一层 nameserver。
        let e = err(r#"{"clientIP":"abc"}"#);
        assert!(e.contains("not an IP address:abc"), "{}", e);
        assert!(!e.contains("nameserver"), "顶层不应有 nameserver 层: {}", e);
        // clientIp 拼写（批次 343）同样校验。
        let e = err(r#"{"clientIp":"not-ip"}"#);
        assert!(e.contains("not an IP address:not-ip"), "{}", e);
        // 合法 IP 放行。
        assert!(ok(r#"{"clientIP":"1.2.3.4"}"#));
        assert!(ok(r#"{"clientIp":"2001:db8::1"}"#));
        // 非字符串 clientIP 跳过（不做 IP 校验）。
        assert!(ok(r#"{"clientIP":5}"#));
        assert!(ok(r#"{"clientIP":null}"#));
    }

    #[test]
    fn dns_server_client_ip() {
        // server 级 clientIP 非法：多一层 nameserver。
        let e = err(r#"{"servers":[{"address":"8.8.8.8","clientIP":"bad"}]}"#);
        assert!(
            e.contains("failed to build nameserver > infra/conf: not an IP address:bad"),
            "{}",
            e
        );
        // clientIp 拼写。
        let e = err(r#"{"servers":[{"address":"8.8.8.8","clientIp":"999.1.1.1"}]}"#);
        assert!(e.contains("not an IP address:999.1.1.1"), "{}", e);
        // 合法与非字符串放行。
        assert!(ok(
            r#"{"servers":[{"address":"8.8.8.8","clientIP":"10.0.0.1"}]}"#
        ));
        assert!(ok(r#"{"servers":[{"address":"8.8.8.8","clientIP":5}]}"#));
    }

    #[test]
    fn dns_expected_empty_elements() {
        // expectedIPs/unexpectedIPs 元素为空串或 null：前置 geodata 拦截。
        let e = err(r#"{"servers":[{"address":"8.8.8.8","expectedIPs":[""]}]}"#);
        assert!(
            e.contains("illegal ip rule:  > common/geodata: unsupported address family"),
            "{}",
            e
        );
        let e = err(r#"{"servers":[{"address":"8.8.8.8","expectedIPs":[null]}]}"#);
        assert!(e.contains("unsupported address family"), "{}", e);
        let e = err(r#"{"servers":[{"address":"8.8.8.8","unexpectedIPs":[""]}]}"#);
        assert!(e.contains("unsupported address family"), "{}", e);
        // 空数组不触发前置空元素检测。
        assert!(ok(
            r#"{"servers":[{"address":"8.8.8.8","expectedIPs":[]}]}"#
        ));
    }

    #[test]
    fn dns_expected_lists_switch() {
        // expectedIPs 非空时只校验 expectedIPs/unexpectedIPs，不校验 expectIPs。
        assert!(ok(
            r#"{"servers":[{"address":"8.8.8.8","expectedIPs":["1.2.3.4"],"expectIPs":["999.1.1.1"]}]}"#
        ));
        // expectedIPs 缺失时 lists 回退为 expectIPs/unexpectedIPs，非法 expectIPs 报错。
        let e = err(r#"{"servers":[{"address":"8.8.8.8","expectIPs":["999.1.1.1"]}]}"#);
        assert!(e.contains("illegal ip rule: 999.1.1.1"), "{}", e);
        // expectedIPs 为空数组也算缺失，expectIPs 仍被校验。
        let e = err(
            r#"{"servers":[{"address":"8.8.8.8","expectedIPs":[],"expectIPs":["1.2.3.0/99"]}]}"#,
        );
        assert!(e.contains("CIDR prefix length 99 exceeds max 32"), "{}", e);
        // "*" 通配元素跳过。
        assert!(ok(
            r#"{"servers":[{"address":"8.8.8.8","expectIPs":["*"]}]}"#
        ));
    }

    #[test]
    fn dns_server_ip_rules() {
        // expectIPs/unexpectedIPs 走 ip_rule_error。
        let e = err(r#"{"servers":[{"address":"8.8.8.8","expectIPs":["1.2.3.0/99"]}]}"#);
        assert!(e.contains("CIDR prefix length 99 exceeds max 32"), "{}", e);
        let e = err(r#"{"servers":[{"address":"8.8.8.8","unexpectedIPs":["2001:db8::/129"]}]}"#);
        assert!(
            e.contains("CIDR prefix length 129 exceeds max 128"),
            "{}",
            e
        );
        // 合法普通 IP/CIDR 不调 geodata，放行。
        assert!(ok(
            r#"{"servers":[{"address":"8.8.8.8","expectedIPs":["1.2.3.4"],"unexpectedIPs":["10.0.0.0/8"]}]}"#
        ));
    }

    #[test]
    fn dns_full_valid_config() {
        let body = r#"{
            "clientIP":"10.0.0.1",
            "servers":[
                {"address":"8.8.8.8","port":53,"clientIP":"10.0.0.2","expectedIPs":["1.2.3.4"],"unexpectedIPs":["10.0.0.0/8"]},
                {"address":"1.1.1.1","expectIPs":["*"]}
            ]
        }"#;
        assert!(ok(body));
    }
}

// ================================================================ 宽松校验谓词与类型错误文案（BK-4）

#[cfg(test)]
mod jsonspan_predicates_tests {
    use super::*;

    fn value_node(raw: &str) -> Node {
        let root = parse(raw).expect("合法 JSON");
        match root.kind {
            Kind::Object(fields) => fields
                .into_iter()
                .find(|f| f.key == "v")
                .map(|f| f.value)
                .expect("测试输入必须有 v 键"),
            _ => panic!("测试输入必须是对象"),
        }
    }

    #[test]
    fn addr_char_counts_literal_width_for_leaves() {
        let raw = r#"{"v":123}"#;
        assert_eq!(addr_char(raw, &value_node(raw)), 3);
        let raw = r#"{"v":"ab"}"#;
        assert_eq!(addr_char(raw, &value_node(raw)), 4, "含引号按字面宽度算");
        let raw = r#"{"v":{}}"#;
        assert_eq!(addr_char(raw, &value_node(raw)), 1, "容器固定 1");
        let raw = r#"{"v":[1,2]}"#;
        assert_eq!(addr_char(raw, &value_node(raw)), 1);
    }

    #[test]
    fn range_ok_accepts_int_and_range_string() {
        let raw = r#"{"v":5}"#;
        assert!(range_ok(raw, &value_node(raw)));
        let raw = r#"{"v":5.5}"#;
        assert!(!range_ok(raw, &value_node(raw)), "浮点不是整型范围");
        let raw = r#"{"v":"10-20"}"#;
        assert!(range_ok(raw, &value_node(raw)));
        let raw = r#"{"v":"42"}"#;
        assert!(range_ok(raw, &value_node(raw)));
        let raw = r#"{"v":"abc"}"#;
        assert!(!range_ok(raw, &value_node(raw)));
        let raw = r#"{"v":true}"#;
        assert!(!range_ok(raw, &value_node(raw)));
    }

    #[test]
    fn string_list_ok_allows_scalar_null_and_string_arrays() {
        let raw = r#"{"v":"a"}"#;
        assert!(string_list_ok(raw, &value_node(raw)));
        let raw = r#"{"v":null}"#;
        assert!(string_list_ok(raw, &value_node(raw)));
        let raw = r#"{"v":["a",null]}"#;
        assert!(string_list_ok(raw, &value_node(raw)));
        let raw = r#"{"v":["a",1]}"#;
        assert!(!string_list_ok(raw, &value_node(raw)));
        let raw = r#"{"v":{}}"#;
        assert!(!string_list_ok(raw, &value_node(raw)));
        let raw = r#"{"v":1}"#;
        assert!(!string_list_ok(raw, &value_node(raw)));
    }

    #[test]
    fn type_err_formats_struct_and_plain_paths() {
        let raw = r#"{"v":42}"#;
        let n = value_node(raw);
        let (off, msg) = type_err(&n, "Config.routing.RULES", "[]jsontext.Value", true);
        assert_eq!(off, n.end, "叶子偏移取值末尾");
        assert_eq!(
            msg,
            "json: cannot unmarshal number into Go struct field Config.routing.RULES of type []jsontext.Value"
        );

        let (_, plain) = type_err(&n, "Config.inbounds.PORT", "uint32", false);
        assert_eq!(
            plain,
            "json: cannot unmarshal number into Config.inbounds.PORT of type uint32"
        );
    }
}

#[cfg(test)]
mod jsonspan_stream_network_tests {
    use super::*;

    fn err_of_inbound(ss: &str) -> String {
        let cfg = format!(
            "{{\"inbounds\":[{{\"tag\":\"t\",\"protocol\":\"vless\",\"port\":1,\"streamSettings\":{ss}}}]}}"
        );
        inbound_build_error(&cfg).expect("应当报错")
    }

    const HEAD: &str = "infra/conf: failed to build inbound config with tag t > ";

    #[test]
    fn removed_http_and_quic_transports() {
        let msg = err_of_inbound(r#"{"network":"http"}"#);
        assert!(msg.starts_with(HEAD), "unexpected: {msg}");
        assert!(
            msg.contains(
                "common/errors: The feature HTTP transport (without header padding, etc.) has been removed and migrated to XHTTP stream-one H2 & H3."
            ),
            "unexpected: {msg}"
        );
        // h2 是 http 的别名。
        let msg = err_of_inbound(r#"{"network":"h2"}"#);
        assert!(
            msg.contains("The feature HTTP transport"),
            "unexpected: {msg}"
        );
        let msg = err_of_inbound(r#"{"network":"quic"}"#);
        assert!(
            msg.contains(
                "common/errors: The feature QUIC transport (without web service, etc.) has been removed and migrated to XHTTP stream-one H3."
            ),
            "unexpected: {msg}"
        );
    }

    #[test]
    fn unknown_transport_names_the_value() {
        let msg = err_of_inbound(r#"{"network":"Bogus"}"#);
        // `network` 先做 ASCII 小写化再匹配，报错里带的是小写后的值。
        assert_eq!(
            msg,
            format!("{HEAD}infra/conf: Config: unknown transport protocol: bogus")
        );
    }

    #[test]
    fn reality_transport_restriction() {
        let msg = err_of_inbound(r#"{"network":"ws","security":"reality"}"#);
        assert_eq!(
            msg,
            format!("{HEAD}infra/conf: REALITY only supports RAW, XHTTP and gRPC for now.")
        );
        // RAW/XHTTP/gRPC 放行，不再报 REALITY 限制。
        for net in ["raw", "tcp", "xhttp", "splithttp", "grpc"] {
            let cfg = format!(
                "{{\"inbounds\":[{{\"tag\":\"t\",\"protocol\":\"vless\",\"port\":1,\"streamSettings\":{{\"network\":\"{net}\",\"security\":\"reality\"}}}}]}}"
            );
            if let Some(msg) = inbound_build_error(&cfg) {
                assert!(!msg.contains("REALITY only supports"), "{net}: {msg}");
            }
        }
    }

    #[test]
    fn unknown_security_rejected_in_stream_build() {
        // 官方 `StreamConfig.Build` 的 security 分派：空 / none / tls / reality / xtls 之外
        // 一律 `Unknown security`，且属 streamSettings 构建期，早于协议层 settings 与后续出站。
        let msg = err_of_inbound(r#"{"security":"999999999999999999999"}"#);
        assert_eq!(
            msg,
            format!("{HEAD}infra/conf: Unknown security \"999999999999999999999\".")
        );
        for sec in ["", "none", "tls"] {
            let cfg = format!(
                "{{\"inbounds\":[{{\"tag\":\"t\",\"protocol\":\"vless\",\"port\":1,\"streamSettings\":{{\"security\":\"{sec}\"}}}}]}}"
            );
            if let Some(m) = inbound_build_error(&cfg) {
                assert!(!m.contains("Unknown security"), "{sec}: {m}");
            }
        }
    }

    #[test]
    fn raw_tcp_header_type_errors() {
        let base =
            "infra/conf: Failed to build RAW config. > infra/conf: invalid TCP header config > ";
        let msg = err_of_inbound(r#"{"network":"tcp","tcpSettings":{"header":null}}"#);
        assert_eq!(
            msg,
            format!("{HEAD}{base}infra/conf: type not found in JSON context")
        );

        let msg = err_of_inbound(r#"{"network":"tcp","tcpSettings":{"header":{}}}"#);
        assert_eq!(
            msg,
            format!("{HEAD}{base}infra/conf: type not found in JSON context")
        );

        let msg = err_of_inbound(r#"{"network":"tcp","tcpSettings":{"header":{"type":null}}}"#);
        assert_eq!(msg, format!("{HEAD}{base}infra/conf: unknown config id: "));

        let msg = err_of_inbound(r#"{"network":"tcp","tcpSettings":{"header":{"type":42}}}"#);
        assert_eq!(
            msg,
            format!("{HEAD}{base}json: cannot unmarshal number into Go value of type string")
        );

        let msg = err_of_inbound(r#"{"network":"tcp","tcpSettings":{"header":{"type":"foo"}}}"#);
        assert_eq!(
            msg,
            format!("{HEAD}{base}infra/conf: unknown config id: foo")
        );
    }

    #[test]
    fn raw_tcp_header_authenticator_field_types() {
        let base =
            "infra/conf: Failed to build RAW config. > infra/conf: invalid TCP header config > ";
        let msg = err_of_inbound(
            r#"{"network":"tcp","tcpSettings":{"header":{"type":"http","request":{"version":1}}}}"#,
        );
        assert_eq!(
            msg,
            format!(
                "{HEAD}{base}json: cannot unmarshal number into Go struct field Authenticator.request.version of type string"
            )
        );
        // headers 的值必须是字符串或字符串数组（元素可为 null）。
        let msg = err_of_inbound(
            r#"{"network":"tcp","tcpSettings":{"header":{"type":"http","request":{"headers":{"Host":5}}}}}"#,
        );
        assert!(
            msg.starts_with(&format!(
                "{HEAD}{base}infra/conf: unknown format of a string list: "
            )),
            "unexpected: {msg}"
        );
        // 合法形态不报 RAW 头错误。
        let cfg = "{\"inbounds\":[{\"tag\":\"t\",\"protocol\":\"vless\",\"port\":1,\"streamSettings\":{\"network\":\"tcp\",\"tcpSettings\":{\"header\":{\"type\":\"http\",\"request\":{\"version\":\"1.1\",\"headers\":{\"Host\":[\"a\",null]}}}}}}]}";
        if let Some(msg) = inbound_build_error(cfg) {
            assert!(!msg.contains("RAW config"), "unexpected: {msg}");
        }
    }

    // sniffing 的三个 `StringList` 字段：`null` 元素按空串处理，解码期不报
    // `unknown format of a string list`，交给构建期（空串 → `unknown protocol:`）。
    // 走 `schema_decode_error`（解码期通用入口）：`inbound_build_error` 是构建期预检，
    // 那里不产生 string list 文案，也不该被 VLESS 的 `decryption` 校验抢走。
    #[test]
    fn sniffing_string_list_allows_null_items() {
        let sniff = |body: &str| -> Option<String> {
            let raw = format!(
                "{{\"inbounds\":[{{\"port\":1080,\"protocol\":\"socks\",\"settings\":{{}},\
\"sniffing\":{body}}}],\"outbounds\":[{{\"protocol\":\"freedom\"}}]}}"
            );
            schema_decode_error(&raw).map(|(_, m)| m)
        };
        for body in [
            r#"{"enabled":true,"destOverride":["http",null]}"#,
            r#"{"enabled":true,"domainsExcluded":["a.com",null]}"#,
            r#"{"enabled":true,"ipsExcluded":["1.2.3.0/24",null]}"#,
        ] {
            if let Some(m) = sniff(body) {
                assert!(
                    !m.contains("unknown format of a string list"),
                    "{body} → {m}"
                );
            }
        }
        // 数字 / 对象 / 布尔元素仍然报解码期错误。
        for body in [
            r#"{"enabled":true,"destOverride":["http",1]}"#,
            r#"{"enabled":true,"destOverride":["http",{}]}"#,
            r#"{"enabled":true,"domainsExcluded":["a.com",true]}"#,
        ] {
            let m = sniff(body).expect("应当报错");
            assert!(
                m.contains("unknown format of a string list"),
                "{body} → {m}"
            );
        }
    }

    #[test]
    fn xhttp_extra_field_checks() {
        let head = format!("{HEAD}infra/conf: Failed to build XHTTP config. > infra/conf: Failed to unmarshal \"extra\". > ");
        let msg = err_of_inbound(r#"{"network":"xhttp","xhttpSettings":{"extra":5}}"#);
        assert_eq!(
            msg,
            format!(
                "{head}json: cannot unmarshal number into Go value of type conf.SplitHTTPConfig"
            )
        );
        let msg = err_of_inbound(
            r#"{"network":"xhttp","xhttpSettings":{"extra":{"xPaddingPlacement":1}}}"#,
        );
        assert_eq!(
            msg,
            format!(
                "{head}json: cannot unmarshal number into Go struct field SplitHTTPConfig.xPaddingPlacement of type string"
            )
        );
        let msg = err_of_inbound(
            r#"{"network":"xhttp","xhttpSettings":{"extra":{"xPaddingBytes":"abc"}}}"#,
        );
        assert_eq!(
            msg,
            format!("{head}infra/conf: Invalid integer range, expected either string of form \"1-2\" or plain integer.")
        );
        // 合法 extra 不报 XHTTP 错误。
        let cfg = "{\"inbounds\":[{\"tag\":\"t\",\"protocol\":\"vless\",\"port\":1,\"streamSettings\":{\"network\":\"xhttp\",\"xhttpSettings\":{\"extra\":{\"xPaddingBytes\":\"100-1000\",\"noGRPCHeader\":true}}}}}]}";
        if let Some(msg) = inbound_build_error(cfg) {
            assert!(!msg.contains("XHTTP config"), "unexpected: {msg}");
        }
    }
}

#[cfg(test)]
mod xmc_mask_tests {
    use super::*;

    fn b(c: &str) -> String {
        let cfg = [
            r#"{"inbounds":[{"port":1,"protocol":"socks","settings":{},"streamSettings":{"finalmask":"#,
            c,
            r#"}}]}"#,
        ]
        .concat();
        inbound_build_error(&cfg).unwrap_or_default()
    }

    #[test]
    fn minecraft_mask_matches_official() {
        // 官方 `XMC.Build` 先判 `len(Profiles)==0`：profiles 缺失 / null / 空数组都报必填。
        assert!(b(r#"{"tcp":[{"type":"xmc","settings":{}}]}"#).ends_with(
            "infra/conf: failed to build mask with type xmc > minecraft profiles are required"
        ));
        assert!(
            b(r#"{"tcp":[{"type":"xmc","settings":{"profiles":null}}]}"#)
                .ends_with("minecraft profiles are required")
        );
        // settings 缺失时官方按 `{}` 处理，同样报必填。
        assert!(b(r#"{"tcp":[{"type":"xmc"}]}"#).ends_with("minecraft profiles are required"));
        // 有 profiles 但 password 为空。
        assert!(
            b(r#"{"tcp":[{"type":"xmc","settings":{"profiles":[{"username":"abc"}]}}]}"#)
                .ends_with("failed to build mask with type xmc > empty password")
        );
        // 字段级类型错来自 `encoding/json` 阶段，文案里的结构体名与路径是 Go 侧口径。
        assert!(b(r#"{"tcp":[{"type":"xmc","settings":{"profiles":5}}]}"#).ends_with(
            "cannot unmarshal number into Go struct field XMC.profiles of type []conf.XMCProfile"
        ));
        assert!(b(r#"{"tcp":[{"type":"xmc","settings":{"profiles":[5]}}]}"#)
            .ends_with("cannot unmarshal number into XMC.profiles.0 of type conf.XMCProfile"));
        assert!(
            b(r#"{"tcp":[{"type":"xmc","settings":{"profiles":[{"username":5}]}}]}"#).ends_with(
                "cannot unmarshal number into Go struct field XMC.profiles.0.username of type string"
            )
        );
        assert!(b(r#"{"tcp":[{"type":"xmc","settings":{"hostname":5}}]}"#)
            .ends_with("cannot unmarshal number into Go struct field XMC.hostname of type string"));
        // `XMCProfile` 没有 password 字段：未知键被忽略，仍按 Build 顺序报 `empty password`。
        assert!(b(
            r#"{"tcp":[{"type":"xmc","settings":{"profiles":[{"username":"abc","password":5}]}}]}"#
        )
        .ends_with("> empty password"));
        // xmc 只注册在 tcp loader 上：udp 侧是 `unknown config id: xmc`。
        assert!(b(r#"{"udp":[{"type":"xmc","settings":{}}]}"#)
            .ends_with("infra/conf: unknown config id: xmc"));
        // 合法配置不在预检阶段报错。
        assert!(!b(
            r#"{"tcp":[{"type":"xmc","settings":{"profiles":[{"username":"abcdef","uuid":"00000000-0000-0000-0000-000000000000","texturesValue":"v","texturesSignature":"s"}],"password":"pw"}}]}"#
        )
        .contains("failed to build mask"));
    }
}

#[cfg(test)]
mod mask_build_tests {
    use super::*;

    fn b(kind: &str, c: &str) -> String {
        let mut cfg = String::from(
            "{\"inbounds\":[{\"port\":1,\"protocol\":\"socks\",\"settings\":65536,\"streamSettings\":{\"finalmask\":{\"",
        );
        cfg.push_str(kind);
        cfg.push_str("\":");
        cfg.push_str(c);
        cfg.push_str("}}}]}");
        inbound_build_error(&cfg).unwrap_or_default()
    }

    #[test]
    fn unknown_mask_type_reports_config_id() {
        // tcp 只有 filter/header-custom/fragment/sudoku/xmc；udp 没有 fragment 与 xmc。
        assert!(b("tcp", r#"[{"type":"noise","settings":{}}]"#).ends_with(
            "failed to build mask with type noise > infra/conf: unknown config id: noise"
        ));
        assert!(b(
            "udp",
            r#"[{"type":"fragment","settings":{"lengths":["abc"]}}]"#
        )
        .ends_with(
            "failed to build mask with type fragment > infra/conf: unknown config id: fragment"
        ));
        assert!(b("udp", r#"[{"type":"xmc","settings":{}}]"#)
            .ends_with("infra/conf: unknown config id: xmc"));
        assert!(b("tcp", r#"[{"type":"realm","settings":{}}]"#)
            .ends_with("infra/conf: unknown config id: realm"));
    }

    #[test]
    fn fragment_range_text_is_validated() {
        let want = "failed to build mask with type fragment > infra/conf: Invalid integer range, expected either string of form \"1-2\" or plain integer.";
        for bad in [
            r#"{"lengths":["abc"]}"#,
            r#"{"lengths":["1-"]}"#,
            r#"{"lengths":["1-2-3"]}"#,
            r#"{"lengths":[" 1"]}"#,
            r#"{"delays":["1.5"]}"#,
            r#"{"maxSplit":"x"}"#,
        ] {
            assert!(
                b(
                    "tcp",
                    &format!(r#"[{{"type":"fragment","settings":{bad}}}]"#)
                )
                .ends_with(want),
                "{bad}"
            );
        }
        for good in [
            r#"{"lengths":["1-2"]}"#,
            r#"{"lengths":[5]}"#,
            r#"{"lengths":["-1"]}"#,
            r#"{"maxSplit":8}"#,
        ] {
            assert!(
                !b(
                    "tcp",
                    &format!(r#"[{{"type":"fragment","settings":{good}}}]"#)
                )
                .contains("Invalid integer range"),
                "{good}"
            );
        }
    }

    #[test]
    fn header_custom_servers_shape() {
        // tcp 的 servers 是 `[][]TCPItem`：元素传对象即解码失败。
        assert!(b("tcp", r#"[{"type":"header-custom","settings":{"servers":[{"type":"hex"}]}}]"#)
            .ends_with("failed to build mask with type header-custom > json: cannot unmarshal object into HeaderCustomTCP.servers.0 of type []conf.TCPItem"));
        // 数组槽位内的 hex item 缺 packet。
        assert!(b(
            "tcp",
            r#"[{"type":"header-custom","settings":{"servers":[[{"type":"hex"}]]}}]"#
        )
        .ends_with("failed to build mask with type header-custom > unexpected end of JSON input"));
        // udp 的 servers 是 `[]UDPItem`：对象形态合法，不在这里报。
        assert!(!b(
            "udp",
            r#"[{"type":"header-custom","settings":{"servers":[{"type":"hex"}]}}]"#
        )
        .contains("failed to build mask"));
    }

    #[test]
    fn xicmp_udphop_realm_build_errors() {
        assert!(
            b("udp", r#"[{"type":"xicmp","settings":{"ips":["x"]}}]"#).ends_with(
                "failed to build mask with type xicmp > ParseAddr(\"x\"): unable to parse IP"
            )
        );
        assert!(b("udp", r#"[{"type":"udphop","settings":{"mode":"x"}}]"#)
            .ends_with("failed to build mask with type udphop > infra/conf: invalid mode x"));
        // mode 是逗号分隔的多段：合法性逐段判断，报错给的是出错的那段。
        assert!(b(
            "udp",
            r#"[{"type":"udphop","settings":{"mode":"a,perConnRemote"}}]"#
        )
        .ends_with("failed to build mask with type udphop > infra/conf: invalid mode a"));
        assert!(!b(
            "udp",
            r#"[{"type":"udphop","settings":{"mode":"intervalRemote,perConnRemote"}}]"#
        )
        .contains("invalid mode"));
        assert!(b("udp", r#"[{"type":"udphop","settings":{}}]"#)
            .ends_with("failed to build mask with type udphop > infra/conf: invalid mode "));
        assert!(
            b("udp", r#"[{"type":"realm","settings":{"url":"ftp://h"}}]"#)
                .ends_with("failed to build mask with type realm > infra/conf: invalid schemeftp")
        );
        assert!(b("udp", r#"[{"type":"realm","settings":{"url":"abc"}}]"#)
            .ends_with("failed to build mask with type realm > infra/conf: invalid scheme"));
        assert!(b(
            "udp",
            r#"[{"type":"realm","settings":{"url":"realm://h:443"}}]"#
        )
        .ends_with("failed to build mask with type realm > infra/conf: invalid token"));
        assert!(b("udp", r#"[{"type":"realm"}]"#)
            .ends_with("failed to build mask with type realm > infra/conf: invalid scheme"));
    }

    #[test]
    fn noise_mask_build_errors() {
        let head = "failed to build mask with type noise > infra/conf: ";
        // 脚本：非 .lua 结尾先报扩展名，.lua 找不到报不存在；脚本与 noise 互斥。
        assert!(b(
            "udp",
            r#"[{"type":"noise","settings":{"script":"return 1"}}]"#
        )
        .ends_with(&format!(
            "{head}failed to compile the noise script > Lua file extension must be .lua"
        )));
        assert!(
            b("udp", r#"[{"type":"noise","settings":{"script":"x.lua"}}]"#).ends_with(&format!(
                "{head}failed to compile the noise script > file does not exist"
            ))
        );
        assert!(b(
            "udp",
            r#"[{"type":"noise","settings":{"script":"x","noise":[{}]}}]"#
        )
        .ends_with(&format!(
            "{head}\"script\" and \"noise\" can't be used together"
        )));
        // item：packet 与 rand 互斥。
        assert!(b(
            "udp",
            r#"[{"type":"noise","settings":{"noise":[{"packet":"aGk=","rand":1}]}}]"#
        )
        .ends_with(&format!("{head}len(item.Packet) > 0 && item.Rand.To > 0")));
        // exp：缺 packet、空 exp、前段残留、未知 key、缺长度、长度越界、无参 key 带参。
        assert!(b(
            "udp",
            r#"[{"type":"noise","settings":{"noise":[{"type":"exp"}]}}]"#
        )
        .ends_with(&format!(
            "{head}\"packet\" of noise \"type\": \"exp\" must be a string > unexpected end of JSON input"
        )));
        for (exp, want) in [
            ("", "empty noise exp: "),
            ("abc", "invalid noise exp near abc"),
            ("<x 1>", "unknown <x> in noise exp"),
            ("<r>", "<r> in noise exp needs a size"),
            ("<r 0-70000>", "invalid size in noise exp: 0-70000"),
            ("<c 1>", "<c> in noise exp takes no argument"),
            ("<b>", "empty bytes in noise exp"),
        ] {
            let cfg = format!(
                r#"[{{"type":"noise","settings":{{"noise":[{{"type":"exp","packet":{}}}]}}}}]"#,
                serde_json::Value::String(exp.to_string())
            );
            assert!(b("udp", &cfg).ends_with(&format!("{head}{want}")), "{exp}");
        }
        // packet 解码：hex / base64 / 未知 type / 类型错。
        assert!(b(
            "udp",
            r#"[{"type":"noise","settings":{"noise":[{"type":"hex","packet":"zz"}]}}]"#
        )
        .ends_with(
            "failed to build mask with type noise > encoding/hex: invalid byte: U+007A 'z'"
        ));
        assert!(b(
            "udp",
            r#"[{"type":"noise","settings":{"noise":[{"type":"base64","packet":"zz"}]}}]"#
        )
        .ends_with("failed to build mask with type noise > illegal base64 data at input byte 0"));
        assert!(b(
            "udp",
            r#"[{"type":"noise","settings":{"noise":[{"type":"unknown","packet":"zz"}]}}]"#
        )
        .ends_with(&format!("{head}unknown type")));
        assert!(b(
            "udp",
            r#"[{"type":"noise","settings":{"noise":[{"type":"hex","packet":1}]}}]"#
        )
        .ends_with(
            "failed to build mask with type noise > json: cannot unmarshal number into Go value of type string"
        ));
        // randRange 越界（缺省 0-255）。
        assert!(b(
            "udp",
            r#"[{"type":"noise","settings":{"noise":[{"randRange":"0-300"}]}}]"#
        )
        .ends_with(&format!("{head}invalid randRange")));
        assert!(b(
            "udp",
            r#"[{"type":"noise","settings":{"noise":[{"randRange":"-1-2"}]}}]"#
        )
        .ends_with(&format!("{head}invalid randRange")));
    }

    #[test]
    fn filter_mask_build_errors() {
        let head = "failed to build mask with type filter > ";
        for key in ["blockedSourceIPs", "allowedSourceIPs"] {
            assert!(b(
                "udp",
                &format!(r#"[{{"type":"filter","settings":{{"{key}":["x"]}}}}]"#)
            )
            .ends_with(&format!(
                "{head}infra/conf: invalid \"{key}\" > common/geodata: illegal ip rule: x > common/geodata: unsupported address family"
            )));
        }
        assert!(b(
            "tcp",
            r#"[{"type":"filter","settings":{"blockedSourceIPs":["1.2.3.4/33"]}}]"#
        )
        .ends_with(&format!(
            "{head}infra/conf: invalid \"blockedSourceIPs\" > common/geodata: illegal ip rule: 1.2.3.4/33 > common/geodata: CIDR prefix length 33 exceeds max 32"
        )));
        assert!(b(
            "udp",
            r#"[{"type":"filter","settings":{"blockedSourceIPs":[1]}}]"#
        )
        .ends_with(&format!(
            "{head}json: cannot unmarshal number into Filter.blockedSourceIPs.0 of type string"
        )));
    }
}

#[cfg(test)]
mod stream_build_order_tests {
    use super::*;

    fn b(ss: &str) -> String {
        let cfg = [
            r#"{"inbounds":[{"port":1,"protocol":"socks","settings":65536,"streamSettings":"#,
            ss,
            r#"}]}"#,
        ]
        .concat();
        inbound_build_error(&cfg).unwrap_or_default()
    }

    #[test]
    fn raw_settings_share_tcp_header_build() {
        let want = "infra/conf: Failed to build RAW config. > infra/conf: invalid TCP header config > infra/conf: unknown config id: zzz";
        assert!(b(r#"{"network":"raw","rawSettings":{"header":{"type":"zzz"}}}"#).ends_with(want));
        // tcpSettings 走同一段。
        assert!(b(r#"{"tcpSettings":{"header":{"type":"zzz"}}}"#).ends_with(want));
        // 两者同时给时以 rawSettings 为准。
        assert!(b(
            r#"{"rawSettings":{"header":{"type":"aaa"}},"tcpSettings":{"header":{"type":"zzz"}}}"#
        )
        .ends_with("infra/conf: unknown config id: aaa"));
    }

    #[test]
    fn sockopt_domain_strategy_value() {
        assert!(b(r#"{"sockopt":{"domainStrategy":"zzz"}}"#).ends_with(
            "infra/conf: Failed to build sockopt. > infra/conf: unsupported domain strategy: zzz"
        ));
        // 大小写不敏感，空串与 AsIs 都合法。
        for ok in [
            r#"{"sockopt":{"domainStrategy":"UseIPv4v6"}}"#,
            r#"{"sockopt":{"domainStrategy":""}}"#,
            r#"{"sockopt":{"domainStrategy":"AsIs"}}"#,
        ] {
            assert!(!b(ok).contains("unsupported domain strategy"), "{ok}");
        }
    }
}

/// 递归收集所有「值为对象/数组」的 RawMessage 字段原文（`h2Params`、`template` 等）。
/// 返回源文本切片，缩进与换行原样保留——官方 `convert pb` 写进 ProtoBuf 的正是这些字节。
pub fn raw_message_values(raw: &str, keys: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    let Some(root) = parse(raw) else {
        return out;
    };
    collect_raw_messages(raw, &root, keys, &mut out);
    out
}

fn collect_raw_messages(raw: &str, node: &Node, keys: &[&str], out: &mut Vec<String>) {
    match &node.kind {
        Kind::Object(fields) => {
            for f in fields {
                if matches!(f.value.kind, Kind::Object(_) | Kind::Array(_))
                    && keys.iter().any(|k| f.key.eq_ignore_ascii_case(k))
                {
                    if let Some(text) = raw.get(f.value.start..f.value.end) {
                        out.push(text.to_string());
                    }
                }
                collect_raw_messages(raw, &f.value, keys, out);
            }
        }
        Kind::Array(items) => {
            for item in items {
                collect_raw_messages(raw, item, keys, out);
            }
        }
        Kind::Leaf(_) => {}
    }
}
