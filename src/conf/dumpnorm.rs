//! `-dump` 的 schema 规范化（批次 313）。
//!
//! 官方 `-dump` 走 `common/reflect.MarshalToJson`：把 `conf.Config` 反射成
//! `map[string]interface{}` 再序列化。反射规则（`marshal.go`）：
//!
//! - struct → map，键按字母序输出；
//! - 空 string / nil 指针 / nil slice 跳过（`isNullValue`），`omitempty` 且零值跳过；
//! - bool / 整数 / 浮点 / struct 值**总是输出**（零值也输出）；
//! - `json.RawMessage` 原样；
//! - `Int32Range`：`Left==Right` 输出数字，否则输出 `"a-b"`；
//! - `PortList`：单区间同端口输出数字，否则输出 `"a-b,c"`；
//! - `*Address` / `Address`：输出字符串。
//!
//! 这里为常用的 section/传输段建了字段表（名字 + 类型），按上表过滤未知键、补零值、
//! 做类型规范化。未建表的段（tlsSettings / wsSettings / … ）保持输入原样。

use serde_json::{Map, Value};

pub struct Field {
    pub name: &'static str,
    pub kind: Kind,
}

pub enum Kind {
    /// string：空串按 nil 跳过
    Str,
    /// bool：零值也输出
    Bool,
    /// 整数：零值也输出
    Int,
    /// `Int32Range`
    Range,
    /// `PortList`
    Port,
    /// `*Address`（输出字符串）
    Addr,
    /// `*Address` 且按官方 `Address.String()` 规范化：`env:` 前缀展开、去一层方括号、
    /// 首末非字母数字时 trim、IP 归一（IPv6 带方括号、IPv4-mapped 转 IPv4）。
    AddrNorm,
    /// `json.RawMessage` / `map` / `interface{}`：原样
    Raw,
    /// `*json.RawMessage`：nil / 缺失跳过，非 nil 原样
    RawPtr,
    /// `[]string`：nil 跳过，空数组输出 `[]`
    StrList,
    /// `StringList`：接受 `"a,b"` 字符串或数组，统一输出数组
    StrListFlex,
    /// Xray 的 `*StringList` 字段：数组原样（`null` 元素解成空串），单字符串按 `,` 切分，
    /// 不 trim、不过滤空段（`""` → `[""]`，`"a, b"` → `["a", " b"]`）
    StrListCsv,
    /// `*string`：指针非 nil 即输出（空串也输出）
    StrPtr,
    /// `duration.Duration`：`"10s"` / 数字 → 纳秒整数
    Duration,
    /// `*struct`：nil 跳过
    ObjRef(&'static [Field]),
    /// `*struct`，但字段表要延迟取。用于 `StreamConfig` 这类自引用结构
    /// （`downloadSettings` 里还是 `StreamConfig`），静态初始化期会成环。
    ObjLazy(fn() -> &'static [Field]),
    /// struct 值：总是输出（递归）
    ObjVal(&'static [Field]),
    /// `[]*struct`：`null` 元素保持 `null`
    ObjList(&'static [Field]),
    /// `[]struct`（值切片）：`null` 元素解成零值对象
    ObjValList(&'static [Field]),
    /// `map[string]string`：nil/缺失跳过，键按字母序、值原样（空串也输出）
    StrMap,
    /// `[]*CustomSockoptConfig`（批次 471）：元素是结构体，六字段（system/network/level/
    /// opt/value/type）键名大小写不敏感，dump 时规范成小写；值原样保留（含空串）。
    CustomSockoptList,
}

/// 官方 `infra/conf.Address` 的 dump 形态（`UnmarshalJSON` + `MarshalJSON`）：
///
/// 1. `UnmarshalJSON`：`env:` 前缀先用 `platform.NewEnvFlag(...).GetValue(func() string { return "" })`
///    展开——环境变量不存在时得到空串；
/// 2. 再 `net.ParseAddress`：`[v6]` 去掉一层方括号；首字符或末字符不是 ASCII 字母数字时
///    `strings.TrimSpace`；然后 `net.ParseIP`，成功即 IP、否则是域名（保留原串）；
/// 3. `MarshalJSON` 落到 `Address.String()`：IPv4 输出点分十进制；IPv6 输出 `[` + 压缩形式 + `]`；
///    `IPAddress()` 还会把 IPv4-mapped（`::ffff:1.2.3.4`）收敛成 4 字节 IPv4；域名原样。
pub(crate) fn dump_address(raw: &str) -> String {
    let expanded = match raw.strip_prefix("env:") {
        Some(name) => std::env::var(name).unwrap_or_default(),
        None => raw.to_string(),
    };
    let mut addr = expanded.as_str();
    let len = addr.len();
    if len > 1 && addr.starts_with('[') && addr.ends_with(']') {
        addr = &addr[1..len - 1];
    }
    if !addr.is_empty() {
        let bytes = addr.as_bytes();
        let head = bytes[0].is_ascii_alphanumeric();
        let tail = bytes[bytes.len() - 1].is_ascii_alphanumeric();
        if !head || !tail {
            addr = addr.trim();
        }
    }
    match addr.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => v4.to_string(),
        Ok(std::net::IpAddr::V6(v6)) => match v6.to_ipv4_mapped() {
            Some(v4) => v4.to_string(),
            None => format!("[{v6}]"),
        },
        Err(_) => addr.to_string(),
    }
}

fn find<'a>(obj: &'a Map<String, Value>, name: &str) -> Option<&'a Value> {
    if let Some(v) = obj.get(name) {
        return if v.is_null() { None } else { Some(v) };
    }
    // Go `encoding/json` 对字段名大小写不敏感（`loglevel` 命中 `logLevel`）
    obj.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v)
        .filter(|v| !v.is_null())
}

fn parse_int(s: &str) -> Option<i64> {
    s.trim().parse::<i64>().ok()
}

/// `Int32Range` 的输出形态：相等输出数字，否则 `"a-b"`（倒序会被摆正）。
fn norm_range(v: &Value) -> Value {
    if let Some(n) = v.as_i64() {
        return Value::from(n);
    }
    if let Some(s) = v.as_str() {
        let t = s.trim();
        if t.is_empty() {
            return Value::from(0);
        }
        if let Some(n) = parse_int(t) {
            return Value::from(n);
        }
        if let Some((a, b)) = t.split_once('-') {
            // 负数的 split 会切错，退化为「原样字符串」
            if let (Some(x), Some(y)) = (parse_int(a), parse_int(b)) {
                // 官方 `Int32Range.MarshalJSON` 按 `Left-Right` 原序输出，**不摆正**：
                // 输入 `"200-100"` 的 dump 就是 `"200-100"`（实测 26.11.9）。
                if x == y {
                    return Value::from(x);
                }
                return Value::String(format!("{x}-{y}"));
            }
        }
    }
    v.clone()
}

/// `PortList` 的输出形态：单端口输出数字，多段输出 `"a-b,c"`。
fn norm_port(v: &Value) -> Value {
    if let Some(n) = v.as_u64() {
        // `PortList.UnmarshalJSON` 对数字 0 不追加区间 → 输出空串
        return if n == 0 {
            Value::String(String::new())
        } else {
            Value::from(n)
        };
    }
    if let Some(s) = v.as_str() {
        let t = s.trim();
        if t.is_empty() {
            return Value::String(String::new());
        }
        if t == "null" {
            // `parseIntPort` 用 `json.Unmarshal([]byte(s), &p)` 解端口，Go 把 `null`
            // 解成 no-op（p 保持 0）且不报错；随后这个 Range{0,0} 被无条件追加，
            // dump 输出单个 `0`（与数字 0 输入不同，那条走 `number != 0` 不追加）。
            return Value::from(0);
        }
        if let Some(parts) = t.split_once(',') {
            let _ = parts;
            return Value::String(t.to_string());
        }
        if let Some((a, b)) = t.split_once('-') {
            if let (Some(x), Some(y)) = (parse_int(a), parse_int(b)) {
                if x == y {
                    return Value::from(x);
                }
                return Value::String(format!("{x}-{y}"));
            }
            return Value::String(t.to_string());
        }
        if let Some(n) = parse_int(t) {
            return Value::from(n);
        }
    }
    v.clone()
}

fn norm_strlist(v: &Value) -> Value {
    match v {
        Value::Array(items) => Value::Array(items.clone()),
        Value::String(s) => Value::Array(
            s.split(',')
                .map(|x| x.trim())
                .filter(|x| !x.is_empty())
                .map(|x| Value::String(x.to_string()))
                .collect(),
        ),
        _ => v.clone(),
    }
}

/// `duration.Duration`（int64 纳秒）的输入形态：`"1m30s"` / `"100ms"` / 数字。
fn norm_duration(v: &Value) -> Value {
    if let Some(n) = v.as_i64() {
        return Value::from(n);
    }
    let Some(s) = v.as_str() else {
        return v.clone();
    };
    let t = s.trim();
    if let Some(n) = parse_int(t) {
        return Value::from(n);
    }
    match parse_go_duration(t) {
        Some(ns) => Value::from(ns),
        None => Value::String(t.to_string()),
    }
}

fn parse_go_duration(s: &str) -> Option<i64> {
    if s.is_empty() {
        return None;
    }
    let mut total: f64 = 0.0;
    let mut num = String::new();
    let mut unit = String::new();
    let mut any = false;
    let it = s.chars().peekable();
    for c in it {
        if c.is_ascii_digit() || c == '.' || (c == '-' && num.is_empty() && unit.is_empty()) {
            if !unit.is_empty() {
                total += apply_unit(&num, &unit)?;
                unit.clear();
                num.clear();
                any = true;
            }
            num.push(c);
        } else {
            unit.push(c);
        }
    }
    if num.is_empty() || unit.is_empty() {
        return None;
    }
    total += apply_unit(&num, &unit)?;
    let _ = any;
    Some(total as i64)
}

fn apply_unit(num: &str, unit: &str) -> Option<f64> {
    let n: f64 = num.parse().ok()?;
    let factor = match unit {
        "ns" => 1.0,
        "us" | "µs" => 1_000.0,
        "ms" => 1_000_000.0,
        "s" => 1_000_000_000.0,
        "m" => 60_000_000_000.0,
        "h" => 3_600_000_000_000.0,
        _ => return None,
    };
    Some(n * factor)
}

fn apply_list(v: &Value, schema: &'static [Field], keep_null: bool) -> Value {
    match v {
        // `[]*struct` 的 `null` 是 nil 指针，官方 dump 保持 `null`；
        // `[]struct` 的 `null` 解成零值对象（批次 321）。
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|i| {
                    if keep_null && i.is_null() {
                        Value::Null
                    } else {
                        apply_schema(i, schema)
                    }
                })
                .collect(),
        ),
        _ => v.clone(),
    }
}

/// 批次 471：规范化单个 `customSockopt` 元素对象的键名。
///
/// 官方 `infra/conf/transport_sockopt.go` 的 `CustomSockoptConfig` 六字段（system/network/
/// level/opt/value/type）是结构体字段，Go 匹配大小写不敏感，`-dump` 重序列化时统一成小写。
/// 这里只做键名 ASCII 小写化，值原样保留（含空串）；非对象元素原样返回。
fn norm_custom_sockopt(v: &Value) -> Value {
    let Some(o) = v.as_object() else {
        return v.clone();
    };
    const KNOWN: &[&str] = &["system", "network", "level", "opt", "value", "type"];
    let mut m = Map::new();
    for (k, val) in o {
        let lk = k.to_ascii_lowercase();
        if KNOWN.contains(&lk.as_str()) {
            m.insert(lk, val.clone());
        } else {
            // 未知键不主动丢弃（本批只收字段名层大小写，不扩散到字段过滤）。
            m.insert(k.clone(), val.clone());
        }
    }
    Value::Object(m)
}

/// 按字段表输出：未知键丢弃、缺失的零值字段补上、类型规范化。
pub fn apply_schema(v: &Value, schema: &'static [Field]) -> Value {
    let empty = Map::new();
    let synth;
    let obj: &Map<String, Value> = if let Some(o) = v.as_object() {
        o
    } else if let Some(s) = v
        .as_str()
        .filter(|_| schema.iter().any(|f| f.name == "address"))
    {
        // 官方 `NameServerConfig.UnmarshalJSON` 允许 `"8.8.8.8"` 这种字符串形式
        let mut m = Map::new();
        m.insert("address".to_string(), Value::String(s.to_string()));
        synth = m;
        &synth
    } else {
        &empty
    };
    let mut out = Map::new();
    for f in schema {
        let got = find(obj, f.name);
        match (&f.kind, got) {
            (Kind::Bool, Some(x)) => {
                out.insert(
                    f.name.to_string(),
                    Value::Bool(x.as_bool().unwrap_or(false)),
                );
            }
            (Kind::Bool, None) => {
                out.insert(f.name.to_string(), Value::Bool(false));
            }
            (Kind::Int, Some(x)) => {
                out.insert(f.name.to_string(), x.clone());
            }
            (Kind::Int, None) => {
                out.insert(f.name.to_string(), Value::from(0));
            }
            (Kind::Range, Some(x)) => {
                out.insert(f.name.to_string(), norm_range(x));
            }
            (Kind::Range, None) => {
                out.insert(f.name.to_string(), Value::from(0));
            }
            (Kind::Port, Some(x)) => {
                out.insert(f.name.to_string(), norm_port(x));
            }
            (Kind::Str, Some(x)) => {
                if let Some(s) = x.as_str() {
                    if !s.is_empty() {
                        out.insert(f.name.to_string(), Value::String(s.to_string()));
                    }
                }
            }
            (Kind::Addr, Some(x)) => {
                if let Some(s) = x.as_str() {
                    out.insert(f.name.to_string(), Value::String(s.to_string()));
                }
            }
            (Kind::AddrNorm, Some(x)) => {
                if let Some(s) = x.as_str() {
                    out.insert(f.name.to_string(), Value::String(dump_address(s)));
                }
            }
            (Kind::StrPtr, Some(x)) => {
                if let Some(s) = x.as_str() {
                    out.insert(f.name.to_string(), Value::String(s.to_string()));
                }
            }
            // `[]string`：Go 把 `null` 元素解成零值空串（批次 318）。
            (Kind::StrList, Some(Value::Array(items))) => {
                out.insert(
                    f.name.to_string(),
                    Value::Array(
                        items
                            .iter()
                            .map(|i| match i {
                                Value::Null => Value::String(String::new()),
                                other => other.clone(),
                            })
                            .collect(),
                    ),
                );
            }
            (Kind::Raw, Some(x)) => {
                out.insert(f.name.to_string(), x.clone());
            }
            (Kind::RawPtr, Some(x)) => {
                out.insert(f.name.to_string(), x.clone());
            }
            (Kind::StrListFlex, Some(x)) => {
                out.insert(f.name.to_string(), norm_strlist(x));
            }
            // `*StringList`：数组与 `[]string` 同规则；单字符串按 `,` 原样切分，
            // 不 trim、不过滤空段（官方 `strings.Split` 的直译）。
            (Kind::StrListCsv, Some(x)) => {
                let v = match x {
                    Value::Array(items) => Value::Array(
                        items
                            .iter()
                            .map(|i| match i {
                                Value::Null => Value::String(String::new()),
                                other => other.clone(),
                            })
                            .collect(),
                    ),
                    Value::String(s) => Value::Array(
                        s.split(',')
                            .map(|part| Value::String(part.to_string()))
                            .collect(),
                    ),
                    other => other.clone(),
                };
                out.insert(f.name.to_string(), v);
            }

            (Kind::Duration, Some(x)) => {
                out.insert(f.name.to_string(), norm_duration(x));
            }
            (Kind::Duration, None) => {
                out.insert(f.name.to_string(), Value::from(0));
            }
            (Kind::ObjRef(sub), Some(x)) => {
                out.insert(f.name.to_string(), apply_schema(x, sub));
            }
            (Kind::ObjLazy(get), Some(x)) => {
                out.insert(f.name.to_string(), apply_schema(x, get()));
            }
            (Kind::ObjVal(sub), Some(x)) => {
                out.insert(f.name.to_string(), apply_schema(x, sub));
            }
            (Kind::ObjVal(sub), None) => {
                out.insert(f.name.to_string(), apply_schema(&Value::Null, sub));
            }
            (Kind::ObjList(sub), Some(x)) => {
                out.insert(f.name.to_string(), apply_list(x, sub, true));
            }
            (Kind::ObjValList(sub), Some(x)) => {
                out.insert(f.name.to_string(), apply_list(x, sub, false));
            }
            (Kind::StrMap, Some(x)) => {
                if let Some(o) = x.as_object() {
                    let mut m = Map::new();
                    let mut keys: Vec<&String> = o.keys().collect();
                    keys.sort();
                    for k in keys {
                        if let Some(val) = o[k].as_str() {
                            m.insert(k.clone(), Value::String(val.to_string()));
                        }
                    }
                    out.insert(f.name.to_string(), Value::Object(m));
                }
            }
            (Kind::CustomSockoptList, Some(Value::Array(items))) => {
                // 批次 471：customSockopt 元素字段名层规范化（官方 dump 重序列化为小写六字段）。
                let elems: Vec<Value> = items.iter().map(norm_custom_sockopt).collect();
                out.insert(f.name.to_string(), Value::Array(elems));
            }
            _ => {}
        }
    }
    Value::Object(out)
}

/// `LimitFallback`（无 json tag，键名是 Go 字段名原样）。
static LIMIT_FALLBACK: &[Field] = &[
    Field {
        name: "AfterBytes",
        kind: Kind::Int,
    },
    Field {
        name: "BytesPerSec",
        kind: Kind::Int,
    },
    Field {
        name: "BurstBytesPerSec",
        kind: Kind::Int,
    },
];

pub static REALITY: &[Field] = &[
    Field {
        name: "masterKeyLog",
        kind: Kind::Str,
    },
    Field {
        name: "show",
        kind: Kind::Bool,
    },
    Field {
        name: "target",
        kind: Kind::Raw,
    },
    Field {
        name: "dest",
        kind: Kind::Raw,
    },
    Field {
        name: "type",
        kind: Kind::Str,
    },
    Field {
        name: "xver",
        kind: Kind::Int,
    },
    Field {
        name: "serverNames",
        kind: Kind::StrList,
    },
    Field {
        name: "privateKey",
        kind: Kind::Str,
    },
    Field {
        name: "minClientVer",
        kind: Kind::Str,
    },
    Field {
        name: "maxClientVer",
        kind: Kind::Str,
    },
    Field {
        name: "maxTimeDiff",
        kind: Kind::Int,
    },
    Field {
        name: "shortIds",
        kind: Kind::StrList,
    },
    Field {
        name: "mldsa65Seed",
        kind: Kind::Str,
    },
    Field {
        name: "limitFallbackUpload",
        kind: Kind::ObjVal(LIMIT_FALLBACK),
    },
    Field {
        name: "limitFallbackDownload",
        kind: Kind::ObjVal(LIMIT_FALLBACK),
    },
    Field {
        name: "fingerprint",
        kind: Kind::Str,
    },
    Field {
        name: "serverName",
        kind: Kind::Str,
    },
    Field {
        name: "password",
        kind: Kind::Str,
    },
    Field {
        name: "publicKey",
        kind: Kind::Str,
    },
    Field {
        name: "shortId",
        kind: Kind::Str,
    },
    Field {
        name: "mldsa65Verify",
        kind: Kind::Str,
    },
    Field {
        name: "spiderX",
        kind: Kind::Str,
    },
];

static XMUX: &[Field] = &[
    Field {
        name: "maxConcurrency",
        kind: Kind::Range,
    },
    Field {
        name: "maxConnections",
        kind: Kind::Range,
    },
    Field {
        name: "cMaxReuseTimes",
        kind: Kind::Range,
    },
    Field {
        name: "hMaxRequestTimes",
        kind: Kind::Range,
    },
    Field {
        name: "hMaxReusableSecs",
        kind: Kind::Range,
    },
    Field {
        name: "hKeepAlivePeriod",
        kind: Kind::Int,
    },
];

pub static XHTTP: &[Field] = &[
    Field {
        name: "host",
        kind: Kind::Str,
    },
    Field {
        name: "path",
        kind: Kind::Str,
    },
    Field {
        name: "mode",
        kind: Kind::Str,
    },
    Field {
        name: "headers",
        kind: Kind::Raw,
    },
    Field {
        name: "xPaddingBytes",
        kind: Kind::Range,
    },
    Field {
        name: "xPaddingObfsMode",
        kind: Kind::Bool,
    },
    Field {
        name: "xPaddingKey",
        kind: Kind::Str,
    },
    Field {
        name: "xPaddingHeader",
        kind: Kind::Str,
    },
    Field {
        name: "xPaddingPlacement",
        kind: Kind::Str,
    },
    Field {
        name: "xPaddingMethod",
        kind: Kind::Str,
    },
    Field {
        name: "uplinkHTTPMethod",
        kind: Kind::Str,
    },
    Field {
        name: "sessionIDPlacement",
        kind: Kind::Str,
    },
    Field {
        name: "sessionIDKey",
        kind: Kind::Str,
    },
    Field {
        name: "sessionIDTable",
        kind: Kind::Str,
    },
    Field {
        name: "sessionIDLength",
        kind: Kind::Range,
    },
    Field {
        name: "seqPlacement",
        kind: Kind::Str,
    },
    Field {
        name: "seqKey",
        kind: Kind::Str,
    },
    Field {
        name: "uplinkDataPlacement",
        kind: Kind::Str,
    },
    Field {
        name: "uplinkDataKey",
        kind: Kind::Str,
    },
    Field {
        name: "uplinkChunkSize",
        kind: Kind::Range,
    },
    Field {
        name: "noGRPCHeader",
        kind: Kind::Bool,
    },
    Field {
        name: "noSSEHeader",
        kind: Kind::Bool,
    },
    Field {
        name: "scMaxEachPostBytes",
        kind: Kind::Range,
    },
    Field {
        name: "scMinPostsIntervalMs",
        kind: Kind::Range,
    },
    Field {
        name: "scMaxBufferedPosts",
        kind: Kind::Int,
    },
    Field {
        name: "scStreamUpServerSecs",
        kind: Kind::Range,
    },
    Field {
        name: "serverMaxHeaderBytes",
        kind: Kind::Int,
    },
    Field {
        name: "xmux",
        kind: Kind::ObjVal(XMUX),
    },
    Field {
        name: "downloadSettings",
        // 官方是 `*StreamConfig`（不是 RawMessage）：dump 时按 StreamConfig 递归反射，
        // 所以嵌套段里的零值字段（port、xhttpSettings 的 bool/int、xmux 的区间）都会补出来。
        kind: Kind::ObjLazy(|| STREAM_SETTINGS),
    },
    Field {
        name: "h2Params",
        kind: Kind::Raw,
    },
    Field {
        name: "extra",
        kind: Kind::Raw,
    },
];

pub static KCP: &[Field] = &[
    Field {
        name: "mtu",
        kind: Kind::Raw,
    },
    Field {
        name: "tti",
        kind: Kind::Raw,
    },
    Field {
        name: "uplinkCapacity",
        kind: Kind::Raw,
    },
    Field {
        name: "downlinkCapacity",
        kind: Kind::Raw,
    },
    Field {
        name: "cwndMultiplier",
        kind: Kind::Raw,
    },
    Field {
        name: "maxSendingWindow",
        kind: Kind::Raw,
    },
    Field {
        name: "header",
        kind: Kind::Raw,
    },
    Field {
        name: "seed",
        kind: Kind::Str,
    },
];

pub static GRPC: &[Field] = &[
    Field {
        name: "authority",
        kind: Kind::Str,
    },
    Field {
        name: "serviceName",
        kind: Kind::Str,
    },
    Field {
        name: "multiMode",
        kind: Kind::Bool,
    },
    Field {
        name: "idle_timeout",
        kind: Kind::Int,
    },
    Field {
        name: "health_check_timeout",
        kind: Kind::Int,
    },
    Field {
        name: "permit_without_stream",
        kind: Kind::Bool,
    },
    Field {
        name: "initial_windows_size",
        kind: Kind::Int,
    },
    Field {
        name: "user_agent",
        kind: Kind::Str,
    },
];

pub static SOCKOPT: &[Field] = &[
    Field {
        name: "mark",
        kind: Kind::Int,
    },
    Field {
        name: "tcpFastOpen",
        kind: Kind::Raw,
    },
    Field {
        name: "tproxy",
        kind: Kind::Str,
    },
    Field {
        name: "acceptProxyProtocol",
        kind: Kind::Bool,
    },
    Field {
        name: "domainStrategy",
        kind: Kind::StrPtr,
    },
    Field {
        name: "dialerProxy",
        kind: Kind::Str,
    },
    Field {
        name: "tcpKeepAliveInterval",
        kind: Kind::Int,
    },
    Field {
        name: "tcpKeepAliveIdle",
        kind: Kind::Int,
    },
    Field {
        name: "tcpCongestion",
        kind: Kind::Str,
    },
    Field {
        name: "tcpWindowClamp",
        kind: Kind::Int,
    },
    Field {
        name: "tcpMaxSeg",
        kind: Kind::Int,
    },
    Field {
        name: "penetrate",
        kind: Kind::Bool,
    },
    Field {
        name: "tcpUserTimeout",
        kind: Kind::Int,
    },
    Field {
        name: "v6only",
        kind: Kind::Bool,
    },
    Field {
        name: "interface",
        kind: Kind::Str,
    },
    Field {
        name: "tcpMptcp",
        kind: Kind::Bool,
    },
    Field {
        name: "customSockopt",
        kind: Kind::CustomSockoptList,
    },
    Field {
        name: "addressPortStrategy",
        kind: Kind::Str,
    },
    Field {
        name: "happyEyeballs",
        kind: Kind::Raw,
    },
    Field {
        name: "trustedXForwardedFor",
        kind: Kind::StrList,
    },
];

pub static SNIFFING: &[Field] = &[
    Field {
        name: "enabled",
        kind: Kind::Bool,
    },
    Field {
        name: "destOverride",
        kind: Kind::StrListCsv,
    },
    Field {
        name: "domainsExcluded",
        kind: Kind::StrListCsv,
    },
    Field {
        name: "ipsExcluded",
        kind: Kind::StrListCsv,
    },
    Field {
        name: "metadataOnly",
        kind: Kind::Bool,
    },
    Field {
        name: "routeOnly",
        kind: Kind::Bool,
    },
];

pub static MUX: &[Field] = &[
    Field {
        name: "enabled",
        kind: Kind::Bool,
    },
    Field {
        name: "concurrency",
        kind: Kind::Int,
    },
    Field {
        name: "xudpConcurrency",
        kind: Kind::Int,
    },
    Field {
        name: "xudpProxyUDP443",
        kind: Kind::Str,
    },
];

pub static POLICY_LEVEL: &[Field] = &[
    Field {
        name: "handshake",
        kind: Kind::Raw,
    },
    Field {
        name: "connIdle",
        kind: Kind::Raw,
    },
    Field {
        name: "uplinkOnly",
        kind: Kind::Raw,
    },
    Field {
        name: "downlinkOnly",
        kind: Kind::Raw,
    },
    Field {
        name: "statsUserUplink",
        kind: Kind::Bool,
    },
    Field {
        name: "statsUserDownlink",
        kind: Kind::Bool,
    },
    Field {
        name: "statsUserOnline",
        kind: Kind::Bool,
    },
    Field {
        name: "bufferSize",
        kind: Kind::Raw,
    },
];

static DNS_SERVER: &[Field] = &[
    Field {
        name: "id",
        kind: Kind::Str,
    },
    Field {
        name: "address",
        kind: Kind::AddrNorm,
    },
    Field {
        name: "clientIp",
        kind: Kind::AddrNorm,
    },
    Field {
        name: "port",
        kind: Kind::Int,
    },
    Field {
        name: "skipFallback",
        kind: Kind::Bool,
    },
    Field {
        name: "domains",
        kind: Kind::StrListCsv,
    },
    Field {
        name: "expectedIPs",
        kind: Kind::StrListCsv,
    },
    Field {
        name: "expectIPs",
        kind: Kind::StrListCsv,
    },
    Field {
        name: "queryStrategy",
        kind: Kind::Str,
    },
    Field {
        name: "tag",
        kind: Kind::Str,
    },
    Field {
        name: "timeoutMs",
        kind: Kind::Int,
    },
    Field {
        name: "disableCache",
        kind: Kind::Raw,
    },
    Field {
        name: "serveStale",
        kind: Kind::Raw,
    },
    Field {
        name: "serveExpiredTTL",
        kind: Kind::Raw,
    },
    Field {
        name: "finalQuery",
        kind: Kind::Bool,
    },
    Field {
        name: "unexpectedIPs",
        kind: Kind::StrListCsv,
    },
];

pub static DNS: &[Field] = &[
    Field {
        name: "servers",
        kind: Kind::ObjList(DNS_SERVER),
    },
    Field {
        name: "script",
        kind: Kind::Str,
    },
    Field {
        name: "hosts",
        kind: Kind::Raw,
    },
    Field {
        name: "clientIp",
        kind: Kind::AddrNorm,
    },
    Field {
        name: "tag",
        kind: Kind::Str,
    },
    Field {
        name: "queryStrategy",
        kind: Kind::Str,
    },
    Field {
        name: "disableCache",
        kind: Kind::Bool,
    },
    Field {
        name: "serveStale",
        kind: Kind::Bool,
    },
    Field {
        name: "serveExpiredTTL",
        kind: Kind::Int,
    },
    Field {
        name: "disableFallback",
        kind: Kind::Bool,
    },
    Field {
        name: "disableFallbackIfMatch",
        kind: Kind::Bool,
    },
    Field {
        name: "enableParallelQuery",
        kind: Kind::Bool,
    },
    Field {
        name: "useSystemHosts",
        kind: Kind::Bool,
    },
];

static TLS_CERT: &[Field] = &[
    Field {
        name: "certificateFile",
        kind: Kind::Str,
    },
    Field {
        name: "certificate",
        kind: Kind::StrList,
    },
    Field {
        name: "keyFile",
        kind: Kind::Str,
    },
    Field {
        name: "key",
        kind: Kind::StrList,
    },
    Field {
        name: "usage",
        kind: Kind::Str,
    },
    Field {
        name: "ocspStapling",
        kind: Kind::Int,
    },
    Field {
        name: "oneTimeLoading",
        kind: Kind::Bool,
    },
    Field {
        name: "buildChain",
        kind: Kind::Bool,
    },
];

pub static TLS: &[Field] = &[
    Field {
        name: "allowInsecure",
        kind: Kind::Bool,
    },
    Field {
        name: "certificates",
        kind: Kind::ObjList(TLS_CERT),
    },
    Field {
        name: "serverName",
        kind: Kind::Str,
    },
    Field {
        name: "alpn",
        kind: Kind::StrListCsv,
    },
    Field {
        name: "enableSessionResumption",
        kind: Kind::Bool,
    },
    Field {
        name: "disableSystemRoot",
        kind: Kind::Bool,
    },
    Field {
        name: "minVersion",
        kind: Kind::Str,
    },
    Field {
        name: "maxVersion",
        kind: Kind::Str,
    },
    Field {
        name: "cipherSuites",
        kind: Kind::Str,
    },
    Field {
        name: "fingerprint",
        kind: Kind::Str,
    },
    Field {
        name: "rejectUnknownSni",
        kind: Kind::Bool,
    },
    Field {
        name: "curvePreferences",
        kind: Kind::StrListCsv,
    },
    Field {
        name: "masterKeyLog",
        kind: Kind::Str,
    },
    Field {
        name: "pinnedPeerCertSha256",
        kind: Kind::Str,
    },
    Field {
        name: "verifyPeerCertByName",
        kind: Kind::Str,
    },
    Field {
        name: "echServerKeys",
        kind: Kind::Str,
    },
    Field {
        name: "echConfigList",
        kind: Kind::Str,
    },
    Field {
        name: "echSockopt",
        kind: Kind::ObjRef(SOCKOPT),
    },
    Field {
        name: "useSystemCA",
        kind: Kind::Bool,
    },
];

pub static WS: &[Field] = &[
    Field {
        name: "host",
        kind: Kind::Str,
    },
    Field {
        name: "path",
        kind: Kind::Str,
    },
    Field {
        name: "headers",
        kind: Kind::Raw,
    },
    Field {
        name: "acceptProxyProtocol",
        kind: Kind::Bool,
    },
    Field {
        name: "heartbeatPeriod",
        kind: Kind::Int,
    },
];

pub static HTTPUPGRADE: &[Field] = &[
    Field {
        name: "host",
        kind: Kind::Str,
    },
    Field {
        name: "path",
        kind: Kind::Str,
    },
    Field {
        name: "headers",
        kind: Kind::Raw,
    },
    Field {
        name: "acceptProxyProtocol",
        kind: Kind::Bool,
    },
];

pub static TCP: &[Field] = &[
    Field {
        name: "header",
        kind: Kind::Raw,
    },
    Field {
        name: "acceptProxyProtocol",
        kind: Kind::Bool,
    },
];

pub static WARP: &[Field] = &[
    Field {
        name: "privateKey",
        kind: Kind::Str,
    },
    Field {
        name: "publicKey",
        kind: Kind::Str,
    },
    Field {
        name: "address",
        kind: Kind::StrList,
    },
];

pub static MASQUE: &[Field] = &[
    Field {
        name: "host",
        kind: Kind::Str,
    },
    Field {
        name: "path",
        kind: Kind::Str,
    },
    Field {
        name: "user",
        kind: Kind::Str,
    },
    Field {
        name: "pass",
        kind: Kind::Str,
    },
    Field {
        name: "headers",
        kind: Kind::Raw,
    },
    Field {
        name: "warp",
        kind: Kind::ObjRef(WARP),
    },
    Field {
        name: "xmux",
        kind: Kind::ObjVal(XMUX),
    },
];

static XDRIVE_S3: &[Field] = &[
    Field {
        name: "endpoint",
        kind: Kind::Str,
    },
    Field {
        name: "region",
        kind: Kind::Str,
    },
    Field {
        name: "bucket",
        kind: Kind::Str,
    },
    Field {
        name: "pathStyle",
        kind: Kind::Raw,
    },
];

pub static XDRIVE: &[Field] = &[
    Field {
        name: "remoteFolder",
        kind: Kind::Str,
    },
    Field {
        name: "service",
        kind: Kind::Str,
    },
    Field {
        name: "secrets",
        kind: Kind::StrList,
    },
    Field {
        name: "segmentBytes",
        kind: Kind::Int,
    },
    Field {
        name: "flushIntervalMs",
        kind: Kind::Int,
    },
    Field {
        name: "pollIntervalMs",
        kind: Kind::Int,
    },
    Field {
        name: "maxPollIntervalMs",
        kind: Kind::Int,
    },
    Field {
        name: "sessionTtlSeconds",
        kind: Kind::Int,
    },
    Field {
        name: "concurrency",
        kind: Kind::Int,
    },
    Field {
        name: "eagerWindowMs",
        kind: Kind::Int,
    },
    Field {
        name: "holeTimeoutMs",
        kind: Kind::Int,
    },
    Field {
        name: "template",
        kind: Kind::Raw,
    },
    Field {
        name: "s3",
        kind: Kind::ObjRef(XDRIVE_S3),
    },
    Field {
        name: "xmux",
        kind: Kind::ObjVal(XMUX),
    },
];

pub static QUIC_PARAMS: &[Field] = &[
    Field {
        name: "congestion",
        kind: Kind::Str,
    },
    Field {
        name: "debug",
        kind: Kind::Bool,
    },
    Field {
        name: "bbrProfile",
        kind: Kind::Str,
    },
    Field {
        name: "brutalUp",
        kind: Kind::Str,
    },
    Field {
        name: "brutalDown",
        kind: Kind::Str,
    },
    Field {
        name: "brutalDisableLossCompensation",
        kind: Kind::Bool,
    },
    Field {
        name: "initStreamReceiveWindow",
        kind: Kind::Int,
    },
    Field {
        name: "maxStreamReceiveWindow",
        kind: Kind::Int,
    },
    Field {
        name: "initConnectionReceiveWindow",
        kind: Kind::Int,
    },
    Field {
        name: "maxConnectionReceiveWindow",
        kind: Kind::Int,
    },
    Field {
        name: "maxIdleTimeout",
        kind: Kind::Int,
    },
    Field {
        name: "keepAlivePeriod",
        kind: Kind::Int,
    },
    Field {
        name: "disablePathMTUDiscovery",
        kind: Kind::Bool,
    },
    Field {
        name: "disableChromeParrot",
        kind: Kind::Bool,
    },
    Field {
        name: "disableGSO",
        kind: Kind::Bool,
    },
    Field {
        name: "maxIncomingStreams",
        kind: Kind::Int,
    },
    Field {
        name: "disableStatelessReset",
        kind: Kind::Bool,
    },
];

/// 官方 `infra/conf.Mask`（`finalmask.tcp` / `finalmask.udp` 的元素）：
/// `Type string` + `Settings *json.RawMessage`。settings 是 RawMessage，内部原样保留；
/// settings 为 nil（缺失或显式 null）时整键省略。
static MASK: &[Field] = &[
    Field {
        name: "type",
        kind: Kind::Str,
    },
    Field {
        name: "settings",
        kind: Kind::RawPtr,
    },
];

pub static FINALMASK: &[Field] = &[
    Field {
        name: "tcp",
        kind: Kind::ObjValList(MASK),
    },
    Field {
        name: "udp",
        kind: Kind::ObjValList(MASK),
    },
    Field {
        name: "quicParams",
        kind: Kind::ObjRef(QUIC_PARAMS),
    },
];

static STRATEGY: &[Field] = &[
    Field {
        name: "type",
        kind: Kind::Str,
    },
    Field {
        name: "settings",
        kind: Kind::Raw,
    },
];

static BALANCER: &[Field] = &[
    Field {
        name: "tag",
        kind: Kind::Str,
    },
    Field {
        // 官方 `BalancingRule.Selector *StringList`：字符串形式走 `strings.Split(s, ",")`，
        // 空串得到一项 `[""]`（不过滤空段），与 `StrListCsv` 同规则。
        name: "selector",
        kind: Kind::StrListCsv,
    },
    Field {
        name: "strategy",
        kind: Kind::ObjVal(STRATEGY),
    },
    Field {
        name: "fallbackTag",
        kind: Kind::Str,
    },
];

pub static ROUTING: &[Field] = &[
    Field {
        name: "rules",
        kind: Kind::Raw,
    },
    Field {
        name: "domainStrategy",
        kind: Kind::StrPtr,
    },
    Field {
        name: "balancers",
        kind: Kind::ObjList(BALANCER),
    },
    Field {
        name: "script",
        kind: Kind::Str,
    },
];

pub static OBSERVATORY: &[Field] = &[
    Field {
        name: "subjectSelector",
        kind: Kind::StrList,
    },
    Field {
        name: "probeURL",
        kind: Kind::Str,
    },
    Field {
        name: "probeInterval",
        kind: Kind::Duration,
    },
    Field {
        name: "enableConcurrency",
        kind: Kind::Bool,
    },
];

static HEALTH_CHECK: &[Field] = &[
    Field {
        name: "destination",
        kind: Kind::Str,
    },
    Field {
        name: "connectivity",
        kind: Kind::Str,
    },
    Field {
        name: "interval",
        kind: Kind::Duration,
    },
    Field {
        name: "sampling",
        kind: Kind::Int,
    },
    Field {
        name: "timeout",
        kind: Kind::Duration,
    },
    Field {
        name: "httpMethod",
        kind: Kind::Str,
    },
];

pub static BURST_OBSERVATORY: &[Field] = &[
    Field {
        name: "subjectSelector",
        kind: Kind::StrList,
    },
    Field {
        name: "pingConfig",
        kind: Kind::ObjRef(HEALTH_CHECK),
    },
];

pub static METRICS: &[Field] = &[
    Field {
        name: "tag",
        kind: Kind::Str,
    },
    Field {
        name: "listen",
        kind: Kind::Str,
    },
];

pub static SYSTEM_POLICY: &[Field] = &[
    Field {
        name: "statsInboundUplink",
        kind: Kind::Bool,
    },
    Field {
        name: "statsInboundDownlink",
        kind: Kind::Bool,
    },
    Field {
        name: "statsOutboundUplink",
        kind: Kind::Bool,
    },
    Field {
        name: "statsOutboundDownlink",
        kind: Kind::Bool,
    },
];

static GEODATA_ASSET: &[Field] = &[
    Field {
        name: "url",
        kind: Kind::Str,
    },
    Field {
        name: "file",
        kind: Kind::Str,
    },
];

pub static GEODATA: &[Field] = &[
    Field {
        name: "cron",
        kind: Kind::StrPtr,
    },
    Field {
        name: "outbound",
        kind: Kind::Str,
    },
    Field {
        name: "assets",
        kind: Kind::ObjList(GEODATA_ASSET),
    },
];

pub static API: &[Field] = &[
    Field {
        name: "tag",
        kind: Kind::Str,
    },
    Field {
        name: "listen",
        kind: Kind::Str,
    },
    Field {
        name: "services",
        kind: Kind::StrList,
    },
];

static REVERSE_ITEM: &[Field] = &[
    Field {
        name: "tag",
        kind: Kind::Str,
    },
    Field {
        name: "domain",
        kind: Kind::Str,
    },
];

pub static REVERSE: &[Field] = &[
    Field {
        name: "bridges",
        kind: Kind::ObjValList(REVERSE_ITEM),
    },
    Field {
        name: "portals",
        kind: Kind::ObjValList(REVERSE_ITEM),
    },
];

pub static VERSION: &[Field] = &[
    Field {
        name: "min",
        kind: Kind::Str,
    },
    Field {
        name: "max",
        kind: Kind::Str,
    },
];

pub static INBOUND: &[Field] = &[
    Field {
        name: "protocol",
        kind: Kind::Str,
    },
    Field {
        name: "port",
        kind: Kind::Port,
    },
    Field {
        name: "listen",
        kind: Kind::AddrNorm,
    },
    Field {
        name: "settings",
        kind: Kind::Raw,
    },
    Field {
        name: "tag",
        kind: Kind::Str,
    },
    Field {
        name: "streamSettings",
        kind: Kind::ObjRef(STREAM_SETTINGS),
    },
    Field {
        name: "sniffing",
        kind: Kind::ObjRef(SNIFFING),
    },
];

pub static OUTBOUND: &[Field] = &[
    Field {
        name: "protocol",
        kind: Kind::Str,
    },
    Field {
        name: "sendThrough",
        kind: Kind::StrPtr,
    },
    Field {
        name: "tag",
        kind: Kind::Str,
    },
    Field {
        name: "settings",
        kind: Kind::Raw,
    },
    Field {
        name: "streamSettings",
        kind: Kind::ObjRef(STREAM_SETTINGS),
    },
    Field {
        name: "proxySettings",
        kind: Kind::Raw,
    },
    Field {
        // v26.12.22：`OutboundDetourConfig.LegacyMux` 是 `json.RawMessage`，dump 原样回显。
        name: "mux",
        kind: Kind::Raw,
    },
    Field {
        name: "targetStrategy",
        kind: Kind::Str,
    },
];

/// 官方 `infra/conf.Masquerade`（值 struct，dump 总是输出，零值也补）。
static MASQUERADE: &[Field] = &[
    Field {
        name: "type",
        kind: Kind::Str,
    },
    Field {
        name: "dir",
        kind: Kind::Str,
    },
    Field {
        name: "url",
        kind: Kind::Str,
    },
    Field {
        name: "rewriteHost",
        kind: Kind::Bool,
    },
    Field {
        name: "xForwarded",
        kind: Kind::Bool,
    },
    Field {
        name: "insecure",
        kind: Kind::Bool,
    },
    Field {
        name: "content",
        kind: Kind::Str,
    },
    Field {
        name: "headers",
        kind: Kind::StrMap,
    },
    Field {
        name: "statusCode",
        kind: Kind::Int,
    },
];

/// 官方 `infra/conf.HysteriaConfig`（`streamSettings.hysteriaSettings`，批次 317）。
static HYSTERIA: &[Field] = &[
    Field {
        name: "version",
        kind: Kind::Int,
    },
    Field {
        name: "auth",
        kind: Kind::Str,
    },
    Field {
        name: "udpIdleTimeout",
        kind: Kind::Int,
    },
    Field {
        name: "masquerade",
        kind: Kind::ObjVal(MASQUERADE),
    },
];

pub static STREAM_SETTINGS: &[Field] = &[
    Field {
        name: "address",
        kind: Kind::Addr,
    },
    Field {
        name: "port",
        kind: Kind::Int,
    },
    Field {
        name: "method",
        kind: Kind::StrPtr,
    },
    Field {
        name: "network",
        kind: Kind::StrPtr,
    },
    Field {
        name: "security",
        kind: Kind::Str,
    },
    Field {
        name: "finalmask",
        kind: Kind::ObjRef(FINALMASK),
    },
    Field {
        name: "tlsSettings",
        kind: Kind::ObjRef(TLS),
    },
    Field {
        name: "realitySettings",
        kind: Kind::ObjRef(REALITY),
    },
    Field {
        name: "rawSettings",
        kind: Kind::ObjRef(TCP),
    },
    Field {
        name: "tcpSettings",
        kind: Kind::ObjRef(TCP),
    },
    Field {
        name: "xhttpSettings",
        kind: Kind::ObjRef(XHTTP),
    },
    Field {
        name: "splithttpSettings",
        kind: Kind::ObjRef(XHTTP),
    },
    Field {
        name: "kcpSettings",
        kind: Kind::ObjRef(KCP),
    },
    Field {
        name: "grpcSettings",
        kind: Kind::ObjRef(GRPC),
    },
    Field {
        name: "wsSettings",
        kind: Kind::ObjRef(WS),
    },
    Field {
        name: "httpupgradeSettings",
        kind: Kind::ObjRef(HTTPUPGRADE),
    },
    Field {
        name: "hysteriaSettings",
        kind: Kind::ObjRef(HYSTERIA),
    },
    Field {
        name: "masqueSettings",
        kind: Kind::ObjRef(MASQUE),
    },
    Field {
        name: "xdriveSettings",
        kind: Kind::ObjRef(XDRIVE),
    },
    Field {
        name: "sockopt",
        kind: Kind::ObjRef(SOCKOPT),
    },
];

/// 对 dump 出的合并配置做 schema 规范化（就地改 `value` 的副本并返回）。
pub static TOP_SECTIONS: &[&str] = &[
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

static LOG: &[Field] = &[
    Field {
        name: "access",
        kind: Kind::Str,
    },
    Field {
        name: "error",
        kind: Kind::Str,
    },
    Field {
        name: "logLevel",
        kind: Kind::Str,
    },
    Field {
        name: "dnsLog",
        kind: Kind::Bool,
    },
    Field {
        name: "maskAddress",
        kind: Kind::Str,
    },
];

pub fn normalize(v: &Value) -> Value {
    let Value::Object(top) = v else {
        return v.clone();
    };
    let mut out = Map::new();
    for (k, val) in top {
        // 官方 `encoding/json` 对 struct 字段名大小写不敏感匹配（`LOG` / `Outbounds`
        // 都落到规范字段），精确匹配优先；没有对应字段的顶层键在 decode 期被丢掉。
        let Some(section) = TOP_SECTIONS
            .iter()
            .find(|n| **n == k.as_str())
            .or_else(|| TOP_SECTIONS.iter().find(|n| n.eq_ignore_ascii_case(k)))
        else {
            continue;
        };
        let section = *section;
        let new_val = match section {
            "inbounds" | "outbounds" => {
                if let Value::Array(items) = val {
                    Value::Array(
                        items
                            .iter()
                            .map(|i| normalize_host(i, section == "outbounds"))
                            .collect(),
                    )
                } else {
                    val.clone()
                }
            }
            "dns" => normalize_dns(val),
            "policy" => normalize_policy(val),
            "log" => apply_schema(val, LOG),
            "routing" => apply_schema(val, ROUTING),
            "observatory" => apply_schema(val, OBSERVATORY),
            "burstObservatory" => apply_schema(val, BURST_OBSERVATORY),
            "metrics" => apply_schema(val, METRICS),
            "geodata" => apply_schema(val, GEODATA),
            "api" => apply_schema(val, API),
            "reverse" => apply_schema(val, REVERSE),
            "version" => apply_schema(val, VERSION),
            "fakeDns" => Value::Object(Map::new()),
            "env" => val.clone(),
            "stats" => Value::Object(Map::new()),
            _ => val.clone(),
        };
        out.insert(section.to_string(), new_val);
    }
    Value::Object(out)
}

fn normalize_dns(v: &Value) -> Value {
    let mut out = apply_schema(v, DNS);
    // `HostsWrapper` 没有 json tag，输出 `{"Hosts": {domain: <Address>}}`；
    // `*HostAddress` 的 MarshalJSON 再落到 `cnet.Address`（全未导出字段 → `{}`）。
    if let Some(Value::Object(m)) = v.as_object().and_then(|o| find(o, "hosts")) {
        {
            let mut inner = Map::new();
            for (k, hv) in m {
                if hv.is_null() {
                    continue; // nil `*HostAddress`：官方 dump 里整条丢掉
                }
                let nv = match hv {
                    // `HostAddress` 的 MarshalJSON 落到 `cnet.Address`（全未导出 → `{}`），
                    // 字符串与 `[]string` 两种输入都输出 `{}`（批次 319）。
                    Value::String(_) | Value::Array(_) => Value::Object(Map::new()),
                    other => other.clone(),
                };
                inner.insert(k.clone(), nv);
            }
            let mut wrapper = Map::new();
            wrapper.insert("Hosts".to_string(), Value::Object(inner));
            if let Value::Object(o) = &mut out {
                o.insert("hosts".to_string(), Value::Object(wrapper));
            }
        }
    }
    out
}

fn normalize_policy(v: &Value) -> Value {
    // `PolicyConfig` 只有 levels / system 两个字段
    let Some(obj) = v.as_object() else {
        return Value::Object(Map::new());
    };
    let mut out = Map::new();
    if let Some(Value::Object(m)) = find(obj, "levels") {
        {
            let mut lv = Map::new();
            for (tag, l) in m {
                // `map[uint32]*Policy` 里 `null` 是 nil 指针，官方 dump 时整条丢掉
                if l.is_null() {
                    continue;
                }
                lv.insert(tag.clone(), apply_schema(l, POLICY_LEVEL));
            }
            out.insert("levels".to_string(), Value::Object(lv));
        }
    }
    if let Some(sys) = find(obj, "system") {
        if !sys.is_null() {
            out.insert("system".to_string(), apply_schema(sys, SYSTEM_POLICY));
        }
    }
    Value::Object(out)
}

fn normalize_host(v: &Value, outbound: bool) -> Value {
    apply_schema(v, if outbound { OUTBOUND } else { INBOUND })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn address_dump_follows_official_string() {
        // 空格：首末非字母数字触发 TrimSpace。
        assert_eq!(dump_address(" 1.1.1.1 "), "1.1.1.1");
        assert_eq!(dump_address("  "), "");
        // 空串走 domain 分支，输出空串。
        assert_eq!(dump_address(""), "");
        // IPv6：无括号输入也输出带括号形式；括号输入幂等。
        assert_eq!(dump_address("::1"), "[::1]");
        assert_eq!(dump_address("[::1]"), "[::1]");
        assert_eq!(dump_address("[2001:db8::1]"), "[2001:db8::1]");
        // IPv4-mapped 收敛成 IPv4。
        assert_eq!(dump_address("::ffff:1.2.3.4"), "1.2.3.4");
        // 域名原样（含非法 IP 字面量）。
        assert_eq!(dump_address("a.com"), "a.com");
        assert_eq!(dump_address("nope"), "nope");
        // `env:` 前缀：不存在的变量得到空串。
        assert_eq!(dump_address("env:RXRAY_NO_SUCH_VAR_12345"), "");
        assert_eq!(dump_address("env:"), "");
        // 存在的变量按地址解析。
        std::env::set_var("RXRAY_DUMP_ADDR_TEST", "  ::ffff:10.0.0.1  ");
        assert_eq!(dump_address("env:RXRAY_DUMP_ADDR_TEST"), "10.0.0.1");
        std::env::remove_var("RXRAY_DUMP_ADDR_TEST");
    }

    #[test]
    fn reality_fills_zero_values_and_drops_unknown_keys() {
        let out = apply_schema(
            &json!({"serverName": "a.com", "publicKey": "pk", "shortId": "abcd", "bogus": 1}),
            REALITY,
        );
        assert_eq!(out["serverName"], "a.com");
        assert_eq!(out["show"], false);
        assert_eq!(out["xver"], 0);
        assert_eq!(out["maxTimeDiff"], 0);
        assert_eq!(out["limitFallbackUpload"]["AfterBytes"], 0);
        assert_eq!(out["limitFallbackDownload"]["BytesPerSec"], 0);
        assert!(out.get("bogus").is_none());
        // 空字符串字段不输出
        assert!(out.get("privateKey").is_none());
    }

    #[test]
    fn xhttp_ranges_are_normalised() {
        let out = apply_schema(
            &json!({"path": "/vx", "xPaddingBytes": "100-1000", "uplinkChunkSize": "5", "scMaxBufferedPosts": 3}),
            XHTTP,
        );
        assert_eq!(out["xPaddingBytes"], "100-1000");
        assert_eq!(out["uplinkChunkSize"], 5);
        assert_eq!(out["scMaxBufferedPosts"], 3);
        // 缺失的 Range 补 0，bool 补 false
        assert_eq!(out["scMaxEachPostBytes"], 0);
        assert_eq!(out["noGRPCHeader"], false);
        // 值 struct 的 xmux 也要补全
        assert_eq!(out["xmux"]["maxConnections"], 0);
        assert_eq!(out["xmux"]["hKeepAlivePeriod"], 0);
        // 空字符串字段跳过
        assert!(out.get("host").is_none());
    }

    #[test]
    fn dns_servers_accept_string_and_object_forms() {
        let out = apply_schema(
            &json!({"servers": ["8.8.8.8", {"address": "127.0.0.1", "port": 5353}]}),
            DNS,
        );
        assert_eq!(out["servers"][0]["address"], "8.8.8.8");
        assert_eq!(out["servers"][0]["port"], 0);
        assert_eq!(out["servers"][0]["finalQuery"], false);
        assert_eq!(out["servers"][0]["timeoutMs"], 0);
        assert_eq!(out["servers"][1]["port"], 5353);
        assert_eq!(out["disableCache"], false);
        assert_eq!(out["serveExpiredTTL"], 0);
        assert_eq!(out["enableParallelQuery"], false);
    }

    #[test]
    fn sniffing_and_policy_fill_defaults() {
        let s = apply_schema(
            &json!({"enabled": true, "destOverride": ["http", "tls"]}),
            SNIFFING,
        );
        assert_eq!(s["metadataOnly"], false);
        assert_eq!(s["routeOnly"], false);
        // nil 的 StringList 不输出
        assert!(s.get("domainsExcluded").is_none());

        let p = apply_schema(&json!({"handshake": 4, "connIdle": 300}), POLICY_LEVEL);
        assert_eq!(p["handshake"], 4);
        assert_eq!(p["connIdle"], 300);
        assert_eq!(p["statsUserUplink"], false);
        // 指针字段缺失不输出
        assert!(p.get("uplinkOnly").is_none());
    }

    #[test]
    fn stream_settings_gets_port_zero_and_sockopt_camel_case() {
        let out = apply_schema(
            &json!({"network": "xhttp", "xhttpSettings": {"path": "/vx"}, "sockopt": {"tcpcongestion": "bbr", "tcpKeepAlive": 1}}),
            STREAM_SETTINGS,
        );
        assert_eq!(out["port"], 0);
        assert_eq!(out["xhttpSettings"]["path"], "/vx");
        assert_eq!(out["sockopt"]["tcpCongestion"], "bbr");
        assert!(out["sockopt"].get("tcpKeepAlive").is_none());
        // 输入没有 tcpFastOpen → 该字段不输出（interface{} 是 nil）
        assert!(out["sockopt"].get("tcpFastOpen").is_none());
    }

    #[test]
    fn ptr_strings_keep_empty_but_plain_strings_drop() {
        let out = apply_schema(
            &json!({"method": "", "network": "", "security": "", "port": 0}),
            STREAM_SETTINGS,
        );
        assert_eq!(out["method"], "");
        assert_eq!(out["network"], "");
        assert_eq!(out["port"], 0);
        assert!(out.get("security").is_none());

        let r = apply_schema(&json!({"domainStrategy": "", "rules": []}), ROUTING);
        assert_eq!(r["domainStrategy"], "");
        assert_eq!(r["rules"], json!([]));
    }

    #[test]
    fn port_list_zero_renders_empty_string() {
        // PortList.UnmarshalJSON 对数字 0 不追加区间 → String() 为空 → 输出 ""
        assert_eq!(norm_port(&json!(0)), json!(""));
        assert_eq!(norm_port(&json!(443)), json!(443));
        assert_eq!(norm_port(&json!("0")), json!(0));
        assert_eq!(norm_port(&json!("")), json!(""));
        assert_eq!(norm_port(&json!("1000-2000,3000")), json!("1000-2000,3000"));
        assert_eq!(norm_port(&json!("443")), json!(443));
        // `json.Unmarshal("null", &uint32)` 在 `parseIntPort` 里是 no-op（得 0），
        // 这个 Range{0,0} 被无条件追加，dump 输出单个 0；数字 0 输入则不追加。
        assert_eq!(norm_port(&json!("null")), json!(0));
    }

    #[test]
    fn policy_drops_unknown_keys_but_keeps_system() {
        let p = normalize_policy(&json!({
            "listen": "", "x": 1,
            "levels": {"0": {"connIdle": 300, "bogus": 1}, "1": {}},
            "system": {"statsInboundUplink": true, "bogus": 2}
        }));
        assert!(p.get("listen").is_none());
        assert!(p.get("x").is_none());
        assert_eq!(p["levels"]["0"]["connIdle"], 300);
        assert!(p["levels"]["0"].get("bogus").is_none());
        assert_eq!(p["levels"]["0"]["statsUserOnline"], false);
        assert_eq!(p["levels"]["1"]["statsUserUplink"], false);
        assert_eq!(p["system"]["statsInboundUplink"], true);
        assert_eq!(p["system"]["statsOutboundDownlink"], false);
        assert!(p["system"].get("bogus").is_none());
    }

    #[test]
    fn top_level_and_nested_section_names_match_case_insensitively() {
        // 官方 `encoding/json` 对 struct 字段名大小写不敏感，dump 要按规范名输出。
        let out = normalize(&json!({
            "Inbounds": [{"Port": 10000, "Protocol": "socks", "Settings": {}}],
            "Outbounds": [{"Protocol": "freedom"}],
            "Policy": {"Levels": {"0": {"Handshake": 4, "ConnIdle": 300}}},
            "DNS": {"HOSTS": {"a.com": "1.2.3.4"}}
        }));
        assert_eq!(out["inbounds"][0]["port"], json!(10000));
        assert_eq!(out["inbounds"][0]["protocol"], json!("socks"));
        assert_eq!(out["outbounds"][0]["protocol"], json!("freedom"));
        assert_eq!(out["policy"]["levels"]["0"]["handshake"], json!(4));
        assert_eq!(out["policy"]["levels"]["0"]["connIdle"], json!(300));
        assert_eq!(out["dns"]["hosts"]["Hosts"]["a.com"], json!({}));
        // 规范名输出，不保留输入的大小写写法。
        assert!(out.get("Inbounds").is_none());
        assert!(out.get("DNS").is_none());
    }

    #[test]
    fn top_level_whitelist_drops_unknown_sections() {
        let out = normalize(&json!({
            "log": {"loglevel": "warning"},
            "inbounds": [], "outbounds": [],
            "x-bogus-1": 1, "sandbox": {"x": 1},
            "fakeDns": {"ipPool": "10.0.0.0/8", "poolSize": 100}
        }));
        assert!(out.get("x-bogus-1").is_none());
        assert!(out.get("sandbox").is_none());
        // FakeDNSConfig 的两个字段未导出 → 反射后是空对象
        assert_eq!(out["fakeDns"], json!({}));
        assert_eq!(out["log"]["logLevel"], "warning");
    }

    #[test]
    fn geodata_api_reverse_version_schemas() {
        let g = apply_schema(
            &json!({"cron": "", "outbound": "", "assets": [{"url": "https://a"}]}),
            GEODATA,
        );
        assert_eq!(g["cron"], "");
        assert!(g.get("outbound").is_none());
        assert_eq!(g["assets"][0]["file"], Value::Null);
        assert!(g["assets"][0].get("url").is_some());

        let a = apply_schema(&json!({"tag": "api", "services": ["HandlerService"]}), API);
        assert_eq!(a["listen"], Value::Null);
        assert!(a.get("listen").is_none());

        let r = apply_schema(
            &json!({"bridges": [{"tag": "b1", "domain": "a.com"}], "portals": []}),
            REVERSE,
        );
        assert_eq!(r["bridges"][0]["domain"], "a.com");
        assert_eq!(r["portals"], json!([]));

        let v = apply_schema(&json!({"min": "26.0", "max": ""}), VERSION);
        assert_eq!(v["min"], "26.0");
        assert!(v.get("max").is_none());
    }

    // 官方 `*StringList` 字段（TLS.alpn / curvePreferences、sniffing 三个列表、
    // dns.servers 的 domains / expectIPs / unexpectedIPs）接受单字符串，
    // dump 时按逗号原样切分：不 trim、不过滤空段。
    #[test]
    fn strlist_csv_matches_official_string_form() {
        let s = apply_schema(
            &json!({"enabled": true, "destOverride": "http, tls"}),
            SNIFFING,
        );
        assert_eq!(s["destOverride"], json!(["http", " tls"]));
        let s = apply_schema(&json!({"enabled": true, "destOverride": ""}), SNIFFING);
        assert_eq!(s["destOverride"], json!([""]));
        let s = apply_schema(&json!({"enabled": true, "destOverride": "a,,b,"}), SNIFFING);
        assert_eq!(s["destOverride"], json!(["a", "", "b", ""]));
        // 数组形态与普通 `[]string` 一致：`null` 元素解成空串。
        let s = apply_schema(
            &json!({"enabled": true, "destOverride": ["http", null]}),
            SNIFFING,
        );
        assert_eq!(s["destOverride"], json!(["http", ""]));
        let s = apply_schema(
            &json!({"enabled": true, "domainsExcluded": "a.com", "ipsExcluded": "1.2.3.0/24"}),
            SNIFFING,
        );
        assert_eq!(s["domainsExcluded"], json!(["a.com"]));
        assert_eq!(s["ipsExcluded"], json!(["1.2.3.0/24"]));
        let t = apply_schema(&json!({"alpn": "h2", "curvePreferences": "X25519"}), TLS);
        assert_eq!(t["alpn"], json!(["h2"]));
        assert_eq!(t["curvePreferences"], json!(["X25519"]));
        let t = apply_schema(&json!({"alpn": "h2,http/1.1"}), TLS);
        assert_eq!(t["alpn"], json!(["h2", "http/1.1"]));
        // 普通 `[]string` 字段不吃字符串，此时该键不会出现在 dump 里。
        let r = apply_schema(&json!({"serverNames": "a.com"}), REALITY);
        assert!(r.get("serverNames").is_none());
    }

    #[test]
    fn duration_parses_go_syntax() {
        assert_eq!(norm_duration(&json!("10s")), json!(10_000_000_000i64));
        assert_eq!(norm_duration(&json!("1m30s")), json!(90_000_000_000i64));
        assert_eq!(norm_duration(&json!("100ms")), json!(100_000_000i64));
        assert_eq!(norm_duration(&json!("5")), json!(5));
        assert_eq!(norm_duration(&json!(7)), json!(7));
    }

    #[test]
    fn hysteria_fills_zero_values_and_sorts_masquerade_headers() {
        let empty = apply_schema(&json!({}), HYSTERIA);
        assert_eq!(empty["version"], 0);
        assert_eq!(empty["udpIdleTimeout"], 0);
        assert!(empty.get("auth").is_none(), "空串 auth 应跳过");
        // masquerade 是值 struct：字段全补（bool 全 false、statusCode 0、空串跳过、nil map 跳过）
        assert_eq!(empty["masquerade"]["rewriteHost"], false);
        assert_eq!(empty["masquerade"]["xForwarded"], false);
        assert_eq!(empty["masquerade"]["insecure"], false);
        assert_eq!(empty["masquerade"]["statusCode"], 0);
        assert!(empty["masquerade"].get("type").is_none());
        assert!(empty["masquerade"].get("headers").is_none());

        let full = apply_schema(
            &json!({"version": 2, "auth": "k", "udpIdleTimeout": 30,
                     "masquerade": {"type": "proxy", "dir": "/d", "content": "c",
                                    "rewriteHost": true, "headers": {"b": "2", "a": "1"}, "statusCode": 404}}),
            HYSTERIA,
        );
        assert_eq!(full["auth"], "k");
        assert_eq!(full["masquerade"]["content"], "c");
        assert_eq!(full["masquerade"]["rewriteHost"], true);
        let keys: Vec<&String> = full["masquerade"]["headers"]
            .as_object()
            .unwrap()
            .keys()
            .collect();
        assert_eq!(keys, vec!["a", "b"], "map[string]string 键应字母序");
    }
}

#[cfg(test)]
mod batch321_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn null_pointers_and_value_slices_dump_like_official() {
        // `[]*NameServerConfig` 的 null 保持 null；`[]BridgeConfig` 的 null 解成零值对象
        let out = normalize(&json!({
            "dns": {"servers": [null]},
            "reverse": {"bridges": [null]},
            "policy": {"levels": {"0": null}, "system": null},
            "log": {"logLevel": "warning", "dnsLog": null}
        }));
        assert_eq!(out["dns"]["servers"], json!([null]));
        assert_eq!(out["reverse"]["bridges"], json!([{}]));
        assert_eq!(out["policy"]["levels"], json!({}));
        assert!(out["policy"].get("system").is_none());
        assert_eq!(out["log"]["dnsLog"], json!(false));
        assert_eq!(out["log"]["logLevel"], json!("warning"));
    }
}

#[cfg(test)]
mod norm_util_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parse_int_trims_and_rejects_non_integer() {
        assert_eq!(parse_int("  42 "), Some(42));
        assert_eq!(parse_int("0"), Some(0));
        assert_eq!(parse_int("-7"), Some(-7));
        assert_eq!(parse_int("abc"), None);
        assert_eq!(parse_int(""), None);
        assert_eq!(parse_int("1.5"), None);
        assert_eq!(parse_int("99999999999999999999999"), None);
    }

    #[test]
    fn apply_unit_matches_go_duration_factors() {
        assert_eq!(apply_unit("1", "ns"), Some(1.0));
        assert_eq!(apply_unit("1", "us"), Some(1_000.0));
        assert_eq!(apply_unit("1", "µs"), Some(1_000.0));
        assert_eq!(apply_unit("2", "ms"), Some(2_000_000.0));
        assert_eq!(apply_unit("1", "s"), Some(1_000_000_000.0));
        assert_eq!(apply_unit("1", "m"), Some(60_000_000_000.0));
        assert_eq!(apply_unit("1", "h"), Some(3_600_000_000_000.0));
        assert_eq!(apply_unit("1", "bad"), None);
        assert_eq!(apply_unit("abc", "s"), None);
    }

    #[test]
    fn norm_range_normalizes_numbers_and_keeps_bounds_order() {
        assert_eq!(norm_range(&json!(10)), json!(10));
        assert_eq!(norm_range(&json!("10")), json!(10));
        assert_eq!(norm_range(&json!(" 5 ")), json!(5));
        assert_eq!(norm_range(&json!("")), json!(0));
        assert_eq!(norm_range(&json!("10-20")), json!("10-20"));
        // 倒序范围原样保留（官方 dump 不摆正）。
        assert_eq!(norm_range(&json!("20-10")), json!("20-10"));
        // 上下界相等输出数字。
        assert_eq!(norm_range(&json!("5-5")), json!(5));
        // 非范围非数字原样保留。
        assert_eq!(norm_range(&json!("abc")), json!("abc"));
        assert_eq!(norm_range(&json!(1.5)), json!(1.5));
    }

    #[test]
    fn norm_strlist_splits_csv_and_trims() {
        assert_eq!(norm_strlist(&json!(["a", "b"])), json!(["a", "b"]));
        assert_eq!(norm_strlist(&json!("a, b ,c")), json!(["a", "b", "c"]));
        // 空段被过滤。
        assert_eq!(norm_strlist(&json!("a,,b,")), json!(["a", "b"]));
        // 非数组非字符串原样返回。
        assert_eq!(norm_strlist(&json!(42)), json!(42));
        assert_eq!(norm_strlist(&json!(null)), json!(null));
    }

    #[test]
    fn parse_go_duration_parses_units_and_combos() {
        assert_eq!(parse_go_duration("1ns"), Some(1));
        assert_eq!(parse_go_duration("1µs"), Some(1_000));
        assert_eq!(parse_go_duration("500us"), Some(500_000));
        assert_eq!(parse_go_duration("100ms"), Some(100_000_000));
        assert_eq!(parse_go_duration("1s"), Some(1_000_000_000));
        assert_eq!(parse_go_duration("1m30s"), Some(90_000_000_000));
        assert_eq!(parse_go_duration("2h"), Some(7_200_000_000_000));
        assert_eq!(parse_go_duration("1h30m"), Some(5_400_000_000_000));
        assert_eq!(parse_go_duration("1.5s"), Some(1_500_000_000));
        // 非法形态。
        assert_eq!(parse_go_duration(""), None);
        assert_eq!(parse_go_duration("abc"), None);
        assert_eq!(parse_go_duration("1"), None);
        assert_eq!(parse_go_duration("s"), None);
        assert_eq!(parse_go_duration("1x"), None);
    }

    #[test]
    fn norm_custom_sockopt_lowercases_known_keys_keeps_values() {
        let out = norm_custom_sockopt(&json!({
            "System": "1",
            "Network": "tcp",
            "Level": 0,
            "Opt": "x",
            "Value": "v",
            "Type": "int"
        }));
        assert_eq!(out["system"], json!("1"));
        assert_eq!(out["network"], json!("tcp"));
        assert_eq!(out["level"], json!(0));
        assert_eq!(out["opt"], json!("x"));
        assert_eq!(out["value"], json!("v"));
        assert_eq!(out["type"], json!("int"));
        assert!(out.get("System").is_none());
        // 未知键保留原大小写，不主动丢弃。
        let unknown = norm_custom_sockopt(&json!({"FooBar": "baz"}));
        assert_eq!(unknown["FooBar"], json!("baz"));
        // 非对象原样返回。
        assert_eq!(norm_custom_sockopt(&json!([1, 2])), json!([1, 2]));
        assert_eq!(norm_custom_sockopt(&json!("x")), json!("x"));
    }
}

// ================================================================ dump 归一化：查找与列表（BK-2）

#[cfg(test)]
mod dumpnorm_lookup_tests {
    use super::*;
    use serde_json::json;

    fn map(v: Value) -> Map<String, Value> {
        match v {
            Value::Object(m) => m,
            _ => unreachable!(),
        }
    }

    #[test]
    fn find_matches_exact_then_case_insensitive() {
        let m = map(json!({"logLevel": "warn", "Tag": "t", "nil": null}));
        assert_eq!(find(&m, "logLevel"), Some(&json!("warn")));
        assert_eq!(find(&m, "loglevel"), Some(&json!("warn")), "大小写不敏感");
        assert_eq!(find(&m, "TAG"), Some(&json!("t")));
        assert_eq!(find(&m, "nil"), None, "null 当作缺失");
        assert_eq!(find(&m, "NIL"), None);
        assert_eq!(find(&m, "missing"), None);
    }

    #[test]
    fn apply_list_keeps_or_fills_null_items() {
        let input = json!([{"serverName": "a.com"}, null]);
        let keep = apply_list(&input, REALITY, true);
        assert_eq!(keep[0]["serverName"], json!("a.com"));
        assert_eq!(keep[1], Value::Null, "keep_null 时 null 原样保留");

        let fill = apply_list(&input, REALITY, false);
        assert_eq!(fill[0]["serverName"], json!("a.com"));
        assert!(fill[1].is_object(), "不保留 null 时按零值对象展开");
        // `Kind::Str` 对应带 omitempty 的字符串字段：零值不落键。
        assert!(fill[1].get("serverName").is_none(), "零值字符串不落键");
        assert_eq!(fill[1]["show"], json!(false), "bool 零值落 false");

        // 非数组输入原样返回。
        let scalar = json!({"a": 1});
        assert_eq!(apply_list(&scalar, REALITY, true), scalar);
        assert_eq!(apply_list(&json!(null), REALITY, false), Value::Null);
    }

    #[test]
    fn normalize_dns_wraps_hosts() {
        let out = normalize_dns(&json!({
            "servers": ["1.1.1.1"],
            "hosts": {"a.com": "1.2.3.4", "b.com": ["5.6.7.8"], "nil.com": null},
            "bogus": 1
        }));
        let hosts = &out["hosts"];
        assert!(hosts.get("Hosts").is_some(), "输出 HostsWrapper 外壳");
        let inner = &hosts["Hosts"];
        assert_eq!(
            inner["a.com"],
            json!({}),
            "字符串地址落 cnet.Address 空对象"
        );
        assert_eq!(inner["b.com"], json!({}), "数组地址同理");
        assert!(inner.get("nil.com").is_none(), "nil HostAddress 整条丢弃");
        assert!(out.get("bogus").is_none(), "未知键被 schema 丢弃");

        // 没有 hosts 段时不加外壳。
        let plain = normalize_dns(&json!({"servers": ["1.1.1.1"]}));
        assert!(
            plain.get("hosts").and_then(|h| h.get("Hosts")).is_none(),
            "输入没有 hosts 段时不加 HostsWrapper 外壳"
        );
    }

    #[test]
    fn finalmask_masks_keep_only_type_and_settings() {
        // 官方 `FinalMask{ Tcp []Mask; Udp []Mask }`，`Mask{ Type string;
        // Settings *json.RawMessage }`：元素上的未知键在 dump 时被丢弃，
        // settings 是 RawMessage 内部原样，settings 为 nil 时整键省略。
        let out = apply_schema(
            &json!({
                "tcp": [
                    {"type": "fragment", "settings": {"lengths": ["10-20"]}, "zz": 1},
                    {"type": "sudoku", "settings": null},
                    null
                ],
                "udp": [{"zz": 2, "settings": {"password": "pw"}}],
                "zzTop": 3
            }),
            FINALMASK,
        );
        assert_eq!(
            out["tcp"][0],
            json!({"type": "fragment", "settings": {"lengths": ["10-20"]}}),
            "未知键丢弃，settings 原样"
        );
        assert_eq!(
            out["tcp"][1],
            json!({"type": "sudoku"}),
            "显式 null 的 settings 整键省略"
        );
        assert_eq!(out["tcp"][2], json!({}), "值切片的 null 元素解成零值对象");
        assert_eq!(
            out["udp"][0],
            json!({"settings": {"password": "pw"}}),
            "type 缺失（空串）不落键"
        );
        assert!(out.get("zzTop").is_none(), "finalmask 上的未知键丢弃");
    }
}
