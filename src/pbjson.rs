//! 复刻官方 `xray convert json`：把 TypedMessage 的 protobuf 字节按
//! `common/reflect.MarshalToJson` 的反射语义 dump 成 JSON。
//!
//! 与 protojson 的差别（都是官方行为，必须照抄）：
//! - 键按字典序输出（Go 的 `map[string]interface{}` 序列化顺序），不是字段号顺序；
//! - 4 空格缩进、不转义 HTML；
//! - 零值字段省略（proto3 struct tag 带 `omitempty`）；
//! - `bytes` 字段输出成数字数组（Go 反射把 `[]byte` 当普通 slice 逐元素 dump）；
//! - 枚举输出枚举名字符串；
//! - `IPOrDomain` / `PortList` 有专门的序列化形式；
//! - 嵌套的 `TypedMessage` 会被递归展开，可选用 `_TypedMessage_` 注入类型名。

use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashMap};
use std::sync::OnceLock;

const SCHEMA_JSON: &str = include_str!("../assets/pb_schema.json");

#[derive(Clone)]
struct FieldDef {
    json: String,
    kind: String,
    repeated: bool,
    ty: Option<String>,
    is_map: bool,
    map_value: String,
    map_type: Option<String>,
    oneof_group: Option<String>,
    go_name: String,
    wrap_name: String,
}

struct Schema {
    messages: HashMap<String, HashMap<i32, FieldDef>>,
    enums: HashMap<String, BTreeMap<i64, String>>,
}

impl Schema {
    fn get() -> &'static Schema {
        static SCHEMA: OnceLock<Schema> = OnceLock::new();
        SCHEMA.get_or_init(|| {
            let root: Value = serde_json::from_str(SCHEMA_JSON).expect("pb_schema.json");
            let mut messages = HashMap::new();
            if let Some(msgs) = root.get("messages").and_then(|v| v.as_object()) {
                for (name, def) in msgs {
                    let mut fields = HashMap::new();
                    for f in def
                        .get("fields")
                        .and_then(|v| v.as_array())
                        .map(|v| v.as_slice())
                        .unwrap_or(&[])
                    {
                        let num = f.get("num").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
                        fields.insert(
                            num,
                            FieldDef {
                                json: f
                                    .get("json")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("")
                                    .to_string(),
                                kind: f
                                    .get("kind")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("")
                                    .to_string(),
                                repeated: f
                                    .get("repeated")
                                    .and_then(|v| v.as_bool())
                                    .unwrap_or(false),
                                ty: f.get("type").and_then(|v| v.as_str()).map(|s| s.to_string()),
                                is_map: f.get("map").and_then(|v| v.as_bool()).unwrap_or(false),
                                map_value: f
                                    .get("mapValue")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("")
                                    .to_string(),
                                map_type: f
                                    .get("mapType")
                                    .and_then(|v| v.as_str())
                                    .map(|s| s.to_string()),
                                oneof_group: f
                                    .get("oneofGroup")
                                    .and_then(|v| v.as_str())
                                    .map(|s| s.to_string()),
                                go_name: f
                                    .get("goName")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("")
                                    .to_string(),
                                wrap_name: f
                                    .get("wrapName")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("")
                                    .to_string(),
                            },
                        );
                    }
                    messages.insert(name.clone(), fields);
                }
            }
            let mut enums = HashMap::new();
            if let Some(es) = root.get("enums").and_then(|v| v.as_object()) {
                for (name, def) in es {
                    let mut vals = BTreeMap::new();
                    if let Some(obj) = def.as_object() {
                        for (num, name) in obj {
                            if let (Ok(n), Some(s)) = (num.parse::<i64>(), name.as_str()) {
                                vals.insert(n, s.to_string());
                            }
                        }
                    }
                    enums.insert(name.clone(), vals);
                }
            }
            Schema { messages, enums }
        })
    }
}

#[derive(Clone)]
enum Raw {
    Varint(u64),
    Fixed32(u32),
    Fixed64(u64),
    Bytes(Vec<u8>),
}

fn read_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let mut result = 0u64;
    let mut shift = 0u32;
    loop {
        let byte = *buf.get(*pos)?;
        *pos += 1;
        result |= ((byte & 0x7f) as u64) << shift;
        if byte & 0x80 == 0 {
            return Some(result);
        }
        shift += 7;
        if shift >= 64 {
            return None;
        }
    }
}

fn read_fixed32(buf: &[u8], pos: &mut usize) -> Option<u32> {
    let b = buf.get(*pos..*pos + 4)?;
    *pos += 4;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_fixed64(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let b = buf.get(*pos..*pos + 8)?;
    *pos += 8;
    let mut a = [0u8; 8];
    a.copy_from_slice(b);
    Some(u64::from_le_bytes(a))
}

/// 按 wire format 粗解为 `字段号 -> 原始值列表`（对应 proto.Unmarshal 保留下来的字段）。
fn read_fields(buf: &[u8]) -> Option<BTreeMap<i32, Vec<(usize, Raw)>>> {
    let mut out: BTreeMap<i32, Vec<(usize, Raw)>> = BTreeMap::new();
    let mut pos = 0usize;
    let mut order = 0usize;
    while pos < buf.len() {
        let tag = read_varint(buf, &mut pos)?;
        let num = (tag >> 3) as i32;
        let wt = (tag & 7) as u8;
        if num == 0 {
            return None;
        }
        let raw = match wt {
            0 => Raw::Varint(read_varint(buf, &mut pos)?),
            1 => Raw::Fixed64(read_fixed64(buf, &mut pos)?),
            2 => {
                let len = read_varint(buf, &mut pos)? as usize;
                let bytes = buf.get(pos..pos + len)?.to_vec();
                pos += len;
                Raw::Bytes(bytes)
            }
            5 => Raw::Fixed32(read_fixed32(buf, &mut pos)?),
            _ => return None,
        };
        out.entry(num).or_default().push((order, raw));
        order += 1;
    }
    Some(out)
}

fn varint_to_i32(v: u64) -> i32 {
    v as u32 as i32
}

fn zigzag(v: u64) -> i64 {
    ((v >> 1) as i64) ^ -((v & 1) as i64)
}

fn scalar_json(kind: &str, raw: &Raw, enum_name: Option<&str>) -> Option<Value> {
    match kind {
        "bool" => match raw {
            Raw::Varint(v) => Some(Value::Bool(*v != 0)),
            _ => None,
        },
        "enum" => match raw {
            Raw::Varint(v) => {
                let n = *v as i32;
                match enum_name.and_then(|e| Schema::get().enums.get(e)) {
                    Some(vals) => Some(match vals.get(&(n as i64)) {
                        Some(name) => Value::String(name.clone()),
                        None => Value::String(n.to_string()),
                    }),
                    None => Some(Value::String(n.to_string())),
                }
            }
            _ => None,
        },
        "int32" => match raw {
            Raw::Varint(v) => Some(Value::Number(serde_json::Number::from(varint_to_i32(*v)))),
            _ => None,
        },
        "sint32" => match raw {
            Raw::Varint(v) => Some(Value::Number(serde_json::Number::from(zigzag(*v) as i32))),
            _ => None,
        },
        "int64" => match raw {
            Raw::Varint(v) => Some(Value::Number(serde_json::Number::from(*v as i64))),
            _ => None,
        },
        "sint64" => match raw {
            Raw::Varint(v) => Some(Value::Number(serde_json::Number::from(zigzag(*v)))),
            _ => None,
        },
        "uint32" => match raw {
            Raw::Varint(v) => Some(Value::Number(serde_json::Number::from(*v as u32))),
            _ => None,
        },
        "uint64" => match raw {
            Raw::Varint(v) => Some(Value::Number(serde_json::Number::from(*v))),
            _ => None,
        },
        "fixed32" => match raw {
            Raw::Fixed32(v) => Some(Value::Number(serde_json::Number::from(*v))),
            _ => None,
        },
        "sfixed32" => match raw {
            Raw::Fixed32(v) => Some(Value::Number(serde_json::Number::from(*v as i32))),
            _ => None,
        },
        "fixed64" => match raw {
            Raw::Fixed64(v) => Some(Value::Number(serde_json::Number::from(*v))),
            _ => None,
        },
        "sfixed64" => match raw {
            Raw::Fixed64(v) => Some(Value::Number(serde_json::Number::from(*v as i64))),
            _ => None,
        },
        "float" => match raw {
            Raw::Fixed32(v) => serde_json::Number::from_f64(f32::from_bits(*v) as f64)
                .map(Value::Number)
                .or(Some(Value::Null)),
            _ => None,
        },
        "double" => match raw {
            Raw::Fixed64(v) => serde_json::Number::from_f64(f64::from_bits(*v))
                .map(Value::Number)
                .or(Some(Value::Null)),
            _ => None,
        },
        "string" => match raw {
            Raw::Bytes(b) => Some(Value::String(String::from_utf8_lossy(b).to_string())),
            _ => None,
        },
        "bytes" => match raw {
            Raw::Bytes(b) => Some(Value::Array(
                b.iter().map(|x| Value::Number((*x).into())).collect(),
            )),
            _ => None,
        },
        _ => None,
    }
}

fn is_zero(kind: &str, value: &Value) -> bool {
    match kind {
        "bool" => matches!(value, Value::Bool(false)),
        "enum" | "int32" | "int64" | "uint32" | "uint64" | "sint32" | "sint64" | "fixed32"
        | "fixed64" | "sfixed32" | "sfixed64" => match value {
            Value::Number(n) => n.as_f64().map(|f| f == 0.0).unwrap_or(false),
            _ => false,
        },
        "float" | "double" => match value {
            Value::Number(n) => n.as_f64().map(|f| f == 0.0).unwrap_or(false),
            _ => false,
        },
        "string" => matches!(value, Value::String(s) if s.is_empty()),
        "bytes" => matches!(value, Value::Array(a) if a.is_empty()),
        _ => false,
    }
}

fn decode_ip_or_domain(fields: &BTreeMap<i32, Vec<(usize, Raw)>>) -> Option<Value> {
    if let Some((_, Raw::Bytes(ip))) = fields.get(&1).and_then(|v| v.first()).map(|(o, r)| (*o, r)) {
        let text = match ip.len() {
            4 => std::net::Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]).to_string(),
            16 => {
                let mut a = [0u8; 16];
                a.copy_from_slice(ip);
                format!("[{}]", std::net::Ipv6Addr::from(a))
            }
            _ => return None,
        };
        return Some(Value::String(text));
    }
    if let Some((_, Raw::Bytes(domain))) = fields.get(&2).and_then(|v| v.first()).map(|(o, r)| (*o, r)) {
        if !domain.is_empty() {
            return Some(Value::String(String::from_utf8_lossy(domain).to_string()));
        }
    }
    None
}

fn decode_port_list(fields: &BTreeMap<i32, Vec<(usize, Raw)>>) -> Option<Value> {
    let ranges = fields.get(&1).map(|v| v.as_slice()).unwrap_or(&[]);
    let mut parsed: Vec<(u64, u64)> = Vec::new();
    for (_, r) in ranges {
        if let Raw::Bytes(b) = r {
            if let Some(sub) = read_fields(b) {
                let from = match sub.get(&1).and_then(|v| v.first()) {
                    Some((_, Raw::Varint(v))) => *v,
                    _ => 0,
                };
                let to = match sub.get(&2).and_then(|v| v.first()) {
                    Some((_, Raw::Varint(v))) => *v,
                    _ => 0,
                };
                parsed.push((from, to));
            }
        }
    }
    if parsed.len() == 1 && parsed[0].0 == parsed[0].1 {
        return Some(Value::Number(serde_json::Number::from(parsed[0].0)));
    }
    let parts: Vec<String> = parsed
        .iter()
        .map(|(from, to)| {
            if from == to {
                from.to_string()
            } else {
                format!("{from}-{to}")
            }
        })
        .collect();
    Some(Value::String(parts.join(",")))
}

fn decode_typed_message(buf: &[u8], inject: bool) -> Option<Value> {
    let fields = read_fields(buf)?;
    let inner_type = match fields.get(&1).and_then(|v| v.first()) {
        Some((_, Raw::Bytes(b))) => String::from_utf8_lossy(b).to_string(),
        _ => return None,
    };
    let inner_value = match fields.get(&2).and_then(|v| v.first()) {
        Some((_, Raw::Bytes(b))) => b.clone(),
        _ => Vec::new(),
    };
    let mut value = decode_message(&inner_type, &inner_value, inject)?;
    if inject {
        if let Value::Object(map) = &mut value {
            map.insert("_TypedMessage_".to_string(), Value::String(inner_type));
        }
    }
    Some(value)
}

fn decode_one(def: &FieldDef, raw: &Raw, inject: bool) -> Option<Value> {
    if def.kind == "message" {
        match (raw, def.ty.as_deref()) {
            (Raw::Bytes(b), Some(t)) => decode_message(t, b, inject),
            // wire type 与 schema 不符：protobuf 解析器会把它当未知字段跳过。
            (_, Some(_)) => Some(Value::Null),
            _ => None,
        }
    } else {
        scalar_json(&def.kind, raw, def.ty.as_deref())
    }
}

fn decode_message(type_name: &str, buf: &[u8], inject: bool) -> Option<Value> {
    let schema = Schema::get();
    let fields = read_fields(buf)?;

    match type_name {
        "xray.common.serial.TypedMessage" => return decode_typed_message(buf, inject),
        "xray.common.net.IPOrDomain" => {
            if let Some(v) = decode_ip_or_domain(&fields) {
                return Some(v);
            }
        }
        "xray.common.net.PortList" => {
            if let Some(v) = decode_port_list(&fields) {
                return Some(v);
            }
        }
        _ => {}
    }

    let defs = schema.messages.get(type_name)?;

    // oneof：Go 生成代码把同一组的多选字段塞进一个 interface 字段，
    // proto.Unmarshal 后只剩最后出现的那一个成员。
    let mut oneof_last: HashMap<String, (usize, i32)> = HashMap::new();
    for (num, raws) in &fields {
        if let Some(d) = defs.get(num) {
            if let Some(g) = &d.oneof_group {
                for (order, _) in raws {
                    let slot = oneof_last.entry(g.clone()).or_insert((0, i32::MIN));
                    if *order >= slot.0 {
                        *slot = (*order, *num);
                    }
                }
            }
        }
    }

    let mut out = Map::new();
    for (num, raws) in &fields {
        let def = match defs.get(num) {
            Some(d) => d,
            None => continue, // 未知字段：proto.Unmarshal 会丢弃
        };

        if let Some(group) = &def.oneof_group {
            if oneof_last.get(group).map(|(_, n)| *n) != Some(*num) {
                continue;
            }
            let raw = raws.iter().max_by_key(|(o, _)| *o)?.1.clone();
            let value = decode_one(def, &raw, inject)?;
            if value.is_null() {
                continue;
            }
            let mut inner = Map::new();
            inner.insert(def.wrap_name.clone(), value);
            out.insert(group.clone(), Value::Object(inner));
            continue;
        }

        if def.is_map {
            let mut obj = Map::new();
            for (_, raw) in raws {
                if let Raw::Bytes(b) = raw {
                    if let Some(entry) = read_fields(b) {
                        let key = match entry.get(&1).and_then(|v| v.first()) {
                            Some((_, Raw::Bytes(k))) => String::from_utf8_lossy(k).to_string(),
                            Some((_, Raw::Varint(v))) => v.to_string(),
                            Some((_, Raw::Fixed32(v))) => v.to_string(),
                            Some((_, Raw::Fixed64(v))) => v.to_string(),
                            None => String::new(),
                        };
                        let value = match entry.get(&2).and_then(|v| v.first()) {
                            Some((_, v)) => {
                                if def.map_value == "message" {
                                    match (v, def.map_type.as_deref()) {
                                        (Raw::Bytes(b), Some(t)) => decode_message(t, b, inject)?,
                                        _ => continue,
                                    }
                                } else {
                                    scalar_json(&def.map_value, v, def.map_type.as_deref())?
                                }
                            }
                            None => continue,
                        };
                        obj.insert(key, value);
                    }
                }
            }
            if !obj.is_empty() {
                out.insert(def.json.clone(), Value::Object(obj));
            }
            continue;
        }

        let mut values: Vec<Value> = Vec::new();
        for (_, raw) in raws {
            if def.repeated && def.kind == "message" {
                let v = decode_one(def, raw, inject)?;
                if !v.is_null() {
                    values.push(v);
                }
                continue;
            }
            if def.repeated && def.kind != "string" && def.kind != "bytes" {
                // packed 编码：一条 length 记录里塞多个标量。
                if let Raw::Bytes(b) = raw {
                    let mut pos = 0usize;
                    let elem_kind = def.kind.clone();
                    while pos < b.len() {
                        let sub = match elem_kind.as_str() {
                            "fixed32" | "sfixed32" | "float" => match read_fixed32(b, &mut pos) {
                                Some(v) => Raw::Fixed32(v),
                                None => break,
                            },
                            "fixed64" | "sfixed64" | "double" => match read_fixed64(b, &mut pos) {
                                Some(v) => Raw::Fixed64(v),
                                None => break,
                            },
                            _ => match read_varint(b, &mut pos) {
                                Some(v) => Raw::Varint(v),
                                None => break,
                            },
                        };
                        values.push(scalar_json(&elem_kind, &sub, def.ty.as_deref())?);
                    }
                    continue;
                }
            }
            values.push(decode_one(def, raw, inject)?);
        }

        if def.repeated {
            if !values.is_empty() {
                out.insert(def.json.clone(), Value::Array(values));
            }
        } else if let Some(last) = values.pop() {
            // 单个字段重复出现时取最后一次（proto3 语义）。
            if !last.is_null() && !is_zero(&def.kind, &last) {
                out.insert(def.json.clone(), last);
            }
        }
    }
    Some(Value::Object(out))
}

/// 顶层入口：把 TypedMessage 的 (type, value) dump 成 JSON 值；无法解析时返回 None。
pub fn dump_typed_message(type_name: &str, value: &[u8], inject: bool) -> Option<Value> {
    if !Schema::get().messages.contains_key(type_name)
        && type_name != "xray.common.serial.TypedMessage"
    {
        return None;
    }
    let mut v = decode_message(type_name, value, inject)?;
    if inject {
        if let Value::Object(map) = &mut v {
            map.insert("_TypedMessage_".to_string(), Value::String(type_name.to_string()));
        }
    }
    Some(v)
}

/// 4 空格缩进、不转义 HTML 的序列化（对应 Go `json.Encoder` + `SetIndent("", "    ")`）。
pub fn to_json_string(value: &Value) -> String {
    let mut buf = Vec::new();
    let formatter = serde_json::ser::PrettyFormatter::with_indent(b"    ");
    let mut ser = serde_json::Serializer::with_formatter(&mut buf, formatter);
    serde::Serialize::serialize(value, &mut ser).expect("serialize");
    String::from_utf8(buf).expect("utf8")
}

const CONVERT_USAGE: &str = "xray convert provides tools to convert config.\n\nUsage:\n\n\txray convert <command> [arguments]\n\nThe commands are:\n\n\tpb           Convert multiple json configs to protobuf\n\tjson         Convert typedMessage to json\n\nUse \"xray help convert <command>\" for more information about a command.\n";

fn read_input(path: &str) -> Result<Vec<u8>, String> {
    if let Some(rest) = path.strip_prefix("stdin:") {
        let _ = rest;
        let mut buf = Vec::new();
        std::io::Read::read_to_end(&mut std::io::stdin(), &mut buf)
            .map_err(|e| format!("failed to read config: {e}"))?;
        return Ok(buf);
    }
    std::fs::read(path).map_err(|e| {
        let reason = match e.kind() {
            std::io::ErrorKind::NotFound => "no such file or directory".to_string(),
            std::io::ErrorKind::PermissionDenied => "permission denied".to_string(),
            _ => e.to_string(),
        };
        format!("failed to load config: open {path}: {reason}")
    })
}

fn go_json_error(e: &serde_json::Error) -> String {
    // Go 的 encoding/json 文案与 serde 完全不同，这里只覆盖最常见的两种。
    match e.classify() {
        serde_json::error::Category::Eof => "unexpected end of JSON input".to_string(),
        _ => e.to_string(),
    }
}

fn run_convert_json(args: &[String]) -> Result<(), String> {
    let mut inject = false;
    let mut positional: Vec<String> = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].as_str();
        let (flag, inline) = match a.split_once('=') {
            Some((f, v)) => (f, Some(v.to_string())),
            None => (a, None),
        };
        match flag {
            "-t" | "--type" => inject = match inline {
                Some(v) => matches!(v.as_str(), "true" | "1" | ""),
                None => true,
            },
            other if other.starts_with('-') && other.len() > 1 => {
                return Err(format!("flag provided but not defined: {other}"))
            }
            _ => positional.push(a.to_string()),
        }
        i += 1;
    }
    if positional.is_empty() {
        return Err("empty input list".to_string());
    }
    let raw = read_input(&positional[0])?;
    let parsed: Value =
        serde_json::from_slice(&raw).map_err(|e| format!("failed to unmarshal config: {}", go_json_error(&e)))?;
    let type_name = parsed
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let value_b64 = parsed
        .get("value")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    use base64::Engine as _;
    let value = base64::engine::general_purpose::STANDARD
        .decode(value_b64.as_bytes())
        .map_err(|e| format!("failed to unmarshal config: {e}"))?;
    match dump_typed_message(&type_name, &value, inject) {
        Some(v) => {
            println!("{}\n", to_json_string(&v));
            Ok(())
        }
        None => Err("marshal TypedMessage to json failed".to_string()),
    }
}

/// `xray convert <sub> ...` 的入口。
pub fn run_cli(args: &[String]) -> Result<(), String> {
    let sub = args.first().cloned().unwrap_or_default();
    match sub.as_str() {
        "" | "-h" | "--help" | "help" => {
            print!("{CONVERT_USAGE}");
            Ok(())
        }
        "json" => run_convert_json(&args[1..]),
        "pb" => Err("rxray: convert pb is not implemented yet (official 26.11.9 ships it)".to_string()),
        other => Err(format!("convert: unknown command {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;

    fn dump(type_name: &str, b64: &str, inject: bool) -> String {
        let value = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .unwrap();
        let v = dump_typed_message(type_name, &value, inject).expect("dump");
        to_json_string(&v)
    }

    #[test]
    fn ss_account_matches_official_output() {
        // 官方 `xray convert json` 的真值（键按字典序、枚举转名字、4 空格缩进）。
        assert_eq!(
            dump("xray.proxy.shadowsocks.Account", "CgMxMTEQBg==", false),
            "{\n    \"cipherType\": \"AES_256_GCM\",\n    \"password\": \"111\"\n}"
        );
    }

    #[test]
    fn oneof_uses_wrapper_names_like_go() {
        // router.Config{rule{tag, portList, attributes, networks[TCP,UDP]}}
        let out = dump(
            "xray.app.router.Config",
            "EigKBmRpcmVjdHIOCgQIUBBQCgYI6AcQ0A96CgoFbGV2ZWwSATFoAmgD",
            false,
        );
        eprintln!("{out}");
        assert!(out.contains("\"TargetTag\": {\n                \"Tag\": \"direct\"\n            }"));
        assert!(out.contains("\"portList\": \"80,1000-2000\""));
        assert!(out.contains("\"attributes\": {\n                \"level\": \"1\"\n            }"));
    }

    #[test]
    fn ipv6_and_domain_serialization() {
        assert_eq!(
            dump("xray.common.net.IPOrDomain", "ChAgAQ24AAAAAAAAAAAAAAAB", false),
            "\"[2001:db8::1]\""
        );
    }

    #[test]
    fn map_field_and_type_injection() {
        let out = dump(
            "xray.app.stats.command.GetStatsOnlineIpListResponse",
            "CgF4EgsKBzEuMi4zLjQQBQ==",
            true,
        );
        eprintln!("{out}");
        assert!(out.contains("\"_TypedMessage_\": \"xray.app.stats.command.GetStatsOnlineIpListResponse\""));
        assert!(out.contains("\"ips\": {\n        \"1.2.3.4\": 5\n    }"));
    }

    #[test]
    fn unknown_type_fails_like_official() {
        assert!(dump_typed_message("xray.foo.Bar", &[0x0a, 0x01, 0x61], false).is_none());
    }
}
