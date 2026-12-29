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

const SCHEMA_JSON: &str = include_str!("../../assets/pb_schema.json");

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
    /// proto3 `optional`（Go 侧是指针字段）：零值也要显式写到 wire 上。
    optional: bool,
    go_name: String,
    wrap_name: String,
}

struct Schema {
    messages: HashMap<String, HashMap<i32, FieldDef>>,
    /// 每个 message 的字段声明顺序（Go 结构体字段顺序），dump 时按此输出。
    order: HashMap<String, Vec<i32>>,
    enums: HashMap<String, BTreeMap<i64, String>>,
}

impl Schema {
    fn get() -> &'static Schema {
        static SCHEMA: OnceLock<Schema> = OnceLock::new();
        SCHEMA.get_or_init(|| {
            let root: Value = serde_json::from_str(SCHEMA_JSON).expect("pb_schema.json");
            let mut messages = HashMap::new();
            let mut order: HashMap<String, Vec<i32>> = HashMap::new();
            if let Some(msgs) = root.get("messages").and_then(|v| v.as_object()) {
                for (name, def) in msgs {
                    let mut fields = HashMap::new();
                    let mut declared: Vec<i32> = Vec::new();
                    for f in def
                        .get("fields")
                        .and_then(|v| v.as_array())
                        .map(|v| v.as_slice())
                        .unwrap_or(&[])
                    {
                        let num = f.get("num").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
                        declared.push(num);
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
                                ty: f
                                    .get("type")
                                    .and_then(|v| v.as_str())
                                    .map(|s| s.to_string()),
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
                                optional: f
                                    .get("optional")
                                    .and_then(|v| v.as_bool())
                                    .unwrap_or(false),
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
                    order.insert(name.clone(), declared);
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
            Schema {
                messages,
                order,
                enums,
            }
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
    if let Some((_, Raw::Bytes(ip))) = fields.get(&1).and_then(|v| v.first()).map(|(o, r)| (*o, r))
    {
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
    if let Some((_, Raw::Bytes(domain))) =
        fields.get(&2).and_then(|v| v.first()).map(|(o, r)| (*o, r))
    {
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

pub(crate) fn decode_message(type_name: &str, buf: &[u8], inject: bool) -> Option<Value> {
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
    let mut nums: Vec<i32> = match schema.order.get(type_name) {
        Some(o) => o
            .iter()
            .copied()
            .filter(|n| fields.contains_key(n))
            .collect(),
        None => fields.keys().copied().collect(),
    };
    for n in fields.keys() {
        if !nums.contains(n) {
            nums.push(*n); // 声明顺序里没有的字段兜底追加
        }
    }
    for num in nums {
        let raws = match fields.get(&num) {
            Some(r) => r,
            None => continue,
        };
        let def = match defs.get(&num) {
            Some(d) => d,
            None => continue, // 未知字段：proto.Unmarshal 会丢弃
        };

        if let Some(group) = &def.oneof_group {
            if oneof_last.get(group).map(|(_, n)| *n) != Some(num) {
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

/// `xray api` 的响应 dump：嵌套 typed message 注入类型名，但**最外层不注入**（复刻
/// `creflect.MarshalToJson(m, true)`）。
pub fn dump_message_for_api(type_name: &str, value: &[u8]) -> Option<Value> {
    let mut v = decode_message(type_name, value, true)?;
    sort_json_keys(&mut v);
    Some(v)
}

/// 某个 proto 全名是否存在于内嵌 schema（等同于官方 `proto` 注册表能否解析出该类型）。
pub fn schema_has(type_name: &str) -> bool {
    Schema::get().messages.contains_key(type_name) || type_name == "xray.common.serial.TypedMessage"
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
            map.insert(
                "_TypedMessage_".to_string(),
                Value::String(type_name.to_string()),
            );
        }
    }
    // 官方 dump 走 `json.Marshal`：对象键按字典序输出。
    sort_json_keys(&mut v);
    Some(v)
}

/// 递归把对象键排成字典序（复刻 Go `json.Marshal` 对 map 的排序行为）。
fn sort_json_keys(v: &mut Value) {
    match v {
        Value::Object(m) => {
            let taken = std::mem::take(m);
            let mut sorted = Map::new();
            let mut pairs: Vec<(String, Value)> = taken.into_iter().collect();
            pairs.sort_by(|a, b| a.0.cmp(&b.0));
            for (k, mut val) in pairs {
                sort_json_keys(&mut val);
                sorted.insert(k, val);
            }
            *m = sorted;
        }
        Value::Array(a) => {
            for item in a.iter_mut() {
                sort_json_keys(item);
            }
        }
        _ => {}
    }
}

// ---------------------------------------------------------------- pb 编码（JSON → wire）

fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            return;
        }
        out.push(b | 0x80);
    }
}

fn put_tag(out: &mut Vec<u8>, num: i32, wt: u8) {
    put_varint(out, ((num as u64) << 3) | (wt as u64));
}

fn put_len_field(out: &mut Vec<u8>, num: i32, body: &[u8]) {
    put_tag(out, num, 2);
    put_varint(out, body.len() as u64);
    out.extend_from_slice(body);
}

fn put_varint_field(out: &mut Vec<u8>, num: i32, v: u64) {
    put_tag(out, num, 0);
    put_varint(out, v);
}

fn zigzag_encode(v: i64) -> u64 {
    ((v << 1) ^ (v >> 63)) as u64
}

fn number_i64(v: &Value) -> Option<i64> {
    v.as_i64().or_else(|| {
        v.as_u64().map(|u| u as i64).or_else(|| {
            v.as_f64().and_then(|f| {
                if f.fract() == 0.0 {
                    Some(f as i64)
                } else {
                    None
                }
            })
        })
    })
}

fn enum_number(type_name: &str, v: &Value) -> Option<i64> {
    if let Some(n) = number_i64(v) {
        return Some(n);
    }
    let name = v.as_str()?;
    let vals = Schema::get().enums.get(type_name)?;
    vals.iter().find(|(_, n)| n == &name).map(|(k, _)| *k)
}

fn encode_scalar(out: &mut Vec<u8>, num: i32, def: &FieldDef, v: &Value) -> Result<bool, String> {
    match def.kind.as_str() {
        "message" => {
            let ty = def.ty.as_deref().ok_or("missing message type")?;
            let body = encode_message(ty, v)?;
            put_len_field(out, num, &body);
            Ok(true)
        }
        "string" => {
            let text = v
                .as_str()
                .ok_or_else(|| format!("string field expects string: {}", def.json))?;
            if text.is_empty() {
                return Ok(false);
            }
            put_len_field(out, num, text.as_bytes());
            Ok(true)
        }
        "bytes" => {
            let arr = v.as_array().ok_or("bytes field expects number array")?;
            if arr.is_empty() {
                return Ok(false);
            }
            let bytes: Vec<u8> = arr.iter().map(|x| x.as_u64().unwrap_or(0) as u8).collect();
            put_len_field(out, num, &bytes);
            Ok(true)
        }
        "bool" => {
            let b = v.as_bool().unwrap_or(false);
            if !b {
                return Ok(false);
            }
            put_varint_field(out, num, 1);
            Ok(true)
        }
        "enum" => {
            let ty = def.ty.as_deref().unwrap_or("");
            let n = enum_number(ty, v).unwrap_or(0);
            // proto3 `optional` 是有无字段语义：显式写了零值（如 blackhole 的
            // `logLevel: Unknown`）官方也会编码出 `varint 0`。
            if n == 0 && !def.optional {
                return Ok(false);
            }
            put_varint_field(out, num, n as u64);
            Ok(true)
        }
        "sint32" | "sint64" => {
            let n = number_i64(v).unwrap_or(0);
            if n == 0 {
                return Ok(false);
            }
            put_varint_field(out, num, zigzag_encode(n));
            Ok(true)
        }
        "fixed32" | "sfixed32" => {
            let n = number_i64(v).unwrap_or(0);
            if n == 0 {
                return Ok(false);
            }
            put_tag(out, num, 5);
            out.extend_from_slice(&(n as u32).to_le_bytes());
            Ok(true)
        }
        "fixed64" | "sfixed64" => {
            let n = number_i64(v).unwrap_or(0);
            if n == 0 {
                return Ok(false);
            }
            put_tag(out, num, 1);
            out.extend_from_slice(&(n as u64).to_le_bytes());
            Ok(true)
        }
        "float" => {
            let f = v.as_f64().unwrap_or(0.0) as f32;
            if f == 0.0 {
                return Ok(false);
            }
            put_tag(out, num, 5);
            out.extend_from_slice(&f.to_bits().to_le_bytes());
            Ok(true)
        }
        "double" => {
            let f = v.as_f64().unwrap_or(0.0);
            if f == 0.0 {
                return Ok(false);
            }
            put_tag(out, num, 1);
            out.extend_from_slice(&f.to_bits().to_le_bytes());
            Ok(true)
        }
        "int32" => {
            let n = number_i64(v).unwrap_or(0) as i32;
            if n == 0 {
                return Ok(false);
            }
            put_varint_field(out, num, n as i64 as u64);
            Ok(true)
        }
        "int64" => {
            let n = number_i64(v).unwrap_or(0);
            if n == 0 {
                return Ok(false);
            }
            put_varint_field(out, num, n as u64);
            Ok(true)
        }
        "uint32" | "uint64" => {
            let n = v
                .as_u64()
                .or_else(|| number_i64(v).map(|x| x as u64))
                .unwrap_or(0);
            if n == 0 {
                return Ok(false);
            }
            put_varint_field(out, num, n);
            Ok(true)
        }
        other => Err(format!("unsupported kind {other}")),
    }
}

fn encode_map(out: &mut Vec<u8>, num: i32, def: &FieldDef, v: &Value) -> Result<(), String> {
    let obj = match v.as_object() {
        Some(o) => o,
        None => return Ok(()),
    };
    for (k, val) in obj {
        let mut entry = Vec::new();
        // key：字符串键走 bytes，数字键走 varint。
        if let Ok(n) = k.parse::<u64>() {
            put_varint_field(&mut entry, 1, n);
        } else {
            put_len_field(&mut entry, 1, k.as_bytes());
        }
        let fake = FieldDef {
            json: String::new(),
            kind: def.map_value.clone(),
            repeated: false,
            ty: def.map_type.clone(),
            is_map: false,
            map_value: String::new(),
            map_type: None,
            oneof_group: None,
            optional: false,
            go_name: String::new(),
            wrap_name: String::new(),
        };
        encode_scalar(&mut entry, 2, &fake, val)?;
        put_len_field(out, num, &entry);
    }
    Ok(())
}

fn ip_or_domain_body(v: &Value) -> Result<Vec<u8>, String> {
    let text = v.as_str().ok_or("IPOrDomain expects string")?;
    let mut out = Vec::new();
    if let Ok(ip) = text.parse::<std::net::IpAddr>() {
        match ip {
            std::net::IpAddr::V4(a) => put_len_field(&mut out, 1, &a.octets()),
            std::net::IpAddr::V6(a) => put_len_field(&mut out, 1, &a.octets()),
        }
    } else {
        put_len_field(&mut out, 2, text.as_bytes());
    }
    Ok(out)
}

fn port_list_body(v: &Value) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let ranges: Vec<(u64, u64)> = match v {
        Value::Number(n) => {
            let p = n.as_u64().unwrap_or(0);
            vec![(p, p)]
        }
        Value::String(text) => {
            let mut list = Vec::new();
            for part in text.split(',') {
                let part = part.trim();
                if part.is_empty() {
                    continue;
                }
                match part.split_once('-') {
                    Some((a, b)) => list.push((a.parse().unwrap_or(0), b.parse().unwrap_or(0))),
                    None => {
                        let p: u64 = part.parse().unwrap_or(0);
                        list.push((p, p));
                    }
                }
            }
            list
        }
        Value::Array(arr) => {
            let mut list = Vec::new();
            for item in arr {
                match item {
                    Value::Number(n) => {
                        let p = n.as_u64().unwrap_or(0);
                        list.push((p, p));
                    }
                    Value::String(text) => match text.split_once('-') {
                        Some((a, b)) => list.push((a.parse().unwrap_or(0), b.parse().unwrap_or(0))),
                        None => {
                            let p: u64 = text.parse().unwrap_or(0);
                            list.push((p, p));
                        }
                    },
                    _ => {}
                }
            }
            list
        }
        _ => return Ok(out),
    };
    for (from, to) in ranges {
        let mut range = Vec::new();
        if from != 0 {
            put_varint_field(&mut range, 1, from);
        }
        if to != 0 {
            put_varint_field(&mut range, 2, to);
        }
        put_len_field(&mut out, 1, &range);
    }
    Ok(out)
}

/// 把「proto json 名 + 值」的对象编码成 protobuf 字节；`TypedMessage` 用 `_TypedMessage_` 标记内层类型。
pub fn encode_message(type_name: &str, value: &Value) -> Result<Vec<u8>, String> {
    match type_name {
        "xray.common.serial.TypedMessage" => {
            let obj = value.as_object().ok_or("TypedMessage expects object")?;
            let inner = obj
                .get("_TypedMessage_")
                .and_then(|v| v.as_str())
                .ok_or("TypedMessage 缺少 _TypedMessage_")?
                .to_string();
            let mut inner_obj = Map::new();
            for (k, v) in obj {
                if k != "_TypedMessage_" {
                    inner_obj.insert(k.clone(), v.clone());
                }
            }
            let body = encode_message(&inner, &Value::Object(inner_obj))?;
            let mut out = Vec::new();
            put_len_field(&mut out, 1, inner.as_bytes());
            // 空消息不写 value（对应 protobuf-go 对空 bytes 的省略）。
            if !body.is_empty() {
                put_len_field(&mut out, 2, &body);
            }
            return Ok(out);
        }
        "xray.common.net.IPOrDomain" => return ip_or_domain_body(value),
        "xray.common.net.PortList" => return port_list_body(value),
        _ => {}
    }

    let obj = match value.as_object() {
        Some(o) => o,
        None => return Ok(Vec::new()),
    };
    let defs = match Schema::get().messages.get(type_name) {
        Some(d) => d,
        None => return Err(format!("未知 message 类型 {type_name}")),
    };
    let mut entries: Vec<(i32, &FieldDef)> = defs.iter().map(|(k, v)| (*k, v)).collect();
    entries.sort_by_key(|(n, _)| *n);

    let mut out = Vec::new();
    // protoc-gen-go 生成的 marshal 把 oneof 成员统一放在常规字段之后（按组内字段号），
    // 而不是插在字段号位置，所以这里先收集、循环结束后再写。
    let mut oneof_fields: Vec<(i32, &FieldDef)> = Vec::new();
    for (num, def) in entries {
        if def.oneof_group.is_some() {
            oneof_fields.push((num, def));
            continue;
        }
        let Some(v) = obj.get(&def.json) else {
            continue;
        };
        if v.is_null() {
            continue;
        }
        if def.is_map {
            encode_map(&mut out, num, def, v)?;
            continue;
        }
        if def.repeated {
            let Some(arr) = v.as_array() else {
                continue;
            };
            if arr.is_empty() {
                continue;
            }
            // proto3 标量 repeated 默认 packed 编码。
            if def.kind != "string" && def.kind != "bytes" && def.kind != "message" {
                let mut packed = Vec::new();
                for item in arr {
                    encode_packed_elem(&mut packed, def, item)?;
                }
                put_len_field(&mut out, num, &packed);
                continue;
            }
            for item in arr {
                encode_scalar(&mut out, num, def, item)?;
            }
            continue;
        }
        encode_scalar(&mut out, num, def, v)?;
    }
    for (num, def) in oneof_fields {
        // oneof：JSON 里是 `"<Go 组名>": {"<wrapper 名>": 值}`。
        let inner = match def
            .oneof_group
            .as_ref()
            .and_then(|g| obj.get(g))
            .and_then(|x| x.as_object())
        {
            Some(o) => o,
            None => continue,
        };
        let v = match inner.get(&def.wrap_name).or_else(|| inner.get(&def.json)) {
            Some(v) => v,
            None => continue,
        };
        if v.is_null() {
            continue;
        }
        encode_scalar(&mut out, num, def, v)?;
    }
    Ok(out)
}

fn encode_packed_elem(out: &mut Vec<u8>, def: &FieldDef, v: &Value) -> Result<(), String> {
    match def.kind.as_str() {
        "sint32" | "sint64" => {
            put_varint(out, zigzag_encode(number_i64(v).unwrap_or(0)));
        }
        "fixed32" | "sfixed32" => {
            out.extend_from_slice(&(number_i64(v).unwrap_or(0) as u32).to_le_bytes());
        }
        "fixed64" | "sfixed64" => {
            out.extend_from_slice(&(number_i64(v).unwrap_or(0) as u64).to_le_bytes());
        }
        "float" => {
            out.extend_from_slice(&(v.as_f64().unwrap_or(0.0) as f32).to_bits().to_le_bytes());
        }
        "double" => {
            out.extend_from_slice(&v.as_f64().unwrap_or(0.0).to_bits().to_le_bytes());
        }
        "enum" => {
            let n = enum_number(def.ty.as_deref().unwrap_or(""), v).unwrap_or(0);
            put_varint(out, n as u64);
        }
        "bool" => put_varint(out, if v.as_bool().unwrap_or(false) { 1 } else { 0 }),
        "int32" | "int64" => {
            put_varint(out, number_i64(v).unwrap_or(0) as u64);
        }
        "uint32" | "uint64" => {
            put_varint(out, v.as_u64().unwrap_or(0));
        }
        other => return Err(format!("unsupported packed kind {other}")),
    }
    Ok(())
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

pub(crate) fn read_input(path: &str) -> Result<Vec<u8>, String> {
    // 官方 `main/confloader/external` 的远程源：`http(s)://` 与废弃的
    // `http+unix://`（以及 `<socket>:/path` 形式）走 HTTP GET 取回。
    if crate::conf::remote::is_remote(path) || crate::conf::remote::is_socket_path_target(path) {
        return crate::conf::remote::fetch(path);
    }
    if let Some(rest) = path.strip_prefix("stdin:") {
        let _ = rest;
        let mut buf = Vec::new();
        std::io::Read::read_to_end(&mut std::io::stdin(), &mut buf)
            .map_err(|e| format!("failed to read config: {e}"))?;
        return Ok(buf);
    }
    std::fs::read(path).map_err(|e| {
        // 官方走 `os.ReadFile`：目录报 `read <path>: is a directory`（动词是 read 而不是 open）。
        if e.kind() == std::io::ErrorKind::IsADirectory {
            return format!("failed to load config: read {path}: is a directory");
        }
        // 其余 errno 按 Go 短语映射：Rust 会给 `Too many levels of symbolic links (os error 40)`，
        // Go 只有小写短语，不带 `(os error N)`。
        format!("failed to load config: {}", go_os_error("open", path, &e))
    })
}

fn go_json_error(e: &serde_json::Error) -> String {
    // Go 的 encoding/json 文案与 serde 完全不同，这里只覆盖最常见的两种。
    match e.classify() {
        serde_json::error::Category::Eof => "unexpected end of JSON input".to_string(),
        _ => e.to_string(),
    }
}

/// 官方 `convert json` 把输入文件交给 `json.Unmarshal` 解成
/// `serial.TypedMessage{Type string; Value []byte}`：语法错、顶层类型错、字段类型错、
/// base64 错都是 `encoding/json` 的原生措辞，这里逐条复刻。
fn unmarshal_typed_message(text: &str) -> Result<(String, Vec<u8>), String> {
    let parsed: Value =
        serde_json::from_str(text).map_err(|e| convert_json_unmarshal_error(text, &e))?;
    let err = |detail: String| format!("failed to unmarshal config: {detail}");
    let obj = match &parsed {
        Value::Object(m) => m,
        Value::Null => return Ok((String::new(), Vec::new())),
        other => {
            return Err(err(format!(
                "json: cannot unmarshal {} into Go value of type serial.TypedMessage",
                go_json_kind(other)
            )))
        }
    };
    let type_name = match obj.get("type") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => {
            return Err(err(format!(
                "json: cannot unmarshal {} into Go struct field TypedMessage.type of type string",
                go_json_kind(other)
            )))
        }
    };
    let value = match obj.get("value") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::String(s)) => match go_std_base64_decode(s) {
            Ok(v) => v,
            Err(at) => {
                return Err(err(format!(
                    "json: cannot unmarshal string into Go struct field TypedMessage.value of type []uint8: \
illegal base64 data at input byte {at}"
                )))
            }
        },
        Some(Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for (i, item) in items.iter().enumerate() {
                match item {
                    // Go 对 `[]byte` 里的 null 元素写 0，不报错。
                    Value::Null => out.push(0),
                    Value::Number(n) => match n.as_u64() {
                        Some(u) if u <= 255 => out.push(u as u8),
                        _ => {
                            return Err(err(format!(
                                "json: cannot unmarshal number {n} into TypedMessage.value.{i} of type uint8"
                            )))
                        }
                    },
                    other => {
                        return Err(err(format!(
                            "json: cannot unmarshal {} into TypedMessage.value.{i} of type uint8",
                            go_json_kind(other)
                        )))
                    }
                }
            }
            out
        }
        Some(other) => {
            return Err(err(format!(
                "json: cannot unmarshal {} into Go struct field TypedMessage.value of type []uint8",
                go_json_kind(other)
            )))
        }
    };
    Ok((type_name, value))
}

/// `encoding/json` 报错里用的 JSON 类型名。
fn go_json_kind(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// 复刻 Go `os` 包的错误文案（`open <path>: permission denied`）。
///
/// Rust 的 `io::Error` display 是 `Permission denied (os error 13)`，Go 是小写短语，
/// 且带系统调用动词与路径。这里按 errno 映射，未覆盖的 errno 退回原样描述。
pub(crate) fn go_os_error(verb: &str, path: &str, e: &std::io::Error) -> String {
    let reason = match e.raw_os_error() {
        Some(2) => "no such file or directory",
        Some(13) => "permission denied",
        Some(17) => "file exists",
        Some(20) => "not a directory",
        Some(21) => "is a directory",
        Some(24) => "too many open files",
        Some(28) => "no space left on device",
        Some(30) => "read-only file system",
        Some(36) => "file name too long",
        Some(40) => "too many levels of symbolic links",
        _ => return format!("{verb} {path}: {e}"),
    };
    format!("{verb} {path}: {reason}")
}

/// 复刻 Go `base64.StdEncoding.DecodeString` 的接受集与错误定位
/// （`illegal base64 data at input byte N`，N 是原文里的字节偏移；`\r`/`\n` 会被跳过）。
fn go_std_base64_decode(s: &str) -> Result<Vec<u8>, usize> {
    fn val(c: u8) -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    loop {
        // 一个四元组的起始偏移：尾部不完整时报它（Go 用 si）。
        let start = i;
        let mut q = [0u8; 4];
        let mut j = 0usize;
        while j < 4 {
            if i >= b.len() {
                return if j == 0 { Ok(out) } else { Err(start) };
            }
            let c = b[i];
            if c == b'\r' || c == b'\n' {
                i += 1;
                continue;
            }
            if c == b'=' {
                // padding：j==2 收 1 字节、j==3 收 2 字节；其余位置非法。
                if j < 2 {
                    return Err(i);
                }
                out.push(q[0] << 2 | q[1] >> 4);
                if j == 3 {
                    out.push(q[1] << 4 | q[2] >> 2);
                }
                // 其后（跳过换行）必须只剩 '='；padding 之后出现杂质时 Go 报**首个 '=' 的
                // 偏移**（实测 `AA=A` → byte 2），不是杂质本身的位置。
                let pad_at = i;
                i += 1;
                while i < b.len() {
                    match b[i] {
                        b'=' => i += 1,
                        b'\r' | b'\n' => i += 1,
                        _ => return Err(pad_at),
                    }
                }
                return Ok(out);
            }
            match val(c) {
                Some(v) => {
                    q[j] = v;
                    j += 1;
                    i += 1;
                }
                None => return Err(i),
            }
        }
        out.push(q[0] << 2 | q[1] >> 4);
        out.push(q[1] << 4 | q[2] >> 2);
        out.push(q[2] << 6 | q[3]);
    }
}

fn run_convert_json(args: &[String]) -> Result<(), String> {
    let mut inject = false;
    let mut positional: Vec<String> = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].as_str();
        // Go `flag`：`--` 终止 flag 解析（自身被消费），`-` 起即当作位置参数。
        if a == "--" {
            i += 1;
            positional.extend(args[i..].iter().cloned());
            break;
        }
        if a == "-" {
            positional.extend(args[i..].iter().cloned());
            break;
        }
        let (flag, inline) = match a.split_once('=') {
            Some((f, v)) => (f, Some(v.to_string())),
            None => (a, None),
        };
        match flag.trim_start_matches('-') {
            "t" | "type" if flag.starts_with('-') => {
                inject = match inline {
                    Some(v) => matches!(v.as_str(), "true" | "1" | ""),
                    None => true,
                }
            }
            _ if flag.starts_with('-') && flag.len() > 1 => {
                if crate::app::cli::is_help_flag(flag) {
                    return Err(crate::app::cli::usage_error(
                        "convert json",
                        CONVERT_JSON_USAGE,
                    ));
                }
                return Err(crate::app::cli::undefined_flag(flag));
            }
            _ => positional.push(a.to_string()),
        }
        i += 1;
    }
    if positional.is_empty() {
        return Err("empty input list".to_string());
    }
    let raw = read_input(&positional[0])?;
    // 官方 `json.Unmarshal` 读的是原始字节：非 UTF-8 时先报 scanner 的
    // `invalid character '\xNN' …`，不能被 `from_utf8_lossy` 替换成 U+FFFD。
    if let Some(msg) = crate::conf::configfmt::json_unmarshal_non_utf8_error(&raw) {
        return Err(format!("failed to unmarshal config: {msg}"));
    }
    let text = String::from_utf8_lossy(&raw).to_string();
    let (type_name, value) = unmarshal_typed_message(&text)?;
    match dump_typed_message(&type_name, &value, inject) {
        Some(v) => {
            println!("{}\n", to_json_string(&v));
            Ok(())
        }
        None => Err("marshal TypedMessage to json failed".to_string()),
    }
}

/// `convert json` 读入的 TypedMessage 文本用 `json.Unmarshal` 解析。
///
/// 官方这一层的措辞与 serial 层不同：**没有** `at line … char … > ` 位置前缀，且读到输入
/// 结尾时报 `unexpected end of JSON input`（不是 `json.Decoder` 的 `unexpected EOF`）。
fn convert_json_unmarshal_error(text: &str, e: &serde_json::Error) -> String {
    let detail =
        crate::conf::config::go_json_syntax_error(text, e).unwrap_or_else(|| go_json_error(e));
    let detail = match detail.split_once(" > ") {
        Some((head, tail)) if head.starts_with("at line ") => tail.to_string(),
        _ => detail,
    };
    let detail = if detail == "unexpected EOF" || detail == "EOF" {
        "unexpected end of JSON input".to_string()
    } else {
        detail
    };
    format!("failed to unmarshal config: {detail}")
}

/// `xray convert <sub> ...` 的入口。
/// 官方 `convert` 各子命令的 usage 行（`flag` 报错时逐字打印）。
const CONVERT_PB_USAGE: &str =
    "xray convert pb [-outpbfile file] [-debug] [-type] [json file] [json file] ...";
const CONVERT_JSON_USAGE: &str = "xray convert json [-type] [stdin:] [typedMessage file] ";

/// 官方裸 `xray convert` 的 usage 是 `fmt.Fprint`（不补换行），与错误路径的
/// `fmt.Fprintln` 不同，CLI 层据此决定是否再补一个换行。
pub fn is_usage_text(e: &str) -> bool {
    e == CONVERT_USAGE || e.starts_with(CONVERT_PB_USAGE) || e.starts_with(CONVERT_JSON_USAGE)
}

pub fn run_cli(args: &[String]) -> Result<(), String> {
    let sub = args.first().cloned().unwrap_or_default();
    let (path, line) = match sub.as_str() {
        "json" => ("convert json", CONVERT_JSON_USAGE),
        _ => ("convert pb", CONVERT_PB_USAGE),
    };
    let res = match sub.as_str() {
        // 官方：裸 `xray convert` 把完整 usage 打到 stderr，rc=2。
        // 只有裸调用与内建 `help` 子命令走这条；`-h` / `--help` 在官方
        // `convert` 层并没有特判，会和 `bogus` 一样落到 unknown command。
        "" | "help" => Err(CONVERT_USAGE.to_string()),
        "json" => run_convert_json(&args[1..]),
        "pb" => run_convert_pb(&args[1..]),
        other => Err(crate::app::cli::unknown_command_err(
            &format!("convert {other}"),
            Some("convert"),
        )),
    };
    crate::app::cli::with_usage(res, path, line)
}

fn flag_value(
    argv: &[String],
    i: &mut usize,
    inline: Option<String>,
    flag: &str,
) -> Result<String, String> {
    if let Some(v) = inline {
        return Ok(v);
    }
    *i += 1;
    argv.get(*i).cloned().ok_or_else(|| {
        format!(
            "flag needs an argument: {}",
            crate::app::cli::go_flag_name(flag)
        )
    })
}

pub(crate) fn format_of(path: &str) -> &'static str {
    match path.rsplit_once('.').map(|(_, e)| e.to_lowercase()) {
        Some(ext) => match ext.as_str() {
            "pb" | "protobuf" => "protobuf",
            "yaml" | "yml" => "yaml",
            "toml" => "toml",
            "json" | "jsonc" => "json",
            _ => "",
        },
        None => "",
    }
}

fn merge_configs(base: &mut Value, next: &Value) {
    let (Some(b), Some(n)) = (base.as_object_mut(), next.as_object()) else {
        return;
    };
    for (k, v) in n {
        if k == "inbounds" || k == "outbounds" {
            // 官方 Override 对这两段是追加。
            if let (Some(arr), Some(add)) =
                (b.get_mut(k).and_then(|x| x.as_array_mut()), v.as_array())
            {
                arr.extend(add.iter().cloned());
                continue;
            }
        }
        b.insert(k.clone(), v.clone());
    }
}

fn run_convert_pb(args: &[String]) -> Result<(), String> {
    let mut outpbfile = String::new();
    let mut debug = false;
    let mut inject = false;
    let mut positional: Vec<String> = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].as_str();
        // Go `flag`：`--` 终止 flag 解析（自身被消费），`-` 起即当作位置参数。
        if a == "--" {
            i += 1;
            positional.extend(args[i..].iter().cloned());
            break;
        }
        if a == "-" {
            positional.extend(args[i..].iter().cloned());
            break;
        }
        let (flag, inline) = match a.split_once('=') {
            Some((f, v)) => (f, Some(v.to_string())),
            None => (a, None),
        };
        match flag.trim_start_matches('-') {
            "o" | "outpbfile" if flag.starts_with('-') => {
                outpbfile = flag_value(args, &mut i, inline, flag)?
            }
            "d" | "debug" if flag.starts_with('-') => debug = true,
            "t" | "type" if flag.starts_with('-') => inject = true,
            _ if flag.starts_with('-') && flag.len() > 1 => {
                if crate::app::cli::is_help_flag(flag) {
                    return Err(crate::app::cli::usage_error("convert pb", CONVERT_PB_USAGE));
                }
                return Err(crate::app::cli::undefined_flag(flag));
            }
            _ => positional.push(a.to_string()),
        }
        i += 1;
    }

    if !outpbfile.is_empty() {
        match format_of(&outpbfile) {
            "protobuf" | "" => println!("Output ProtoBuf file is  {outpbfile}"),
            _ => return Err("-outpbfile followed by a possible original config.".to_string()),
        }
    } else if !debug {
        return Err("-outpbfile not specified".to_string());
    }
    if positional.is_empty() {
        return Err("invalid config list length: 0".to_string());
    }

    let has_pb = positional.iter().any(|p| format_of(p) == "protobuf");

    let bytes: Vec<u8> = if has_pb {
        if positional.len() != 1 {
            return Err(
                "failed to load config: core: Only one protobuf config file is allowed".to_string(),
            );
        }
        read_input(&positional[0])?
    } else {
        let mut files: Vec<(String, Value)> = Vec::with_capacity(positional.len());
        // 单文件时把原文留给 `Config::load_text`：官方 Build 报错会回显配置里的**原始片段**
        // （如 `unknown format of a string list: ["a", "b"]` 的逗号空格），
        // 重新序列化成紧凑 JSON 会把这些空格丢掉。
        let mut single_raw: Option<String> = None;
        for path in positional.iter() {
            let f = if path == "stdin:" {
                "json"
            } else {
                format_of(path)
            };
            if f.is_empty() {
                // 官方 `core.GetMergedConfig`：扩展名不认时报 `core: Failed to get format of …`。
                return Err(format!(
                    "failed to load config: core: Failed to get format of {path}"
                ));
            }
            if f == "protobuf" {
                return Err(
                    "failed to load config: core: Only one protobuf config file is allowed"
                        .to_string(),
                );
            }
            // 官方 `mergeConfigs` 先打 `Reading config` 再读文件：读失败时这行也已经在
            // stdout 上（`convert pb a.json nope.json` 实测与 `-test` 同）。
            crate::app::log::print_serial_log(path);
            let parsed = crate::configfmt::load_config_value(path)?;
            if positional.len() == 1 && f == "json" {
                single_raw = std::fs::read_to_string(path).ok();
            }
            files.push((path.clone(), parsed));
        }
        // 官方 convert 与 `-test` 共用 `mergeConfigs`：合并语义、以及 `appended/updated/
        // prepend … with tag:` 这些 Info 行都走同一份实现。
        let (merged_cfg, logs) = crate::mergeconf::merge_configs_logged(&files);
        for line in &logs {
            crate::app::log::print_conf_info(line);
        }
        let cfg = merged_cfg;
        // 官方 convert 与 `-test` 共用 `Config.Build`：Build 期错误链除最外层
        // `failed to load config: ` 与 `-test` 完全一致。这里先跑一遍 `-test` 的
        // 整条 Build 校验，命中 Build 期错误就直接用它（解码期错误上一步已报过）。
        let build_text =
            single_raw.unwrap_or_else(|| serde_json::to_string(&cfg).unwrap_or_default());
        let loaded = crate::conf::config::Config::load_text(build_text, &positional[0]);
        // 官方 convert 与 `-test` 共用 `Config.Build`，Build 期压着的告警（REALITY Choosing /
        // 非 443 端口等）同样会打出来；错误时也先打告警再报错。
        // 官方 convert 与 `-test` 共用 `Config.Build`：REALITY Choosing 这类 Build 期告警
        // 也要照发；错误文案仍以 `build_config` 为准，所以这里只取告警副作用。
        if let Ok(c) = &loaded {
            let _ = crate::app::validate::validate_config(c);
        }
        crate::app::log::flush_create_phase_warnings();
        crate::app::log::flush_pending_warnings();
        if let Err(e) = loaded {
            if !e.contains("failed to decode config") && !e.starts_with("parse ") {
                return Err(format!("failed to load config: {e}"));
            }
        }
        let built =
            super::confpb::build_config(&cfg).map_err(|e| format!("failed to load config: {e}"));
        // Build 期压着的告警（REALITY Choosing 等）在官方也是这时才刷出来。
        crate::app::log::flush_create_phase_warnings();
        crate::app::log::flush_pending_warnings();
        built?
    };

    if debug {
        // 官方对 *core.Config 直接走反射 dump，不会给顶层注入 _TypedMessage_。
        match decode_message("xray.core.Config", &bytes, inject) {
            Some(mut v) => {
                sort_json_keys(&mut v);
                println!("{}\n", to_json_string(&v));
                return Ok(());
            }
            None => return Err("failed to marshal proto config to json.".to_string()),
        }
    }
    // 官方这里是 `os.WriteFile`：打开阶段失败报 `open <path>: <reason>`，写入阶段才报
    // `write <path>: …`。分开两步才能和官方逐字对齐（如输出到目录/只读文件）。
    {
        use std::io::Write as _;
        let mut f = std::fs::File::create(&outpbfile).map_err(|e| {
            format!(
                "failed to create proto file: {}",
                go_os_error("open", &outpbfile, &e)
            )
        })?;
        f.write_all(&bytes).map_err(|e| {
            format!(
                "failed to create proto file: {}",
                go_os_error("write", &outpbfile, &e)
            )
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    /// 目录走 `os.ReadFile` 语义：动词是 `read`，理由是 `is a directory`。
    #[test]
    fn read_input_dir_uses_read_verb() {
        let dir = std::env::temp_dir();
        let err = read_input(dir.to_str().expect("tmp 路径")).expect_err("目录应当报错");
        assert_eq!(
            err,
            format!(
                "failed to load config: read {}: is a directory",
                dir.display()
            )
        );
    }

    /// 其余 errno 走 Go 短语：不带 `(os error N)`、全小写。
    #[test]
    fn read_input_maps_errno_to_go_phrases() {
        let e = std::io::Error::from_raw_os_error(40);
        assert_eq!(
            go_os_error("open", "loop.json", &e),
            "open loop.json: too many levels of symbolic links"
        );
        let e = std::io::Error::from_raw_os_error(36);
        assert_eq!(
            go_os_error("open", "long.json", &e),
            "open long.json: file name too long"
        );
    }

    #[test]
    fn convert_rejects_help_flag_as_unknown_command() {
        // 官方 `xray convert --help` 不是 usage，而是 unknown command（rc=2）：
        // `convert` 层没有 help flag 特判，只有裸调用与内建 `help` 子命令印 usage。
        for tok in ["--help", "-h"] {
            let err = run_cli(&[tok.to_string()]).expect_err("应当报错");
            assert_eq!(
                err,
                format!("xray convert {tok}: unknown command\nRun 'xray help convert' for usage.")
            );
            assert_eq!(crate::app::cli::cli_err_code(&err), 2);
        }
        // 裸调用与 `help` 子命令仍然是 usage。
        for args in [vec![], vec!["help".to_string()]] {
            let err = run_cli(&args).expect_err("应当报错");
            assert!(err.starts_with("xray convert provides tools to convert config."));
            assert_eq!(crate::app::cli::cli_err_code(&err), 2);
        }
    }

    #[test]
    fn oneof_encodes_by_go_group_name() {
        let v: Value = serde_json::from_str(r#"{"TargetTag":{"Tag":"direct"}}"#).unwrap();
        let b = encode_message("xray.app.router.RoutingRule", &v).unwrap();
        assert_eq!(b, vec![10, 6, 100, 105, 114, 101, 99, 116]);
    }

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
        assert!(
            out.contains("\"TargetTag\": {\n                \"Tag\": \"direct\"\n            }")
        );
        assert!(out.contains("\"portList\": \"80,1000-2000\""));
        assert!(out.contains("\"attributes\": {\n                \"level\": \"1\"\n            }"));
    }

    #[test]
    fn ipv6_and_domain_serialization() {
        assert_eq!(
            dump(
                "xray.common.net.IPOrDomain",
                "ChAgAQ24AAAAAAAAAAAAAAAB",
                false
            ),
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
        assert!(out.contains(
            "\"_TypedMessage_\": \"xray.app.stats.command.GetStatsOnlineIpListResponse\""
        ));
        assert!(out.contains("\"ips\": {\n        \"1.2.3.4\": 5\n    }"));
    }

    #[test]
    fn unknown_type_fails_like_official() {
        assert!(dump_typed_message("xray.foo.Bar", &[0x0a, 0x01, 0x61], false).is_none());
    }

    use serde_json::json;

    #[test]
    fn read_varint_decodes_and_advances() {
        let mut pos = 0;
        assert_eq!(read_varint(&[0x00], &mut pos), Some(0));
        assert_eq!(pos, 1);
        pos = 0;
        assert_eq!(read_varint(&[0x7f], &mut pos), Some(127));
        assert_eq!(pos, 1);
        pos = 0;
        assert_eq!(read_varint(&[0x80, 0x01], &mut pos), Some(128));
        assert_eq!(pos, 2);
        pos = 0;
        assert_eq!(read_varint(&[0xac, 0x02], &mut pos), Some(300));
        assert_eq!(pos, 2);
        // 截断（continuation 后无后续字节）→ None
        let mut p = 0;
        assert!(read_varint(&[0x80], &mut p).is_none());
        // 空缓冲 → None
        let mut p2 = 0;
        assert!(read_varint(&[], &mut p2).is_none());
        // 超过 64 位仍未结束 → None
        let long = [0x80u8; 10];
        let mut p3 = 0;
        assert!(read_varint(&long, &mut p3).is_none());
    }

    #[test]
    fn read_fixed32_64_little_endian() {
        let mut p = 0;
        assert_eq!(
            read_fixed32(&[0x01, 0x02, 0x03, 0x04], &mut p),
            Some(0x0403_0201)
        );
        assert_eq!(p, 4);
        let mut p2 = 0;
        assert_eq!(
            read_fixed64(&[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08], &mut p2),
            Some(0x0807_0605_0403_0201)
        );
        assert_eq!(p2, 8);
        let mut p3 = 0;
        assert!(read_fixed32(&[1, 2, 3], &mut p3).is_none());
        let mut p4 = 0;
        assert!(read_fixed64(&[1, 2, 3], &mut p4).is_none());
    }

    #[test]
    fn read_fields_wire_format_groups_and_rejects() {
        // field1 varint=15；field2 bytes "ab"
        let buf = [0x08, 0x0f, 0x12, 0x02, b'a', b'b'];
        let f = read_fields(&buf).unwrap();
        assert!(matches!(&f[&1][0].1, Raw::Varint(15)));
        assert!(matches!(&f[&2][0].1, Raw::Bytes(b) if b.as_slice() == b"ab"));
        // 同字段重复出现 → 保留多条
        let f2 = read_fields(&[0x08, 0x01, 0x08, 0x02]).unwrap();
        assert_eq!(f2[&1].len(), 2);
        // field 号为 0 → None
        assert!(read_fields(&[0x00]).is_none());
        // 未知 wire type 6 → None
        assert!(read_fields(&[0x0e]).is_none());
        // tag 声明 varint 但缺 value → None
        assert!(read_fields(&[0x08]).is_none());
    }

    #[test]
    fn varint_to_i32_and_zigzag() {
        assert_eq!(varint_to_i32(0xFFFF_FFFF), -1);
        assert_eq!(varint_to_i32(0x8000_0000), -2_147_483_648);
        assert_eq!(varint_to_i32(0x7FFF_FFFF), 2_147_483_647);
        assert_eq!(zigzag(0), 0);
        assert_eq!(zigzag(1), -1);
        assert_eq!(zigzag(2), 1);
        assert_eq!(zigzag(3), -2);
        assert_eq!(zigzag(u64::MAX), i64::MIN);
    }

    #[test]
    fn scalar_json_basic_types() {
        assert_eq!(
            scalar_json("bool", &Raw::Varint(1), None),
            Some(json!(true))
        );
        assert_eq!(
            scalar_json("bool", &Raw::Varint(0), None),
            Some(json!(false))
        );
        assert_eq!(scalar_json("bool", &Raw::Bytes(vec![]), None), None);
        assert_eq!(
            scalar_json("int32", &Raw::Varint(0xFFFF_FFFF), None),
            Some(json!(-1))
        );
        assert_eq!(scalar_json("sint32", &Raw::Varint(2), None), Some(json!(1)));
        assert_eq!(
            scalar_json("int64", &Raw::Varint(123), None),
            Some(json!(123))
        );
        assert_eq!(
            scalar_json("uint32", &Raw::Varint(42), None),
            Some(json!(42))
        );
        assert_eq!(
            scalar_json("fixed32", &Raw::Fixed32(0x3f80_0000), None),
            Some(json!(1_065_353_216))
        );
        assert_eq!(
            scalar_json("sfixed32", &Raw::Fixed32(0xFFFF_FFFF), None),
            Some(json!(-1))
        );
        assert_eq!(
            scalar_json("fixed64", &Raw::Fixed64(1), None),
            Some(json!(1))
        );
        assert_eq!(
            scalar_json("string", &Raw::Bytes(b"hi".to_vec()), None),
            Some(json!("hi"))
        );
        assert_eq!(
            scalar_json("bytes", &Raw::Bytes(vec![1, 2]), None),
            Some(json!([1, 2]))
        );
        // float 位模式 1.0
        let f = scalar_json("float", &Raw::Fixed32(0x3f80_0000), None).unwrap();
        assert_eq!(f.as_f64(), Some(1.0));
        // enum 无 schema 名时回退为数字字符串
        assert_eq!(scalar_json("enum", &Raw::Varint(7), None), Some(json!("7")));
        // 未知 kind、类型不符 → None
        assert_eq!(scalar_json("nope", &Raw::Varint(1), None), None);
        assert_eq!(scalar_json("int32", &Raw::Fixed32(1), None), None);
    }

    #[test]
    fn is_zero_matrix() {
        assert!(is_zero("bool", &json!(false)));
        assert!(!is_zero("bool", &json!(true)));
        assert!(is_zero("int32", &json!(0)));
        assert!(is_zero("uint64", &json!(0)));
        assert!(is_zero("float", &json!(0.0)));
        assert!(is_zero("string", &json!("")));
        assert!(is_zero("bytes", &json!([])));
        assert!(!is_zero("int32", &json!(1)));
        assert!(!is_zero("string", &json!("a")));
        assert!(!is_zero("bytes", &json!([0])));
        // 类型不符 / 未知 kind 一律非零
        assert!(!is_zero("int32", &json!("0")));
        assert!(!is_zero("unknown", &json!(0)));
    }

    #[test]
    fn decode_ip_or_domain_forms() {
        let mut v4 = BTreeMap::new();
        v4.insert(1, vec![(0, Raw::Bytes(vec![192, 168, 1, 1]))]);
        assert_eq!(decode_ip_or_domain(&v4), Some(json!("192.168.1.1")));

        let mut v6 = BTreeMap::new();
        v6.insert(
            1,
            vec![(
                0,
                Raw::Bytes(vec![
                    0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
                ]),
            )],
        );
        assert_eq!(decode_ip_or_domain(&v6), Some(json!("[2001:db8::1]")));

        // field1 存在但长度非法（5 字节）→ None，不回退到 domain
        let mut bad = BTreeMap::new();
        bad.insert(1, vec![(0, Raw::Bytes(vec![1, 2, 3, 4, 5]))]);
        assert_eq!(decode_ip_or_domain(&bad), None);

        // 无 field1，field2 非空域名
        let mut domain = BTreeMap::new();
        domain.insert(2, vec![(0, Raw::Bytes(b"example.com".to_vec()))]);
        assert_eq!(decode_ip_or_domain(&domain), Some(json!("example.com")));

        // field2 为空 → None
        let mut empty = BTreeMap::new();
        empty.insert(2, vec![(0, Raw::Bytes(vec![]))]);
        assert_eq!(decode_ip_or_domain(&empty), None);

        // 两个字段都没有 → None
        assert_eq!(decode_ip_or_domain(&BTreeMap::new()), None);
    }

    #[test]
    fn decode_port_list_single_range_and_csv() {
        // 单个 from==to → 数字
        let mut sub = Vec::new();
        put_varint_field(&mut sub, 1, 80);
        put_varint_field(&mut sub, 2, 80);
        let mut single = BTreeMap::new();
        single.insert(1, vec![(0, Raw::Bytes(sub))]);
        assert_eq!(
            decode_port_list(&single),
            Some(Value::Number(serde_json::Number::from(80)))
        );

        // 多段区间 → 逗号分隔字符串
        let mut sub1 = Vec::new();
        put_varint_field(&mut sub1, 1, 80);
        put_varint_field(&mut sub1, 2, 100);
        let mut sub2 = Vec::new();
        put_varint_field(&mut sub2, 1, 443);
        put_varint_field(&mut sub2, 2, 443);
        let mut multi = BTreeMap::new();
        multi.insert(1, vec![(0, Raw::Bytes(sub1)), (1, Raw::Bytes(sub2))]);
        assert_eq!(decode_port_list(&multi), Some(json!("80-100,443")));

        // 空 ranges → 空字符串
        assert_eq!(
            decode_port_list(&BTreeMap::new()),
            Some(Value::String(String::new()))
        );
    }

    #[test]
    fn sort_json_keys_recursive() {
        let mut v: Value =
            serde_json::from_str(r#"{"z":1,"a":{"y":2,"b":3},"m":[{"d":1,"c":2}]}"#).unwrap();
        sort_json_keys(&mut v);
        let s = to_json_string(&v);
        let a = s.find("\"a\"").unwrap();
        let m = s.find("\"m\"").unwrap();
        let z = s.find("\"z\"").unwrap();
        assert!(a < m && m < z);
        let b = s.find("\"b\"").unwrap();
        let y = s.find("\"y\"").unwrap();
        assert!(b < y);
        let c = s.find("\"c\"").unwrap();
        let d = s.find("\"d\"").unwrap();
        assert!(c < d);
    }

    #[test]
    fn varint_zigzag_encode_roundtrip_and_layout() {
        for v in [0u64, 1, 127, 128, 300, 16383, 16384, u64::MAX] {
            let mut out = Vec::new();
            put_varint(&mut out, v);
            let mut pos = 0;
            assert_eq!(read_varint(&out, &mut pos), Some(v), "v={v}");
            assert_eq!(pos, out.len());
        }
        // zigzag 编码/解码往返（避开 i64 极值左移溢出）
        for v in [0i64, 1, -1, 2, -2, 100, -100] {
            assert_eq!(zigzag(zigzag_encode(v)), v);
        }
        // tag / 长度字段 / varint 字段的线格式布局
        let mut tag = Vec::new();
        put_tag(&mut tag, 1, 2);
        assert_eq!(tag, vec![0x0a]);
        let mut lenf = Vec::new();
        put_len_field(&mut lenf, 3, b"ab");
        assert_eq!(lenf, vec![0x1a, 0x02, b'a', b'b']);
        let mut vf = Vec::new();
        put_varint_field(&mut vf, 2, 15);
        assert_eq!(vf, vec![0x10, 0x0f]);
    }

    #[test]
    fn number_i64_format_of_merge_configs() {
        assert_eq!(number_i64(&json!(42)), Some(42));
        assert_eq!(number_i64(&json!(-7)), Some(-7));
        assert_eq!(number_i64(&json!(42.0)), Some(42));
        assert_eq!(number_i64(&json!(42.5)), None);
        assert_eq!(number_i64(&json!("x")), None);

        assert_eq!(format_of("a.pb"), "protobuf");
        assert_eq!(format_of("a.protobuf"), "protobuf");
        assert_eq!(format_of("a.yaml"), "yaml");
        assert_eq!(format_of("a.yml"), "yaml");
        assert_eq!(format_of("a.toml"), "toml");
        assert_eq!(format_of("a.json"), "json");
        assert_eq!(format_of("a.jsonc"), "json");
        assert_eq!(format_of("a.txt"), "");
        assert_eq!(format_of("noext"), "");

        // inbounds/outbounds 追加，其余键整体覆盖
        let mut base = json!({
            "inbounds": [{"tag": "a"}],
            "outbounds": [{"tag": "o1"}],
            "log": {"level": "info"}
        });
        let next = json!({
            "inbounds": [{"tag": "b"}],
            "outbounds": [{"tag": "o2"}],
            "log": {"level": "debug"},
            "new": 1
        });
        merge_configs(&mut base, &next);
        assert_eq!(base["inbounds"].as_array().unwrap().len(), 2);
        assert_eq!(base["outbounds"].as_array().unwrap().len(), 2);
        assert_eq!(base["log"]["level"], "debug");
        assert_eq!(base["new"], 1);

        // base 非对象时直接返回，不 panic
        let mut arr = json!([1]);
        merge_configs(&mut arr, &json!({"a": 1}));
        assert_eq!(arr, json!([1]));
    }
}

// ================================================================ pbjson 小工具（BK-5）

#[cfg(test)]
mod pbjson_helpers_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn enum_number_passes_numbers_through() {
        assert_eq!(enum_number("xray.unknown.Type", &json!(7)), Some(7));
        assert_eq!(enum_number("xray.unknown.Type", &json!(-1)), Some(-1));
        assert_eq!(enum_number("xray.unknown.Type", &json!(true)), None);
        assert_eq!(enum_number("xray.unknown.Type", &json!(null)), None);
        assert_eq!(
            enum_number("xray.unknown.Type", &json!("native")),
            None,
            "未注册的枚举名查不到映射"
        );
    }

    #[test]
    fn go_json_error_maps_eof() {
        let e = serde_json::from_str::<serde_json::Value>("").unwrap_err();
        assert_eq!(go_json_error(&e), "unexpected end of JSON input");

        let e = serde_json::from_str::<serde_json::Value>("x").unwrap_err();
        let text = go_json_error(&e);
        assert_ne!(text, "unexpected end of JSON input");
        assert!(text.contains("expected"), "{text}");
    }

    #[test]
    fn flag_value_prefers_inline_then_next_arg() {
        let argv: Vec<String> = vec!["-o".into(), "out.pb".into()];
        let mut i = 0usize;
        assert_eq!(
            flag_value(&argv, &mut i, Some("inline".into()), "-o").unwrap(),
            "inline"
        );
        assert_eq!(i, 0, "走 inline 时不推进下标");

        let mut i = 0usize;
        assert_eq!(flag_value(&argv, &mut i, None, "-o").unwrap(), "out.pb");
        assert_eq!(i, 1, "缺 inline 时取下一个参数并推进下标");

        let mut i = 1usize;
        assert_eq!(
            flag_value(&argv, &mut i, None, "-o").unwrap_err(),
            "flag needs an argument: -o",
            "越界时报缺参"
        );
    }
}

#[cfg(test)]
mod pbjson_codec_tests {
    use super::*;
    use serde_json::json;

    fn typed_message(type_name: &str, inner: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        put_len_field(&mut out, 1, type_name.as_bytes());
        if !inner.is_empty() {
            put_len_field(&mut out, 2, inner);
        }
        out
    }

    #[test]
    fn ip_or_domain_body_variants() {
        // IPv4 走 field 1，原始 4 字节。
        assert_eq!(
            ip_or_domain_body(&json!("1.2.3.4")).unwrap(),
            vec![0x0A, 4, 1, 2, 3, 4]
        );
        // IPv6 同样 field 1，16 字节。
        let v6 = ip_or_domain_body(&json!("::1")).unwrap();
        assert_eq!(v6.len(), 2 + 16);
        assert_eq!(v6[0], 0x0A);
        assert_eq!(v6[1], 16);
        assert_eq!(&v6[2..], &{
            let mut a = [0u8; 16];
            a[15] = 1;
            a
        });
        // 非 IP 走 field 2 的域名字节串。
        let mut want = vec![0x12, 11];
        want.extend_from_slice(b"example.com");
        assert_eq!(ip_or_domain_body(&json!("example.com")).unwrap(), want);
        // 非字符串直接报错。
        assert_eq!(
            ip_or_domain_body(&json!(1)).unwrap_err(),
            "IPOrDomain expects string"
        );
    }

    #[test]
    fn port_list_body_variants() {
        // 单个端口：range 内 from/to 都非 0，两个字段都写。
        assert_eq!(
            port_list_body(&json!(80)).unwrap(),
            vec![0x0A, 4, 0x08, 80, 0x10, 80]
        );
        // 逗号串：两个 range。
        let two = port_list_body(&json!("10-20,30")).unwrap();
        assert_eq!(two[0], 0x0A);
        assert_eq!(two[1], 4); // 10、20 各一字节 varint + tag
                               // 数组形态等价于逗号串。
        assert!(!port_list_body(&json!([80, "100-200"])).unwrap().is_empty());
        // 0 的一端不写：`0-5` 只剩 to（field 2）。
        assert_eq!(
            port_list_body(&json!("0-5")).unwrap(),
            vec![0x0A, 2, 0x10, 5]
        );
        // 不认识的类型：空 body。
        assert!(port_list_body(&json!(true)).unwrap().is_empty());
    }

    #[test]
    fn ip_or_domain_roundtrip() {
        // IPv6 在 dump 侧带方括号（官方 `net.IP.String()` 之后又包了一层）。
        for (text, back) in [
            ("1.2.3.4", "1.2.3.4"),
            ("::1", "[::1]"),
            ("example.com", "example.com"),
        ] {
            let body = ip_or_domain_body(&json!(text)).unwrap();
            assert_eq!(
                decode_message("xray.common.net.IPOrDomain", &body, false).unwrap(),
                json!(back)
            );
        }
    }

    #[test]
    fn port_list_roundtrip() {
        let one = port_list_body(&json!(80)).unwrap();
        assert_eq!(
            decode_message("xray.common.net.PortList", &one, false).unwrap(),
            json!(80)
        );
        let rng = port_list_body(&json!("10-20")).unwrap();
        assert_eq!(
            decode_message("xray.common.net.PortList", &rng, false).unwrap(),
            json!("10-20")
        );
        let multi = port_list_body(&json!("10-20,30")).unwrap();
        assert_eq!(
            decode_message("xray.common.net.PortList", &multi, false).unwrap(),
            json!("10-20,30")
        );
    }

    #[test]
    fn dump_api_typed_message_is_sorted_and_untyped_at_top() {
        let inner = ip_or_domain_body(&json!("1.2.3.4")).unwrap();
        let buf = typed_message("xray.common.net.IPOrDomain", &inner);
        // TypedMessage 在 dump 侧被「拆封」：直接给内层值，不套 (type, value) 外壳。
        let v = dump_message_for_api("xray.common.serial.TypedMessage", &buf).unwrap();
        assert_eq!(v, json!("1.2.3.4"));
        // 未知类型与坏字节都返回 None。
        assert!(dump_message_for_api("xray.nope.Nope", &buf).is_none());
        assert!(dump_message_for_api("xray.common.serial.TypedMessage", &[0xFF, 0xFF]).is_none());
    }

    #[test]
    fn dump_typed_message_injects_inner_type_name() {
        // TypedMessage 拆封后只有内层值；内层是标量时 `_TypedMessage_` 注入不下。
        let buf = typed_message(
            "xray.common.net.PortList",
            &port_list_body(&json!(80)).unwrap(),
        );
        let v = dump_typed_message("xray.common.serial.TypedMessage", &buf, true).unwrap();
        assert_eq!(v, json!(80));
        assert!(v.get("_TypedMessage_").is_none());
    }

    #[test]
    fn go_std_base64_decode_matches_go_errors() {
        assert_eq!(go_std_base64_decode("YWJj"), Ok(b"abc".to_vec()));
        // 尾部不满四元组时报该四元组起点。
        assert_eq!(go_std_base64_decode("AAA"), Err(0));
        // padding 位置错、padding 后杂质、非标准字母表，都报首个 '=' 或非法字符的偏移。
        assert_eq!(go_std_base64_decode("A==="), Err(1));
        assert_eq!(go_std_base64_decode("AA=A"), Err(2));
        assert_eq!(go_std_base64_decode("AAAA="), Err(4));
        assert_eq!(go_std_base64_decode("_w=="), Err(0));
        assert_eq!(go_std_base64_decode("YWJjZA"), Err(4));
        // 换行/回车按 Go 的规则跳过，不参与判定。
        assert_eq!(go_std_base64_decode("YWJj\n"), Ok(b"abc".to_vec()));
    }

    #[test]
    fn unmarshal_typed_message_matches_go_field_errors() {
        assert_eq!(
            unmarshal_typed_message("[]").unwrap_err(),
            "failed to unmarshal config: json: cannot unmarshal array into Go value of type serial.TypedMessage"
        );
        assert_eq!(
            unmarshal_typed_message(r#"{"type":123,"value":""}"#).unwrap_err(),
            "failed to unmarshal config: json: cannot unmarshal number into Go struct field TypedMessage.type of type string"
        );
        assert_eq!(
            unmarshal_typed_message(r#"{"type":"a.b.C","value":123}"#).unwrap_err(),
            "failed to unmarshal config: json: cannot unmarshal number into Go struct field TypedMessage.value of type []uint8"
        );
        assert_eq!(
            unmarshal_typed_message(r#"{"type":"a.b.C","value":[300]}"#).unwrap_err(),
            "failed to unmarshal config: json: cannot unmarshal number 300 into TypedMessage.value.0 of type uint8"
        );
        assert_eq!(
            unmarshal_typed_message(r#"{"type":"a.b.C","value":"!!!"}"#).unwrap_err(),
            "failed to unmarshal config: json: cannot unmarshal string into Go struct field TypedMessage.value of type []uint8: illegal base64 data at input byte 0"
        );
        // null 顶层与缺省字段都视为空，交给上层走 `marshal TypedMessage to json failed`。
        assert_eq!(
            unmarshal_typed_message("null").unwrap(),
            (String::new(), Vec::new())
        );
        assert_eq!(
            unmarshal_typed_message(r#"{"type":null,"value":null}"#).unwrap(),
            (String::new(), Vec::new())
        );
        assert_eq!(
            unmarshal_typed_message(r#"{"type":"a.b.C","value":[1,2]}"#).unwrap(),
            ("a.b.C".to_string(), vec![1, 2])
        );
    }

    #[test]
    fn convert_json_unmarshal_error_matches_go_wording() {
        // 空输入：`json.Unmarshal` 报 `unexpected end of JSON input`（不是 `unexpected EOF`）。
        let mut de = serde_json::Deserializer::from_str("");
        let err = <serde_json::Value as serde::Deserialize>::deserialize(&mut de).unwrap_err();
        assert_eq!(
            convert_json_unmarshal_error("", &err),
            "failed to unmarshal config: unexpected end of JSON input"
        );
        // 非法字面量：Go 措辞且**不带** `at line … char … > ` 位置前缀。
        let text = "notpb";
        let err = serde_json::from_str::<serde_json::Value>(text).unwrap_err();
        assert_eq!(
            convert_json_unmarshal_error(text, &err),
            "failed to unmarshal config: invalid character 'o' in literal null (expecting 'u')"
        );
    }
}
