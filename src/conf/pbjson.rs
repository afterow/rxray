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
            if n == 0 {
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
        match flag.trim_start_matches('-') {
            "t" | "type" if flag.starts_with('-') => {
                inject = match inline {
                    Some(v) => matches!(v.as_str(), "true" | "1" | ""),
                    None => true,
                }
            }
            _ if flag.starts_with('-') && flag.len() > 1 => {
                return Err(format!("flag provided but not defined: {flag}"))
            }
            _ => positional.push(a.to_string()),
        }
        i += 1;
    }
    if positional.is_empty() {
        return Err("empty input list".to_string());
    }
    let raw = read_input(&positional[0])?;
    let parsed: Value = serde_json::from_slice(&raw)
        .map_err(|e| format!("failed to unmarshal config: {}", go_json_error(&e)))?;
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
        "pb" => run_convert_pb(&args[1..]),
        other => Err(format!("convert: unknown command {other}")),
    }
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
    argv.get(*i)
        .cloned()
        .ok_or_else(|| format!("flag needs an argument: {flag}"))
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
                return Err(format!("flag provided but not defined: {flag}"))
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
            return Err("Only one protobuf config file is allowed".to_string());
        }
        read_input(&positional[0])?
    } else {
        let mut merged: Option<Value> = None;
        for (idx, path) in positional.iter().enumerate() {
            let f = if path == "stdin:" {
                "json"
            } else {
                format_of(path)
            };
            if f.is_empty() {
                return Err(format!("Failed to get format of {path}"));
            }
            if f == "protobuf" {
                return Err("Only one protobuf config file is allowed".to_string());
            }
            let parsed = crate::configfmt::load_config_value(path)?;
            match &mut merged {
                None => merged = Some(parsed),
                Some(base) => {
                    let _ = idx;
                    crate::configfmt::override_config(base, &parsed, path);
                }
            }
        }
        let cfg = merged.unwrap_or(Value::Object(Map::new()));
        super::confpb::build_config(&cfg)?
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
    std::fs::write(&outpbfile, &bytes).map_err(|e| format!("failed to create proto file: {e}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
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
}
