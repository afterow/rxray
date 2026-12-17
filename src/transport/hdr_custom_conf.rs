//! 官方 `infra/conf.HeaderCustomTCP.Build()` 的移植：把 `finalmask.tcp.header-custom`
//! 的 JSON（`clients`/`servers`/`errors` 三条序列）编译成运行期可执行的 `HdrCustomCfg`。
//!
//! 校验顺序与官方一致：先对三条序列逐项做 `validateCustomItemSpec`（变量名 + 种类唯一），
//! 再逐项解析 `randRange` / `packet` / `transform`。

use serde_json::Value;

use crate::hdr_custom::{Expr, ExprArg, HdrCustomCfg, Item, Sequence};

const VAR_NAME_OK: fn(&str) -> bool = is_valid_var_name;

fn is_valid_var_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// `encoding/json` 报错里的值类型词。
pub(crate) fn json_kind_word(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// 数字错误文案带原字面量；serde 只留数值，按 JSON 习惯回写（整数不带小数点）。
fn json_number_text(v: &Value) -> String {
    match v {
        Value::Number(n) => n.to_string(),
        other => other.to_string(),
    }
}

/// 官方 `PraseByteSlice`：`type` 决定 `packet`/`bytes` 的 JSON 形态。
fn parse_byte_slice(data: Option<&Value>, typ: &str) -> Result<Vec<u8>, String> {
    match typ.to_lowercase().as_str() {
        "" | "array" => match data {
            None | Some(Value::Null) => Ok(Vec::new()),
            // `encoding/json` 解 `[]byte` 走逐元素 `uint8` 解码：`null` 元素按零值填 0，
            // 其余类型报 `.下标 of type uint8`（数字带原字面量），路径里只有下标没有字段名。
            Some(Value::Array(items)) => {
                let mut out = Vec::with_capacity(items.len());
                for (i, v) in items.iter().enumerate() {
                    match v {
                        Value::Null => out.push(0),
                        Value::Number(_) => match v.as_u64().filter(|n| *n <= 255) {
                            Some(n) => out.push(n as u8),
                            None => {
                                return Err(format!(
                                    "json: cannot unmarshal number {} into .{i} of type uint8",
                                    json_number_text(v)
                                ));
                            }
                        },
                        other => {
                            return Err(format!(
                                "json: cannot unmarshal {} into .{i} of type uint8",
                                json_kind_word(other)
                            ));
                        }
                    }
                }
                Ok(out)
            }
            // `encoding/json` 解 `[]byte` 时字符串按标准 base64 解，解码失败才报类型错。
            Some(Value::String(text)) => {
                use base64::Engine;
                match base64::engine::general_purpose::STANDARD.decode(text) {
                    Ok(bytes) => Ok(bytes),
                    Err(e) => Err(format!(
                        "json: cannot unmarshal string into Go value of type []uint8: {}",
                        crate::conf::confpb::go_base64_error(&e)
                    )),
                }
            }
            Some(other) => Err(format!(
                "json: cannot unmarshal {} into Go value of type []uint8",
                json_kind_word(other)
            )),
        },
        "str" => match data {
            // 官方 `PraseByteSlice` 直接把 `json.RawMessage` 交给 `json.Unmarshal`：
            // 字段缺失时 RawMessage 为空，解出 `unexpected end of JSON input`；
            // 显式 `null` 是合法 JSON，解成零值字符串。
            None => Err("unexpected end of JSON input".to_string()),
            Some(Value::Null) => Ok(Vec::new()),
            Some(Value::String(s)) => Ok(s.as_bytes().to_vec()),
            Some(other) => Err(format!(
                "json: cannot unmarshal {} into Go value of type string",
                json_kind_word(other)
            )),
        },
        "hex" => match data {
            // 官方 `PraseByteSlice` 直接把 `json.RawMessage` 交给 `json.Unmarshal`：
            // 字段缺失时 RawMessage 为空，解出 `unexpected end of JSON input`；
            // 显式 `null` 是合法 JSON，解成零值字符串。
            None => Err("unexpected end of JSON input".to_string()),
            Some(Value::Null) => Ok(Vec::new()),
            Some(Value::String(s)) => decode_hex(s),
            Some(other) => Err(format!(
                "json: cannot unmarshal {} into Go value of type string",
                json_kind_word(other)
            )),
        },
        "base64" => match data {
            // 官方 `PraseByteSlice` 直接把 `json.RawMessage` 交给 `json.Unmarshal`：
            // 字段缺失时 RawMessage 为空，解出 `unexpected end of JSON input`；
            // 显式 `null` 是合法 JSON，解成零值字符串。
            None => Err("unexpected end of JSON input".to_string()),
            Some(Value::Null) => Ok(Vec::new()),
            Some(Value::String(s)) => decode_base64(s),
            Some(other) => Err(format!(
                "json: cannot unmarshal {} into Go value of type string",
                json_kind_word(other)
            )),
        },
        _ => Err("unknown type".to_string()),
    }
}

fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
    if !s.len().is_multiple_of(2) {
        return Err("encoding/hex: odd length hex string".to_string());
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_digit(bytes[i], i)?;
        let lo = hex_digit(bytes[i + 1], i + 1)?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

fn hex_digit(b: u8, _pos: usize) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!(
            "encoding/hex: invalid byte: U+{:04X} '{}'",
            b as u32,
            char::from(b)
        )),
    }
}

/// 官方用 `base64.StdEncoding`：按 4 字符一个 quantum 解码。整组内非法字符报该字符位置，
/// 尾部不足一组（长度 %4 == 1/2/3）一律报该组起点；组内 `=` 位置非法则报第一个 `=`。
fn decode_base64(s: &str) -> Result<Vec<u8>, String> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b.len() - i < 4 {
            return Err(format!("illegal base64 data at input byte {i}"));
        }
        let mut v = [0u8; 4];
        let mut pad: Option<usize> = None;
        for j in 0..4 {
            let c = b[i + j];
            if c == b'=' {
                pad.get_or_insert(j);
                continue;
            }
            if let Some(p) = pad {
                // 组内出现 `=` 之后又出现数据字符：`AA=A` 报第一个 `=` 的位置。
                return Err(format!("illegal base64 data at input byte {}", i + p));
            }
            match base64_value(c) {
                Some(x) => v[j] = x,
                None => return Err(format!("illegal base64 data at input byte {}", i + j)),
            }
        }
        match pad {
            None => {
                out.push((v[0] << 2) | (v[1] >> 4));
                out.push((v[1] << 4) | (v[2] >> 2));
                out.push((v[2] << 6) | v[3]);
            }
            Some(3) => {
                out.push((v[0] << 2) | (v[1] >> 4));
                out.push((v[1] << 4) | (v[2] >> 2));
            }
            Some(2) => out.push((v[0] << 2) | (v[1] >> 4)),
            Some(p) => return Err(format!("illegal base64 data at input byte {}", i + p)),
        }
        i += 4;
    }
    Ok(out)
}

fn base64_value(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// 官方 `validateCustomItemSpec`（含两条 `invalid variable name` 与两条
/// `exactly one item kind must be set`）。
fn validate_item(item: &RawItem) -> Result<(), String> {
    for name in [&item.capture, &item.reuse] {
        if !name.is_empty() && !VAR_NAME_OK(name) {
            return Err("invalid variable name".to_string());
        }
    }
    let mut kinds = 0;
    if item.packet.is_some() {
        kinds += 1;
    }
    if item.rand > 0 {
        kinds += 1;
    }
    if !item.reuse.is_empty() {
        kinds += 1;
    }
    if item.transform.is_some() {
        kinds += 1;
    }
    if kinds > 1 {
        return Err("exactly one item kind must be set".to_string());
    }
    if kinds == 0 && !item.capture.is_empty() {
        return Err("exactly one item kind must be set".to_string());
    }
    Ok(())
}

struct RawItem {
    delay: (i64, i64),
    rand: i32,
    rand_range: Option<(i64, i64)>,
    capture: String,
    typ: String,
    reuse: String,
    transform: Option<Value>,
    packet: Option<Value>,
}

/// `encoding/json` 对值类型的称呼（错误文案里用它）。
fn json_kind(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// 解析单个序列项。`path` 是官方报错里那段结构路径（如
/// `HeaderCustomTCP.errors.0.0`），`ty` 是对应 Go 类型（`conf.TCPItem` /
/// `conf.UDPItem`）。`null` 项官方解成零值项、继续构建，这里同样放行。
fn raw_item(v: &Value, path: &str, ty: &str) -> Result<RawItem, String> {
    let obj = match v {
        Value::Null => {
            return Ok(RawItem {
                delay: (0, 0),
                rand: 0,
                rand_range: None,
                capture: String::new(),
                typ: String::new(),
                reuse: String::new(),
                transform: None,
                packet: None,
            })
        }
        Value::Object(o) => o,
        other => {
            return Err(format!(
                "json: cannot unmarshal {} into {path} of type {ty}",
                json_kind(other)
            ))
        }
    };
    // 官方用 `encoding/json` 直解 `TCPItem`/`UDPItem`：字符串字段给非字符串立刻报
    // `cannot unmarshal <kind> into Go struct field <结构路径>.<字段> of type string`。
    for key in ["capture", "type", "reuse"] {
        if let Some(v) = obj.get(key) {
            if !v.is_null() && !v.is_string() {
                return Err(format!(
                    "json: cannot unmarshal {} into Go struct field {path}.{key} of type string",
                    json_kind_word(v)
                ));
            }
        }
    }
    let delay = match obj.get("delay") {
        Some(v) => crate::finalmask_udp::int32_range(v)?,
        None => (0, 0),
    };
    // `rand int32`：只接受整数且在 i32 范围内。
    let rand = match obj.get("rand") {
        Some(Value::Null) | None => 0,
        Some(Value::Number(n)) => match n.as_i64() {
            Some(x) if (i32::MIN as i64..=i32::MAX as i64).contains(&x) => x as i32,
            _ => {
                return Err(format!(
                "json: cannot unmarshal number {} into Go struct field {path}.rand of type int32",
                n
            ))
            }
        },
        Some(other) => {
            return Err(format!(
                "json: cannot unmarshal {} into Go struct field {path}.rand of type int32",
                json_kind_word(other)
            ))
        }
    };
    let rand_range = match obj.get("randRange") {
        Some(Value::Null) | None => None,
        Some(v) => Some(crate::finalmask_udp::int32_range(v)?),
    };
    Ok(RawItem {
        delay,
        rand,
        rand_range,
        capture: obj
            .get("capture")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string(),
        typ: obj
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string(),
        reuse: obj
            .get("reuse")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string(),
        transform: match obj.get("transform") {
            Some(v) if !v.is_null() && !v.is_object() => {
                return Err(format!(
                    "json: cannot unmarshal {} into Go struct field {path}.transform of type conf.CustomTransform",
                    json_kind_word(v)
                ))
            }
            Some(v) => {
                // `CustomTransform` / `CustomTransformArg` 的字段类型是解码期兜的，
                // 建 mask 期才走到这里，所以先按官方路径把类型错误复刻一遍。
                check_transform_types(v, &format!("{path}.transform"))?;
                Some(v.clone())
            }
            None => None,
        },
        packet: obj.get("packet").cloned(),
    })
}

/// 官方 `CustomTransform` 的 JSON 解码：`op` 是 `string`，`args` 是
/// `[]CustomTransformArg`，arg 里的 `type`/`reuse`/`metadata` 是 `string`、`u64` 是
/// `uint64`、`transform` 递归。`path` 已经带 `.transform` 后缀。
fn check_transform_types(v: &Value, path: &str) -> Result<(), String> {
    let Some(obj) = v.as_object() else {
        return Ok(());
    };
    if let Some(op) = obj.get("op") {
        if !op.is_null() && !op.is_string() {
            return Err(format!(
                "json: cannot unmarshal {} into Go struct field {path}.op of type string",
                json_kind_word(op)
            ));
        }
    }
    let args = match obj.get("args") {
        None | Some(Value::Null) => return Ok(()),
        Some(v) => v,
    };
    let Some(list) = args.as_array() else {
        return Err(format!(
            "json: cannot unmarshal {} into Go struct field {path}.args of type []conf.CustomTransformArg",
            json_kind_word(args)
        ));
    };
    for (i, arg) in list.iter().enumerate() {
        let apath = format!("{path}.args.{i}");
        let aobj = match arg {
            // Go 的 `json.Unmarshal` 把 `null` 解到结构体是 no-op（零值），
            // 于是元素照常进 Build，由 `transform arg must set exactly one value` 拦住。
            Value::Null => continue,
            // 其余类型错误由 Go 的 `UnmarshalTypeError` 报；数组元素的文案不带
            // `Go struct field` 前缀（go1.27 的形态），路径直接挂在结构体名后。
            Value::Object(o) => o,
            other => {
                return Err(format!(
                    "json: cannot unmarshal {} into {apath} of type conf.CustomTransformArg",
                    json_kind_word(other)
                ))
            }
        };
        for key in ["type", "reuse", "metadata"] {
            if let Some(v) = aobj.get(key) {
                if !v.is_null() && !v.is_string() {
                    return Err(format!(
                        "json: cannot unmarshal {} into Go struct field {apath}.{key} of type string",
                        json_kind_word(v)
                    ));
                }
            }
        }
        // `*uint64`：数字要能落成无符号整数（负数、小数都算类型错误，文案带原字面量）。
        if let Some(u) = aobj.get("u64") {
            let bad = match u {
                Value::Null => false,
                Value::Number(_) => u.as_u64().is_none(),
                _ => true,
            };
            if bad {
                let what = match u {
                    Value::Number(_) => format!("number {}", json_number_text(u)),
                    other => json_kind_word(other).to_string(),
                };
                return Err(format!(
                    "json: cannot unmarshal {what} into Go struct field {apath}.u64 of type uint64"
                ));
            }
        }
        if let Some(t) = aobj.get("transform") {
            if t.is_object() {
                check_transform_types(t, &format!("{apath}.transform"))?;
            } else if !t.is_null() {
                return Err(format!(
                    "json: cannot unmarshal {} into Go struct field {apath}.transform of type conf.CustomTransform",
                    json_kind_word(t)
                ));
            }
        }
    }
    Ok(())
}

/// 官方 `buildCustomTransform`。
fn build_transform(v: &Value) -> Result<Expr, String> {
    let obj = v.as_object().ok_or_else(|| {
        "json: cannot unmarshal non-object into Go value of type CustomTransform".to_string()
    })?;
    let op = obj
        .get("op")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    if op.is_empty() {
        return Err("transform op is required".to_string());
    }
    let args = match obj.get("args") {
        Some(Value::Array(a)) if !a.is_empty() => a,
        _ => return Err("transform args are required".to_string()),
    };
    let mut parsed = Vec::with_capacity(args.len());
    for arg in args {
        parsed.push(build_transform_arg(arg)?);
    }
    Ok(Expr { op, args: parsed })
}

/// 官方 `buildCustomTransformArg`（`transform arg must set exactly one value`）。
fn build_transform_arg(v: &Value) -> Result<ExprArg, String> {
    // `null` 元素在 Go 侧解成零值 `CustomTransformArg`，随后由「恰好一个值」的
    // 校验报错；只有非 null 的非对象才是真正的类型错误。
    if v.is_null() {
        return Err("transform arg must set exactly one value".to_string());
    }
    let obj = v.as_object().ok_or_else(|| {
        "json: cannot unmarshal non-object into Go value of type CustomTransformArg".to_string()
    })?;
    let typ = obj
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    let bytes = obj.get("bytes").filter(|v| !v.is_null());
    let u64v = obj.get("u64").filter(|v| !v.is_null());
    let reuse = obj
        .get("reuse")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    let metadata = obj
        .get("metadata")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    let transform = obj.get("transform").filter(|v| !v.is_null());

    let mut kinds = 0;
    if bytes.is_some() {
        kinds += 1;
    }
    if u64v.is_some() {
        kinds += 1;
    }
    if !reuse.is_empty() {
        kinds += 1;
    }
    if !metadata.is_empty() {
        kinds += 1;
    }
    if transform.is_some() {
        kinds += 1;
    }
    if kinds != 1 {
        return Err("transform arg must set exactly one value".to_string());
    }

    if bytes.is_some() {
        return Ok(ExprArg::Bytes(parse_byte_slice(bytes, &typ)?));
    }
    if let Some(v) = u64v {
        let n = v.as_u64().ok_or_else(|| {
            "json: cannot unmarshal number into Go value of type uint64".to_string()
        })?;
        return Ok(ExprArg::U64(n));
    }
    if !reuse.is_empty() {
        if !VAR_NAME_OK(&reuse) {
            return Err("invalid variable name".to_string());
        }
        return Ok(ExprArg::Var(reuse));
    }
    if !metadata.is_empty() {
        return Ok(ExprArg::Metadata(metadata));
    }
    Ok(ExprArg::Expr(Box::new(build_transform(
        transform.expect("checked above"),
    )?)))
}

/// 单条项的运行期构造（TCP/UDP 共用）：`randRange` 缺省 `0-255` 并在 build 期判越界。
fn build_item(item: RawItem) -> Result<Item, String> {
    let (rand_min, rand_max) = item.rand_range.unwrap_or((0i64, 255i64));
    if rand_min < 0 || rand_max > 255 {
        return Err("invalid randRange".to_string());
    }
    let packet = parse_byte_slice(item.packet.as_ref(), &item.typ)?;
    let expr = match item.transform.as_ref() {
        Some(t) => Some(build_transform(t)?),
        None => None,
    };
    Ok(Item {
        delay_min: item.delay.0,
        delay_max: item.delay.1,
        rand: item.rand,
        rand_min: rand_min as i32,
        rand_max: rand_max as i32,
        packet,
        save: item.capture,
        var: item.reuse,
        expr,
    })
}

/// 官方 `HeaderCustomTCP.Build()`。
pub fn from_settings(settings: Option<&Value>) -> Result<HdrCustomCfg, String> {
    let empty = serde_json::Map::new();
    let obj = match settings {
        None => &empty,
        Some(v) => v
            .as_object()
            .ok_or_else(|| "header-custom settings must be an object".to_string())?,
    };

    // 三条链（clients / servers / errors），每条链是若干序列。
    let mut chains: Vec<Vec<Vec<RawItem>>> = Vec::new();
    for key in ["clients", "servers", "errors"] {
        chains.push(match obj.get(key) {
            Some(Value::Null) | None => Vec::new(),
            Some(Value::Array(seqs)) => {
                let mut out = Vec::with_capacity(seqs.len());
                for (i, seq) in seqs.iter().enumerate() {
                    let Value::Array(items) = seq else {
                        if seq.is_null() {
                            out.push(Vec::new());
                            continue;
                        }
                        return Err(format!(
                            "json: cannot unmarshal {} into HeaderCustomTCP.{key}.{i} of type []conf.TCPItem",
                            json_kind(seq)
                        ));
                    };
                    let mut parsed = Vec::with_capacity(items.len());
                    for (j, item) in items.iter().enumerate() {
                        parsed.push(raw_item(
                            item,
                            &format!("HeaderCustomTCP.{key}.{i}.{j}"),
                            "conf.TCPItem",
                        )?);
                    }
                    out.push(parsed);
                }
                out
            }
            Some(other) => {
                return Err(format!(
                    "json: cannot unmarshal {} into Go struct field HeaderCustomTCP.{key} of type [][]conf.TCPItem",
                    json_kind(other)
                ))
            }
        });
    }
    let errors_chain = chains.pop().unwrap_or_default();
    let servers_chain = chains.pop().unwrap_or_default();
    let clients_chain = chains.pop().unwrap_or_default();

    // 官方先把三条序列全部 validate 完，再逐条 build。
    for chain in [&clients_chain, &servers_chain, &errors_chain] {
        for item in chain.iter().flat_map(|seq| seq.iter()) {
            validate_item(item)?;
        }
    }

    let build_chain = |chain: Vec<Vec<RawItem>>| -> Result<Vec<Sequence>, String> {
        let mut out = Vec::with_capacity(chain.len());
        for seq in chain {
            let mut items = Vec::with_capacity(seq.len());
            for item in seq {
                items.push(build_item(item)?);
            }
            out.push(Sequence { items });
        }
        Ok(out)
    };

    Ok(HdrCustomCfg {
        clients: build_chain(clients_chain)?,
        servers: build_chain(servers_chain)?,
        errors: build_chain(errors_chain)?,
    })
}

/// 官方 `HeaderCustomUDP.Mode`：`""`/`prefix` 走「每包加头」，`standalone` 走「先握手后裸传」。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UdpMode {
    Prefix,
    Standalone,
}

/// 官方 `HeaderCustomUDP.Build()` 后的形态（`UDPConfig` 与 `UDPStandaloneConfig` 同结构）。
#[derive(Clone, Debug)]
pub struct HdrCustomUdpCfg {
    pub mode: UdpMode,
    pub client: Vec<Item>,
    pub server: Vec<Item>,
}

fn parse_sequence_chain(
    obj: &serde_json::Map<String, Value>,
    key: &str,
) -> Result<Vec<RawItem>, String> {
    match obj.get(key) {
        Some(Value::Null) | None => Ok(Vec::new()),
        Some(Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for (i, item) in items.iter().enumerate() {
                out.push(raw_item(
                    item,
                    &format!("HeaderCustomUDP.{key}.{i}"),
                    "conf.UDPItem",
                )?);
            }
            Ok(out)
        }
        Some(other) => Err(format!(
            "json: cannot unmarshal {} into Go struct field HeaderCustomUDP.{key} of type []conf.UDPItem",
            json_kind(other)
        )),
    }
}

/// 官方 `HeaderCustomUDP.Build()`。
pub fn from_udp_settings(settings: Option<&Value>) -> Result<HdrCustomUdpCfg, String> {
    let empty = serde_json::Map::new();
    let obj = match settings {
        None => &empty,
        Some(v) => v
            .as_object()
            .ok_or_else(|| "header-custom settings must be an object".to_string())?,
    };

    let mode = match obj.get("mode").and_then(|v| v.as_str()).unwrap_or_default() {
        "" | "prefix" => UdpMode::Prefix,
        "standalone" => UdpMode::Standalone,
        _ => return Err("unknown udp mode".to_string()),
    };
    let client = parse_sequence_chain(obj, "client")?;
    let server = parse_sequence_chain(obj, "server")?;

    // 官方顺序：先 validate 两条序列，再逐项 build。
    for item in client.iter().chain(server.iter()) {
        validate_item(item)?;
    }

    let build = |items: Vec<RawItem>| -> Result<Vec<Item>, String> {
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            out.push(build_item(item)?);
        }
        Ok(out)
    };

    Ok(HdrCustomUdpCfg {
        mode,
        client: build(client)?,
        server: build(server)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn builds_tcp_sequences() {
        let settings = json!({
            "clients": [[
                {"rand": 2, "randRange": "10-12", "capture": "txid"},
                {"delay": "5-10", "transform": {"op": "be16", "args": [{"metadata": "dst_port_u16"}]}}
            ]],
            "servers": [[{"reuse": "txid"}]],
            "errors": [[{"packet": "blocked", "type": "str"}]]
        });
        let cfg = from_settings(Some(&settings)).unwrap();
        assert_eq!(cfg.clients.len(), 1);
        assert_eq!(cfg.clients[0].items.len(), 2);
        assert_eq!(cfg.clients[0].items[0].rand_min, 10);
        assert_eq!(cfg.clients[0].items[0].rand_max, 12);
        assert_eq!(cfg.clients[0].items[1].delay_min, 5);
        assert_eq!(cfg.clients[0].items[1].delay_max, 10);
        assert_eq!(cfg.servers[0].items[0].var, "txid");
        assert_eq!(cfg.errors[0].items[0].packet, b"blocked");
    }

    #[test]
    fn transform_field_types_are_checked_like_decoding() {
        let bad_op = json!({"clients": [[{"transform": {"op": 1.5, "args": [{"u64": 1}]}}]]});
        assert_eq!(
            from_settings(Some(&bad_op)).unwrap_err(),
            "json: cannot unmarshal number into Go struct field \
HeaderCustomTCP.clients.0.0.transform.op of type string"
        );
        let bad_args = json!({"servers": [[{"transform": {"op": "add", "args": 3}}]]});
        assert_eq!(
            from_settings(Some(&bad_args)).unwrap_err(),
            "json: cannot unmarshal number into Go struct field \
HeaderCustomTCP.servers.0.0.transform.args of type []conf.CustomTransformArg"
        );
        let bad_u64 = json!({"errors": [[{"transform": {"op": "add", "args": [{"u64": -1}]}}]]});
        assert_eq!(
            from_settings(Some(&bad_u64)).unwrap_err(),
            "json: cannot unmarshal number -1 into Go struct field \
HeaderCustomTCP.errors.0.0.transform.args.0.u64 of type uint64"
        );
        let nested = json!({"clients": [[{"transform": {"op": "add",
            "args": [{"transform": {"op": 1.5, "args": [{"u64": 1}]}}]}}]]});
        assert_eq!(
            from_settings(Some(&nested)).unwrap_err(),
            "json: cannot unmarshal number into Go struct field \
HeaderCustomTCP.clients.0.0.transform.args.0.transform.op of type string"
        );
    }

    #[test]
    fn rejects_invalid_specs() {
        let mixed = json!({"clients": [[{"packet": [1, 2], "rand": 4}]]});
        assert_eq!(
            from_settings(Some(&mixed)).unwrap_err(),
            "exactly one item kind must be set"
        );
        let capture_only = json!({"clients": [[{"capture": "x"}]]});
        assert_eq!(
            from_settings(Some(&capture_only)).unwrap_err(),
            "exactly one item kind must be set"
        );
        let bad_name = json!({"clients": [[{"rand": 1, "capture": "1bad"}]]});
        assert_eq!(
            from_settings(Some(&bad_name)).unwrap_err(),
            "invalid variable name"
        );
        let bad_range = json!({"clients": [[{"rand": 1, "randRange": "0-300"}]]});
        assert_eq!(
            from_settings(Some(&bad_range)).unwrap_err(),
            "invalid randRange"
        );
        let bad_type = json!({"clients": [[{"packet": [1], "type": "bogus"}]]});
        assert_eq!(from_settings(Some(&bad_type)).unwrap_err(), "unknown type");
        let no_op = json!({"clients": [[{"transform": {"args": [{"u64": 1}]}}]]});
        assert_eq!(
            from_settings(Some(&no_op)).unwrap_err(),
            "transform op is required"
        );
        let no_args = json!({"clients": [[{"transform": {"op": "be16", "args": []}}]]});
        assert_eq!(
            from_settings(Some(&no_args)).unwrap_err(),
            "transform args are required"
        );
        let two_values = json!({"clients": [[{"transform": {"op": "be16",
            "args": [{"u64": 1, "reuse": "x"}]}}]]});
        assert_eq!(
            from_settings(Some(&two_values)).unwrap_err(),
            "transform arg must set exactly one value"
        );
    }

    #[test]
    fn builds_udp_sequences_and_mode() {
        let settings = json!({
            "mode": "standalone",
            "client": [{"rand": 3, "capture": "tag"}, {"reuse": "tag"}],
            "server": [{"packet": [0x48, 0x43]}, {"transform": {"op": "le16", "args": [{"u64": 1}]}}]
        });
        let cfg = from_udp_settings(Some(&settings)).unwrap();
        assert_eq!(cfg.mode, UdpMode::Standalone);
        assert_eq!(cfg.client.len(), 2);
        assert_eq!(cfg.server[0].packet, vec![0x48, 0x43]);

        // mode 缺省是 prefix；未知值报 `unknown udp mode`（不分大小写都不认）
        let cfg = from_udp_settings(Some(&json!({"client": [{"rand": 2}]}))).unwrap();
        assert_eq!(cfg.mode, UdpMode::Prefix);
        assert_eq!(
            from_udp_settings(Some(&json!({"mode": "standalone2"}))).unwrap_err(),
            "unknown udp mode"
        );
        // 序列项的校验与 TCP 共用同一套文案
        assert_eq!(
            from_udp_settings(Some(&json!({"client": [{"packet": [1], "rand": 2}]}))).unwrap_err(),
            "exactly one item kind must be set"
        );
        assert_eq!(
            from_udp_settings(Some(
                &json!({"server": [{"rand": 1, "randRange": "9-300"}]})
            ))
            .unwrap_err(),
            "invalid randRange"
        );
    }

    #[test]
    fn parses_hex_and_base64_packets() {
        let cfg = from_settings(Some(&json!({"clients": [[
            {"packet": "0a0b", "type": "hex"},
            {"packet": "AAEC", "type": "base64"}
        ]]})))
        .unwrap();
        assert_eq!(cfg.clients[0].items[0].packet, vec![0x0a, 0x0b]);
        assert_eq!(cfg.clients[0].items[1].packet, vec![0, 1, 2]);
    }

    #[test]
    fn var_name_rules() {
        for ok in ["a", "_x", "A1_b", "_", "abc123"] {
            assert!(is_valid_var_name(ok), "应合法: {ok}");
        }
        for bad in ["", "1a", "a-b", "a.b", "a b", "a$", "中文"] {
            assert!(!is_valid_var_name(bad), "应非法: {bad}");
        }
    }

    #[test]
    fn parse_byte_slice_array_and_str() {
        // 缺省 / null / 空数组 → 空。
        assert_eq!(parse_byte_slice(None, "").unwrap(), Vec::<u8>::new());
        assert_eq!(
            parse_byte_slice(Some(&serde_json::Value::Null), "array").unwrap(),
            Vec::<u8>::new()
        );
        assert_eq!(
            parse_byte_slice(Some(&json!([0, 255, 128])), "array").unwrap(),
            vec![0, 255, 128]
        );
        // 越界或非数字元素报错。
        // 官方 `encoding/json` 的 `[]byte` 逐元素解码：越界数字与字符串都报 `.下标 of type uint8`。
        assert_eq!(
            parse_byte_slice(Some(&json!([256])), "array").unwrap_err(),
            "json: cannot unmarshal number 256 into .0 of type uint8"
        );
        assert_eq!(
            parse_byte_slice(Some(&json!(["x"])), "array").unwrap_err(),
            "json: cannot unmarshal string into .0 of type uint8"
        );
        // array 形态却给字符串：官方按标准 base64 解，失败时在 `[]uint8` 文案后拼 base64 错误。
        assert_eq!(
            parse_byte_slice(Some(&json!("abc")), "").unwrap_err(),
            "json: cannot unmarshal string into Go value of type []uint8: illegal base64 data at input byte 0"
        );
        assert_eq!(
            parse_byte_slice(Some(&json!("!!!a")), "array").unwrap_err(),
            "json: cannot unmarshal string into Go value of type []uint8: illegal base64 data at input byte 0"
        );
        // 合法 base64 直接解成字节。
        assert_eq!(
            parse_byte_slice(Some(&json!("YWJj")), "").unwrap(),
            b"abc".to_vec()
        );
        assert_eq!(
            parse_byte_slice(Some(&json!("")), "").unwrap(),
            Vec::<u8>::new()
        );
        // str 形态：类型大小写不敏感，原样取字节；非字符串报错。
        assert_eq!(
            parse_byte_slice(Some(&json!("abc")), "str").unwrap(),
            b"abc".to_vec()
        );
        assert_eq!(
            parse_byte_slice(Some(&json!("ABC")), "STR").unwrap(),
            b"ABC".to_vec()
        );
        assert_eq!(
            parse_byte_slice(Some(&json!(1)), "str").unwrap_err(),
            "json: cannot unmarshal number into Go value of type string"
        );
    }

    #[test]
    fn parse_byte_slice_hex_base64_and_unknown() {
        // hex：大写、空串、null、奇数长度、非法字符。
        assert_eq!(
            parse_byte_slice(Some(&json!("ABCD")), "hex").unwrap(),
            vec![0xAB, 0xCD]
        );
        assert_eq!(
            parse_byte_slice(Some(&json!("")), "hex").unwrap(),
            Vec::<u8>::new()
        );
        assert_eq!(
            parse_byte_slice(Some(&serde_json::Value::Null), "hex").unwrap(),
            Vec::<u8>::new()
        );
        assert_eq!(
            parse_byte_slice(Some(&json!("abc")), "hex").unwrap_err(),
            "encoding/hex: odd length hex string"
        );
        assert!(parse_byte_slice(Some(&json!("0g")), "hex")
            .unwrap_err()
            .contains("invalid byte"));
        // base64：标准填充、空串、非法字符（错误带输入偏移）。
        assert_eq!(
            parse_byte_slice(Some(&json!("AQID")), "base64").unwrap(),
            vec![1, 2, 3]
        );
        assert_eq!(
            parse_byte_slice(Some(&json!("")), "base64").unwrap(),
            Vec::<u8>::new()
        );
        assert!(parse_byte_slice(Some(&json!("!!!!")), "base64")
            .unwrap_err()
            .starts_with("illegal base64 data at input byte"));
        // 未知 type。
        assert_eq!(
            parse_byte_slice(Some(&json!("x")), "xml").unwrap_err(),
            "unknown type"
        );
    }

    #[test]
    fn validate_item_accepts_empty_and_rejects_bad_reuse() {
        let empty = RawItem {
            delay: (0, 0),
            rand: 0,
            rand_range: None,
            capture: String::new(),
            typ: String::new(),
            reuse: String::new(),
            transform: None,
            packet: None,
        };
        // 无任何 kind 且无 capture 的空项合法。
        assert!(validate_item(&empty).is_ok());
        // reuse 变量名非法在 kind 计数前拦截。
        let bad_reuse = RawItem {
            reuse: "9bad".into(),
            ..empty
        };
        assert_eq!(
            validate_item(&bad_reuse).unwrap_err(),
            "invalid variable name"
        );
    }

    #[test]
    fn raw_item_defaults_and_non_object() {
        match raw_item(&json!("nope"), "HeaderCustomTCP.errors.0.0", "conf.TCPItem") {
            Err(e) => assert_eq!(
                e,
                "json: cannot unmarshal string into HeaderCustomTCP.errors.0.0 of type conf.TCPItem"
            ),
            Ok(_) => panic!("非对象 item 应报错"),
        }
        // `null` 项官方解成零值项、继续构建。
        let null_item =
            raw_item(&json!(null), "HeaderCustomTCP.errors.0.0", "conf.TCPItem").unwrap();
        assert!(null_item.packet.is_none() && null_item.capture.is_empty());
        let item = raw_item(&json!({}), "HeaderCustomTCP.errors.0.0", "conf.TCPItem").unwrap();
        assert_eq!(item.delay, (0, 0));
        assert_eq!(item.rand, 0);
        assert_eq!(item.rand_range, None);
        assert_eq!(item.capture, "");
        assert_eq!(item.typ, "");
        assert_eq!(item.reuse, "");
        assert!(item.transform.is_none());
        assert!(item.packet.is_none());

        let full = raw_item(
            &json!({
                "delay": "1-3", "rand": 5, "randRange": "2-4",
                "capture": "c", "type": "hex", "reuse": "r",
                "transform": {"op": "be16", "args": [{"u64": 1}]},
                "packet": [1, 2]
            }),
            "HeaderCustomTCP.clients.0.0",
            "conf.TCPItem",
        )
        .unwrap();
        assert_eq!(full.delay, (1, 3));
        assert_eq!(full.rand, 5);
        assert_eq!(full.rand_range, Some((2, 4)));
        assert_eq!(full.capture, "c");
        assert_eq!(full.typ, "hex");
        assert_eq!(full.reuse, "r");
        assert!(full.transform.is_some());
        assert_eq!(full.packet, Some(json!([1, 2])));
    }

    /// 数组元素非对象且非 null 时，官方（go1.27）的文案不带 `Go struct field`，
    /// 路径直接接在结构体名后面；`null` 元素则放行给 Build 期的「恰好一个值」校验。
    #[test]
    fn check_transform_types_element_shape() {
        let e = check_transform_types(
            &json!({"op": "add", "args": [[null]]}),
            "HeaderCustomTCP.clients.0.0.transform",
        )
        .unwrap_err();
        assert_eq!(
            e,
            "json: cannot unmarshal array into HeaderCustomTCP.clients.0.0.transform.args.0 of type conf.CustomTransformArg"
        );
        let e = check_transform_types(
            &json!({"op": "add", "args": [5]}),
            "HeaderCustomTCP.clients.0.0.transform",
        )
        .unwrap_err();
        assert!(
            e.contains("cannot unmarshal number into HeaderCustomTCP.clients.0.0.transform.args.0")
        );
        // null 元素不报类型错。
        assert!(check_transform_types(
            &json!({"op": "add", "args": [null, {"u64": 1}]}),
            "HeaderCustomTCP.clients.0.0.transform",
        )
        .is_ok());
    }

    #[test]
    fn build_transform_and_arg_branches() {
        // transform 非对象 / args 非数组。
        assert!(build_transform(&json!(1))
            .unwrap_err()
            .contains("non-object"));
        assert_eq!(
            build_transform(&json!({"op": "x", "args": {}})).unwrap_err(),
            "transform args are required"
        );

        // arg 非对象 / 零值（五种 kind 必须恰好一个）。
        assert!(build_transform_arg(&json!(1))
            .unwrap_err()
            .contains("non-object"));
        // `null` 元素等价于零值 arg（Go 的 json.Unmarshal 对结构体 null 是 no-op）。
        assert_eq!(
            build_transform_arg(&json!(null)).unwrap_err(),
            "transform arg must set exactly one value"
        );
        assert_eq!(
            build_transform_arg(&json!({})).unwrap_err(),
            "transform arg must set exactly one value"
        );

        // 五种合法 kind。
        match build_transform_arg(&json!({"type": "hex", "bytes": "0a0b"})).unwrap() {
            ExprArg::Bytes(b) => assert_eq!(b, vec![0x0a, 0x0b]),
            other => panic!("应为 Bytes，实际 {other:?}"),
        }
        match build_transform_arg(&json!({"u64": 42})).unwrap() {
            ExprArg::U64(n) => assert_eq!(n, 42),
            other => panic!("应为 U64，实际 {other:?}"),
        }
        match build_transform_arg(&json!({"reuse": "v"})).unwrap() {
            ExprArg::Var(s) => assert_eq!(s, "v"),
            other => panic!("应为 Var，实际 {other:?}"),
        }
        match build_transform_arg(&json!({"metadata": "dst_port"})).unwrap() {
            ExprArg::Metadata(s) => assert_eq!(s, "dst_port"),
            other => panic!("应为 Metadata，实际 {other:?}"),
        }
        match build_transform_arg(&json!({"transform": {"op": "be16", "args": [{"u64": 1}]}}))
            .unwrap()
        {
            ExprArg::Expr(e) => assert_eq!(e.op, "be16"),
            other => panic!("应为 Expr，实际 {other:?}"),
        }

        // u64 非数字、reuse 非法名。
        assert_eq!(
            build_transform_arg(&json!({"u64": "12"})).unwrap_err(),
            "json: cannot unmarshal number into Go value of type uint64"
        );
        assert_eq!(
            build_transform_arg(&json!({"reuse": "9x"})).unwrap_err(),
            "invalid variable name"
        );
    }

    #[test]
    fn build_item_defaults_and_range() {
        fn base_item() -> RawItem {
            RawItem {
                delay: (0, 0),
                rand: 0,
                rand_range: None,
                capture: String::new(),
                typ: String::new(),
                reuse: String::new(),
                transform: None,
                packet: None,
            }
        }
        // 缺省 randRange 0-255，空 packet、无 transform。
        let item = build_item(base_item()).unwrap();
        assert_eq!(item.rand_min, 0);
        assert_eq!(item.rand_max, 255);
        assert!(item.packet.is_empty());
        assert!(item.expr.is_none());

        // 显式区间透传。
        let item = build_item(RawItem {
            rand_range: Some((10, 20)),
            ..base_item()
        })
        .unwrap();
        assert_eq!((item.rand_min, item.rand_max), (10, 20));

        // 越界：负 min / 超 255 max。
        assert_eq!(
            build_item(RawItem {
                rand_range: Some((-1, 10)),
                ..base_item()
            })
            .unwrap_err(),
            "invalid randRange"
        );
        assert_eq!(
            build_item(RawItem {
                rand_range: Some((0, 256)),
                ..base_item()
            })
            .unwrap_err(),
            "invalid randRange"
        );
    }

    #[test]
    fn from_settings_top_level_and_chain_errors() {
        // None / 空对象 / 三链 null → 三链皆空。
        let cfg = from_settings(None).unwrap();
        assert!(cfg.clients.is_empty() && cfg.servers.is_empty() && cfg.errors.is_empty());
        let cfg = from_settings(Some(&json!({}))).unwrap();
        assert!(cfg.clients.is_empty() && cfg.servers.is_empty() && cfg.errors.is_empty());
        let cfg = from_settings(Some(
            &json!({"clients": null, "servers": null, "errors": null}),
        ))
        .unwrap();
        assert!(cfg.clients.is_empty() && cfg.servers.is_empty() && cfg.errors.is_empty());

        // 顶层非对象。
        assert!(from_settings(Some(&json!([1, 2])))
            .unwrap_err()
            .contains("must be an object"));
        // 链 key 非数组。
        assert_eq!(
            from_settings(Some(&json!({"clients": {}}))).unwrap_err(),
            "json: cannot unmarshal object into Go struct field HeaderCustomTCP.clients of type [][]conf.TCPItem"
        );
        // 序列非数组（外层数组元素不是数组）。
        assert_eq!(
            from_settings(Some(&json!({"clients": ["x"]}))).unwrap_err(),
            "json: cannot unmarshal string into HeaderCustomTCP.clients.0 of type []conf.TCPItem"
        );
        // 序列内 item 非对象。
        assert_eq!(
            from_settings(Some(&json!({"clients": [["x"]]}))).unwrap_err(),
            "json: cannot unmarshal string into HeaderCustomTCP.clients.0.0 of type conf.TCPItem"
        );
    }

    #[test]
    fn from_udp_settings_top_level() {
        // None → Prefix 空配置。
        let cfg = from_udp_settings(None).unwrap();
        assert_eq!(cfg.mode, UdpMode::Prefix);
        assert!(cfg.client.is_empty() && cfg.server.is_empty());
        // 顶层非对象。
        assert!(from_udp_settings(Some(&json!(1)))
            .unwrap_err()
            .contains("must be an object"));
        // mode 大小写敏感：未知值（含大写 PREFIX）报错；standalone 合法。
        assert_eq!(
            from_udp_settings(Some(&json!({"mode": "PREFIX"}))).unwrap_err(),
            "unknown udp mode"
        );
        assert_eq!(
            from_udp_settings(Some(&json!({"mode": "standalone"})))
                .unwrap()
                .mode,
            UdpMode::Standalone
        );
        // client/server 非数组。
        assert_eq!(
            from_udp_settings(Some(&json!({"client": {}}))).unwrap_err(),
            "json: cannot unmarshal object into Go struct field HeaderCustomUDP.client of type []conf.UDPItem"
        );
        // 序列项非对象。
        assert_eq!(
            from_udp_settings(Some(&json!({"client": ["x"]}))).unwrap_err(),
            "json: cannot unmarshal string into HeaderCustomUDP.client.0 of type conf.UDPItem"
        );
        // 空对象缺省 Prefix。
        assert_eq!(
            from_udp_settings(Some(&json!({}))).unwrap().mode,
            UdpMode::Prefix
        );
    }
}
