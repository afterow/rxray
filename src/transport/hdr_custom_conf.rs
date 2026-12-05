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

/// 官方 `PraseByteSlice`：`type` 决定 `packet`/`bytes` 的 JSON 形态。
fn parse_byte_slice(data: Option<&Value>, typ: &str) -> Result<Vec<u8>, String> {
    match typ.to_lowercase().as_str() {
        "" | "array" => match data {
            None | Some(Value::Null) => Ok(Vec::new()),
            Some(Value::Array(items)) => {
                let mut out = Vec::with_capacity(items.len());
                for v in items {
                    let n = v
                        .as_u64()
                        .filter(|n| *n <= 255)
                        .ok_or_else(|| "invalid byte in array".to_string())?;
                    out.push(n as u8);
                }
                Ok(out)
            }
            Some(_) => {
                Err("json: cannot unmarshal non-array into Go value of type []uint8".to_string())
            }
        },
        "str" => match data {
            None | Some(Value::Null) => Ok(Vec::new()),
            Some(Value::String(s)) => Ok(s.as_bytes().to_vec()),
            Some(_) => {
                Err("json: cannot unmarshal non-string into Go value of type string".to_string())
            }
        },
        "hex" => match data {
            None | Some(Value::Null) => Ok(Vec::new()),
            Some(Value::String(s)) => decode_hex(s),
            Some(_) => {
                Err("json: cannot unmarshal non-string into Go value of type string".to_string())
            }
        },
        "base64" => match data {
            None | Some(Value::Null) => Ok(Vec::new()),
            Some(Value::String(s)) => decode_base64(s),
            Some(_) => {
                Err("json: cannot unmarshal non-string into Go value of type string".to_string())
            }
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
        _ => Err(format!("encoding/hex: invalid byte: U+{:04X}", b as u32)),
    }
}

fn decode_base64(s: &str) -> Result<Vec<u8>, String> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .map_err(|e| format!("illegal base64 data at input byte {}", base64_offset(&e)))
}

fn base64_offset(e: &base64::DecodeError) -> usize {
    match e {
        base64::DecodeError::InvalidByte(pos, _) => *pos,
        base64::DecodeError::InvalidLength(pos) => *pos,
        base64::DecodeError::InvalidLastSymbol(pos, _) => *pos,
        _ => 0,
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

fn raw_item(v: &Value) -> Result<RawItem, String> {
    let obj = v
        .as_object()
        .ok_or_else(|| "json: cannot unmarshal object into Go struct field".to_string())?;
    let delay = match obj.get("delay") {
        Some(v) => crate::finalmask_udp::int32_range(v)?,
        None => (0, 0),
    };
    let rand = match obj.get("rand") {
        Some(Value::Null) | None => 0,
        Some(v) => v.as_i64().unwrap_or(0) as i32,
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
        transform: obj.get("transform").cloned().filter(|v| !v.is_null()),
        packet: obj.get("packet").cloned(),
    })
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
                for seq in seqs {
                    let items = seq.as_array().ok_or_else(|| {
                        "json: cannot unmarshal non-array into Go value of type []TCPItem"
                            .to_string()
                    })?;
                    let mut parsed = Vec::with_capacity(items.len());
                    for item in items {
                        parsed.push(raw_item(item)?);
                    }
                    out.push(parsed);
                }
                out
            }
            Some(_) => {
                return Err(
                    "json: cannot unmarshal non-array into Go value of type [][]TCPItem"
                        .to_string(),
                )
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
            for item in items {
                out.push(raw_item(item)?);
            }
            Ok(out)
        }
        Some(_) => {
            Err("json: cannot unmarshal non-array into Go value of type []UDPItem".to_string())
        }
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
}
