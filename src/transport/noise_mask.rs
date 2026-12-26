//! `finalmask.udp.noise`：在真正发数据之前先往同一个目标灌一段「噪音」，让流量
//! 指纹看起来不像协议握手（官方 `transport/internet/finalmask/noise/conn.go`）。
//!
//! 官方语义（`noiseConn.WriteTo`）：
//! - 每个目标地址维护一个「下次重置时间」`m[addr]`；第一次写、或现在已超过该时间，
//!   就先 `sendNoise(addr)`；
//! - `sendNoise` 逐条 `Items` 构造包、`WriteTo` 之后 `sleep(delay)` 毫秒；
//! - 每条 Item 要么给 `packet`（固定字节 / `exp` 表达式），要么给 `rand`（随机长度）；
//! - `reset` 是 `[min,max]` 秒，用来决定多久重新灌一次。
//!
//! 本仓库没有 Lua 运行时，所以只做 `noise` 数组这一支；`script` 仍然在配置期显式拒绝
//! 。噪声包用 `tokio::spawn` 发（quinn 的 `try_send` 是同步的，不能真睡），
//! 第一条同步发出去，其余按 delay 在后台按序发。

use crate::util::lockok::LockOk;
use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use rand::Rng;
use serde_json::Value;

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};

use crate::finalmask_udp::InnerPoller;

/// 一个噪声段（官方 `noise.Segment`）。
#[derive(Debug, Clone, PartialEq, Eq)]
enum Seg {
    Bytes(Vec<u8>),
    /// `RANDOM`：长度在 `[min,max]` 内随机。
    Random {
        min: u64,
        max: u64,
    },
    Ascii {
        min: u64,
        max: u64,
    },
    Digit {
        min: u64,
        max: u64,
    },
    Timestamp,
    Counter,
    Nonce,
}

/// 一条噪声（官方 `noise.Item`）。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Item {
    rand: Option<(i64, i64)>,
    rand_range: Option<(u8, u8)>,
    packet: Option<Vec<u8>>,
    delay: (i64, i64),
    segments: Option<Vec<Seg>>,
}

/// 一份解析好的 noise 配置。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NoiseCfg {
    reset: (i64, i64),
    items: Vec<Item>,
}

fn rand_between(min: u64, max: u64) -> u64 {
    if max <= min {
        return min;
    }
    rand::thread_rng().gen_range(min..=max)
}

/// 官方 `crypto.RandBytesBetween(buf, min, max)`：逐字节取 `[min,max]` 的随机值。
fn fill_range(buf: &mut [u8], min: u8, max: u8) {
    let mut rng = rand::thread_rng();
    for b in buf.iter_mut() {
        *b = if max <= min {
            min
        } else {
            rng.gen_range(min..=max)
        };
    }
}

impl NoiseCfg {
    /// 从 `finalmask.udp[].settings` 解析。字段与官方 `infra/conf.NoiseMask` 一致：
    /// `reset` / `noise[]`（`type` + `packet` / `rand` / `randRange` / `delay`）/ `script`。
    pub fn from_settings(settings: Option<&Value>) -> Result<Self, String> {
        // 官方 `Mask.Build` 里 `settings := []byte("{}")`，缺失或 `null` 都按空对象走。
        let empty = Value::Object(serde_json::Map::new());
        let settings = match settings {
            Some(v) if !v.is_null() => Some(v),
            _ => Some(&empty),
        };
        let Some(obj) = settings.and_then(|v| v.as_object()) else {
            return Err("noise: settings must be an object".to_string());
        };
        if let Some(script) = obj.get("script").and_then(|v| v.as_str()) {
            if !script.trim().is_empty() {
                return Err(
                    "failed to compile the noise script > rxray has no Lua runtime".to_string(),
                );
            }
        }
        let reset = match obj.get("reset") {
            Some(v) => order_range(crate::finalmask_udp::int32_range(v)?),
            None => (0, 0),
        };
        let mut items = Vec::new();
        match obj.get("noise") {
            // 官方 `Noise []NoiseItem`：null 解成 nil，其余非数组按 `encoding/json` 原文报。
            None | Some(Value::Null) => {}
            Some(Value::Array(list)) => {
                for (i, raw) in list.iter().enumerate() {
                    // 官方 `noise []NoiseItem`：元素非对象在 `encoding/json` 解码期报。
                    if !raw.is_object() {
                        return Err(format!(
                            "json: cannot unmarshal {} into NoiseMask.noise.{i} of type conf.NoiseItem",
                            crate::transport::hdr_custom_conf::json_kind_word(raw)
                        ));
                    }
                    // 官方 `NoiseItem.Type string`：字段类型在 `encoding/json` 解码期就报。
                    if let Some(ty) = raw.get("type") {
                        if !ty.is_null() && !ty.is_string() {
                            return Err(format!(
                                "json: cannot unmarshal {} into Go struct field NoiseMask.noise.{i}.type of type string",
                                crate::transport::hdr_custom_conf::json_kind_word(ty)
                            ));
                        }
                    }
                    items.push(parse_item(raw)?);
                }
            }
            Some(other) => {
                return Err(format!(
                    "json: cannot unmarshal {} into Go struct field NoiseMask.noise of type []conf.NoiseItem",
                    crate::transport::hdr_custom_conf::json_kind_word(other)
                ));
            }
        }
        Ok(Self { reset, items })
    }

    /// 官方 `buildPacket`：没有 segments 时按 `rand` 生成随机内容，否则拼接 segments。
    fn build_packet(&self, item: &Item) -> Vec<u8> {
        if let Some(segs) = item.segments.as_ref() {
            let mut out = Vec::new();
            for seg in segs {
                out.extend(build_seg(seg));
            }
            return out;
        }
        if let Some((min, max)) = item.rand {
            if max > 0 {
                let mut buf = vec![0u8; rand_between(nonneg_u64(min), nonneg_u64(max)) as usize];
                let (rmin, rmax) = item.rand_range.unwrap_or((0, 255));
                fill_range(&mut buf, rmin, rmax);
                return buf;
            }
        }
        item.packet.clone().unwrap_or_default()
    }
}

fn build_seg(seg: &Seg) -> Vec<u8> {
    use rand::RngCore as _;
    match seg {
        Seg::Bytes(b) => b.clone(),
        Seg::Random { min, max } => {
            let mut out = vec![0u8; rand_between(*min, *max) as usize];
            rand::thread_rng().fill_bytes(&mut out);
            out
        }
        Seg::Ascii { min, max } => {
            const LETTERS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
            let mut out = vec![0u8; rand_between(*min, *max) as usize];
            rand::thread_rng().fill_bytes(&mut out);
            for b in out.iter_mut() {
                *b = LETTERS[(*b as usize) % LETTERS.len()];
            }
            out
        }
        Seg::Digit { min, max } => {
            let mut out = vec![0u8; rand_between(*min, *max) as usize];
            rand::thread_rng().fill_bytes(&mut out);
            for b in out.iter_mut() {
                *b = b'0' + (*b % 10);
            }
            out
        }
        Seg::Timestamp => {
            let secs = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as u32)
                .unwrap_or(0);
            secs.to_be_bytes().to_vec()
        }
        Seg::Counter => COUNTER
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            .to_be_bytes()
            .to_vec(),
        Seg::Nonce => {
            let mut out = [0u8; 8];
            rand::thread_rng().fill_bytes(&mut out);
            out.to_vec()
        }
    }
}

static COUNTER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// 官方 `Int32Range.ensureOrder`：只保证 `From <= To`，**不**做非负校验
/// （`reset`/`delay`/`rand` 都是 int32，负数照样进 `noise.Config`）。
fn order_range(r: (i64, i64)) -> (i64, i64) {
    if r.0 > r.1 {
        (r.1, r.0)
    } else {
        r
    }
}

/// 负数在运行期等价于「已过期/0 字节」，这里统一夹到 0。
fn nonneg_u64(v: i64) -> u64 {
    if v < 0 {
        0
    } else {
        v as u64
    }
}

fn parse_item(raw: &Value) -> Result<Item, String> {
    let obj = raw
        .as_object()
        .ok_or_else(|| "noise item must be an object".to_string())?;
    let ty = obj
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_lowercase();
    let delay = match obj.get("delay") {
        Some(v) => order_range(crate::finalmask_udp::int32_range(v)?),
        None => (0, 0),
    };
    if ty == "exp" {
        let exp = obj
            .get("packet")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                match obj.get("packet") {
                    Some(v) => format!(
                        r#""packet" of noise "type": "exp" must be a string > {}"#,
                        go_unmarshal(v, "string")
                    ),
                    None => r#""packet" of noise "type": "exp" must be a string > unexpected end of JSON input"#
                        .to_string(),
                }
            })?;
        let segments = parse_exp(exp)?;
        return Ok(Item {
            segments: Some(segments),
            delay,
            ..Item::default()
        });
    }
    let rand = match obj.get("rand") {
        Some(v) => Some(order_range(crate::finalmask_udp::int32_range(v)?)),
        None => None,
    };
    let rand_range = match obj.get("randRange") {
        Some(v) => {
            let (a, b) = crate::finalmask_udp::int32_range(v)?;
            if a < 0 || b > 255 || a > b {
                return Err("invalid randRange".to_string());
            }
            Some((a as u8, b as u8))
        }
        None => None,
    };
    let packet = match obj.get("packet") {
        Some(v) => Some(parse_packet(v, &ty)?),
        None => None,
    };
    if packet.as_ref().map(|p| !p.is_empty()).unwrap_or(false)
        && rand.map(|r| r.1 > 0).unwrap_or(false)
    {
        return Err("len(item.Packet) > 0 && item.Rand.To > 0".to_string());
    }
    Ok(Item {
        rand,
        rand_range,
        packet,
        delay,
        segments: None,
    })
}

/// 官方 `PraseByteSlice`：`""`/`array` 走 JSON 字节数组，`str`/`hex`/`base64` 走字符串。
fn parse_packet(v: &Value, ty: &str) -> Result<Vec<u8>, String> {
    // 官方 `encoding/json` 对 `packet` 拿到 `null` 是 no-op：`[]byte` / `string` 都解成
    // 零值，不会报类型错（`type: "exp"` 的分支在调用方单独校验）。
    if v.is_null() {
        return Ok(Vec::new());
    }
    match ty {
        "" | "array" => {
            if let Some(str) = v.as_str() {
                // Go 对 `[]byte` 也接受 base64 字符串。
                use base64::Engine as _;
                return base64::engine::general_purpose::STANDARD.decode(str).map_err(|_| {
                    format!(
                        "json: cannot unmarshal string into Go value of type []uint8: illegal base64 data at input byte {}",
                        first_bad_base64(str)
                    )
                });
            }
            let arr = v.as_array().ok_or_else(|| go_unmarshal(v, "[]uint8"))?;
            let mut out = Vec::with_capacity(arr.len());
            for (i, item) in arr.iter().enumerate() {
                // 官方 `[]uint8` 的文案取 `UnmarshalTypeError.Value`：越界数字是
                // `number <原文>`，非数字则是 Go 类型词（`bool` / `string` / …）。
                let n = match item {
                    Value::Number(n) => n.as_i64().filter(|n| (0..=255).contains(n)),
                    _ => None,
                };
                let Some(n) = n else {
                    let word = match item {
                        Value::Number(_) => format!("number {}", raw_number(item)),
                        Value::Bool(_) => "bool".to_string(),
                        Value::String(_) => "string".to_string(),
                        Value::Object(_) => "object".to_string(),
                        Value::Array(_) => "array".to_string(),
                        Value::Null => "null".to_string(),
                    };
                    return Err(format!(
                        "json: cannot unmarshal {word} into .{i} of type uint8"
                    ));
                };
                out.push(n as u8);
            }
            Ok(out)
        }
        "str" | "hex" | "base64" => {
            let s = v.as_str().ok_or_else(|| go_unmarshal(v, "string"))?;
            match ty {
                "str" => Ok(s.as_bytes().to_vec()),
                "hex" => decode_hex_go_like(s),
                _ => {
                    use base64::Engine as _;
                    base64::engine::general_purpose::STANDARD
                        .decode(s)
                        .map_err(|_| {
                            format!("illegal base64 data at input byte {}", first_bad_base64(s))
                        })
                }
            }
        }
        _ => Err("unknown type".to_string()),
    }
}

/// 报错里带的原始数值文本（Go 会把它一起打印出来）。
fn raw_number(v: &Value) -> String {
    match v {
        Value::Number(n) => n.to_string(),
        Value::String(s) => format!("\"{s}\""),
        Value::Bool(b) => b.to_string(),
        Value::Null => "null".to_string(),
        _ => String::new(),
    }
}

/// Go `encoding/json` 的类型报错文案。
fn go_unmarshal(v: &Value, want: &str) -> String {
    let got = match v {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    };
    format!("json: cannot unmarshal {got} into Go value of type {want}")
}

/// 官方 `parseNoiseExp`：`<b 0x4142><r 10-20><t><c><n>` 这种表达式。
fn parse_exp(exp: &str) -> Result<Vec<Seg>, String> {
    let mut out = Vec::new();
    let bytes = exp.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'<' {
            return Err(format!("invalid noise exp near {}", &exp[i..]));
        }
        let end = exp[i..]
            .find('>')
            .ok_or_else(|| format!("invalid noise exp near {}", &exp[i..]))?
            + i;
        let inner = exp[i + 1..end].trim();
        let mut parts = inner.split_whitespace();
        let key = parts.next().unwrap_or("").to_lowercase();
        let arg: String = parts.collect::<Vec<_>>().join(" ");
        out.push(build_exp_seg(&key, &arg)?);
        i = end + 1;
    }
    if out.is_empty() {
        return Err("empty noise exp: ".to_string());
    }
    Ok(out)
}

fn size_pair(key: &str, arg: &str) -> Result<(u64, u64), String> {
    if arg.trim().is_empty() {
        return Err(format!("<{key}> in noise exp needs a size"));
    }
    let r = crate::finalmask_udp::parse_range_string(arg)
        .ok_or_else(|| format!("invalid range string: {arg}"))?;
    if r.0 < 0 || r.1 < r.0 || r.1 > 65535 {
        return Err(format!("invalid size in noise exp: {arg}"));
    }
    Ok((r.0 as u64, r.1 as u64))
}

/// Go `encoding/hex.DecodeString` 的报错文案（`-test` 差异要逐字对齐）。
fn decode_hex_go_like(s: &str) -> Result<Vec<u8>, String> {
    if !s.len().is_multiple_of(2) {
        return Err("encoding/hex: odd length hex string".to_string());
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for chunk in s.as_bytes().chunks(2) {
        let hi = hex_val(chunk[0]).ok_or_else(|| hex_bad_byte(chunk[0]))?;
        let lo = hex_val(chunk[1]).ok_or_else(|| hex_bad_byte(chunk[1]))?;
        out.push(hi * 16 + lo);
    }
    Ok(out)
}

/// Go `base64.StdEncoding.DecodeString` 的报错文案：第一个非法字节的位置。
fn first_bad_base64(s: &str) -> usize {
    const OK: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=";
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let mut end = i + 4;
        if end > bytes.len() {
            end = bytes.len();
        }
        for (j, b) in bytes.iter().enumerate().take(end).skip(i) {
            if !OK.contains(b) {
                return j;
            }
        }
        i = end;
    }
    (s.len() / 4) * 4
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn hex_bad_byte(b: u8) -> String {
    format!("encoding/hex: invalid byte: U+{:04X} '{}'", b, b as char)
}

fn build_exp_seg(key: &str, arg: &str) -> Result<Seg, String> {
    match key {
        "b" => {
            let joined: String = arg.split_whitespace().collect::<Vec<_>>().join("");
            let t = joined
                .strip_prefix("0x")
                .or_else(|| joined.strip_prefix("0X"))
                .unwrap_or(&joined);
            if t.is_empty() {
                return Err("empty bytes in noise exp".to_string());
            }
            let raw = decode_hex_go_like(t)
                .map_err(|e| format!("invalid hex in noise exp: {arg} > {e}"))?;
            Ok(Seg::Bytes(raw))
        }
        "r" => {
            let (min, max) = size_pair(key, arg)?;
            Ok(Seg::Random { min, max })
        }
        "rc" => {
            let (min, max) = size_pair(key, arg)?;
            Ok(Seg::Ascii { min, max })
        }
        "rd" => {
            let (min, max) = size_pair(key, arg)?;
            Ok(Seg::Digit { min, max })
        }
        "t" => {
            if !arg.is_empty() {
                return Err("<t> in noise exp takes no argument".to_string());
            }
            Ok(Seg::Timestamp)
        }
        "c" => {
            if !arg.is_empty() {
                return Err("<c> in noise exp takes no argument".to_string());
            }
            Ok(Seg::Counter)
        }
        "n" => {
            if !arg.is_empty() {
                return Err("<n> in noise exp takes no argument".to_string());
            }
            Ok(Seg::Nonce)
        }
        other => Err(format!("unknown <{other}> in noise exp")),
    }
}

/// 包在 UDP socket 外面的 noise 层。
pub struct NoiseSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    cfg: Arc<NoiseCfg>,
    /// 目标 → 下次该重新灌噪音的时刻。
    next: Mutex<HashMap<String, Instant>>,
}

impl std::fmt::Debug for NoiseSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NoiseSocket").finish()
    }
}

impl NoiseSocket {
    pub fn new(inner: Arc<dyn AsyncUdpSocket>, cfg: Arc<NoiseCfg>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            cfg,
            next: Mutex::new(HashMap::new()),
        })
    }

    /// 该不该现在灌：没有记录、或已经过了 `next` 时刻。顺带刷新 `next`。
    fn due(&self, key: &str) -> bool {
        let now = Instant::now();
        let mut m = self.next.lock_ok();
        let due = match m.get(key) {
            None => true,
            Some(t) => now >= *t,
        };
        if due {
            let ttl = if self.cfg.reset.1 > 0 {
                rand_between(nonneg_u64(self.cfg.reset.0), nonneg_u64(self.cfg.reset.1))
            } else {
                0
            };
            m.insert(key.to_string(), now + Duration::from_secs(ttl));
        }
        due
    }
}

impl AsyncUdpSocket for NoiseSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        let inner = self.inner.clone().create_io_poller();
        Box::pin(InnerPoller { inner })
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let key = transmit.destination.to_string();
        if self.cfg.items.is_empty() || !self.due(&key) {
            return self.inner.try_send(transmit);
        }
        // 第一条噪音同步发（顺序上与官方一致：噪音先于真实包），其余按 delay 后台发。
        let mut rest = Vec::new();
        for (i, item) in self.cfg.items.iter().enumerate() {
            let pkt = self.cfg.build_packet(item);
            let delay = Duration::from_millis(rand_between(
                nonneg_u64(item.delay.0),
                nonneg_u64(item.delay.1),
            ));
            if i == 0 {
                let t = Transmit {
                    destination: transmit.destination,
                    ecn: None,
                    contents: &pkt,
                    segment_size: None,
                    src_ip: None,
                };
                let _ = self.inner.try_send(&t);
            } else {
                rest.push((pkt, delay));
            }
        }
        if !rest.is_empty() {
            let inner = self.inner.clone();
            let dest = transmit.destination;
            tokio::spawn(async move {
                for (pkt, delay) in rest {
                    tokio::time::sleep(delay).await;
                    let t = Transmit {
                        destination: dest,
                        ecn: None,
                        contents: &pkt,
                        segment_size: None,
                        src_ip: None,
                    };
                    let _ = inner.try_send(&t);
                }
            });
        }
        self.inner.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        // 噪音包在协议层看来就是垃圾包，直接交给上层（QUIC/其他）按自身规则丢弃。
        self.inner.poll_recv(cx, bufs, meta)
    }

    fn local_addr(&self) -> io::Result<std::net::SocketAddr> {
        self.inner.local_addr()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parse_exp_segments() {
        let segs = parse_exp("<b 0x4142><r 3-5><t><c><n>").unwrap();
        assert_eq!(segs[0], Seg::Bytes(vec![0x41, 0x42]));
        assert_eq!(segs[1], Seg::Random { min: 3, max: 5 });
        assert_eq!(segs[2], Seg::Timestamp);
        assert_eq!(segs[3], Seg::Counter);
        assert_eq!(segs[4], Seg::Nonce);
        assert!(parse_exp("<x 1>").is_err());
        assert!(parse_exp("no-bracket").is_err());
    }

    #[test]
    fn build_packet_exp_length_in_range() {
        let cfg = NoiseCfg::from_settings(Some(&json!({
            "noise": [{"type": "exp", "packet": "<b 0xdeadbeef><r 2-4>", "delay": "0-0"}]
        })))
        .unwrap();
        let item = &cfg.items[0];
        for _ in 0..32 {
            let p = cfg.build_packet(item);
            assert!(p.starts_with(&[0xde, 0xad, 0xbe, 0xef]));
            assert!((6..=8).contains(&p.len()), "len={}", p.len());
        }
    }

    #[test]
    fn rand_packet_respects_range() {
        let cfg = NoiseCfg::from_settings(Some(&json!({
            "noise": [{"rand": "8-12", "randRange": "1-9"}]
        })))
        .unwrap();
        let item = &cfg.items[0];
        for _ in 0..32 {
            let p = cfg.build_packet(item);
            assert!((8..=12).contains(&p.len()), "len={}", p.len());
            assert!(p.iter().all(|b| (1..=9).contains(b)), "{p:?}");
        }
    }

    #[test]
    fn rejects_script_and_conflicting_fields() {
        assert!(NoiseCfg::from_settings(Some(&json!({"script": "x.lua"}))).is_err());
        assert!(NoiseCfg::from_settings(Some(&json!({
            "noise": [{"packet": "0x41", "type": "str", "rand": "8-12"}]
        })))
        .is_err());
        assert!(NoiseCfg::from_settings(Some(&json!({
            "noise": [{"randRange": "0-300"}]
        })))
        .is_err());
    }

    #[test]
    fn empty_settings_mean_no_noise() {
        let cfg = NoiseCfg::from_settings(Some(&json!({}))).unwrap();
        assert!(cfg.items.is_empty());
    }

    #[test]
    fn random_helpers_bounds() {
        // rand_between：max<=min 短路返回 min。
        assert_eq!(rand_between(5, 5), 5);
        assert_eq!(rand_between(10, 3), 10);
        for _ in 0..200 {
            let v = rand_between(4, 9);
            assert!((4..=9).contains(&v));
        }
        // fill_range：max<=min 时整段填 min；否则每字节落在区间。
        let mut fixed = [0u8; 8];
        fill_range(&mut fixed, 7, 3);
        assert!(fixed.iter().all(|&b| b == 7));
        fill_range(&mut fixed, 5, 5);
        assert!(fixed.iter().all(|&b| b == 5));
        let mut buf = [0u8; 64];
        fill_range(&mut buf, 1, 9);
        assert!(buf.iter().all(|&b| (1..=9).contains(&b)));
    }

    #[test]
    fn order_range_and_settings_top_level() {
        // 官方只做 From<=To 排序，负数照收（`reset`/`delay`/`rand` 都是 int32）。
        assert_eq!(order_range((1, 3)), (1, 3));
        assert_eq!(order_range((10, 3)), (3, 10));
        assert_eq!(order_range((-1, 3)), (-1, 3));
        assert_eq!(order_range((1, -2)), (-2, 1));

        // 缺省 / null 的 settings 按官方 `Mask.Build` 的 `{}` 处理，不报错。
        assert!(NoiseCfg::from_settings(None).is_ok());
        assert!(NoiseCfg::from_settings(Some(&json!(null))).is_ok());
        assert!(NoiseCfg::from_settings(Some(&json!([1, 2])))
            .unwrap_err()
            .contains("must be an object"));
        // 空白 script 视为未设置，不报错。
        let cfg = NoiseCfg::from_settings(Some(&json!({"script": "   "}))).unwrap();
        assert!(cfg.items.is_empty());
        // reset 解析与缺省（负数合法）。
        let cfg = NoiseCfg::from_settings(Some(&json!({"reset": "3-7"}))).unwrap();
        assert_eq!(cfg.reset, (3, 7));
        let cfg = NoiseCfg::from_settings(Some(&json!({}))).unwrap();
        assert_eq!(cfg.reset, (0, 0));
        let cfg = NoiseCfg::from_settings(Some(&json!({"reset": -5}))).unwrap();
        assert_eq!(cfg.reset, (-5, -5));
        // `noise` 是 `[]conf.NoiseItem`：null 当未设置，其余非数组按 encoding/json 原文报；
        // 数组内非 object 报错。
        let cfg =
            NoiseCfg::from_settings(Some(&json!({"noise": serde_json::Value::Null}))).unwrap();
        assert!(cfg.items.is_empty());
        assert_eq!(
            NoiseCfg::from_settings(Some(&json!({"noise": {"a": 1}}))).unwrap_err(),
            "json: cannot unmarshal object into Go struct field NoiseMask.noise of type []conf.NoiseItem"
        );
        assert!(NoiseCfg::from_settings(Some(&json!({"noise": ["x"]}))).is_err());
    }

    #[test]
    fn parse_item_fields_and_validation() {
        // exp 类型大小写不敏感；缺 packet / packet 非字符串报错。
        let cfg = NoiseCfg::from_settings(Some(&json!({
            "noise": [{"type": "EXP", "packet": "<b 0x41>"}]
        })))
        .unwrap();
        assert!(cfg.items[0].segments.is_some());
        assert!(NoiseCfg::from_settings(Some(&json!({"noise": [{"type": "exp"}]}))).is_err());
        let err = NoiseCfg::from_settings(Some(&json!({
            "noise": [{"type": "exp", "packet": 123}]
        })))
        .unwrap_err();
        assert!(err.contains("must be a string") && err.contains("number"));

        // delay / rand 解析（负数合法）。
        let cfg = NoiseCfg::from_settings(Some(&json!({
            "noise": [{"delay": "1-2", "rand": "4-6"}]
        })))
        .unwrap();
        assert_eq!(cfg.items[0].delay, (1, 2));
        assert_eq!(cfg.items[0].rand, Some((4, 6)));
        let cfg = NoiseCfg::from_settings(Some(&json!({"noise": [{"delay": -1}]}))).unwrap();
        assert_eq!(cfg.items[0].delay, (-1, -1));
        let cfg = NoiseCfg::from_settings(Some(&json!({"noise": [{"rand": -1}]}))).unwrap();
        assert_eq!(cfg.items[0].rand, Some((-1, -1)));

        // randRange 负数拒绝；空 packet 与 rand 共存不冲突。
        assert!(NoiseCfg::from_settings(Some(&json!({"noise": [{"randRange": -5}]}))).is_err());
        let cfg = NoiseCfg::from_settings(Some(&json!({
            "noise": [{"packet": [], "rand": "8-12"}]
        })))
        .unwrap();
        assert_eq!(cfg.items[0].rand, Some((8, 12)));
        assert!(cfg.items[0].packet.is_some());
    }

    #[test]
    fn parse_packet_null_is_empty() {
        // 官方 `encoding/json` 对 `[]byte` / `string` 字段拿到 `null` 是 no-op。
        for ty in ["", "array", "str", "hex", "base64"] {
            assert_eq!(
                parse_packet(&Value::Null, ty).unwrap(),
                Vec::<u8>::new(),
                "{ty}"
            );
        }
    }

    #[test]
    fn parse_packet_codecs_and_errors() {
        // str / hex / base64。
        assert_eq!(parse_packet(&json!("abc"), "str").unwrap(), b"abc");
        assert_eq!(
            parse_packet(&json!("4142"), "hex").unwrap(),
            vec![0x41, 0x42]
        );
        assert_eq!(parse_packet(&json!("QQ=="), "base64").unwrap(), vec![0x41]);
        // 默认 array 形态：JSON 字节数组，或兼容 base64 字符串。
        assert_eq!(parse_packet(&json!([1, 2, 3]), "").unwrap(), vec![1, 2, 3]);
        assert_eq!(parse_packet(&json!("QQ=="), "").unwrap(), vec![0x41]);
        // 错误：hex 奇数/非法、base64 非法、数组越界/元素类型、未知 type、str 传数字、对象当数组。
        assert!(parse_packet(&json!("abc"), "hex")
            .unwrap_err()
            .contains("odd length"));
        assert!(parse_packet(&json!("0g"), "hex")
            .unwrap_err()
            .contains("invalid byte"));
        assert!(parse_packet(&json!("!!!!"), "base64")
            .unwrap_err()
            .contains("illegal base64"));
        let e = parse_packet(&json!([256]), "").unwrap_err();
        assert!(e.contains("cannot unmarshal number 256") && e.contains(".0"));
        assert!(parse_packet(&json!(["x"]), "").unwrap_err().contains(".0"));
        assert_eq!(
            parse_packet(&json!("x"), "bogus").unwrap_err(),
            "unknown type"
        );
        assert!(parse_packet(&json!(1), "str")
            .unwrap_err()
            .contains("type string"));
        assert!(parse_packet(&json!({"a": 1}), "")
            .unwrap_err()
            .contains("[]uint8"));
    }

    #[test]
    fn json_type_helpers() {
        assert_eq!(raw_number(&json!(256)), "256");
        assert_eq!(raw_number(&json!("x")), "\"x\"");
        assert_eq!(raw_number(&json!(true)), "true");
        assert_eq!(raw_number(&Value::Null), "null");
        assert_eq!(raw_number(&json!([1])), "");
        assert_eq!(
            go_unmarshal(&Value::Null, "string"),
            "json: cannot unmarshal null into Go value of type string"
        );
        assert_eq!(
            go_unmarshal(&json!(true), "string"),
            "json: cannot unmarshal bool into Go value of type string"
        );
        assert_eq!(
            go_unmarshal(&json!(1), "string"),
            "json: cannot unmarshal number into Go value of type string"
        );
        assert_eq!(
            go_unmarshal(&json!("s"), "string"),
            "json: cannot unmarshal string into Go value of type string"
        );
        assert_eq!(
            go_unmarshal(&json!([1]), "string"),
            "json: cannot unmarshal array into Go value of type string"
        );
        assert_eq!(
            go_unmarshal(&json!({"a": 1}), "string"),
            "json: cannot unmarshal object into Go value of type string"
        );
    }

    #[test]
    fn parse_exp_syntax_and_errors() {
        // 多段、key 大小写不敏感、0x 前缀可选。
        let segs = parse_exp("<B 0x41><R 2-3><b 42>").unwrap();
        assert_eq!(segs[0], Seg::Bytes(vec![0x41]));
        assert_eq!(segs[1], Seg::Random { min: 2, max: 3 });
        assert_eq!(segs[2], Seg::Bytes(vec![0x42]));
        // 语法错误。
        assert!(parse_exp("").unwrap_err().contains("empty noise exp"));
        assert!(parse_exp("<b 0x41")
            .unwrap_err()
            .contains("invalid noise exp"));
        assert!(parse_exp("no-bracket").is_err());
        assert!(parse_exp("<x 1>").is_err());
        assert!(parse_exp("<b>").unwrap_err().contains("empty bytes"));
        assert!(parse_exp("<b 0xZZ>").unwrap_err().contains("invalid hex"));
    }

    #[test]
    fn parse_exp_segments_and_size_rules() {
        // rc/rd 类型段与无参段。
        let segs = parse_exp("<rc 2-4><rd 3-5><t><c><n>").unwrap();
        assert_eq!(segs[0], Seg::Ascii { min: 2, max: 4 });
        assert_eq!(segs[1], Seg::Digit { min: 3, max: 5 });
        assert_eq!(segs[2], Seg::Timestamp);
        assert_eq!(segs[3], Seg::Counter);
        assert_eq!(segs[4], Seg::Nonce);
        // size 规则：缺参、非数字、超 65535、倒置。
        assert!(size_pair("r", "").unwrap_err().contains("needs a size"));
        assert!(size_pair("r", "abc")
            .unwrap_err()
            .contains("invalid range string"));
        assert!(size_pair("r", "100000")
            .unwrap_err()
            .contains("invalid size"));
        assert!(size_pair("r", "3-2").unwrap_err().contains("invalid size"));
        // 无参段带参数报错。
        assert!(parse_exp("<t x>").is_err());
        assert!(parse_exp("<c x>").is_err());
        assert!(parse_exp("<n x>").is_err());
    }

    #[test]
    fn hex_and_base64_error_helpers() {
        assert_eq!(decode_hex_go_like("4142").unwrap(), vec![0x41, 0x42]);
        assert_eq!(
            decode_hex_go_like("ABCDEF").unwrap(),
            vec![0xAB, 0xCD, 0xEF]
        );
        assert!(decode_hex_go_like("abc").is_err());
        let e = decode_hex_go_like("0g").unwrap_err();
        assert!(e.contains("U+0067") && e.contains("'g'"));
        // first_bad_base64：合法整串返回末尾位置；非法字符返回其下标。
        assert_eq!(first_bad_base64("QQ=="), 4);
        assert_eq!(first_bad_base64("!!!!"), 0);
        assert_eq!(first_bad_base64("QQ=!"), 3);
        // hex_val / hex_bad_byte。
        assert_eq!(hex_val(b'0'), Some(0));
        assert_eq!(hex_val(b'f'), Some(15));
        assert_eq!(hex_val(b'F'), Some(15));
        assert_eq!(hex_val(b'z'), None);
        assert_eq!(hex_bad_byte(b'g'), "encoding/hex: invalid byte: U+0067 'g'");
    }

    #[test]
    fn build_seg_invariants() {
        // Bytes 原样克隆。
        assert_eq!(build_seg(&Seg::Bytes(vec![1, 2, 3])), vec![1, 2, 3]);
        // 固定长度随机段。
        let r = build_seg(&Seg::Random { min: 2, max: 2 });
        assert_eq!(r.len(), 2);
        let a = build_seg(&Seg::Ascii { min: 3, max: 3 });
        assert_eq!(a.len(), 3);
        assert!(a.iter().all(|b| b.is_ascii_alphabetic()));
        let d = build_seg(&Seg::Digit { min: 4, max: 4 });
        assert_eq!(d.len(), 4);
        assert!(d.iter().all(|b| b.is_ascii_digit()));
        // Timestamp 4 字节大端且为合理当前秒。
        let ts = build_seg(&Seg::Timestamp);
        assert_eq!(ts.len(), 4);
        let secs = u32::from_be_bytes(ts.try_into().unwrap());
        assert!(secs > 1_600_000_000);
        // Counter 单调递增（同测试内连续两次，无其他 Counter 调用）。
        let c1 = u32::from_be_bytes(build_seg(&Seg::Counter).try_into().unwrap());
        let c2 = u32::from_be_bytes(build_seg(&Seg::Counter).try_into().unwrap());
        assert_eq!(c2, c1 + 1);
        // Nonce 固定 8 字节。
        assert_eq!(build_seg(&Seg::Nonce).len(), 8);
    }

    #[test]
    fn build_packet_precedence_and_fallback() {
        // segments 优先于 rand。
        let item = Item {
            rand: Some((1, 3)),
            segments: Some(vec![Seg::Bytes(vec![0xAA])]),
            ..Item::default()
        };
        assert_eq!(NoiseCfg::default().build_packet(&item), vec![0xAA]);
        // rand max=0 不生成随机内容，回退固定 packet。
        let item = Item {
            rand: Some((0, 0)),
            packet: Some(vec![1, 2]),
            ..Item::default()
        };
        assert_eq!(NoiseCfg::default().build_packet(&item), vec![1, 2]);
        // 无 rand 时用 packet；都没有则空。
        let item = Item {
            packet: Some(vec![9]),
            ..Item::default()
        };
        assert_eq!(NoiseCfg::default().build_packet(&item), vec![9]);
        assert!(NoiseCfg::default()
            .build_packet(&Item::default())
            .is_empty());
    }
}
