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
//! （KNOWN-DIFF #4）。噪声包用 `tokio::spawn` 发（quinn 的 `try_send` 是同步的，不能真睡），
//! 第一条同步发出去，其余按 delay 在后台按序发。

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
    rand: Option<(u64, u64)>,
    rand_range: Option<(u8, u8)>,
    packet: Option<Vec<u8>>,
    delay: (u64, u64),
    segments: Option<Vec<Seg>>,
}

/// 一份解析好的 noise 配置。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NoiseCfg {
    reset: (u64, u64),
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
        let Some(obj) = settings.and_then(|v| v.as_object()) else {
            return Err("noise: settings must be an object".to_string());
        };
        if let Some(script) = obj.get("script").and_then(|v| v.as_str()) {
            if !script.trim().is_empty() {
                return Err(
                    "failed to compile the noise script > rxray has no Lua runtime (KNOWN-DIFF #4)"
                        .to_string(),
                );
            }
        }
        let reset = match obj.get("reset") {
            Some(v) => clamp_range(crate::finalmask_udp::int32_range(v)?, "reset")?,
            None => (0, 0),
        };
        let mut items = Vec::new();
        if let Some(list) = obj.get("noise").and_then(|v| v.as_array()) {
            for raw in list {
                items.push(parse_item(raw)?);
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
                let mut buf = vec![0u8; rand_between(min, max) as usize];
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

fn clamp_range(r: (i64, i64), what: &str) -> Result<(u64, u64), String> {
    if r.0 < 0 || r.1 < 0 {
        return Err(format!("{what} must be non-negative"));
    }
    Ok((r.0 as u64, r.1.max(r.0) as u64))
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
        Some(v) => clamp_range(crate::finalmask_udp::int32_range(v)?, "delay")?,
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
        Some(v) => Some(clamp_range(crate::finalmask_udp::int32_range(v)?, "rand")?),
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
                let n = item
                    .as_i64()
                    .filter(|n| (0..=255).contains(n))
                    .ok_or_else(|| {
                        format!(
                            "json: cannot unmarshal number {} into .{i} of type uint8",
                            raw_number(item)
                        )
                    })?;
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
        let mut m = self.next.lock().unwrap();
        let due = match m.get(key) {
            None => true,
            Some(t) => now >= *t,
        };
        if due {
            let ttl = if self.cfg.reset.1 > 0 {
                rand_between(self.cfg.reset.0, self.cfg.reset.1)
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
            let delay = Duration::from_millis(rand_between(item.delay.0, item.delay.1));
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
}
