//! `.pb`（protobuf）配置文件的解码与 `-test` 期结构校验（批次 361）。
//!
//! 官方的 pb 通路与本项目的 JSON 通路完全不同：`core.LoadConfig` 认出 protobuf 后
//! 直接 `proto.Unmarshal` 进 `core.Config`，**不走** `infra/conf` 的 `Build()`，
//! 真正的校验发生在 `core.New(c)` 创建各 feature 时。因此这里不做 JSON 语义检查，
//! 只复刻官方在创建期会先撞上的两类错误：
//!
//! 1. 反序列化失败：`proto: cannot parse invalid wire-format data`；
//! 2. 类型 id 在注册表里查不到：`proto:<NBSP>not found`（NBSP 是官方 `proto` 包
//!    错误文案里的 `\u{00a0}`），入站/出站的 stream 设置会再套一层
//!    `app/proxyman/inbound: failed to parse stream config` /
//!    `app/proxyman/outbound: failed to parse stream settings`。
//!
//! 传输的 `protocol_name` 在 `-test` 期**不校验**（实测官方把未知协议名当
//! `Configuration OK.`，监听器是懒创建的），所以这里也不查。

/// 官方注册过的全部配置类型（`common.RegisterConfig` 的 51 个，含 headers 子包）。
pub const REGISTERED: &[&str] = &[
    "xray.app.commander.Config",
    "xray.app.commander.ReflectionConfig",
    "xray.app.dispatcher.Config",
    "xray.app.dns.Config",
    "xray.app.dns.fakedns.FakeDnsPool",
    "xray.app.dns.fakedns.FakeDnsPoolMulti",
    "xray.app.geodata.Config",
    "xray.app.log.Config",
    "xray.app.log.command.Config",
    "xray.app.metrics.Config",
    "xray.app.policy.Config",
    "xray.app.proxyman.InboundConfig",
    "xray.app.proxyman.OutboundConfig",
    "xray.app.proxyman.command.Config",
    "xray.app.reverse.Config",
    "xray.app.router.Config",
    "xray.app.router.command.Config",
    "xray.app.stats.Config",
    "xray.app.stats.command.Config",
    "xray.app.version.Config",
    "xray.core.InboundHandlerConfig",
    "xray.core.OutboundHandlerConfig",
    "xray.core.app.observatory.Config",
    "xray.core.app.observatory.burst.Config",
    "xray.core.app.observatory.command.Config",
    "xray.proxy.blackhole.Config",
    "xray.proxy.dns.Config",
    "xray.proxy.dokodemo.Config",
    "xray.proxy.freedom.Config",
    "xray.proxy.http.ClientConfig",
    "xray.proxy.http.ServerConfig",
    "xray.proxy.hysteria.ClientConfig",
    "xray.proxy.hysteria.ServerConfig",
    "xray.proxy.loopback.Config",
    "xray.proxy.masque.ClientConfig",
    "xray.proxy.masque.ServerConfig",
    "xray.proxy.shadowsocks.ClientConfig",
    "xray.proxy.shadowsocks.ServerConfig",
    "xray.proxy.shadowsocks_2022.ClientConfig",
    "xray.proxy.shadowsocks_2022.MultiUserServerConfig",
    "xray.proxy.shadowsocks_2022.RelayServerConfig",
    "xray.proxy.shadowsocks_2022.ServerConfig",
    "xray.proxy.socks.ClientConfig",
    "xray.proxy.socks.ServerConfig",
    "xray.proxy.trojan.ClientConfig",
    "xray.proxy.trojan.ServerConfig",
    "xray.proxy.tun.Config",
    "xray.proxy.vless.inbound.Config",
    "xray.proxy.vless.outbound.Config",
    "xray.proxy.vmess.inbound.Config",
    "xray.proxy.vmess.outbound.Config",
    "xray.proxy.wireguard.DeviceConfig",
    "xray.transport.internet.headers.http.Config",
    "xray.transport.internet.headers.noop.Config",
    "xray.transport.internet.headers.noop.ConnectionConfig",
];

/// 官方 `proto` 包的未注册类型文案：`proto:` + NBSP + `not found`。
pub const NOT_FOUND: &str = "proto:\u{00a0}not found";
/// 这些「服务端/入站」配置被放进 outbound 时，官方类型断言失败：
/// `app/proxyman/outbound: not an outbound handler`（实测 socks/http/ss/trojan/tun/vless·vmess inbound；
/// hysteria/masque/ss2022 的 ServerConfig 会先在自身 Build 里报别的错，不在此列）。
pub const NOT_OUTBOUND: &[&str] = &[
    "xray.proxy.socks.ServerConfig",
    "xray.proxy.http.ServerConfig",
    "xray.proxy.shadowsocks.ServerConfig",
    "xray.proxy.trojan.ServerConfig",
    "xray.proxy.tun.Config",
    "xray.proxy.vless.inbound.Config",
    "xray.proxy.vmess.inbound.Config",
];
/// 官方 wire 解码失败文案。
pub const WIRE_ERROR: &str = "proto:\u{00a0}cannot parse invalid wire-format data";

pub fn is_registered(id: &str) -> bool {
    REGISTERED.contains(&id)
}

// ---------------------------------------------------------------- wire 读取

#[derive(Clone, Debug)]
enum Raw {
    Varint(u64),
    Bytes(Vec<u8>),
    Fixed32,
    Fixed64,
}

fn read_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let mut v: u64 = 0;
    let mut shift = 0u32;
    loop {
        let b = *buf.get(*pos)?;
        *pos += 1;
        v |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            return Some(v);
        }
        shift += 7;
        if shift >= 64 {
            return None;
        }
    }
}

/// 把一条消息拆成 `(字段号, 值)` 序列；遇到非法 wire 类型返回 `None`。
fn fields(buf: &[u8]) -> Option<Vec<(u32, Raw)>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < buf.len() {
        let key = read_varint(buf, &mut pos)?;
        let num = (key >> 3) as u32;
        if num == 0 {
            return None;
        }
        match key & 7 {
            0 => out.push((num, Raw::Varint(read_varint(buf, &mut pos)?))),
            1 => {
                if pos + 8 > buf.len() {
                    return None;
                }
                pos += 8;
                out.push((num, Raw::Fixed64));
            }
            2 => {
                let len = read_varint(buf, &mut pos)? as usize;
                if pos + len > buf.len() {
                    return None;
                }
                out.push((num, Raw::Bytes(buf[pos..pos + len].to_vec())));
                pos += len;
            }
            5 => {
                if pos + 4 > buf.len() {
                    return None;
                }
                pos += 4;
                out.push((num, Raw::Fixed32));
            }
            _ => return None,
        }
    }
    Some(out)
}

fn get_bytes(fs: &[(u32, Raw)], num: u32) -> Option<&[u8]> {
    fs.iter().rev().find_map(|(n, v)| match (n, v) {
        (n, Raw::Bytes(b)) if *n == num => Some(b.as_slice()),
        _ => None,
    })
}

fn all_bytes(fs: &[(u32, Raw)], num: u32) -> Vec<&[u8]> {
    fs.iter()
        .filter_map(|(n, v)| match (n, v) {
            (n, Raw::Bytes(b)) if *n == num => Some(b.as_slice()),
            _ => None,
        })
        .collect()
}

fn get_str(fs: &[(u32, Raw)], num: u32) -> Option<String> {
    get_bytes(fs, num).map(|b| String::from_utf8_lossy(b).into_owned())
}

// ---------------------------------------------------------------- 结构

#[derive(Default)]
struct Typed {
    id: String,
    value: Vec<u8>,
}

/// `xray.common.serial.TypedMessage`：1 = type（string），2 = value（bytes）。
fn parse_typed(buf: &[u8]) -> Option<Typed> {
    let fs = fields(buf)?;
    Some(Typed {
        id: get_str(&fs, 1).unwrap_or_default(),
        value: get_bytes(&fs, 2).unwrap_or_default().to_vec(),
    })
}

#[derive(Default)]
struct Stream {
    transports: Vec<Typed>,
    security_type: String,
    security: Vec<Typed>,
}

impl Stream {
    fn is_empty(&self) -> bool {
        self.transports.is_empty() && self.security.is_empty() && self.security_type.is_empty()
    }
}

/// `xray.transport.internet.StreamConfig`：2 = transport_settings（rep），
/// 3 = security_type，4 = security_settings（rep）。
fn parse_stream(buf: &[u8]) -> Option<Stream> {
    let fs = fields(buf)?;
    let mut s = Stream::default();
    for t in all_bytes(&fs, 2) {
        // `xray.transport.internet.TransportConfig`：2 = settings，3 = protocol_name
        let tfs = fields(t)?;
        if let Some(raw) = get_bytes(&tfs, 2) {
            s.transports.push(parse_typed(raw)?);
        } else {
            s.transports.push(Typed::default());
        }
    }
    s.security_type = get_str(&fs, 3).unwrap_or_default();
    for t in all_bytes(&fs, 4) {
        s.security.push(parse_typed(t)?);
    }
    Some(s)
}

struct Handler {
    proxy: Typed,
    stream: Stream,
}

#[derive(Default)]
struct PbConfig {
    inbounds: Vec<Handler>,
    outbounds: Vec<Handler>,
    apps: Vec<Typed>,
    extensions: Vec<Typed>,
}

impl PbConfig {
    fn parse(buf: &[u8]) -> Option<PbConfig> {
        let fs = fields(buf)?;
        let mut c = PbConfig::default();
        for raw in all_bytes(&fs, 1) {
            c.inbounds.push(parse_handler(raw, 2)?);
        }
        for raw in all_bytes(&fs, 2) {
            c.outbounds.push(parse_handler(raw, 2)?);
        }
        for raw in all_bytes(&fs, 4) {
            c.apps.push(parse_typed(raw)?);
        }
        for raw in all_bytes(&fs, 6) {
            c.extensions.push(parse_typed(raw)?);
        }
        Some(c)
    }
}

/// `InboundHandlerConfig` / `OutboundHandlerConfig`：1 = tag，2 = receiver/sender，3 = proxy。
fn parse_handler(buf: &[u8], stream_field: u32) -> Option<Handler> {
    let fs = fields(buf)?;
    let proxy = match get_bytes(&fs, 3) {
        Some(raw) => parse_typed(raw)?,
        None => Typed::default(),
    };
    let mut stream = Stream::default();
    if let Some(raw) = get_bytes(&fs, stream_field) {
        // 字段本身是 `TypedMessage`（type = ReceiverConfig / SenderConfig），
        // 真正的 stream_settings 在它的 value 里：`ReceiverConfig` 是 3，`SenderConfig` 是 2。
        let container = parse_typed(raw)?;
        let field = if container.id == "xray.app.proxyman.ReceiverConfig" {
            3
        } else {
            2
        };
        let cfs = fields(&container.value)?;
        if let Some(sc) = get_bytes(&cfs, field) {
            stream = parse_stream(sc)?;
        }
    }
    Some(Handler { proxy, stream })
}

// ---------------------------------------------------------------- 对外

/// 校验结果：解码失败与创建期失败走不同的错误链前缀。
pub enum PbError {
    /// `failed to load config files: [..] > proto: cannot parse invalid wire-format data`
    Decode,
    /// `failed to create server > …`
    Create(String),
}

fn check_stream(h: &Handler, who: &str) -> Result<(), PbError> {
    if h.stream.is_empty() {
        return Ok(());
    }
    let wrap = |msg: String| PbError::Create(format!("{who} > {msg}"));
    for t in &h.stream.transports {
        if !t.id.is_empty() && !crate::pbjson::schema_has(&t.id) {
            return Err(wrap(NOT_FOUND.to_string()));
        }
    }
    if !h.stream.security_type.is_empty() && !crate::pbjson::schema_has(&h.stream.security_type) {
        return Err(wrap(NOT_FOUND.to_string()));
    }
    // `security_settings` 里的 typed 类型名**不校验**：官方按 `security_type`
    // 决定安全实现，settings 的类型名只作提示（实测改坏它仍是 `Configuration OK.`）。
    Ok(())
}

/// 校验 `.pb` 配置字节；错误文案已按官方链路拼好（不含 `main: failed to …` 外层）。
pub fn check(bytes: &[u8]) -> Result<(), PbError> {
    let cfg = PbConfig::parse(bytes).ok_or(PbError::Decode)?;
    // 官方 `core.New` 先建 app（含 extension），再建 proxyman 的 handler。
    for t in cfg.apps.iter().chain(cfg.extensions.iter()) {
        if !t.id.is_empty() && !is_registered(&t.id) {
            return Err(PbError::Create(NOT_FOUND.to_string()));
        }
    }
    // 依赖解析：官方 `core.New` 建 feature 时先做拓扑排序，proxyman 的 app 声明依赖
    // dispatcher，一个 proxyman app 都没有时报这条（只缺其中一个时官方是 nil deref
    // panic，不在对齐范围内）。
    let has_proxyman = cfg.apps.iter().any(|a| {
        a.id == "xray.app.proxyman.InboundConfig" || a.id == "xray.app.proxyman.OutboundConfig"
    });
    if !has_proxyman
        && !cfg.apps.is_empty()
        && (!cfg.inbounds.is_empty() || !cfg.outbounds.is_empty())
    {
        return Err(PbError::Create(
            "core: not all dependencies are resolved.".to_string(),
        ));
    }
    for h in &cfg.inbounds {
        if !h.proxy.id.is_empty() && !crate::pbjson::schema_has(&h.proxy.id) {
            // 26.12.22 实测：未注册的入站 proxy 类型不再落到 `proto:` 文案，而是
            // `core.New` 建 feature 时按类型名报 unsupported。
            return Err(PbError::Create(format!(
                "core: unsupported inbound proxy configuration: {}",
                h.proxy.id
            )));
        }
        check_stream(h, "app/proxyman/inbound: failed to parse stream config")?;
    }
    for h in &cfg.outbounds {
        if !h.proxy.id.is_empty() && !crate::pbjson::schema_has(&h.proxy.id) {
            return Err(PbError::Create(NOT_FOUND.to_string()));
        }
        // 把「服务端/入站」配置当成出站 handler：官方在建 proxy 时类型断言失败，
        // 这条比 stream settings 的校验更早（实测）。
        if NOT_OUTBOUND.contains(&h.proxy.id.as_str()) {
            return Err(PbError::Create(
                "app/proxyman/outbound: not an outbound handler".to_string(),
            ));
        }
        check_stream(h, "app/proxyman/outbound: failed to parse stream settings")?;
    }
    Ok(())
}

/// 官方 `LoadConfig` 的「只允许一个 protobuf 文件」分支。
pub fn only_one_error() -> String {
    "core: Only one protobuf config file is allowed".to_string()
}

/// 复刻 Go `os.Open` 的错误文案（`open <path>: no such file or directory`）。
pub fn open_error(path: &str, e: &std::io::Error) -> String {
    let reason = match e.kind() {
        std::io::ErrorKind::NotFound => "no such file or directory".to_string(),
        std::io::ErrorKind::PermissionDenied => "permission denied".to_string(),
        _ => e.to_string(),
    };
    format!("open {path}: {reason}")
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---------- 线格式编码小工具（测试侧手工拼 protobuf） ----------

    fn varint(mut v: u64) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let b = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                out.push(b);
                return out;
            }
            out.push(b | 0x80);
        }
    }

    fn tag(num: u32, wire: u8) -> Vec<u8> {
        varint(((num as u64) << 3) | wire as u64)
    }

    fn field_varint(num: u32, v: u64) -> Vec<u8> {
        let mut out = tag(num, 0);
        out.extend_from_slice(&varint(v));
        out
    }

    fn field_bytes(num: u32, payload: &[u8]) -> Vec<u8> {
        let mut out = tag(num, 2);
        out.extend_from_slice(&varint(payload.len() as u64));
        out.extend_from_slice(payload);
        out
    }

    fn field_fixed64(num: u32, v: u64) -> Vec<u8> {
        let mut out = tag(num, 1);
        out.extend_from_slice(&v.to_le_bytes());
        out
    }

    fn field_fixed32(num: u32, v: u32) -> Vec<u8> {
        let mut out = tag(num, 5);
        out.extend_from_slice(&v.to_le_bytes());
        out
    }

    fn typed(id: &str, value: &[u8]) -> Vec<u8> {
        let mut out = field_bytes(1, id.as_bytes());
        out.extend_from_slice(&field_bytes(2, value));
        out
    }

    // ---------- read_varint ----------

    #[test]
    fn read_varint_basic_values() {
        for (bytes, want) in [
            (vec![0x00], 0u64),
            (vec![0x01], 1),
            (vec![0x7f], 127),
            (vec![0x80, 0x01], 128),
            (
                vec![0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01],
                u64::MAX,
            ),
        ] {
            let mut pos = 0;
            assert_eq!(read_varint(&bytes, &mut pos), Some(want));
            assert_eq!(pos, bytes.len());
        }
    }

    #[test]
    fn read_varint_advances_pos_and_stops_at_terminator() {
        let buf = [0x05, 0x09];
        let mut pos = 0;
        assert_eq!(read_varint(&buf, &mut pos), Some(5));
        assert_eq!(pos, 1);
        assert_eq!(read_varint(&buf, &mut pos), Some(9));
        assert_eq!(pos, 2);
    }

    #[test]
    fn read_varint_truncated_returns_none() {
        let mut pos = 0;
        assert_eq!(read_varint(&[0x80], &mut pos), None); // 续位但无后续字节
        let mut pos2 = 0;
        assert_eq!(read_varint(&[], &mut pos2), None); // 空缓冲
    }

    #[test]
    fn read_varint_too_many_bytes_returns_none() {
        // 第 10 个字节仍带续位，shift 达到 64 → 拒绝。
        let buf = [0x80u8; 10];
        let mut pos = 0;
        assert_eq!(read_varint(&buf, &mut pos), None);
    }

    // ---------- fields 拆分 ----------

    #[test]
    fn fields_all_wire_types() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&field_varint(1, 42));
        buf.extend_from_slice(&field_fixed64(2, 0x1122_3344_5566_7788));
        buf.extend_from_slice(&field_bytes(3, b"hi"));
        buf.extend_from_slice(&field_fixed32(4, 0xdead_beef));
        let fs = fields(&buf).unwrap();
        assert_eq!(fs.len(), 4);
        assert!(matches!(&fs[0], (1, Raw::Varint(42))));
        assert!(matches!(&fs[1], (2, Raw::Fixed64)));
        match &fs[2] {
            (3, Raw::Bytes(b)) => assert_eq!(b, b"hi"),
            other => panic!("期望 field3 Bytes(hi)，实际 {other:?}"),
        }
        assert!(matches!(&fs[3], (4, Raw::Fixed32)));
    }

    #[test]
    fn fields_empty_buf_is_empty_vec() {
        assert_eq!(fields(&[]).unwrap().len(), 0);
    }

    #[test]
    fn fields_reject_unknown_wire_type() {
        // wire type 3（start group，已废弃）→ None。
        let buf = tag(1, 3);
        assert!(fields(&buf).is_none());
    }

    #[test]
    fn fields_reject_field_number_zero() {
        let buf = field_varint(0, 1);
        assert!(fields(&buf).is_none());
    }

    #[test]
    fn fields_reject_truncated_payloads() {
        // varint 值缺字节
        assert!(fields(&[0x08, 0x80]).is_none());
        // fixed64 缺字节
        assert!(fields(&tag(1, 1)).is_none());
        // fixed32 缺字节
        assert!(fields(&tag(1, 5)).is_none());
        // length-delimited 声明长度超出缓冲
        let mut bad = tag(3, 2);
        bad.extend_from_slice(&varint(100));
        bad.extend_from_slice(b"short");
        assert!(fields(&bad).is_none());
    }

    // ---------- get_bytes / all_bytes / get_str ----------

    #[test]
    fn get_bytes_returns_last_occurrence_and_ignores_other_types() {
        let fs = vec![
            (1u32, Raw::Bytes(b"first".to_vec())),
            (1u32, Raw::Varint(9)),
            (1u32, Raw::Bytes(b"last".to_vec())),
            (2u32, Raw::Bytes(b"other".to_vec())),
        ];
        assert_eq!(get_bytes(&fs, 1), Some(b"last".as_slice()));
        assert_eq!(get_bytes(&fs, 2), Some(b"other".as_slice()));
        assert_eq!(get_bytes(&fs, 9), None);
    }

    #[test]
    fn all_bytes_preserves_order_and_filters() {
        let fs = vec![
            (1u32, Raw::Bytes(b"a".to_vec())),
            (2u32, Raw::Bytes(b"x".to_vec())),
            (1u32, Raw::Bytes(b"b".to_vec())),
            (1u32, Raw::Fixed32),
        ];
        let all = all_bytes(&fs, 1);
        assert_eq!(all, vec![b"a".as_slice(), b"b".as_slice()]);
        assert!(all_bytes(&fs, 3).is_empty());
    }

    #[test]
    fn get_str_lossy_utf8() {
        let fs = vec![(1u32, Raw::Bytes(vec![0xff, 0xfe]))];
        // 非法 UTF-8 走 lossy，不 panic。
        assert_eq!(get_str(&fs, 1).unwrap().chars().count(), 2);
        assert_eq!(get_str(&fs, 9), None);
    }

    // ---------- parse_typed / parse_stream / parse_handler / PbConfig::parse ----------

    #[test]
    fn parse_typed_full_and_defaults() {
        let raw = typed("xray.proxy.freedom.Config", &[1, 2, 3]);
        let t = parse_typed(&raw).unwrap();
        assert_eq!(t.id, "xray.proxy.freedom.Config");
        assert_eq!(t.value, vec![1, 2, 3]);

        // 空消息 → 空 id/value，不报错。
        let empty = parse_typed(&[]).unwrap();
        assert!(empty.id.is_empty());
        assert!(empty.value.is_empty());
    }

    #[test]
    fn parse_stream_transports_security_and_type() {
        // transport_settings(field2) 是 TransportConfig：其 field2=settings(Typed)。
        let transport_inner = typed("xray.transport.internet.TCPConfig", &[]);
        let transport = field_bytes(2, &transport_inner);
        let mut stream = field_bytes(2, &transport);
        stream.extend_from_slice(&field_bytes(3, b"tls")); // security_type
        let sec = typed("xray.transport.internet.TLSConfig", &[9]);
        stream.extend_from_slice(&field_bytes(4, &sec)); // security_settings

        let s = parse_stream(&stream).unwrap();
        assert_eq!(s.transports.len(), 1);
        assert_eq!(s.transports[0].id, "xray.transport.internet.TCPConfig");
        assert_eq!(s.security_type, "tls");
        assert_eq!(s.security.len(), 1);
        assert_eq!(s.security[0].id, "xray.transport.internet.TLSConfig");
        assert!(!s.is_empty());
    }

    #[test]
    fn parse_stream_empty_is_empty() {
        let s = parse_stream(&[]).unwrap();
        assert!(s.is_empty());
        assert!(s.transports.is_empty() && s.security.is_empty() && s.security_type.is_empty());
    }

    #[test]
    fn parse_handler_inbound_uses_receiver_field3() {
        // 三层嵌套：handler.field2 = ReceiverConfig(TypedMessage)，其 value.field3 = StreamConfig。
        let stream = field_bytes(3, b"tls"); // StreamConfig.security_type
        let receiver_cfg = field_bytes(3, &stream); // ReceiverConfig.field3 = stream_settings
        let receiver = typed("xray.app.proxyman.ReceiverConfig", &receiver_cfg);
        let mut h = field_bytes(2, &receiver); // handler 的 field2 = receiver/sender
        h.extend_from_slice(&field_bytes(
            3,
            &typed("xray.proxy.socks.ClientConfig", &[]),
        ));
        let handler = parse_handler(&h, 2).unwrap();
        assert_eq!(handler.proxy.id, "xray.proxy.socks.ClientConfig");
        assert_eq!(handler.stream.security_type, "tls");
    }

    #[test]
    fn parse_handler_outbound_uses_sender_field2() {
        // SenderConfig 的 stream_settings 在 field2（与 Receiver 的 field3 不同）。
        let stream = field_bytes(3, b"tls");
        let sender_cfg = field_bytes(2, &stream); // SenderConfig.field2 = stream_settings
        let sender = typed("xray.app.proxyman.SenderConfig", &sender_cfg);
        let h = field_bytes(2, &sender);
        let handler = parse_handler(&h, 2).unwrap();
        assert_eq!(handler.stream.security_type, "tls");
    }

    #[test]
    fn parse_handler_without_proxy_defaults() {
        let handler = parse_handler(&[], 2).unwrap();
        assert!(handler.proxy.id.is_empty());
        assert!(handler.stream.is_empty());
    }

    #[test]
    fn pbconfig_parse_inbounds_outbounds_apps_extensions() {
        let inbound = field_bytes(2, &typed("xray.app.proxyman.ReceiverConfig", &[]));
        let outbound = field_bytes(2, &typed("xray.app.proxyman.SenderConfig", &[]));
        let app = typed("xray.app.dispatcher.Config", &[]);
        let ext = typed("xray.app.log.Config", &[]);

        let mut cfg = Vec::new();
        cfg.extend_from_slice(&field_bytes(1, &inbound)); // inbounds
        cfg.extend_from_slice(&field_bytes(2, &outbound)); // outbounds
        cfg.extend_from_slice(&field_bytes(4, &app)); // apps
        cfg.extend_from_slice(&field_bytes(6, &ext)); // extensions

        let parsed = PbConfig::parse(&cfg).unwrap();
        assert_eq!(parsed.inbounds.len(), 1);
        assert_eq!(parsed.outbounds.len(), 1);
        assert_eq!(parsed.apps.len(), 1);
        assert_eq!(parsed.extensions.len(), 1);
        assert_eq!(parsed.apps[0].id, "xray.app.dispatcher.Config");
        assert_eq!(parsed.extensions[0].id, "xray.app.log.Config");
    }

    #[test]
    fn pbconfig_parse_rejects_bad_wire() {
        assert!(PbConfig::parse(&[0x08, 0x80]).is_none());
    }

    // ---------- check 对外校验 ----------

    /// 构造一个只含指定 app 类型的顶层配置（无 handler）。
    fn config_with_apps(app_ids: &[&str]) -> Vec<u8> {
        let mut cfg = Vec::new();
        for id in app_ids {
            cfg.extend_from_slice(&field_bytes(4, &typed(id, &[])));
        }
        cfg
    }

    #[test]
    fn check_empty_config_ok() {
        assert!(check(&[]).is_ok());
    }

    #[test]
    fn check_valid_registered_apps_ok() {
        let cfg = config_with_apps(&[
            "xray.app.dispatcher.Config",
            "xray.app.dns.Config",
            "xray.app.log.Config",
        ]);
        assert!(check(&cfg).is_ok());
    }

    #[test]
    fn check_unregistered_app_returns_create_not_found() {
        let cfg = config_with_apps(&["xray.app.notreal.Config"]);
        let err = check(&cfg).unwrap_err();
        match err {
            PbError::Create(msg) => assert_eq!(msg, NOT_FOUND),
            PbError::Decode => panic!("应为 Create 错误"),
        }
    }

    #[test]
    fn check_invalid_wire_returns_decode() {
        let err = check(&[0x0a, 0x05, 0x00]).unwrap_err(); // length 声明 5 但只有 1 字节
        assert!(matches!(err, PbError::Decode));
    }

    #[test]
    fn check_dependency_unresolved_when_handlers_without_proxyman() {
        // 有 inbound handler、有 app（非 proxyman），但没有 proxyman app → 依赖未解析。
        let inbound = field_bytes(2, &typed("xray.app.proxyman.ReceiverConfig", &[]));
        let mut cfg = config_with_apps(&["xray.app.dns.Config"]);
        cfg.extend_from_slice(&field_bytes(1, &inbound));
        let err = check(&cfg).unwrap_err();
        match err {
            PbError::Create(msg) => {
                assert!(msg.contains("not all dependencies are resolved"), "{msg}")
            }
            PbError::Decode => panic!("应为 Create 错误"),
        }
    }

    #[test]
    fn check_inbound_unknown_proxy_reports_unsupported() {
        // 26.12.22：官方 `core.New` 建 proxyman 时按类型名报 unsupported（不再是 `proto:` 文案）。
        let inbound = field_bytes(3, &typed("xray.proxy.fake.Config", &[]));
        let mut cfg = Vec::new();
        cfg.extend_from_slice(&field_bytes(1, &inbound));
        let err = check(&cfg).unwrap_err();
        match err {
            PbError::Create(msg) => assert_eq!(
                msg,
                "core: unsupported inbound proxy configuration: xray.proxy.fake.Config"
            ),
            PbError::Decode => panic!("应为 Create 错误"),
        }
    }

    #[test]
    fn check_outbound_server_type_rejected_before_stream() {
        // socks.ServerConfig 属于 NOT_OUTBOUND，应先报「not an outbound handler」。
        let outbound = field_bytes(3, &typed("xray.proxy.socks.ServerConfig", &[]));
        let mut cfg = Vec::new();
        cfg.extend_from_slice(&field_bytes(2, &outbound));
        let err = check(&cfg).unwrap_err();
        match err {
            PbError::Create(msg) => {
                assert!(
                    msg.contains("app/proxyman/outbound: not an outbound handler"),
                    "{msg}"
                );
            }
            PbError::Decode => panic!("应为 Create 错误"),
        }
    }

    #[test]
    fn check_inbound_stream_unknown_transport_wrapped() {
        // inbound handler 带 stream，transport 的 typed id 不在 schema → 套 inbound 前缀。
        // 层级：StreamConfig.field2 = TransportConfig，TransportConfig.field2 = settings TypedMessage。
        let transport_settings = typed("xray.transport.internet.FakeTransport", &[]);
        let transport_config = field_bytes(2, &transport_settings);
        let stream = field_bytes(2, &transport_config);
        let receiver_cfg = field_bytes(3, &stream); // ReceiverConfig.field3
        let receiver = typed("xray.app.proxyman.ReceiverConfig", &receiver_cfg);
        let inbound = field_bytes(2, &receiver);
        let mut cfg = Vec::new();
        cfg.extend_from_slice(&field_bytes(1, &inbound));
        let err = check(&cfg).unwrap_err();
        match err {
            PbError::Create(msg) => {
                assert!(
                    msg.starts_with("app/proxyman/inbound: failed to parse stream config"),
                    "{msg}"
                );
                assert!(msg.contains(NOT_FOUND), "{msg}");
            }
            PbError::Decode => panic!("应为 Create 错误"),
        }
    }

    #[test]
    fn check_outbound_stream_unknown_security_type_wrapped() {
        // outbound handler 的 security_type 未知 → 套 outbound 前缀。
        let stream = field_bytes(3, b"fake-security"); // StreamConfig.security_type
        let sender_cfg = field_bytes(2, &stream); // SenderConfig.field2
        let sender = typed("xray.app.proxyman.SenderConfig", &sender_cfg);
        let outbound = field_bytes(2, &sender);
        let mut cfg = Vec::new();
        cfg.extend_from_slice(&field_bytes(2, &outbound));
        let err = check(&cfg).unwrap_err();
        match err {
            PbError::Create(msg) => {
                assert!(
                    msg.starts_with("app/proxyman/outbound: failed to parse stream settings"),
                    "{msg}"
                );
                assert!(msg.contains(NOT_FOUND), "{msg}");
            }
            PbError::Decode => panic!("应为 Create 错误"),
        }
    }

    #[test]
    fn check_security_settings_typed_name_not_validated() {
        // security_settings(field4) 内的 typed id 即使未知也不报错（官方按 security_type 决定实现）；
        // security_type 留空以跳过类型名校验，proxy 用合法的 socks.ClientConfig。
        let sec = typed("xray.transport.internet.FakeSecuritySettings", &[]);
        let stream = field_bytes(4, &sec); // StreamConfig.field4 security_settings
        let sender_cfg = field_bytes(2, &stream); // SenderConfig.field2
        let sender = typed("xray.app.proxyman.SenderConfig", &sender_cfg);
        let mut handler = field_bytes(2, &sender);
        handler.extend_from_slice(&field_bytes(
            3,
            &typed("xray.proxy.socks.ClientConfig", &[]),
        ));
        let mut cfg = Vec::new();
        cfg.extend_from_slice(&field_bytes(2, &handler));
        assert!(check(&cfg).is_ok());
    }

    // ---------- 文案辅助 ----------

    #[test]
    fn only_one_error_text() {
        assert_eq!(
            only_one_error(),
            "core: Only one protobuf config file is allowed"
        );
    }

    #[test]
    fn open_error_matches_os_kinds() {
        let nf = std::io::Error::from(std::io::ErrorKind::NotFound);
        assert_eq!(
            open_error("/tmp/x.pb", &nf),
            "open /tmp/x.pb: no such file or directory"
        );

        let perm = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        assert_eq!(
            open_error("/tmp/y.pb", &perm),
            "open /tmp/y.pb: permission denied"
        );

        let other = std::io::Error::from(std::io::ErrorKind::AlreadyExists);
        let msg = open_error("/tmp/z.pb", &other);
        assert!(msg.starts_with("open /tmp/z.pb: "));
        assert!(!msg.contains("no such file"));
    }

    #[test]
    fn registered_list_covers_known_types() {
        assert!(is_registered("xray.app.proxyman.InboundConfig"));
        assert!(is_registered("xray.proxy.vless.outbound.Config"));
        assert!(!is_registered("xray.proxy.fake.Config"));
        // 注册表不应有重复项，且覆盖注释所述的 51 个以上（含 headers 子包）。
        assert!(REGISTERED.len() >= 51);
        let mut dedup = REGISTERED.to_vec();
        dedup.sort_unstable();
        dedup.dedup();
        assert_eq!(dedup.len(), REGISTERED.len(), "REGISTERED 存在重复类型");
    }
}

// ================================================================ pb 配置 stream 校验（BK-3）

#[cfg(test)]
mod pbconfig_stream_check_tests {
    use super::*;

    fn typed(id: &str) -> Typed {
        Typed {
            id: id.to_string(),
            value: Vec::new(),
        }
    }

    fn handler(transports: Vec<Typed>, security_type: &str) -> Handler {
        Handler {
            proxy: typed(""),
            stream: Stream {
                transports,
                security_type: security_type.to_string(),
                security: Vec::new(),
            },
        }
    }

    fn create_msg(err: PbError) -> String {
        match err {
            PbError::Create(m) => m,
            PbError::Decode => panic!("期望 Create 错误，实际 Decode"),
        }
    }

    #[test]
    fn empty_stream_passes() {
        assert!(check_stream(&handler(Vec::new(), ""), "inbound[0]").is_ok());
    }

    #[test]
    fn known_transport_and_security_pass() {
        assert!(
            crate::pbjson::schema_has("xray.transport.internet.raw.Config"),
            "tcp 传输必须在内嵌 schema 里"
        );
        assert!(crate::pbjson::schema_has(
            "xray.transport.internet.tls.Config"
        ));
        assert!(check_stream(
            &handler(
                vec![typed("xray.transport.internet.raw.Config")],
                "xray.transport.internet.tls.Config"
            ),
            "inbound[0]"
        )
        .is_ok());
    }

    #[test]
    fn unknown_transport_reports_create_error() {
        let msg = create_msg(
            check_stream(
                &handler(vec![typed("xray.transport.internet.bogus.Config")], ""),
                "inbound[0]",
            )
            .unwrap_err(),
        );
        assert_eq!(msg, format!("inbound[0] > {NOT_FOUND}"));
    }

    #[test]
    fn unknown_security_type_reports_create_error() {
        let msg = create_msg(
            check_stream(
                &handler(
                    vec![typed("xray.transport.internet.raw.Config")],
                    "xray.transport.internet.bogus.Security",
                ),
                "outbound[1]",
            )
            .unwrap_err(),
        );
        assert_eq!(msg, format!("outbound[1] > {NOT_FOUND}"));
    }

    #[test]
    fn empty_transport_id_is_skipped() {
        // 空 id 不参与校验（官方 TypedMessage 缺 type 时按零值跳过）。
        assert!(check_stream(&handler(vec![typed("")], ""), "inbound[0]").is_ok());
    }
}
