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
    REGISTERED.iter().any(|x| *x == id)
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

fn get_bytes<'a>(fs: &'a [(u32, Raw)], num: u32) -> Option<&'a [u8]> {
    fs.iter().rev().find_map(|(n, v)| match (n, v) {
        (n, Raw::Bytes(b)) if *n == num => Some(b.as_slice()),
        _ => None,
    })
}

fn all_bytes<'a>(fs: &'a [(u32, Raw)], num: u32) -> Vec<&'a [u8]> {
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
            return Err(PbError::Create(NOT_FOUND.to_string()));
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
