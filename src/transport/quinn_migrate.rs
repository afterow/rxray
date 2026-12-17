//! 可迁移的 QUIC UDP socket（quinn `AsyncUdpSocket` 自定义实现）。
//!
//! quinn 0.11 只提供「创建时绑定一次」的 socket，`finalmask.udp.udphop` 需要的
//! 「本地端口轮换 / 远端目标轮换」在长连接中途生效，因此这里用
//! `Endpoint::new_with_abstract_socket` 挂一个可热替换的 socket 实现：
//!
//! - `rebind()`：绑定新的本地端口（同地址族 `0.0.0.0:0` / `[::]:0`）并替换当前槽位；
//! - `set_target()`：切换发包目标地址（QUIC 连接 ID 不变，服务端按 NAT rebinding 处理）。
//!
//! 官方 udphop 的行为参考 `transport/internet/finalmask/udphop/conn.go`：
//! `remote` 在每次 hop 时随机选新目标，`local` 在每次 hop 时重新拨号换本地端口，
//! `remote_once` 只在首次拨号时随机一次。

use std::{
    fmt, io,
    net::SocketAddr,
    pin::Pin,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex, RwLock,
    },
    task::{Context, Poll, Waker},
    time::Duration,
};

use quinn::udp::{RecvMeta, Transmit, UdpSocketState};
use quinn::{AsyncUdpSocket, UdpPoller};
use tokio::io::Interest;

/// 一代 socket（每次 rebind 换成新的）。
struct Slot {
    io: tokio::net::UdpSocket,
    state: UdpSocketState,
}

impl Slot {
    fn bind(local: SocketAddr) -> io::Result<Slot> {
        let std_sock = std::net::UdpSocket::bind(local)?;
        crate::sockopt::apply_global_interface_socket(&std_sock)?;
        std_sock.set_nonblocking(true)?;
        let state = UdpSocketState::new((&std_sock).into())?;
        Ok(Slot {
            io: tokio::net::UdpSocket::from_std(std_sock)?,
            state,
        })
    }
}

pub struct MigratableUdpSocket {
    cur: RwLock<Arc<Slot>>,
    /// 当前绑定地址族（rebind 时沿用）。
    family: SocketAddr,
    /// 发包目标（remote hop 会改）。
    target: RwLock<SocketAddr>,
    /// 代际计数：rebind 后旧 socket 上注册的 waker 失效。
    generation: AtomicU64,
    /// 代际切换时待唤醒的任务。
    wakers: Mutex<Vec<Waker>>,
}

impl fmt::Debug for MigratableUdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let local = self.local_addr().map_err(|_| fmt::Error)?;
        let target = *self.target.read().map_err(|_| fmt::Error)?;
        f.debug_struct("MigratableUdpSocket")
            .field("local", &local)
            .field("target", &target)
            .field("generation", &self.generation.load(Ordering::Relaxed))
            .finish()
    }
}

impl MigratableUdpSocket {
    /// 绑定本地地址并设置初始目标。
    pub fn bind(local: SocketAddr, target: SocketAddr) -> io::Result<Arc<MigratableUdpSocket>> {
        let slot = Slot::bind(local)?;
        Ok(Arc::new(MigratableUdpSocket {
            cur: RwLock::new(Arc::new(slot)),
            family: local,
            target: RwLock::new(target),
            generation: AtomicU64::new(0),
            wakers: Mutex::new(Vec::new()),
        }))
    }

    fn slot(&self) -> Arc<Slot> {
        self.cur.read().expect("migratable socket poisoned").clone()
    }

    /// 重绑本地端口，返回新的本地地址。
    pub fn rebind(&self) -> io::Result<SocketAddr> {
        let local = if self.family.is_ipv4() {
            "0.0.0.0:0".parse().expect("static addr")
        } else {
            "[::]:0".parse().expect("static addr")
        };
        let slot = Arc::new(Slot::bind(local)?);
        let addr = slot.io.local_addr()?;
        {
            let mut guard = self.cur.write().expect("migratable socket poisoned");
            *guard = slot;
        }
        self.generation.fetch_add(1, Ordering::SeqCst);
        self.wake_all();
        Ok(addr)
    }

    pub fn set_target(&self, addr: SocketAddr) {
        if let Ok(mut guard) = self.target.write() {
            *guard = addr;
        }
    }

    pub fn target(&self) -> SocketAddr {
        *self.target.read().expect("migratable socket poisoned")
    }

    pub fn local_addr_of(&self) -> io::Result<SocketAddr> {
        self.slot().io.local_addr()
    }

    fn push_waker(&self, waker: &Waker) {
        if let Ok(mut list) = self.wakers.lock() {
            if list.len() > 1 {
                list.clear();
            }
            list.push(waker.clone());
        }
    }

    fn wake_all(&self) {
        let drained: Vec<Waker> = self
            .wakers
            .lock()
            .map(|mut l| std::mem::take(&mut *l))
            .unwrap_or_default();
        for w in drained {
            w.wake();
        }
    }
}

impl AsyncUdpSocket for MigratableUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(SocketPoller { sock: self })
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let slot = self.slot();
        let out = Transmit {
            destination: self.target(),
            ecn: transmit.ecn,
            contents: transmit.contents,
            segment_size: transmit.segment_size,
            src_ip: None,
        };
        slot.io.try_io(Interest::WRITABLE, || {
            slot.state.send((&slot.io).into(), &out)
        })
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.push_waker(cx.waker());
        for _ in 0..8 {
            let slot = self.slot();
            let gen = self.generation.load(Ordering::SeqCst);
            match slot.io.poll_recv_ready(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {
                    // 若期间发生了 rebind，直接换新 socket 重试，避免等旧 socket。
                    if gen != self.generation.load(Ordering::SeqCst) {
                        continue;
                    }
                    return Poll::Pending;
                }
            }
            match slot.io.try_io(Interest::READABLE, || {
                slot.state.recv((&slot.io).into(), bufs, meta)
            }) {
                Ok(n) => return Poll::Ready(Ok(n)),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.slot().io.local_addr()
    }
}

struct SocketPoller {
    sock: Arc<MigratableUdpSocket>,
}

impl fmt::Debug for SocketPoller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SocketPoller").finish()
    }
}

impl UdpPoller for SocketPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // 每次都取当前槽位：rebind 后旧的 send-ready 注册自动作废。
        self.sock.slot().io.poll_send_ready(cx)
    }
}

// ------------------------------------------------------------------ hop 控制

/// `finalmask.udp.udphop` 的配置（官方 `infra/conf.UDPHop` 的 JSON 视图，Build 后的形态）。
#[derive(Debug, Clone, Default)]
pub struct UdpHopSettings {
    pub local: bool,
    pub remote: bool,
    pub remote_once: bool,
    /// 官方 `interval` 缺省 30-30；`From < 5` 在 Build 期就拒。
    pub interval_min: i64,
    pub interval_max: i64,
    /// 已规范化为 `a.b.c.d/32` 或 `[v6]/128`。
    pub remote_ips: Vec<String>,
    pub remote_ports: Vec<u16>,
}

/// 官方 `Int32Range`：接受 `"10-20"`、`10`、`""`（→0）。
fn parse_range(v: Option<&serde_json::Value>) -> Result<(i64, i64), String> {
    let bad = || {
        "Invalid integer range, expected either string of form \"1-2\" or plain integer."
            .to_string()
    };
    match v {
        None | Some(serde_json::Value::Null) => Ok((0, 0)),
        Some(serde_json::Value::Number(n)) => {
            let x = n.as_i64().ok_or_else(bad)?;
            Ok((x, x))
        }
        Some(serde_json::Value::String(s)) => {
            if s.is_empty() {
                return Ok((0, 0));
            }
            if let Ok(x) = s.parse::<i64>() {
                return Ok((x, x));
            }
            // "-114-514" / "-1919--810" 需从第二个 '-' 切
            let split = if let Some(rest) = s.strip_prefix('-') {
                rest.split_once('-')
                    .map(|(a, b)| (format!("-{a}"), b.to_string()))
            } else {
                s.split_once('-')
                    .map(|(a, b)| (a.to_string(), b.to_string()))
            };
            if let Some((a, b)) = split {
                if let (Ok(l), Ok(r)) = (a.parse::<i64>(), b.parse::<i64>()) {
                    return Ok((l, r));
                }
            }
            Err(format!("invalid range string: {s}"))
        }
        Some(_) => Err(bad()),
    }
}

/// 官方 `PortList`：数字、`"80,443"`、`"1000-2000"`，或这些元素的数组。
fn parse_ports(v: Option<&serde_json::Value>) -> Result<Vec<u16>, String> {
    fn one(v: &serde_json::Value, out: &mut Vec<u16>) -> Result<(), String> {
        match v {
            serde_json::Value::Number(n) => {
                let p = n.as_u64().ok_or_else(|| "invalid port".to_string())?;
                out.push(u16::try_from(p).map_err(|_| format!("invalid port {p}"))?);
                Ok(())
            }
            serde_json::Value::String(s) => {
                for part in s.split(',') {
                    let part = part.trim();
                    if part.is_empty() {
                        continue;
                    }
                    if let Some((a, b)) = part.split_once('-') {
                        let a: u16 = a.parse().map_err(|_| format!("invalid port {part}"))?;
                        let b: u16 = b.parse().map_err(|_| format!("invalid port {part}"))?;
                        for p in a..=b {
                            out.push(p);
                        }
                    } else {
                        let p: u16 = part.parse().map_err(|_| format!("invalid port {part}"))?;
                        out.push(p);
                    }
                }
                Ok(())
            }
            serde_json::Value::Array(_) => {
                // 官方 `PortList` 只接受 string / number，数组会被 base 覆盖掉真实原因。
                Err(format!("invalid port: {}", v))
            }
            _ => Err("invalid port".to_string()),
        }
    }
    let mut out = Vec::new();
    if let Some(v) = v {
        if !v.is_null() {
            one(v, &mut out)?;
        }
    }
    Ok(out)
}

impl UdpHopSettings {
    /// 官方 `UDPHop.Build`：`mode` → `local/remote/remoteOnce`；`interval` 缺省 30-30 且 `From >= 5`；
    /// `remoteIPs` 必须是 prefix 或单地址（规范化为 `/32`、`/128`）。
    pub fn from_conf(settings: Option<&serde_json::Value>) -> Result<UdpHopSettings, String> {
        let empty = serde_json::Value::Object(serde_json::Map::new());
        let obj = match settings.unwrap_or(&empty) {
            serde_json::Value::Null => &empty,
            serde_json::Value::Object(_) => settings.unwrap(),
            _ => {
                return Err(
                    "json: cannot unmarshal value into Go value of type conf.UDPHop".to_string(),
                )
            }
        };
        let map = obj.as_object().expect("object");
        let (mut local, mut remote, mut remote_once) = (false, false, false);
        let mode = map.get("mode").and_then(|v| v.as_str()).unwrap_or("");
        for part in mode.split(',') {
            match part.to_lowercase().as_str() {
                "intervallocal" => local = true,
                "intervalremote" => remote = true,
                "perconnremote" => remote_once = true,
                other => return Err(format!("invalid mode {other}")),
            }
        }
        let (mut min, mut max) = parse_range(map.get("interval"))?;
        if min == 0 && max == 0 {
            min = 30;
            max = 30;
        }
        if min < 5 {
            return Err("interval must be at least 5".to_string());
        }
        let mut remote_ips = Vec::new();
        if let Some(ips) = map.get("remoteIPs") {
            if !ips.is_null() {
                let items = ips.as_array().ok_or_else(|| {
                    format!(
                        "json: cannot unmarshal {} into Go struct field UDPHop.remoteIPs of type []string",
                        crate::transport::hdr_custom_conf::json_kind_word(ips)
                    )
                })?;
                for (i, ip) in items.iter().enumerate() {
                    let s = ip.as_str().ok_or_else(|| {
                        format!(
                            "json: cannot unmarshal {} into UDPHop.remoteIPs.{i} of type string",
                            crate::transport::hdr_custom_conf::json_kind_word(ip)
                        )
                    })?;
                    let (addr, bits) = parse_prefix(s)?;
                    let max_bits = if addr.is_ipv4() { 32 } else { 128 };
                    let _ = max_bits;
                    remote_ips.push(format!("{addr}/{bits}"));
                }
            }
        }
        let remote_ports = parse_ports(map.get("remotePorts"))?;
        Ok(UdpHopSettings {
            local,
            remote,
            remote_once,
            interval_min: min,
            interval_max: max,
            remote_ips,
            remote_ports,
        })
    }
}

/// 从 finalmask 的 udp 链里取 udphop。
///
/// 官方口径（Xray 26.11.9 实测）：`-test` 不校验 udphop 条数，多条配置可通过；
/// 但运行期只支持客户端侧单条——服务端入站挂 udphop 启动即报 `udphop: client only`，
/// 客户端出站挂第二条在拨号期报 `incorrect index: 1 *udphop.Config`。
/// 本仓在链解析阶段遇到第二条即拒绝（见下方报错），与官方运行期限制等价，故不放宽。
pub fn from_mask_chain(
    chain: &[crate::config::MaskEntry],
) -> Result<Option<UdpHopSettings>, String> {
    let mut found: Option<UdpHopSettings> = None;
    for entry in chain {
        if entry.kind != "udphop" {
            continue;
        }
        if found.is_some() {
            // 仅补注释、不改报错文案：官方 `-test` 放行多条但运行期仅客户端单条
            // （服务端 `udphop: client only`；客户端第二条 `incorrect index: 1 *udphop.Config`），
            // 本仓在此提前拒绝，语义与官方运行期限制等价。
            return Err("finalmask: multiple udphop entries in one chain are not implemented (rxray supports one)".to_string());
        }
        found = Some(UdpHopSettings::from_conf(entry.settings.as_ref())?);
    }
    Ok(found)
}

fn rand_in(min: u64, max: u64) -> u64 {
    use rand::Rng;
    if max <= min {
        return min;
    }
    rand::thread_rng().gen_range(min..=max)
}

/// hop 运行时：持有可迁移 socket，按官方 `udpHopConn.run` 的定时器语义轮换。
#[derive(Clone)]
pub struct HopController {
    pub sock: Arc<MigratableUdpSocket>,
    pub settings: UdpHopSettings,
    pub remote_ips: Vec<(std::net::IpAddr, u8)>,
    pub remote_ports: Vec<u16>,
}

impl fmt::Debug for HopController {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HopController")
            .field("settings", &self.settings)
            .finish()
    }
}

/// 解析 `10.0.0.0/24` 形式的 prefix，返回（网络地址, 前缀位）。
fn parse_prefix(s: &str) -> Result<(std::net::IpAddr, u8), String> {
    if let Some((ip, bits)) = s.split_once('/') {
        let addr: std::net::IpAddr = ip.parse().map_err(|_| format!("invalid ip {s}"))?;
        let bits: u8 = bits.parse().map_err(|_| format!("invalid ip {s}"))?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        if bits > max {
            return Err(format!("invalid ip {s}"));
        }
        Ok((addr, bits))
    } else {
        let addr: std::net::IpAddr = s.parse().map_err(|_| format!("invalid ip {s}"))?;
        Ok((addr, if addr.is_ipv4() { 32 } else { 128 }))
    }
}

/// 在 prefix 内随机取一个地址（官方 `randPrefix`：保留前缀位，其余随机）。
fn rand_prefix(addr: std::net::IpAddr, bits: u8) -> std::net::IpAddr {
    use rand::Rng;
    match addr {
        std::net::IpAddr::V4(v4) => {
            let mut octets = v4.octets();
            let mut rng = rand::thread_rng();
            for (i, o) in octets.iter_mut().enumerate() {
                let bit_lo = (i as u8) * 8;
                if bits <= bit_lo {
                    *o = rng.gen();
                } else if bits >= bit_lo + 8 {
                    // 全在前缀内，保持
                } else {
                    let keep = bits - bit_lo;
                    let mask = 0xffu8 << (8 - keep);
                    *o = (*o & mask) | (rng.gen::<u8>() & !mask);
                }
            }
            std::net::IpAddr::V4(octets.into())
        }
        std::net::IpAddr::V6(v6) => {
            let mut octets = v6.octets();
            let mut rng = rand::thread_rng();
            for (i, o) in octets.iter_mut().enumerate() {
                let bit_lo = (i as u8) * 8;
                if bits <= bit_lo {
                    *o = rng.gen();
                } else if bits >= bit_lo + 8 {
                    // 全在前缀内，保持
                } else {
                    let keep = bits - bit_lo;
                    let mask = 0xffu8 << (8 - keep);
                    *o = (*o & mask) | (rng.gen::<u8>() & !mask);
                }
            }
            std::net::IpAddr::V6(octets.into())
        }
    }
}

/// 官方 `NewUDPHopConn` 的配置期/建连期校验与首次目标选择。
pub fn prepare(
    settings: &UdpHopSettings,
    target: SocketAddr,
    via: Option<std::net::IpAddr>,
) -> Result<HopController, String> {
    let min = settings.interval_min;
    let max = settings.interval_max;
    if min < 5 || max < 5 {
        return Err("invalid interval".to_string());
    }
    let mut remote_ips = Vec::new();
    for ip in &settings.remote_ips {
        remote_ips.push(parse_prefix(ip)?);
    }
    let mut remote_ports = Vec::new();
    for p in &settings.remote_ports {
        // `remote_ports` 本身就是 Vec<u16>，无需再 try_from。
        remote_ports.push(*p);
    }
    let mut first_target = target;
    if settings.remote || settings.remote_once {
        if !remote_ips.is_empty() {
            let (addr, bits) = remote_ips[rand_in(0, remote_ips.len() as u64 - 1) as usize];
            first_target.set_ip(rand_prefix(addr, bits));
        }
        if !remote_ports.is_empty() {
            first_target.set_port(remote_ports[rand_in(0, remote_ports.len() as u64 - 1) as usize]);
        }
    }
    let bind = match via {
        Some(ip) => SocketAddr::new(ip, 0),
        None => crate::send_through::wildcard_for(first_target),
    };
    let sock =
        MigratableUdpSocket::bind(bind, first_target).map_err(|e| format!("udphop dial: {e}"))?;
    Ok(HopController {
        sock,
        settings: settings.clone(),
        remote_ips,
        remote_ports,
    })
}

impl HopController {
    /// 启动 hop 定时器（对齐官方 `run`：到期后先重置下次间隔再 hop）。
    pub fn spawn(self) {
        let min = self.settings.interval_min.max(1) as u64;
        let max = self.settings.interval_max.max(1) as u64;
        let ctl = self;
        tokio::spawn(async move {
            loop {
                let wait = rand_in(min, max);
                tokio::time::sleep(Duration::from_secs(wait)).await;
                ctl.hop().await;
            }
        });
    }

    /// 官方 `hop()`：remote 换目标；local 重绑本地端口；`remote_once` 不参与 hop。
    pub async fn hop(&self) {
        let old = self.sock.target();
        let mut next = old;
        if self.settings.remote {
            if !self.remote_ips.is_empty() {
                let (addr, bits) =
                    self.remote_ips[rand_in(0, self.remote_ips.len() as u64 - 1) as usize];
                next.set_ip(rand_prefix(addr, bits));
            }
            if !self.remote_ports.is_empty() {
                next.set_port(
                    self.remote_ports[rand_in(0, self.remote_ports.len() as u64 - 1) as usize],
                );
            }
            self.sock.set_target(next);
        }
        if self.settings.local {
            if let Err(e) = self.sock.rebind() {
                self.sock.set_target(old);
                crate::log_line(crate::LogLevel::Warning, &format!("udphop hop err: {e}"));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn prepare_rejects_short_interval() {
        let s = UdpHopSettings {
            local: true,
            interval_min: 3,
            interval_max: 10,
            ..Default::default()
        };
        let err = prepare(&s, "127.0.0.1:9000".parse().unwrap(), None).unwrap_err();
        assert_eq!(err, "invalid interval");
    }

    #[tokio::test]
    async fn prepare_defaults_remote_target() {
        let s = UdpHopSettings {
            remote: true,
            interval_min: 10,
            interval_max: 20,
            remote_ips: vec!["127.0.0.1/32".into()],
            remote_ports: vec![9001, 9002],
            ..Default::default()
        };
        let ctl = prepare(&s, "127.0.0.1:9000".parse().unwrap(), None).unwrap();
        let t = ctl.sock.target();
        assert_eq!(t.ip().to_string().split('.').next().unwrap(), "127");
        assert!(t.port() == 9001 || t.port() == 9002);
        assert_eq!(t.ip().to_string().split('.').next().unwrap(), "127");
    }

    #[tokio::test]
    async fn rand_prefix_keeps_prefix_bits() {
        let ip: std::net::IpAddr = "10.1.2.3".parse().unwrap();
        for _ in 0..32 {
            let got = rand_prefix(ip, 16);
            let o = match got {
                std::net::IpAddr::V4(v4) => v4.octets(),
                _ => panic!("v4 expected"),
            };
            assert_eq!(o[0], 10);
            assert_eq!(o[1], 1);
        }
    }

    #[tokio::test]
    async fn rebind_changes_local_port() {
        let s = UdpHopSettings {
            local: true,
            interval_min: 5,
            interval_max: 10,
            ..Default::default()
        };
        let ctl = prepare(&s, "127.0.0.1:9000".parse().unwrap(), None).unwrap();
        let a = ctl.sock.local_addr_of().unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        let b = ctl.sock.rebind().unwrap();
        assert_ne!(a.port(), b.port());
    }

    /// 端到端：自定义 socket 建立 QUIC 连接，`rebind`（换本地端口）后仍能收发，
    /// 这是 udphop `local` 语义的底层保证。
    #[tokio::test]
    async fn quic_connection_survives_rebind() -> Result<(), Box<dyn std::error::Error>> {
        use quinn::{ClientConfig, Endpoint, ServerConfig};

        // 临时自签证书
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])?;
        let cert_der = cert.cert.der().to_vec();
        let key_der = cert.key_pair.serialize_der();

        // 服务端：单条 bidi 流回显
        let server_cfg = ServerConfig::with_single_cert(
            vec![quinn::rustls::pki_types::CertificateDer::from(
                cert_der.clone(),
            )],
            quinn::rustls::pki_types::PrivateKeyDer::try_from(key_der.clone())?,
        )?;
        let server = Endpoint::server(server_cfg, "127.0.0.1:0".parse()?)?;
        let server_addr = server.local_addr()?;
        tokio::spawn(async move {
            if let Some(incoming) = server.accept().await {
                if let Ok(conn) = incoming.await {
                    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                        tokio::spawn(async move {
                            let mut buf = [0u8; 64];
                            if let Ok(n) = recv.read(&mut buf).await {
                                let n = n.unwrap_or(0);
                                let _ = send.write_all(&buf[..n]).await;
                                let _ = send.finish();
                            }
                        });
                    }
                }
            }
        });

        // 客户端：自定义 socket + 跳过证书校验（只测 socket 迁移）
        let client_crypto = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyCert2))
            .with_no_client_auth();
        // 测试只关心 socket 迁移，ALPN 两侧都留空以保证协商一致。
        let quic = quinn::crypto::rustls::QuicClientConfig::try_from(client_crypto)?;
        let mut cfg = ClientConfig::new(Arc::new(quic));
        cfg.transport_config(Arc::new({
            let mut t = quinn::TransportConfig::default();
            t.max_idle_timeout(Some(Duration::from_secs(10).try_into().unwrap()))
                .keep_alive_interval(Some(Duration::from_millis(500)));
            t
        }));

        let hop = UdpHopSettings {
            local: true,
            interval_min: 5,
            interval_max: 5,
            ..Default::default()
        };
        let ctl = prepare(&hop, server_addr, None)?;
        let sock = ctl.sock.clone();
        let mut ep = Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            None,
            sock.clone(),
            Arc::new(quinn::TokioRuntime),
        )?;
        ep.set_default_client_config(cfg);

        let conn = ep.connect(server_addr, "localhost")?.await?;
        let port0 = sock.local_addr_of()?.port();

        for round in 0..3 {
            let (mut send, mut recv) = conn.open_bi().await?;
            let msg = format!("round-{round}");
            send.write_all(msg.as_bytes()).await?;
            send.finish()?;
            let mut buf = [0u8; 64];
            let n = recv.read(&mut buf).await?.unwrap_or(0);
            assert_eq!(&buf[..n], msg.as_bytes(), "round {round} echo mismatch");
            // 每次往返后换本地端口，模拟 udphop local hop
            if round < 2 {
                let new_port = sock.rebind()?;
                assert_ne!(new_port.port(), port0, "rebind 应换端口");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
        conn.close(0u32.into(), b"done");
        ep.close(0u32.into(), b"bye");
        Ok(())
    }

    #[derive(Debug)]
    struct AnyCert2;

    impl rustls::client::danger::ServerCertVerifier for AnyCert2 {
        fn verify_server_cert(
            &self,
            _end_entity: &quinn::rustls::pki_types::CertificateDer<'_>,
            _intermediates: &[quinn::rustls::pki_types::CertificateDer<'_>],
            _server_name: &quinn::rustls::pki_types::ServerName<'_>,
            _ocsp: &[u8],
            _now: quinn::rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _m: &[u8],
            _c: &quinn::rustls::pki_types::CertificateDer<'_>,
            _d: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _m: &[u8],
            _c: &quinn::rustls::pki_types::CertificateDer<'_>,
            _d: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            vec![rustls::SignatureScheme::ECDSA_NISTP256_SHA256]
        }
    }

    use serde_json::{json, Value};

    #[test]
    fn parse_range_none_null_and_empty_string() {
        assert_eq!(parse_range(None).unwrap(), (0, 0));
        assert_eq!(parse_range(Some(&Value::Null)).unwrap(), (0, 0));
        assert_eq!(parse_range(Some(&json!(""))).unwrap(), (0, 0));
    }

    #[test]
    fn parse_range_number_plain_and_interval() {
        assert_eq!(parse_range(Some(&json!(10))).unwrap(), (10, 10));
        assert_eq!(parse_range(Some(&json!("20"))).unwrap(), (20, 20));
        assert_eq!(parse_range(Some(&json!("10-20"))).unwrap(), (10, 20));
        assert_eq!(parse_range(Some(&json!("100-200"))).unwrap(), (100, 200));
    }

    #[test]
    fn parse_range_negative_bounds() {
        assert_eq!(parse_range(Some(&json!("-114-514"))).unwrap(), (-114, 514));
        assert_eq!(
            parse_range(Some(&json!("-1919--810"))).unwrap(),
            (-1919, -810)
        );
        assert_eq!(parse_range(Some(&json!("-5--3"))).unwrap(), (-5, -3));
    }

    #[test]
    fn parse_range_invalid_and_wrong_type() {
        assert!(parse_range(Some(&json!("abc"))).is_err());
        assert!(parse_range(Some(&json!("1-2-3"))).is_err());
        assert!(parse_range(Some(&json!([1, 2]))).is_err());
        assert!(parse_range(Some(&json!(true))).is_err());
    }

    #[test]
    fn parse_ports_number_string_and_empty() {
        assert_eq!(parse_ports(Some(&json!(80))).unwrap(), vec![80u16]);
        assert_eq!(
            parse_ports(Some(&json!("80,443"))).unwrap(),
            vec![80u16, 443]
        );
        assert_eq!(
            parse_ports(Some(&json!(" 80 , 443 "))).unwrap(),
            vec![80u16, 443]
        );
        assert_eq!(parse_ports(Some(&json!(""))).unwrap(), Vec::<u16>::new());
        assert_eq!(parse_ports(None).unwrap(), Vec::<u16>::new());
        assert_eq!(parse_ports(Some(&Value::Null)).unwrap(), Vec::<u16>::new());
    }

    #[test]
    fn parse_ports_range_expands() {
        assert_eq!(
            parse_ports(Some(&json!("1000-1002"))).unwrap(),
            vec![1000, 1001, 1002]
        );
        assert_eq!(
            parse_ports(Some(&json!("80,1000-1001,443"))).unwrap(),
            vec![80, 1000, 1001, 443]
        );
        // 起 > 止的区间在 Rust 里为空，不报错也不产出。
        assert_eq!(
            parse_ports(Some(&json!("100-50"))).unwrap(),
            Vec::<u16>::new()
        );
    }

    #[test]
    fn parse_ports_rejects_bad() {
        assert!(parse_ports(Some(&json!([80]))).is_err()); // 数组官方不接受
        assert!(parse_ports(Some(&json!(70000))).is_err()); // 超 u16
        assert!(parse_ports(Some(&json!("abc"))).is_err());
        assert!(parse_ports(Some(&json!("99999"))).is_err());
    }

    #[test]
    fn parse_prefix_plain_address_adds_mask() {
        let (addr, bits) = parse_prefix("1.2.3.4").unwrap();
        assert_eq!(addr.to_string(), "1.2.3.4");
        assert_eq!(bits, 32);
        let (addr6, bits6) = parse_prefix("::1").unwrap();
        assert_eq!(addr6.to_string(), "::1");
        assert_eq!(bits6, 128);
    }

    #[test]
    fn parse_prefix_with_explicit_mask() {
        let (addr, bits) = parse_prefix("10.0.0.0/24").unwrap();
        assert_eq!(addr.to_string(), "10.0.0.0");
        assert_eq!(bits, 24);
        let (addr6, bits6) = parse_prefix("2001:db8::/32").unwrap();
        assert_eq!(addr6.to_string(), "2001:db8::");
        assert_eq!(bits6, 32);
    }

    #[test]
    fn parse_prefix_rejects_invalid() {
        assert!(parse_prefix("1.2.3.4/33").is_err()); // IPv4 超 32
        assert!(parse_prefix("2001:db8::/129").is_err()); // IPv6 超 128
        assert!(parse_prefix("not-an-ip").is_err());
        assert!(parse_prefix("1.2.3.4/abc").is_err());
    }

    #[test]
    fn rand_in_bounds_and_range() {
        assert_eq!(rand_in(5, 5), 5);
        assert_eq!(rand_in(10, 5), 10); // max <= min 时返回 min（调用方约定 min<=max）
        for _ in 0..50 {
            let x = rand_in(0, 100);
            assert!((0..=100).contains(&x));
        }
    }

    #[test]
    fn from_conf_mode_flags() {
        // 现状刻画：mode 缺失或为空串时，"".split(',') 产生空段并落到非法分支报错；
        // udphop 配置必须显式给出至少一个合法 mode。
        assert!(UdpHopSettings::from_conf(Some(&json!({}))).is_err());
        assert!(UdpHopSettings::from_conf(Some(&json!({"mode": ""}))).is_err());

        let all = UdpHopSettings::from_conf(Some(&json!({
            "mode": "intervallocal,intervalremote,perconnremote"
        })))
        .unwrap();
        assert!(all.local && all.remote && all.remote_once);

        let lower = UdpHopSettings::from_conf(Some(&json!({"mode": "IntervalLocal"}))).unwrap();
        assert!(lower.local);
        assert!(!lower.remote && !lower.remote_once);

        let one = UdpHopSettings::from_conf(Some(&json!({"mode": "intervalremote"}))).unwrap();
        assert!(one.remote);
        assert!(!one.local && !one.remote_once);

        assert!(UdpHopSettings::from_conf(Some(&json!({"mode": "bogus"}))).is_err());
    }

    #[test]
    fn from_conf_interval_validation() {
        // 数字 3 解析成 (3,3)，低于下限 5；mode 必须合法才能走到 interval 校验。
        assert!(
            UdpHopSettings::from_conf(Some(&json!({"mode": "intervalremote", "interval": 3})))
                .is_err()
        );
        let range = UdpHopSettings::from_conf(Some(
            &json!({"mode": "intervalremote", "interval": "10-20"}),
        ))
        .unwrap();
        assert_eq!(range.interval_min, 10);
        assert_eq!(range.interval_max, 20);
        // 合法 mode 但缺省 interval：回落 30-30。
        let def = UdpHopSettings::from_conf(Some(&json!({"mode": "intervalremote"}))).unwrap();
        assert_eq!((def.interval_min, def.interval_max), (30, 30));
    }

    #[test]
    fn from_conf_remote_ips_and_ports_normalized() {
        let s = UdpHopSettings::from_conf(Some(&json!({
            "mode": "intervalremote",
            "remoteIPs": ["10.0.0.1", "2001:db8::1", "10.0.0.0/24"],
            "remotePorts": "80,443"
        })))
        .unwrap();
        assert_eq!(
            s.remote_ips,
            vec!["10.0.0.1/32", "2001:db8::1/128", "10.0.0.0/24"]
        );
        assert_eq!(s.remote_ports, vec![80u16, 443]);

        // remoteIPs 必须是数组。
        assert!(UdpHopSettings::from_conf(Some(
            &json!({"mode": "intervalremote", "remoteIPs": "10.0.0.1"})
        ))
        .is_err());
    }

    #[test]
    fn from_conf_non_object_and_null() {
        assert!(UdpHopSettings::from_conf(Some(&json!("str"))).is_err());
        assert!(UdpHopSettings::from_conf(Some(&json!(123))).is_err());
        // Null 被当成空对象，随后在 mode 解析处因空段报错（现状）。
        assert!(UdpHopSettings::from_conf(Some(&Value::Null)).is_err());
    }

    #[test]
    fn from_mask_chain_empty_skip_single_multi() {
        assert!(from_mask_chain(&[]).unwrap().is_none());

        let non_hop = vec![crate::config::MaskEntry {
            kind: "other".to_string(),
            settings: None,
        }];
        assert!(from_mask_chain(&non_hop).unwrap().is_none());

        let single = vec![crate::config::MaskEntry {
            kind: "udphop".to_string(),
            settings: Some(json!({"mode": "intervalremote"})),
        }];
        let got = from_mask_chain(&single).unwrap();
        assert!(got.is_some());
        assert_eq!(got.unwrap().interval_min, 30);

        let multi = vec![
            crate::config::MaskEntry {
                kind: "udphop".to_string(),
                settings: Some(json!({"mode": "intervalremote"})),
            },
            crate::config::MaskEntry {
                kind: "udphop".to_string(),
                settings: Some(json!({"mode": "intervalremote"})),
            },
        ];
        assert!(from_mask_chain(&multi).is_err());
    }
}
