//! 官方 `finalmask.realm.portmap`：在本地网关上开 UDP 端口映射（UPnP / NAT-PMP），
//! 把映射到的外网地址塞进 realm 的 `locals`，让对端能直连到本机。
//!
//! 两个分支都实现，顺序与官方 `libp2p/go-nat` 一致：先 **UPnP-IGD**（SSDP + SOAP），
//! 失败再退 **NAT-PMP（RFC 6886）**（默认网关从 `/proc/net/route` 读，请示发到
//! `<gateway>:5351`）。错误文案沿用官方的
//! `gateway discovery failed: …` / `add port mapping failed: …` /
//! `get external address failed: …` / `gateway returned unusable external address: …`。

use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;

use super::upnp::UpnpGateway;

/// 官方 `defaultPortMapTimeout`。
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
/// 官方 `defaultPortMapLifetime`。
pub const DEFAULT_LIFETIME: Duration = Duration::from_secs(600);
/// 官方 `portMapDescription` / `portMapProtocol`：NAT-PMP 没有描述字段，这里只留协议。
pub const PROTOCOL: &str = "udp";
/// NAT-PMP 的固定端口（RFC 6886）。
pub const PMP_PORT: u16 = 5351;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortMapCfg {
    pub timeout: Duration,
    pub lifetime: Duration,
}

impl PortMapCfg {
    /// 官方 `PortMapConfig.withDefaults`：0 取默认，负数报
    /// `invalid port mapping config: <字段> must not be negative`。
    pub fn from_secs(timeout: i64, lifetime: i64) -> Result<Self, String> {
        let mut c = Self {
            timeout: DEFAULT_TIMEOUT,
            lifetime: DEFAULT_LIFETIME,
        };
        if timeout == 0 {
            // 保持默认。
        } else if timeout < 0 {
            return Err("invalid port mapping config: timeout must not be negative".to_string());
        } else {
            c.timeout = Duration::from_secs(timeout as u64);
        }
        if lifetime == 0 {
            // 保持默认。
        } else if lifetime < 0 {
            return Err("invalid port mapping config: lifetime must not be negative".to_string());
        } else {
            c.lifetime = Duration::from_secs(lifetime as u64);
        }
        Ok(c)
    }
}

/// `/proc/net/route` 里默认路由（`Destination`/`Mask` 全 0）的网关地址。
/// 字段顺序：`Iface Destination Gateway Flags RefCnt Use Metric Mask …`，地址是主机序十六进制。
pub fn parse_default_gateway(content: &str) -> Option<Ipv4Addr> {
    for line in content.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 8 {
            continue;
        }
        if f[1] != "00000000" || f[7] != "00000000" {
            continue;
        }
        if f[2].len() != 8 {
            continue;
        }
        let mut bytes = [0u8; 4];
        for i in 0..4 {
            bytes[i] = u8::from_str_radix(&f[2][i * 2..i * 2 + 2], 16).ok()?;
        }
        // 文件里是小端序字节串：01 01 16 0A → 10.22.1.1。
        let ip = Ipv4Addr::new(bytes[3], bytes[2], bytes[1], bytes[0]);
        if ip.is_unspecified() {
            continue;
        }
        return Some(ip);
    }
    None
}

fn gateway_from_proc() -> Option<Ipv4Addr> {
    let content = std::fs::read_to_string("/proc/net/route").ok()?;
    parse_default_gateway(&content)
}

/// NAT-PMP 客户端：只做 RFC 6886 的三种请求（公网地址 / 建映射 / 删映射）。
#[derive(Clone, Debug)]
pub struct NatPmp {
    gw: SocketAddrV4,
}

fn pmp_error(code: u16) -> &'static str {
    match code {
        1 => "unsupported version",
        2 => "not authorized",
        3 => "network failure",
        4 => "out of resources",
        5 => "unsupported opcode",
        _ => "unknown result code",
    }
}

impl NatPmp {
    pub fn new(gw: Ipv4Addr) -> Self {
        Self {
            gw: SocketAddrV4::new(gw, PMP_PORT),
        }
    }

    /// 显式端口（单测把 mock 网关绑到随机端口时用）。
    pub fn at(addr: SocketAddrV4) -> Self {
        Self { gw: addr }
    }

    pub fn gateway(&self) -> SocketAddrV4 {
        self.gw
    }

    /// 发一条请求并校验应答头（版本 0、opcode 高位置 1、result 0），返回剩余载荷。
    async fn exchange(
        &self,
        req: &[u8],
        expect: usize,
        timeout: Duration,
    ) -> Result<Vec<u8>, String> {
        let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
            .await
            .map_err(|e| e.to_string())?;
        sock.connect(SocketAddr::V4(self.gw))
            .await
            .map_err(|e| e.to_string())?;
        let deadline = Instant::now() + timeout;
        let mut wait = Duration::from_millis(250);
        loop {
            sock.send(req).await.map_err(|e| e.to_string())?;
            let left = deadline.saturating_duration_since(Instant::now());
            let step = wait.min(left);
            if step.is_zero() {
                return Err("timeout".to_string());
            }
            let r = tokio::time::timeout(step, async {
                let mut buf = vec![0u8; 32];
                let n = sock.recv(&mut buf).await.map_err(|e| e.to_string())?;
                buf.truncate(n);
                Ok::<Vec<u8>, String>(buf)
            })
            .await;
            match r {
                Ok(Ok(buf)) => {
                    if buf.len() < expect {
                        continue;
                    }
                    if buf[0] != 0 {
                        return Err(format!("unsupported version {}", buf[0]));
                    }
                    if buf[1] != req[1] | 0x80 {
                        continue;
                    }
                    let code = u16::from_be_bytes([buf[2], buf[3]]);
                    if code != 0 {
                        return Err(pmp_error(code).to_string());
                    }
                    return Ok(buf[4..expect].to_vec());
                }
                Ok(Err(e)) => return Err(e),
                Err(_) => wait = (wait * 2).min(Duration::from_secs(2)),
            }
        }
    }

    /// opcode 0：查网关的外网 IPv4。
    pub async fn public_address(&self, timeout: Duration) -> Result<Ipv4Addr, String> {
        let body = self.exchange(&[0, 0], 12, timeout).await?;
        Ok(Ipv4Addr::new(body[4], body[5], body[6], body[7]))
    }

    /// opcode 1：把 `internal_port` 映射出去，建议外网端口与内网一致。
    /// 返回 `(external_port, granted_lifetime_secs)`。
    pub async fn map_udp(
        &self,
        internal_port: u16,
        lifetime: Duration,
        timeout: Duration,
    ) -> Result<(u16, u32), String> {
        let secs = lifetime.as_secs().min(u32::MAX as u64) as u32;
        let req = [
            0u8,
            1,
            0,
            0,
            (internal_port >> 8) as u8,
            internal_port as u8,
            (internal_port >> 8) as u8,
            internal_port as u8,
            (secs >> 24) as u8,
            (secs >> 16) as u8,
            (secs >> 8) as u8,
            secs as u8,
        ];
        let body = self.exchange(&req, 16, timeout).await?;
        let ext = u16::from_be_bytes([body[6], body[7]]);
        let granted = u32::from_be_bytes([body[8], body[9], body[10], body[11]]);
        Ok((ext, granted))
    }

    /// opcode 1 + lifetime 0：删除映射。
    pub async fn delete_udp(&self, internal_port: u16, timeout: Duration) -> Result<(), String> {
        self.map_udp(internal_port, Duration::ZERO, timeout)
            .await
            .map(|_| ())
    }
}

/// 官方 `nat.NAT` 的两种实现（go-nat 按 UPnP → NAT-PMP 的顺序发现）。
#[derive(Debug)]
enum Gateway {
    Upnp(UpnpGateway),
    Pmp(NatPmp),
}

/// 官方 `PortMapper`：发现网关 → 建映射 → 取外网地址；由调用方按 `Lifetime/2` 续期。
#[derive(Debug)]
pub struct PortMapper {
    gateway: Gateway,
    internal_port: u16,
    cfg: PortMapCfg,
    external: Option<SocketAddr>,
}

impl PortMapper {
    /// 官方 `NewPortMapper`：先 `DiscoverGateway`（官方先 UPnP 后 NAT-PMP），再立刻 `Renew`。
    pub async fn new(
        cfg: PortMapCfg,
        internal_port: u16,
        local_ip: IpAddr,
    ) -> Result<Self, String> {
        match UpnpGateway::discover(local_ip, cfg.timeout).await {
            Ok(gw) => {
                let mut m = Self::from_gateway(Gateway::Upnp(gw), cfg, internal_port)?;
                m.renew().await?;
                Ok(m)
            }
            Err(upnp_err) => {
                let Some(gw) = gateway_from_proc() else {
                    return Err(format!(
                        "gateway discovery failed: UPnP: {upnp_err}; NAT-PMP: no default gateway"
                    ));
                };
                // 发现成功后的建映射失败由 `renew` 自己报 `add port mapping failed: …`，
                // 与官方「discovery 与 AddPortMapping 分开记账」一致。
                let mut m = Self::from_gateway(Gateway::Pmp(NatPmp::new(gw)), cfg, internal_port)?;
                m.renew().await?;
                Ok(m)
            }
        }
    }

    /// 用显式网关建映射（单测注入 mock 网关用，语义同 `new`）。
    pub async fn with_gateway(
        gw: Ipv4Addr,
        cfg: PortMapCfg,
        internal_port: u16,
    ) -> Result<Self, String> {
        Self::with_gateway_addr(SocketAddrV4::new(gw, PMP_PORT), cfg, internal_port).await
    }

    fn from_gateway(gateway: Gateway, cfg: PortMapCfg, internal_port: u16) -> Result<Self, String> {
        if internal_port == 0 {
            return Err(format!(
                "invalid port mapping config: invalid internal port {internal_port}"
            ));
        }
        Ok(Self {
            gateway,
            internal_port,
            cfg,
            external: None,
        })
    }

    /// `with_gateway` 的完整地址版（单测 mock 绑随机端口）。
    pub async fn with_gateway_addr(
        gw: SocketAddrV4,
        cfg: PortMapCfg,
        internal_port: u16,
    ) -> Result<Self, String> {
        if internal_port == 0 {
            return Err(format!(
                "invalid port mapping config: invalid internal port {internal_port}"
            ));
        }
        let mut m = Self::from_gateway(Gateway::Pmp(NatPmp::at(gw)), cfg, internal_port)?;
        m.renew().await?;
        Ok(m)
    }

    /// 显式 UPnP 网关注入（单测用）。
    pub async fn with_upnp_gateway(
        gw: UpnpGateway,
        cfg: PortMapCfg,
        internal_port: u16,
    ) -> Result<Self, String> {
        let mut m = Self::from_gateway(Gateway::Upnp(gw), cfg, internal_port)?;
        m.renew().await?;
        Ok(m)
    }

    /// 官方 `Renew`：返回「外网地址是否变化」和当前外网地址。
    pub async fn renew(&mut self) -> Result<(bool, SocketAddr), String> {
        let ext = match &self.gateway {
            Gateway::Pmp(pmp) => {
                let (ext_port, _granted) = pmp
                    .map_udp(self.internal_port, self.cfg.lifetime, self.cfg.timeout)
                    .await
                    .map_err(|e| format!("add port mapping failed: {e}"))?;
                let ext_ip = pmp
                    .public_address(self.cfg.timeout)
                    .await
                    .map_err(|e| format!("get external address failed: {e}"))?;
                (IpAddr::V4(ext_ip), ext_port)
            }
            Gateway::Upnp(gw) => {
                gw.add_mapping(self.internal_port, self.cfg.lifetime, self.cfg.timeout)
                    .await
                    .map_err(|e| format!("add port mapping failed: {e}"))?;
                let ext_ip = gw
                    .external_ip(self.cfg.timeout)
                    .await
                    .map_err(|e| format!("get external address failed: {e}"))?;
                (ext_ip, self.internal_port)
            }
        };
        let (ext_ip, ext_port) = ext;
        if ext_ip.is_unspecified() || ext_ip.is_loopback() {
            return Err(format!(
                "gateway returned unusable external address: {ext_ip}"
            ));
        }
        let addr = SocketAddr::new(ext_ip, ext_port);
        let changed = self.external != Some(addr);
        self.external = Some(addr);
        Ok((changed, addr))
    }

    pub fn external_addr(&self) -> Option<SocketAddr> {
        self.external
    }

    pub fn internal_port(&self) -> u16 {
        self.internal_port
    }

    pub fn lifetime(&self) -> Duration {
        self.cfg.lifetime
    }

    /// 官方 `GatewayType()`：go-nat 分别返回 `"UPnP"` / `"NAT-PMP"`。
    pub fn gateway_type(&self) -> &'static str {
        match &self.gateway {
            Gateway::Upnp(g) => g.gateway_type(),
            Gateway::Pmp(_) => "NAT-PMP",
        }
    }

    /// 官方 `Close`：删掉映射（best-effort）。
    pub async fn close(&self) -> Result<(), String> {
        match &self.gateway {
            Gateway::Upnp(g) => g.delete_mapping(self.internal_port, self.cfg.timeout).await,
            Gateway::Pmp(p) => p.delete_udp(self.internal_port, self.cfg.timeout).await,
        }
    }

    /// 只给 `known family` 用的外网地址（官方 `insertAddr` 不做族过滤，这里保持同语义）。
    pub fn external_addr_ip(&self) -> Option<IpAddr> {
        self.external.map(|a| a.ip())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROUTE: &str =
        "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
eth0\t00000000\t0101160A\t0003\t0\t0\t0\t00000000\t0\t0\t0\n\
eth0\t0000FFFF\t0101160A\t0003\t0\t0\t1\t0000FFFF\t0\t0\t0\n";

    #[test]
    fn default_gateway_is_decoded_host_order() {
        // 0x0A160101 = 10.22.1.1（/proc/net/route 存的是主机序十六进制）。
        assert_eq!(
            parse_default_gateway(ROUTE),
            Some("10.22.1.1".parse().unwrap())
        );
        assert_eq!(parse_default_gateway("Iface\tDestination\n"), None);
    }

    #[test]
    fn port_map_cfg_matches_official_validation() {
        let c = PortMapCfg::from_secs(0, 0).unwrap();
        assert_eq!(c.timeout, DEFAULT_TIMEOUT);
        assert_eq!(c.lifetime, DEFAULT_LIFETIME);
        assert_eq!(
            PortMapCfg::from_secs(-1, 60).unwrap_err(),
            "invalid port mapping config: timeout must not be negative"
        );
        assert_eq!(
            PortMapCfg::from_secs(3, -5).unwrap_err(),
            "invalid port mapping config: lifetime must not be negative"
        );
        assert_eq!(
            PortMapCfg::from_secs(3, 60).unwrap().lifetime,
            Duration::from_secs(60)
        );
    }

    /// 进程内 mock 网关：按 opcode 回 NAT-PMP 应答，可指定外网 IP 与授予的 lifetime。
    async fn mock_gateway(
        ext: Ipv4Addr,
        granted: u32,
    ) -> (SocketAddrV4, tokio::task::JoinHandle<()>) {
        let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let gw = match sock.local_addr().unwrap() {
            SocketAddr::V4(a) => a,
            _ => unreachable!(),
        };
        let h = tokio::spawn(async move {
            let mut buf = vec![0u8; 32];
            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                    return;
                };
                if n < 2 {
                    continue;
                }
                let op = buf[1];
                let mut out: Vec<u8> = vec![0, op | 0x80, 0, 0, 0, 0, 0, 0];
                match op {
                    0 => out.extend_from_slice(&[
                        ext.octets()[0],
                        ext.octets()[1],
                        ext.octets()[2],
                        ext.octets()[3],
                    ]),
                    1 => {
                        let internal = u16::from_be_bytes([buf[4], buf[5]]);
                        out.extend_from_slice(&internal.to_be_bytes());
                        out.extend_from_slice(&internal.to_be_bytes());
                        out.extend_from_slice(&granted.to_be_bytes());
                    }
                    _ => continue,
                }
                let _ = sock.send_to(&out, peer).await;
            }
        });
        (gw, h)
    }

    #[tokio::test]
    async fn pmp_maps_udp_port_and_reports_external_addr() {
        let (gw, h) = mock_gateway("203.0.113.7".parse().unwrap(), 600).await;
        let cfg = PortMapCfg {
            timeout: Duration::from_secs(1),
            lifetime: Duration::from_secs(600),
        };
        let mut m = PortMapper::with_gateway_addr(gw, cfg, 12345).await.unwrap();
        assert_eq!(m.gateway_type(), "NAT-PMP");
        assert_eq!(
            m.external_addr(),
            Some("203.0.113.7:12345".parse().unwrap())
        );
        // 第二次续期地址没变 → changed=false，仍是同一地址。
        let (changed, addr) = m.renew().await.unwrap();
        assert!(!changed);
        assert_eq!(addr, "203.0.113.7:12345".parse().unwrap());
        // 删除映射（lifetime 0）也应被网关接受。
        m.close().await.unwrap();
        h.abort();
    }

    #[tokio::test]
    async fn upnp_gateway_maps_and_reports_external_addr() {
        let (base, h, _log) = crate::realm::upnp::test_support::mock_igd().await;
        let gw = UpnpGateway::new(format!("{base}/ctl/IPConn"), "10.0.0.2".parse().unwrap());
        let cfg = PortMapCfg {
            timeout: Duration::from_secs(2),
            lifetime: Duration::from_secs(600),
        };
        let mut m = PortMapper::with_upnp_gateway(gw, cfg, 12345).await.unwrap();
        assert_eq!(m.gateway_type(), "UPnP");
        // UPnP 没有「建议外网端口」的协商，外网端口沿用内网端口。
        assert_eq!(
            m.external_addr(),
            Some("203.0.113.9:12345".parse().unwrap())
        );
        let (changed, _) = m.renew().await.unwrap();
        assert!(!changed);
        m.close().await.unwrap();
        h.abort();
    }

    #[tokio::test]
    async fn pmp_rejects_loopback_external_address() {
        let (gw, h) = mock_gateway(Ipv4Addr::LOCALHOST, 600).await;
        let cfg = PortMapCfg {
            timeout: Duration::from_secs(1),
            lifetime: Duration::from_secs(600),
        };
        let err = PortMapper::with_gateway_addr(gw, cfg, 12345)
            .await
            .unwrap_err();
        assert!(
            err.contains("gateway returned unusable external address: 127.0.0.1"),
            "{err}"
        );
        h.abort();
    }

    #[test]
    fn pmp_error_code_messages() {
        assert_eq!(pmp_error(1), "unsupported version");
        assert_eq!(pmp_error(2), "not authorized");
        assert_eq!(pmp_error(3), "network failure");
        assert_eq!(pmp_error(4), "out of resources");
        assert_eq!(pmp_error(5), "unsupported opcode");
        // 未知结果码（含 0 与越界值）统一兜底。
        assert_eq!(pmp_error(0), "unknown result code");
        assert_eq!(pmp_error(99), "unknown result code");
    }

    #[test]
    fn nat_pmp_constructors_use_fixed_port() {
        let gw = NatPmp::new("192.168.1.1".parse().unwrap());
        assert_eq!(
            gw.gateway(),
            SocketAddrV4::new("192.168.1.1".parse().unwrap(), PMP_PORT)
        );
        let custom = SocketAddrV4::new("10.0.0.2".parse().unwrap(), 53510);
        let gw = NatPmp::at(custom);
        assert_eq!(gw.gateway(), custom);
    }

    #[test]
    fn parse_default_gateway_edge_cases() {
        assert_eq!(parse_default_gateway(""), None);
        assert_eq!(parse_default_gateway("Iface\tDestination\tGateway\n"), None);
        // 字段不足 8 列。
        assert_eq!(
            parse_default_gateway("header\neth0\t00000000\t0101160A\t0003\n"),
            None
        );
        // Destination 非全 0（非默认路由）。
        assert_eq!(
            parse_default_gateway("header\neth0\t0000FFFF\t0101160A\t0003\t0\t0\t0\t0000FFFF\n"),
            None
        );
        // Mask 非全 0。
        assert_eq!(
            parse_default_gateway("header\neth0\t00000000\t0101160A\t0003\t0\t0\t0\t0000FFFF\n"),
            None
        );
        // Gateway 十六进制长度不对。
        assert_eq!(
            parse_default_gateway("header\neth0\t00000000\t010116\t0003\t0\t0\t0\t00000000\n"),
            None
        );
        // 网关解析为 0.0.0.0 被跳过。
        assert_eq!(
            parse_default_gateway("header\neth0\t00000000\t00000000\t0003\t0\t0\t0\t00000000\n"),
            None
        );
        // 第一行不合格、第二行合格：回退到第二行。
        let two = "header\n\
eth0\t0000FFFF\t0101160A\t0003\t0\t0\t0\t0000FFFF\n\
eth1\t00000000\t0101160A\t0003\t0\t0\t0\t00000000\n";
        assert_eq!(
            parse_default_gateway(two),
            Some("10.22.1.1".parse().unwrap())
        );
    }

    #[test]
    fn port_map_cfg_defaults_per_field() {
        // 仅 timeout 非 0：lifetime 保持默认 600。
        let c = PortMapCfg::from_secs(30, 0).unwrap();
        assert_eq!(c.timeout, Duration::from_secs(30));
        assert_eq!(c.lifetime, DEFAULT_LIFETIME);
        // 仅 lifetime 非 0：timeout 保持默认 10。
        let c = PortMapCfg::from_secs(0, 120).unwrap();
        assert_eq!(c.timeout, DEFAULT_TIMEOUT);
        assert_eq!(c.lifetime, Duration::from_secs(120));
        // 两者都显式给出。
        let c = PortMapCfg::from_secs(5, 60).unwrap();
        assert_eq!(c.timeout, Duration::from_secs(5));
        assert_eq!(c.lifetime, Duration::from_secs(60));
    }

    #[tokio::test]
    async fn rejects_zero_internal_port_without_io() {
        let cfg = PortMapCfg {
            timeout: Duration::from_secs(1),
            lifetime: Duration::from_secs(600),
        };
        // internal_port=0 在发起任何网络请求前拒绝（无需 mock 网关）。
        let err =
            PortMapper::with_gateway_addr(SocketAddrV4::new(Ipv4Addr::LOCALHOST, PMP_PORT), cfg, 0)
                .await
                .unwrap_err();
        assert!(err.contains("invalid internal port 0"), "{err}");
    }

    #[tokio::test]
    async fn renew_first_call_reports_changed_then_stable() {
        let (gw, h) = mock_gateway("203.0.113.7".parse().unwrap(), 600).await;
        let cfg = PortMapCfg {
            timeout: Duration::from_secs(1),
            lifetime: Duration::from_secs(600),
        };
        // 绕过构造时的自动 renew，从 external=None 状态手动续期。
        let mut m = PortMapper::from_gateway(Gateway::Pmp(NatPmp::at(gw)), cfg, 12345).unwrap();
        assert_eq!(m.external_addr(), None);
        let (changed, addr) = m.renew().await.unwrap();
        assert!(changed);
        assert_eq!(addr, "203.0.113.7:12345".parse().unwrap());
        let (changed2, _) = m.renew().await.unwrap();
        assert!(!changed2);
        h.abort();
    }

    #[tokio::test]
    async fn renew_rejects_unspecified_external_address() {
        let (gw, h) = mock_gateway(Ipv4Addr::UNSPECIFIED, 600).await;
        let cfg = PortMapCfg {
            timeout: Duration::from_secs(1),
            lifetime: Duration::from_secs(600),
        };
        let err = PortMapper::with_gateway_addr(gw, cfg, 12345)
            .await
            .unwrap_err();
        assert!(
            err.contains("gateway returned unusable external address: 0.0.0.0"),
            "{err}"
        );
        h.abort();
    }
}
