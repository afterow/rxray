//! `tun` 入站：Linux TUN 设备读写循环，内层 IP 包交给 [`crate::proto::l3stack`]。
//!
//! 与 `wireguard` 入站共用同一套三层数据面：设备读出的 IP 包 `inject` 进栈，
//! 栈产出的回包写回设备。两者的差别只在「包从哪来」——TUN 是内核路由进来的，
//! WireGuard 是 UDP 解密出来的。
//!
//! 系统侧：按官方 `LinuxTun.Start` 的顺序设 MTU、拉起链路、加 `gateway` 地址、
//! 按 `autoSystemRoutingTable` 加 metric 1 路由；`autoSystemDnsToGateway` 先做
//! 路由探测（拒绝系统解析器回环、要求 `<gateway+1>:53` 落到 DNS 出站），再用
//! `resolvectl` 接管；退出时逆序回收。

use std::os::unix::io::RawFd;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::unix::AsyncFd;

use crate::proto::l3stack;
use crate::*;

/// `ioctl(TUNSETIFF)` 的请求号（Linux 全架构一致），
/// 官方 `lionel-wang/tun` 用的就是这一对常量。
const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
const IFF_TUN: libc::c_short = 0x0001;
const IFF_NO_PI: libc::c_short = 0x1000;
const IFNAMSIZ: usize = 16;

/// 已创建的 TUN 设备（持 fd，drop 即关闭）。
#[derive(Debug)]
pub(crate) struct TunDevice {
    fd: RawFd,
    name: String,
    mtu: usize,
}

impl Drop for TunDevice {
    fn drop(&mut self) {
        unsafe {
            libc::close(self.fd);
        }
    }
}

impl TunDevice {
    /// 打开 `/dev/net/tun` 并绑定到一个名为 `name` 的 TUN 接口。
    ///
    /// `IFF_NO_PI` 很关键：不带它读到的包前面会有 4 字节 tun_pi 头，
    /// 这里的数据面按裸 IP 包解析（`l3stack` 的 `pkt[0] >> 4` 版本判断）。
    pub(crate) fn open(name: &str, mtu: usize) -> Result<TunDevice, String> {
        let cname = std::ffi::CString::new("/dev/net/tun").unwrap();
        let fd = unsafe { libc::open(cname.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
        if fd < 0 {
            return Err(format!(
                "open /dev/net/tun: {}",
                std::io::Error::last_os_error()
            ));
        }
        let mut ifr = [0u8; IFNAMSIZ + 24];
        let bytes = name.as_bytes();
        if bytes.is_empty() || bytes.len() >= IFNAMSIZ {
            unsafe { libc::close(fd) };
            return Err(format!("tun: interface name {name:?} is empty or too long"));
        }
        ifr[..bytes.len()].copy_from_slice(bytes);
        let flags = (IFF_TUN | IFF_NO_PI).to_ne_bytes();
        ifr[IFNAMSIZ..IFNAMSIZ + flags.len()].copy_from_slice(&flags);
        let rc = unsafe { libc::ioctl(fd, TUNSETIFF, ifr.as_mut_ptr()) };
        if rc < 0 {
            let e = std::io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(format!("ioctl(TUNSETIFF, {name}): {e}"));
        }
        // 由 AsyncFd 负责就绪通知，fd 必须非阻塞。
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            let e = std::io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(format!("fcntl(O_NONBLOCK): {e}"));
        }
        Ok(TunDevice {
            fd,
            name: name.to_string(),
            mtu,
        })
    }
}

/// 系统命令执行器；单测用假实现记录命令，生产走 `ip`。
trait SystemRunner: Send + Sync {
    fn run(&self, program: &str, args: &[String]) -> Result<(), String>;
    fn output(&self, program: &str, args: &[String]) -> Result<String, String>;
}

struct CommandRunner;

impl SystemRunner for CommandRunner {
    fn run(&self, program: &str, args: &[String]) -> Result<(), String> {
        let out = std::process::Command::new(program)
            .args(args)
            .output()
            .map_err(|e| format!("{program}: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "{program} {}: {}",
                args.join(" "),
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(())
    }

    fn output(&self, program: &str, args: &[String]) -> Result<String, String> {
        let out = std::process::Command::new(program)
            .args(args)
            .output()
            .map_err(|e| format!("{program}: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "{program} {}: {}",
                args.join(" "),
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }
}

/// TUN 的系统侧配置（官方 `LinuxTun.Start/Close` 的 `ip link` / 地址 / 路由部分）。
/// 申请顺序：MTU → up → 地址 → 路由；`Drop` 按相反顺序回收。
struct TunSystem {
    iface: String,
    runner: Arc<dyn SystemRunner>,
    addrs: Vec<String>,
    routes: Vec<String>,
    dns: bool,
    dns_addr: Option<String>,
    outbound_iface: Option<String>,
}

impl TunSystem {
    fn apply(runner: Arc<dyn SystemRunner>, tun: &config::TunInbound) -> Result<Self, String> {
        let mut s = TunSystem {
            iface: tun.name.clone(),
            runner,
            addrs: Vec::new(),
            routes: Vec::new(),
            dns: false,
            dns_addr: None,
            outbound_iface: None,
        };
        if let Err(e) = s.configure(tun) {
            s.revert();
            return Err(e);
        }
        Ok(s)
    }

    fn configure(&mut self, tun: &config::TunInbound) -> Result<(), String> {
        let r = self.runner.clone();
        r.run(
            "ip",
            &[
                "link".into(),
                "set".into(),
                "dev".into(),
                self.iface.clone(),
                "mtu".into(),
                tun.mtu.to_string(),
            ],
        )?;
        r.run(
            "ip",
            &[
                "link".into(),
                "set".into(),
                "dev".into(),
                self.iface.clone(),
                "up".into(),
            ],
        )?;
        for addr in &tun.gateway {
            r.run(
                "ip",
                &[
                    "addr".into(),
                    "add".into(),
                    addr.clone(),
                    "dev".into(),
                    self.iface.clone(),
                ],
            )?;
            self.addrs.push(addr.clone());
        }
        for cidr in &tun.auto_system_routing_table {
            let masked = mask_cidr(cidr)?;
            r.run(
                "ip",
                &[
                    "route".into(),
                    "add".into(),
                    masked.clone(),
                    "dev".into(),
                    self.iface.clone(),
                    "metric".into(),
                    "1".into(),
                ],
            )
            .map_err(|e| format!("failed to add system route {cidr}: {e}"))?;
            self.routes.push(masked);
        }
        if tun.auto_system_dns_to_gateway {
            let (_, dns) = system_dns_addrs(&tun.gateway)
                .ok_or_else(|| "no gateway, cannot derive a system DNS address".to_string())?;
            r.run(
                "resolvectl",
                &["dns".into(), self.iface.clone(), dns.to_string()],
            )
            .map_err(|e| format!("resolvectl dns failed: {e}"))?;
            r.run(
                "resolvectl",
                &["domain".into(), self.iface.clone(), "~.".into()],
            )
            .map_err(|e| format!("resolvectl domain failed: {e}"))?;
            r.run(
                "resolvectl",
                &["default-route".into(), self.iface.clone(), "true".into()],
            )
            .map_err(|e| format!("resolvectl default-route failed: {e}"))?;
            self.dns = true;
            self.dns_addr = Some(dns.to_string());
        }
        Ok(())
    }

    fn revert(&mut self) {
        let r = self.runner.clone();
        if self.dns {
            let _ = r.run("resolvectl", &["revert".into(), self.iface.clone()]);
            self.dns = false;
        }
        for cidr in self.routes.drain(..).rev() {
            let _ = r.run(
                "ip",
                &[
                    "route".into(),
                    "del".into(),
                    cidr,
                    "dev".into(),
                    self.iface.clone(),
                    "metric".into(),
                    "1".into(),
                ],
            );
        }
        for addr in self.addrs.drain(..).rev() {
            let _ = r.run(
                "ip",
                &[
                    "addr".into(),
                    "del".into(),
                    addr,
                    "dev".into(),
                    self.iface.clone(),
                ],
            );
        }
        let _ = r.run(
            "ip",
            &[
                "link".into(),
                "set".into(),
                "dev".into(),
                self.iface.clone(),
                "down".into(),
            ],
        );
    }
}

impl Drop for TunSystem {
    fn drop(&mut self) {
        self.revert();
        if self.outbound_iface.take().is_some() {
            crate::sockopt::set_outbound_interface(None);
        }
    }
}

/// 官方 `findOutboundInterface`：固定名字直接校验；`auto` 从默认路由里取
/// 非 tun、非 loopback、metric 最小的网卡。
fn find_outbound_interface(
    runner: &dyn SystemRunner,
    tun_name: &str,
    setting: &str,
) -> Result<String, String> {
    if setting != "auto" {
        if setting == tun_name {
            return Err("outbound interface cannot be the TUN interface".to_string());
        }
        if !std::path::Path::new(&format!("/sys/class/net/{setting}")).exists() {
            return Err(format!("interface {setting} not found"));
        }
        return Ok(setting.to_string());
    }
    let v4 = runner
        .output("ip", &["route".into(), "show".into(), "default".into()])
        .unwrap_or_default();
    if let Some(name) = pick_default_route(&v4, tun_name) {
        return Ok(name);
    }
    let v6 = runner
        .output(
            "ip",
            &["-6".into(), "route".into(), "show".into(), "default".into()],
        )
        .unwrap_or_default();
    pick_default_route(&v6, tun_name)
        .ok_or_else(|| "no usable outbound interface found".to_string())
}

/// `ip route show default` 的每行形如
/// `default via 192.168.1.1 dev eth0 proto dhcp src ... metric 100`。
fn pick_default_route(out: &str, tun_name: &str) -> Option<String> {
    let mut best: Option<(u64, String)> = None;
    for line in out.lines() {
        let mut dev = None;
        let mut metric = 0u64;
        let mut it = line.split_whitespace();
        while let Some(tok) = it.next() {
            match tok {
                "dev" => dev = it.next().map(|s| s.to_string()),
                "metric" => metric = it.next().and_then(|s| s.parse().ok()).unwrap_or(0),
                _ => {}
            }
        }
        let Some(dev) = dev else { continue };
        if dev == tun_name || dev == "lo" {
            continue;
        }
        if best.as_ref().is_none_or(|(m, _)| metric < *m) {
            best = Some((metric, dev));
        }
    }
    best.map(|(_, dev)| dev)
}

/// 官方 `systemDNSAddrs`：取第一个 IPv4（没有则第一个 IPv6）网关地址和它的下一个地址；
/// 前者是查询的源地址，后者是 resolvectl 要指向的 TUN 内应答地址。
fn system_dns_addrs(gateway: &[String]) -> Option<(std::net::IpAddr, std::net::IpAddr)> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    let mut first6 = None;
    for raw in gateway {
        let Some((addr, _)) = raw.split_once('/') else {
            continue;
        };
        let Ok(ip) = addr.parse::<IpAddr>() else {
            continue;
        };
        match ip {
            IpAddr::V4(v4) => {
                return Some((
                    IpAddr::V4(v4),
                    IpAddr::V4(Ipv4Addr::from(v4.to_bits().checked_add(1)?)),
                ))
            }
            IpAddr::V6(v6) => {
                first6.get_or_insert(v6);
            }
        }
    }
    let v6 = first6?;
    Some((
        IpAddr::V6(v6),
        IpAddr::V6(Ipv6Addr::from(v6.to_bits().checked_add(1)?)),
    ))
}

/// 官方 `verifyDNSRouting` 的 rxray 版：只有路由把 `<gateway+1>:53` 交给 DNS 出站，
/// 且解析器不会落回系统解析器时，才允许接管系统 DNS。
fn verify_dns_routing(
    ctx: &Ctx,
    inbound_tag: &str,
    source: std::net::IpAddr,
    address: std::net::IpAddr,
) -> Result<(), String> {
    if ctx.resolver.may_use_system_resolver() {
        return Err("DNS feature is the system resolver, takeover would loop".to_string());
    }
    let meta = crate::route::RouteMeta {
        source: Some(source),
        source_port: 49152,
        ..Default::default()
    };
    let (_, _, out) = ctx.route_summary(&address.to_string(), 53, "udp", inbound_tag, &meta);
    let out = out.ok_or_else(|| format!("no route for {address}:53"))?;
    let dns_capable = ctx
        .misc
        .iter()
        .any(|(t, m)| t == &out && matches!(m, crate::app::router::MiscOutbound::Dns(_)));
    if !dns_capable {
        return Err(format!("outbound {out} does not handle DNS"));
    }
    Ok(())
}

/// 官方 `netip.ParsePrefix(...).Masked()`：路由按掩码后的前缀写入。
fn mask_cidr(cidr: &str) -> Result<String, String> {
    use std::net::IpAddr;
    let (addr, bits) = cidr
        .split_once('/')
        .ok_or_else(|| format!("invalid system route {cidr}"))?;
    let ip: IpAddr = addr
        .parse()
        .map_err(|_| format!("invalid system route {cidr}"))?;
    let bits: u32 = bits
        .parse()
        .map_err(|_| format!("invalid system route {cidr}"))?;
    match ip {
        IpAddr::V4(v) => {
            if bits > 32 {
                return Err(format!("invalid system route {cidr}"));
            }
            let mask = if bits == 0 {
                0
            } else {
                u32::MAX << (32 - bits)
            };
            Ok(format!(
                "{}/{}",
                std::net::Ipv4Addr::from(v.to_bits() & mask),
                bits
            ))
        }
        IpAddr::V6(v) => {
            if bits > 128 {
                return Err(format!("invalid system route {cidr}"));
            }
            let mask = if bits == 0 {
                0
            } else {
                u128::MAX << (128 - bits)
            };
            Ok(format!(
                "{}/{}",
                std::net::Ipv6Addr::from(v.to_bits() & mask),
                bits
            ))
        }
    }
}

/// 启动 `tun` 入站。设备创建失败直接返回错误（官方 `Handler.Init` 同样直接失败）。
pub(crate) async fn start(
    ctx: Arc<Ctx>,
    tun: config::TunInbound,
    tag: &str,
) -> Result<tokio::task::JoinHandle<()>, String> {
    let dev = TunDevice::open(&tun.name, tun.mtu as usize)?;
    let runner: Arc<dyn SystemRunner> = Arc::new(CommandRunner);
    let outbound_iface = match tun.auto_outbounds_interface.as_deref() {
        Some(setting) => Some(find_outbound_interface(
            runner.as_ref(),
            &tun.name,
            setting,
        )?),
        None => None,
    };
    if tun.auto_system_dns_to_gateway {
        let (source, address) = system_dns_addrs(&tun.gateway)
            .ok_or_else(|| "no gateway, cannot derive a system DNS address".to_string())?;
        verify_dns_routing(&ctx, tag, source, address)
            .map_err(|e| format!("no DNS path at {address}:53: {e}"))?;
    }
    let mut sys = TunSystem::apply(runner, &tun)?;
    if let Some(iface) = outbound_iface {
        crate::sockopt::set_outbound_interface(Some(iface.clone()));
        sys.outbound_iface = Some(iface);
    }
    let name = dev.name.clone();
    log_line(
        LogLevel::Info,
        &format!(
            "transport/internet/tun: created tun device {name} (mtu={})",
            tun.mtu
        ),
    );
    let tag = tag.to_string();
    Ok(tokio::spawn(async move {
        if let Err(e) = run(ctx, dev, tag).await {
            eprintln!("rxray: tun inbound: {e}");
        }
        drop(sys);
    }))
}

async fn run(ctx: Arc<Ctx>, dev: TunDevice, tag: String) -> Result<(), String> {
    let (l3, mut reply_rx) = l3stack::start(
        ctx,
        l3stack::L3Config {
            mtu: dev.mtu.max(576),
            // TUN 入站没有「本端隧道地址」配置；不登记表示本端不接管 ICMP echo。
            local_addrs: Vec::new(),
            inbound_tag: tag,
        },
    );
    let fd = dev.fd;
    // SAFETY: fd 归 `TunDevice` 所有，在 `run()` 期间始终有效；
    // `Fd` 只是把裸 fd 借给 reactor，不负责关闭（关闭由 `TunDevice::drop` 做）。
    let afd = unsafe { AsyncFd::register(Fd(fd)) }
        .map_err(|_| format!("tun fd {fd}: register with reactor failed"))?;
    let mut buf = vec![0u8; dev.mtu.max(1280) + 64];
    loop {
        tokio::select! {
            // 设备 → 栈
            r = afd.readable() => {
                let mut guard = r.map_err(|e| format!("tun readable: {e}"))?;
                loop {
                    match guard.try_io(|inner| read_fd(inner.get_ref().0, &mut buf)) {
                        Ok(Ok(n)) if n > 0 => l3.inject(buf[..n].to_vec()),
                        Ok(Ok(_)) => break,
                        Ok(Err(e)) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Ok(Err(e)) => return Err(format!("tun read: {e}")),
                        // try_io 报 WouldBlock 时已经清过就绪位，直接跳出等下一轮。
                        Err(_) => break,
                    }
                }
            }
            // 栈 → 设备
            Some(pkt) = reply_rx.recv() => {
                write_all(fd, &pkt).await?;
            }
        }
    }
}

struct Fd(RawFd);
impl std::os::unix::io::AsRawFd for Fd {
    fn as_raw_fd(&self) -> RawFd {
        self.0
    }
}

fn read_fd(fd: RawFd, buf: &mut [u8]) -> std::io::Result<usize> {
    let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
    if n < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}

fn write_fd(fd: RawFd, data: &[u8]) -> std::io::Result<usize> {
    let n = unsafe { libc::write(fd, data.as_ptr() as *const libc::c_void, data.len()) };
    if n < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}

/// TUN 写入整包：内核侧几乎不会半包，`WouldBlock` 时短暂让出后重试。
async fn write_all(fd: RawFd, pkt: &[u8]) -> Result<(), String> {
    let mut off = 0;
    while off < pkt.len() {
        match write_fd(fd, &pkt[off..]) {
            Ok(0) => return Err("tun write: 0 bytes".to_string()),
            Ok(n) => off += n,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(format!("tun write: {e}")),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 名字过长/为空时必须在打 ioctl 之前就失败，且不泄漏 fd。
    #[test]
    fn rejects_bad_interface_name() {
        assert!(TunDevice::open("", 1500).is_err());
        assert!(TunDevice::open("0123456789abcdef", 1500).is_err());
    }

    /// 不论本机有没有 /dev/net/tun 都真的 open 一次：没设备必须报打开失败；
    /// 有设备（CI runner）则接受成功或权限失败，但不允许提前 return 空跑。
    #[test]
    fn reports_missing_device() {
        let exists = std::path::Path::new("/dev/net/tun").exists();
        match TunDevice::open("rxray-probe", 1500) {
            Ok(dev) => drop(dev),
            Err(e) => {
                if !exists {
                    assert!(e.contains("/dev/net/tun"), "{e}");
                } else {
                    assert!(!e.is_empty(), "open error must carry a reason");
                }
            }
        }
    }

    struct FakeRunner {
        calls: std::sync::Mutex<Vec<(String, Vec<String>)>>,
        fail_at: Option<usize>,
    }

    impl SystemRunner for FakeRunner {
        fn output(&self, _program: &str, _args: &[String]) -> Result<String, String> {
            Ok(String::new())
        }

        fn run(&self, program: &str, args: &[String]) -> Result<(), String> {
            let mut g = self.calls.lock().unwrap();
            g.push((program.to_string(), args.to_vec()));
            if self.fail_at == Some(g.len() - 1) {
                return Err("boom".to_string());
            }
            Ok(())
        }
    }

    fn tun_with(gateway: &[&str], routes: &[&str], dns: bool) -> config::TunInbound {
        config::TunInbound {
            name: "utun99".into(),
            desc: "Wintun".into(),
            mtu: 1500,
            gateway: gateway.iter().map(|s| s.to_string()).collect(),
            dns: Vec::new(),
            user_level: 0,
            auto_system_routing_table: routes.iter().map(|s| s.to_string()).collect(),
            auto_outbounds_interface: None,
            auto_system_dns_to_gateway: dns,
            auto_system_wfp_block_leak: Vec::new(),
        }
    }

    #[test]
    fn applies_addresses_and_routes_in_order() {
        let fake = Arc::new(FakeRunner {
            calls: std::sync::Mutex::new(Vec::new()),
            fail_at: None,
        });
        let t = tun_with(&["198.18.0.1/15"], &["1.2.3.4/24"], true);
        let sys = TunSystem::apply(fake.clone(), &t).unwrap();
        let calls = fake.calls.lock().unwrap().clone();
        let first: Vec<&str> = calls.iter().map(|(p, _)| p.as_str()).collect();
        assert_eq!(first.iter().filter(|p| **p == "ip").count(), 4);
        assert!(calls
            .iter()
            .any(|(p, a)| p == "ip" && a[0] == "addr" && a[1] == "add" && a[2] == "198.18.0.1/15"));
        assert!(calls
            .iter()
            .any(|(p, a)| p == "ip" && a[0] == "route" && a[1] == "add" && a[2] == "1.2.3.0/24"));
        assert!(calls
            .iter()
            .any(|(p, a)| p == "resolvectl" && a[0] == "dns" && a[2] == "198.18.0.2"));
        assert!(calls
            .iter()
            .any(|(p, a)| p == "resolvectl" && a[0] == "domain" && a[2] == "~."));
        assert!(calls
            .iter()
            .any(|(p, a)| p == "resolvectl" && a[0] == "default-route" && a[2] == "true"));
        drop(sys);
        let after = fake.calls.lock().unwrap().clone();
        assert!(after
            .iter()
            .any(|(p, a)| p == "resolvectl" && a[0] == "revert"));
        assert!(after
            .iter()
            .any(|(p, a)| p == "ip" && a[0] == "route" && a[1] == "del"));
        assert!(after
            .iter()
            .any(|(p, a)| p == "ip" && a[0] == "addr" && a[1] == "del"));
    }

    #[test]
    fn picks_lowest_metric_default_route_and_skips_tun() {
        let out = "default via 192.168.1.1 dev eth0 metric 100\n\
default via 10.0.0.1 dev utun99 metric 10\n\
default via 10.8.0.1 dev wlan0 metric 200\n";
        assert_eq!(pick_default_route(out, "utun99").as_deref(), Some("eth0"));
        assert_eq!(
            pick_default_route("default via 10.0.0.1 dev lo", "utun99"),
            None
        );
    }

    #[test]
    fn derives_dns_from_first_v4_or_v6_gateway() {
        let (src, dns) =
            system_dns_addrs(&["fc00::1/64".to_string(), "198.18.0.1/15".to_string()]).unwrap();
        assert_eq!(src.to_string(), "198.18.0.1");
        assert_eq!(dns.to_string(), "198.18.0.2");
        let (src, dns) = system_dns_addrs(&["fc00::1/64".to_string()]).unwrap();
        assert_eq!(src.to_string(), "fc00::1");
        assert_eq!(dns.to_string(), "fc00::2");
        assert!(system_dns_addrs(&[]).is_none());
    }

    #[test]
    fn rolls_back_on_route_failure() {
        let fake = Arc::new(FakeRunner {
            calls: std::sync::Mutex::new(Vec::new()),
            fail_at: Some(3),
        });
        let t = tun_with(&["198.18.0.1/15"], &["1.2.3.4/24"], false);
        assert!(TunSystem::apply(fake.clone(), &t).is_err());
        let calls = fake.calls.lock().unwrap().clone();
        assert!(calls
            .iter()
            .any(|(p, a)| p == "ip" && a[0] == "addr" && a[1] == "del"));
        assert!(calls
            .iter()
            .any(|(p, a)| p == "ip" && a[0] == "link" && a[4] == "down"));
    }

    #[test]
    fn mask_cidr_zeroes_host_bits_and_validates() {
        // v4：host 位清零，保留前缀
        assert_eq!(mask_cidr("192.168.1.100/24").unwrap(), "192.168.1.0/24");
        assert_eq!(mask_cidr("10.0.0.5/8").unwrap(), "10.0.0.0/8");
        assert_eq!(mask_cidr("172.16.5.5/16").unwrap(), "172.16.0.0/16");
        // /32 与 /0 边界
        assert_eq!(mask_cidr("192.168.1.1/32").unwrap(), "192.168.1.1/32");
        assert_eq!(mask_cidr("8.8.8.8/0").unwrap(), "0.0.0.0/0");
        // v6
        assert_eq!(mask_cidr("2001:db8::1234/64").unwrap(), "2001:db8::/64");
        assert_eq!(mask_cidr("::1/128").unwrap(), "::1/128");
        assert_eq!(mask_cidr("2001:db8::1/0").unwrap(), "::/0");

        // 非法输入
        assert!(mask_cidr("192.168.1.1").is_err()); // 缺斜杠
        assert!(mask_cidr("not-an-ip/24").is_err()); // 坏地址
        assert!(mask_cidr("1.2.3.4/xx").is_err()); // 坏前缀
        assert!(mask_cidr("1.2.3.4/33").is_err()); // v4 超 32
        assert!(mask_cidr("2001:db8::/129").is_err()); // v6 超 128
    }
}
