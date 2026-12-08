//! `tun` 入站：Linux TUN 设备读写循环，内层 IP 包交给 [`crate::proto::l3stack`]。
//!
//! 与 `wireguard` 入站共用同一套三层数据面：设备读出的 IP 包 `inject` 进栈，
//! 栈产出的回包写回设备。两者的差别只在「包从哪来」——TUN 是内核路由进来的，
//! WireGuard 是 UDP 解密出来的。
//!
//! 系统侧：按官方 `LinuxTun.Start` 的顺序设 MTU、拉起链路、加 `gateway` 地址、
//! 按 `autoSystemRoutingTable` 加 metric 1 路由，退出时逆序回收。DNS 接管
//! （`autoSystemDnsToGateway`）涉及官方 `verifyDNSRouting` 的路由探测，尚未实现。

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
}

/// TUN 的系统侧配置（官方 `LinuxTun.Start/Close` 的 `ip link` / 地址 / 路由部分）。
/// 申请顺序：MTU → up → 地址 → 路由；`Drop` 按相反顺序回收。
struct TunSystem {
    iface: String,
    runner: Arc<dyn SystemRunner>,
    addrs: Vec<String>,
    routes: Vec<String>,
}

impl TunSystem {
    fn apply(runner: Arc<dyn SystemRunner>, tun: &config::TunInbound) -> Result<Self, String> {
        let mut s = TunSystem {
            iface: tun.name.clone(),
            runner,
            addrs: Vec::new(),
            routes: Vec::new(),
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
            &["link".into(), "set".into(), "dev".into(), self.iface.clone(), "up".into()],
        )?;
        for addr in &tun.gateway {
            r.run(
                "ip",
                &["addr".into(), "add".into(), addr.clone(), "dev".into(), self.iface.clone()],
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
        Ok(())
    }

    fn revert(&mut self) {
        let r = self.runner.clone();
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
                &["addr".into(), "del".into(), addr, "dev".into(), self.iface.clone()],
            );
        }
        let _ = r.run(
            "ip",
            &["link".into(), "set".into(), "dev".into(), self.iface.clone(), "down".into()],
        );
    }
}

impl Drop for TunSystem {
    fn drop(&mut self) {
        self.revert();
    }
}

/// 官方 `netip.ParsePrefix(...).Masked()`：路由按掩码后的前缀写入。
fn mask_cidr(cidr: &str) -> Result<String, String> {
    use std::net::IpAddr;
    let (addr, bits) = cidr
        .split_once('/')
        .ok_or_else(|| format!("invalid system route {cidr}"))?;
    let ip: IpAddr = addr.parse().map_err(|_| format!("invalid system route {cidr}"))?;
    let bits: u32 = bits.parse().map_err(|_| format!("invalid system route {cidr}"))?;
    match ip {
        IpAddr::V4(v) => {
            if bits > 32 {
                return Err(format!("invalid system route {cidr}"));
            }
            let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
            Ok(format!("{}/{}", std::net::Ipv4Addr::from(v.to_bits() & mask), bits))
        }
        IpAddr::V6(v) => {
            if bits > 128 {
                return Err(format!("invalid system route {cidr}"));
            }
            let mask = if bits == 0 { 0 } else { u128::MAX << (128 - bits) };
            Ok(format!("{}/{}", std::net::Ipv6Addr::from(v.to_bits() & mask), bits))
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
    let sys = TunSystem::apply(Arc::new(CommandRunner), &tun)?;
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

    /// 没有 /dev/net/tun 时（容器里常见）报的是打开失败，而不是假成功。
    #[test]
    fn reports_missing_device() {
        if std::path::Path::new("/dev/net/tun").exists() {
            return;
        }
        let e = TunDevice::open("xray0", 1500).unwrap_err();
        assert!(e.contains("/dev/net/tun"), "{e}");
    }

    struct FakeRunner {
        calls: std::sync::Mutex<Vec<(String, Vec<String>)>>,
        fail_at: Option<usize>,
    }

    impl SystemRunner for FakeRunner {
        fn run(&self, program: &str, args: &[String]) -> Result<(), String> {
            let mut g = self.calls.lock().unwrap();
            g.push((program.to_string(), args.to_vec()));
            if self.fail_at == Some(g.len() - 1) {
                return Err("boom".to_string());
            }
            Ok(())
        }
    }

    fn tun_with(gateway: &[&str], routes: &[&str]) -> config::TunInbound {
        config::TunInbound {
            name: "utun99".into(),
            desc: "Wintun".into(),
            mtu: 1500,
            gateway: gateway.iter().map(|s| s.to_string()).collect(),
            dns: Vec::new(),
            user_level: 0,
            auto_system_routing_table: routes.iter().map(|s| s.to_string()).collect(),
            auto_outbounds_interface: None,
            auto_system_dns_to_gateway: false,
            auto_system_wfp_block_leak: Vec::new(),
        }
    }

    #[test]
    fn applies_addresses_and_routes_in_order() {
        let fake = Arc::new(FakeRunner {
            calls: std::sync::Mutex::new(Vec::new()),
            fail_at: None,
        });
        let t = tun_with(&["198.18.0.1/15"], &["1.2.3.4/24"]);
        let sys = TunSystem::apply(fake.clone(), &t).unwrap();
        let calls = fake.calls.lock().unwrap().clone();
        let first: Vec<&str> = calls.iter().map(|(p, _)| p.as_str()).collect();
        assert_eq!(first.iter().filter(|p| **p == "ip").count(), 4);
        assert!(calls.iter().any(|(p, a)| p == "ip"
            && a[0] == "addr" && a[1] == "add" && a[2] == "198.18.0.1/15"));
        assert!(calls.iter().any(|(p, a)| p == "ip"
            && a[0] == "route" && a[1] == "add" && a[2] == "1.2.3.0/24"));
        drop(sys);
        let after = fake.calls.lock().unwrap().clone();
        assert!(after.iter().any(|(p, a)| p == "ip" && a[0] == "route" && a[1] == "del"));
        assert!(after.iter().any(|(p, a)| p == "ip" && a[0] == "addr" && a[1] == "del"));
    }

    #[test]
    fn rolls_back_on_route_failure() {
        let fake = Arc::new(FakeRunner {
            calls: std::sync::Mutex::new(Vec::new()),
            fail_at: Some(3),
        });
        let t = tun_with(&["198.18.0.1/15"], &["1.2.3.4/24"]);
        assert!(TunSystem::apply(fake.clone(), &t).is_err());
        let calls = fake.calls.lock().unwrap().clone();
        assert!(calls.iter().any(|(p, a)| p == "ip" && a[0] == "addr" && a[1] == "del"));
        assert!(calls.iter().any(|(p, a)| p == "ip" && a[0] == "link" && a[4] == "down"));
    }
}
