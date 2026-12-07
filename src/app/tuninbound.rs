//! `tun` 入站：Linux TUN 设备读写循环，内层 IP 包交给 [`crate::proto::l3stack`]。
//!
//! 与 `wireguard` 入站共用同一套三层数据面：设备读出的 IP 包 `inject` 进栈，
//! 栈产出的回包写回设备。两者的差别只在「包从哪来」——TUN 是内核路由进来的，
//! WireGuard 是 UDP 解密出来的。
//!
//! 说明：本模块只创建**设备**并收发报文，不配置地址/路由（官方 `proxy/tun`
//! 同样只 NewTun，地址与路由由用户侧 `ip` / `wg-quick` 一类工具负责）。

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

/// 启动 `tun` 入站。设备创建失败直接返回错误（官方 `Handler.Init` 同样直接失败）。
pub(crate) async fn start(
    ctx: Arc<Ctx>,
    tun: config::TunInbound,
    tag: &str,
) -> Result<tokio::task::JoinHandle<()>, String> {
    let dev = TunDevice::open(&tun.name, tun.mtu as usize)?;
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
}
