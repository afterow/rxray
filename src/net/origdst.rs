//! `SO_ORIGINAL_DST`：拿 `iptables -t nat ... -j REDIRECT` 之前的原始目的地址。
//!
//! 官方把这件事放在传输层（`transport/internet/tcp/redirect.go`）：监听 socket 上装
//! `tcpRedirect`，accept 后 `getsockopt(SO_ORIGINAL_DST)`，把结果塞进
//! `session.ContextWithOutbound(ctx, &outbound)`，`dokodemo-door` 的 `followRedirect`
//! 再从 context 里把它取出来当目标。
//!
//! rxray 没有那层 context 传递，直接在 `dokodemo-door` 的 accept 之后取一次，
//! 语义等价。非 Linux 平台没有这个选项，调用方按「取不到」处理。

use std::net::SocketAddr;

/// `SO_ORIGINAL_DST` 在 Linux 上是 `SOL_IP` 层、值 80（内核头里叫
/// `SO_ORIGINAL_DST`，glibc 不导出，所以这里写死）。
#[cfg(target_os = "linux")]
const SO_ORIGINAL_DST: libc::c_int = 80;

/// 取这条已 accept 的 TCP 连接的原始目的地址。
///
/// 没有 NAT 记录时内核会填回「连接当前看到的本地地址」，调用方要自己判断这算不算有效
/// 重定向（`dokodemo-door` 那边不判断：官方在没有 outbound target 时也是直接失败）。
#[cfg(target_os = "linux")]
pub fn original_dst(fd: std::os::fd::RawFd) -> std::io::Result<SocketAddr> {
    use std::net::{Ipv4Addr, SocketAddrV4};

    let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    let ret = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_IP,
            SO_ORIGINAL_DST,
            &mut addr as *mut libc::sockaddr_in as *mut libc::c_void,
            &mut len,
        )
    };
    if ret != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // `sin_addr.s_addr` / `sin_port` 都是网络字节序。
    let ip = Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr));
    let port = u16::from_be(addr.sin_port);
    Ok(SocketAddr::V4(SocketAddrV4::new(ip, port)))
}

#[cfg(not(target_os = "linux"))]
pub fn original_dst(_fd: i32) -> std::io::Result<SocketAddr> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "SO_ORIGINAL_DST is only available on Linux",
    ))
}
