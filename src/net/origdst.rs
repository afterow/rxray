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

/// Linux 的 `IP_RECVORIGDSTADDR`（内核头里是 20，glibc 不导出）。
#[cfg(target_os = "linux")]
const IP_RECVORIGDSTADDR: libc::c_int = 20;

/// 在 UDP 监听 socket 上打开「随包带原始目的地址」。`followRedirect` 的 UDP 路径用。
#[cfg(target_os = "linux")]
pub fn enable_udp_orig_dst(socket: &tokio::net::UdpSocket) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;

    let on: libc::c_int = 1;
    let ret = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_IP,
            IP_RECVORIGDSTADDR,
            &on as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if ret != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn enable_udp_orig_dst(_socket: &tokio::net::UdpSocket) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "IP_RECVORIGDSTADDR is only available on Linux",
    ))
}

/// 读一个 UDP 包，同时取出 `IP_ORIGDSTADDR` 辅助数据（REDIRECT 之前的原始目的地址）。
///
/// 只在 IPv4 socket 上有意义：dokodemo 的 UDP 重定向场景就是 IPv4。拿不到辅助数据时
/// `orig` 为 `None`，调用方按「没有重定向」处理。
#[cfg(target_os = "linux")]
pub async fn recv_with_orig_dst(
    socket: &tokio::net::UdpSocket,
    buf: &mut [u8],
) -> std::io::Result<(usize, SocketAddr, Option<SocketAddr>)> {
    use std::os::fd::AsRawFd;

    loop {
        socket.readable().await?;
        // `try_io` 在 `WouldBlock` 时会把 readiness 清掉，下一轮 `readable()` 重新等。
        let interest = tokio::io::Interest::READABLE;
        let fd = socket.as_raw_fd();
        match socket.try_io(interest, || recvmsg_one(fd, buf)) {
            Ok(v) => return Ok(v),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(e) => return Err(e),
        }
    }
}

#[cfg(target_os = "linux")]
fn recvmsg_one(
    fd: std::os::fd::RawFd,
    buf: &mut [u8],
) -> std::io::Result<(usize, SocketAddr, Option<SocketAddr>)> {
    use std::net::{Ipv4Addr, SocketAddrV4};

    let mut src: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut libc::c_void,
        iov_len: buf.len(),
    };
    // 一条 IPv4 的 `IP_ORIGDSTADDR` 是 16 字节 `sockaddr_in`，128 字节足够放多条 cmsg。
    let mut cmsg = [0u8; 128];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = &mut src as *mut libc::sockaddr_in as *mut libc::c_void;
    msg.msg_namelen = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = cmsg.len();

    let n = unsafe { libc::recvmsg(fd, &mut msg, 0) };
    if n < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let peer = SocketAddr::V4(SocketAddrV4::new(
        Ipv4Addr::from(u32::from_be(src.sin_addr.s_addr)),
        u16::from_be(src.sin_port),
    ));

    let mut orig = None;
    let mut c = unsafe { libc::CMSG_FIRSTHDR(&msg) };
    while !c.is_null() {
        let h = unsafe { &*c };
        if h.cmsg_level == libc::SOL_IP && h.cmsg_type == IP_RECVORIGDSTADDR {
            let mut dst: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            unsafe {
                std::ptr::copy_nonoverlapping(
                    libc::CMSG_DATA(c),
                    &mut dst as *mut libc::sockaddr_in as *mut u8,
                    std::mem::size_of::<libc::sockaddr_in>(),
                );
            }
            orig = Some(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::from(u32::from_be(dst.sin_addr.s_addr)),
                u16::from_be(dst.sin_port),
            )));
            break;
        }
        c = unsafe { libc::CMSG_NXTHDR(&msg, c) };
    }
    Ok((n as usize, peer, orig))
}

#[cfg(not(target_os = "linux"))]
pub async fn recv_with_orig_dst(
    _socket: &tokio::net::UdpSocket,
    _buf: &mut [u8],
) -> std::io::Result<(usize, SocketAddr, Option<SocketAddr>)> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "IP_RECVORIGDSTADDR is only available on Linux",
    ))
}
