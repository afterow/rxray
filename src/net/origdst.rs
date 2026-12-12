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

/// Linux 的 `IP_RECVORIGDSTADDR`（内核头里是 20，`libc` 在 linux_like 下不保证导出）。
#[cfg(target_os = "linux")]
const IP_RECVORIGDSTADDR: libc::c_int = 20;

/// Linux 的 `IPV6_RECVORIGDSTADDR`（`<linux/in6.h>` 里是 74）。
#[cfg(target_os = "linux")]
const IPV6_RECVORIGDSTADDR: libc::c_int = 74;

/// 在 UDP 监听 socket 上打开「随包带原始目的地址」。`followRedirect` 的 UDP 路径用。
///
/// 按监听地址的族选选项：IPv4 socket 走 `IP_RECVORIGDSTADDR`，IPv6 socket 走
/// `IPV6_RECVORIGDSTADDR`。双栈 socket（`::` 且 `v6only` 关）只有 IPv6 那条生效，
/// IPv4 映射地址的包拿不到辅助数据 —— 与官方 `IPV6_TRANSPARENT` 的那个 socket 一致。
#[cfg(target_os = "linux")]
pub fn enable_udp_orig_dst(socket: &tokio::net::UdpSocket) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;

    let (level, opt) = match socket.local_addr() {
        Ok(a) if a.is_ipv6() => (libc::SOL_IPV6, IPV6_RECVORIGDSTADDR),
        _ => (libc::SOL_IP, IP_RECVORIGDSTADDR),
    };
    let on: libc::c_int = 1;
    let ret = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            opt,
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

/// 读一个 UDP 包，同时取出原始目的地址辅助数据（REDIRECT 之前的地址）。
///
/// IPv4 走 `IP_ORIGDSTADDR`、IPv6 走 `IPV6_ORIGDSTADDR`，族从 `msg_name` 判。拿不到
/// 辅助数据时 `orig` 为 `None`，调用方按「没有重定向」处理。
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
    let mut src: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut libc::c_void,
        iov_len: buf.len(),
    };
    // IPv6 的 `IPV6_ORIGDSTADDR` 是 28 字节，留着放多条 cmsg 的余量。
    let mut cmsg = [0u8; 128];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = &mut src as *mut libc::sockaddr_storage as *mut libc::c_void;
    msg.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = cmsg.len();

    let n = unsafe { libc::recvmsg(fd, &mut msg, 0) };
    if n < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let peer = sockaddr_to_socketaddr(&src).ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "unknown address family")
    })?;

    let mut orig = None;
    let mut c = unsafe { libc::CMSG_FIRSTHDR(&msg) };
    while !c.is_null() {
        let h = unsafe { &*c };
        let dlen = h.cmsg_len as usize - unsafe { libc::CMSG_LEN(0) } as usize;
        let data = unsafe { std::slice::from_raw_parts(libc::CMSG_DATA(c), dlen) };
        if let Some(a) = cmsg_orig_dst(h.cmsg_level, h.cmsg_type, data) {
            orig = Some(a);
            break;
        }
        c = unsafe { libc::CMSG_NXTHDR(&msg, c) };
    }
    Ok((n as usize, peer, orig))
}

/// `sockaddr_storage` → `SocketAddr`（只认 AF_INET / AF_INET6）。
#[cfg(target_os = "linux")]
fn sockaddr_to_socketaddr(ss: &libc::sockaddr_storage) -> Option<SocketAddr> {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

    match ss.ss_family as libc::c_int {
        libc::AF_INET => {
            let a = unsafe { &*(ss as *const libc::sockaddr_storage as *const libc::sockaddr_in) };
            Some(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr)),
                u16::from_be(a.sin_port),
            )))
        }
        libc::AF_INET6 => {
            let a = unsafe { &*(ss as *const libc::sockaddr_storage as *const libc::sockaddr_in6) };
            Some(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from(a.sin6_addr.s6_addr),
                u16::from_be(a.sin6_port),
                u32::from_be(a.sin6_flowinfo),
                a.sin6_scope_id,
            )))
        }
        _ => None,
    }
}

/// 解析一条 `cmsg` 是否是「原始目的地址」，是就转成 `SocketAddr`。
///
/// 单独拆出来是为了能脱离内核填数据做单测：本机的内核连 IPv4 的辅助数据都不填，
/// IPv6 更不一定，真跑不了的路径至少要把「字节怎么解」锁住。
#[cfg(target_os = "linux")]
fn cmsg_orig_dst(level: libc::c_int, ty: libc::c_int, data: &[u8]) -> Option<SocketAddr> {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

    if level == libc::SOL_IP && ty == IP_RECVORIGDSTADDR && data.len() >= 16 {
        let mut a: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        unsafe {
            std::ptr::copy_nonoverlapping(
                data.as_ptr(),
                &mut a as *mut libc::sockaddr_in as *mut u8,
                16,
            );
        }
        return Some(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr)),
            u16::from_be(a.sin_port),
        )));
    }
    if level == libc::SOL_IPV6 && ty == IPV6_RECVORIGDSTADDR && data.len() >= 28 {
        let mut a: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
        unsafe {
            std::ptr::copy_nonoverlapping(
                data.as_ptr(),
                &mut a as *mut libc::sockaddr_in6 as *mut u8,
                28,
            );
        }
        return Some(SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::from(a.sin6_addr.s6_addr),
            u16::from_be(a.sin6_port),
            u32::from_be(a.sin6_flowinfo),
            a.sin6_scope_id,
        )));
    }
    None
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

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::net::{Ipv6Addr, SocketAddr};

    fn v4(ip: [u8; 4], port: u16) -> Vec<u8> {
        // sockaddr_in：family(2) port(2, 网络序) addr(4) 其余 8 字节补零。
        let mut b = vec![0u8; 16];
        b[0..2].copy_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
        b[2..4].copy_from_slice(&port.to_be_bytes());
        b[4..8].copy_from_slice(&ip);
        b
    }

    fn v6(ip: [u8; 16], port: u16, flowinfo: u32, scope: u32) -> Vec<u8> {
        let mut b = vec![0u8; 28];
        b[0..2].copy_from_slice(&(libc::AF_INET6 as u16).to_ne_bytes());
        b[2..4].copy_from_slice(&port.to_be_bytes());
        b[4..8].copy_from_slice(&flowinfo.to_be_bytes());
        b[8..24].copy_from_slice(&ip);
        b[24..28].copy_from_slice(&scope.to_ne_bytes());
        b
    }

    #[test]
    fn cmsg_orig_dst_v4() {
        let d = v4([192, 0, 2, 1], 8080);
        let got = cmsg_orig_dst(libc::SOL_IP, IP_RECVORIGDSTADDR, &d);
        assert_eq!(got, Some("192.0.2.1:8080".parse::<SocketAddr>().unwrap()));
        // 别的选项、短的、别的层都不认。
        assert_eq!(cmsg_orig_dst(libc::SOL_IP, 99, &d), None);
        assert_eq!(
            cmsg_orig_dst(libc::SOL_IP, IP_RECVORIGDSTADDR, &d[..15]),
            None
        );
        assert_eq!(
            cmsg_orig_dst(libc::SOL_IPV6, IPV6_RECVORIGDSTADDR, &d),
            None
        );
    }

    #[test]
    fn cmsg_orig_dst_v6() {
        let mut ip = [0u8; 16];
        ip[15] = 1; // ::1
        let d = v6(ip, 53, 0, 0);
        let got = cmsg_orig_dst(libc::SOL_IPV6, IPV6_RECVORIGDSTADDR, &d);
        assert_eq!(got, Some("[::1]:53".parse::<SocketAddr>().unwrap()));
        // 链路本地地址带 scope，别把它丢了。
        let mut ll = [0u8; 16];
        ll[0] = 0xfe;
        ll[1] = 0x80;
        ll[15] = 0x02;
        let got = cmsg_orig_dst(libc::SOL_IPV6, IPV6_RECVORIGDSTADDR, &v6(ll, 443, 0, 3));
        assert_eq!(got, Some("[fe80::2%3]:443".parse::<SocketAddr>().unwrap()));
        // IPv6 cmsg 只有 16 字节（IPv4 的长度）不认。
        assert_eq!(
            cmsg_orig_dst(libc::SOL_IPV6, IPV6_RECVORIGDSTADDR, &d[..16]),
            None
        );
    }

    #[test]
    fn sockaddr_storage_roundtrip() {
        let mut ss4: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        ss4.ss_family = libc::AF_INET as u16;
        let a4 = unsafe { &mut *(&mut ss4 as *mut _ as *mut libc::sockaddr_in) };
        a4.sin_addr.s_addr = u32::from_ne_bytes([10, 0, 0, 7]);
        a4.sin_port = 1234u16.to_be();
        assert_eq!(
            sockaddr_to_socketaddr(&ss4),
            Some("10.0.0.7:1234".parse::<SocketAddr>().unwrap())
        );

        let mut ss6: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        ss6.ss_family = libc::AF_INET6 as u16;
        let a6 = unsafe { &mut *(&mut ss6 as *mut _ as *mut libc::sockaddr_in6) };
        a6.sin6_addr.s6_addr[15] = 1;
        a6.sin6_port = 80u16.to_be();
        assert_eq!(
            sockaddr_to_socketaddr(&ss6),
            Some("[::1]:80".parse::<SocketAddr>().unwrap())
        );

        let mut none: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        none.ss_family = 0;
        assert_eq!(sockaddr_to_socketaddr(&none), None);
    }

    #[test]
    fn cmsg_orig_dst_length_and_type_boundaries() {
        // 空数据与过短数据都不认。
        assert_eq!(cmsg_orig_dst(libc::SOL_IP, IP_RECVORIGDSTADDR, &[]), None);
        // IPv4 数据超过 16 字节仍按前 16 字节解析。
        let mut d4 = v4([10, 0, 0, 9], 9999);
        d4.extend_from_slice(&[0u8; 4]);
        assert_eq!(
            cmsg_orig_dst(libc::SOL_IP, IP_RECVORIGDSTADDR, &d4),
            Some("10.0.0.9:9999".parse::<SocketAddr>().unwrap())
        );
        // IPv6 差 1 字节（27）不认；类型不对不认。
        let d6 = v6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], 53, 0, 0);
        assert_eq!(
            cmsg_orig_dst(libc::SOL_IPV6, IPV6_RECVORIGDSTADDR, &d6[..27]),
            None
        );
        assert_eq!(cmsg_orig_dst(libc::SOL_IPV6, 99, &d6), None);
        // IPv6 flowinfo 必须保留。
        let d6f = v6(
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            443,
            0x1234_5678,
            0,
        );
        let got = cmsg_orig_dst(libc::SOL_IPV6, IPV6_RECVORIGDSTADDR, &d6f).unwrap();
        match got {
            SocketAddr::V6(a) => assert_eq!(a.flowinfo(), 0x1234_5678),
            other => panic!("应为 V6，实际 {other}"),
        }
    }

    #[test]
    fn sockaddr_v6_flow_scope_and_unknown_family() {
        let mut ss6: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        ss6.ss_family = libc::AF_INET6 as u16;
        let a6 = unsafe { &mut *(&mut ss6 as *mut _ as *mut libc::sockaddr_in6) };
        a6.sin6_addr.s6_addr[15] = 1;
        a6.sin6_port = 80u16.to_be();
        a6.sin6_flowinfo = 0xdead_beefu32.to_be();
        a6.sin6_scope_id = 3;
        let got = sockaddr_to_socketaddr(&ss6).unwrap();
        match got {
            SocketAddr::V6(a) => {
                assert_eq!(*a.ip(), Ipv6Addr::LOCALHOST);
                assert_eq!(a.port(), 80);
                assert_eq!(a.flowinfo(), 0xdead_beef);
                assert_eq!(a.scope_id(), 3);
            }
            other => panic!("应为 V6，实际 {other}"),
        }
        // 非 IP 族（AF_UNIX）返回 None。
        let mut unix: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        unix.ss_family = libc::AF_UNIX as u16;
        assert_eq!(sockaddr_to_socketaddr(&unix), None);
    }

    #[test]
    fn original_dst_invalid_fd_returns_error() {
        // 非法 fd 走 getsockopt 错误映射，不 panic。
        assert!(original_dst(-1).is_err());
    }

    #[tokio::test]
    async fn enable_udp_orig_dst_v4_and_v6() {
        let v4 = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        assert!(enable_udp_orig_dst(&v4).is_ok());
        // IPv6 回环在 CI Linux 上可用；若环境禁用则跳过该族断言。
        if let Ok(v6) = tokio::net::UdpSocket::bind("[::1]:0").await {
            assert!(enable_udp_orig_dst(&v6).is_ok());
        }
    }

    #[tokio::test]
    async fn recv_with_orig_dst_loopback_packet() {
        let rx = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        enable_udp_orig_dst(&rx).unwrap();
        let rx_addr = rx.local_addr().unwrap();
        let tx = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let tx_addr = tx.local_addr().unwrap();
        let payload = b"ping-orig-dst";
        tx.send_to(payload, rx_addr).await.unwrap();

        let mut buf = [0u8; 64];
        let (n, peer, orig) = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            recv_with_orig_dst(&rx, &mut buf),
        )
        .await
        .expect("recv_with_orig_dst 超时")
        .unwrap();
        assert_eq!(n, payload.len());
        assert_eq!(&buf[..n], payload);
        assert_eq!(peer, tx_addr);
        // 非 NAT 回环通常无 orig 辅助数据；若内核填了也必须是合法 IPv4 地址。
        if let Some(o) = orig {
            assert!(o.is_ipv4());
        }
    }
}
