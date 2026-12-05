//! 真实 ICMP socket（Linux）。
//!
//! 客户端：`dgram` 走非特权 ping socket（`SOCK_DGRAM, IPPROTO_ICMP`，内核把
//! echo 的 id 改写成 socket 本地端口），否则走 `SOCK_RAW`（需要 `CAP_NET_RAW`）。
//! 服务端：官方在 Linux 恒用 raw，并用 `IP_PKTINFO`/`IPV6_PKTINFO` 拿到报文的
//! 目的地址，回包时指定同源地址 —— 这里照抄。
//!
//! 收发都在后台线程：一个发送线程 + 两个接收线程（v4/v6），接收用非阻塞
//! `recvmsg` + 1ms 退避（ICMP 隧道吞吐本来就在「包/秒」量级）。

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::fd::AsRawFd;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    mpsc, Arc,
};
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, Type};

use super::icmp::{parse, HDR_LEN, UDPSIZE};
use super::link::{Frame, IcmpIo, Inbox, SrcIo};

/// 一次发送请求。`src` 为 `Some` 时用 `IP_PKTINFO`/`IPV6_PKTINFO` 指定源地址
/// （服务端回包固定用请求的目的地址）。
pub struct SendReq {
    pub dst: IpAddr,
    pub src: Option<IpAddr>,
    pub ty: u8,
    pub id: u16,
    pub seq: u16,
    pub data: Vec<u8>,
}

pub struct OsIcmp {
    out: mpsc::Sender<SendReq>,
    stop: Arc<AtomicBool>,
    pub inbox: Inbox,
    pub dgram: bool,
}

struct Socks {
    v4: Option<Arc<Socket>>,
    v6: Option<Arc<Socket>>,
}

impl OsIcmp {
    /// `server=true` 时按官方口径只用 raw（`dgram` 对服务端不生效）。
    pub fn bind(dgram: bool, server: bool, inbox: Inbox) -> io::Result<Arc<Self>> {
        let dgram = dgram && !server;
        let ty = if dgram { Type::DGRAM } else { Type::RAW };
        let v4 = Socket::new(Domain::IPV4, ty, Some(Protocol::ICMPV4)).and_then(|s| {
            s.bind(&SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)).into())?;
            set_pktinfo4(&s)?;
            s.set_nonblocking(true)?;
            Ok(Arc::new(s))
        });
        let v6 = Socket::new(Domain::IPV6, ty, Some(Protocol::ICMPV6)).and_then(|s| {
            s.bind(&SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0)).into())?;
            set_pktinfo6(&s)?;
            s.set_nonblocking(true)?;
            Ok(Arc::new(s))
        });
        // 官方要求两个族都开；任一失败就把错误并起来报（`errors.Combine`）。
        let (v4, v6) = match (v4, v6) {
            (Ok(a), Ok(b)) => (a, b),
            (Err(e), Err(f)) => return Err(io::Error::other(format!("{e}; {f}"))),
            (Err(e), _) => return Err(e),
            (_, Err(f)) => return Err(f),
        };
        let socks = Arc::new(Socks {
            v4: Some(v4),
            v6: Some(v6),
        });
        let (tx, rx) = mpsc::channel();
        let stop = Arc::new(AtomicBool::new(false));

        // 接收线程：v4 / v6 各一条。
        for v6_side in [false, true] {
            let socks = socks.clone();
            let inbox = inbox.clone();
            let stop = stop.clone();
            std::thread::Builder::new()
                .name(if v6_side {
                    "xicmp-rx6".into()
                } else {
                    "xicmp-rx4".into()
                })
                .spawn(move || recv_loop(socks, v6_side, dgram, inbox, stop))?;
        }
        // 发送线程。
        let socks2 = socks.clone();
        let stop2 = stop.clone();
        std::thread::Builder::new()
            .name("xicmp-tx".into())
            .spawn(move || send_loop(socks2, dgram, rx, stop2))?;

        Ok(Arc::new(Self {
            out: tx,
            stop,
            inbox,
            dgram,
        }))
    }

    pub fn send_req(&self, req: SendReq) {
        let _ = self.out.send(req);
    }
}

impl IcmpIo for OsIcmp {
    fn send(&self, dst: IpAddr, ty: u8, id: u16, seq: u16, data: &[u8]) -> io::Result<()> {
        self.send_req(SendReq {
            dst,
            src: None,
            ty,
            id,
            seq,
            data: data.to_vec(),
        });
        Ok(())
    }
}

impl SrcIo for OsIcmp {
    fn send_req_with_src(
        &self,
        dst: IpAddr,
        src: Option<IpAddr>,
        ty: u8,
        id: u16,
        seq: u16,
        data: &[u8],
    ) -> io::Result<()> {
        self.send_req(SendReq {
            dst,
            src,
            ty,
            id,
            seq,
            data: data.to_vec(),
        });
        Ok(())
    }
}

impl Drop for OsIcmp {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.inbox.close();
    }
}

fn recv_loop(socks: Arc<Socks>, v6: bool, dgram: bool, inbox: Inbox, stop: Arc<AtomicBool>) {
    let sock = if v6 {
        socks.v6.clone()
    } else {
        socks.v4.clone()
    };
    let Some(sock) = sock else { return };
    let fd = sock.as_raw_fd();
    loop {
        if stop.load(Ordering::SeqCst) {
            return;
        }
        match recv_one(fd, v6, dgram) {
            Ok(Some((data, src, dst))) => {
                // 与官方一样在这里就筛掉非 echo、解析失败、IPv4 校验和错的包；
                // 各端（客户端看 reply、服务端看 request）的 type 过滤留给上层。
                if let Some((e, body)) = parse(&data, !v6) {
                    inbox.push(Frame {
                        ty: e.ty,
                        id: e.id,
                        seq: e.seq,
                        data: body.to_vec(),
                        src,
                        dst,
                    });
                }
            }
            Ok(None) => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(_) => return,
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn send_loop(socks: Arc<Socks>, dgram: bool, rx: mpsc::Receiver<SendReq>, stop: Arc<AtomicBool>) {
    loop {
        if stop.load(Ordering::SeqCst) {
            return;
        }
        match rx.recv_timeout(Duration::from_millis(5)) {
            Ok(req) => {
                if let Err(e) = send_one(&socks, dgram, &req) {
                    crate::log_line(crate::LogLevel::Error, &format!("xicmp: send err {e}"));
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => return,
        }
    }
}

fn send_one(socks: &Socks, dgram: bool, req: &SendReq) -> io::Result<()> {
    let v6 = req.dst.is_ipv6();
    let sock = if v6 {
        socks.v6.as_ref()
    } else {
        socks.v4.as_ref()
    };
    let Some(sock) = sock else {
        return Err(io::Error::other("xicmp: no socket"));
    };
    // 客户端正文 = `[clientID(8)][payload]`，服务端回包正文 = 裸 payload；
    // 这里统一按官方 `marshal(..., dataLen)` 的口径，正文由上层组好。
    let pkt = super::icmp::marshal(req.ty, req.id, req.seq, &req.data, !v6);
    let mut iov = libc::iovec {
        iov_base: pkt.as_ptr() as *mut _,
        iov_len: pkt.len(),
    };
    let dst_sa = socket2::SockAddr::from(SocketAddr::new(req.dst, 0));
    let mut mh: libc::msghdr = unsafe { std::mem::zeroed() };
    mh.msg_name = dst_sa.as_ptr() as *mut _;
    mh.msg_namelen = dst_sa.len() as _;
    mh.msg_iov = &mut iov;
    mh.msg_iovlen = 1;
    // 服务端回包：按官方 `ipv4.ControlMessage{Src: r.dst}` 指定源地址。
    let mut cmsg = vec![0u8; 256];
    if let Some(src) = req.src {
        unsafe {
            let ch = cmsg.as_mut_ptr() as *mut libc::cmsghdr;
            if !v6 {
                let IpAddr::V4(v4) = src else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "xicmp: family mismatch",
                    ));
                };
                (*ch).cmsg_level = libc::IPPROTO_IP;
                (*ch).cmsg_type = libc::IP_PKTINFO;
                (*ch).cmsg_len =
                    libc::CMSG_LEN(std::mem::size_of::<libc::in_pktinfo>() as u32) as _;
                let pi = libc::CMSG_DATA(ch) as *mut libc::in_pktinfo;
                (*pi).ipi_ifindex = 0;
                (*pi).ipi_spec_dst = libc::in_addr {
                    s_addr: u32::from_ne_bytes(v4.octets()),
                };
                (*pi).ipi_addr = libc::in_addr { s_addr: 0 };
                mh.msg_control = ch as *mut _;
                mh.msg_controllen =
                    libc::CMSG_SPACE(std::mem::size_of::<libc::in_pktinfo>() as u32) as _;
            } else {
                let IpAddr::V6(v6a) = src else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "xicmp: family mismatch",
                    ));
                };
                (*ch).cmsg_level = libc::IPPROTO_IPV6;
                (*ch).cmsg_type = libc::IPV6_PKTINFO;
                (*ch).cmsg_len =
                    libc::CMSG_LEN(std::mem::size_of::<libc::in6_pktinfo>() as u32) as _;
                let pi = libc::CMSG_DATA(ch) as *mut libc::in6_pktinfo;
                (*pi).ipi6_addr = libc::in6_addr {
                    s6_addr: v6a.octets(),
                };
                (*pi).ipi6_ifindex = 0;
                mh.msg_control = ch as *mut _;
                mh.msg_controllen =
                    libc::CMSG_SPACE(std::mem::size_of::<libc::in6_pktinfo>() as u32) as _;
            }
        }
    }
    let r = unsafe { libc::sendmsg(sock.as_raw_fd(), &mh, 0) };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    let _ = dgram;
    Ok(())
}

fn set_pktinfo4(s: &Socket) -> io::Result<()> {
    let v: libc::c_int = 1;
    unsafe {
        let r = libc::setsockopt(
            s.as_raw_fd(),
            libc::IPPROTO_IP,
            libc::IP_PKTINFO,
            std::ptr::addr_of!(v).cast(),
            std::mem::size_of::<libc::c_int>() as _,
        );
        if r != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn set_pktinfo6(s: &Socket) -> io::Result<()> {
    let v: libc::c_int = 1;
    unsafe {
        let r = libc::setsockopt(
            s.as_raw_fd(),
            libc::IPPROTO_IPV6,
            libc::IPV6_RECVPKTINFO,
            std::ptr::addr_of!(v).cast(),
            std::mem::size_of::<libc::c_int>() as _,
        );
        if r != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// 一次 `recvmsg`：返回 `(icmp 报文, 源地址, 目的地址)`。
/// raw IPv4 的 `recv` 带 IP 头（Linux），按 `ihl` 剥掉；dgram 与 IPv6 不带。
fn recv_one(
    fd: libc::c_int,
    v6: bool,
    dgram: bool,
) -> io::Result<Option<(Vec<u8>, IpAddr, IpAddr)>> {
    let mut buf = vec![0u8; UDPSIZE + 64];
    let mut cmsg = vec![0u8; 256];
    let mut name = [0u8; 128];
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut _,
        iov_len: buf.len(),
    };
    let mut mh: libc::msghdr = unsafe { std::mem::zeroed() };
    mh.msg_name = name.as_mut_ptr() as *mut _;
    mh.msg_namelen = name.len() as _;
    mh.msg_iov = &mut iov;
    mh.msg_iovlen = 1;
    mh.msg_control = cmsg.as_mut_ptr() as *mut _;
    mh.msg_controllen = cmsg.len() as _;

    let n = unsafe { libc::recvmsg(fd, &mut mh, libc::MSG_DONTWAIT) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut n = n as usize;
    let mut data = buf[..n].to_vec();

    // 源/目的地址。
    let src = unsafe { sockaddr_to_ip(&name, v6) };
    let mut dst = src;
    unsafe {
        let mut ch = libc::CMSG_FIRSTHDR(&mh);
        while !ch.is_null() {
            let level = (*ch).cmsg_level;
            let ty = (*ch).cmsg_type;
            let ptr = libc::CMSG_DATA(ch) as *const u8;
            if !v6 && level == libc::IPPROTO_IP && ty == libc::IP_PKTINFO {
                let pi = ptr as *const libc::in_pktinfo;
                let oct: [u8; 4] =
                    std::ptr::read_unaligned(std::ptr::addr_of!((*pi).ipi_addr).cast::<[u8; 4]>());
                dst = IpAddr::V4(Ipv4Addr::from(oct));
            } else if v6 && level == libc::IPPROTO_IPV6 && ty == libc::IPV6_PKTINFO {
                let pi = ptr as *const libc::in6_pktinfo;
                let oct: [u8; 16] = std::ptr::read_unaligned(
                    std::ptr::addr_of!((*pi).ipi6_addr).cast::<[u8; 16]>(),
                );
                dst = IpAddr::V6(Ipv6Addr::from(oct));
            }
            ch = libc::CMSG_NXTHDR(&mh, ch);
        }
    }

    // raw IPv4：剥掉 IP 头（首字节低 4 位是 IHL，单位 4 字节）。
    if !v6 && !dgram {
        if n < 20 {
            return Ok(None);
        }
        let ihl = (data[0] & 0x0f) as usize * 4;
        if ihl < 20 || ihl > n {
            return Ok(None);
        }
        data.drain(..ihl);
        n -= ihl;
    }
    if n < HDR_LEN {
        return Ok(None);
    }
    Ok(Some((data, src, dst)))
}

unsafe fn sockaddr_to_ip(name: &[u8; 128], v6: bool) -> IpAddr {
    if v6 {
        let sa = name.as_ptr() as *const libc::sockaddr_in6;
        let oct: [u8; 16] =
            std::ptr::read_unaligned(std::ptr::addr_of!((*sa).sin6_addr).cast::<[u8; 16]>());
        IpAddr::V6(Ipv6Addr::from(oct))
    } else {
        let sa = name.as_ptr() as *const libc::sockaddr_in;
        let oct: [u8; 4] =
            std::ptr::read_unaligned(std::ptr::addr_of!((*sa).sin_addr).cast::<[u8; 4]>());
        IpAddr::V4(Ipv4Addr::from(oct))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::task::Poll;
    use std::time::Instant;

    fn ctx() -> std::task::Context<'static> {
        std::task::Context::from_waker(std::task::Waker::noop())
    }

    /// 非特权 ICMP-DGRAM 的真实收发：向 127.0.0.1 发 echo request，内核回 echo reply。
    /// 这条路径在容器里可用（`ping_group_range` 覆盖当前 uid），证明 marshal/parse 与
    /// 真实 socket 收发都对；raw 路径需要 `CAP_NET_RAW`，另见 `server_bind_needs_raw_cap`。
    #[test]
    fn dgram_loopback_kernel_echo() {
        let (_, inbox) = Inbox::pair();
        let io = match OsIcmp::bind(true, false, inbox.clone()) {
            Ok(io) => io,
            // 内核 `net.ipv4.ping_group_range` 未覆盖当前 gid 时（容器默认 `1 0`，
            // GitHub runner 也是）非特权 ping socket 会返回 EACCES。CI 在 workflow
            // 里已用 sysctl 打开该范围；本机容器没有权限时跳过而不是判失败。
            Err(e) if e.to_string().contains("Permission denied") => {
                eprintln!("skip dgram_loopback_kernel_echo: 无 ping socket 权限: {e}");
                return;
            }
            Err(e) => panic!("OsIcmp::bind: {e}"),
        };
        io.send(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            super::super::icmp::V4_ECHO,
            0x1234,
            7,
            b"ping",
        )
        .unwrap();
        let deadline = Instant::now() + Duration::from_millis(800);
        loop {
            if let Poll::Ready(Some(f)) = inbox.poll(&mut ctx()) {
                // dgram 模式下内核把 echo.id 改写成 socket 的本地端口，data 原样回来。
                assert_eq!(f.ty, super::super::icmp::V4_ECHO_REPLY);
                assert_eq!(f.data, b"ping");
                assert_eq!(f.src, IpAddr::V4(Ipv4Addr::LOCALHOST));
                return;
            }
            assert!(Instant::now() < deadline, "800ms 内没收到内核 echo reply");
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}
