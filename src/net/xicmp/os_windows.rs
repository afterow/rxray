//! 真实 ICMP socket（Windows）。
//!
//! 与官方 `xicmp/server.go`（`//go:build !linux`）同一口径：
//!
//! - **只有 raw socket**。Windows 没有 Linux 的 ping socket，
//!   `SOCK_DGRAM + IPPROTO_ICMP` 在 Windows 上创建即失败，官方 `DGRAM` 配置在
//!   Windows 同样只报错，所以这里不静默回退，直接把错误抛给上层。
//! - raw ICMP 需要管理员权限。
//! - Windows 没有 `IP_PKTINFO`/`IPV6_PKTINFO` 等价物：收包拿不到「原始目的
//!   地址」，回包的源地址交给系统路由选择。官方非 Linux 版本也是如此
//!   （`WriteTo` 不带控制消息），所以这里 `dst` 恒等于 `src`、`SendReq.src` 被忽略。
//!
//! 收发结构照 Linux 版：一个发送线程 + 两个接收线程（v4/v6），非阻塞收发
//! + 1ms 退避。

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    mpsc, Arc,
};
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, Type};

use super::icmp::{parse, strip_ipv4_header, HDR_LEN, UDPSIZE};
use super::link::{Frame, IcmpIo, Inbox, SrcIo};

/// 一次发送请求，字段与 Linux 版保持一致。`src` 在 Windows 上不可指定，
/// 保留字段只为接口同形。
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
    v4: Arc<Socket>,
    v6: Arc<Socket>,
}

impl OsIcmp {
    /// `server=true` 时只用 raw（与官方一致：`dgram` 对服务端不生效）。
    pub fn bind(dgram: bool, server: bool, inbox: Inbox) -> io::Result<Arc<Self>> {
        let dgram = dgram && !server;
        let ty = if dgram { Type::DGRAM } else { Type::RAW };
        let v4 = mk_sock(
            Domain::IPV4,
            ty,
            Protocol::ICMPV4,
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        );
        let v6 = mk_sock(
            Domain::IPV6,
            ty,
            Protocol::ICMPV6,
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        );
        // IPv4 / IPv6 都要开，任一失败并起来报（官方 `errors.Combine`）。
        let (v4, v6) = match (v4, v6) {
            (Ok(a), Ok(b)) => (a, b),
            (Err(e), Err(f)) => {
                return Err(io::Error::other(format!("{e}; {f}{}", hint(dgram))))
            }
            (Err(e), _) => return Err(io::Error::other(format!("{e}{}", hint(dgram)))),
            (_, Err(f)) => return Err(io::Error::other(format!("{f}{}", hint(dgram)))),
        };

        let socks = Arc::new(Socks { v4, v6 });
        let (tx, rx) = mpsc::channel();
        let stop = Arc::new(AtomicBool::new(false));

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
                .spawn(move || recv_loop(socks, v6_side, inbox, stop))?;
        }
        let socks2 = socks.clone();
        let stop2 = stop.clone();
        std::thread::Builder::new()
            .name("xicmp-tx".into())
            .spawn(move || send_loop(socks2, rx, stop2))?;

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
        // Windows 上没有指定回包源地址的手段，`src` 直接丢弃（官方非 Linux
        // 版本同样不传控制消息）。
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

/// 失败时补一句可操作提示，避免只看到 `WSAEPROTONOSUPPORT` / 拒绝访问。
fn hint(dgram: bool) -> &'static str {
    if dgram {
        "（Windows 没有 ICMP ping socket：xicmp 的 dgram 只能关掉改用 raw，且需要管理员权限）"
    } else {
        "（raw ICMP 需要管理员权限）"
    }
}

fn mk_sock(domain: Domain, ty: Type, proto: Protocol, bind_ip: IpAddr) -> io::Result<Arc<Socket>> {
    let s = Socket::new(domain, ty, Some(proto))?;
    let addr = SocketAddr::new(bind_ip, 0);
    s.bind(&addr.into())?;
    s.set_nonblocking(true)?;
    Ok(Arc::new(s))
}

fn recv_loop(socks: Arc<Socks>, v6: bool, inbox: Inbox, stop: Arc<AtomicBool>) {
    let sock = if v6 { &socks.v6 } else { &socks.v4 };
    // socket2 0.6 的 `recv_from` 要求 `&mut [MaybeUninit<u8>]`。
    let mut buf = vec![std::mem::MaybeUninit::<u8>::uninit(); UDPSIZE + 64];
    loop {
        if stop.load(Ordering::SeqCst) {
            return;
        }
        match sock.recv_from(&mut buf) {
            Ok((n, from)) => {
                let Some(src) = from.as_socket().map(|a| a.ip()) else {
                    continue;
                };
                // 内核已写满前 `n` 字节。
                let mut data =
                    unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, n) }.to_vec();
                // Windows raw IPv4 收到的报文同样带 IP 头；IPv6 raw 不带。
                if !v6 && !strip_ipv4_header(&mut data) {
                    continue;
                }
                if data.len() < HDR_LEN {
                    continue;
                }
                // 与 Linux 版一致：非 echo、解析失败、IPv4 校验和错的包在这里丢，
                // 各端的 type 过滤留给上层。
                if let Some((e, body)) = parse(&data, !v6) {
                    inbox.push(Frame {
                        ty: e.ty,
                        id: e.id,
                        seq: e.seq,
                        data: body.to_vec(),
                        src,
                        // 没有 PKTINFO，拿不到原始目的地址；官方非 Linux 版本
                        // 也只能以源地址代指。
                        dst: src,
                    });
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            // 单个坏包不该让整条接收线程退出，退避后继续。
            Err(e) => {
                crate::log_line(
                    crate::LogLevel::Debug,
                    &format!("xicmp(windows): recv err {e}"),
                );
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn send_loop(socks: Arc<Socks>, rx: mpsc::Receiver<SendReq>, stop: Arc<AtomicBool>) {
    loop {
        if stop.load(Ordering::SeqCst) {
            return;
        }
        match rx.recv_timeout(Duration::from_millis(5)) {
            Ok(req) => {
                if let Err(e) = send_one(&socks, &req) {
                    crate::log_line(crate::LogLevel::Error, &format!("xicmp: send err {e}"));
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => return,
        }
    }
}

fn send_one(socks: &Socks, req: &SendReq) -> io::Result<()> {
    let v6 = req.dst.is_ipv6();
    let sock = if v6 { &socks.v6 } else { &socks.v4 };
    // 与 Linux 版同一处组包：只发 ICMP 报文，IP 头由内核补。
    let pkt = super::icmp::marshal(req.ty, req.id, req.seq, &req.data, !v6);
    let to = SocketAddr::new(req.dst, 0);
    sock.send_to(&pkt, &to.into())?;
    Ok(())
}
