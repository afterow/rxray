//! `streamSettings.sockopt` support: apply socket-level options on outbound
//! dials, resolve the target with `sockopt.domainStrategy`, and read the
//! optional PROXY protocol header on inbound accepts.

use crate::config::{Sockopt, StreamSettings};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::net::TcpStream;

/// Resolve `host:port` honouring `sockopt.domainStrategy`.
async fn resolve(host: &str, port: u16, strategy: Option<&str>) -> io::Result<Vec<SocketAddr>> {
    let strategy = strategy.unwrap_or("AsIs");
    if host.parse::<IpAddr>().is_ok() || strategy == "AsIs" {
        return Ok(vec![]);
    }
    let mut addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("resolve {host}: {e}")))?
        .collect();
    match strategy {
        "UseIPv4" => addrs.retain(|a| a.is_ipv4()),
        "UseIPv6" => addrs.retain(|a| a.is_ipv6()),
        _ => {}
    }
    Ok(addrs)
}

#[cfg(target_os = "linux")]
fn apply_options(sock: &socket2::Socket, opts: &Sockopt) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let fd = sock.as_raw_fd();
    unsafe fn set<T>(fd: i32, level: i32, name: i32, value: &T) -> io::Result<()> {
        let rc = libc::setsockopt(
            fd,
            level,
            name,
            value as *const T as *const libc::c_void,
            std::mem::size_of::<T>() as libc::c_uint,
        );
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
    // `tcpFastOpen` on the client side means "send data in SYN" (TFO connect).
    if opts.tcp_fast_open == Some(true) {
        let on: i32 = 1;
        if let Err(e) = unsafe { set(fd, libc::IPPROTO_TCP, libc::TCP_FASTOPEN_CONNECT, &on) } {
            eprintln!("rxray: sockopt tcpFastOpen: {e}");
        }
    }
    if opts.tcp_keep_alive == Some(true) || opts.tcp_keep_alive_idle.is_some() {
        let on: i32 = 1;
        unsafe { set(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE, &on) }?;
        if let Some(idle) = opts.tcp_keep_alive_idle {
            let v = idle.max(1) as i32;
            unsafe { set(fd, libc::IPPROTO_TCP, libc::TCP_KEEPIDLE, &v) }?;
        }
        if let Some(interval) = opts.tcp_keep_alive_interval {
            let v = interval.max(1) as i32;
            unsafe { set(fd, libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, &v) }?;
        }
    }
    if let Some(ms) = opts.tcp_user_timeout {
        let v: u32 = ms;
        if let Err(e) = unsafe { set(fd, libc::IPPROTO_TCP, libc::TCP_USER_TIMEOUT, &v) } {
            eprintln!("rxray: sockopt tcpUserTimeout: {e}");
        }
    }
    if let Some(mss) = opts.tcp_max_seg {
        let v: i32 = mss as i32;
        if let Err(e) = unsafe { set(fd, libc::IPPROTO_TCP, libc::TCP_MAXSEG, &v) } {
            eprintln!("rxray: sockopt tcpMaxSeg: {e}");
        }
    }
    if let Some(cong) = opts.tcpcongestion.as_deref() {
        if !cong.is_empty() {
            let bytes = cong.as_bytes();
            let rc = unsafe {
                libc::setsockopt(
                    fd,
                    libc::IPPROTO_TCP,
                    libc::TCP_CONGESTION,
                    bytes.as_ptr() as *const libc::c_void,
                    bytes.len() as libc::c_uint,
                )
            };
            if rc != 0 {
                eprintln!("rxray: sockopt tcpcongestion {}: {}", cong, io::Error::last_os_error());
            }
        }
    }
    if let Some(mark) = opts.mark {
        let v: u32 = mark;
        if let Err(e) = unsafe { set(fd, libc::SOL_SOCKET, libc::SO_MARK, &v) } {
            eprintln!("rxray: sockopt mark {mark}: {e} (needs CAP_NET_ADMIN)");
        }
    }
    if let Some(dev) = opts.interface.as_deref() {
        let bytes = dev.as_bytes();
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                bytes.as_ptr() as *const libc::c_void,
                bytes.len() as libc::c_uint,
            )
        };
        if rc != 0 {
            eprintln!("rxray: sockopt interface {dev}: {} (needs CAP_NET_ADMIN)", io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn apply_options(_sock: &socket2::Socket, _opts: &Sockopt) -> io::Result<()> {
    Ok(())
}

/// Dial `host:port` with the socket options from `ss.sockopt`.
/// 出站 `sendThrough`：`via` 非空时把源地址绑到它（官方 `SenderConfig.Via` → `LocalAddr`）。
pub async fn dial_tcp(
    host: &str,
    port: u16,
    ss: &StreamSettings,
    via: Option<std::net::IpAddr>,
) -> io::Result<TcpStream> {
    let opts = ss.sockopt.clone().unwrap_or_default();
    let mut target = format!("{host}:{port}");
    if opts.domain_strategy.as_deref().unwrap_or("AsIs") != "AsIs" {
        match resolve(host, port, opts.domain_strategy.as_deref()).await {
            Ok(addrs) => {
                if let Some(a) = addrs.first() {
                    eprintln!("rxray: sockopt domainStrategy {}: {host} -> {a}", opts.domain_strategy.as_deref().unwrap_or(""));
                    target = a.to_string();
                }
            }
            Err(e) => eprintln!("rxray: sockopt domainStrategy {}: {e}", opts.domain_strategy.as_deref().unwrap_or("")),
        }
    }
    let addr: SocketAddr = tokio::net::lookup_host(&target)
        .await?
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("cannot resolve {target}")))?;
    let domain = if addr.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let sock = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    apply_options(&sock, &opts)?;
    if let Some(ip) = via {
        sock.bind(&SocketAddr::new(ip, 0).into())?;
    }
    sock.connect(&addr.into())?;
    sock.set_nonblocking(true)?;
    let std_stream: std::net::TcpStream = sock.into();
    std_stream.set_nodelay(true).ok();
    let stream = TcpStream::from_std(std_stream)?;
    Ok(stream)
}

/// Parse a PROXY protocol v1 header. Returns the client address and the number
/// of bytes consumed. `UNKNOWN` families are accepted with a `None` address.
pub fn parse_proxy_v1(buf: &[u8]) -> Option<(Option<SocketAddr>, usize)> {
    let end = buf.iter().position(|b| *b == b'\n')?;
    let line = std::str::from_utf8(&buf[..end]).ok()?.trim_end_matches('\r');
    let mut parts = line.split(' ');
    if parts.next()? != "PROXY" {
        return None;
    }
    let fam = parts.next()?;
    if fam == "UNKNOWN" {
        return Some((None, end + 1));
    }
    let src = parts.next()?;
    let _dst = parts.next()?;
    let src_port: u16 = parts.next()?.parse().ok()?;
    let ip: IpAddr = src.parse().ok()?;
    Some((Some(SocketAddr::new(ip, src_port)), end + 1))
}

/// Parse a PROXY protocol v2 header. Signature is
/// `\r\n\r\n\0\r\nQUIT\n`; only TCP4/TCP6 are decoded.
pub fn parse_proxy_v2(buf: &[u8]) -> Option<(Option<SocketAddr>, usize)> {
    const SIG: [u8; 12] = [b'\r', b'\n', b'\r', b'\n', 0, b'\r', b'\n', b'Q', b'U', b'I', b'T', b'\n'];
    if buf.len() < 16 || buf[..12] != SIG {
        return None;
    }
    let ver_cmd = buf[12];
    let fam = buf[13] >> 4;
    let len = u16::from_be_bytes([buf[14], buf[15]]) as usize;
    let total = 16 + len;
    if buf.len() < total {
        return None;
    }
    let addr = match fam {
        1 => {
            let o: [u8; 4] = buf.get(16..20)?.try_into().ok()?;
            let port = u16::from_be_bytes([buf[24], buf[25]]);
            Some(SocketAddr::new(IpAddr::V4(o.into()), port))
        }
        2 => {
            let src: [u8; 16] = buf.get(16..32)?.try_into().ok()?;
            let port = u16::from_be_bytes([buf[48], buf[49]]);
            Some(SocketAddr::new(IpAddr::V6(src.into()), port))
        }
        _ => None,
    };
    if ver_cmd >> 4 != 2 {
        return None;
    }
    Some((addr, total))
}

/// Read and consume the PROXY protocol header from an inbound TCP stream when
/// `sockopt.acceptProxyProtocol` is enabled. Returns the real client address.
pub async fn accept_proxy_header(
    socket: &mut TcpStream,
    enabled: bool,
) -> io::Result<Option<SocketAddr>> {
    use tokio::io::AsyncReadExt;
    if !enabled {
        return Ok(None);
    }
    let mut first = [0u8; 1];
    socket.read_exact(&mut first).await?;
    if first[0] == b'P' {
        let mut buf = vec![first[0]];
        loop {
            let mut b = [0u8; 1];
            socket.read_exact(&mut b).await?;
            buf.push(b[0]);
            if b[0] == b'\n' || buf.len() > 108 {
                break;
            }
        }
        return match parse_proxy_v1(&buf) {
            Some((addr, _)) => Ok(addr),
            None => Err(io::Error::new(io::ErrorKind::InvalidData, "bad PROXY v1 header")),
        };
    }
    // v2: the first byte is `\r`; read the remaining 15 bytes of the prefix.
    let mut buf = vec![first[0]];
    let mut rest = [0u8; 15];
    socket.read_exact(&mut rest).await?;
    buf.extend_from_slice(&rest);
    if buf[..12] != [b'\r', b'\n', b'\r', b'\n', 0, b'\r', b'\n', b'Q', b'U', b'I', b'T', b'\n'] {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "bad PROXY v2 signature"));
    }
    let len = u16::from_be_bytes([buf[14], buf[15]]) as usize;
    let mut tail = vec![0u8; len];
    socket.read_exact(&mut tail).await?;
    buf.extend_from_slice(&tail);
    match parse_proxy_v2(&buf) {
        Some((addr, _)) => Ok(addr),
        None => Err(io::Error::new(io::ErrorKind::InvalidData, "bad PROXY v2 header")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v1_ipv4() {
        let (addr, used) = parse_proxy_v1(b"PROXY TCP4 192.0.2.1 198.51.100.2 1234 443\r\n").unwrap();
        assert_eq!(addr.unwrap().to_string(), "192.0.2.1:1234");
        assert_eq!(used, 44);
    }

    #[test]
    fn v1_unknown() {
        let (addr, used) = parse_proxy_v1(b"PROXY UNKNOWN\r\n").unwrap();
        assert!(addr.is_none());
        assert_eq!(used, 15);
    }

    #[test]
    fn v2_ipv4() {
        let mut buf = vec![b'\r', b'\n', b'\r', b'\n', 0, b'\r', b'\n', b'Q', b'U', b'I', b'T', b'\n'];
        buf.extend_from_slice(&[0x21, 0x11, 0x00, 0x0c]); // v2 PROXY, TCP4, 12 bytes
        buf.extend_from_slice(&[192, 0, 2, 1, 198, 51, 100, 2]);
        buf.extend_from_slice(&[0x04, 0xd2, 0x01, 0xbb]);
        let (addr, used) = parse_proxy_v2(&buf).unwrap();
        assert_eq!(addr.unwrap().to_string(), "192.0.2.1:1234");
        assert_eq!(used, 28);
    }

    #[test]
    fn domains_only_resolve_for_use_ip() {
        // `AsIs` must leave the target untouched, i.e. produce no addresses.
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            assert!(resolve("localhost", 80, Some("AsIs")).await.unwrap().is_empty());
            let addrs = resolve("localhost", 80, Some("UseIP")).await.unwrap();
            assert!(!addrs.is_empty());
        });
    }
}

