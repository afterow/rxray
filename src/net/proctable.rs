//! Windows `GetExtendedTcpTable` / `GetExtendedUdpTable` 返回的字节表怎么解。
//!
//! 这一段刻意与「跑在哪个系统」无关：表就是一串定长行，字段偏移照官方
//! `common/net/find_process_windows.go` 的 `newSearcher` 抄下来，因此可以在 Linux 上
//! 用单测把解析、端口字节序、匹配规则都兜住；Windows 侧只负责把 `Vec<u8>` 取回来，
//! 再调这里的函数。没有这层的话，Windows 那半截只能靠「编译过」自证。
//!
//! 官方口径（同样照抄）：
//! - TCP 只认 `MIB_TCP_STATE_ESTAB`（5），已关闭/监听的行跳过；
//! - `dwLocalPort` 只用低 16 位，且是网络序；
//! - 只按「本地地址 + 本地端口」定位，不比对远端；
//! - UDP 未 `sendto` 过时内核把本地地址写成 `0.0.0.0` / `::`，这种情况允许通配匹配。
#![allow(dead_code)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};

/// 官方 `MIB_TCP_STATE_ESTAB`。
const TCP_STATE_ESTAB: u32 = 5;

/// 一行表的字段偏移与行宽，全部以字节计。
pub(crate) struct RowSpec {
    pub item_size: usize,
    pub port: usize,
    pub ip: usize,
    pub ip_size: usize,
    pub pid: usize,
    /// TCP 行里 `dwState` 的偏移；UDP 没有这个字段。
    pub state: Option<usize>,
}

/// `MIB_TCPROW_OWNER_PID`：24 字节。
pub(crate) const TCP4: RowSpec = RowSpec {
    item_size: 24,
    port: 8,
    ip: 4,
    ip_size: 4,
    pid: 20,
    state: Some(0),
};

/// `MIB_TCP6ROW_OWNER_PID`：`ucLocalAddr[16]` + scope + port + 远端 + state + pid。
pub(crate) const TCP6: RowSpec = RowSpec {
    item_size: 56,
    port: 20,
    ip: 0,
    ip_size: 16,
    pid: 52,
    state: Some(48),
};

/// `MIB_UDPROW_OWNER_PID`：12 字节。
pub(crate) const UDP4: RowSpec = RowSpec {
    item_size: 12,
    port: 4,
    ip: 0,
    ip_size: 4,
    pid: 8,
    state: None,
};

/// `MIB_UDP6ROW_OWNER_PID`：`ucLocalAddr[16]` + scope + port + pid。
pub(crate) const UDP6: RowSpec = RowSpec {
    item_size: 28,
    port: 20,
    ip: 0,
    ip_size: 16,
    pid: 24,
    state: None,
};

/// IPv4-mapped 的 IPv6 折成 IPv4：Windows 表里两种写法都会出现。
pub(crate) fn unmap(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => ip,
        },
        v4 => v4,
    }
}

/// `dwLocalPort` 是「网络序塞在低 16 位」的 u32，按官方 `Ntohs(uint16(raw))` 还原。
fn port_of(raw: u32) -> u16 {
    u16::from_be((raw & 0xffff) as u16)
}

fn ip_of(bytes: &[u8]) -> Option<IpAddr> {
    match bytes.len() {
        4 => Some(IpAddr::V4(Ipv4Addr::new(
            bytes[0], bytes[1], bytes[2], bytes[3],
        ))),
        16 => {
            let mut b = [0u8; 16];
            b.copy_from_slice(bytes);
            Some(unmap(IpAddr::V6(Ipv6Addr::from(b))))
        }
        _ => None,
    }
}

fn u32_at(row: &[u8], off: usize) -> Option<u32> {
    row.get(off..off + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// 在整张表里找「本地地址 + 本地端口」对应的 pid。
///
/// `buf` 是内核返回的原始字节：前 4 字节是行数（`dwNumEntries`），之后是连续的定长行。
pub(crate) fn search(buf: &[u8], spec: &RowSpec, ip: IpAddr, port: u16) -> Result<u32, String> {
    // 表为空时内核仍会返回 4 字节的 0。
    if buf.len() < 4 {
        return Err("not found".to_string());
    }
    let n = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let ip = unmap(ip);
    for i in 0..n {
        let off = 4 + spec.item_size * i;
        let Some(row) = buf.get(off..off + spec.item_size) else {
            break;
        };
        if let Some(state_off) = spec.state {
            if u32_at(row, state_off) != Some(TCP_STATE_ESTAB) {
                continue;
            }
        }
        if u32_at(row, spec.port).map(port_of) != Some(port) {
            continue;
        }
        let Some(row_ip) = ip_of(&row[spec.ip..spec.ip + spec.ip_size]) else {
            continue;
        };
        // TCP 要求地址完全一致；UDP 还允许内核写的通配地址。
        let matched = row_ip == ip || (spec.state.is_none() && row_ip.is_unspecified());
        if !matched {
            continue;
        }
        if let Some(pid) = u32_at(row, spec.pid) {
            return Ok(pid);
        }
    }
    Err("not found".to_string())
}

/// 官方 `IsLocal`：枚举本机地址后逐个比。这里用「能不能 bind 这个地址」判断，语义等价
/// （只有本机拥有的地址才能绑上），而且不用碰 `GetAdaptersAddresses` 那套链表，能跨平台单测。
pub(crate) fn is_local(ip: IpAddr) -> bool {
    let ip = unmap(ip);
    if ip.is_unspecified() {
        return false;
    }
    UdpSocket::bind(SocketAddr::new(ip, 0)).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 拼一张表：行数 + 若干行，行内其余字节留 0。
    fn table(spec: &RowSpec, rows: &[(u32, u32, u32, u32)]) -> Vec<u8> {
        // 每行给的是 (local_addr_be, local_port, state, pid)。
        let mut buf = Vec::with_capacity(4 + spec.item_size * rows.len());
        buf.extend_from_slice(&(rows.len() as u32).to_le_bytes());
        for (addr, port, state, pid) in rows {
            let mut row = vec![0u8; spec.item_size];
            row[spec.ip..spec.ip + 4].copy_from_slice(&addr.to_be_bytes());
            // 网络序塞低 16 位：内存里先 MSB 再 LSB。
            row[spec.port..spec.port + 2].copy_from_slice(&(*port as u16).to_be_bytes());
            if let Some(off) = spec.state {
                row[off..off + 4].copy_from_slice(&state.to_le_bytes());
            }
            row[spec.pid..spec.pid + 4].copy_from_slice(&pid.to_le_bytes());
            buf.extend_from_slice(&row);
        }
        buf
    }

    #[test]
    fn tcp4_picks_established_row_only() {
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        // 第一行是 LISTEN（state=2）——官方跳过；第二行才 ESTAB。
        let buf = table(
            &TCP4,
            &[
                (0x7f000001, 8080, 2, 111),
                (0x7f000001, 8080, TCP_STATE_ESTAB, 222),
            ],
        );
        assert_eq!(search(&buf, &TCP4, ip, 8080), Ok(222));
    }

    #[test]
    fn tcp4_port_is_network_order() {
        // 端口 8080 = 0x1F90，Windows 表里字节序是 [0x1F, 0x90]。
        let ip: IpAddr = "10.0.0.7".parse().unwrap();
        let buf = table(&TCP4, &[(0x0a000007, 8080, TCP_STATE_ESTAB, 4242)]);
        assert_eq!(&buf[12..14], &[0x1F, 0x90]);
        assert_eq!(search(&buf, &TCP4, ip, 8080), Ok(4242));
        // 端口不对就必须找不到，防止字节序还原成 0x901F 也能凑巧命中。
        assert!(search(&buf, &TCP4, ip, 36895).is_err());
    }

    #[test]
    fn tcp4_needs_matching_address() {
        let buf = table(&TCP4, &[(0x0a000007, 443, TCP_STATE_ESTAB, 9)]);
        assert!(search(&buf, &TCP4, "10.0.0.8".parse().unwrap(), 443).is_err());
    }

    #[test]
    fn udp4_allows_unspecified_local_addr() {
        // 没 sendto 过的 UDP socket 本地地址是 0.0.0.0。
        let buf = table(&UDP4, &[(0, 5353, 0, 777)]);
        assert_eq!(
            search(&buf, &UDP4, "192.168.1.5".parse().unwrap(), 5353),
            Ok(777)
        );
        // TCP 没有这个通配待遇。
        let tcp = table(&TCP4, &[(0, 5353, TCP_STATE_ESTAB, 777)]);
        assert!(search(&tcp, &TCP4, "192.168.1.5".parse().unwrap(), 5353).is_err());
    }

    #[test]
    fn empty_and_truncated_tables() {
        assert!(search(&[], &TCP4, "127.0.0.1".parse().unwrap(), 80).is_err());
        let mut buf = 1u32.to_le_bytes().to_vec();
        buf.extend_from_slice(&[0u8; 10]); // 行不完整
        assert!(search(&buf, &TCP4, "127.0.0.1".parse().unwrap(), 80).is_err());
    }

    #[test]
    fn ipv6_row_offsets() {
        // TCP6：ucLocalAddr 在行首，端口在 20，state 48，pid 52。
        let mut buf = 1u32.to_le_bytes().to_vec();
        let mut row = vec![0u8; TCP6.item_size];
        let v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
        row[0..16].copy_from_slice(&v6.octets());
        row[20..22].copy_from_slice(&8443u16.to_be_bytes());
        row[48..52].copy_from_slice(&TCP_STATE_ESTAB.to_le_bytes());
        row[52..56].copy_from_slice(&31337u32.to_le_bytes());
        buf.extend_from_slice(&row);
        assert_eq!(search(&buf, &TCP6, IpAddr::V6(v6), 8443), Ok(31337));
    }

    #[test]
    fn v4_mapped_ipv6_is_folded() {
        let buf = table(&TCP4, &[(0x7f000001, 9000, TCP_STATE_ESTAB, 55)]);
        let mapped: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        assert_eq!(search(&buf, &TCP4, mapped, 9000), Ok(55));
    }

    #[test]
    fn is_local_uses_bind() {
        assert!(is_local("127.0.0.1".parse().unwrap()));
        assert!(!is_local("0.0.0.0".parse().unwrap()));
        // 192.0.2.0/24 是 TEST-NET-1，绝不会配到本机。
        assert!(!is_local("192.0.2.123".parse().unwrap()));
    }
}
