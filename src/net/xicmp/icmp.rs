//! 官方 `xicmp/{client,server}.go` 的 ICMP 报文层：`marshal` 与
//! `icmp.ParseMessage` 的等价实现，加上 `clientIDToAddr` 的伪地址映射。

use std::net::{IpAddr, Ipv6Addr};

/// 官方 `finalmask.UDPSize`：ICMP 报文的收发缓冲上限。
pub const UDPSIZE: usize = 4096;

/// 报文类型（与 `golang.org/x/net/{ipv4,ipv6}` 一致）。
pub const V4_ECHO: u8 = 8;
pub const V4_ECHO_REPLY: u8 = 0;
pub const V6_ECHO_REQUEST: u8 = 128;
pub const V6_ECHO_REPLY: u8 = 129;

/// ICMP 头部的 8 字节：`type code checksum id seq`。
pub const HDR_LEN: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Echo {
    pub ty: u8,
    pub code: u8,
    pub id: u16,
    pub seq: u16,
}

/// 官方 `marshal(b, typ, id, seq, dataLen)`：`data` 是 ICMP 头之后的正文
/// （客户端是 `clientID+payload`，服务端回包是裸 `payload`）。
/// IPv4 手算 checksum；IPv6 头部校验和留 0 由内核填（官方同样 `clear(b[1:4])`）。
pub fn marshal(ty: u8, id: u16, seq: u16, data: &[u8], ipv4: bool) -> Vec<u8> {
    let mut b = vec![0u8; HDR_LEN + data.len()];
    b[0] = ty;
    b[1] = 0;
    b[4..6].copy_from_slice(&id.to_be_bytes());
    b[6..8].copy_from_slice(&seq.to_be_bytes());
    b[HDR_LEN..].copy_from_slice(data);
    if ipv4 {
        let sum = checksum(&b);
        // 官方 `b[2] ^= byte(s); b[3] ^= byte(s>>8)`：低字节在偏移 2。
        b[2] = (sum & 0xff) as u8;
        b[3] = (sum >> 8) as u8;
    }
    b
}

/// 与 `golang.org/x/net/icmp.checksum` 一致的一补码求和（`checksum(buf)` 直接
/// 返回可写入的校验和；对已加校验和的完整报文调用时结果为 0）。
pub fn checksum(b: &[u8]) -> u16 {
    // 注意口径：Go 的实现按**小端**成对累加（`b[i+1]<<8 | b[i]`），末尾单字节当低位；
    // `marshal` 写入时也是 `b[2]^=low`、`b[3]^=high`。两者配套，不能只改一半。
    let mut s: u32 = 0;
    let mut i = 0;
    while i + 1 < b.len() {
        s += ((b[i + 1] as u32) << 8) | b[i] as u32;
        i += 2;
    }
    if i < b.len() {
        s += b[i] as u32;
    }
    while s >> 16 != 0 {
        s = (s & 0xffff) + (s >> 16);
    }
    !(s as u16)
}

/// 官方的 `icmp.ParseMessage` 语义：只取 `type code id seq` + data，IPv4 报文
/// **校验 checksum**（`x/net/icmp` 会返回 `invalid checksum`，调用方 `continue`）。
pub fn parse(buf: &[u8], ipv4: bool) -> Option<(Echo, &[u8])> {
    if buf.len() < HDR_LEN {
        return None;
    }
    if ipv4 && checksum(buf) != 0 {
        return None;
    }
    let e = Echo {
        ty: buf[0],
        code: buf[1],
        id: u16::from_be_bytes([buf[4], buf[5]]),
        seq: u16::from_be_bytes([buf[6], buf[7]]),
    };
    Some((e, &buf[HDR_LEN..]))
}

/// 官方 `clientIDToAddr`：`fd00::<clientID>:0`，`clientID` 落在第 8..16 字节。
pub fn client_id_to_addr(id: [u8; 8]) -> IpAddr {
    let mut oct = [0u8; 16];
    oct[0] = 0xfd;
    oct[8..].copy_from_slice(&id);
    IpAddr::V6(Ipv6Addr::from(oct))
}

/// 反解：只认 `fd00::/16` 且前 8 字节为 0 的伪地址。
pub fn addr_to_client_id(ip: IpAddr) -> Option<[u8; 8]> {
    let IpAddr::V6(v6) = ip else { return None };
    let oct = v6.octets();
    if oct[0] != 0xfd || oct[1] != 0x00 {
        return None;
    }
    if oct[2..8].iter().any(|b| *b != 0) {
        return None;
    }
    let mut id = [0u8; 8];
    id.copy_from_slice(&oct[8..]);
    Some(id)
}

/// 官方两端各自的"丢包但不算错"上限：客户端 `len+16`、服务端 `len+8` 超过
/// `UDPSIZE` 时 `WriteTo` 返回 `(0, nil)`。
pub fn would_drop(len: usize, overhead: usize) -> bool {
    len + overhead > UDPSIZE
}

/// raw IPv4 socket 收到的报文带 IP 头，剥掉它只留 ICMP 部分。
///
/// Linux 与 Windows 的 raw 收包都带 IPv4 头（IPv6 raw 不带），官方
/// `golang.org/x/net/icmp` 内部也是这么剥的。头长度取首字节低 4 位（单位 4 字节），
/// 小于 20 或超过报文长度都算坏包。返回 `false` 表示这包不能用。
pub fn strip_ipv4_header(buf: &mut Vec<u8>) -> bool {
    let Some(&vihl) = buf.first() else {
        return false;
    };
    let ihl = (vihl & 0x0f) as usize * 4;
    if ihl < 20 || ihl > buf.len() {
        return false;
    }
    buf.drain(..ihl);
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marshal_matches_go_shapes() {
        // 官方 `xicmp_test.go` 的四组断言：v4 echo(8)/reply(0)、v6 request(128)/reply(129)，
        // id=65535 seq=1（Seq 65537 在 uint16 里就是 1）。
        let e4 = marshal(V4_ECHO, 65535, 1, b"", true);
        assert_eq!(e4.len(), 8);
        assert_eq!(&e4[..2], &[8, 0]);
        assert_eq!(&e4[4..8], &[255, 255, 0, 1]);
        let r4 = marshal(V4_ECHO_REPLY, 65535, 1, b"", true);
        assert_eq!(&r4[..2], &[0, 0]);
        assert_eq!(&r4[4..8], &[255, 255, 0, 1]);
        let q6 = marshal(V6_ECHO_REQUEST, 65535, 1, b"", false);
        assert_eq!(&q6[..2], &[128, 0]);
        assert_eq!(&q6[4..8], &[255, 255, 0, 1]);
        let a6 = marshal(V6_ECHO_REPLY, 65535, 1, b"", false);
        assert_eq!(&a6[..2], &[129, 0]);
        // v6 不填校验和。
        assert_eq!(&a6[2..4], &[0, 0]);
    }

    #[test]
    fn ipv4_checksum_roundtrips() {
        let body = vec![0x5Au8; 120];
        let pkt = marshal(V4_ECHO, 0x1234, 7, &body, true);
        assert_eq!(checksum(&pkt), 0, "加过校验和的报文整包求和应为 0");
        let (e, data) = parse(&pkt, true).unwrap();
        assert_eq!(e.ty, V4_ECHO);
        assert_eq!(e.id, 0x1234);
        assert_eq!(e.seq, 7);
        assert_eq!(data, &body[..]);
        // 改一个字节 → checksum 失效 → 解析失败（与官方 `invalid checksum` 等价）。
        let mut bad = pkt.clone();
        bad[9] ^= 1;
        assert!(parse(&bad, true).is_none());
        // IPv6 不校验。
        assert!(parse(&bad, false).is_some());
    }

    #[test]
    fn checksum_matches_known_vector() {
        // 经典例子：报文 `00 01 f2 03 ...`。这里只锁「一补码 + 奇数字节补零」的实现口径。
        assert_eq!(checksum(&[0x08, 0x00, 0x00, 0x00]), 0xfff7);
        assert_eq!(checksum(&[0x12]), 0xffed);
        assert_eq!(checksum(&[0x00, 0x00, 0xff, 0xff]), 0x0000);
        assert_eq!(checksum(&[0x12]), checksum(&[0x12, 0x00]));
    }

    #[test]
    fn client_id_addr_round_trip() {
        let id = [1, 2, 3, 4, 5, 6, 7, 0xff];
        let addr = client_id_to_addr(id);
        assert_eq!(addr_to_client_id(addr), Some(id));
        assert_eq!(addr.to_string(), "fd00::102:304:506:7ff");
        // 非 fd00 或前缀非 0 的地址都不认。
        assert_eq!(addr_to_client_id("fd01::1".parse().unwrap()), None);
        assert_eq!(addr_to_client_id("fd00:0:1::1".parse().unwrap()), None);
        assert_eq!(addr_to_client_id("1.2.3.4".parse().unwrap()), None);
    }

    #[test]
    fn strip_ipv4_header_cuts_ihl() {
        // 20 字节标准头 + 8 字节 echo 头 + 正文。
        let mut raw = vec![0x45u8; 20];
        raw.extend_from_slice(&marshal(V4_ECHO, 7, 1, b"hi", true));
        assert!(strip_ipv4_header(&mut raw));
        assert_eq!(raw.len(), HDR_LEN + 2);
        assert_eq!(raw[0], V4_ECHO);
        // 带选项：IHL=6（24 字节）。
        let mut opt = vec![0u8; 24];
        opt[0] = 0x46;
        opt.extend_from_slice(&marshal(V4_ECHO_REPLY, 7, 1, b"", true));
        assert!(strip_ipv4_header(&mut opt));
        assert_eq!(opt.len(), HDR_LEN);
    }

    #[test]
    fn strip_ipv4_header_windows_loopback_reply() {
        // Windows runner 上 raw socket 真实抓到的包（windows-icmp 工作流的
        // icmp_probe，run 48317648686，发到 127.0.0.1 后内核回的 reply）：
        // 总长 33 = 20 头 + 8 头 + "probe"，TTL=128，IHL=5。
        let raw: [u8; 33] = [
            0x45, 0x00, 0x00, 0x21, 0x1d, 0x28, 0x00, 0x00, 0x80, 0x01, 0x00, 0x00, 0x7f, 0x00,
            0x00, 0x01, 0x7f, 0x00, 0x00, 0x01, // IPv4 头
            0x00, 0x00, 0xa8, 0xf5, 0x12, 0x34, 0x00, 0x01, // ICMP echo reply 头
            b'p', b'r', b'o', b'b', b'e',
        ];
        let mut buf = raw.to_vec();
        assert!(strip_ipv4_header(&mut buf));
        assert_eq!(buf.len(), 13);
        let (e, data) = parse(&buf, true).expect("剥头后应能解析");
        assert_eq!(e.ty, V4_ECHO_REPLY);
        assert_eq!(e.id, 0x1234);
        assert_eq!(data, b"probe");
    }

    #[test]
    fn strip_ipv4_header_rejects_bad_ihl() {
        // 空包。
        assert!(!strip_ipv4_header(&mut Vec::new()));
        // IHL=1（4 字节）小于最小头。
        let mut tiny = vec![0u8; 28];
        tiny[0] = 0x41;
        assert!(!strip_ipv4_header(&mut tiny));
        // IHL 超过报文长度。
        let mut long = vec![0u8; 20];
        long[0] = 0x4f;
        assert!(!strip_ipv4_header(&mut long));
    }

    #[test]
    fn drop_thresholds() {
        assert!(!would_drop(UDPSIZE - 16, 16));
        assert!(would_drop(UDPSIZE - 15, 16));
        assert!(!would_drop(UDPSIZE - 8, 8));
        assert!(would_drop(UDPSIZE - 7, 8));
    }

    #[test]
    fn parse_handles_short_code_and_ipv6_without_checksum() {
        // 不足 8 字节头部：空包与 7 字节均返回 None（先于校验和判断）。
        assert!(parse(&[], true).is_none());
        assert!(parse(&[0u8; 7], true).is_none());
        assert!(parse(&[0u8; 7], false).is_none());

        // IPv4 合法 echo reply：code 字段透传，改 code 后重算校验和。
        let mut pkt = marshal(V4_ECHO_REPLY, 0xABCD, 0x0002, b"payload", true);
        pkt[1] = 7;
        pkt[2] = 0;
        pkt[3] = 0;
        let sum = checksum(&pkt);
        pkt[2] = (sum & 0xff) as u8;
        pkt[3] = (sum >> 8) as u8;
        let (e, data) = parse(&pkt, true).expect("合法 IPv4 包应解析");
        assert_eq!(e.ty, V4_ECHO_REPLY);
        assert_eq!(e.code, 7);
        assert_eq!(e.id, 0xABCD);
        assert_eq!(e.seq, 2);
        assert_eq!(data, b"payload");

        // IPv6 模式不校验 checksum：校验和字段为 0 的原生 v6 包可解析。
        let v6 = marshal(V6_ECHO_REQUEST, 0x1122, 0x3344, b"v6data", false);
        let (e6, data6) = parse(&v6, false).expect("IPv6 包应解析");
        assert_eq!(e6.ty, V6_ECHO_REQUEST);
        assert_eq!(e6.id, 0x1122);
        assert_eq!(e6.seq, 0x3344);
        assert_eq!(data6, b"v6data");

        // IPv6 模式下篡改校验和字节也不拒绝（IPv6 由内核填校验和，parse 不校验）。
        let mut bad6 = v6.clone();
        bad6[2] ^= 0xFF;
        assert!(parse(&bad6, false).is_some());
    }
}
