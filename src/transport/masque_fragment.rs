//! CONNECT-IP 的分片重组与 Packet Too Big。
//!
//! 官方把入站 IP 包交给 wireguard/netstack，分片重组由栈完成；rxray 的 UDP/ICMP
//! 走本机 socket 直转，因此必须在进入转发前自行重组，否则非首片会被误判为
//! 「没有 UDP/ICMP 头」而丢弃。PTB 的报文格式对照官方
//! `transport/internet/masque/connectip/icmp.go`。

use std::collections::HashMap;
use std::time::{Duration, Instant};

const MAX_DATAGRAMS: usize = 64;
const REASSEMBLY_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct FragmentKey {
    version: u8,
    next_header: u8,
    identification: u32,
    source: Vec<u8>,
    destination: Vec<u8>,
}

struct Fragments {
    source: Vec<u8>,
    destination: Vec<u8>,
    next_header: u8,
    /// 重组完成后需要回填 Next Header 的字节位置；v6 存在扩展头时指向 Fragment 前一个头。
    chain_next: Option<usize>,
    /// 重组所需的原始头：v4 是首片的 IP 头，v6 是基本头 + Fragment 之前的扩展头。
    header: Option<Vec<u8>>,
    pieces: HashMap<usize, Vec<u8>>,
    total: Option<usize>,
    touched: Instant,
}

impl Fragments {
    fn complete(&self) -> bool {
        let Some(total) = self.total else {
            return false;
        };
        let mut offset = 0;
        while offset < total {
            let Some(piece) = self.pieces.get(&offset) else {
                return false;
            };
            if piece.is_empty() {
                return false;
            }
            offset += piece.len();
        }
        offset == total
    }

    fn assemble(mut self) -> Option<Vec<u8>> {
        if !self.complete() {
            return None;
        }
        let total = self.total?;
        let mut payload = Vec::with_capacity(total);
        let mut offset = 0;
        while offset < total {
            let piece = self.pieces.remove(&offset)?;
            offset += piece.len();
            payload.extend_from_slice(&piece);
        }
        let mut header = self.header?;
        if self.source.len() == 16 {
            // IPv6：恢复 Fragment 之前链路上的 Next Header，重写 Payload Length。
            let chain_next = self.chain_next.unwrap_or(6);
            let retained_ext = header.len() - 40;
            header[chain_next] = self.next_header;
            header[4..6].copy_from_slice(&((retained_ext + payload.len()) as u16).to_be_bytes());
        } else {
            // IPv4：清 MF 与片偏移，重写 Total Length 与校验和。
            let ihl = ((header[0] & 0x0f) as usize) * 4;
            header[2..4].copy_from_slice(&((ihl + payload.len()) as u16).to_be_bytes());
            header[6] &= 0xdf;
            header[7] = 0;
            header[10] = 0;
            header[11] = 0;
            let checksum = ipv4_checksum(&header[..ihl]);
            header[10..12].copy_from_slice(&checksum.to_be_bytes());
        }
        header.extend_from_slice(&payload);
        Some(header)
    }
}

/// 遍历 IPv6 基本头/扩展头链，返回上层协议号。
pub fn ipv6_upper_protocol(packet: &[u8]) -> Option<u8> {
    traverse_v6(packet).map(|(next, _, _, _)| next)
}

fn ext_header_len(next: u8, len_byte: u8) -> Option<usize> {
    match next {
        0 | 43 | 60 => Some(8 * (len_byte as usize + 1)),
        51 => Some(4 * (len_byte as usize + 2)),
        _ => None,
    }
}

/// 返回 `(上层协议号, 当前位置, 前一个头的 Next Header 字节, Fragment 字段)`。
fn traverse_v6(packet: &[u8]) -> Option<(u8, usize, usize, Option<(u16, u32)>)> {
    if packet.len() < 40 {
        return None;
    }
    let mut next = packet[6];
    let mut pos = 40;
    let mut chain_next = 6usize;
    loop {
        match next {
            44 => {
                if packet.len() < pos + 8 {
                    return None;
                }
                let upper = packet[pos];
                let field = u16::from_be_bytes([packet[pos + 2], packet[pos + 3]]);
                let id = u32::from_be_bytes([
                    packet[pos + 4],
                    packet[pos + 5],
                    packet[pos + 6],
                    packet[pos + 7],
                ]);
                return Some((upper, pos, chain_next, Some((field, id))));
            }
            0 | 43 | 60 | 51 => {
                // 短包（例如 40 字节的无载荷 v6 头）在这里必须先做边界检查，
                // 否则读 `packet[pos + 1]` 会越界 panic，直接把 worker 打崩。
                if pos + 2 > packet.len() {
                    return None;
                }
                let len = ext_header_len(next, packet[pos + 1])?;
                let prev_byte = pos;
                pos += len;
                chain_next = prev_byte;
                next = packet[prev_byte];
            }
            _ => return Some((next, pos, chain_next, None)),
        }
    }
}

/// 每条 CONNECT-IP 流一个重组器；最多保留 64 组，30 秒未完整即淘汰。
pub struct FragmentReassembler {
    groups: HashMap<FragmentKey, Fragments>,
}

impl FragmentReassembler {
    pub fn new() -> Self {
        Self {
            groups: HashMap::new(),
        }
    }

    /// 输入一个 IP 包；未分片或重组完成返回完整包，等待后续分片返回 `None`。
    pub fn push(&mut self, packet: &[u8]) -> Option<Vec<u8>> {
        self.groups
            .retain(|_, group| group.touched.elapsed() < REASSEMBLY_TIMEOUT);
        match packet.first().map(|b| b >> 4) {
            Some(4) => self.push_v4(packet),
            Some(6) => self.push_v6(packet),
            _ => Some(packet.to_vec()),
        }
    }

    fn push_v4(&mut self, packet: &[u8]) -> Option<Vec<u8>> {
        if packet.len() < 20 {
            return Some(packet.to_vec());
        }
        let ihl = ((packet[0] & 0x0f) as usize) * 4;
        let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
        if ihl < 20 || ihl > total_len || total_len > packet.len() {
            return Some(packet.to_vec());
        }
        let field = u16::from_be_bytes([packet[6], packet[7]]);
        let more = field & 0x2000 != 0;
        let offset = ((field & 0x1fff) as usize) * 8;
        if !more && offset == 0 {
            return Some(packet[..total_len].to_vec());
        }
        let key = FragmentKey {
            version: 4,
            next_header: packet[9],
            identification: u16::from_be_bytes([packet[4], packet[5]]) as u32,
            source: packet[12..16].to_vec(),
            destination: packet[16..20].to_vec(),
        };
        let payload = packet[ihl..total_len].to_vec();
        let header = packet[..ihl].to_vec();
        let entry = self.insert(
            key.clone(),
            packet[9],
            &packet[12..16],
            &packet[16..20],
            None,
        );
        if offset == 0 && entry.header.is_none() {
            entry.header = Some(header);
        }
        if !more {
            entry.total = Some(offset + payload.len());
        }
        if offset + payload.len() > 65535 - ihl {
            return None;
        }
        entry.pieces.insert(offset, payload);
        entry.touched = Instant::now();
        self.take_if_complete(&key)
    }

    fn push_v6(&mut self, packet: &[u8]) -> Option<Vec<u8>> {
        let Some((upper, frag_pos, chain_next, fragment)) = traverse_v6(packet) else {
            return Some(packet.to_vec());
        };
        let Some((field, identification)) = fragment else {
            return Some(packet.to_vec());
        };
        let payload_start = frag_pos + 8;
        if packet.len() < payload_start {
            return None;
        }
        let offset = ((field >> 3) as usize) * 8;
        let more = field & 1 != 0;
        let payload = packet[payload_start..].to_vec();
        let key = FragmentKey {
            version: 6,
            next_header: upper,
            identification,
            source: packet[8..24].to_vec(),
            destination: packet[24..40].to_vec(),
        };
        let entry = self.insert(
            key.clone(),
            upper,
            &packet[8..24],
            &packet[24..40],
            Some(chain_next),
        );
        if offset == 0 && entry.header.is_none() {
            entry.header = Some(packet[..frag_pos].to_vec());
        }
        if !more {
            entry.total = Some(offset + payload.len());
        }
        if offset + payload.len() > 65535 {
            return None;
        }
        entry.pieces.insert(offset, payload);
        entry.touched = Instant::now();
        self.take_if_complete(&key)
    }

    fn insert(
        &mut self,
        key: FragmentKey,
        next_header: u8,
        source: &[u8],
        destination: &[u8],
        chain_next: Option<usize>,
    ) -> &mut Fragments {
        if !self.groups.contains_key(&key) && self.groups.len() >= MAX_DATAGRAMS {
            if let Some(oldest) = self
                .groups
                .iter()
                .min_by_key(|(_, group)| group.touched)
                .map(|(key, _)| key.clone())
            {
                self.groups.remove(&oldest);
            }
        }
        self.groups.entry(key).or_insert_with(|| Fragments {
            source: source.to_vec(),
            destination: destination.to_vec(),
            next_header,
            chain_next,
            header: None,
            pieces: HashMap::new(),
            total: None,
            touched: Instant::now(),
        })
    }

    fn take_if_complete(&mut self, key: &FragmentKey) -> Option<Vec<u8>> {
        if self.groups.get(key).is_some_and(Fragments::complete) {
            self.groups.remove(key)?.assemble()
        } else {
            None
        }
    }
}

fn ipv4_checksum(header: &[u8]) -> u16 {
    let mut sum = 0u32;
    for chunk in header.chunks(2) {
        let value = if chunk.len() == 2 {
            u16::from_be_bytes([chunk[0], chunk[1]]) as u32
        } else {
            (chunk[0] as u32) << 8
        };
        sum += value;
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// 官方 `composeDatagram` 口径：TTL/Hop Limit <= 1 的内层包直接丢弃，不回 ICMP time exceeded。
pub fn ttl_expired(packet: &[u8]) -> bool {
    match packet.first().map(|b| b >> 4) {
        Some(4) => packet.len() >= 20 && packet[8] <= 1,
        Some(6) => packet.len() >= 40 && packet[7] <= 1,
        _ => false,
    }
}

/// 与官方 `composeICMPTooLargePacket` 同格式：v4 ICMP 3/4，v6 ICMPv6 2/0。
pub fn packet_too_big(original: &[u8], mtu: usize) -> Option<Vec<u8>> {
    match original.first().map(|b| b >> 4) {
        Some(4) => packet_too_big_v4(original, mtu),
        Some(6) => packet_too_big_v6(original, mtu),
        _ => None,
    }
}

fn packet_too_big_v4(original: &[u8], mtu: usize) -> Option<Vec<u8>> {
    if original.len() < 20 || mtu < 68 {
        return None;
    }
    let ihl = ((original[0] & 0x0f) as usize) * 4;
    if ihl < 20 || ihl > original.len() {
        return None;
    }
    let quoted_len = original.len().min(ihl.max(20) + 8);
    let mut icmp = vec![3, 4, 0, 0, 0, 0];
    icmp.extend_from_slice(&(mtu as u16).to_be_bytes());
    icmp.extend_from_slice(&original[..quoted_len]);
    let checksum = icmp_checksum(&icmp);
    icmp[2..4].copy_from_slice(&checksum.to_be_bytes());

    let mut packet = vec![0u8; 20];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&((20 + icmp.len()) as u16).to_be_bytes());
    packet[8] = 64;
    packet[9] = 1;
    packet[12..16].copy_from_slice(&original[16..20]);
    packet[16..20].copy_from_slice(&original[12..16]);
    let checksum = ipv4_checksum(&packet);
    packet[10..12].copy_from_slice(&checksum.to_be_bytes());
    packet.extend_from_slice(&icmp);
    Some(packet)
}

fn packet_too_big_v6(original: &[u8], mtu: usize) -> Option<Vec<u8>> {
    if original.len() < 40 || mtu < 1280 {
        return None;
    }
    let quoted_len = original.len().min(1232);
    let mut icmp = vec![2, 0, 0, 0];
    icmp.extend_from_slice(&(mtu as u32).to_be_bytes());
    icmp.extend_from_slice(&original[..quoted_len]);
    let checksum = icmpv6_checksum(&original[24..40], &original[8..24], &icmp);
    icmp[2..4].copy_from_slice(&checksum.to_be_bytes());

    let mut packet = vec![0u8; 40];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&(icmp.len() as u16).to_be_bytes());
    packet[6] = 58;
    packet[7] = 64;
    packet[8..24].copy_from_slice(&original[24..40]);
    packet[24..40].copy_from_slice(&original[8..24]);
    packet.extend_from_slice(&icmp);
    Some(packet)
}

fn icmp_checksum(data: &[u8]) -> u16 {
    ipv4_checksum(data)
}

fn icmpv6_checksum(source: &[u8], destination: &[u8], data: &[u8]) -> u16 {
    let mut sum = 0u32;
    for bytes in [source, destination] {
        for chunk in bytes.chunks(2) {
            sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
        }
    }
    sum += data.len() as u32;
    sum += 58;
    for chunk in data.chunks(2) {
        sum += if chunk.len() == 2 {
            u16::from_be_bytes([chunk[0], chunk[1]]) as u32
        } else {
            (chunk[0] as u32) << 8
        };
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4_packet(payload: &[u8], offset: usize, more: bool) -> Vec<u8> {
        let mut packet = vec![0u8; 20];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
        packet[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
        packet[6..8].copy_from_slice(
            &(((offset / 8) as u16) | if more { 0x2000 } else { 0 }).to_be_bytes(),
        );
        packet[8] = 64;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&[10, 0, 0, 2]);
        packet[16..20].copy_from_slice(&[127, 0, 0, 1]);
        packet.extend_from_slice(payload);
        packet
    }

    #[test]
    fn reassembles_out_of_order_ipv4_fragments() {
        let mut reassembler = FragmentReassembler::new();
        let payload: Vec<u8> = (0..24).collect();
        assert!(reassembler
            .push(&v4_packet(&payload[16..], 16, false))
            .is_none());
        assert!(reassembler
            .push(&v4_packet(&payload[..8], 0, true))
            .is_none());
        let complete = reassembler
            .push(&v4_packet(&payload[8..16], 8, true))
            .unwrap();
        assert_eq!(&complete[20..], &payload[..]);
        assert_eq!(u16::from_be_bytes([complete[2], complete[3]]), 44);
        assert_eq!(complete[6] & 0x3f, 0);
        assert_eq!(complete[7], 0);
        assert_eq!(ipv4_checksum(&complete[..20]), 0);
    }

    #[test]
    fn incomplete_ipv4_group_stays_buffered_without_first_fragment() {
        let mut reassembler = FragmentReassembler::new();
        let payload: Vec<u8> = (0..24).collect();
        assert!(reassembler
            .push(&v4_packet(&payload[16..], 16, false))
            .is_none());
        assert!(reassembler
            .push(&v4_packet(&payload[8..16], 8, true))
            .is_none());
    }

    #[test]
    fn ttl_and_hop_limit_guard_match_official_drop_rule() {
        let mut v4 = v4_packet(b"ttl", 0, false);
        v4[8] = 1;
        assert!(ttl_expired(&v4));
        v4[8] = 0;
        assert!(ttl_expired(&v4));
        v4[8] = 2;
        assert!(!ttl_expired(&v4));

        let mut v6 = v6_fragment(b"hop", 0, false);
        v6[7] = 1;
        assert!(ttl_expired(&v6));
        v6[7] = 2;
        assert!(!ttl_expired(&v6));
    }

    fn v6_fragment(payload: &[u8], offset: usize, more: bool) -> Vec<u8> {
        let mut packet = vec![0u8; 40];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        packet[6] = 44;
        packet[7] = 64;
        packet[8] = 0xfd;
        packet[23] = 1;
        packet[24] = 0xfd;
        packet[39] = 2;
        packet.extend_from_slice(&[17, 0]);
        packet.extend_from_slice(&((((offset / 8) as u16) << 3) | more as u16).to_be_bytes());
        packet.extend_from_slice(&0x12345678u32.to_be_bytes());
        packet.extend_from_slice(payload);
        packet
    }

    #[test]
    fn reassembles_ipv6_and_restores_next_header() {
        let mut reassembler = FragmentReassembler::new();
        let payload: Vec<u8> = (0..16).collect();
        assert!(reassembler
            .push(&v6_fragment(&payload[8..], 8, false))
            .is_none());
        let complete = reassembler
            .push(&v6_fragment(&payload[..8], 0, true))
            .unwrap();
        assert_eq!(complete.len(), 56);
        assert_eq!(complete[6], 17);
        assert_eq!(u16::from_be_bytes([complete[4], complete[5]]), 16);
        assert_eq!(&complete[40..], &payload[..]);
    }

    #[test]
    fn packet_too_big_quotes_original_and_swaps_addresses() {
        let original = v4_packet(&vec![0; 1500], 0, false);
        let ptb = packet_too_big(&original, 1280).unwrap();
        assert_eq!(ptb[9], 1);
        assert_eq!(&ptb[20..22], &[3, 4]);
        assert_eq!(u16::from_be_bytes([ptb[26], ptb[27]]), 1280);
        assert_eq!(&ptb[12..16], &original[16..20]);
        assert_eq!(&ptb[16..20], &original[12..16]);
        assert_eq!(&ptb[28..48], &original[..20]);
        assert_eq!(ipv4_checksum(&ptb[..20]), 0);
        assert_eq!(icmp_checksum(&ptb[20..]), 0);
    }

    #[test]
    fn reassembles_ipv6_fragment_inside_extension_chain() {
        fn build(payload: &[u8], offset: usize, more: bool) -> Vec<u8> {
            let mut pkt = vec![0u8; 40];
            pkt[0] = 0x60;
            pkt[6] = 0; // Hop-by-Hop
            pkt[7] = 64;
            pkt[8] = 0xfd;
            pkt[23] = 1;
            pkt[24] = 0xfd;
            pkt[39] = 2;
            // HBH 头（8 字节）：Next=Fragment, Len=0。
            pkt.extend_from_slice(&[44, 0, 0, 0, 0, 0, 0, 0]);
            // Fragment 头（8 字节）。
            let field = (((offset / 8) as u16) << 3) | more as u16;
            pkt.extend_from_slice(&[17, 0]);
            pkt.extend_from_slice(&field.to_be_bytes());
            pkt.extend_from_slice(&0x11223344u32.to_be_bytes());
            pkt.extend_from_slice(payload);
            pkt[4..6].copy_from_slice(&((8 + 8 + payload.len()) as u16).to_be_bytes());
            pkt
        }

        let mut reassembler = FragmentReassembler::new();
        let payload: Vec<u8> = (0..16).collect();
        assert!(ipv6_upper_protocol(&build(&payload[..8], 0, true)) == Some(17));
        assert!(reassembler.push(&build(&payload[8..], 8, false)).is_none());
        let complete = reassembler.push(&build(&payload[..8], 0, true)).unwrap();
        assert_eq!(complete.len(), 64);
        assert_eq!(complete[40], 17, "HBH Next Header 应恢复为 UDP");
        assert_eq!(&complete[48..], &payload[..]);
        assert_eq!(u16::from_be_bytes([complete[4], complete[5]]), 24);
    }

    #[test]
    fn ipv6_packet_too_big_uses_type_two_and_valid_checksum() {
        let mut original = v6_fragment(&vec![0; 1400], 0, false);
        // 去掉 Fragment 头，构造普通 IPv6 UDP 包。
        original[6] = 17;
        original.drain(40..48);
        original[4..6].copy_from_slice(&1400u16.to_be_bytes());
        let ptb = packet_too_big(&original, 1280).unwrap();
        assert_eq!(ptb[6], 58);
        assert_eq!(&ptb[40..42], &[2, 0]);
        assert_eq!(
            u32::from_be_bytes([ptb[44], ptb[45], ptb[46], ptb[47]]),
            1280
        );
        assert_eq!(&ptb[8..24], &original[24..40]);
        assert_eq!(&ptb[24..40], &original[8..24]);
        assert_eq!(icmpv6_checksum(&ptb[8..24], &ptb[24..40], &ptb[40..]), 0);
    }

    #[test]
    fn ipv6_short_packet_with_extension_next_header_returns_none() {
        // 40 字节裸 v6 头、Next Header 指向 Hop-by-Hop：没有扩展头本体可读，
        // 必须返回 None 而不是在 `packet[pos + 1]` 越界 panic（曾打崩 worker）。
        for next in [0u8, 43, 60, 51] {
            let mut pkt = vec![0u8; 40];
            pkt[0] = 0x60;
            pkt[6] = next;
            assert_eq!(traverse_v6(&pkt), None, "next={next}");
            assert_eq!(ipv6_upper_protocol(&pkt), None);
        }
    }

    #[test]
    fn ipv6_upper_protocol_skips_non_fragment_extension_header() {
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x60;
        pkt[6] = 0; // Hop-by-Hop
        pkt[7] = 64;
        pkt.extend_from_slice(&[17, 0, 0, 0, 0, 0, 0, 0]);
        pkt.extend_from_slice(&[17, 17, 0, 8, 0, 0, 0, 0]);
        assert_eq!(ipv6_upper_protocol(&pkt), Some(17));
    }

    #[test]
    fn ext_header_len_matches_rfc_length_formulas() {
        // HBH(0)/Routing(43)/DestOpts(60)：8 * (len_byte + 1)。
        assert_eq!(ext_header_len(0, 0), Some(8));
        assert_eq!(ext_header_len(0, 1), Some(16));
        assert_eq!(ext_header_len(43, 0), Some(8));
        assert_eq!(ext_header_len(60, 2), Some(24));
        // AH(51)：4 * (len_byte + 2)。
        assert_eq!(ext_header_len(51, 0), Some(8));
        assert_eq!(ext_header_len(51, 1), Some(12));
        // Fragment(44) 由 traverse_v6 单独处理，其余协议无扩展头长度公式。
        assert_eq!(ext_header_len(44, 0), None);
        assert_eq!(ext_header_len(17, 0), None);
        assert_eq!(ext_header_len(58, 0), None);
    }

    #[test]
    fn ttl_expired_rejects_short_and_unknown_version_packets() {
        assert!(!ttl_expired(&[]));
        // 版本号既非 4 也非 6。
        let mut unknown = vec![0u8; 20];
        unknown[0] = 0x30;
        assert!(!ttl_expired(&unknown));
        // v4 短于 20 字节、v6 短于 40 字节，无法读取 TTL/Hop Limit。
        let mut v4_short = vec![0u8; 10];
        v4_short[0] = 0x45;
        assert!(!ttl_expired(&v4_short));
        let mut v6_short = vec![0u8; 30];
        v6_short[0] = 0x60;
        assert!(!ttl_expired(&v6_short));
    }

    #[test]
    fn packet_too_big_guards_version_length_and_mtu() {
        // 未知 IP 版本直接 None。
        let mut unknown = vec![0u8; 20];
        unknown[0] = 0x30;
        assert_eq!(packet_too_big(&unknown, 1280), None);
        // v4：短包、MTU 低于 68、IHL 非法均拒绝；合法最小包在 mtu=68 边界放行。
        let mut v4_short = vec![0u8; 19];
        v4_short[0] = 0x45;
        assert_eq!(packet_too_big(&v4_short, 1280), None);
        let v4 = vec![0x45u8; 20];
        assert_eq!(packet_too_big(&v4, 67), None);
        assert!(packet_too_big(&v4, 68).is_some());
        let mut v4_bad_ihl = vec![0u8; 20];
        v4_bad_ihl[0] = 0x44; // IHL=4 -> 16 < 20
        assert_eq!(packet_too_big(&v4_bad_ihl, 1280), None);
        let mut v4_ihl_too_large = vec![0u8; 20];
        v4_ihl_too_large[0] = 0x4f; // IHL=15 -> 60 > 包长 20
        assert_eq!(packet_too_big(&v4_ihl_too_large, 1280), None);
        // v6：短包、MTU 低于 1280 拒绝；合法最小包在 1280 边界放行。
        let mut v6_short = vec![0u8; 39];
        v6_short[0] = 0x60;
        assert_eq!(packet_too_big(&v6_short, 1280), None);
        let v6 = vec![0x60u8; 40];
        assert_eq!(packet_too_big(&v6, 1279), None);
        assert!(packet_too_big(&v6, 1280).is_some());
    }

    #[test]
    fn ipv4_checksum_known_vectors() {
        // 偶数长度：1+2+3+4+5=15，反码为 0xFFF0。
        assert_eq!(ipv4_checksum(&[0, 1, 0, 2, 0, 3, 0, 4, 0, 5]), 0xFFF0);
        // 奇数长度末字节按高字节补齐：0x0001+0x0002+0x0300=0x0303，反码 0xFCFC。
        assert_eq!(ipv4_checksum(&[0, 1, 0, 2, 0x03]), 0xFCFC);
    }
}
