package main

// 极简 TCP/UDP 应答端：只服务一条连接，够验证 rxray 的 smoltcp 客户端是不是协议正确。
// 收到 SYN -> SYN-ACK；收到 ACK -> 发一段数据 + FIN；收到 FIN -> ACK。
//
// 同时支持 IPv4 与 IPv6 内层：v6 的回包必须按伪首部算 TCP/UDP 校验和
// （gVisor / smoltcp 都会校验，留 0 直接被丢）。

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
)

type tcpFlow struct {
	peerIP   []byte
	peerPort uint16
	peerSeq  uint32
	state    int // 0=idle 1=syn_rcvd 2=established 3=fin_sent
	pending  []byte
}

func ip4(a, b, c, d byte) []byte { return []byte{a, b, c, d} }

var (
	srvIP  = ip4(10, 0, 0, 1)
	peerIP = ip4(10, 0, 0, 2)
)

// `-v6` 时切换到 IPv6 内层地址（rxray 侧 `address: fd00::2/128`）。
var (
	srvIP6  = net.ParseIP("fd00::1").To16()
	peerIP6 = net.ParseIP("fd00::2").To16()
)

func useV6() {
	srvIP = append([]byte(nil), srvIP6...)
	peerIP = append([]byte(nil), peerIP6...)
}

// splitIP 解析 IPv4/IPv6 头，返回协议号、源、目的与 L4 起点（不处理扩展头）。
func splitIP(pkt []byte) (proto byte, src, dst, l4 []byte, ok bool) {
	if len(pkt) < 1 {
		return 0, nil, nil, nil, false
	}
	switch pkt[0] >> 4 {
	case 4:
		if len(pkt) < 20 {
			return 0, nil, nil, nil, false
		}
		ihl := int(pkt[0]&0x0f) * 4
		if ihl < 20 || len(pkt) < ihl {
			return 0, nil, nil, nil, false
		}
		return pkt[9], pkt[12:16], pkt[16:20], pkt[ihl:], true
	case 6:
		if len(pkt) < 40 {
			return 0, nil, nil, nil, false
		}
		return pkt[6], pkt[8:24], pkt[24:40], pkt[40:], true
	}
	return 0, nil, nil, nil, false
}

// 返回需要回给 rxray 的 IP 包。
func tcpRespond(pkt []byte) [][]byte {
	proto, src, dst, tcp, ok := splitIP(pkt)
	if !ok || proto != 6 || len(tcp) < 20 {
		return nil
	}
	srcPort := binary.BigEndian.Uint16(tcp[0:2])
	dstPort := binary.BigEndian.Uint16(tcp[2:4])
	seq := binary.BigEndian.Uint32(tcp[4:8])
	ack := binary.BigEndian.Uint32(tcp[8:12])
	flags := tcp[13]
	if srcPort == 0 || dstPort == 0 {
		return nil
	}
	if !sameIP(src, peerIP) || !sameIP(dst, srvIP) {
		return nil
	}

	fmt.Printf("TCP src=%d dst=%d seq=%d ack=%d flags=0x%02x\n", srcPort, dstPort, seq, ack, flags)

	var out [][]byte
	switch {
	case flags&0x02 != 0 && flags&0x10 == 0: // SYN
		sess := &tcpFlow{peerIP: append([]byte(nil), src...), peerPort: srcPort, peerSeq: seq + 1, state: 1}
		cur = sess
		out = append(out, buildTcp(srvIP, src, dstPort, srcPort, 1000, seq+1, 0x12, nil))
	case flags&0x10 != 0 && cur != nil && cur.state == 1:
		cur.state = 2
		payload := []byte("wg-tcp-ok\n")
		out = append(out, buildTcp(srvIP, src, dstPort, srcPort, 1001, cur.peerSeq, 0x18, payload))
		finSeq := 1001 + uint32(len(payload))
		// ack 必须是对方的 snd_nxt：客户端在“ACK 握手”之后没有再发数据，
		// 所以这里不能加 len(payload)（那是我们发出去的数据量）。
		out = append(out, buildTcp(srvIP, src, dstPort, srcPort, finSeq, cur.peerSeq, 0x11, nil))
		cur.state = 3
	case flags&0x01 != 0: // 客户端 FIN
		if cur != nil {
			out = append(out, buildTcp(srvIP, src, dstPort, srcPort, ack, seq+1, 0x10, nil))
		}
	}
	return out
}

var cur *tcpFlow

// sameIP 逐字节比较整条地址：v6 的 `fd00::1` 与 `fd00::2` 前 4 字节相同，
// 只比前缀会把两个地址判成同一个。
func sameIP(a, b []byte) bool {
	if len(a) != len(b) || len(a) == 0 {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func buildTcp(src, dst []byte, sport, dport uint16, seq, ack uint32, flags byte, payload []byte) []byte {
	if len(src) == 16 {
		return buildTcp6(src, dst, sport, dport, seq, ack, flags, payload)
	}
	tlen := 20 + len(payload)
	pkt := make([]byte, 20+tlen)
	// IPv4
	pkt[0] = 0x45
	pkt[2], pkt[3] = byte((20+tlen)>>8), byte(20+tlen)
	pkt[8] = 64
	pkt[9] = 6
	copy(pkt[12:16], src)
	copy(pkt[16:20], dst)
	binary.BigEndian.PutUint16(pkt[10:12], checksum(pkt[:20]))
	// TCP
	t := pkt[20:]
	binary.BigEndian.PutUint16(t[0:2], sport)
	binary.BigEndian.PutUint16(t[2:4], dport)
	binary.BigEndian.PutUint32(t[4:8], seq)
	binary.BigEndian.PutUint32(t[8:12], ack)
	t[12] = 5 << 4
	t[13] = flags
	binary.BigEndian.PutUint16(t[14:16], 8192)
	copy(t[20:], payload)
	// 伪首部
	ph := make([]byte, 12+len(t))
	copy(ph[0:4], src)
	copy(ph[4:8], dst)
	ph[8] = 0
	ph[9] = 6
	binary.BigEndian.PutUint16(ph[10:12], uint16(len(t)))
	copy(ph[12:], t)
	binary.BigEndian.PutUint16(t[16:18], checksum(ph))
	fmt.Printf("TCPOUT %s\n", hex.EncodeToString(pkt))
	return pkt
}

// 极简 UDP 应答端：内层 `srvIP:9999` 原样回显（IPv4 校验和留 0 允许，IPv6 必须算）。
func udpRespond(pkt []byte) [][]byte {
	proto, src, dst, udp, ok := splitIP(pkt)
	if !ok || proto != 17 || len(udp) < 8 {
		return nil
	}
	dstPort := binary.BigEndian.Uint16(udp[2:4])
	srcPort := binary.BigEndian.Uint16(udp[0:2])
	if dstPort != 9999 || !sameIP(dst, srvIP) || !sameIP(src, peerIP) {
		return nil
	}
	// buildUdp 按源地址长度分 v4/v6，v6 会按伪首部算校验和。
	return [][]byte{buildUdp(dst, src, dstPort, srcPort, udp[8:])}
}

// buildTcp6 组 IPv6 + TCP 报文：TCP 校验和覆盖伪首部（src/dst 各 16 字节 +
// 32 位长度 + 3 字节零 + next header）。
func buildTcp6(src, dst []byte, sport, dport uint16, seq, ack uint32, flags byte, payload []byte) []byte {
	tlen := 20 + len(payload)
	pkt := make([]byte, 40+tlen)
	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:6], uint16(tlen))
	pkt[6] = 6
	pkt[7] = 64
	copy(pkt[8:24], src)
	copy(pkt[24:40], dst)
	t := pkt[40:]
	binary.BigEndian.PutUint16(t[0:2], sport)
	binary.BigEndian.PutUint16(t[2:4], dport)
	binary.BigEndian.PutUint32(t[4:8], seq)
	binary.BigEndian.PutUint32(t[8:12], ack)
	t[12] = 5 << 4
	t[13] = flags
	binary.BigEndian.PutUint16(t[14:16], 8192)
	copy(t[20:], payload)
	ph := make([]byte, 40+tlen)
	copy(ph[0:16], src)
	copy(ph[16:32], dst)
	binary.BigEndian.PutUint32(ph[32:36], uint32(tlen))
	ph[39] = 6
	copy(ph[40:], t)
	binary.BigEndian.PutUint16(t[16:18], checksum(ph))
	fmt.Printf("TCPOUT %s\n", hex.EncodeToString(pkt))
	return pkt
}
