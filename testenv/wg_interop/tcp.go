package main

// 极简 TCP 应答端：只服务一条连接，够验证 rxray 的 smoltcp 客户端是不是协议正确。
// 收到 SYN -> SYN-ACK；收到 ACK -> 发一段数据 + FIN；收到 FIN -> ACK。

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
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

// 返回需要回给 rxray 的 IP 包。
func tcpRespond(pkt []byte) [][]byte {
	if len(pkt) < 40 || pkt[0]>>4 != 4 || pkt[9] != 6 {
		return nil
	}
	ihl := int(pkt[0]&0x0f) * 4
	tcp := pkt[ihl:]
	srcPort := binary.BigEndian.Uint16(tcp[0:2])
	dstPort := binary.BigEndian.Uint16(tcp[2:4])
	seq := binary.BigEndian.Uint32(tcp[4:8])
	ack := binary.BigEndian.Uint32(tcp[8:12])
	flags := tcp[13]
	src := pkt[12:16]
	dst := pkt[16:20]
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

func sameIP(a, b []byte) bool {
	if len(a) < 4 || len(b) < 4 {
		return false
	}
	for i := 0; i < 4; i++ {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func buildTcp(src, dst []byte, sport, dport uint16, seq, ack uint32, flags byte, payload []byte) []byte {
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

// 极简 UDP 应答端：10.0.0.1:9999 原样回显（校验和留 0，IPv4 允许）。
func udpRespond(pkt []byte) [][]byte {
	if len(pkt) < 28 || pkt[0]>>4 != 4 || pkt[9] != 17 {
		return nil
	}
	ihl := int(pkt[0]&0x0f) * 4
	udp := pkt[ihl:]
	dstPort := binary.BigEndian.Uint16(udp[2:4])
	src := pkt[12:16]
	dst := pkt[16:20]
	if dstPort != 9999 || !sameIP(dst, srvIP) || !sameIP(src, peerIP) {
		return nil
	}
	payload := udp[8:]
	total := 20 + len(udp)
	out := make([]byte, total)
	out[0] = 0x45
	binary.BigEndian.PutUint16(out[2:4], uint16(total))
	out[8] = 64
	out[9] = 17
	copy(out[12:16], dst)
	copy(out[16:20], src)
	binary.BigEndian.PutUint16(out[20:22], binary.BigEndian.Uint16(udp[2:4]))
	binary.BigEndian.PutUint16(out[22:24], binary.BigEndian.Uint16(udp[0:2]))
	binary.BigEndian.PutUint16(out[24:26], uint16(8+len(payload)))
	copy(out[28:], payload)
	binary.BigEndian.PutUint16(out[10:12], checksum(out[:20]))
	fmt.Printf("UDPOUT %s\n", hex.EncodeToString(out))
	return [][]byte{out}
}
