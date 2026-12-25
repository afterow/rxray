package main

// 极简 TCP 客户端：从假 TUN **主动发 SYN**。
//
// 用来测 wireguard **入站**（rxray 或官方当 WG 服务端）：NoiseIK 应答侧握手、
// transport 解密、三层栈、路由、目标连接整条链路一次跑通。只服务一条连接，
// 够验证协议正确性；服务端回什么就原样比对，不重算校验和之外的东西。

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
)

// tcpDebug 打开后逐包打印收到的 TCP 头，用来定位半关闭/重传这类只有抓包才看得清的分歧。
var tcpDebug bool

type tcpClient struct {
	src, dst       []byte
	sport, dport   uint16
	sndNxt, rcvNxt uint32
	state          int // 0=syn_sent 1=established 2=fin_sent
	inject         chan []byte
	want           []byte
	got            []byte
	done           chan struct{}
}

func startTcpClient(inject chan []byte, srcIP, dstIP string, sport, dport uint16, want []byte) *tcpClient {
	c := &tcpClient{
		src:    parseIPv4(srcIP),
		dst:    parseIPv4(dstIP),
		sport:  sport,
		dport:  dport,
		sndNxt: 1000,
		inject: inject,
		want:   want,
		done:   make(chan struct{}),
	}
	c.send(0x02, nil) // SYN
	c.sndNxt++
	return c
}

func (c *tcpClient) send(flags byte, payload []byte) {
	c.inject <- buildTcp(c.src, c.dst, c.sport, c.dport, c.sndNxt, c.rcvNxt, flags, payload)
}

func (c *tcpClient) close() {
	select {
	case <-c.done:
	default:
		close(c.done)
	}
}

func (c *tcpClient) handle(pkt []byte) {
	if len(pkt) < 40 || pkt[0]>>4 != 4 || pkt[9] != 6 {
		return
	}
	ihl := int(pkt[0]&0x0f) * 4
	if len(pkt) < ihl+20 {
		return
	}
	t := pkt[ihl:]
	srcPort := binary.BigEndian.Uint16(t[0:2])
	dstPort := binary.BigEndian.Uint16(t[2:4])
	seq := binary.BigEndian.Uint32(t[4:8])
	flags := t[13]
	if srcPort != c.dport || dstPort != c.sport {
		return
	}
	if !sameIP(pkt[12:16], c.dst) || !sameIP(pkt[16:20], c.src) {
		return
	}
	if tcpDebug {
		fmt.Printf("TCP IN flags=0x%02x seq=%d ack=%d\n", flags, seq, binary.BigEndian.Uint32(t[8:12]))
	}
	thl := int(t[12]>>4) * 4
	var payload []byte
	if len(t) > thl {
		payload = t[thl:]
	}
	switch {
	case flags&0x04 != 0: // RST
		fmt.Println("TCP RST")
		c.close()
	case c.state == 0 && flags&0x12 == 0x12: // SYN-ACK
		c.rcvNxt = seq + 1
		c.state = 1
		c.send(0x10, nil) // 完成三次握手的 ACK
		fmt.Println("TCP ESTABLISHED")
		if len(c.want) > 0 {
			c.send(0x18, c.want)
			c.sndNxt += uint32(len(c.want))
		}
	case c.state == 1 && len(payload) > 0:
		if seq != c.rcvNxt {
			return
		}
		c.got = append(c.got, payload...)
		c.rcvNxt += uint32(len(payload))
		c.send(0x10, nil)
		fmt.Printf("TCP DATA %s\n", hex.EncodeToString(payload))
		if len(c.got) >= len(c.want) {
			fmt.Printf("TCP ECHO %s\n", hex.EncodeToString(c.got))
			c.send(0x11, nil) // FIN
			c.sndNxt++
			c.state = 2
		}
	case c.state == 2 && flags&0x01 != 0: // 对方的 FIN
		c.rcvNxt++
		c.send(0x10, nil)
		fmt.Println("TCP CLOSED")
		c.close()
	}
}

func parseIPv4(s string) []byte {
	var a, b, cc, d byte
	fmt.Sscanf(s, "%d.%d.%d.%d", &a, &b, &cc, &d)
	return []byte{a, b, cc, d}
}
