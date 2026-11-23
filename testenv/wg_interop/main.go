// 官方 wireguard-go 对端探针。
//
// 用「内存假 TUN + 真实 UDP bind」把 wireguard-go 的 device 跑起来：
// 不需要 /dev/net/tun、不需要 CAP_NET_ADMIN，就能与 rxray 的 Noise IK 实现
// 做真正的协议级互测（而不是只自证自洽）。
//
// 输出协议（逐行，stdout）：
//   PUB <hex>       本端静态公钥
//   READY <port>    UDP 已监听
//   IN <hex>       从 rxray 收到的、已解密的 IP 包
//   OUT <hex>      回给 rxray 的 IP 包（加密前的明文）
package main

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"flag"
	"fmt"
	"os"

	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

type fakeTUN struct {
	in     chan []byte
	events chan tun.Event
	closed chan struct{}
}

func newFakeTUN() *fakeTUN {
	return &fakeTUN{
		in:     make(chan []byte, 8),
		events: make(chan tun.Event, 4),
		closed: make(chan struct{}),
	}
}

func (t *fakeTUN) File() *os.File { return nil }

func (t *fakeTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case p := <-t.in:
		copy(bufs[0][offset:], p)
		sizes[0] = len(p)
		return 1, nil
	case <-t.closed:
		return 0, os.ErrClosed
	}
}

func (t *fakeTUN) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		pkt := append([]byte(nil), b[offset:]...)
		fmt.Printf("IN %s\n", hex.EncodeToString(pkt))
		// 收到 rxray 的 ICMP echo request，立刻回一个 echo reply
		if reply := icmpEchoReply(pkt); reply != nil {
			fmt.Printf("OUT %s\n", hex.EncodeToString(reply))
			t.in <- reply
		}
		// TCP 走极简应答端（验证 netstack 的握手/收发/挥手）
		for _, reply := range tcpRespond(pkt) {
			t.in <- reply
		}
		for _, reply := range udpRespond(pkt) {
			t.in <- reply
		}
	}
	return len(bufs), nil
}

func (t *fakeTUN) MTU() (int, error)  { return 1420, nil }
func (t *fakeTUN) Name() (string, error) { return "faketun0", nil }
func (t *fakeTUN) Events() <-chan tun.Event { return t.events }
func (t *fakeTUN) Close() error {
	close(t.closed)
	close(t.events)
	return nil
}
func (t *fakeTUN) BatchSize() int { return 1 }

// 把 IPv4 ICMP echo request 翻成 echo reply（校验和不重算，只为流程可用）。
func icmpEchoReply(pkt []byte) []byte {
	if len(pkt) < 28 || pkt[0]>>4 != 4 || pkt[9] != 1 {
		return nil
	}
	out := append([]byte(nil), pkt...)
	copy(out[12:16], pkt[16:20]) // src <- dst
	copy(out[16:20], pkt[12:16]) // dst <- src
	out[20] = 0                 // echo reply
	out[22], out[23] = 0, 0
	cs := checksum(out[20:])
	binary.BigEndian.PutUint16(out[22:], cs)
	return out
}

func checksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

func main() {
	peerHex := flag.String("peer", "", "rxray 端静态公钥（hex）")
	addr := flag.String("addr", "127.0.0.1:0", "rxray 端 UDP 地址")
	port := flag.Int("port", 0, "监听端口，0 表示随机")
	verbose := flag.Bool("v", false, "wireguard-go 详细日志")
	flag.Parse()

	priv, privHex := newPrivate()
	pubHex := pubHexOf(priv)

	level := device.LogLevelError
	if *verbose {
		level = device.LogLevelVerbose
	}
	dev := device.NewDevice(newFakeTUN(), conn.NewDefaultBind(), device.NewLogger(level, "wg-go-probe: "))
	defer dev.Close()

	// 注意 UAPI 顺序：`public_key` 之后的键全部属于「当前 peer」，
	// 所以 `listen_port` 必须写在 `public_key` 之前，否则报 invalid UAPI peer key。
	cfg := fmt.Sprintf("private_key=%s\nlisten_port=%d\npublic_key=%s\nallowed_ip=10.0.0.2/32\nendpoint=%s\n",
		privHex, *port, *peerHex, *addr)
	if err := dev.IpcSet(cfg); err != nil {
		fmt.Fprintf(os.Stderr, "IpcSet: %v\n", err)
		os.Exit(1)
	}
	if err := dev.Up(); err != nil {
		fmt.Fprintf(os.Stderr, "Up: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("PUB %s\n", pubHex)
	fmt.Printf("READY %d\n", effectivePort(dev, *port))
	os.Stdout.Sync()

	select {}
}

func effectivePort(dev *device.Device, want int) int {
	var buf bytesBuffer
	if err := dev.IpcGetOperation(&buf); err != nil {
		return want
	}
	for _, line := range splitLines(buf.String()) {
		if len(line) > 11 && line[:11] == "listen_port" {
			var p int
			fmt.Sscanf(line[12:], "%d", &p)
			return p
		}
	}
	return want
}

func splitLines(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	if start < len(s) {
		out = append(out, s[start:])
	}
	return out
}

type bytesBuffer struct{ b []byte }

func (w *bytesBuffer) Write(p []byte) (int, error) { w.b = append(w.b, p...); return len(p), nil }
func (w *bytesBuffer) String() string             { return string(w.b) }

func newPrivate() ([32]byte, string) {
	var sk [32]byte
	if _, err := rand.Read(sk[:]); err != nil {
		panic(err)
	}
	sk[0] &= 248
	sk[31] = (sk[31] & 127) | 64
	return sk, hex.EncodeToString(sk[:])
}

func pubHexOf(sk [32]byte) string {
	var pk [32]byte
	curve25519.ScalarBaseMult(&pk, &sk)
	return hex.EncodeToString(pk[:])
}
