package main

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"os"
	"time"
)

type teeConn struct{ net.Conn; f *os.File }

func (t teeConn) Read(b []byte) (int, error) {
	n, err := t.Conn.Read(b)
	if n > 0 { t.f.Write(b[:n]) }
	return n, err
}

func main() {
	cert, _ := tls.LoadX509KeyPair("../../../testenv/ossl/c.pem", "../../../testenv/ossl/k.pem")
	sl, _ := os.Create("/tmp/gg2_s.keys")
	cl, _ := os.Create("/tmp/gg2_c.keys")
	lf, _ := os.Create("/tmp/gg2_recv.bin")
	ln, _ := net.Listen("tcp", "127.0.0.1:24472")
	go func() {
		c, _ := ln.Accept()
		tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}, KeyLogWriter: sl, MinVersion: tls.VersionTLS13, CipherSuites: []uint16{tls.TLS_AES_128_GCM_SHA256}})
		fmt.Println("server hs:", tc.Handshake())
		tc.Write([]byte("hello"))
		time.Sleep(2 * time.Second)
		tc.Close()
	}()
	time.Sleep(200 * time.Millisecond)
	raw, _ := net.Dial("tcp", "127.0.0.1:24472")
	cc := tls.Client(teeConn{raw, lf}, &tls.Config{InsecureSkipVerify: true, KeyLogWriter: cl, MinVersion: tls.VersionTLS13, ServerName: "www.microsoft.com", CipherSuites: []uint16{tls.TLS_AES_128_GCM_SHA256}})
	fmt.Println("client hs:", cc.Handshake())
	msg, err := io.ReadAll(cc)
	fmt.Println("got:", string(msg), err)
}
