package main

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"os"
	"time"
)

func main() {
	cert, err := tls.LoadX509KeyPair("../../../testenv/ossl/c.pem", "../../../testenv/ossl/k.pem")
	if err != nil { panic(err) }
	sl, _ := os.Create("/tmp/gg_s.keys")
	cl, _ := os.Create("/tmp/gg_c.keys")
	ln, err := net.Listen("tcp", "127.0.0.1:24470")
	if err != nil { panic(err) }
	go func() {
		c, _ := ln.Accept()
		tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}, KeyLogWriter: sl, MinVersion: tls.VersionTLS13, CipherSuites: []uint16{tls.TLS_AES_128_GCM_SHA256}})
		err := tc.Handshake()
		fmt.Println("server handshake:", err, tc.ConnectionState().CipherSuite)
		tc.Write([]byte("hello"))
	}()
	time.Sleep(300 * time.Millisecond)
	d := &net.Dialer{Timeout: 3 * time.Second}
	raw, err := d.Dial("tcp", "127.0.0.1:24470")
	if err != nil { panic(err) }
	cc := tls.Client(raw, &tls.Config{InsecureSkipVerify: true, KeyLogWriter: cl, MinVersion: tls.VersionTLS13, ServerName: "www.microsoft.com", CipherSuites: []uint16{tls.TLS_AES_128_GCM_SHA256}})
	fmt.Println("client handshake:", cc.Handshake(), cc.ConnectionState().CipherSuite)
	io.ReadAll(cc)
}
