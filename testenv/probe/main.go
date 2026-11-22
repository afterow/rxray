package main

import (
	"crypto/tls"
	"fmt"
	"net"
	"os"
)

func main() {
	cert, err := tls.LoadX509KeyPair("c.pem", "k.pem")
	if err != nil {
		panic(err)
	}
	f, err := os.Create("keylog.txt")
	if err != nil {
		panic(err)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, KeyLogWriter: f}
	ln, err := net.Listen("tcp", "127.0.0.1:24463")
	if err != nil {
		panic(err)
	}
	fmt.Println("ready")
	for {
		c, err := ln.Accept()
		if err != nil {
			continue
		}
		go handle(c, cfg)
	}
}

type recConn struct {
	net.Conn
	n int
}

func (r *recConn) Read(b []byte) (int, error) {
	n, err := r.Conn.Read(b)
	if n > 0 {
		f, _ := os.OpenFile("recv.bin", os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
		f.Write(b[:n])
		f.Close()
	}
	return n, err
}

func handle(c net.Conn, cfg *tls.Config) {
	defer c.Close()
	t := tls.Server(&recConn{Conn: c}, cfg)
	if err := t.Handshake(); err != nil {
		fmt.Println("ERR:", err)
		return
	}
	st := t.ConnectionState()
	fmt.Println("OK", st.Version, st.CipherSuite, st.NegotiatedProtocol)
}
