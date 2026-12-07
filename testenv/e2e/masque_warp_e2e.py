#!/usr/bin/env python3
"""`masque` 的 `warp`：客户端证书 + 对端公钥钉扎（官方 `masque/warp.go`）。

官方 warp 的握手是 mTLS：客户端出示由自己 ECDSA P-256 私钥签出的自签证书，
服务端只回一张固定公钥的证书，客户端按 **SPKI 原始字节** 钉扎。这里用一个
Go 小程序当“WARP 端点”：`ClientAuth: RequireAnyClientCert` + 固定证书 + ALPN h2，
把收到的客户端证书 SPKI 写到文件里。

断言：
A. rxray 带 warp 配置能完成握手，服务端收到**我们配置的那把私钥对应**的客户端证书；
B. 把 publicKey 换成另一把 → 钉扎失败（`the WARP endpoint's key doesn't match "publicKey"`）；
C. 不带 warp 配置 → 服务端报“没有客户端证书”。
"""

import base64
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
ASSET = os.path.join(ROOT, "bin")
UUID = "b2f3d4c5-1111-2222-3333-444455556666"

ok = 0
fail = 0

SERVER_GO = r'''
package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"net"
	"os"
	"sync"
	"time"
)

func main() {
	cert, err := tls.LoadX509KeyPair(os.Args[1], os.Args[2])
	if err != nil {
		fmt.Println("load:", err)
		os.Exit(1)
	}
	leaf, _ := x509.ParseCertificate(cert.Certificate[0])
	fmt.Println("SERVER_SPKI " + base64.StdEncoding.EncodeToString(leaf.RawSubjectPublicKeyInfo))

	var mu sync.Mutex
	out, _ := os.Create(os.Args[3])
	ln, err := tls.Listen("tcp", os.Args[4], &tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAnyClientCert,
		NextProtos:   []string{"h2"},
		MinVersion:   tls.VersionTLS13,
	})
	if err != nil {
		fmt.Println("listen:", err)
		os.Exit(1)
	}
	fmt.Println("LISTENING")
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			tc := c.(*tls.Conn)
			if err := tc.Handshake(); err != nil {
				fmt.Println("handshake:", err)
				mu.Lock()
				fmt.Fprintln(out, "HANDSHAKE_ERROR "+err.Error())
				out.Sync()
				mu.Unlock()
				return
			}
			st := tc.ConnectionState()
			if len(st.PeerCertificates) == 0 {
				fmt.Fprintln(out, "NO_CLIENT_CERT")
				out.Sync()
				return
			}
			spki := st.PeerCertificates[0].RawSubjectPublicKeyInfo
			mu.Lock()
			fmt.Fprintln(out, "CLIENT_SPKI "+base64.StdEncoding.EncodeToString(spki))
			out.Sync()
			mu.Unlock()
			time.Sleep(2 * time.Second)
		}(c)
	}
}
'''


def check(name, cond, detail=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS {name}")
    else:
        fail += 1
        print(f"  FAIL {name} {detail}")


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def gen_key(path):
    subprocess.check_call(["openssl", "genpkey", "-algorithm", "EC",
                           "-pkeyopt", "ec_paramgen_curve:P-256", "-out", path],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def gen_cert(key, cert, cn):
    subprocess.check_call(["openssl", "req", "-x509", "-new", "-key", key,
                           "-subj", f"/CN={cn}", "-days", "2", "-out", cert],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def pem_to_b64(path):
    with open(path, "rb") as f:
        body = re.sub(rb"-----(BEGIN|END)[^-]+-----|\s", b"", f.read())
    # PEM 正文本身就是 DER 的 base64，直接当 base64 字符串配置即可（不要再套一层编码）。
    return body.decode()


def write_cfg(obj):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(obj, f)
    f.close()
    return f.name


def cli_cfg(port, socks_port, private_key, public_key):
    warp = {"privateKey": private_key, "publicKey": public_key,
            "address": ["172.16.0.2/32", "2606:4700:110:8a36::2/128"]}
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{"protocol": "socks", "port": socks_port, "listen": "127.0.0.1"}],
        "outbounds": [{
            "protocol": "masque",
            "settings": {"address": "127.0.0.1", "port": port},
            "streamSettings": {
                "network": "masque",
                "security": "tls",
                "tlsSettings": {"serverName": "localhost", "alpn": ["h2"]},
                "masqueSettings": {"host": "localhost", "path": "/", "warp": warp},
            },
        }],
    }


def no_warp_cfg(port, socks_port):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{"protocol": "socks", "port": socks_port, "listen": "127.0.0.1"}],
        "outbounds": [{
            "protocol": "masque",
            "settings": {"address": "127.0.0.1", "port": port},
            "streamSettings": {
                "network": "masque",
                "security": "tls",
                "tlsSettings": {"serverName": "localhost", "alpn": ["h2"]},
                "masqueSettings": {"host": "localhost", "path": "/"},
            },
        }],
    }


def wait_port(port, timeout=20):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def trigger(socks_port):
    """发一次 socks CONNECT 逼出站去拨隧道（隧道本身会失败，握手已发生）。"""
    try:
        s = socket.create_connection(("127.0.0.1", socks_port), timeout=10)
        s.settimeout(10)
        s.sendall(b"\x05\x01\x00")
        s.recv(2)
        s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + (1).to_bytes(2, "big"))
        s.recv(10)
        s.close()
    except OSError:
        pass


def main():
    work = tempfile.mkdtemp(prefix="warp-e2e-")
    srv_key = os.path.join(work, "srv.key")
    srv_cert = os.path.join(work, "srv.crt")
    cli_key = os.path.join(work, "cli.key")
    other_key = os.path.join(work, "other.key")
    gen_key(srv_key)
    gen_cert(srv_key, srv_cert, "warp-endpoint")
    gen_key(cli_key)
    gen_key(other_key)
    cli_b64 = pem_to_b64(cli_key)
    other_pub = None

    srv_dir = os.path.join(work, "srv")
    os.makedirs(srv_dir, exist_ok=True)
    with open(os.path.join(srv_dir, "main.go"), "w") as f:
        f.write(SERVER_GO)
    with open(os.path.join(srv_dir, "go.mod"), "w") as f:
        f.write("module warpsrv\n\ngo 1.23\n")
    port = free_port()
    log_path = os.path.join(work, "srv.log")
    proc = subprocess.Popen(
        ["go", "run", ".", srv_cert, srv_key, log_path, f"127.0.0.1:{port}"],
        cwd=srv_dir, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    srv_spki = None
    deadline = time.time() + 90
    while time.time() < deadline:
        line = proc.stdout.readline()
        if not line:
            break
        if line.startswith("SERVER_SPKI "):
            srv_spki = line.split(" ", 1)[1].strip()
        if line.strip() == "LISTENING" or (srv_spki and wait_port(port, 0.5)):
            break
    check("Go 假 WARP 端点启动", srv_spki is not None and wait_port(port),
          proc.stdout.read() if proc.poll() is not None else "timeout")

    def run_client(cfg, socks):
        # 端口必须与 cfg 里 inbound 用的是同一个，别再 free_port() 一次。
        c = subprocess.Popen([BIN, "run", "-c", write_cfg(cfg)],
                             env={**os.environ, "XRAY_LOCATION_ASSET": ASSET},
                             stdout=open(os.path.join(work, "cli.log"), "w"),
                             stderr=subprocess.STDOUT)
        time.sleep(0.5)
        if wait_port(socks):
            trigger(socks)
        time.sleep(2.0)
        c.terminate()
        try:
            c.wait(5)
        except subprocess.TimeoutExpired:
            c.kill()
        with open(os.path.join(work, "cli.log")) as f:
            return f.read()

    def srv_lines():
        try:
            with open(log_path) as f:
                return f.read()
        except FileNotFoundError:
            return ""

    if srv_spki:
        # A. 正常握手：客户端证书的 SPKI 必须等于我们配置的私钥对应公钥。
        sp = free_port()
        run_client(cli_cfg(port, sp, cli_b64, srv_spki), sp)
        lines = srv_lines()
        cli_spki_lines = [l for l in lines.splitlines() if l.startswith("CLIENT_SPKI ")]
        check("[warp] 服务端收到客户端证书", bool(cli_spki_lines), lines.strip()[:120])
        if cli_spki_lines:
            got = cli_spki_lines[-1].split(" ", 1)[1]
            want = sub_pub_spki(cli_key)
            check("[warp] 客户端证书 SPKI 与配置私钥一致", got == want,
                  f"got={got[:24]} want={want[:24]}")

        # B. publicKey 换成另一把 → 钉扎失败。
        other_pub = srv_spki_b64(other_key) if other_key else None
        sp = free_port()
        cfg_b = cli_cfg(port, sp, cli_b64, other_pub)
        cfg_b["log"]["loglevel"] = "debug"
        before = len([l for l in srv_lines().splitlines() if l.startswith("CLIENT_SPKI ")])
        run_client(cfg_b, sp)
        after = len([l for l in srv_lines().splitlines() if l.startswith("CLIENT_SPKI ")])
        log = open(os.path.join(work, "cli.log")).read()
        check("[warp] publicKey 不匹配时拒绝握手",
              "doesn't match" in log and after == before, log.strip().splitlines()[-3:])

        # C. 不带 warp：服务端会看到没有客户端证书。
        sp = free_port()
        run_client(no_warp_cfg(port, sp), sp)
        lines = srv_lines()
        check("[warp] 无 warp 配置时不带客户端证书",
              "NO_CLIENT_CERT" in lines or "HANDSHAKE_ERROR" in lines
              or "certificate required" in lines, lines.strip()[-120:])

    proc.terminate()
    try:
        proc.wait(5)
    except subprocess.TimeoutExpired:
        proc.kill()
    shutil.rmtree(work, ignore_errors=True)
    print(f"{'OK' if fail == 0 else 'NG'} ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


def sub_pub_spki(key_path):
    """从私钥派生 SPKI（openssl 直接给 DER 再 base64）。"""
    out = subprocess.check_output(["openssl", "pkey", "-in", key_path, "-pubout",
                                   "-outform", "DER"])
    return base64.b64encode(out).decode()


def srv_spki_b64(key_path):
    return sub_pub_spki(key_path)


if __name__ == "__main__":
    raise SystemExit(main())
