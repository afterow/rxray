#!/usr/bin/env python3
"""wireguard 入站端到端：真进程当 WG 服务端 + 官方 wireguard-go 当客户端。

链路：官方 wireguard-go（内存假 TUN，主动发 SYN）-> rxray `wireguard` 入站
      （NoiseIK 应答侧 + smoltcp 三层栈）-> socks 出站 -> 本机 socks 服务 -> TCP 回显

为什么不用 freedom：官方 `getDefaultFinalRule` 对 `wireguard` 入站的流量默认
**屏蔽私有/环回目标**（`defaultBlockPrivateRule`），内层只能打公网地址；测试里
没有可达的公网端点，所以固定用 socks 出站把内层连接落到本机回显服务上，
顺便也覆盖了「入站→路由→出站」这一跳。

为什么这么测：wireguard **出站**早有 e2e（`wireguard_outbound.py`），入站只有
`config_diff.py` 的结构校验，数据面一直是空白。这里把 wireguard-go 改成主动发起
一侧（`-mode=client`），服务端交给被测二进制，于是「握手方向反过来」这条路径也能
拿官方实现当参照物。

断言点：
  1. `run -test` 接受该 wireguard 入站配置；
  2. 客户端完成 NoiseIK 握手（`TCP ESTABLISHED`）——证明应答侧密钥派生正确；
  3. 内层 TCP 负载原样回显（`TCP ECHO`）——证明 smoltcp + 路由 + freedom 整链通；
  4. 双方正常收尾（`TCP CLOSED`，退出码 0）；
  5. 同一份配置跑官方 `xray` 得到同样的四条结论（parity，不比对日志文案）。
"""

import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
BIN = os.environ.get("RXRAY_BIN", os.path.join(ROOT, "..", "target", "debug", "rxray"))
OFFICIAL = os.path.join(ROOT, "bin", "xray")
GO_PEER = os.environ.get("WG_GO_PEER", os.path.join(ROOT, "bin", "wg_go_peer"))
WG_PORT = 12441  # UDP
ECHO_PORT = 12442
SOCKS_PORT = 12443
UDP_ECHO_PORT = 12444
INNER_DST = "1.2.3.4"  # 内层目的地址是「看起来是公网」即可，真正落点由本机 socks 决定
PAYLOAD = b"wg-in-ok"
UDP_COUNT = 3  # 同一五元组连发几包：验证服务端复用同一条 UDP 会话

ok = 0
fail = 0


def check(name, cond, detail=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS {name}")
    else:
        fail += 1
        print(f"  FAIL {name} {detail}")


def gen_key():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import x25519

    sk = x25519.X25519PrivateKey.generate()
    raw = bytearray(
        sk.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )
    )
    raw[0] &= 248
    raw[31] = (raw[31] & 127) | 64
    sk2 = x25519.X25519PrivateKey.from_private_bytes(bytes(raw))
    pub = sk2.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return bytes(raw).hex(), pub.hex()


class Socks5Server:
    """极简 SOCKS5：不解析请求里的目的，一律连本机回显端口，只用于打通链路。

    同时支持 CONNECT 与 UDP ASSOCIATE：后者回一个本机随机 UDP 端口当 relay，
    收到报文就剥掉 SOCKS5 UDP 头转发给本机 UDP 回显，再把回包按头包回去。
    """

    def __init__(self, port, target, target_udp=None):
        self.target = target
        self.target_udp = target_udp
        self.conns = 0
        self.udp_msgs = 0
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", port))
        self.sock.listen(8)
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(c,), daemon=True).start()

    def _serve(self, c):
        try:
            if c.recv(3)[:2] != b"\x05\x01":
                c.close()
                return
            c.sendall(b"\x05\x00")
            head = c.recv(4)
            if len(head) < 4 or head[3] == 1:
                c.recv(6)
            elif head[3] == 3:
                c.recv(c.recv(1)[0] + 2)
            elif head[3] == 4:
                c.recv(18)
            if head[1] == 3 and self.target_udp:
                self._udp_associate(c)
                return
            self.conns += 1
            u = socket.create_connection(self.target)
            c.sendall(b"\x05\x00\x00\x01" + b"\x00" * 4 + b"\x00\x00")

            def pipe(a, b):
                try:
                    while True:
                        d = a.recv(65536)
                        if not d:
                            break
                        b.sendall(d)
                except OSError:
                    pass
                finally:
                    try:
                        b.close()
                    except OSError:
                        pass

            threading.Thread(target=pipe, args=(c, u), daemon=True).start()
            threading.Thread(target=pipe, args=(u, c), daemon=True).start()
        except OSError:
            try:
                c.close()
            except OSError:
                pass

    def _udp_associate(self, c):
        relay = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        relay.bind(("127.0.0.1", 0))
        rport = relay.getsockname()[1]
        c.sendall(b"\x05\x00\x00\x01" + bytes([127, 0, 0, 1]) + rport.to_bytes(2, "big"))

        def relay_loop():
            up = None
            try:
                while True:
                    data, addr = relay.recvfrom(65536)
                    up = addr
                    if len(data) < 10:
                        continue
                    atyp = data[3]
                    if atyp == 1:
                        off = 4 + 4
                    elif atyp == 3:
                        off = 4 + 1 + data[4]
                    elif atyp == 4:
                        off = 4 + 16
                    else:
                        continue
                    off += 2  # 目的端口
                    # 回包的头**必须原样用请求里的目的地址**：SOCKS5 UDP 回包的头
                    # 表示「这个报文从哪来」，客户端（官方/rxray 出站）会拿它当
                    # 内层源地址写回给 wireguard 客户端。写成 relay 自己的地址，
                    # 探针看到的源就不是内层目的地址了。
                    hdr = data[:off]
                    self.udp_msgs += 1
                    relay.sendto(data[off:], self.target_udp)
                    try:
                        reply, _ = relay.recvfrom(65536)
                    except OSError:
                        return
                    relay.sendto(hdr + reply, up)
            except OSError:
                pass
            finally:
                relay.close()

        threading.Thread(target=relay_loop, daemon=True).start()
        # 控制连接要一直挂着：客户端关了就是会话结束。
        try:
            while c.recv(1024):
                pass
        except OSError:
            pass
        finally:
            try:
                c.close()
            except OSError:
                pass

    def close(self):
        self.sock.close()


class UdpEchoServer:
    """本机 UDP 回显：收到什么原样回什么，记收到次数。"""

    def __init__(self, port):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", port))
        self.msgs = 0
        self.data = b""
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        while True:
            try:
                d, addr = self.sock.recvfrom(65536)
            except OSError:
                return
            self.msgs += 1
            self.data += d
            try:
                self.sock.sendto(d, addr)
            except OSError:
                return

    def close(self):
        self.sock.close()


class EchoServer:
    """单线程 TCP 回显：收到一次就原样回一次并**关闭**。

    关得快是故意的：官方 WG 入站（gVisor forwarder）收到客户端 FIN 会整条连接关掉，
    本仓走半关闭语义（等对端也 EOF 才回 FIN）。让目标端先关，两边就都收敛到
    「服务端发 FIN」，可以拿官方当参照物比同一件事。
    """

    def __init__(self, port):
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", port))
        self.sock.listen(8)
        self.accepts = 0
        self.data = b""
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            self.accepts += 1
            threading.Thread(target=self._serve, args=(c,), daemon=True).start()

    def _serve(self, c):
        try:
            d = c.recv(65536)
            if d:
                self.data += d
                c.sendall(d)
                c.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        finally:
            try:
                c.close()
            except OSError:
                pass

    def close(self):
        self.sock.close()


def wait_udp(port, timeout=10):
    """WG 是 UDP，没有 connect 成功的概念：拿 bind 冲突反证端口已被占。"""
    end = time.time() + timeout
    while time.time() < end:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.bind(("127.0.0.1", port))
        except OSError:
            s.close()
            return True
        s.close()
        time.sleep(0.2)
    return False


def run_side(binary, label, secret, server_pub, echo, proto="tcp", dport=ECHO_PORT):
    """用同一个 binary 当 WG 服务端跑一遍客户端探针，返回四条结论。

    proto="tcp" 走 CONNECT + 回显；proto="udp" 走 UDP ASSOCIATE + 一个数据报。
    """
    probe = subprocess.Popen(
        [
            GO_PEER,
            f"-mode={'client' if proto == 'tcp' else 'udp'}",
            f"-peer={server_pub}",
            f"-addr=127.0.0.1:{WG_PORT}",
            "-port=0",
            f"-dst={INNER_DST}",
            f"-dport={dport}",
            f"-payload={PAYLOAD.decode().strip()}",
            f"-udpcount={UDP_COUNT}",
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        bufsize=1,
    )
    client_pub = None
    ready = False
    seen = []
    end = time.time() + 15
    while time.time() < end and not (client_pub and ready):
        line = probe.stdout.readline()
        if not line:
            break
        t = line.strip()
        seen.append(t)
        if t.startswith("PUB "):
            client_pub = t[4:].strip()
        elif t.startswith("READY "):
            ready = True
    if not (client_pub and ready):
        probe.kill()
        return {"error": f"probe 未就绪：{seen}"}

    cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "wg-in",
                "listen": "127.0.0.1",
                "port": WG_PORT,
                "protocol": "wireguard",
                "settings": {
                    "secretKey": secret,
                    "noKernelTun": True,
                    "mtu": 1420,
                    "peers": [{"publicKey": client_pub, "allowedIPs": ["10.0.0.2/32"]}],
                },
            }
        ],
        "outbounds": [
            {
                "tag": "via-socks",
                "protocol": "socks",
                "settings": {"servers": [{"address": "127.0.0.1", "port": SOCKS_PORT}]},
            }
        ],
    }
    workdir = tempfile.mkdtemp(prefix="wg-in-")
    path = os.path.join(workdir, "wireguard_inbound.json")
    with open(path, "w") as f:
        json.dump(cfg, f, indent=2)

    test = subprocess.run([binary, "run", "-test", "-c", path], capture_output=True, text=True)
    log_path = os.path.join(ROOT, "logs", f"wireguard-inbound-{proto}-{label}.log")
    log = open(log_path, "w")
    proc = subprocess.Popen([binary, "run", "-c", path], stdout=log, stderr=subprocess.STDOUT)
    try:
        listening = wait_udp(WG_PORT)
        if not listening:
            return {"error": "WG UDP 没监听", "test_ok": test.returncode == 0}
        probe.stdin.write("GO\n")
        probe.stdin.flush()
        established = False
        echoed = False
        closed = False
        udp_echoes = 0
        end = time.time() + 25
        got = b""
        while time.time() < end:
            line = probe.stdout.readline()
            if not line:
                break
            t = line.strip()
            if proto == "udp":
                if t.startswith("UDP DATA "):
                    got += bytes.fromhex(t[9:])
                elif t.startswith("UDP ECHO "):
                    udp_echoes += 1
                    if udp_echoes == UDP_COUNT:
                        echoed = bytes.fromhex(t[9:]) == PAYLOAD
                        closed = True  # UDP 没有挥手：收齐回显就算正常收尾
                        break
                elif t.startswith("UDP TIMEOUT"):
                    break
                continue
            if t.startswith("TCP ESTABLISHED"):
                established = True
            elif t.startswith("TCP DATA "):
                got += bytes.fromhex(t[9:])
            elif t.startswith("TCP ECHO "):
                echoed = bytes.fromhex(t[9:]) == PAYLOAD
            elif t.startswith("TCP CLOSED"):
                closed = True
                break
            elif t.startswith("TCP TIMEOUT") or t.startswith("TCP RST"):
                break
        try:
            rc = probe.wait(timeout=10)
        except subprocess.TimeoutExpired:
            probe.kill()
            rc = -9
        return {
            "test_ok": test.returncode == 0,
            "established": established,
            "echoed": echoed,
            "closed": closed,
            "rc": rc,
            "got": got,
            "udp_echoes": udp_echoes,

        }
    finally:
        probe.kill()
        proc.terminate()
        try:
            proc.wait(timeout=6)
        except subprocess.TimeoutExpired:
            proc.kill()
        log.close()


def main():
    if not os.path.exists(BIN):
        print(f"缺少 {BIN}，先 cargo build")
        return 1
    if not os.path.exists(GO_PEER):
        print(f"[0] 构建 wireguard-go 对端 -> {GO_PEER}")
        os.makedirs(os.path.dirname(GO_PEER), exist_ok=True)
        r = subprocess.run(
            ["go", "build", "-o", GO_PEER, "."],
            cwd=os.path.join(ROOT, "wg_interop"),
            capture_output=True,
            text=True,
        )
        if r.returncode != 0:
            print(f"go build 失败：{r.stderr.strip()}")
            return 1

    secret, server_pub = gen_key()
    print(f"[1] WG 服务端密钥：pub {server_pub[:16]}…")
    echo = EchoServer(ECHO_PORT)
    uecho = UdpEchoServer(UDP_ECHO_PORT)
    socks = Socks5Server(SOCKS_PORT, ("127.0.0.1", ECHO_PORT), ("127.0.0.1", UDP_ECHO_PORT))
    try:
        print(f"[2] 本机回显目标 127.0.0.1:{ECHO_PORT} 就绪")
        res = run_side(BIN, "rxray", secret, server_pub, echo)
        if "error" in res:
            check("rxray 起服务", False, res["error"])
            return 1
        check("rxray 接受该入站配置", res["test_ok"])
        check("rxray NoiseIK 应答侧握手完成", res["established"], str(res))
        check("rxray 内层 TCP 负载原样回显", res["echoed"], f"got={res['got']!r}")
        check("rxray 会话正常收尾", res["closed"] and res["rc"] == 0, f"rc={res['rc']}")
        check("rxray 侧回显目标确实被连上", echo.accepts >= 1, f"accepts={echo.accepts}")
        check("socks 出站这一段被走到", socks.conns >= 1, f"conns={socks.conns}")

        if not os.path.exists(OFFICIAL):
            print(f"[3] 跳过官方 parity：缺 {OFFICIAL}")
        else:
            print("[3] 同一份配置跑官方 xray 做 parity")
            off = run_side(OFFICIAL, "official", secret, server_pub, echo)
            if "error" in off:
                check("官方起服务", False, off["error"])
            else:
                check(
                    "官方与 rxray 结论一致",
                    (off["test_ok"], off["established"], off["echoed"], off["closed"], off["rc"])
                    == (True, True, True, True, 0),
                    str(off),
                )
        print("[4] UDP 数据面：socks5 UDP ASSOCIATE + 一个数据报")
        u1 = run_side(BIN, "rxray", secret, server_pub, echo, proto="udp", dport=UDP_ECHO_PORT)
        if "error" in u1:
            check("rxray UDP 起服务", False, u1["error"])
        else:
            check(
                "rxray 内层 UDP 报文原样回显（同会话连发 3 包）",
                u1["test_ok"] and u1["echoed"] and u1["udp_echoes"] == UDP_COUNT and u1["rc"] == 0,
                f"echoes={u1['udp_echoes']} got={u1['got']!r} rc={u1['rc']}",
            )
            check("UDP 回显服务确实收到报文", uecho.msgs >= 1, f"msgs={uecho.msgs}")
            check("socks UDP relay 被走到", socks.udp_msgs >= 1, f"udp_msgs={socks.udp_msgs}")
        if not os.path.exists(OFFICIAL):
            print("[5] 跳过官方 UDP parity：缺官方二进制")
        else:
            print("[5] 同一份配置跑官方 xray 做 UDP parity")
            u2 = run_side(OFFICIAL, "official", secret, server_pub, echo, proto="udp", dport=UDP_ECHO_PORT)
            if "error" in u2:
                check("官方 UDP 起服务", False, u2["error"])
            else:
                check(
                    "官方与 rxray 的 UDP 结论一致",
                    (u2["test_ok"], u2["echoed"], u2["udp_echoes"], u2["rc"])
                    == (True, True, UDP_COUNT, 0),
                    str(u2),
                )
    finally:
        socks.close()
        echo.close()
        uecho.close()

    print(f"RESULT ok={ok} fail={fail}")
    return 0 if fail == 0 and ok > 0 else 1


if __name__ == "__main__":
    sys.exit(main())
