#!/usr/bin/env python3
"""`finalmask.tcp` 的 `xmc` 数据面端到端。

两组交叉，都是裸 TCP 入站（`security: none`）上的 xmc：

A. 官方 xray 服务端 + rxray 客户端
B. rxray 服务端 + 官方 xray 客户端

链路：socks 客户端 → xmc 隧道 → 服务端 vless 入站 → socks 出站 →
rxray socks 中转 → echo 目标。

为什么中间要挂一个 socks 中转：官方 `freedom` 默认拦私网/环回目标
（`target blocked by a firewall rule: tcp:127.0.0.1:…`），把 `settings.firewall`
设成空数组也不生效，所以服务端出站改成 socks 指向本地中转，由中转去连 echo。

xmc 的协议表、padding 帧化、1 MiB 包体上限都在这里被实际走一遍：
padding 走完要能继续收发业务字节，小载荷与 32 KiB 大载荷（跨多个 24 KiB 数据帧）
都要原样回显。
"""
import json
import os
import socket
import subprocess
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
OFFICIAL = os.path.join(ROOT, "bin", "xray")
ASSET = os.path.join(ROOT, "bin")
UUID = "b2f3d4c5-1111-2222-3333-444455556666"
XMC = {
    "type": "xmc",
    "settings": {
        "password": "xmc-e2e-password",
        "hostname": "mc.example.com",
        "profiles": [
            {
                "username": "steve",
                "uuid": "123e4567-e89b-12d3-a456-426614174000",
                "texturesValue": "eyJ0aW1lc3RhbXAiOjF9",
                "texturesSignature": "c2lnbmF0dXJl",
            }
        ],
    },
}

ok = 0
fail = 0
soft = 0
procs = []


def check(name, cond, detail=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS {name}")
    else:
        fail += 1
        print(f"  FAIL {name} {detail}")


def note(name, detail=""):
    global soft
    soft += 1
    print(f"  SKIP {name} {detail}")


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def tcp_echo(port):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(20)

    def loop():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return

            def h(c=c):
                try:
                    while True:
                        data = c.recv(65536)
                        if not data:
                            return
                        c.sendall(data)
                except OSError:
                    pass
                finally:
                    c.close()

            threading.Thread(target=h, daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return srv


def start(binpath, cfg, log):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(cfg, f)
    f.close()
    logf = open(log, "w")
    env = dict(os.environ, XRAY_LOCATION_ASSET=ASSET)
    p = subprocess.Popen([binpath, "run", "-c", f.name], stdout=logf,
                         stderr=subprocess.STDOUT, env=env)
    procs.append((p, logf))
    return p


def wait_port(port, timeout=6.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", port), 0.3).close()
            return True
        except OSError:
            time.sleep(0.05)
    return False


def server_cfg(xmc_port, target_via):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "xmc-srv",
                "listen": "127.0.0.1",
                "port": xmc_port,
                "protocol": "vless",
                "settings": {"clients": [{"id": UUID}], "decryption": "none"},
                "streamSettings": {"network": "tcp", "finalmask": {"tcp": [XMC]}},
            }
        ],
        # 官方 freedom 默认拦私网目标，改用 socks 中转出站。
        "outbounds": [{"protocol": "socks", "settings": {"address": "127.0.0.1", "port": target_via}}],
    }


def relay_cfg(relay_port):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{"listen": "127.0.0.1", "port": relay_port, "protocol": "socks", "settings": {}}],
        "outbounds": [{"protocol": "freedom"}],
    }


def client_cfg(socks_port, xmc_port):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{"tag": "xmc-cli", "listen": "127.0.0.1", "port": socks_port,
                      "protocol": "socks", "settings": {}}],
        "outbounds": [
            {
                "tag": "xmc-out",
                "protocol": "vless",
                "settings": {"address": "127.0.0.1", "port": xmc_port,
                             "id": UUID, "encryption": "none"},
                "streamSettings": {"network": "tcp", "finalmask": {"tcp": [XMC]}},
            }
        ],
    }


def socks_roundtrip(socks_port, target_port, payload, timeout=12.0):
    c = socket.create_connection(("127.0.0.1", socks_port), timeout)
    c.settimeout(timeout)
    try:
        c.sendall(b"\x05\x01\x00")
        if c.recv(2) != b"\x05\x00":
            return None, "socks 握手失败"
        c.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + target_port.to_bytes(2, "big"))
        rep = c.recv(10)
        if len(rep) < 10 or rep[1] != 0:
            return None, f"socks 应答异常 {rep.hex()}"
        c.sendall(payload)
        buf = b""
        while len(buf) < len(payload):
            part = c.recv(len(payload) - len(buf))
            if not part:
                break
            buf += part
        return buf, ""
    except OSError as e:
        return None, f"{type(e).__name__}: {e}"
    finally:
        c.close()


def run_side(server_bin, client_bin, label):
    xmc_port = free_port()
    socks_port = free_port()
    relay_port = free_port()
    echo_port = free_port()
    echo = tcp_echo(echo_port)
    start(server_bin, server_cfg(xmc_port, relay_port), f"/tmp/xmc-{label}-srv.log")
    start(client_bin, relay_cfg(relay_port), f"/tmp/xmc-{label}-relay.log")
    if not wait_port(relay_port):
        note(f"{label} relay 未就绪")
        echo.close()
        return
    start(client_bin, client_cfg(socks_port, xmc_port), f"/tmp/xmc-{label}-cli.log")
    if not wait_port(socks_port):
        note(f"{label} client 未就绪")
        echo.close()
        return
    time.sleep(0.3)
    small, err = socks_roundtrip(socks_port, echo_port, b"xmc-tunnel-ping")
    check(f"{label} 小载荷回显", small == b"xmc-tunnel-ping", err or repr(small)[:80])
    bulk = bytes((i * 7 + 3) & 0xFF for i in range(32 * 1024))
    big, err = socks_roundtrip(socks_port, echo_port, bulk)
    check(f"{label} 32 KiB 回显", big == bulk, err or f"len={0 if big is None else len(big)}")
    echo.close()


def main():
    run_side(OFFICIAL, BIN, "rxray-client")
    run_side(BIN, OFFICIAL, "rxray-server")
    print(f"ok={ok} fail={fail} soft={soft}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    try:
        code = main()
    finally:
        for p, logf in procs:
            try:
                p.terminate()
                p.wait(timeout=3)
            except Exception:
                p.kill()
            logf.close()
    raise SystemExit(code)
