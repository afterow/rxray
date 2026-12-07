#!/usr/bin/env python3
"""`.pb` 配置的真实启动（`#53`）。

`roundtrip_corpus` 只做「JSON→pb→JSON→再编码」的字节比对，没有证明 pb 文件能真的
被运行期加载并起监听。这里补上端到端：用**官方** `xray convert pb` 把 JSON 转成 pb，
再用带着 pb 路径的 `-c` 启动 rxray，经 socks 入站打一次本地 TCP 回显，核对：
  1. 进程起得来、监听在配置里的端口；
  2. 代理链路可通（回显一致）；
  3. `RXRAY_PB_DEBUG=1` 时 stderr 里能看到翻译出的中间 JSON（排障入口还在）。

# E2E_PORTS: 26571-26579
"""
import json
import os
import socket
import subprocess
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
RX = os.path.join(ROOT, "target", "debug", "rxray")
OFF = os.path.join(ROOT, "testenv", "bin", "xray")
SOCKS = 26571
ECHO = 26572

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


def tcp_echo(port):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(8)

    def loop():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            try:
                d = c.recv(512)
                c.sendall(b"echo:" + d)
            except OSError:
                pass
            finally:
                c.close()

    threading.Thread(target=loop, daemon=True).start()
    return s


def wait_port(port, timeout=8.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", port), 0.2).close()
            return True
        except OSError:
            time.sleep(0.05)
    return False


def socks_tcp(port, target, dport, payload):
    s = socket.create_connection(("127.0.0.1", port), 2)
    s.settimeout(3)
    s.sendall(b"\x05\x01\x00")
    s.recv(2)
    s.sendall(
        b"\x05\x01\x00\x01" + socket.inet_aton(target) + dport.to_bytes(2, "big")
    )
    rep = s.recv(10)
    if len(rep) < 2 or rep[1] != 0:
        s.close()
        return None
    s.sendall(payload)
    data = b""
    try:
        data = s.recv(512)
    except OSError:
        pass
    s.close()
    return data


def main():
    print("pb 配置真实启动（#53）")
    echo = tcp_echo(ECHO)
    tmp = tempfile.mkdtemp()
    cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": SOCKS,
                "protocol": "socks",
                "settings": {"udp": False},
            }
        ],
        "outbounds": [{"protocol": "freedom"}],
    }
    js = os.path.join(tmp, "cfg.json")
    with open(js, "w") as f:
        json.dump(cfg, f)
    pb = os.path.join(tmp, "cfg.pb")
    conv = subprocess.run(
        [OFF, "convert", "pb", "-outpbfile", pb, js],
        capture_output=True,
        timeout=30,
    )
    check("官方 convert pb 生成文件", conv.returncode == 0 and os.path.getsize(pb) > 0,
          conv.stderr.decode(errors="replace")[:200])

    log = os.path.join(tmp, "rx.log")
    err = open(log, "wb")
    env = dict(os.environ, RXRAY_PB_DEBUG="1")
    p = subprocess.Popen([RX, "run", "-c", pb], stdout=subprocess.DEVNULL, stderr=err, env=env)
    try:
        up = wait_port(SOCKS)
        check("pb 配置起监听", up)
        if up:
            got = socks_tcp(SOCKS, "127.0.0.1", ECHO, b"hi")
            check("经 pb 配置的 socks 链路回显", got == b"echo:hi", repr(got))
        err.flush()
        text = open(log, "rb").read().decode(errors="replace")
        check("RXRAY_PB_DEBUG 打出中间 JSON", '"inbounds"' in text and '"socks"' in text,
              text[-300:])
    finally:
        p.terminate()
        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            p.kill()
        err.close()
        echo.close()
    print(f"RESULT ok={ok} fail={fail}")


if __name__ == "__main__":
    main()
