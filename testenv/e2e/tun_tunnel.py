#!/usr/bin/env python3
"""9-4 `tun` / `tunnel` 入站结构测试。

`tunnel` 是官方 `dokodemo-door` 的别名（`infra/conf/xray.go` 里 `"tunnel"` 直接映射
`DokodemoConfig`），所以它必须能真转发 TCP。
`tun` 需要 `/dev/net/tun` + CAP_NET_ADMIN，本容器没有；按 roadmap 9-4 的口径，
这里只验证「配置能加载 + `-test` 通过 + 运行期给出明确的环境限制错误」，不伪造数据面。

断言点：
  1. `-test` 接受 `protocol: tun`（无 port、无 name/MTU 用默认值）；
  2. `-test` 接受 `protocol: tunnel`，拒绝拼错的 `dokodemo`；
  3. `tun` 入站 run 时以非 0 退出，stderr 里有 `failed to create TUN device`；
  4. `tunnel` 入站真转发：TCP 连上去发一串字节，后端回显原样收到。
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
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")

TUNNEL_LISTEN = 12450
ECHO_PORT = 12451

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


def write_cfg(obj):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(obj, f)
    f.close()
    return f.name


def run_test(cfg_path):
    return subprocess.run([BIN, "run", "-test", "-c", cfg_path], capture_output=True, text=True)


def echo_server(port, ready):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(5)
    ready.set()

    def serve():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=handle, args=(c,), daemon=True).start()

    def handle(c):
        try:
            while True:
                d = c.recv(4096)
                if not d:
                    break
                c.sendall(d)
        finally:
            c.close()

    threading.Thread(target=serve, daemon=True).start()
    return srv


def main():
    print("== 1. `-test` 结构校验 ==")
    tun_cfg = {
        "inbounds": [{"tag": "tun-in", "protocol": "tun", "settings": {}}],
        "outbounds": [{"protocol": "freedom"}],
    }
    p = run_test(write_cfg(tun_cfg))
    check("tun 配置通过 -test", p.returncode == 0, p.stderr.strip()[:120])

    tun_custom = {
        "inbounds": [{"protocol": "tun", "settings": {"name": "tun9", "MTU": 1420, "userLevel": 1}}],
        "outbounds": [{"protocol": "freedom"}],
    }
    p = run_test(write_cfg(tun_custom))
    check("tun 自定义 name/MTU/userLevel 通过 -test", p.returncode == 0, p.stderr.strip()[:120])

    # 官方 `TunConfig.Build` 对 MTU 只做类型转换、不校验区间（实测 0/40/67/68/65535/65536
    # 全是 `Configuration OK.`，越界要到起核建 TUN 设备时才由系统报错），这里对齐同一口径。
    tun_odd_mtu = {
        "inbounds": [{"protocol": "tun", "settings": {"MTU": 40}}],
        "outbounds": [{"protocol": "freedom"}],
    }
    p = run_test(write_cfg(tun_odd_mtu))
    check("tun MTU 越界不拦（与官方一致）", p.returncode == 0, p.stderr.strip()[:120])

    # 类型错仍要拦：`MTU` 不是整数时在 JSON 解码期就报。
    tun_bad_type = {
        "inbounds": [{"protocol": "tun", "settings": {"MTU": "40x"}}],
        "outbounds": [{"protocol": "freedom"}],
    }
    p = run_test(write_cfg(tun_bad_type))
    check("tun MTU 类型错被拒", p.returncode != 0, p.stderr.strip()[:120])

    print("== 2. tunnel 别名 ==")
    tcfg = {
        "inbounds": [
            {
                "tag": "tun-in",
                "protocol": "tunnel",
                "listen": "127.0.0.1",
                "port": TUNNEL_LISTEN,
                "settings": {"address": "127.0.0.1", "port": ECHO_PORT, "network": "tcp"},
            }
        ],
        "outbounds": [{"protocol": "freedom"}],
    }
    p = run_test(write_cfg(tcfg))
    check("tunnel 配置通过 -test", p.returncode == 0, p.stderr.strip()[:120])

    bad = json.loads(json.dumps(tcfg))
    bad["inbounds"][0]["protocol"] = "dokodemo"
    p = run_test(write_cfg(bad))
    check("拼错的 dokodemo 被拒", p.returncode != 0, p.stdout.strip()[:120])

    print("== 3. tun 运行期环境限制 ==")
    p = subprocess.run(
        [BIN, "run", "-c", write_cfg(tun_cfg)], capture_output=True, text=True, timeout=20
    )
    check("tun 起核失败且非 0 退出", p.returncode != 0, f"rc={p.returncode}")
    stderr = p.stderr.lower()
    check(
        "错误信息点明 TUN 不可用",
        "failed to create tun device" in stderr
        or "/dev/net/tun" in stderr
        or "tunsetiff" in stderr
        or "operation not permitted" in stderr,
        p.stderr.strip()[:160],
    )

    print("== 4. tunnel 真转发 ==")
    ready = threading.Event()
    srv = echo_server(ECHO_PORT, ready)
    ready.wait(3)
    proc = subprocess.Popen(
        [BIN, "run", "-c", write_cfg(tcfg)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )
    try:
        deadline = time.time() + 8
        listening = False
        while time.time() < deadline:
            try:
                probe = socket.create_connection(("127.0.0.1", TUNNEL_LISTEN), timeout=0.4)
                probe.close()
                listening = True
                break
            except OSError:
                time.sleep(0.2)
        check("tunnel 入站已监听", listening)

        if listening:
            s = socket.create_connection(("127.0.0.1", TUNNEL_LISTEN), timeout=5)
            s.sendall(b"tunnel-ok\n")
            s.settimeout(5)
            got = s.recv(64)
            s.close()
            check("经 tunnel 回显收到原数据", got == b"tunnel-ok\n", repr(got))
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        srv.close()

    print()
    print(f"结果: {ok} passed, {fail} failed")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
