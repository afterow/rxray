#!/usr/bin/env python3
"""masque 入站 h2 的 pathMatcher 端到端验证（对齐官方 `Listener.ServeHTTP`）。

官方顺序：先比 path（不匹配 → 404 空 body），再解析 CONNECT-IP（非 connect-ip → 400）。
这里用 curl 的普通 GET 探针：命中路径 → 400，未命中 → 404，从而只验证 path 逻辑。
"""

import json
import os
import socket
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
OFFICIAL = os.environ.get("XRAY_OFFICIAL_BIN") or os.path.join(ROOT, "bin", "xray")
CERT = os.path.join(ROOT, "certs", "h3.crt")
KEY = os.path.join(ROOT, "certs", "h3.key")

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
    json.dump(obj, f, indent=2)
    f.close()
    return f.name


def cfg(port, path=None):
    ms = {} if path is None else {"path": path}
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "m-in", "protocol": "masque", "listen": "127.0.0.1", "port": port,
            "settings": {"address": ["10.0.0.1/24"], "users": [{"email": "u1", "pass": "p1"}], "mtu": 1280},
            "streamSettings": {
                "network": "masque", "security": "tls",
                "tlsSettings": {"alpn": ["h2"], "certificates": [{"certificateFile": CERT, "keyFile": KEY}]},
                "masqueSettings": ms,
            },
        }],
        "outbounds": [{"protocol": "freedom"}],
    }


def wait_port(port, timeout=20):
    end = time.time() + timeout
    while time.time() < end:
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=0.4)
            s.close()
            return True
        except OSError:
            time.sleep(0.2)
    return False


def status(port, path):
    r = subprocess.run(
        ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "-k", "--http2",
         f"https://127.0.0.1:{port}{path}"],
        capture_output=True, text=True, timeout=10,
    )
    return r.stdout.strip()


def run(binary, port, path_setting, cases):
    p = subprocess.Popen([binary, "run", "-c", write_cfg(cfg(port, path_setting))],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        if not wait_port(port):
            check(f"{os.path.basename(binary)} {path_setting} listen", False)
            return
        for req_path, want in cases:
            got = status(port, req_path)
            check(f"{os.path.basename(binary)} path={path_setting} req={req_path} -> {want}", got == want, f"got {got}")
    finally:
        p.kill()
        p.wait()


def main():
    # 缺省模板 `/.well-known/masque/ip/*/*/`
    default_cases = [
        ("/.well-known/masque/ip/*/*/", "405"),
        ("/.well-known/masque/ip/*/*", "404"),
        ("/.well-known/masque/ip/*/*/x", "404"),
        ("/.well-known/masque/ip/*/*/?a=1", "404"),
    ]
    run(BIN, 12512, None, default_cases)
    # 自定义路径
    custom = [("/connect-ip", "405"), ("/connect", "404"), ("/connect-ip?v=1", "404")]
    run(BIN, 12513, "/connect-ip", custom)
    # 官方对照（同一份配置）
    run(OFFICIAL, 12514, None, default_cases)
    print(f"SUMMARY: {ok} ok / {fail} err")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
