#!/usr/bin/env python3
"""批次 397：xhttp / grpc 入站握手失败的日志行。

官方（26.11.9 实测）：

| 场景 | 官方文本 |
| --- | --- |
| xhttp path 不匹配 | `transport/internet/splithttp: failed to validate path, request:/bad, config:/xh/` |
| xhttp 少尾斜杠（配置 `/xh`，请求 `/xh`） | 同上，`config:` 是归一化后的 `/xh/` |
| xhttp 有 path 但缺 `x_padding` | `transport/internet/splithttp: invalid padding (query, key=x_padding) length:0` |
| xhttp 半开连接 | 静默 |
| grpc 半开 / HTTP/1.1 请求 / 只发 h2 preface | 静默（连 debug 也只有启动行） |

注意官方 xhttp 的包名是 `transport/internet/splithttp`（xhttp 的实现包），配置 path 会被
`normalizePath` 补上尾部 `/`；rxray 原来**没有 path 校验**，且错误一律 stderr
`rxray: xhttp error from <peer>: …` / `rxray: grpc error from <peer>: …`。
"""
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
OFFICIAL = os.path.join(ROOT, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
UU = "11111111-1111-1111-1111-111111111111"

# E2E_PORTS: 19701-19707
XHTTP = {"badpath": (19701, "GET /bad HTTP/1.1\r\nHost: h\r\n\r\n"),
         "noslash": (19702, "GET /xh HTTP/1.1\r\nHost: h\r\n\r\n"),
         "empty": (19703, ""),
         "nopad": (19707, "GET /xh/ HTTP/1.1\r\nHost: h\r\n\r\n")}
GRPC = {"empty": (19704, ""),
        "http1": (19705, "GET /svc HTTP/1.1\r\nHost: h\r\n\r\n"),
        "h2pref": (19706, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")}

XHTTP_CFG = {
    "log": {"loglevel": "debug", "access": "none", "error": ""},
    "inbounds": [{"tag": "in-" + n, "listen": "127.0.0.1", "port": p, "protocol": "vless",
                  "settings": {"clients": [{"id": UU}], "decryption": "none"},
                  "streamSettings": {"network": "xhttp", "xhttpSettings": {"path": "/xh"}}}
                 for n, (p, _) in XHTTP.items()],
    "outbounds": [{"tag": "out", "protocol": "freedom", "settings": {}}],
}

GRPC_CFG = {
    "log": {"loglevel": "debug", "access": "none", "error": ""},
    "inbounds": [{"tag": "in-" + n, "listen": "127.0.0.1", "port": p, "protocol": "vless",
                  "settings": {"clients": [{"id": UU}], "decryption": "none"},
                  "streamSettings": {"network": "grpc", "grpcSettings": {"serviceName": "svc"}}}
                 for n, (p, _) in GRPC.items()],
    "outbounds": [{"tag": "out", "protocol": "freedom", "settings": {}}],
}

TS = re.compile(r"\d{4}/\d\d/\d\d \d\d:\d\d:\d\d\.\d+")
SID = re.compile(r"\[\d{6,}\]")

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


def norm(line):
    s = SID.sub("[<id>]", TS.sub("<ts>", line))
    s = s.replace("[Info] ", "", 1)
    return re.sub(r"^<ts> (\[<id>\] )?", "", s)


def run(bin_path, cfg, cases, needle):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(cfg, f)
    f.close()
    env = {**os.environ, "XRAY_LOCATION_ASSET": os.path.join(ROOT, "bin")}
    p = subprocess.Popen([bin_path, "run", "-c", f.name], stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, env=env)
    lines = []
    try:
        time.sleep(1.6)
        for n, (port, req) in cases.items():
            s = socket.create_connection(("127.0.0.1", port), timeout=4)
            if req:
                s.sendall(req.encode())
                s.settimeout(1.5)
                try:
                    s.recv(300)
                except OSError:
                    pass
            else:
                time.sleep(0.3)
            s.close()
        time.sleep(1.0)
    finally:
        p.terminate()
        try:
            out, err = p.communicate(timeout=8)
        except subprocess.TimeoutExpired:
            p.kill()
            out, err = p.communicate()
        os.unlink(f.name)
    for l in out.decode(errors="replace").splitlines():
        if needle in l and "listening" not in l and "listen for service name" not in l:
            # 26.12.22 起官方在 SIGTERM 关监听时会多打几行 `failed to serve HTTP for XHTTP >
            # http: Server closed`；条数随 worker 数与时序浮动，本仓退出路径不经过
            # http.Serve 返回，不逐字复刻这类退出噪声。
            if "Server closed" in l:
                continue
            lines.append(norm(l))
    return sorted(lines), err.decode(errors="replace")


BADPATH = "transport/internet/splithttp: failed to validate path, request:/bad, config:/xh/"
NOSLASH = "transport/internet/splithttp: failed to validate path, request:/xh, config:/xh/"
NOPAD = "transport/internet/splithttp: invalid padding (query, key=x_padding) length:0"


def main():
    a_x, a_xerr = run(OFFICIAL, XHTTP_CFG, XHTTP, "transport/internet/splithttp:")
    b_x, b_xerr = run(RXRAY, XHTTP_CFG, XHTTP, "transport/internet/splithttp:")
    a_g, _ = run(OFFICIAL, GRPC_CFG, GRPC, "transport/internet/grpc:")
    b_g, b_gerr = run(RXRAY, GRPC_CFG, GRPC, "transport/internet/grpc:")

    check("官方: xhttp 3 行（badpath + 少斜杠 + 缺 padding）", len(a_x) == 3, f"got={a_x}")
    check("rxray: xhttp 3 行", len(b_x) == 3, f"got={b_x}")
    check("官方: badpath 文本", BADPATH in a_x, f"got={a_x}")
    check("rxray: badpath 文本", BADPATH in b_x, f"got={b_x}")
    check("官方: 少尾斜杠文本", NOSLASH in a_x, f"got={a_x}")
    check("rxray: 少尾斜杠文本", NOSLASH in b_x, f"got={b_x}")
    check("官方: 缺 padding 文本", NOPAD in a_x, f"got={a_x}")
    check("rxray: 缺 padding 文本", NOPAD in b_x, f"got={b_x}")
    check("两侧 xhttp 行集合相同", a_x == b_x, f"\noff={a_x}\nrx={b_x}")
    check("xhttp 行无 [<id>] 前缀", not any(l.startswith("[<id>]") for l in b_x), f"got={b_x}")
    check("xhttp 半开连接两侧都不打印",
          not any("request:/" in l and "19703" in l for l in a_x + b_x), f"off={a_x}\nrx={b_x}")
    check("官方: grpc 0 行", a_g == [], f"got={a_g}")
    check("rxray: grpc 0 行", b_g == [], f"got={b_g}")
    check("rxray stderr 无 xhttp error", "xhttp error" not in b_xerr, f"stderr={b_xerr[-200:]}")
    check("rxray stderr 无 grpc error", "grpc error" not in b_gerr, f"stderr={b_gerr[-200:]}")
    check("官方 stderr 空（xhttp）", a_xerr.strip() == "", f"stderr={a_xerr[-200:]}")
    print(f"RESULT ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
