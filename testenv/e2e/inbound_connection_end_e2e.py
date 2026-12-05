#!/usr/bin/env python3
"""批次 393：入站连接结束的 Info 行（`app/proxyman/inbound: connection ends`）。

官方 `app/proxyman/inbound/worker.go:124` 是
`errors.LogInfoInner(ctx, err, "connection ends")`，`errors` 包把 caller 补成
`app/proxyman/inbound`；内层 err 若自带 caller（`proxy/vless/inbound`）就多一段，若是裸错误
（连 version 都没读到）就只有 `connection ends > EOF`。

rxray 早先把入站错误写成 `rxray: proxy error from <peer>: …` 打 stderr，官方 stderr 是空的。
本批改成 logsink 的 Info 行，并把 vless 读请求失败的**内层文案**也按官方 `proxy/vless/encoding`
口径重写：

| 场景 | 官方文本（去掉 `app/proxyman/inbound: connection ends > ` 之后） |
| --- | --- |
| version != 0 | `proxy/vless/inbound: invalid request from <peer> > proxy/vless/encoding: invalid request version` |
| 读 version 时 EOF | `EOF` |
| 读 17 字节用户 ID 时 EOF | `proxy/vless/inbound: invalid request from <peer> > proxy/vless/encoding: failed to read request user id > unexpected EOF` |
| 未知 uuid | `proxy/vless/inbound: invalid request from <peer> > proxy/vless/encoding: invalid request user id: <uuid>` |

四类各跑官方与 rxray，归一化时间戳 / session id / 源端口后逐字比较。
"""
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
OFFICIAL = os.path.join(ROOT, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
CERT = os.path.join(ROOT, "certs", "h3.crt")
KEY = os.path.join(ROOT, "certs", "h3.key")
UU = "11111111-1111-1111-1111-111111111111"

# 每个场景一个入站，端口 19321+（避开其它脚本的 192xx/39xxx 段）。
# E2E_PORTS: 19321-19324
CASES = {
    "ver1": 19321,       # version = 1
    "empty": 19322,      # 连上就关（读 version EOF）
    "short": 19323,      # version=0 + 1 字节（读用户 ID EOF）
    "unknown": 19324,    # version=0 + 未知 uuid
}
PAYLOAD = {
    "ver1": b"\x01\x00\x01\x02",
    "empty": b"",
    "short": b"\x00\x01",
    "unknown": b"\x00" + bytes.fromhex("22222222222222222222222222222222") + b"\x00\x01\x00\x50" + b"\x01a",
}

CFG = {
    "log": {"loglevel": "info", "access": "none", "error": ""},
    "inbounds": [{
        "tag": "in-" + n, "listen": "127.0.0.1", "port": p, "protocol": "vless",
        "settings": {"clients": [{"id": UU}], "decryption": "none"},
        "streamSettings": {"network": "tcp", "security": "tls",
                           "tlsSettings": {"certificates": [
                               {"certificateFile": CERT, "keyFile": KEY}]}},
    } for n, p in CASES.items()],
    "outbounds": [{"tag": "out", "protocol": "freedom", "settings": {}}],
}

TS = re.compile(r"\d{4}/\d\d/\d\d \d\d:\d\d:\d\d\.\d+")
SID = re.compile(r"\[\d{6,}\]")
SRC = re.compile(r"127\.0\.0\.1:\d{4,5}")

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
    s = SRC.sub("127.0.0.1:<port>", SID.sub("[<id>]", TS.sub("<ts>", line)))
    s = s.replace("[Info] ", "", 1)
    return re.sub(r"^<ts> (\[<id>\] )?", "", s)


def run(bin_path):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(CFG, f)
    f.close()
    env = {**os.environ, "XRAY_LOCATION_ASSET": os.path.join(ROOT, "bin")}
    p = subprocess.Popen([bin_path, "run", "-c", f.name], stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, env=env)
    lines = []
    try:
        time.sleep(1.5)
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        for n, port in CASES.items():
            raw = socket.create_connection(("127.0.0.1", port), timeout=5)
            s = ctx.wrap_socket(raw, server_hostname="localhost")
            if PAYLOAD[n]:
                s.sendall(PAYLOAD[n])
            else:
                s.close()
            if PAYLOAD[n]:
                s.settimeout(2.5)
                try:
                    s.recv(64)
                except OSError:
                    pass
                s.close()
        time.sleep(1.2)
    finally:
        p.terminate()
        try:
            out, err = p.communicate(timeout=8)
        except subprocess.TimeoutExpired:
            p.kill()
            out, err = p.communicate()
        os.unlink(f.name)
    for l in out.decode(errors="replace").splitlines():
        if "connection ends" in l:
            lines.append(norm(l))
    return sorted(lines), err.decode(errors="replace")


P_VLESS = "app/proxyman/inbound: connection ends > proxy/vless/inbound: "
WANT = {
    "ver1": P_VLESS + "invalid request from 127.0.0.1:<port> > proxy/vless/encoding: invalid request version",
    "empty": "app/proxyman/inbound: connection ends > EOF",
    "short": P_VLESS + "invalid request from 127.0.0.1:<port> > proxy/vless/encoding: "
                       "failed to read request user id > unexpected EOF",
    "unknown": P_VLESS + "invalid request from 127.0.0.1:<port> > proxy/vless/encoding: "
                         "invalid request user id: 22222222-2222-2222-2222-222222222222",
}


def main():
    a_lines, a_err = run(OFFICIAL)
    b_lines, b_err = run(RXRAY)
    check("官方: 4 行 connection ends", len(a_lines) == 4, f"got={a_lines}")
    check("rxray: 4 行 connection ends", len(b_lines) == 4, f"got={b_lines}")
    for n, want in WANT.items():
        check(f"官方: {n} 行文本", want in a_lines, f"\nwant={want}\ngot={a_lines}")
        check(f"rxray: {n} 行文本", want in b_lines, f"\nwant={want}\ngot={b_lines}")
    check("两侧行集合相同", a_lines == b_lines, f"\noff={a_lines}\nrx={b_lines}")
    check("官方 stderr 空", a_err.strip() == "", f"stderr={a_err[-200:]}")
    check("rxray stderr 无 proxy error", "proxy error" not in b_err, f"stderr={b_err[-200:]}")
    print(f"RESULT ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
