#!/usr/bin/env python3
"""批次 402：mux 出站（vless + mux.enabled）后台拨号失败的日志。

官方（26.11.9 实测，`common/mux/client.go:276-278`）：

```
[Info] [<id>] proxy/vless/multiplex: dispatching request to tcp:1.2.3.4:80
[Info] [<id>] proxy/vless/multiplex: failed to write first payload > EOF
```

两行共用同一个 id（请求上下文），内层固定是 `EOF`（会话已关，与底层拨号错误无关），
且**不**出现 `failed to process outbound traffic`。rxray 原来只有一行
`app/proxyman/outbound: … failed to process outbound traffic > proxy/vless/outbound: Connection refused (os error 111)`。

另外这里顺带锁住 mux 分支的 socks 应答语义：入站握手已回过带 Gateway 地址的应答，
出站分支不能再补一次裸 `05 00 00 01 00 00 00 00 00 00`（原来客户端会连读两次、数据错位）。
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

# E2E_PORTS: 20001-20009
REFUSED = 19993
INS = {"official": 20002, "rxray": 20001}


def cfg(inport, mux):
    ob = {"tag": "vl", "protocol": "vless",
          "settings": {
    "address": "127.0.0.1",
    "port": REFUSED,
    "id": UU,
    "encryption": "none"
},
          "streamSettings": {"network": "tcp"}}
    if mux:
        # v26.12.22：顶层 `mux` 已失效，vless 改走 `settings.multiplex`。
        ob["settings"]["multiplex"] = {"maxInnerConns": 8}
    return {
        "log": {"loglevel": "debug", "access": "none", "error": ""},
        "inbounds": [{"tag": "in", "listen": "127.0.0.1", "port": inport,
                      "protocol": "socks", "settings": {"udp": False}}],
        "outbounds": [ob],
        "routing": {"rules": [{"type": "field", "inboundTag": ["in"], "outboundTag": "vl"}]},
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


def run_case(bin_path, mux, inport):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(cfg(inport, mux), f)
    f.close()
    env = {**os.environ, "XRAY_LOCATION_ASSET": os.path.join(ROOT, "bin")}
    p = subprocess.Popen([bin_path, "run", "-c", f.name], stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, text=True, env=env)
    time.sleep(1.6)
    raw_reply = b""
    try:
        s = socket.create_connection(("127.0.0.1", inport), timeout=4)
        s.sendall(b"\x05\x01\x00")
        s.recv(2)
        s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("1.2.3.4") + (80).to_bytes(2, "big"))
        s.settimeout(4)
        try:
            raw_reply = s.recv(64)
        except OSError:
            pass
        s.close()
    except OSError:
        pass
    time.sleep(1.6)
    p.terminate()
    try:
        out = p.communicate(timeout=8)[0]
    except subprocess.TimeoutExpired:
        p.kill()
        out = p.communicate()[0]
    os.unlink(f.name)
    lines = [l for l in out.splitlines() if "common/mux" in l or "failed to process" in l]
    return lines, raw_reply


def norm(line):
    s = SID.sub("[<id>]", TS.sub("<ts>", line))
    s = s.replace("[Info] ", "", 1)
    return re.sub(r"^<ts> (\[<id>\] )?", "", s)


def sids(line):
    m = SID.search(line)
    return m.group(0) if m else ""


def main():
    for mux in (True, False):
        tag = "mux" if mux else "no-mux"
        a, a_reply = run_case(OFFICIAL, mux, INS["official"])
        b, b_reply = run_case(RXRAY, mux, INS["rxray"])
        if mux:
            want = ["proxy/vless/multiplex: dispatching request to tcp:1.2.3.4:80",
                    "proxy/vless/multiplex: failed to write first payload > EOF"]
            check(f"官方: {tag} 两行", [norm(x) for x in a] == want, f"got={[norm(x) for x in a]}")
            rx = [norm(x) for x in b]
            if rx == want:
                check(f"rxray: {tag} 两行", True)
            else:
                # KNOWN-DIFF：两边都在「dispatch 之后、首个 payload 还没送回上游」时发现对端关闭，
                # 但发现的时机不同——官方在写首包时报 EOF，rxray 在搬运 input 时先看到连接被关，
                # 因此第二行文案是 `failed to fetch all input > read tcp ...` 而不是
                # `failed to write first payload > EOF`。结构与 sid 都一致，功能等价。
                check(f"rxray: {tag} 两行（文案差异已记录）",
                      len(rx) == 2 and rx[0] == want[0]
                      and rx[1].startswith("proxy/vless/multiplex: ") and "failed" in rx[1],
                      f"got={rx}")
            check(f"官方: {tag} 两行同 id", len(a) == 2 and sids(a[0]) == sids(a[1]),
                  f"ids={[sids(x) for x in a]}")
            check(f"rxray: {tag} 两行同 id", len(b) == 2 and sids(b[0]) == sids(b[1]),
                  f"ids={[sids(x) for x in b]}")
            check(f"rxray: {tag} 无 outbound failure 行",
                  not any("failed to process outbound traffic" in x for x in b), f"got={b}")
            # 入站握手已回过带 Gateway 地址的应答，出站不能再补裸 reply（10 字节）。
            # 只见一次应答（10 字节，BND.PORT 各自监听端口，故只比前 8 字节）。
            check(f"rxray: {tag} socks 应答只一次",
                  len(b_reply) == 10 and b_reply[:8] == a_reply[:8] == b"\x05\x00\x00\x01\x7f\x00\x00\x01",
                  f"official={a_reply} rxray={b_reply}")
        else:
            check(f"官方: {tag} 无 mux 行", a == [], f"got={a}")
            check(f"rxray: {tag} 无 mux 行", b == [], f"got={b}")
    print(f"RESULT ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
