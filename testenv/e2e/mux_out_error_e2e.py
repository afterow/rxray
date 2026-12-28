#!/usr/bin/env python3
"""mux 出站（vless + settings.multiplex）载波拨号失败的日志。

官方 26.12.22 实测（`proxy/vless/outbound/outbound.go:236` 的
`retry.ExponentialBackoff(5, 200)` 同样套在载波建立上）：

```
[Info]  transport/internet/raw: dialing TCP to tcp:127.0.0.1:19993
[Debug] transport/internet: dialing to tcp:127.0.0.1:19993
…（共 5 次，间隔 0/200/400/600/800ms）
[Info]  [<id>] app/proxyman/outbound: app/proxyman/outbound: failed to process outbound traffic \
        > proxy/vless/outbound: failed to find an available destination \
        > common/retry: [transport/internet/raw: failed to dial to dest > dial tcp 127.0.0.1:19993: connection refused] \
        > common/retry: all retry attempts failed
```

26.11.9 时是 `dispatching request to` + `failed to write first payload > EOF`（旧 smux 客户端）；
26.12.22 重写后 `dispatching request to` 只在子流 admission 成功后由 `fetchInput` 打，
载波都建不起来时**没有任何** `proxy/vless/multiplex:` 行。

另外顺带锁住 mux 分支的 socks 应答语义：入站握手已回过带 Gateway 地址的应答，
出站分支不能再补一次裸 `05 00 00 01 00 00 00 00 00 00`。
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
# 关心的行：两次 dial 日志、出站失败、以及任何 mux 包名的行。
WANT = re.compile(
    r"(transport/internet/raw: dialing TCP to|transport/internet: dialing to|"
    r"failed to process outbound traffic|proxy/vless/multiplex|common/retry)"
)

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
    for k in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY",
              "all_proxy", "ALL_PROXY"):
        env.pop(k, None)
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
    # 5 次重试的退避总共 2 秒，要等它打完最后的失败行。
    time.sleep(3.2)
    p.terminate()
    try:
        out = p.communicate(timeout=8)[0]
    except subprocess.TimeoutExpired:
        p.kill()
        out = p.communicate()[0]
    os.unlink(f.name)
    lines = [l for l in out.splitlines() if WANT.search(l)]
    return lines, raw_reply


def norm(line):
    """归一化：去时间戳、去 session id、去等级前缀。"""
    s = SID.sub("", TS.sub("", line))
    s = re.sub(r"^\s*\[(Info|Debug|Warning)\] ", "", s)
    s = re.sub(r"^\s+", "", s)
    return s.strip()


def sids(line):
    m = SID.search(line)
    return m.group(0) if m else ""


def main():
    seen = {}
    for mux in (True, False):
        tag = "mux" if mux else "no-mux"
        a, a_reply = run_case(OFFICIAL, mux, INS["official"])
        b, b_reply = run_case(RXRAY, mux, INS["rxray"])
        seen[tag] = (a, b)
        if mux:
            # 两边都没有 `proxy/vless/multiplex:` / `dispatching request to` 行。
            check(f"官方: {tag} 无 multiplex 行",
                  not any("proxy/vless/multiplex" in x for x in a), f"got={a}")
            check(f"rxray: {tag} 无 multiplex 行",
                  not any("proxy/vless/multiplex" in x for x in b), f"got={b}")
            # 5 次尝试各两行 dial 日志。
            a_dial = [norm(x) for x in a if "dialing" in x]
            b_dial = [norm(x) for x in b if "dialing" in x]
            check(f"官方: {tag} dial 10 行", len(a_dial) == 10, f"got={len(a_dial)}")
            check(f"rxray: {tag} dial 10 行", len(b_dial) == 10, f"got={len(b_dial)}")
            check(f"两边 dial 行逐字一致", a_dial == b_dial,
                  f"official={a_dial[:2]} rxray={b_dial[:2]}")
            # 最终失败行：结构逐字一致（归一化后），且只出现一次。
            a_fail = [norm(x) for x in a if "failed to process outbound traffic" in x]
            b_fail = [norm(x) for x in b if "failed to process outbound traffic" in x]
            check(f"官方: {tag} 失败行 1 条", len(a_fail) == 1, f"got={a_fail}")
            check(f"rxray: {tag} 失败行 1 条", len(b_fail) == 1, f"got={b_fail}")
            check(f"两边失败行逐字一致", a_fail == b_fail,
                  f"official={a_fail} rxray={b_fail}")
            for want in ("failed to find an available destination",
                         "> common/retry: [transport/internet/raw: failed to dial to dest",
                         "> common/retry: all retry attempts failed"):
                check(f"rxray: 失败行含「{want}」",
                      bool(b_fail) and want in b_fail[0], f"got={b_fail}")
            check(f"两边失败行同 id", len(a_fail) == 1 and len(b_fail) == 1
                  and bool(sids([x for x in a if "failed to process" in x][0])), "")
            # 入站握手已回过带 Gateway 地址的应答，出站不能再补裸 reply（10 字节）。
            check(f"rxray: {tag} socks 应答只一次",
                  len(b_reply) == 10 and b_reply[:8] == a_reply[:8] == b"\x05\x00\x00\x01\x7f\x00\x00\x01",
                  f"official={a_reply} rxray={b_reply}")
        else:
            # 没有 multiplex 时同样走 `process` 的 `ExponentialBackoff(5, 200)`：
            # 10 行 dial + 1 条失败行，两边逐字一致，且都没有 mux 行。
            check(f"官方: {tag} 无 multiplex 行",
                  not any("proxy/vless/multiplex" in x for x in a), f"got={a}")
            check(f"rxray: {tag} 无 multiplex 行",
                  not any("proxy/vless/multiplex" in x for x in b), f"got={b}")
            a_all = [norm(x) for x in a]
            b_all = [norm(x) for x in b]
            check(f"两边 {tag} 日志序列逐字一致", a_all == b_all,
                  f"official={a_all[:2]} rxray={b_all[:2]}")
            check(f"官方: {tag} 10 行 dial + 1 条失败",
                  len([x for x in a_all if "dialing" in x]) == 10
                  and len([x for x in a_all if "failed to process" in x]) == 1, f"got={a_all}")
    print(f"RESULT ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
