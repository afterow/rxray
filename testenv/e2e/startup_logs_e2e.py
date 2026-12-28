#!/usr/bin/env python3
"""批次 434：启动/关闭期的引导日志（DNS client、stats counter、listen、Logger closing）。

官方 26.11.9（debug）按这个顺序打：
- `[Info] app/dns: DNS: created UDP client initialized for <ip>:53`（每条 IP nameserver）
- `[Info] app/dns: DNS: created localhost client`
- 每个入站前后：`[Debug] app/stats: create new counter inbound>>><tag>>>traffic>>>uplink|downlink`
- `[Debug] app/proxyman/inbound: creating stream worker on <addr>`
- 每个出站：`[Debug] app/stats: create new counter outbound>>><tag>>>traffic>>>uplink|downlink`
- `[Info] transport/internet/raw: listening tcp on <addr>` / `[Info] transport/internet/udp: listening UDP on <addr>`
  （socks 即使 `udp: true` 也不打 UDP listen 行，ss 的 tcp+udp 两个都打）
- `[Warning] core: Xray 26.11.9 started`
- 收到 SIGTERM 后 `[Debug] app/log: Logger closing`

rxray 原来只在 socks 入站打 listen 行（其余协议用 `rxray: ... listening on` 的自有文案），
没有 DNS/stats/关闭日志。

# E2E_PORTS: 23451-23499
"""
import json
import os
import re
import signal
import socket
import subprocess
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
OFFICIAL = os.path.join(ROOT, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
ASSET = os.path.join(ROOT, "bin")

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


def free_port(start, span=6):
    if os.environ.get("E2E_PORT_BASE"):
        # 并行跑（`run_e2e.py -j N`）时走分片窗口：`sitecustomize.py` 会把 `bind(..., 0)`
        # 落到本分片独占的端口段里。否则各分片都从同一个固定起点往后扫，扫到同一批端口，
        # 并行阶段就撞车（串行复跑又好了）。
        s = socket.socket()
        try:
            s.bind(("127.0.0.1", 0))
            return s.getsockname()[1]
        finally:
            s.close()
    for p in range(start, start + span):
        s = socket.socket()
        try:
            s.bind(("127.0.0.1", p))
            return p
        except OSError:
            continue
        finally:
            s.close()
    raise RuntimeError("no free port")


def cfg(base):
    return {
        "log": {"loglevel": "debug", "access": "", "error": ""},
        "dns": {"servers": ["1.1.1.1", "8.8.8.8", "localhost"], "queryStrategy": "UseIP"},
        "stats": {},
        "policy": {"system": {"statsInboundUplink": True, "statsInboundDownlink": True,
                              "statsOutboundUplink": True, "statsOutboundDownlink": True}},
        "inbounds": [
            {"tag": "s", "listen": "127.0.0.1", "port": base, "protocol": "socks",
             "settings": {"udp": True}},
            {"tag": "du", "listen": "127.0.0.1", "port": base + 1, "protocol": "dokodemo-door",
             "settings": {"address": "127.0.0.1", "port": 9, "network": "udp"}},
            {"tag": "su", "listen": "127.0.0.1", "port": base + 2, "protocol": "shadowsocks",
             "settings": {"method": "aes-128-gcm", "password": "x", "network": "tcp,udp"}},
        ],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}],
    }


def run(which, base):
    bp = OFFICIAL if which == "official" else RXRAY
    env = {**os.environ, "XRAY_LOCATION_ASSET": ASSET}
    d = tempfile.mkdtemp()
    json.dump(cfg(base), open(os.path.join(d, "c.json"), "w"))
    p = subprocess.Popen([bp, "run", "-c", os.path.join(d, "c.json")], stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, text=True, env=env)
    time.sleep(2.6)
    p.send_signal(signal.SIGTERM)
    out = p.communicate(timeout=8)[0]
    return out.splitlines(), base


def one(lines, needle):
    return [l for l in lines if needle in l]


def main():
    base = free_port(23451)
    for which in ("official", "rxray"):
        lines, b = run(which, base if which == "official" else base + 10)
        s_port, du_port, su_port = f"127.0.0.1:{b}", f"127.0.0.1:{b+1}", f"127.0.0.1:{b+2}"
        dns = one(lines, "app/dns: DNS:")
        counters = one(lines, "app/stats: create new counter")
        listen_tcp = one(lines, "transport/internet/raw: listening tcp on")
        listen_udp = one(lines, "listening UDP on")
        started = one(lines, "core: Xray 26.12.22 started")
        closing = one(lines, "app/log: Logger closing")
        check(f"{which} Reading config", len(one(lines, "infra/conf/serial: Reading config:")) == 1, "")
        check(f"{which} Logger started", len(one(lines, "app/log: Logger started")) == 1, "")
        check(f"{which} DNS 三个 client", len(dns) == 3, str(dns))
        check(f"{which} DNS UDP 1.1.1.1:53", len(one(lines, "created UDP client initialized for 1.1.1.1:53")) == 1, "")
        check(f"{which} DNS UDP 8.8.8.8:53", len(one(lines, "created UDP client initialized for 8.8.8.8:53")) == 1, "")
        check(f"{which} DNS localhost", len(one(lines, "DNS: created localhost client")) == 1, "")
        for tag in ("s", "du", "su"):
            for dirn in ("uplink", "downlink"):
                needle = f"create new counter inbound>>>{tag}>>>traffic>>>{dirn}"
                check(f"{which} counter {tag}/{dirn}", len(one(lines, needle)) == 1, str(one(lines, "inbound>>>")))
        check(f"{which} 出站 counter 两个", len(one(lines, "create new counter outbound>>>direct>>>traffic>>>")) == 2,
              str(one(lines, "outbound>>>")))
        check(f"{which} 计数器共 8 条", len(counters) == 8, str(counters))
        # 26.12.22 起官方不再打 `app/proxyman/inbound: creating stream worker on`。
        check(f"{which} 无 stream worker 行", len(one(lines, "creating stream worker")) == 0, "")
        check(f"{which} socks 的 tcp listen", len(one(lines, f"listening tcp on {s_port}")) == 1, str(listen_tcp))
        check(f"{which} socks 不打 UDP listen",
              len(one(lines, f"listening UDP on {s_port}")) == 0, "")
        check(f"{which} dokodemo 的 udp listen", len(one(lines, f"listening UDP on {du_port}")) == 1, str(listen_udp))
        check(f"{which} ss 的 tcp listen", len(one(lines, f"listening tcp on {su_port}")) == 1, "")
        check(f"{which} ss 的 udp listen", len(one(lines, f"listening UDP on {su_port}")) == 1, "")
        check(f"{which} listen 行共 4 条", len(listen_tcp) + len(listen_udp) == 4,
              str(listen_tcp) + str(listen_udp))
        check(f"{which} core started", len(started) == 1, str(started))
        # 顺序：官方 `core.Start` 先起全部入站 feature（listen 行），最后才打 started。
        listens = [i for i, l in enumerate(lines) if "listening tcp on" in l or "listening UDP on" in l]
        if started and listens:
            check(f"{which} started 在全部 listen 之后", lines.index(started[0]) > max(listens),
                  f"started@{lines.index(started[0])} listens@{listens}")
        # 26.12.22 的 SIGTERM 路径实测不打 `app/log: Logger closing`。
        check(f"{which} 无 Logger closing", len(closing) == 0, str(closing))
        check(f"{which} 不再有 rxray: 自有文案", len(one(lines, "rxray: ")) == 0, str(one(lines, "rxray: ")))
    print(f"RESULT ok={ok} fail={fail}")
    raise SystemExit(1 if fail else 0)


if __name__ == "__main__":
    main()
