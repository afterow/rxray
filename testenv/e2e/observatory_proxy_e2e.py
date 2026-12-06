#!/usr/bin/env python3
"""批次 449：observatory 对「非 freedom 出站」也按官方做 HTTP GET 探活。

官方 26.11.9 实测（`app/observatory/observer.go` 走通用出站 handler）：
- 成功：`app/observatory: the outbound <tag> is alive:<float 秒>`；
- 失败：`app/observatory: the outbound <tag> is dead: GET request failed:app/observatory:
  outbound failed to relay connection > Get "<url>": io: read/write on closed pipewith outbound
  handler report underlying connection failed > app/observatory: underlying connection error >
  app/proxyman/outbound: failed to process outbound traffic > proxy/socks: failed to find an
  available destination > common/retry: [...] > common/retry: all retry attempts failed`。
rxray 原来对 socks/http 等出站只做 TCP RTT，不打 alive/dead，且误报 `no outbound matches`。

# E2E_PORTS: 23835-23875
"""
import json
import os
import re
import socket
import subprocess
import tempfile
import threading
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


def free_port(start):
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
    for p in range(start, start + 40):
        s = socket.socket()
        try:
            s.bind(("127.0.0.1", p))
            return p
        except OSError:
            continue
        finally:
            s.close()
    raise RuntimeError("no free port")


def closed_port(start):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p if p >= start else free_port(start)


def web(port, stop):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(8)
    s.settimeout(0.2)
    while not stop.is_set():
        try:
            c, _ = s.accept()
        except (OSError, TimeoutError):
            continue
        try:
            c.recv(400)
            c.sendall(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
        except OSError:
            pass
        c.close()
    s.close()


def run(which, socks_in, socks_addr, probe_url, sid_port_base):
    bp = OFFICIAL if which == "official" else RXRAY
    d = tempfile.mkdtemp()
    cfg = {"log": {"loglevel": "debug"},
           "inbounds": [{"tag": "in", "protocol": "socks", "listen": "127.0.0.1",
                         "port": socks_in, "settings": {}}],
           "outbounds": [{"tag": "s", "protocol": "socks",
                          "settings": {"servers": [{"address": "127.0.0.1", "port": socks_addr}]}}],
           "observatory": {"subjectSelector": ["s"], "probeURL": probe_url, "probeInterval": "2s"}}
    f = os.path.join(d, "c.json")
    json.dump(cfg, open(f, "w"))
    p = subprocess.Popen([bp, "run", "-c", f], stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, text=True,
                         env={**os.environ, "XRAY_LOCATION_ASSET": ASSET}, cwd=d)
    lines = []

    def pump():
        for ln in p.stdout:
            lines.append(ln.rstrip("\n"))
    threading.Thread(target=pump, daemon=True).start()
    time.sleep(3.4)
    p.terminate()
    try:
        p.wait(timeout=5)
    except subprocess.TimeoutExpired:
        p.kill()
    return lines


TS = re.compile(r"^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}\.\d+ ")
SID = re.compile(r"\[[0-9]+\] ")


def norm(line):
    line = TS.sub("", line)
    line = SID.sub("[sid] ", line)
    line = re.sub(r":\d+\.[0-9]+$", ":<secs>", line)
    # Go `net/http` 在「请求写没写出去」上有竞态：写失败报裸 `io: read/write on closed pipe`，
    # 写出去之后才断则多一层 `net/http: HTTP/1.x transport connection broken: `。
    # 官方自己两种都出现过（本地裸、CI 的 masque 带前缀），比对时抹掉这层。
    line = line.replace("net/http: HTTP/1.x transport connection broken: ", "")
    return line


def main():
    socks_port = free_port(23835)
    d = tempfile.mkdtemp()
    srv = {"log": {"access": "none"},
           "inbounds": [{"tag": "sin", "protocol": "socks", "listen": "127.0.0.1",
                         "port": socks_port, "settings": {}}],
           "outbounds": [{"tag": "d", "protocol": "freedom"}]}
    sf = os.path.join(d, "s.json")
    json.dump(srv, open(sf, "w"))
    sp = subprocess.Popen([OFFICIAL, "run", "-c", sf], stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL, env={**os.environ, "XRAY_LOCATION_ASSET": ASSET})
    time.sleep(1.2)
    try:
        dead_up = closed_port(23845)
        web_port = free_port(23850)
        stop = threading.Event()
        threading.Thread(target=web, args=(web_port, stop), daemon=True).start()
        dead_url = f"http://127.0.0.1:{dead_up}/gen"
        live_url = f"http://127.0.0.1:{web_port}/generate_204"
        ref_dead = None
        for which, name in (("rxray", "rxray"), ("official", "official")):
            lines = run(which, free_port(23855), socks_port, dead_url, 23860)
            dead = [l for l in lines if " is dead: " in l]
            for l in dead[:1]:
                print("   ", l[:240])
            check(f"{name} dead 行一条", len(dead) >= 1, str(len(dead)))
            if dead:
                prefix = norm(dead[0]).split("proxy/socks: ")[0] + "proxy/socks: "
                if ref_dead is None:
                    ref_dead = prefix
                    check(f"{name} dead 无 no-match Warning",
                          not any("no outbound matches" in l for l in lines), "")
                else:
                    # 官方 socks 出站的内层错误在 `connection ends > read … reset by peer` 与
                    # `failed to find an available destination > common/retry …` 之间抖动，
                    # 只比较到 `proxy/socks: ` 之前的稳定前缀。
                    check(f"{name} dead 前缀与 rxray 一致", prefix == ref_dead,
                          f"\n{prefix}\n{ref_dead}")
        for which, name in (("rxray", "rxray"), ("official", "official")):
            lines = run(which, free_port(23865), socks_port, live_url, 23870)
            alive = [l for l in lines if " is alive:" in l]
            for l in alive[:1]:
                print("   ", l[:160])
            check(f"{name} alive 行", len(alive) >= 1, str(len(alive)))
            check(f"{name} alive 格式", bool(alive) and re.search(r"the outbound s is alive:\d+\.\d+$", alive[0]) is not None,
                  str(alive[:1]))
            check(f"{name} alive 无 no-match Warning",
                  not any("no outbound matches" in l for l in lines), "")
        stop.set()
        json.dump({"status": "ok"}, open(os.path.join(d, "done.json"), "w"))
    finally:
        sp.terminate()
        try:
            sp.wait(timeout=5)
        except subprocess.TimeoutExpired:
            sp.kill()

    print(f"RESULT ok={ok} fail={fail}")
    raise SystemExit(0 if fail == 0 else 1)


if __name__ == "__main__":
    main()
