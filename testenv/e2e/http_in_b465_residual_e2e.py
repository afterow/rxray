#!/usr/bin/env python3
"""批次 465：HTTP 入站系三条残留的官方取证对齐断言（动态端口，官方+rxray 同脚本）。

取证来源：artifacts/probe/p465_http_in.py，官方 Xray 26.11.9（go1.27.3）实测，
原始日志 artifacts/logs/b465-oracle-{A-missing-host,B-connect-fail,C-upstream-close}-stdout.log。

残留 1（批次 447）：HTTP/1.1 origin-form 缺 Host 头。
  官方 `http.ReadRequest` **不报错**（Go 允许 origin-form 无 Host）：先打
  `[Info] [<id>] proxy/http: request to Method [GET] Host [] with URL [/x]`，
  再由 handlePlainHTTP 回固定 400 四件套，不拨上游、不写 access。
  与 HTTP/1.0 缺 Host 完全同路径；rxray 批次 447 起已对齐，本脚本补 HTTP/1.1 断言。

残留 2（批次 448）：CONNECT 拨号失败是否补 `failed to read response` Warning。
  官方 handleConnect 先回 `200 Connection established`，再 DispatchLink；
  拨号失败只打出站失败链（`app/proxyman/outbound: failed to process outbound traffic >
  proxy/freedom: failed to open connection … common/retry`），**没有**
  `[Warning] proxy/http: failed to read response from …`（该 Warning 仅在
  handlePlainHTTP 的 responseDone，server.go:282）。CONNECT 到「accept 后立刻断」
  的上游同样静默（隧道 copy 正常 EOF）。rxray 批次 448 起对 `//` 开头的 CONNECT
  跳过 503/Warning，本脚本补「零 Warning」负向断言。

残留 3（批次 448）：forward 上游「连上后立刻断」。
  官方对零字节关闭与只发半截状态行（`HTTP/1.1 200 OK\\r\\n`）都回 503 四件套，
  且恰好一条
  `[Warning] [<id>] proxy/http: failed to read response from <h>:<p> > unexpected EOF`
  （Go http.ReadResponse 把空/半截状态行归为 unexpected EOF）；拨号已成功，
  故无出站失败链、无 `io: read/write on closed pipe`。rxray http_resp_rewrite
  批次 404 起即产 `unexpected EOF`，本脚本补严格单条/无额外链断言。

# E2E_PORTS: 24200-24299（脚本内动态分配，勿用固定端口）
"""
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
OFFICIAL = (os.environ.get("OFFICIAL_BIN")
            or (os.path.join(ROOT, "bin", "xray")
                if os.path.exists(os.path.join(ROOT, "bin", "xray"))
                else "/home/user/rxray/testenv/bin/xray"))
RXRAY = (os.environ.get("RXRAY_BIN")
         or (os.path.join(ROOT, "..", "target", "debug", "rxray")
             if os.path.exists(os.path.join(ROOT, "..", "target", "debug", "rxray"))
             else "/home/user/rxray/target/debug/rxray"))
ASSET = (os.environ.get("XRAY_LOCATION_ASSET")
         or (os.path.dirname(OFFICIAL) if os.path.isdir(os.path.dirname(OFFICIAL))
             else os.path.join(ROOT, "bin")))

BAD400 = (b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n"
          b"Proxy-Connection: close\r\nContent-Length: 0\r\n\r\n")
BAD503 = (b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n"
          b"Proxy-Connection: close\r\nContent-Length: 0\r\n\r\n")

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


def free_port(base):
    for p in range(base, base + 80):
        s = socket.socket()
        try:
            s.bind(("127.0.0.1", p))
            return p
        except OSError:
            continue
        finally:
            s.close()
    raise RuntimeError("no free port from %d" % base)


def closed_port(base):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p if p >= base else free_port(base)


def cfg(inport):
    return {"log": {"loglevel": "debug", "access": "a.log"},
            "inbounds": [{"tag": "http-in", "listen": "127.0.0.1", "port": inport,
                          "protocol": "http", "settings": {}}],
            "outbounds": [{"tag": "f", "protocol": "freedom",
                           "settings": {"finalRules": [{"action": "allow", "network": "tcp",
                                                        "ip": ["127.0.0.0/8"]}]}}]}


def start_xray(which, inport):
    bp = OFFICIAL if which == "official" else RXRAY
    d = tempfile.mkdtemp(prefix="b465-%s-" % which)
    f = os.path.join(d, "c.json")
    with open(f, "w") as fh:
        json.dump(cfg(inport), fh)
    p = subprocess.Popen([bp, "run", "-c", f], stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, text=True,
                         env={**os.environ, "XRAY_LOCATION_ASSET": ASSET}, cwd=d)
    lines = []

    def pump():
        for ln in p.stdout:
            lines.append(ln.rstrip("\n"))

    threading.Thread(target=pump, daemon=True).start()
    time.sleep(1.8)
    return p, lines, d


def stop_xray(p):
    p.terminate()
    try:
        p.wait(timeout=6)
    except subprocess.TimeoutExpired:
        p.kill()
        p.wait(timeout=4)
    time.sleep(0.5)


def send_raw(inport, payload, read_timeout=3.0, max_bytes=600):
    s = socket.create_connection(("127.0.0.1", inport), timeout=5)
    s.settimeout(read_timeout)
    s.sendall(payload if isinstance(payload, bytes) else payload.encode())
    got = b""
    try:
        while len(got) < max_bytes:
            b = s.recv(max_bytes)
            if not b:
                break
            got += b
    except OSError:
        pass
    s.close()
    return got


def upstream_server(port, mode, stop, accepted):
    """mode: reply200 / close_zero / close_partial。"""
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
        accepted["n"] += 1
        c.settimeout(3)
        try:
            buf = b""
            while b"\r\n\r\n" not in buf and len(buf) < 4096:
                chunk = c.recv(4096)
                if not chunk:
                    break
                buf += chunk
            if mode == "reply200":
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
                          b"Connection: close\r\n\r\nok")
            elif mode == "close_partial":
                c.sendall(b"HTTP/1.1 200 OK\r\n")
            # close_zero：不发任何字节直接关
        except OSError:
            pass
        c.close()
    s.close()


ID = re.compile(r"\[(\d+)\]")


def idof(line):
    m = ID.search(line)
    return m.group(1) if m else None


def access_text(d):
    apath = os.path.join(d, "a.log")
    return open(apath).read().strip() if os.path.exists(apath) else ""


def run_r1(which):
    """残留 1：HTTP/1.1 origin-form 缺 Host → 400 + 空 Host 请求行，不拨上游。"""
    up = free_port(24200)
    accepted = {"n": 0}
    stop = threading.Event()
    threading.Thread(target=upstream_server, args=(up, "reply200", stop, accepted),
                     daemon=True).start()
    inport = free_port(24210)
    p, lines, d = start_xray(which, inport)
    r_nohost11 = send_raw(inport, "GET /x HTTP/1.1\r\n\r\n")
    r_host11 = send_raw(inport, f"GET /x HTTP/1.1\r\nHost: 127.0.0.1:{up}\r\n\r\n")
    r_nohost10 = send_raw(inport, "GET /x HTTP/1.0\r\n\r\n")
    time.sleep(1.0)
    stop_xray(p)
    acc = access_text(d)
    req_empty = [l for l in lines if "proxy/http: request to Method [GET] Host [] with URL [/x]" in l]
    req_host = [l for l in lines if f"Host [127.0.0.1:{up}] with URL [/x]" in l]
    check(f"{which} R1 HTTP/1.1 缺 Host 回 400 四件套", r_nohost11 == BAD400, repr(r_nohost11))
    check(f"{which} R1 HTTP/1.1 带 Host 回 400 四件套", r_host11 == BAD400, repr(r_host11))
    check(f"{which} R1 HTTP/1.0 缺 Host 回 400 四件套", r_nohost10 == BAD400, repr(r_nohost10))
    check(f"{which} R1 缺 Host 请求行（HTTP/1.1+1.0 共两条）", len(req_empty) == 2,
          f"{len(req_empty)}: {req_empty}")
    check(f"{which} R1 带 Host 请求行一条", len(req_host) == 1, f"{len(req_host)}")
    check(f"{which} R1 不拨上游（accept=0）", accepted["n"] == 0, f"accepted={accepted['n']}")
    check(f"{which} R1 不写 access", acc == "", repr(acc))
    stop.set()


def run_r2(which):
    """残留 2：CONNECT 拨号失败 / 早断均不补 failed to read response Warning。"""
    dead = closed_port(24220)
    up = free_port(24225)
    accepted = {"n": 0}
    stop = threading.Event()
    threading.Thread(target=upstream_server, args=(up, "close_zero", stop, accepted),
                     daemon=True).start()
    inport = free_port(24230)
    p, lines, d = start_xray(which, inport)
    c_dead = send_raw(inport, f"CONNECT 127.0.0.1:{dead} HTTP/1.1\r\n"
                              f"Host: 127.0.0.1:{dead}\r\n\r\n", read_timeout=3.0)
    c_live = send_raw(inport, f"CONNECT 127.0.0.1:{up} HTTP/1.1\r\n"
                              f"Host: 127.0.0.1:{up}\r\n\r\n", read_timeout=3.0)
    time.sleep(2.5)  # 官方 freedom common/retry 退避约 1s
    stop_xray(p)
    acc = access_text(d)
    req_dead = [l for l in lines if f"request to Method [CONNECT] Host [127.0.0.1:{dead}]" in l]
    ob = [l for l in lines if "failed to process outbound traffic" in l
          and f"tcp:127.0.0.1:{dead}" in l]
    warn_read = [l for l in lines if "failed to read response from" in l]
    check(f"{which} R2 CONNECT 死端口先回 200", c_dead.startswith(b"HTTP/1.1 200 Connection established"),
          repr(c_dead[:60]))
    check(f"{which} R2 CONNECT 死端口无 503", b"503" not in c_dead, repr(c_dead[:80]))
    check(f"{which} R2 CONNECT 早断上游回 200", c_live.startswith(b"HTTP/1.1 200 Connection established"),
          repr(c_live[:60]))
    check(f"{which} R2 CONNECT 死端口请求行一条", len(req_dead) == 1, str(req_dead))
    check(f"{which} R2 CONNECT 死端口出站失败链一条", len(ob) == 1, f"{len(ob)}")
    if req_dead and ob:
        check(f"{which} R2 CONNECT 请求行与出站失败同 id", idof(req_dead[0]) == idof(ob[0]),
              f"{idof(req_dead[0])}/{idof(ob[0])}")
    check(f"{which} R2 CONNECT 全程无 failed to read response Warning", len(warn_read) == 0,
          str(warn_read))
    check(f"{which} R2 CONNECT 早断上游确实被拨到", accepted["n"] == 1, f"accepted={accepted['n']}")
    check(f"{which} R2 access 含两条 CONNECT",
          f"//127.0.0.1:{dead}" in acc and f"//127.0.0.1:{up}" in acc, acc)
    stop.set()


def run_r3(which):
    """残留 3：forward 上游连上后立刻断 → 503 + 恰好一条 unexpected EOF Warning。"""
    zero = free_port(24240)
    partial = free_port(24250)
    acc_z = {"n": 0}
    acc_p = {"n": 0}
    stop = threading.Event()
    threading.Thread(target=upstream_server, args=(zero, "close_zero", stop, acc_z),
                     daemon=True).start()
    threading.Thread(target=upstream_server, args=(partial, "close_partial", stop, acc_p),
                     daemon=True).start()
    inport = free_port(24260)
    p, lines, d = start_xray(which, inport)
    r_zero = send_raw(inport, f"GET http://127.0.0.1:{zero}/x HTTP/1.1\r\n"
                              f"Host: 127.0.0.1:{zero}\r\n\r\n")
    r_partial = send_raw(inport, f"GET http://127.0.0.1:{partial}/x HTTP/1.1\r\n"
                                 f"Host: 127.0.0.1:{partial}\r\n\r\n")
    time.sleep(1.2)
    stop_xray(p)
    acc = access_text(d)
    w_zero = [l for l in lines if f"failed to read response from 127.0.0.1:{zero} > unexpected EOF" in l]
    w_partial = [l for l in lines if f"failed to read response from 127.0.0.1:{partial} > unexpected EOF" in l]
    warn_all = [l for l in lines if "failed to read response from" in l]
    ob = [l for l in lines if "failed to process outbound traffic" in l]
    closed_pipe = [l for l in lines if "io: read/write on closed pipe" in l]
    check(f"{which} R3 零字节关闭回 503 四件套", r_zero == BAD503, repr(r_zero))
    check(f"{which} R3 半截状态行关闭回 503 四件套", r_partial == BAD503, repr(r_partial))
    check(f"{which} R3 零字节关闭 Warning 一条且逐字 unexpected EOF", len(w_zero) == 1, str(w_zero))
    check(f"{which} R3 半截状态行 Warning 一条且逐字 unexpected EOF", len(w_partial) == 1, str(w_partial))
    check(f"{which} R3 总共恰好两条 read-response Warning", len(warn_all) == 2, f"{len(warn_all)}: {warn_all}")
    check(f"{which} R3 拨号成功无出站失败链", len(ob) == 0, str(ob))
    check(f"{which} R3 无 closed pipe 兜底 Warning", len(closed_pipe) == 0, str(closed_pipe))
    check(f"{which} R3 两个上游均被拨到", acc_z["n"] == 1 and acc_p["n"] == 1,
          f"{acc_z['n']}/{acc_p['n']}")
    check(f"{which} R3 access 含两条 GET URL",
          f"http://127.0.0.1:{zero}/x" in acc and f"http://127.0.0.1:{partial}/x" in acc, acc)
    stop.set()


def main():
    print(f"official={OFFICIAL}")
    print(f"rxray={RXRAY}")
    which_list = ["official"]
    if os.path.exists(RXRAY):
        which_list.append("rxray")
    else:
        print("  (rxray 二进制不存在，阶段一仅跑官方取证；阶段二编译后自动加入)")
    for which in which_list:
        print(f"\n########## {which} ##########")
        run_r1(which)
        run_r2(which)
        run_r3(which)
    print(f"\nRESULT ok={ok} fail={fail}")
    raise SystemExit(0 if fail == 0 else 1)


if __name__ == "__main__":
    main()
