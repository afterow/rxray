#!/usr/bin/env python3
"""`dns.script`（Lua）数据面验收：脚本转发到 `xray.dns.Servers` 的对照。

官方（26.11.9）的语义：
- `dns.hosts` 命中优先，未命中且配了 `dns.script` 就**完全**交给脚本，不再走上游
  串行/并行解析（`app/dns/dns.go` 的 `LookupIP`）；
- 脚本必须定义 `HandleDNSQuery(domain, ipv4, ipv6, fake)`，返回 `(ips, ttl, err)`；
- `ips` 只能是 `xray.dns.Servers[i]:Query(...)` 返回的 userdata，手写字符串表会报
  `common/lua: DNS script IPs must be native IP slice userdata`；
- 启动时打 `app/dns: DNS script initialized`；
- 脚本顶层 `require("xray.dns")` / `require("xray.log")` 可用，日志带 `app/dns` 之外
  的来源前缀。

用例做三件事：
  1. 正常脚本：把查询转给内置 UDP DNS（应答 127.0.0.1），socks 连 `script.example`
     能连上本地 echo；两侧日志都有初始化行与脚本自己打的日志；
  2. 脚本返回空列表 → 连接失败，且上游一次都没被问（确认脚本接管了 servers）；
  3. 脚本缺 `HandleDNSQuery` → 两侧都启动失败，错误文本一致。

端口：socks 19811 / 19812，内置 DNS 15391，echo 随机。
"""
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # 仓库根
TESTENV = os.path.join(ROOT, "testenv")
OFFICIAL = os.environ.get("XRAY_OFFICIAL_BIN") or os.path.join(TESTENV, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "target", "debug", "rxray")
DNS_PORT = 15391

ok = 0
fail = 0
hits = []


def check(name, cond, detail=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS {name}")
    else:
        fail += 1
        print(f"  FAIL {name} {detail}")


def question_end(data, off):
    while True:
        n = data[off]
        if n == 0:
            return off + 1
        if n & 0xC0 == 0xC0:
            return off + 2
        off += 1 + n


def serve_dns():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", DNS_PORT))
    while True:
        data, peer = sock.recvfrom(2048)
        end = question_end(data, 12)
        qtype = struct.unpack("!H", data[end:end + 2])[0]
        hits.append(qtype)
        # 应答：只回 A，地址 127.0.0.1，TTL 30。
        q = data[12:end + 4]
        answers = 1 if qtype == 1 else 0
        body = b""
        if answers:
            body = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 30, 4) + bytes([127, 0, 0, 1])
        reply = data[:2] + b"\x81\x80" + struct.pack("!HHHH", 1, answers, 0, 0) + q + body
        sock.sendto(reply, peer)


def echo_server():
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.listen(8)
    s.settimeout(20)

    def loop():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            threading.Thread(target=handle, args=(c,), daemon=True).start()

    def handle(c):
        try:
            data = c.recv(64)
            c.sendall(b"ECHO:" + data)
        except OSError:
            pass
        finally:
            c.close()

    threading.Thread(target=loop, daemon=True).start()
    return port


def socks_connect(port, target, dest_port, timeout=6):
    c = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    c.sendall(b"\x05\x01\x00")
    if c.recv(2) != b"\x05\x00":
        raise RuntimeError("socks greeting failed")
    host = target.encode()
    c.sendall(b"\x05\x01\x00\x03" + bytes([len(host)]) + host + dest_port.to_bytes(2, "big"))
    head = c.recv(4)
    if len(head) < 4 or head[1] != 0:
        raise RuntimeError(f"socks connect failed: {head!r}")
    atyp = head[3]
    if atyp == 1:
        c.recv(4)
    elif atyp == 3:
        c.recv(c.recv(1)[0])
    else:
        c.recv(16)
    c.recv(2)
    return c


def config(socks_port, script, servers=None):
    return {
        "log": {"loglevel": "debug", "access": "none", "error": ""},
        "dns": {
            "servers": servers or [{"address": "127.0.0.1", "port": DNS_PORT}],
            "script": script,
        },
        "inbounds": [
            {
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "settings": {"udp": False},
            }
        ],
        "outbounds": [
            {
                "tag": "direct",
                "protocol": "freedom",
                "streamSettings": {"sockopt": {"domainStrategy": "UseIPv4"}},
            }
        ],
    }


def run(binary, cfg, socks_port, timeout=12):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(cfg, f)
    f.close()
    env = {**os.environ, "XRAY_LOCATION_ASSET": os.path.join(TESTENV, "bin")}
    p = subprocess.Popen(
        [binary, "run", "-c", f.name],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    end = time.time() + timeout
    while time.time() < end:
        if p.poll() is not None:
            break
        try:
            s = socket.create_connection(("127.0.0.1", socks_port), 0.2)
            s.close()
            return p
        except OSError:
            time.sleep(0.1)
    return p


def stop(p):
    p.terminate()
    try:
        out, err = p.communicate(timeout=8)
    except subprocess.TimeoutExpired:
        p.kill()
        out, err = p.communicate()
    return out.decode(errors="replace"), err.decode(errors="replace")


def main():
    threading.Thread(target=serve_dns, daemon=True).start()
    echo = echo_server()
    tmp = tempfile.mkdtemp(prefix="dns_script_")

    fwd = os.path.join(tmp, "forward.lua")
    with open(fwd, "w") as fh:
        fh.write(
            """local dns = require("xray.dns")
local log = require("xray.log")
log.Info("dns script active")
function HandleDNSQuery(domain, ipv4, ipv6, fake)
  local ips, ttl, err = dns.Servers[1]:Query(domain, ipv4, ipv6, fake)
  return ips, ttl, err
end
"""
        )

    # 1) 正常转发：两侧都能连到本地 echo，两侧日志都有初始化行与脚本日志。
    for binary, port, label in [(OFFICIAL, 19811, "官方"), (RXRAY, 19812, "rxray")]:
        hits.clear()
        p = run(binary, config(port, fwd), port)
        try:
            c = socks_connect(port, "script.example", echo)
            c.sendall(b"hi")
            got = c.recv(64)
            c.close()
        except Exception as e:  # noqa: BLE001
            got = b""
            print(f"    {label} connect error: {e}")
        out, err = stop(p)
        text = out + err
        check(f"{label}: socks 连到 echo", got == b"ECHO:hi", f"got={got!r}")
        check(f"{label}: 日志有 DNS script initialized", "DNS script initialized" in text)
        check(f"{label}: 脚本自身日志可见", "dns script active" in text)
        check(f"{label}: 上游收到 A 查询", 1 in hits, f"hits={hits}")

    # 2) 脚本返回空列表：连接失败，上游一次都不该被问。
    empty = os.path.join(tmp, "empty.lua")
    with open(empty, "w") as fh:
        fh.write(
            """function HandleDNSQuery(domain, ipv4, ipv6, fake)
  return nil, 0, nil
end
"""
        )
    for binary, port, label in [(OFFICIAL, 19813, "官方"), (RXRAY, 19814, "rxray")]:
        hits.clear()
        p = run(binary, config(port, empty), port)
        failed = False
        try:
            c = socks_connect(port, "blocked.example", echo, timeout=8)
            c.settimeout(6)
            failed = c.recv(64) == b""
            c.close()
        except Exception:  # noqa: BLE001
            failed = True
        stop(p)
        check(f"{label}: 空应答时连接失败", failed)
        check(f"{label}: 空应答时未问上游", not hits, f"hits={hits}")

    # 3) 缺 HandleDNSQuery：两侧都启动失败，错误文本一致。
    bad = os.path.join(tmp, "bad.lua")
    with open(bad, "w") as fh:
        fh.write("local x = 1\n")
    msgs = {}
    for binary, port, label in [(OFFICIAL, 19815, "官方"), (RXRAY, 19816, "rxray")]:
        p = run(binary, config(port, bad), port, timeout=4)
        out, err = stop(p)
        msgs[label] = out + err
        check(f"{label}: 缺 HandleDNSQuery 启动失败", p.returncode == 255, f"rc={p.returncode}")
        check(
            f"{label}: 错误含 must define HandleDNSQuery",
            "must define HandleDNSQuery" in msgs[label],
            msgs[label].strip().splitlines()[-1:],
        )
    def failed_line(text):
        return next((l for l in text.splitlines() if l.startswith("Failed to start:")), "")

    check(
        "两侧 Failed to start 行相同",
        failed_line(msgs["官方"]) == failed_line(msgs["rxray"]),
        f"\noff={failed_line(msgs['官方'])}\nrx={failed_line(msgs['rxray'])}",
    )

    import shutil

    shutil.rmtree(tmp, ignore_errors=True)
    print(f"RESULT ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())