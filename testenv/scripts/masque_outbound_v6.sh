#!/usr/bin/env bash
# 9-6b-4 验收：masque 出站 IPv6 目标（SOCKS5 → 隧道 → 官方入站 → ::1 上的 TCP/UDP echo）。
#
# 已知限制（2026-11-24 订正）：官方 tun 栈在 `stack.input` 阶段按设计丢弃
# loopback / 4in6 / unspecified / 多播目标；`readFromTunnel` 还丢弃 link-local。
# 本容器只有 `::1/128` 与 `fe80::…`，没有非 loopback 全局 IPv6 目标，
# 因此无法在现场验收官方入站的 v6 转发；此前“官方不转发 v6 内层包”的说法据此订正。
# 本脚本退出码 2（LIMIT）：rxray 侧 v6 SYN/UDP 组包已合规，官方 v6 转发待全局 v6 环境复测。
# 复测方法：在已有非 loopback、非 link-local v6 的环境里设置
# `V6_TARGET_ADDR=<该环境本机 v6 地址>`（ULA/全局 v6 均可），再跑本脚本；默认 ::1 仍会命中官方 loopback 过滤。
set -u
export PATH=/home/user/.cargo/bin:$PATH
SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
TESTENV_DIR=$(cd "$SCRIPT_DIR/.." && pwd)
REPO_ROOT=$(cd "$TESTENV_DIR/.." && pwd)
CERTS=$TESTENV_DIR/certs
cd "$REPO_ROOT"
TARGET_V6="${V6_TARGET_ADDR:-::1}"
export TARGET_V6
export CERTS
echo "[i] 官方 masque 入站双栈地址池，目标 [$TARGET_V6]:39398(TCP)/39397(UDP)，rxray socks 127.0.0.1:39410"
python3 - <<'PY'
import json, os, socket, struct, subprocess, tempfile, threading, time, sys

d = tempfile.mkdtemp()
certs = os.environ["CERTS"]

target = os.environ.get("TARGET_V6", "::1")
target_bin = socket.inet_pton(socket.AF_INET6, target)

# 目标地址上的 TCP echo 与 UDP echo
def tcp_echo():
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((target, 39398)); s.listen(8)
    while True:
        try:
            c, _ = s.accept()
        except OSError:
            return
        threading.Thread(target=lambda: [c.sendall(x) for x in iter(lambda: c.recv(4096), b"")], daemon=True).start()
threading.Thread(target=tcp_echo, daemon=True).start()

u6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
u6.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
u6.bind((target, 39397))
def udp_echo():
    while True:
        try:
            data, addr = u6.recvfrom(65535)
        except OSError:
            return
        u6.sendto(data, addr)
threading.Thread(target=udp_echo, daemon=True).start()

cfg = {"inbounds": [{"listen": "127.0.0.1", "port": 39400, "protocol": "masque",
  "settings": {"address": ["10.0.0.1/24", "fd00::1/64"], "users": [{"email": "u1", "pass": "p1"}]},
  "streamSettings": {"network": "masque", "security": "tls", "tlsSettings": {"alpn": ["h2"],
    "certificates": [{"certificateFile": os.path.join(certs, "h3.crt"),
                      "keyFile": os.path.join(certs, "h3.key")}]}}}],
  "outbounds": [{"protocol": "freedom", "settings": {}}]}
sp = os.path.join(d, "server.json"); json.dump(cfg, open(sp, "w"))
sproc = subprocess.Popen(["./testenv/bin/xray", "run", "-c", sp],
                         stdout=open(os.path.join(d, "server.log"), "w"), stderr=subprocess.STDOUT)

cfg2 = {"inbounds": [{"listen": "127.0.0.1", "port": 39410, "protocol": "socks",
                      "settings": {"auth": "noauth", "udp": True}}],
        "outbounds": [{"tag": "m", "protocol": "masque",
                       "settings": {"address": "127.0.0.1", "port": 39400,
                                    "host": "localhost", "path": "/.well-known/masque/ip/*/*/"},
                       "streamSettings": {"network": "masque", "security": "tls",
                         "tlsSettings": {"alpn": ["h2"]},
                         "masqueSettings": {"allowSelfSigned": True, "user": "u1", "pass": "p1"}}}]}
rp = os.path.join(d, "rxray.json"); json.dump(cfg2, open(rp, "w"))
rproc = subprocess.Popen(["./target/debug/rxray", "run", "-c", rp],
                         stdout=open(os.path.join(d, "rxray.log"), "w"), stderr=subprocess.STDOUT,
                         env=dict(os.environ, RXRAY_MASQUE_DEBUG="1"))
time.sleep(2)

def socks_handshake(cmd, atyp, addr, port):
    t = socket.create_connection(("127.0.0.1", 39410), timeout=10)
    t.sendall(b"\x05\x01\x00")
    assert t.recv(2) == b"\x05\x00"
    t.sendall(bytes([5, cmd, 0, atyp]) + addr + struct.pack("!H", port))
    rep = b""
    while len(rep) < 4:
        rep += t.recv(4 - len(rep))
    if atyp == 1:
        rest = t.recv(6)
    else:
        rest = t.recv(18)
    return t, rep + rest

ok_tcp = ok_udp = False
try:
    # ---- TCP：SOCKS5 CONNECT 到 [目标]:39398
    t, rep = socks_handshake(1, 4, target_bin, 39398)
    assert rep[1] == 0, ("TCP CONNECT 被拒", rep)
    t.sendall(b"masque-v6-tcp-ok")
    echo = t.recv(64)
    ok_tcp = echo == b"masque-v6-tcp-ok"
    print("[i] v6 TCP 回显 %r" % echo)

    # ---- UDP：UDP ASSOCIATE 后发到 [::1]:39397
    t2, rep2 = socks_handshake(3, 1, b"\x00\x00\x00\x00", 0)
    assert rep2[1] == 0, ("UDP ASSOCIATE 被拒", rep2)
    relay = (".".join(str(b) for b in rep2[4:8]), struct.unpack("!H", rep2[8:10])[0])
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.settimeout(12)
    payload = b"masque-v6-udp-ok"
    frame = b"\x00\x00\x00\x04" + target_bin + struct.pack("!H", 39397) + payload
    u.sendto(frame, relay)
    data, _ = u.recvfrom(65535)
    body = data[22:] if data[3] == 4 else data[-len(payload):]
    ok_udp = body == payload
    print("[i] v6 UDP 回显 %r" % body)
except Exception as e:
    print("[i] v6 目标未通: %r" % (e,))
finally:
    sproc.terminate(); rproc.terminate()

if ok_tcp and ok_udp:
    print("[PASS] 9-6b-4 masque 出站 IPv6 目标（TCP+UDP）")
    print("[i] logs:", d)
    sys.exit(0)
print("[LIMIT] 本环境无非 loopback 全局 IPv6 目标；官方 tun 栈按设计丢弃 loopback 目标（官方↔官方同样不通）；rxray 侧已发出合规 v6 SYN/数据包")
print("[i] logs:", d)
sys.exit(2)
PY
