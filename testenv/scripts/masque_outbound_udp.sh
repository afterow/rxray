#!/usr/bin/env bash
# 9-6b-3 验收：SOCKS5 UDP ASSOCIATE → masque 出站隧道 → 官方 masque 入站 → 宿主 UDP echo。
set -u
export PATH=/home/user/.cargo/bin:$PATH
SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
TESTENV_DIR=$(cd "$SCRIPT_DIR/.." && pwd)
REPO_ROOT=$(cd "$TESTENV_DIR/.." && pwd)
CERTS=$TESTENV_DIR/certs
cd "$REPO_ROOT"
HOST_IP=$(ip -4 addr | grep -oP 'inet \K\d+(\.\d+){3}' | grep -v '^127\.' | head -1)
echo "[i] UDP echo ${HOST_IP}:39399，官方 masque 入站 127.0.0.1:39400，rxray socks 127.0.0.1:39410"
python3 - "$HOST_IP" "$CERTS" <<'PY'
import json, os, socket, struct, subprocess, sys, tempfile, threading, time

ip, certs = sys.argv[1], sys.argv[2]
d = tempfile.mkdtemp()

# 宿主 UDP echo
echo = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
echo.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
echo.bind(("0.0.0.0", 39399))
def serve():
    while True:
        try:
            data, addr = echo.recvfrom(65535)
        except OSError:
            return
        echo.sendto(data, addr)
threading.Thread(target=serve, daemon=True).start()

# 官方 masque 入站
cfg = {"inbounds": [{"listen": "127.0.0.1", "port": 39400, "protocol": "masque",
  "settings": {"address": ["10.0.0.1/24"], "users": [{"email": "u1", "pass": "p1"}]},
  "streamSettings": {"network": "masque", "security": "tls", "tlsSettings": {"alpn": ["h2"],
    "certificates": [{"certificateFile": os.path.join(certs, "h3.crt"),
                      "keyFile": os.path.join(certs, "h3.key")}]}}}],
  "outbounds": [{"protocol": "freedom"}]}
sp = os.path.join(d, "server.json"); json.dump(cfg, open(sp, "w"))
sproc = subprocess.Popen(["./testenv/bin/xray", "run", "-c", sp],
                         stdout=open(os.path.join(d, "server.log"), "w"), stderr=subprocess.STDOUT)

# rxray：socks 入站（开 udp）+ masque 出站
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

ok = False
try:
    # SOCKS5 UDP ASSOCIATE 握手
    t = socket.create_connection(("127.0.0.1", 39410), timeout=10)
    t.sendall(b"\x05\x01\x00")
    assert t.recv(2) == b"\x05\x00", "noauth 握手失败"
    t.sendall(b"\x05\x03\x00\x01" + b"\x00\x00\x00\x00" + struct.pack("!H", 0))
    rep = t.recv(10)
    assert rep[0] == 5 and rep[1] == 0, ("UDP ASSOCIATE 被拒", rep)
    bnd_ip = ".".join(str(b) for b in rep[4:8])
    bnd_port = struct.unpack("!H", rep[8:10])[0]
    print("[i] UDP relay %s:%d" % (bnd_ip, bnd_port))

    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(12)
    payload = b"masque-udp-ok"
    frame = b"\x00\x00\x00\x01" + socket.inet_aton(ip) + struct.pack("!H", 39399) + payload
    u.sendto(frame, (bnd_ip, bnd_port))
    data, _ = u.recvfrom(65535)
    body = data[10:] if data[3] == 1 else data[-len(payload):]
    ok = body == payload
    print("[i] 回包 %r" % body)
finally:
    sproc.terminate(); rproc.terminate()

print("[PASS] 9-6b-3 SOCKS5 UDP 经 masque 出站往返成功" if ok else "[FAIL] 9-6b-3 UDP 未拿到回包")
print("[i] logs:", d)
sys.exit(0 if ok else 1)
PY
