#!/usr/bin/env bash
# 9-6b-2 验收：SOCKS5 入站 → masque 出站 → 官方 xray masque 入站 → 真实目标。
# 目标用宿主 IP 上的 HTTP 服务，链路全走 CONNECT-IP 隧道。
set -u
export PATH=/home/user/.cargo/bin:$PATH
SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
TESTENV_DIR=$(cd "$SCRIPT_DIR/.." && pwd)
REPO_ROOT=$(cd "$TESTENV_DIR/.." && pwd)
CERTS=$TESTENV_DIR/certs
cd "$REPO_ROOT"
HOST_IP=$(ip -4 addr | grep -oP 'inet \K\d+(\.\d+){3}' | grep -v '^127\.' | head -1)
echo "[i] 目标 http 服务 ${HOST_IP}:39397，官方 masque 入站 127.0.0.1:39400，rxray socks 127.0.0.1:39410"
python3 - "$HOST_IP" "$CERTS" <<'PY'
import json, os, subprocess, sys, tempfile, time, http.server, threading, socket

ip, certs = sys.argv[1], sys.argv[2]
d = tempfile.mkdtemp()

# 目标：一个只回 body 的 HTTP 服务
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"masque-out-ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        pass
srv = http.server.ThreadingHTTPServer(("0.0.0.0", 39397), H)
threading.Thread(target=srv.serve_forever, daemon=True).start()

# 官方 masque 入站（服务端角色）
cfg = {"inbounds": [{"listen": "127.0.0.1", "port": 39400, "protocol": "masque",
  "settings": {"address": ["10.0.0.1/24"], "users": [{"email": "u1", "pass": "p1"}]},
  "streamSettings": {"network": "masque", "security": "tls", "tlsSettings": {"alpn": ["h2"],
    "certificates": [{"certificateFile": os.path.join(certs, "h3.crt"),
                      "keyFile": os.path.join(certs, "h3.key")}]}}}],
  "outbounds": [{"protocol": "freedom"}]}
sp = os.path.join(d, "server.json")
json.dump(cfg, open(sp, "w"))
sproc = subprocess.Popen(["./testenv/bin/xray", "run", "-c", sp],
                         stdout=open(os.path.join(d, "server.log"), "w"), stderr=subprocess.STDOUT)

# rxray：socks 入站 + masque 出站
cfg2 = {"inbounds": [{"listen": "127.0.0.1", "port": 39410, "protocol": "socks",
                      "settings": {"auth": "noauth", "udp": False}}],
        "outbounds": [{"tag": "m", "protocol": "masque",
                       "settings": {"address": "127.0.0.1", "port": 39400,
                                    "host": "localhost", "path": "/.well-known/masque/ip/*/*/"},
                       "streamSettings": {"network": "masque", "security": "tls",
                         "tlsSettings": {"alpn": ["h2"]},
                         "masqueSettings": {"allowSelfSigned": True, "user": "u1", "pass": "p1"}}}]}
rp = os.path.join(d, "rxray.json")
json.dump(cfg2, open(rp, "w"))
rproc = subprocess.Popen(["./target/debug/rxray", "run", "-c", rp],
                         stdout=open(os.path.join(d, "rxray.log"), "w"), stderr=subprocess.STDOUT)
time.sleep(2)

ok = False
try:
    ok = True
    for i in range(2):
        s = subprocess.run(["curl", "-s", "--noproxy", "", "--max-time", "15", "--socks5-hostname",
                            "127.0.0.1:39410", f"http://{ip}:39397/"],
                           capture_output=True, text=True)
        ok = ok and "masque-out-ok" in s.stdout
        print("[i] 第 %d 次 curl rc=%s out=%r" % (i + 1, s.returncode, s.stdout[:120]))
    print("[i] logs:", d)
finally:
    sproc.terminate(); rproc.terminate(); srv.shutdown()

print("[PASS] 9-6b-2 SOCKS5 经 masque 出站访问真实目标" if ok else "[FAIL] 9-6b-2 未拿到目标响应")
sys.exit(0 if ok else 1)
PY
