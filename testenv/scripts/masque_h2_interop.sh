#!/usr/bin/env bash
# 9-6b 互通验收：自研 rxray masque 出站(h2) ↔ 官方 xray masque 入站，UDP echo 往返。
# 依赖：官方二进制 testenv/bin/xray、ra-xray 自签证书、cargo。
set -u
export PATH=/home/user/.cargo/bin:$PATH
SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
TESTENV_DIR=$(cd "$SCRIPT_DIR/.." && pwd)
REPO_ROOT=$(cd "$TESTENV_DIR/.." && pwd)
CERTS=$TESTENV_DIR/certs
cd "$REPO_ROOT"
HOST_IP=$(ip -4 addr | grep -oP 'inet \K\d+(\.\d+){3}' | grep -v '^127\.' | head -1)
echo "[i] echo 绑 0.0.0.0:39399，目标 ${HOST_IP}:39399"
python3 - "$HOST_IP" "$CERTS" <<'PY'
import json,subprocess,os,tempfile,time,socket,threading,sys
ip, certs = sys.argv[1], sys.argv[2]
sock=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
sock.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); sock.bind(('0.0.0.0',39399))
threading.Thread(target=lambda:[sock.sendto(d,a) for d,a in iter(lambda:sock.recvfrom(65535),None)],daemon=True).start()
cfg={"inbounds":[{"listen":"127.0.0.1","port":39400,"protocol":"masque",
 "settings":{"address":["10.0.0.1/24"],"users":[{"email":"u1","pass":"p1"}]},
 "streamSettings":{"network":"masque","security":"tls","tlsSettings":{"alpn":["h2"],
  "certificates":[{"certificateFile":os.path.join(certs, "h3.crt"),"keyFile":os.path.join(certs, "h3.key")}]}}}],
 "outbounds":[{"protocol":"freedom"}]}
d=tempfile.mkdtemp(); p=os.path.join(d,'s.json'); f=open(p,'w'); json.dump(cfg,f); f.close()
proc=subprocess.Popen(['./testenv/bin/xray','run','-c',p],stdout=subprocess.DEVNULL,stderr=subprocess.STDOUT)
time.sleep(2)
env=dict(os.environ,MASQUE_H2_PROBE="127.0.0.1:39400",MASQUE_H2_ECHO=f"{ip}:39399")
r=subprocess.run(['cargo','test','dial_official_masque_h2_and_echo','--','--ignored','--nocapture'],capture_output=True,text=True,env=env,timeout=180)
proc.terminate()
print('\n'.join([l for l in r.stderr.splitlines() if 'echo' in l or 'assigned' in l or 'panicked' in l]))
sys.exit(0 if r.returncode==0 else 1)
PY
