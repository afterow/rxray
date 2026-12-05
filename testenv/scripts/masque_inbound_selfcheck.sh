#!/usr/bin/env bash
# 9-6c 入站自测：rxray masque 入站（TLS h2 + CONNECT-IP）↔ rxray 自家 masque 出站。
# 覆盖：监听 + TLS(ALPN h2) + Basic 认证 + ADDRESS_ASSIGN + ROUTE_ADVERTISEMENT + IPv4/UDP 数据面。
set -u
SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
TESTENV_DIR=$(cd "$SCRIPT_DIR/.." && pwd)
REPO_ROOT=$(cd "$TESTENV_DIR/.." && pwd)
CERTS=$TESTENV_DIR/certs
cd "$TESTENV_DIR"
BIN=${RX_BIN:-$REPO_ROOT/target/debug/rxray}
export PATH=/home/user/.cargo/bin:$PATH
CFG_DIR=$(mktemp -d)
HOST_IP=$(ip -4 addr | grep -oP 'inet \K\d+(\.\d+){3}' | grep -v '^127\.' | head -1)

cat > "$CFG_DIR/masque_in.json" <<JSON
{
  "inbounds": [{
    "listen": "127.0.0.1",
    "port": 39400,
    "protocol": "masque",
    "settings": { "address": ["10.0.0.1/24", "fd00::1/64"], "users": [{"email": "u1", "pass": "p1"}], "mtu": 1280 },
    "streamSettings": {
      "network": "masque",
      "security": "tls",
      "tlsSettings": {
        "alpn": ["h2"],
        "certificates": [{
          "certificateFile": "$CERTS/h3.crt",
          "keyFile": "$CERTS/h3.key"
        }]
      }
    }
  }],
  "outbounds": [{ "protocol": "freedom" }]
}
JSON

$BIN run -c "$CFG_DIR/masque_in.json" > "$CFG_DIR/run.log" 2>&1 < /dev/null &
SERVER_PID=$!
# 端口探测代替日志匹配：默认 loglevel 是 warning，listening 是 Info 级不会打印
READY=0
for _ in $(seq 1 50); do
  if (exec 3<>/dev/tcp/127.0.0.1/39400) 2>/dev/null; then READY=1; exec 3>&- 2>/dev/null; break; fi
  sleep 0.1
done
if [ "$READY" -ne 1 ]; then
  echo "[FAIL] 入站未监听 39400"; cat "$CFG_DIR/run.log"; kill $SERVER_PID 2>/dev/null; exit 1
fi
echo "[i] 入站已监听 39400（echo 目标 $HOST_IP:39399），开始拨号"

python3 -c "
import socket
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
s.bind(('0.0.0.0',39399))
while True:
    d,a=s.recvfrom(65535); s.sendto(d,a)
" > /dev/null 2>&1 < /dev/null &
ECHO_PID=$!
python3 -c "
import socket,threading
srv=socket.socket();srv.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);srv.bind(('0.0.0.0',39398));srv.listen(8)
def h(c):
    while True:
        d=c.recv(65535)
        if not d: break
        c.sendall(d)
    c.close()
while True:
    c,_=srv.accept();threading.Thread(target=h,args=(c,),daemon=True).start()
" > /dev/null 2>&1 < /dev/null &
TCP_ECHO_PID=$!
python3 -c "
import socket
s=socket.socket(socket.AF_INET6,socket.SOCK_DGRAM);s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(('::1',39397))
while True:
    d,a=s.recvfrom(65535); s.sendto(d,a)
" > /dev/null 2>&1 < /dev/null &
V6_ECHO_PID=$!
sleep 0.4

MASQUE_H2_PROBE=127.0.0.1:39400 MASQUE_H2_ECHO="$HOST_IP:39399" MASQUE_H2_TCP_ECHO="$HOST_IP:39398" \
  timeout 90 cargo test dial_self_inbound -- --ignored --nocapture > "$CFG_DIR/dial.log" 2>&1
RC=$?
grep -E "assigned:|routes:|echo ok|fragmented udp echo ok|packet-too-big ok|ttl=1 rejected|icmp4 echo ok|icmp6 echo ok|unreachable ok|syn-ack|panicked|test result" "$CFG_DIR/dial.log" | sed 's/^/  /'

kill $SERVER_PID $ECHO_PID $TCP_ECHO_PID $V6_ECHO_PID 2>/dev/null
wait 2>/dev/null
if [ "$RC" -eq 0 ]; then
  echo "[PASS] 9-6c 入站验收通过（分配 + 路由 + UDP/v6 回显 + 分片重组 + PTB + TCP 回显 + ICMP 不可达 + ICMP echo 透传 v4/v6）"
else
  echo "[FAIL] 见 $CFG_DIR/dial.log"; grep -a "datagram" "$CFG_DIR/run.log" | tail -3
fi
exit $RC
