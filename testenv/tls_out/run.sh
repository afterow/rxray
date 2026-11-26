#!/usr/bin/env bash
# TLS 出站默认系统根校验的端到端门禁：
# 1) 配 pinnedPeerCertSha256 → 握手通过、HTTP 200
# 2) 只配 serverName（默认系统根） → 自签证书必须被拒（socks 被 reset + 服务端 handshake error）
set -u
cd "$(dirname "$0")"
ROOT=/home/user/rxray
BIN=$ROOT/target/debug/rxray
PY=/usr/bin/python3
LOG=/tmp/tl_out_gate
mkdir -p $LOG

kill_ports() {
  pids=$(ss -lntup 2>/dev/null | grep -E '24671|25460|25461|8089' | grep -o 'pid=[0-9]*' | cut -d= -f2 | sort -u)
  [ -n "$pids" ] && kill -9 $pids 2>/dev/null
  sleep 0.5
}
start_bg() { ( setsid nohup "$@" >>"$LOG/bg.log" 2>&1 </dev/null & ) ; }

: > $LOG/bg.log
kill_ports
start_bg $PY -m http.server 8089 --bind 127.0.0.1
sleep 0.5
start_bg $BIN -c $ROOT/testenv/tls_out/srv.json
sleep 1
start_bg $BIN -c $ROOT/testenv/tls_out/cli_pin.json
start_bg $BIN -c $ROOT/testenv/tls_out/cli_nopin.json
sleep 1

fail=0
if out=$($PY $ROOT/testenv/tls_out/probe.py 25460 127.0.0.1 8089 2>&1); then
  echo "pin(client) -> 127.0.0.1:8089 : $(echo "$out" | head -1) OK"
else
  echo "pin client probe FAILED: $out"; fail=1
fi
if out=$($PY $ROOT/testenv/tls_out/probe.py 25461 127.0.0.1 8089 2>&1); then
  echo "nopin(client) -> 127.0.0.1:8089 : unexpectedly OK"; fail=1
else
  echo "nopin(client) -> 127.0.0.1:8089 : REJECTED OK"
fi
if grep -q "handshake error" $LOG/bg.log; then
  echo "srv log: handshake error from nopin client OK"
else
  echo "srv log missing handshake error"; fail=1
fi

kill_ports
exit $fail
