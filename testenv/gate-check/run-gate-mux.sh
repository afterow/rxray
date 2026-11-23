#!/bin/bash
set -u
cd "$(dirname "$0")/.."
RX=../target/debug/rxray
python3 -m http.server 39999 --bind 0.0.0.0 >/tmp/gate-http.log 2>&1 & HP=$!
$RX run -c gate-check/server-vmess.json > gate-check/server.log 2>&1 & SP=$!
$RX run -c gate-check/client-mux.json > gate-check/client.log 2>&1 & CP=$!
sleep 2
code=$(curl -s --max-time 8 -x socks5h://127.0.0.1:25499 -o /dev/null -w '%{http_code}' http://127.0.0.1:39999/)
echo "GATE_CASE mux->private(127.0.0.1:39999) code=$code"
sleep 1
grep -c "finalRules block" gate-check/server.log | sed 's/^/server_block_log_lines=/'
grep "finalRules block" gate-check/server.log | head -2
kill $CP $SP $HP 2>/dev/null
wait 2>/dev/null
