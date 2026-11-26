#!/bin/sh
# rxray(trojan 出站 UDP) → 官方 xray trojan 服务端 → 本机 UDP echo(39191)
# 覆盖两种 socks 入站写法：显式 tag / 不给 tag（缺省 tag 也要能 UDP associate）
set -e
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
OFFICIAL=${OFFICIAL:-/home/user/ra-xray/xray}
RXRAY=${RXRAY_BIN:-$ROOT/target/debug/rxray}
D=$(dirname "$0")
python3 "$ROOT/testenv/udp_echo.py" 127.0.0.1 &
ECHO=$!
"$OFFICIAL" run -c "$D/srv.json" > /tmp/trojan_srv.log 2>&1 &
SRV=$!
trap 'kill $SRV $ECHO 2>/dev/null || true' EXIT
sleep 1.2
"$RXRAY" run -c "$D/cli.json" > /tmp/trojan_cli.log 2>&1 &
CLI=$!
sleep 1.2
echo -n "tag=s   : "; python3 "$ROOT/testenv/udp_probe.py" socks 24822 127.0.0.1 39191
kill $CLI 2>/dev/null || true
"$RXRAY" run -c "$D/cli_notag.json" > /tmp/trojan_cli_notag.log 2>&1 &
CLI=$!
sleep 1.2
echo -n "no tag  : "; python3 "$ROOT/testenv/udp_probe.py" socks 24823 127.0.0.1 39191
kill $CLI 2>/dev/null || true
