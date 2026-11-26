#!/sh
# trojan UDP 四方互测：rxray 客户端 ↔ 官方服务端 / rxray 客户端 ↔ rxray 服务端 /
# 官方客户端 ↔ rxray 服务端。目标固定为本机 UDP echo 39191。
set -e
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
OFFICIAL=${OFFICIAL:-/home/user/ra-xray/xray}
RXRAY=${RXRAY_BIN:-$ROOT/target/debug/rxray}
D=$(dirname "$0")
PROBE="python3 $ROOT/testenv/udp_probe.py socks"

python3 "$ROOT/testenv/udp_echo.py" 127.0.0.1 & ECHO=$!
"$OFFICIAL" run -c "$D/srv.json" > /tmp/trojan_srv.log 2>&1 & OS=$!
"$RXRAY" run -c "$D/rx_srv.json" > /tmp/rx_trojan_srv.log 2>&1 & RS=$!
trap 'kill $OS $RS $ECHO 2>/dev/null || true' EXIT
sleep 1.4

"$RXRAY" run -c "$D/cli.json" > /tmp/trojan_cli.log 2>&1 & C=$!
sleep 1.2; echo -n "rxray cli(tag=s) -> 官方 srv : "; $PROBE 24822 127.0.0.1 39191
kill $C 2>/dev/null || true

"$RXRAY" run -c "$D/cli_notag.json" > /tmp/trojan_cli_notag.log 2>&1 & C=$!
sleep 1.2; echo -n "rxray cli(no tag) -> 官方 srv: "; $PROBE 24823 127.0.0.1 39191
kill $C 2>/dev/null || true

"$RXRAY" run -c "$D/rx_cli.json" > /tmp/rx_trojan_cli.log 2>&1 & C=$!
sleep 1.2; echo -n "rxray cli -> rxray srv     : "; $PROBE 24824 127.0.0.1 39191
kill $C 2>/dev/null || true

"$OFFICIAL" run -c "$D/off_cli.json" > /tmp/off_trojan_cli.log 2>&1 & C=$!
sleep 1.4; echo -n "官方 cli -> rxray srv      : "; $PROBE 24825 127.0.0.1 39191
kill $C 2>/dev/null || true
