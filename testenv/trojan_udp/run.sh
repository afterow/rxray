#!/sh
# trojan UDP 四方互测：rxray 客户端 ↔ 官方服务端 / rxray 客户端 ↔ rxray 服务端 /
# 官方客户端 ↔ rxray 服务端。目标固定为本机 UDP echo 39191。
set -e
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
OFFICIAL=${OFFICIAL:-/home/user/ra-xray/xray}
RXRAY=${RXRAY_BIN:-$ROOT/target/debug/rxray}
D=$(dirname "$0")
PROBE="python3 $ROOT/testenv/e2e/udp_probe.py socks"

python3 "$ROOT/testenv/e2e/udp_echo.py" 127.0.0.1 39191 & ECHO=$!
python3 "$ROOT/testenv/e2e/udp_echo_delay.py" 127.0.0.1 39193 0.12 & ECHO2=$!
"$OFFICIAL" run -c "$D/srv.json" > /tmp/trojan_srv.log 2>&1 & OS=$!
"$RXRAY" run -c "$D/rx_srv.json" > /tmp/rx_trojan_srv.log 2>&1 & RS=$!
trap 'kill $OS $RS $ECHO $ECHO2 2>/dev/null || true' EXIT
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

# --- 入站 UDP 目标接 routing：block 规则对 trojan UDP 生效（rxray 与官方对齐） ---
"$RXRAY" run -c "$D/rx_srv_routed.json" > /tmp/rx_trojan_srv_routed.log 2>&1 & RS2=$!
"$OFFICIAL" run -c "$D/srv_routed.json" > /tmp/trojan_srv_routed.log 2>&1 & OS2=$!
trap 'kill $OS $RS $OS2 $RS2 $ECHO $ECHO2 2>/dev/null || true' EXIT
sleep 1.4

"$RXRAY" run -c "$D/rx_cli_routed.json" > /tmp/rx_trojan_cli_routed.log 2>&1 & C=$!
sleep 1.2
echo -n "rxray cli -> rxray srv(routing): 39191 "; $PROBE 24826 127.0.0.1 39191
echo -n "rxray cli -> rxray srv(routing): 39193 "; python3 "$ROOT/testenv/e2e/udp_probe.py" socks-block 24826 127.0.0.1 39193
kill $C 2>/dev/null || true

"$OFFICIAL" run -c "$D/off_cli_routed.json" > /tmp/off_trojan_cli_routed.log 2>&1 & C=$!
sleep 1.4
echo -n "官方 cli -> 官方 srv(routing): 39191 "; $PROBE 24827 127.0.0.1 39191
echo -n "官方 cli -> 官方 srv(routing): 39193 "; python3 "$ROOT/testenv/e2e/udp_probe.py" socks-block 24827 127.0.0.1 39193
kill $C 2>/dev/null || true

# --- 入站 UDP 判给 proxy 出站：trojan 服务端 routing 指向 vless 出站，UDP 真转发 ---
"$OFFICIAL" run -c "$D/vl_srv.json" > /tmp/vl_srv.log 2>&1 & OS3=$!
"$RXRAY" run -c "$D/rx_srv_fwd.json" > /tmp/rx_trojan_srv_fwd.log 2>&1 & RS3=$!
trap 'kill $OS $RS $OS2 $RS2 $OS3 $RS3 $ECHO $ECHO2 2>/dev/null || true' EXIT
sleep 1.4

"$RXRAY" run -c "$D/rx_cli_fwd.json" > /tmp/rx_trojan_cli_fwd.log 2>&1 & C=$!
sleep 1.2
echo -n "rxray cli -> rxray srv(fwd→vless): 39191(direct) "; $PROBE 24828 127.0.0.1 39191
echo -n "rxray cli -> rxray srv(fwd→vless): 39193(vless)  "; $PROBE 24828 127.0.0.1 39193
echo -n "rxray srv(fwd→vless) 4-packet burst (per-session async): "; python3 "$ROOT/testenv/e2e/trojan_udp/udp_burst.py" 24828 127.0.0.1 39193 4 400
kill $C 2>/dev/null || true
