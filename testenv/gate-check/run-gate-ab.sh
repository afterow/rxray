#!/usr/bin/env bash
# A/B 对照：验证 finalrule::server_gate 会拦下私网 / 保留地址目标，
# 覆盖 VMess mux 通道内与 shadowsocks 入站两条路径。
#
# 设计说明
#  * 目标不能用 127.0.0.1：客户端对回环目标短路，
#    根本不经过代理就直接应答（假的 200）。
#    改用本机链路本地 169.254.x 地址，对门禁来说属于「私网 / 保留」，
#    但本机仍可路由。
#  * 每个用例自建一对服务端 / 客户端，日志才不会互相干扰。
set -u
cd "$(dirname "$0")/.." || exit 1
RX=../target/debug/rxray
OUT=/tmp/gate-ab
mkdir -p "$OUT"
PORT_HTTP=39183

PRIV_IP=$(ip -4 addr show 2>/dev/null | awk '/inet 169\.254\./{print $2}' | head -1 | cut -d/ -f1)
if [ -z "$PRIV_IP" ]; then
  PRIV_IP=$(ip -4 addr show 2>/dev/null | awk '/inet (10\.|172\.1[6-9]\.|172\.2[0-9]\.|192\.168\.)/{print $2}' | head -1 | cut -d/ -f1)
fi
if [ -z "$PRIV_IP" ]; then
  echo "SKIP gate-ab: no private/link-local interface address found (loopback targets cannot be used, see PLAN 7-g-1)"
  exit 0
fi
URL="http://$PRIV_IP:$PORT_HTTP/"
CURL="env -u http_proxy -u https_proxy -u all_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY curl -s --max-time 12"

cleanup() {
  fuser -k 24796/tcp 24797/tcp 24798/tcp 24799/tcp 25499/tcp 25500/tcp 25501/tcp 25502/tcp "$PORT_HTTP"/tcp 2>/dev/null
}
cleanup; sleep 1

nohup python3 -m http.server "$PORT_HTTP" --bind "$PRIV_IP" > "$OUT/http.log" 2>&1 &
sleep 1

start() { # name config
  nohup "$RX" run -c "gate-check/$2" > "$OUT/$1.log" 2>&1 &
  sleep 1
}

run_case() { # label cli_port srv_log code_expected marker
  local label=$1 port=$2 slog=$3 want=$4 marker=$5 code
  code=$($CURL -x "socks5h://127.0.0.1:$port" -o /tmp/gate-ab-body -w '%{http_code}' "$URL")
  local delta=0
  if [ "$marker" != "-" ] && [ -f "$OUT/$slog" ]; then
    delta=$(grep -c "$marker" "$OUT/$slog" 2>/dev/null || true)
  fi
  echo "$label target=$PRIV_IP code=$code marker[$marker]=${delta:-0} want=$want"
  if [ "$code" = "$want" ] && { [ "$marker" = "-" ] || [ "${delta:-0}" -ge 1 ]; }; then
    echo "$label PASS"
    return 0
  fi
  echo "$label FAIL"
  return 1
}

fails=0

# A：VMess mux，allow -> 放行穿透；空 -> 在 mux 内被拦
start vmess-allow  srv-vmess-allow.json
start vmess-empty  srv-vmess-empty.json
start cli-vmess-allow  cli-vmess-allow.json
start cli-vmess-empty  cli-vmess-empty.json
run_case "mux/allow" 25499 vmess-allow.log 200 "mux transport accepted" || fails=$((fails+1))
run_case "mux/empty" 25500 vmess-empty.log 000 "finalRules block" || fails=$((fails+1))

# B：shadowsocks 入站，allow -> 放行；空 -> 被拦
start ss-allow  srv-ss-allow.json
start ss-empty  srv-ss-empty.json
start cli-ss-allow  cli-ss-allow.json
start cli-ss-empty  cli-ss-empty.json
run_case "ss/allow" 25501 ss-allow.log 200 "-" || fails=$((fails+1))
run_case "ss/empty" 25502 ss-empty.log 000 "finalRules block" || fails=$((fails+1))

cleanup
echo "gate-ab done fails=$fails"
exit $((fails > 0 ? 1 : 0))
