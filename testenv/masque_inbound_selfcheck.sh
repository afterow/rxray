#!/usr/bin/env bash
# 9-6c 入站自测：rxray masque 入站（TLS h2 + CONNECT-IP）↔ rxray 自家 masque 出站。
# 只验「监听 + TLS(ALPN h2) + Basic 认证 + ADDRESS_ASSIGN + ROUTE_ADVERTISEMENT」。
# 数据面（DATAGRAM 转发）属 9-6c-2，本脚本不涉及。
set -u
cd "$(dirname "$0")/.."
BIN=./target/debug/rxray
CFG_DIR=$(mktemp -d)
cat > "$CFG_DIR/masque_in.json" <<JSON
{
  "inbounds": [{
    "listen": "127.0.0.1",
    "port": 39400,
    "protocol": "masque",
    "settings": { "address": ["10.0.0.1/24"], "users": [{"email": "u1", "pass": "p1"}], "mtu": 1280 },
    "streamSettings": {
      "network": "masque",
      "security": "tls",
      "tlsSettings": {
        "alpn": ["h2"],
        "certificates": [{
          "certificateFile": "/home/user/ra-xray/cfg/cert.pem",
          "keyFile": "/home/user/ra-xray/cfg/key.pem"
        }]
      }
    }
  }],
  "outbounds": [{ "protocol": "freedom" }]
}
JSON
$BIN run -c "$CFG_DIR/masque_in.json" > "$CFG_DIR/run.log" 2>&1 &
PID=$!
sleep 1.5
if ! grep -q "masque inbound listening" "$CFG_DIR/run.log"; then
  echo "[FAIL] 入站未监听"; cat "$CFG_DIR/run.log"; kill $PID 2>/dev/null; exit 1
fi
echo "[i] 入站已监听 39400，开始拨号"
MASQUE_H2_PROBE=127.0.0.1:39400 cargo test dial_self_inbound -- --ignored --nocapture 2>&1 | tee "$CFG_DIR/dial.log" | grep -E "assigned|routes|panicked|test result"
RC=${PIPESTATUS[0]}
kill $PID 2>/dev/null
if [ "$RC" -eq 0 ]; then echo "[PASS] 9-6c-1 入站分配验收通过"; else echo "[FAIL] 见 $CFG_DIR/dial.log"; fi
exit $RC
