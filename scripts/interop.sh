#!/usr/bin/env bash
# End-to-end interop matrix: rxray <-> official Xray (26.11.9).
# Requires: official binaries at $XRAY, configs generated from the same keys.
# Usage: XRAY=/tmp/xray/xray ./scripts/interop.sh
set -euo pipefail
XRAY=${XRAY:-/tmp/xray/xray}
TARGET=${TARGET:-http://127.0.0.1:39181/}
DIR=${DIR:-/tmp/reality}

probe() { curl -sS -x "socks5h://$1" -m 20 -o /dev/null -w "code=%{http_code} size=%{size_download}\n" "$TARGET"; }

"$XRAY" run -c "$DIR/server.json"       >/tmp/interop-goserver.log 2>&1 &
"$XRAY" run -c "$DIR/client.json"       >/tmp/interop-goclient.log 2>&1 &
"$XRAY" run -c "$DIR/go-client-to-rx.json" >/tmp/interop-go2rx.log 2>&1 &
./target/debug/rxray run -c "$DIR/rx-server.json"   >/tmp/interop-rxserver.log 2>&1 &
./target/debug/rxray run -c "$DIR/rx-client2.json"  >/tmp/interop-rxclient.log 2>&1 &
sleep 2

echo "1) rxray client -> official server  : $(probe 24555)"
echo "2) official client -> rxray server  : $(probe 24644)"
echo "3) rxray client -> rxray server     : $(probe 24655)"
echo "4) official vision -> rxray server  : $(probe 24645)"
