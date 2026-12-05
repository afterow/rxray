#!/usr/bin/env bash
# rxray <-> official Xray interop rig. All probes MUST use --noproxy '*'
set -u
cd "$(dirname "$0")"
unset http_proxy https_proxy all_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY no_proxy NO_PROXY
IP=$(cat ip.txt); TIP=$(cat vpcip.txt 2>/dev/null || echo "$IP")
BIN=./bin/xray
RX=../target/debug/rxray
PX="env -u http_proxy -u https_proxy -u all_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u no_proxy -u NO_PROXY"
launch() { local name=$1; shift; nohup "$@" >"logs/$name.log" 2>&1 & }
stopall() {
  fuser -k 24443/tcp 24449/tcp 24444/tcp 24549/tcp 24643/tcp 24644/tcp 24555/tcp 24655/tcp 24560/tcp 24561/tcp 24445/tcp 24446/tcp 24645/tcp 24563/tcp 24564/tcp 24447/tcp 24448/tcp 24647/tcp 24565/tcp 24566/tcp 24453/tcp 24653/tcp 24573/tcp 24574/tcp 24579/tcp 24454/tcp 24654/tcp 24580/tcp 24581/tcp 24582/tcp 24583/tcp 24584/tcp 24585/tcp 24586/tcp 24587/tcp 24588/tcp 24589/tcp 24590/tcp 24591/tcp 24457/tcp 24657/tcp 24458/tcp 24658/tcp 24459/tcp 24659/tcp 24592/tcp 24593/tcp 24594/tcp 24460/tcp 24660/tcp 24595/tcp 24596/tcp 24597/tcp 24464/tcp 24609/tcp 25405/tcp 25406/tcp 24465/tcp 24611/tcp 25407/tcp 25408/tcp 25413/tcp 24612/tcp 25414/tcp 24613/tcp 25420/udp 25421/udp 24620/tcp 24621/tcp 25430/tcp 25431/tcp 24630/tcp 24631/tcp 25432/tcp 25433/tcp 24633/tcp 24632/udp 25434/tcp 25435/tcp 24636/tcp 24635/tcp 25436/tcp 25437/tcp 24638/tcp 24637/tcp 25440/tcp 25441/tcp 25442/tcp 25443/tcp 25444/tcp 25445/tcp 25446/udp 25447/tcp 25448/tcp 25449/tcp 24660/tcp 24661/tcp 24680/tcp 24722/tcp 24721/tcp 25545/tcp 25450/tcp 25451/tcp 24662/tcp 25452/tcp 25453/tcp 24663/tcp 24664/tcp 24665/tcp 24666/tcp 25454/tcp 25455/tcp 25456/tcp 25457/tcp 25458/tcp 24667/tcp 24700/tcp 24701/tcp 24702/tcp 24703/tcp 24704/tcp 24705/tcp 25510/tcp 25511/tcp 25512/tcp 25513/tcp 25514/tcp 25515/tcp 24710/tcp 24711/tcp 24713/tcp 24714/tcp 24715/tcp 24716/tcp 25520/tcp 25521/tcp 25522/tcp 25523/tcp 25524/tcp 25525/tcp 25459/tcp 24677/tcp 24678/tcp 25530/tcp 25531/tcp 25532/tcp 25533/tcp 25534/tcp 25536/tcp 25540/tcp 25541/tcp 25542/tcp 24740/tcp 24741/tcp 25570/tcp 25571/tcp 25572/tcp 25573/tcp 25574/tcp 24740/udp 24741/udp 24730/tcp 24731/tcp 24732/tcp 24733/tcp 24734/tcp 24735/tcp 25560/tcp 25561/tcp 25562/tcp 25563/tcp 25564/tcp 25565/tcp 25566/tcp 25567/tcp 24730/tcp 24731/tcp 24732/tcp 24733/tcp 24734/tcp 24735/tcp 25560/tcp 25561/tcp 25562/tcp 25563/tcp 25564/tcp 25565/tcp 25566/tcp 25567/tcp 24750/tcp 24751/tcp 24752/tcp 24753/tcp 24754/tcp 24755/tcp 25580/tcp 25581/tcp 25590/tcp 25591/tcp 25595/tcp 24760/tcp 25596/tcp 25597/tcp 25598/tcp 24780/tcp 24781/tcp 25610/tcp 25611/tcp 25612/tcp 25613/tcp 39183/tcp 39184/tcp 39185/tcp 39186/tcp 39187/tcp 39188/tcp 24670/tcp 24671/tcp 24672/tcp 24673/tcp 24674/tcp 25470/tcp 25471/tcp 25472/tcp 25473/tcp 25474/tcp 25475/tcp 25476/tcp 10089/tcp 10086/tcp 10087/tcp 10088/tcp 39191/udp 24461/tcp 25301/tcp 24601/tcp 24603/tcp 25303/tcp 25304/tcp 24462/udp 24463/udp 25401/udp 25402/udp 24605/tcp 24607/tcp 25403/tcp 25404/tcp 2>/dev/null
  fuser -k 39189/tcp 25620/tcp 2>/dev/null
  fuser -k 24455/udp 24456/udp 2>/dev/null
  fuser -k 24710/udp 24711/udp 24713/udp 24714/udp 24715/udp 24716/udp 15353/udp 2>/dev/null
  pkill -x rxray 2>/dev/null
  pkill -x xray 2>/dev/null
  sleep 1
}
up() {
  stopall
  (nohup python3 -m http.server 39181 --bind 127.0.0.1 -d www >logs/www-39181.log 2>&1 &)
  (nohup python3 -m http.server 39182 --bind 127.0.0.1 -d www >logs/www-39182.log 2>&1 &)
  (nohup python3 e2e/dns_server.py 15353 "127.0.0.1" >logs/dns-15353.log 2>&1 &)
  (nohup python3 e2e/tls_www.py 39189 certs/h3.crt certs/h3.key >logs/tls-39189.log 2>&1 &)
  launch go-server-nof    $BIN run -c configs/go-server-nof.json
  launch go-client-nof    $BIN run -c configs/go-client-nof.json
  launch go-server-vision $BIN run -c configs/go-server-vision.json
  launch go-client-vision $BIN run -c configs/go-client-vision.json
  launch rx-server        $RX  run -c configs/rx-server.json
  launch rx-client-nof    $RX  run -c configs/rx-client-nof.json
  launch rx-client2-nof   $RX  run -c configs/rx-client2-nof.json
  launch go-client-to-rx  $BIN run -c configs/go-client-to-rx.json
  launch go-client-vision-to-rx $BIN run -c configs/go-client-vision-to-rx.json
  launch rx-client-vision-to-go $RX run -c configs/rx-client-vision-to-go.json
  launch rx-client-vision-to-rx $RX run -c configs/rx-client-vision-to-rx.json
  launch go-server-ws     $BIN run -c configs/go-server-ws.json
  launch go-client-ws     $BIN run -c configs/go-client-ws.json
  launch rx-server-ws     $RX  run -c configs/rx-server-ws.json
  launch rx-client-ws-to-go $RX run -c configs/rx-client-ws-to-go.json
  launch go-client-ws-to-rx $BIN run -c configs/go-client-ws-to-rx.json
  launch go-server-hu     $BIN run -c configs/go-server-hu.json
  launch go-client-hu     $BIN run -c configs/go-client-hu.json
  launch rx-server-hu     $RX  run -c configs/rx-server-hu.json
  launch rx-client-hu-to-go $RX run -c configs/rx-client-hu-to-go.json
  launch go-client-hu-to-rx $BIN run -c configs/go-client-hu-to-rx.json
  launch go-server-xhttp-one $BIN run -c configs/go-server-xhttp-one.json
  launch go-client-xhttp-one $BIN run -c configs/go-client-xhttp-one.json
  launch rx-server-xhttp-one $RX run -c configs/rx-server-xhttp-one.json
  launch rx-client-socks-auth $RX run -c configs/rx-client-socks-auth.json
  launch rx-client-freedom-redirect $RX run -c configs/rx-client-freedom-redirect.json
  launch rx-client-dokodemo $RX run -c configs/rx-client-dokodemo.json
  launch rx-client-http $RX run -c configs/rx-client-http.json
  launch rx-client-balancer $RX run -c configs/rx-client-balancer.json
  launch rx-client-xhttp-one-to-go $RX run -c configs/rx-client-xhttp-one-to-go.json
  launch go-client-xhttp-one-to-rx $BIN run -c configs/go-client-xhttp-one-to-rx.json
  launch go-server-xhttp-h2 $BIN run -c configs/go-server-xhttp-h2.json
  launch go-client-xhttp-h2 $BIN run -c configs/go-client-xhttp-h2.json
  launch rx-server-xhttp-h2 $RX run -c configs/rx-server-xhttp-h2.json
  launch rx-client-xhttp-h2-to-go $RX run -c configs/rx-client-xhttp-h2-to-go.json
  launch go-client-xhttp-h2-to-rx $BIN run -c configs/go-client-xhttp-h2-to-rx.json
  launch go-server-xhttp-h3 $BIN run -c configs/go-server-xhttp-h3.json
  launch rx-server-xhttp-h3 $RX run -c configs/rx-server-xhttp-h3.json
  launch go-client-xhttp-h3 $BIN run -c configs/go-client-xhttp-h3.json
  launch go-client-xhttp-h3-to-rx $BIN run -c configs/go-client-xhttp-h3-to-rx.json
  launch rx-client-xhttp-h3-to-go $RX run -c configs/rx-client-xhttp-h3-to-go.json
  launch rx-client-xhttp-h3-to-rx $RX run -c configs/rx-client-xhttp-h3-to-rx.json
  launch go-server-grpc $BIN run -c configs/go-server-grpc.json
  launch go-client-grpc $BIN run -c configs/go-client-grpc.json
  launch rx-server-grpc $RX run -c configs/rx-server-grpc.json
  launch rx-client-grpc-to-go $RX run -c configs/rx-client-grpc-to-go.json
  launch go-client-grpc-to-rx $BIN run -c configs/go-client-grpc-to-rx.json
  launch go-server-grpc-reality $BIN run -c configs/go-server-grpc-reality.json
  launch rx-server-grpc-reality $RX run -c configs/rx-server-grpc-reality.json
  launch rx-client-grpc-reality-to-go $RX run -c configs/rx-client-grpc-reality-to-go.json
  launch go-client-grpc-reality-to-rx $BIN run -c configs/go-client-grpc-reality-to-rx.json
  launch go-server-xhttp-pkt $BIN run -c configs/go-server-xhttp-pkt.json
  launch go-client-xhttp-pkt $BIN run -c configs/go-client-xhttp-pkt.json
  launch rx-server-xhttp-pkt $RX run -c configs/rx-server-xhttp-pkt.json
  launch rx-client-xhttp-pkt-to-go $RX run -c configs/rx-client-xhttp-pkt-to-go.json
  launch go-client-xhttp-pkt-to-rx $BIN run -c configs/go-client-xhttp-pkt-to-rx.json
  launch go-server-xhttp-sup $BIN run -c configs/go-server-xhttp-sup.json
  launch go-client-xhttp-sup $BIN run -c configs/go-client-xhttp-sup.json
  launch rx-server-xhttp-sup $RX run -c configs/rx-server-xhttp-sup.json
  launch rx-client-xhttp-sup-to-go $RX run -c configs/rx-client-xhttp-sup-to-go.json
  launch go-client-xhttp-sup-to-rx $BIN run -c configs/go-client-xhttp-sup-to-rx.json
  launch go-server-xhttp-h2-pkt $BIN run -c configs/go-server-xhttp-h2-pkt.json
  launch go-server-xhttp-h2-sup $BIN run -c configs/go-server-xhttp-h2-sup.json
  launch rx-server-xhttp-h2-pkt $RX run -c configs/rx-server-xhttp-h2-pkt.json
  launch rx-server-xhttp-h2-sup $RX run -c configs/rx-server-xhttp-h2-sup.json
  launch rx-client-xhttp-h2-pkt-to-go $RX run -c configs/rx-client-xhttp-h2-pkt-to-go.json
  launch rx-client-xhttp-h2-sup-to-go $RX run -c configs/rx-client-xhttp-h2-sup-to-go.json
  launch go-client-xhttp-h2-pkt-to-rx $BIN run -c configs/go-client-xhttp-h2-pkt-to-rx.json
  launch go-client-xhttp-h2-sup-to-rx $BIN run -c configs/go-client-xhttp-h2-sup-to-rx.json
  launch go-server-xhttp-h3-pkt $BIN run -c configs/go-server-xhttp-h3-pkt.json
  launch go-server-xhttp-h3-sup $BIN run -c configs/go-server-xhttp-h3-sup.json
  launch rx-server-xhttp-h3-pkt $RX run -c configs/rx-server-xhttp-h3-pkt.json
  launch rx-server-xhttp-h3-sup $RX run -c configs/rx-server-xhttp-h3-sup.json
  launch rx-client-xhttp-h3-pkt-to-go $RX run -c configs/rx-client-xhttp-h3-pkt-to-go.json
  launch rx-client-xhttp-h3-sup-to-go $RX run -c configs/rx-client-xhttp-h3-sup-to-go.json
  launch go-client-xhttp-h3-pkt-to-rx $BIN run -c configs/go-client-xhttp-h3-pkt-to-rx.json
  launch go-client-xhttp-h3-sup-to-rx $BIN run -c configs/go-client-xhttp-h3-sup-to-rx.json
  launch go-server-xhttp-place $BIN run -c configs/go-server-xhttp-place.json
  launch rx-client-xhttp-place-to-go $RX run -c configs/rx-client-xhttp-place-to-go.json
  launch rx-server-xhttp-place $RX run -c configs/rx-server-xhttp-place.json
  launch go-client-xhttp-place-to-rx $BIN run -c configs/go-client-xhttp-place-to-rx.json
  launch go-server-xhttp-cookie $BIN run -c configs/go-server-xhttp-cookie.json
  launch rx-client-xhttp-cookie-to-go $RX run -c configs/rx-client-xhttp-cookie-to-go.json
  launch rx-server-xhttp-cookie $RX run -c configs/rx-server-xhttp-cookie.json
  launch go-client-xhttp-cookie-to-rx $BIN run -c configs/go-client-xhttp-cookie-to-rx.json
  launch go-server-xhttp-uhdr $BIN run -c configs/go-server-xhttp-uhdr.json
  launch rx-client-xhttp-uhdr-to-go $RX run -c configs/rx-client-xhttp-uhdr-to-go.json
  launch rx-server-xhttp-uhdr $RX run -c configs/rx-server-xhttp-uhdr.json
  launch go-client-xhttp-uhdr-to-rx $BIN run -c configs/go-client-xhttp-uhdr-to-rx.json
  launch go-server-kcp $BIN run -c configs/go-server-kcp.json
  launch rx-client-kcp-to-go $RX run -c configs/rx-client-kcp-to-go.json
  launch rx-server-kcp $RX run -c configs/rx-server-kcp.json
  launch go-client-kcp-to-rx $BIN run -c configs/go-client-kcp-to-rx.json
  launch go-server-mux $BIN run -c configs/go-server-mux.json
  launch rx-client-mux-to-go $RX run -c configs/rx-client-mux-to-go.json
  launch rx-server-mux $RX run -c configs/rx-server-mux.json
  launch go-client-mux-to-rx $BIN run -c configs/go-client-mux-to-rx.json
  launch udp-echo python3 e2e/udp_echo.py
  (cd /home/user/rxray/testenv && nohup ./bin/xray run -c configs/go-server-trojan.json >logs/go-server-trojan.log 2>&1 &)
  launch rx-client-trojan-to-go $RX run -c configs/rx-client-trojan-to-go.json
  # TLS server with configured certificate (src/tls_cert.rs) + both sides
  launch rx-server-tls $RX run -c configs/rx-server-tls.json
  launch rx-client-vless-tls-to-rx $RX run -c configs/rx-client-vless-tls-to-rx.json
  (cd /home/user/rxray/testenv && nohup ./bin/xray run -c configs/go-client-vless-tls-to-rx.json >logs/go-client-vless-tls-to-rx.log 2>&1 &)
  # trojan inbound (TLS, configured certificate)
  launch rx-server-trojan $RX run -c configs/rx-server-trojan.json
  (cd /home/user/rxray/testenv && nohup ./bin/xray run -c configs/go-client-trojan-to-rx.json >logs/go-client-trojan-to-rx.log 2>&1 &)
  launch rx-client-trojan-to-rx $RX run -c configs/rx-client-trojan-to-rx.json
  # shadowsocks legacy AEAD: our server + official server, both clients
  launch rx-server-ss $RX run -c configs/rx-server-ss.json
  (cd /home/user/rxray/testenv && nohup ./bin/xray run -c configs/go-server-ss.json >logs/go-server-ss.log 2>&1 &)
  (cd /home/user/rxray/testenv && nohup ./bin/xray run -c configs/go-client-ss-to-rx.json >logs/go-client-ss-to-rx.log 2>&1 &)
  launch rx-client-ss-to-go $RX run -c configs/rx-client-ss-to-go.json
  launch rx-client-ss-to-rx $RX run -c configs/rx-client-ss-to-rx.json
  launch rx-server-ss-a128 $RX run -c configs/rx-server-ss-a128.json
  launch rx-server-ss-cha $RX run -c configs/rx-server-ss-cha.json
  launch rx-client-ss-a128 $RX run -c configs/rx-client-ss-a128.json
  launch rx-client-ss-cha $RX run -c configs/rx-client-ss-cha.json
  # Shadowsocks 2022 (blake3): three methods, official<->ours both directions
  launch go-server-ss2022-a256 $BIN run -c configs/go-server-ss2022-a256.json
  launch go-server-ss2022-a128 $BIN run -c configs/go-server-ss2022-a128.json
  launch go-server-ss2022-cha  $BIN run -c configs/go-server-ss2022-cha.json
  launch rx-server-ss2022-a256 $RX  run -c configs/rx-server-ss2022-a256.json
  launch rx-server-ss2022-a128 $RX  run -c configs/rx-server-ss2022-a128.json
  launch rx-server-ss2022-cha  $RX  run -c configs/rx-server-ss2022-cha.json
  launch go-server-ss2022-eih  $BIN run -c configs/go-server-ss2022-eih.json
  launch rx-server-ss2022-eih  $RX  run -c configs/rx-server-ss2022-eih.json
  launch rx-client-ss2022-eih-a      $RX run -c configs/rx-client-ss2022-eih-a.json
  launch rx-client-ss2022-eih-b      $RX run -c configs/rx-client-ss2022-eih-b.json
  launch rx-client-ss2022-eih-bad    $RX run -c configs/rx-client-ss2022-eih-bad.json
  launch rx-client-ss2022-eih-a-to-go $RX run -c configs/rx-client-ss2022-eih-a-to-go.json
  launch rx-client-ss2022-a256-to-go $RX run -c configs/rx-client-ss2022-a256-to-go.json
  launch rx-client-ss2022-a128-to-go $RX run -c configs/rx-client-ss2022-a128-to-go.json
  launch rx-client-ss2022-cha-to-go  $RX run -c configs/rx-client-ss2022-cha-to-go.json
  # Stage 6: blackhole / loopback / socks / http outbounds.
  launch go-server-socks-auth $BIN run -c configs/go-server-socks-auth.json
  launch go-server-http-in    $BIN run -c configs/go-server-http-in.json
  launch rx-client-blackhole  $RX  run -c configs/rx-client-blackhole.json
  launch go-client-blackhole  $BIN run -c configs/go-client-blackhole.json
  launch rx-client-blackhole-none $RX run -c configs/rx-client-blackhole-none.json
  launch go-client-blackhole-none $BIN run -c configs/go-client-blackhole-none.json
  launch rx-client-loopback   $RX  run -c configs/rx-client-loopback.json
  launch go-client-loopback   $BIN run -c configs/go-client-loopback.json
  launch rx-client-socks-out-to-go $RX run -c configs/rx-client-socks-out-to-go.json
  launch rx-client-http-out-to-go  $RX run -c configs/rx-client-http-out-to-go.json
  launch rx-client-http-out-bad    $RX run -c configs/rx-client-http-out-bad.json
  # Stage 5: sockopt
  launch rx-client-sockopt $RX run -c configs/rx-client-sockopt.json
  launch rx-server-proxyproto $RX run -c configs/rx-server-proxyproto.json
  launch go-client-ss2022-a256-to-rx $BIN run -c configs/go-client-ss2022-a256-to-rx.json
  launch go-client-ss2022-a128-to-rx $BIN run -c configs/go-client-ss2022-a128-to-rx.json
  launch go-client-ss2022-cha-to-rx  $BIN run -c configs/go-client-ss2022-cha-to-rx.json
  # Shadowsocks 2022 UDP relay (per-session subkeys), three methods both ways
  launch go-server-ss2022-udp-a256 $BIN run -c configs/go-server-ss2022-udp-a256.json
  launch rx-server-ss2022-udp-a256 $RX  run -c configs/rx-server-ss2022-udp-a256.json
  launch go-server-ss2022-udp-cha  $BIN run -c configs/go-server-ss2022-udp-cha.json
  launch rx-server-ss2022-udp-cha  $RX  run -c configs/rx-server-ss2022-udp-cha.json
  launch go-server-ss2022-udp-a128 $BIN run -c configs/go-server-ss2022-udp-a128.json
  launch rx-server-ss2022-udp-a128 $RX  run -c configs/rx-server-ss2022-udp-a128.json
  launch rx-client-ss2022-udp-a256-to-go $RX run -c configs/rx-client-ss2022-udp-a256-to-go.json
  launch go-client-ss2022-udp-a256-to-rx $BIN run -c configs/go-client-ss2022-udp-a256-to-rx.json
  launch rx-client-ss2022-udp-cha-to-go  $RX run -c configs/rx-client-ss2022-udp-cha-to-go.json
  launch go-client-ss2022-udp-cha-to-rx  $BIN run -c configs/go-client-ss2022-udp-cha-to-rx.json
  launch rx-client-ss2022-udp-a128-to-go $RX run -c configs/rx-client-ss2022-udp-a128-to-go.json
  launch go-client-ss2022-udp-a128-to-rx $BIN run -c configs/go-client-ss2022-udp-a128-to-rx.json
  # VLESS+TLS inbound with fallbacks to a plain HTTP server
  launch rx-server-fallback $RX run -c configs/rx-server-fallback.json
  launch rx-client-fallback $RX run -c configs/rx-client-fallback.json
  # stage 7-c: fallback xver=2 / path / alpn matrix (rx + official side by side)
  launch rx-server-fb-xver2 $RX  run -c configs/rx-server-fb-xver2.json
  launch go-server-fb-xver2 $BIN run -c configs/go-server-fb-xver2.json
  launch rx-server-fb-path  $RX  run -c configs/rx-server-fb-path.json
  launch go-server-fb-path  $BIN run -c configs/go-server-fb-path.json
  launch rx-server-fb-alpn  $RX  run -c configs/rx-server-fb-alpn.json
  launch go-server-fb-alpn  $BIN run -c configs/go-server-fb-alpn.json
  launch rx-client-fb-path  $RX  run -c configs/rx-client-fb-path.json
  launch rx-client-fb-alpn  $RX  run -c configs/rx-client-fb-alpn.json
  # VMess AEAD (aes-128-gcm / none / chacha20-poly1305), both directions + our own pair
  launch rx-server-vmess      $RX  run -c configs/rx-server-vmess.json
  launch go-server-vmess      $BIN run -c configs/go-server-vmess.json
  launch rx-server-vmess-none $RX  run -c configs/rx-server-vmess-none.json
  launch rx-server-vmess-cha  $RX  run -c configs/rx-server-vmess-cha.json
  launch rx-client-vmess-to-go   $RX  run -c configs/rx-client-vmess-to-go.json
  launch go-client-vmess-to-rx   $BIN run -c configs/go-client-vmess-to-rx.json
  launch rx-client-vmess-none-to-go $RX run -c configs/rx-client-vmess-none-to-go.json
  launch go-client-vmess-none-to-rx $BIN run -c configs/go-client-vmess-none-to-rx.json
  launch rx-client-vmess-cha-to-go  $RX run -c configs/rx-client-vmess-cha-to-go.json
  launch go-client-vmess-cha-to-rx  $BIN run -c configs/go-client-vmess-cha-to-rx.json
  launch rx-client-vmess-to-rx      $RX run -c configs/rx-client-vmess-to-rx.json
  launch rx-client-vmess-mux-to-go  $RX run -c configs/rx-client-vmess-mux-to-go.json
  launch rx-client-vmess-mux-to-rx  $RX run -c configs/rx-client-vmess-mux-to-rx.json
  launch rx-client-vmess-cha-to-rx  $RX run -c configs/rx-client-vmess-cha-to-rx.json
  launch rx-server-vmess-ws       $RX run -c configs/rx-server-vmess-ws.json
  launch go-server-vmess-ws       $BIN run -c configs/go-server-vmess-ws.json
  launch rx-server-vmess-tls      $RX run -c configs/rx-server-vmess-tls.json
  launch go-server-vmess-tls      $BIN run -c configs/go-server-vmess-tls.json
  launch rx-server-vmess-grpc     $RX run -c configs/rx-server-vmess-grpc.json
  launch go-server-vmess-grpc     $BIN run -c configs/go-server-vmess-grpc.json
  launch rx-server-vmess-xhttp    $RX run -c configs/rx-server-vmess-xhttp.json
  launch go-server-vmess-xhttp    $BIN run -c configs/go-server-vmess-xhttp.json
  launch rx-server-vmess-kcp      $RX run -c configs/rx-server-vmess-kcp.json
  launch go-server-vmess-kcp      $BIN run -c configs/go-server-vmess-kcp.json
  launch rx-server-vmess-hu       $RX run -c configs/rx-server-vmess-hu.json
  launch go-server-vmess-hu       $BIN run -c configs/go-server-vmess-hu.json
  launch go-client-vmess-ws-to-rx $BIN run -c configs/go-client-vmess-ws-to-rx.json
  launch rx-client-vmess-ws-to-go $RX run -c configs/rx-client-vmess-ws-to-go.json
  launch go-client-vmess-tls-to-rx $BIN run -c configs/go-client-vmess-tls-to-rx.json
  launch rx-client-vmess-tls-to-go $RX run -c configs/rx-client-vmess-tls-to-go.json
  launch go-client-vmess-grpc-to-rx $BIN run -c configs/go-client-vmess-grpc-to-rx.json
  launch rx-client-vmess-grpc-to-go $RX run -c configs/rx-client-vmess-grpc-to-go.json
  launch go-client-vmess-xhttp-to-rx $BIN run -c configs/go-client-vmess-xhttp-to-rx.json
  launch rx-client-vmess-xhttp-to-go $RX run -c configs/rx-client-vmess-xhttp-to-go.json
  launch go-client-vmess-kcp-to-rx $BIN run -c configs/go-client-vmess-kcp-to-rx.json
  launch rx-client-vmess-kcp-to-go $RX run -c configs/rx-client-vmess-kcp-to-go.json
  launch go-client-vmess-hu-to-rx $BIN run -c configs/go-client-vmess-hu-to-rx.json
  launch rx-client-vmess-hu-to-go $RX run -c configs/rx-client-vmess-hu-to-go.json
  launch rx-client-vmess-udp-to-go $RX run -c configs/rx-client-vmess-udp-to-go.json
  launch go-client-vmess-udp-to-rx $BIN run -c configs/go-client-vmess-udp-to-rx.json
  launch rx-client-vmess-udp-to-rx $RX run -c configs/rx-client-vmess-udp-to-rx.json
  launch rx-client-vmess-ws-udp-to-go $RX run -c configs/rx-client-vmess-ws-udp-to-go.json
  launch go-client-vmess-ws-udp-to-rx $BIN run -c configs/go-client-vmess-ws-udp-to-rx.json
  launch go-client-vmess-mux-to-rx $BIN run -c configs/go-client-vmess-mux-to-rx.json
  launch go-server-udp $BIN run -c configs/go-server-udp.json
  launch rx-client-udp-to-go $RX run -c configs/rx-client-udp-to-go.json
  launch rx-server-udp $RX run -c configs/rx-server-udp.json
  launch go-client-dokoudp-to-rx $BIN run -c configs/go-client-dokoudp-to-rx.json
  launch go-server-xhttp-knobs $BIN run -c configs/go-server-xhttp-knobs.json
  launch rx-client-xhttp-knobs-to-go $RX run -c configs/rx-client-xhttp-knobs-to-go.json
  launch rx-server-xhttp-knobs $RX run -c configs/rx-server-xhttp-knobs.json
  launch go-client-xhttp-knobs-to-rx $BIN run -c configs/go-client-xhttp-knobs-to-rx.json
  launch go-server-xhttp-h2-knobs $BIN run -c configs/go-server-xhttp-h2-knobs.json
  launch rx-client-routing $RX run -c configs/rx-client-routing.json
  launch rx-client-dns-ipmatch $RX run -c configs/rx-client-dns-ipmatch.json
  launch rx-client-dns-useip $RX run -c configs/rx-client-dns-useip.json
  launch rx-client-xhttp-h2-knobs-to-go $RX run -c configs/rx-client-xhttp-h2-knobs-to-go.json
  launch rx-server-xhttp-h2-knobs $RX run -c configs/rx-server-xhttp-h2-knobs.json
  launch go-client-xhttp-h2-knobs-to-rx $BIN run -c configs/go-client-xhttp-h2-knobs-to-rx.json
  launch rx-server-fr-default $RX run -c configs/rx-server-fr-default.json
  launch rx-server-fr-allow $RX run -c configs/rx-server-fr-allow.json
  launch rx-server-fr-block $RX run -c configs/rx-server-fr-block.json
  launch go-server-fr-default $BIN run -c configs/go-server-fr-default.json
  launch go-server-fr-allow $BIN run -c configs/go-server-fr-allow.json
  launch go-server-fr-block $BIN run -c configs/go-server-fr-block.json
  launch rx-client-fr-default $RX run -c configs/rx-client-fr-default.json
  launch rx-client-fr-allow $RX run -c configs/rx-client-fr-allow.json
  launch rx-client-fr-block $RX run -c configs/rx-client-fr-block.json
  launch go-client-fr-default $BIN run -c configs/go-client-fr-default.json
  launch go-client-fr-allow $BIN run -c configs/go-client-fr-allow.json
  launch go-client-fr-block $BIN run -c configs/go-client-fr-block.json
  launch rx-client-fr-noproxy $RX run -c configs/rx-client-fr-noproxy.json
  launch go-client-fr-noproxy $BIN run -c configs/go-client-fr-noproxy.json
  launch rx-server-ss-udp $RX run -c configs/rx-server-ss-udp.json
  launch go-server-ss-udp $BIN run -c configs/go-server-ss-udp.json
  launch rx-client-ss-udp-to-rx $RX run -c configs/rx-client-ss-udp-to-rx.json
  launch rx-client-ss-udp-to-go $RX run -c configs/rx-client-ss-udp-to-go.json
  launch go-client-ss-udp-to-rx $BIN run -c configs/go-client-ss-udp-to-rx.json
  launch go-client-ss-udp-to-go $BIN run -c configs/go-client-ss-udp-to-go.json
  launch rx-client-udproute-block $RX run -c configs/rx-client-udproute-block.json
  sleep 2; ss -ltn | grep -E '24443|24449|24444|24549|24643|24644|24555|24655|24560|24561|39181|39182|24453|24653|24454|24654|24457|24657|24459|24659'
}
case "${1:-}" in
  up) up ;;
  down) stopall ;;
  test5)
    U5="http://127.0.0.1:39182/"
    PX="env -u http_proxy -u https_proxy -u all_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u no_proxy -u NO_PROXY"
    r=$($PX curl -s --noproxy '' --max-time 12 -x socks5h://127.0.0.1:25545 -o /tmp/s5 -w '%{http_code} %{size_download}' "$U5")
    echo "RX(sockopt/UseIP) $r md5=$(md5sum /tmp/s5 2>/dev/null|cut -c1-8)"
    python3 - <<'EOF'
import socket
sig=b"\r\n\r\n\x00\r\nQUIT\n"
s=socket.create_connection(("127.0.0.1",24722),5)
s.sendall(sig+b"\x21\x11\x00\x0c"+bytes([192,0,2,7,198,51,100,9])+b"\x0b\xb8\x01\xbb")
s.sendall(b"\x00"*8)
try: s.recv(8)
except Exception: pass
print("RX(proxyproto/v2) sent header")
s2=socket.create_connection(("127.0.0.1",24722),5)
s2.sendall(b"\x00"*16)
try: s2.recv(8)
except Exception: pass
print("RX(proxyproto/none) rejected-ok")
EOF
    python3 - <<'EOF'
import socket
s=socket.create_connection(("127.0.0.1",24722),5)
s.sendall(b"PROXY TCP4 192.0.2.9 198.51.100.1 5555 443\r\n")
s.sendall(b"\x00"*8)
try: s.recv(8)
except Exception: pass
print("RX(proxyproto/v1) sent header")
EOF
    ;;
  test6)
    for pair in "RX(blackhole/http):25530" "GO(blackhole/http):25540" "RX(blackhole/none):25534" "GO(blackhole/none):25542" "RX(loopback):25531" "GO(loopback):25541" "RX(socks-out->GO):25532" "RX(http-out->GO):25533" "RX(http-out/bad):25536"; do
      PX="env -u http_proxy -u https_proxy -u all_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u no_proxy -u NO_PROXY"
      label=${pair%%:*}; port=${pair##*:}
      r=$($PX curl -s --noproxy '' --max-time 12 -x "socks5h://127.0.0.1:$port" -o /tmp/s6-$port -w '%{http_code} %{size_download}' "http://127.0.0.1:39182/")
      echo "$label $r md5=$(md5sum /tmp/s6-$port 2>/dev/null|cut -c1-8)"
    done
    ;;
  test7)
    PX="env -u http_proxy -u https_proxy -u all_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u no_proxy -u NO_PROXY"
    for pair in "RX(fr/default block):25560" "GO(fr/default block):25563" "RX(fr/allow):25561" "GO(fr/allow):25564" "RX(fr/block 39182):25562" "GO(fr/block 39182):25565" "RX(fr/socks-direct):25566" "GO(fr/socks-direct):25567"; do
      label=${pair%%:*}; port=${pair##*:}
      rm -f "/tmp/s7-$port"
      r=$($PX curl -s --noproxy '' --max-time 6 -x "socks5h://127.0.0.1:$port" -o "/tmp/s7-$port" -w '%{http_code} %{size_download}' "http://127.0.0.1:39182/")
      echo "$label $r md5=$(md5sum "/tmp/s7-$port" 2>/dev/null|cut -c1-8)"
    done
    ;;
  test8)
    for pair in "RXc->RXs(ss/udp):25570" "RXc->GOs(ss/udp):25571" "GOc->RXs(ss/udp):25572" "GOc->GOs(ss/udp):25573"; do
      label=${pair%%:*}; port=${pair##*:}
      r=$(python3 e2e/udp_probe.py socks "$port" 127.0.0.1 39191 2>&1 | tail -1)
      echo "$label PING->$r"
    done
    r=$(python3 e2e/udp_probe.py socks 25574 127.0.0.1 39191 2>&1 | tail -1)
    echo "RX(route/udp-block) PING->$r"
    ;;
  test)
    U="http://127.0.0.1:39182/"
    base=$(env -u http_proxy -u https_proxy -u all_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY curl -s -o /tmp/base "$U" -w '%{http_code} %{size_download}')
    echo "DIRECT        $base md5=$(md5sum /tmp/base|cut -c1-8)"
    for pair in "GOv->GOv:24444" "GOp->GOp:24549" "RX->GOp:24555" "GOp->RX:24644" "RX->RX:24655" "GOv->RX(vision):24560" "RX->GOv(vision):24561" "GOp->GOp(ws):24446" "RX->GOp(ws):24563" "GOp->RX(ws):24564" "GOp->GOp(hu):24448" "RX->GOp(hu):24565" "GOp->RX(hu):24566" "GOp->GOp(xhttp):24579" "RX->GOp(xhttp):24573" "GOp->RX(xhttp):24574" "GOp->GOp(xhttp/h2):24582" "RX->GOp(xhttp/h2):24580" "GOp->RX(xhttp/h2):24581" "GOp->GOp(xhttp/h3):24583" "RX->GOp(xhttp/h3):24584" "GOp->RX(xhttp/h3):24585" "RX->RX(xhttp/h3):24586" "GOp->GOp(grpc):24587" "RX->GOp(grpc):24588" "GOp->RX(grpc):24589" "RX->GOp(grpc/reality):24590" "GOp->RX(grpc/reality):24591" "GOp->GOp(xhttp/pkt):24592" "RX->GOp(xhttp/pkt):24593" "GOp->RX(xhttp/pkt):24594" "GOp->GOp(xhttp/sup):24595" "RX->GOp(xhttp/sup):24596" "GOp->RX(xhttp/sup):24597" "RX->GOp(xhttp/h2/pkt):24601" "GOp->RX(xhttp/h2/pkt):25303" "RX->GOp(xhttp/h2/sup):24603" "GOp->RX(xhttp/h2/sup):25304" "RX->GOp(xhttp/h3/pkt):24605" "GOp->RX(xhttp/h3/pkt):24607" "RX->GOp(xhttp/h3/sup):25403" "GOp->RX(xhttp/h3/sup):25404" "RX->GOp(xhttp/hdr/tokenish):24609" "GOp->RX(xhttp/hdr/tokenish):25406" "RX->GOp(xhttp/cookie):24611" "GOp->RX(xhttp/cookie):25408" "RX->GOp(xhttp/uhdr+get):24612" "GOp->RX(xhttp/uhdr+get):24613" "RX->GOp(kcp):24620" "GOp->RX(kcp):24621" "GOp->RX(mux):24630" "RX->GOp(mux):24631" "RX->GOp(xhttp/knobs):24635" "GOp->RX(xhttp/knobs):24636" "RX->GOp(xhttp/h2/knobs):24637" "GOp->RX(xhttp/h2/knobs):24638"; do
      label=${pair%%:*}; port=${pair##*:}; out=/tmp/out-$port; rm -f "$out"
      r=$(env -u http_proxy -u https_proxy -u all_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY curl -s --max-time 15 -x "socks5h://127.0.0.1:$port" -o "$out" -w '%{http_code} %{size_download}' "$U")
      echo "$label $r md5=$(md5sum "$out" 2>/dev/null|cut -c1-8)"
    done
    # Routing rules: block -> rejected, direct -> straight out, proxy -> vless hop.
    for pair in "route/proxy:25440::39182" "route/direct:25440::39181"; do
      label=${pair%%:*}; rest=${pair#*:}; port=${rest%%:*}; rest=${rest#*:}; tport=${rest##*:}
      out=/tmp/route-$label; rm -f "$out" 2>/dev/null; out="/tmp/route-${label//\//-}"
      r=$(env -u http_proxy -u https_proxy -u all_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY curl -s --max-time 15 -x "socks5h://127.0.0.1:$port" -o "$out" -w '%{http_code} %{size_download}' "http://127.0.0.1:$tport/")
      echo "RX->GOp($label) $r md5=$(md5sum "$out" 2>/dev/null|cut -c1-8)"
    done
    blk=$(env -u http_proxy -u https_proxy -u all_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY curl -s --max-time 8 -x "socks5h://127.0.0.1:25440" -o /dev/null -w '%{http_code}' "http://blocked.test:39182/" 2>/dev/null)
    if [ "$blk" = "000" ]; then blk="BLOCKED"; fi
    echo "RX->GOp(route/block) $blk"
    # DNS + domainStrategy: route.test resolves to 127.0.0.1 through dns.servers.
    for pair in "dns/ipifnonmatch:25441:39182" "dns/useip:25442:39182"; do
      label=${pair%%:*}; rest=${pair#*:}; port=${rest%%:*}; tport=${rest##*:}
      out="/tmp/dns-${label//\//-}"
      r=$(env -u http_proxy -u https_proxy -u all_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY curl -s --max-time 15 -x "socks5h://127.0.0.1:$port" -o "$out" -w '%{http_code} %{size_download}' "http://route.test:$tport/")
      echo "RX->GOp($label) $r md5=$(md5sum "$out" 2>/dev/null|cut -c1-8)"
    done
    # UDP faces (dokodemo-door / SOCKS5 UDP ASSOCIATE), payload echo check.
    for pair in "GOp->RX(mux/udp):raw:24632" "RX->GOp(udp):socks:24633"; do
      label=${pair%%:*}; rest=${pair#*:}; mode=${rest%%:*}; port=${rest##*:}
      if [ "$mode" = raw ]; then
        r=$(python3 e2e/udp_probe.py raw "$port" 2>&1)
      else
        r=$(python3 e2e/udp_probe.py socks "$port" "127.0.0.1" 39191 2>&1)
      fi
      echo "$label PING->$r"
    done
    # Stats API: query rxray over gRPC with the official xray client.
    # trojan outbound -> official trojan server (TLS, self-signed cert)
    TR=$(env -u http_proxy -u https_proxy -u all_proxy curl -s --max-time 12 -x "socks5h://127.0.0.1:25449" -o /tmp/tr -w "%{http_code} %{size_download}" "http://127.0.0.1:39182/")
    echo "RX->GOs(trojan) $TR md5=$(md5sum /tmp/tr 2>/dev/null|cut -c1-8)"
    # server-side TLS with configured cert: our client + official client
    T1=$(env -u http_proxy -u https_proxy -u all_proxy curl -s --max-time 12 -x "socks5h://127.0.0.1:25450" -o /tmp/t1 -w "%{http_code} %{size_download}" "http://127.0.0.1:39182/")
    echo "RX->RXs(tls-cert) $T1 md5=$(md5sum /tmp/t1 2>/dev/null|cut -c1-8)"
    T2=$(env -u http_proxy -u https_proxy -u all_proxy curl -s --max-time 12 -x "socks5h://127.0.0.1:25451" -o /tmp/t2 -w "%{http_code} %{size_download}" "http://127.0.0.1:39182/")
    echo "GO->RXs(tls-cert) $T2 md5=$(md5sum /tmp/t2 2>/dev/null|cut -c1-8)"
    # trojan inbound
    T3=$(env -u http_proxy -u https_proxy -u all_proxy curl -s --max-time 12 -x "socks5h://127.0.0.1:25452" -o /tmp/t3 -w "%{http_code} %{size_download}" "http://127.0.0.1:39182/")
    echo "GO->RXs(trojan-in) $T3 md5=$(md5sum /tmp/t3 2>/dev/null|cut -c1-8)"
    T4=$(env -u http_proxy -u https_proxy -u all_proxy curl -s --max-time 12 -x "socks5h://127.0.0.1:25453" -o /tmp/t4 -w "%{http_code} %{size_download}" "http://127.0.0.1:39182/")
    echo "RX->RXs(trojan-in) $T4 md5=$(md5sum /tmp/t4 2>/dev/null|cut -c1-8)"
    # shadowsocks AEAD (aes-256-gcm) both directions + our own pair
    for pair in "25454:GO->RXs(ss)" "25455:RX->GOs(ss)" "25456:RX->RXs(ss)"; do
      port=${pair%%:*}; label=${pair#*:}
      V=$(env -u http_proxy -u https_proxy -u all_proxy curl -s --max-time 12 -x "socks5h://127.0.0.1:$port" -o /tmp/ssx -w "%{http_code} %{size_download}" "http://127.0.0.1:39182/")
      echo "$label $V md5=$(md5sum /tmp/ssx 2>/dev/null|cut -c1-8)"
    done
    FB=$(env -u http_proxy -u https_proxy -u all_proxy curl -s --max-time 12 -x "socks5h://127.0.0.1:25459" -o /tmp/fbo -w "%{http_code} %{size_download}" "http://127.0.0.1:39182/")
    echo "RX->RXs(fallback/vless) $FB md5=$(md5sum /tmp/fbo 2>/dev/null|cut -c1-8)"
    echo "RX->RXs(fallback/tls) $(python3 e2e/fbprobe.py 24667)"
    # VMess AEAD: official<->ours in both directions, three body securities, and ours<->ours
    for pair in "25470:RX->GOs(vmess/aes)" "25471:GO->RXs(vmess/aes)" "25472:GO->RXs(vmess/none)" "25473:RX->GOs(vmess/none)" "25474:RX->GOs(vmess/chacha)" "25475:GO->RXs(vmess/chacha)" "25476:RX->RXs(vmess/aes)" "25478:RX->RXs(vmess/chacha)"; do
      port=${pair%%:*}; label=${pair#*:}
      V=$(env -u http_proxy -u https_proxy -u all_proxy curl -s --max-time 12 -x "socks5h://127.0.0.1:$port" -o /tmp/vm -w "%{http_code} %{size_download}" "http://127.0.0.1:39182/")
      echo "$label $V md5=$(md5sum /tmp/vm 2>/dev/null|cut -c1-8)"
    done
    for pair in "25480:RXG->GO(vmess/ws)" "25481:GO->RXs(vmess/ws)" "25482:RXG->GO(vmess/tls)" "25483:GO->RXs(vmess/tls)" "25484:RXG->GO(vmess/grpc)" "25485:GO->RXs(vmess/grpc)" "25486:RXG->GO(vmess/xhttp)" "25487:GO->RXs(vmess/xhttp)" "25488:RXG->GO(vmess/kcp)" "25489:GO->RXs(vmess/kcp)" "25490:RXG->GO(vmess/httpupgrade)" "25491:GO->RXs(vmess/httpupgrade)"; do
      port=${pair%%:*}; label=${pair#*:}
      V=$(env -u http_proxy -u https_proxy -u all_proxy curl -s --max-time 12 -x "socks5h://127.0.0.1:$port" -o /tmp/vt -w "%{http_code} %{size_download}" "http://127.0.0.1:39182/")
      echo "$label $V md5=$(md5sum /tmp/vt 2>/dev/null|cut -c1-8)"
    done
    for pair in "socks:25492:RXG->GOs(vmess/udp)" "socks:25493:GO->RXs(vmess/udp/xudp)" "socks:25494:RX->RXs(vmess/udp)" "socks:25497:RXG->GOs(vmess/ws/udp)" "socks:25500:GO->RXs(vmess/ws/udp/xudp)"; do
      mode=${pair%%:*}; rest=${pair#*:}; port=${rest%%:*}; label=${rest#*:}
      r=$(python3 e2e/udp_probe.py "$mode" "$port" "127.0.0.1" 39191 2>&1 | tail -1)
      echo "$label PING->$r"
    done
    V=$(env -u http_proxy -u https_proxy -u all_proxy curl -s --max-time 12 -x "socks5h://127.0.0.1:25498" -o /tmp/vmx -w "%{http_code} %{size_download}" "http://127.0.0.1:39182/")
    echo "GO->RXs(vmess/mux/tcp) $V md5=$(md5sum /tmp/vmx 2>/dev/null|cut -c1-8)"
    for pair in "25457:aes-128-gcm" "25458:chacha20-ietf"; do
      port=${pair%%:*}; label=${pair#*:}
      V=$(env -u http_proxy -u https_proxy -u all_proxy curl -s --max-time 12 -x "socks5h://127.0.0.1:$port" -o /tmp/ssy -w "%{http_code} %{size_download}" "http://127.0.0.1:39182/")
      echo "RX->RXs(ss/$label) $V md5=$(md5sum /tmp/ssy 2>/dev/null|cut -c1-8)"
    done
    for pair in "25510:RX->GOs(ss2022/a256)" "25513:GO->RXs(ss2022/a256)" "25511:RX->GOs(ss2022/a128)" "25514:GO->RXs(ss2022/a128)" "25512:RX->GOs(ss2022/cha)" "25515:GO->RXs(ss2022/cha)"; do
      port=${pair%%:*}; label=${pair#*:}
      V=$(env -u http_proxy -u https_proxy -u all_proxy curl -s --max-time 12 -x "socks5h://127.0.0.1:$port" -o /tmp/ss22 -w "%{http_code} %{size_download}" "http://127.0.0.1:39182/")
      echo "$label $V md5=$(md5sum /tmp/ss22 2>/dev/null|cut -c1-8)"
    done
    for pair in "socks:25520:RX->GOs(ss2022/udp/a256)" "socks:25521:GO->RXs(ss2022/udp/a256)" "socks:25522:RX->GOs(ss2022/udp/cha)" "socks:25523:GO->RXs(ss2022/udp/cha)" "socks:25524:RX->GOs(ss2022/udp/a128)" "socks:25525:GO->RXs(ss2022/udp/a128)"; do
      mode=${pair%%:*}; rest=${pair#*:}; port=${rest%%:*}; label=${rest#*:}
      r=$(python3 e2e/udp_probe.py "$mode" "$port" "127.0.0.1" 39191 2>&1 | tail -1)
      echo "$label PING->$r"
    done
    # socks5 username/password + freedom redirect
    SA=$(env -u http_proxy -u https_proxy -u all_proxy curl -s --max-time 10 -x "socks5h://u2:p2@127.0.0.1:25447" -o /tmp/sa -w "%{http_code} %{size_download}" "http://127.0.0.1:39182/")
    echo "RX(socks-auth/ok) $SA md5=$(md5sum /tmp/sa 2>/dev/null|cut -c1-8)"
    SB=$(env -u http_proxy -u https_proxy -u all_proxy curl -s --max-time 8 -x "socks5h://u2:bad@127.0.0.1:25447" -o /dev/null -w "%{http_code}" "http://127.0.0.1:39182/")
    echo "RX(socks-auth/bad) $SB"
    FR=$(env -u http_proxy -u https_proxy -u all_proxy curl -s --max-time 10 -x "socks5h://127.0.0.1:25448" -o /tmp/fr -w "%{http_code} %{size_download}" "http://example.invalid/")
    echo "RX(freedom/redirect) $FR md5=$(md5sum /tmp/fr 2>/dev/null|cut -c1-8)"
    # dokodemo-door: fixed-target TCP forward and fixed-target UDP relay.
    T=$(env -u http_proxy -u https_proxy -u all_proxy curl -s --max-time 10 -o /tmp/doko -w "%{http_code} %{size_download}" "http://127.0.0.1:39182/")
    echo "RX(dokodemo/tcp) $T md5=$(md5sum /tmp/doko 2>/dev/null|cut -c1-8)"
    U=$(python3 - <<'EOF'
import socket
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(4)
s.sendto(b"PING-DOKO",("127.0.0.1",25446))
try:
    d,a=s.recvfrom(64); print("OK" if d.startswith(b"PING-DOKO") else "BAD:"+d[:20].decode("latin1"))
except Exception as e: print("FAIL:"+type(e).__name__)
EOF
)
    echo "RX(dokodemo/udp) PING->$U"
    # HTTP proxy inbound: absolute-form GET with Basic auth, then a CONNECT tunnel.
    H=$(env -u http_proxy -u https_proxy -u all_proxy curl -s --max-time 12 -x "http://u1:p1@127.0.0.1:25444" -o /tmp/httpin -w "%{http_code} %{size_download}" "http://127.0.0.1:39182/")
    D=$(env -u http_proxy -u https_proxy -u all_proxy curl -s --max-time 12 -x "http://u1:p1@127.0.0.1:25444" -o /tmp/httpind -w "%{http_code} %{size_download}" "http://127.0.0.1:39181/")
    echo "RX(http-in/direct) $D md5=$(md5sum /tmp/httpind 2>/dev/null|cut -c1-8)"
    echo "RX(http-in/get) $H md5=$(md5sum /tmp/httpin 2>/dev/null|cut -c1-8)"
    C=$(env -u http_proxy -u https_proxy -u all_proxy curl -s --max-time 12 -x "http://u1:p1@127.0.0.1:25444" --proxytunnel -o /tmp/httpin2 -w "%{http_code} %{size_download}" "http://127.0.0.1:39182/")
    echo "RX(http-in/connect) $C md5=$(md5sum /tmp/httpin2 2>/dev/null|cut -c1-8)"
    A=$(env -u http_proxy -u https_proxy -u all_proxy curl -s --max-time 12 -x "http://127.0.0.1:25444" -o /dev/null -w "%{http_code}" "http://127.0.0.1:39182/")
    echo "RX(http-in/noauth) $A"
    # Balancer: 10 requests through one rule, selector must serve both outbounds.
    for i in $(seq 1 10); do env -u http_proxy -u https_proxy -u all_proxy curl -s --max-time 10 -x socks5h://127.0.0.1:25443 -o /dev/null "http://127.0.0.1:39182/"; done
    sleep 1
    BAL=$(env -u http_proxy -u https_proxy -u all_proxy ./bin/xray api statsquery -s 127.0.0.1:10087 -pattern "outbound>>>proxy-" 2>&1 | tr -d "\n ")
    echo "RX->GOc(balancer) $BAL" | cut -c1-160
    sleep 1
    env -u http_proxy -u https_proxy -u all_proxy ./bin/xray api statsquery -s 127.0.0.1:10086 -pattern "outbound>>>proxy" 2>&1 | tr -d "\n " | sed "s/^/RX->GOc(stats\/query) /" | cut -c1-120
    echo
    ;;
  test9)
    PX="env -u http_proxy -u https_proxy -u all_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u no_proxy -u NO_PROXY"
    echo "-- fallback matrix: official server side"
    python3 e2e/fbtest.py go
    echo "-- fallback matrix: rxray server side"
    python3 e2e/fbtest.py rx
    U9="http://127.0.0.1:39182/"
    for pair in "25580:RX(vless-over-fb-path)" "25581:RX(vless-over-fb-alpn)"; do
      port=${pair%%:*}; label=${pair#*:}
      r=$($PX curl -s --max-time 12 -x "socks5h://127.0.0.1:$port" -o /tmp/fb9 -w "%{http_code} %{size_download}" "$U9")
      echo "$label $r md5=$(md5sum /tmp/fb9 2>/dev/null|cut -c1-8)"
    done
    ;;

  test14)
    fuser -k 24444/tcp 24560/tcp 24561/tcp 25620/tcp 2>/dev/null; sleep 1
    launch go-client-vision $BIN run -c configs/go-client-vision.json
    launch go-client-vision-to-rx $BIN run -c configs/go-client-vision-to-rx.json
    launch rx-client-vision-to-go $RX run -c configs/rx-client-vision-to-go.json
    launch rx-client-vision-to-rx $RX run -c configs/rx-client-vision-to-rx.json
    sleep 2
    want=$(md5sum big/tenmb.bin | cut -c1-32)
    echo "want md5=$want size=$(stat -c%s big/tenmb.bin)"
    for pair in "GOc->GOv:24444" "GOc->RXv:24560" "RXc->GOv:24561" "RXc->RXv:25620"; do
      label=${pair%%:*}; port=${pair##*:}
      t0=$(date +%s%N)
      r=$(timeout 90 $PX curl -sk --max-time 60 -x "socks5h://127.0.0.1:$port" -o "/tmp/v14-$port" -w '%{http_code} %{size_download}' "https://127.0.0.1:39189/big/tenmb.bin")
      t1=$(date +%s%N)
      got=$(md5sum "/tmp/v14-$port" 2>/dev/null | cut -c1-32)
      ms=$(( (t1 - t0) / 1000000 ))
      echo "$label $r md5=$got match=$([ "$got" = "$want" ] && echo yes || echo no) ${ms}ms"
    done
    echo "splice_direct_logs=$(grep -c 'vision direct copy engaged' logs/rx-client-vision-to-go.log logs/rx-client-vision-to-rx.log 2>/dev/null | awk -F: '{s+=$2} END{print s}')"
    ;;
  test13)
    PX="env -u http_proxy -u https_proxy -u all_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u no_proxy -u NO_PROXY"
    U13="http://127.0.0.1:39182/"
    for spec in "25610:rx-client-ss2022-eih-a" "25611:rx-client-ss2022-eih-b" "25612:rx-client-ss2022-eih-bad" "25613:rx-client-ss2022-eih-a-to-go"; do
      cport=${spec%%:*}; cname=${spec#*:}
      fuser -k ${cport}/tcp 2>/dev/null
      sleep 1
      launch "$cname" $RX run -c configs/$cname.json
      sleep 1
    done
    for pair in "25610:RXc(EIH pskA)->RXs:expect200" "25611:RXc(EIH pskB)->RXs:expect200" "25613:RXc(EIH pskA)->GOs:expect200" "25612:RXc(EIH unknown)->RXs:expect_fail"; do
      port=${pair%%:*}; rest=${pair#*:}; label=${rest%%:*}; mode=${rest##*:}
      ok=0; last=""
      for i in 1 2 3; do
        r=$($PX curl -s --max-time 10 -x "socks5h://127.0.0.1:$port" -o /tmp/m13 -w "%{http_code} %{size_download}" "$U13")
        [ "${r%% *}" = "200" ] && ok=$((ok+1))
        last=$r
      done
      if [ "$mode" = "expect200" ]; then
        echo "$label reqs=3 ok=$ok last=$last md5=$(md5sum /tmp/m13 2>/dev/null|cut -c1-8)"
      else
        echo "$label reqs=3 ok=$ok last=$last (expected 0 ok)"
      fi
    done
    echo "eih_user_lookup_errors=$(grep -c 'unknown EIH identity' logs/rx-server-ss2022-eih.log 2>/dev/null || true)"
    ;;

  test12)
    PX="env -u http_proxy -u https_proxy -u all_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u no_proxy -u NO_PROXY"
    U12="http://127.0.0.1:39182/"
    for spec in "25596:go-client-vmess-al-to-rx:$BIN" "25597:rx-client-vmess-al-to-go:$RX" "25598:rx-client-vmess-al-to-rx:$RX"; do
      cport=${spec%%:*}; rest=${spec#*:}; cname=${rest%%:*}; cbin=${rest##*:}
      fuser -k ${cport}/tcp 2>/dev/null
      sleep 1
      launch "$cname" $cbin run -c configs/$cname.json
      sleep 1
    done
    for pair in "25596:GOc(AuthLen)->RXs" "25597:RXc(AuthLen)->GOs" "25598:RXc(AuthLen)->RXs"; do
      port=${pair%%:*}; label=${pair#*:}
      ok=0
      for i in 1 2 3; do
        r=$($PX curl -s --max-time 12 -x "socks5h://127.0.0.1:$port" -o /tmp/m12 -w "%{http_code} %{size_download}" "$U12")
        [ "${r%% *}" = "200" ] && ok=$((ok+1))
        last=$r
      done
      echo "$label reqs=3 ok=$ok last=$last md5=$(md5sum /tmp/m12 2>/dev/null|cut -c1-8)"
    done
    ;;

  test11)
    PX="env -u http_proxy -u https_proxy -u all_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u no_proxy -u NO_PROXY"
    U10="http://127.0.0.1:39182/"
    fuser -k 25595/tcp 24760/tcp 2>/dev/null
    sleep 1
    rm -f /tmp/vmess_first.bin
    launch "vmess-tee" python3 e2e/vmess_tee.py 24760 127.0.0.1:24670 /tmp/vmess_first.bin
    launch "rx-client-vmess-replay" $RX run -c configs/rx-client-vmess-replay.json
    sleep 1
    dup0=$(grep -c 'duplicated session id' logs/rx-server-vmess.log 2>/dev/null || true); dup0=${dup0:-0}
    r=$($PX curl -s --max-time 12 -x "socks5h://127.0.0.1:25595" -o /tmp/m11 -w "%{http_code} %{size_download}" "$U10")
    echo "first request via tee: $r md5=$(md5sum /tmp/m11 2>/dev/null|cut -c1-8)"
    sleep 1
    python3 e2e/vmess_replay.py 127.0.0.1:24670 /tmp/vmess_first.bin
    echo "replay_exit=$?"
    sleep 1
    dup1=$(grep -c 'duplicated session id' logs/rx-server-vmess.log 2>/dev/null || true); dup1=${dup1:-0}
    echo "server dup_log_delta=$((dup1-dup0))"
    ;;

  test10)
    PX="env -u http_proxy -u https_proxy -u all_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u no_proxy -u NO_PROXY"
    U10="http://127.0.0.1:39182/"
    # Fresh clients so the mux worker delta is exactly 1 per direction.
    for spec in "25590:rx-client-vmess-mux-to-go:$RX" "25591:rx-client-vmess-mux-to-rx:$RX" "25498:go-client-vmess-mux-to-rx:$BIN"; do
      cport=${spec%%:*}; rest=${spec#*:}; cname=${rest%%:*}; cbin=${rest##*:}
      fuser -k ${cport}/tcp 2>/dev/null
      sleep 1
      launch "$cname" $cbin run -c configs/$cname.json
      sleep 1
    done
    for pair in "25590:RX(vmess-mux)->GOs:24671" "25591:RX(vmess-mux)->RXs:24670" "25498:GO(vmess-mux)->RXs:24670"; do
      port=${pair%%:*}; rest=${pair#*:}; label=${rest%%,*}
      label=$(echo "$rest" | sed 's/:.*//')
      target=${rest##*:}
      acc0=$(grep -c 'vmess mux transport accepted' logs/rx-server-vmess.log 2>/dev/null || echo 0)
      est0=$(ss -tn state established 2>/dev/null | grep -c ":$target" || true)
      ok=0
      for i in 1 2 3; do
        r=$($PX curl -s --max-time 12 -x "socks5h://127.0.0.1:$port" -o /tmp/m10 -w "%{http_code} %{size_download}" "$U10")
        [ "${r%% *}" = "200" ] && ok=$((ok+1))
        last=$r
      done
      sleep 1
      acc1=$(grep -c 'vmess mux transport accepted' logs/rx-server-vmess.log 2>/dev/null || echo 0)
      est1=$(ss -tn state established 2>/dev/null | grep -c ":$target" || true)
      echo "$label reqs=3 ok=$ok last=$last md5=$(md5sum /tmp/m10 2>/dev/null|cut -c1-8) mux_accepted_delta=$((acc1-acc0)) est_delta=$((est1-est0))"
    done
    ;;

esac
