# DoH 端到端（h2 / h1.1 / 明文 / h3）

依赖：`target/debug/rxray`、`testenv/certs/h3.crt|h3.key`、Node（http2/https）、本机 xdns 服务端
（默认 UDP 39645，`XRAY_LOCATION_ASSET=testenv/bin` 起 `rxray run -c ...`）。

```bash
# 1) 起三个 mock（端口与 doh_e2e.py 默认一致）
DOH_PORT=8443 node testenv/doh/mock_doh.js &        # h2
DOH_PORT=8444 node testenv/doh/mock_doh_h1.js &     # 只 ALPN http/1.1
DOH_PORT=8445 node testenv/doh/mock_doh_http.js &   # 明文 http
# 2) 起 h3 mock（进程外；DOH_PORT=8446）
cargo build --offline --example doh_h3_mock
DOH_PORT=8446 DNS_UDP=127.0.0.1:39645 ./target/debug/examples/doh_h3_mock &
# 3) 全量 14 例（ONLY=<n> 跑单例）
python3 testenv/doh/doh_e2e.py
```

期望 SUMMARY：11 个 `ok`（1,2,3,10,11,7,8,9,12,13,14）+ 3 个 `err`
（4 缺 tlsConfig / 5 h3 端口无服务端 / 6 `ftp://`）。
