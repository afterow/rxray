# DoH 端到端（h2 / h1.1 / 明文 / h3）

依赖：`target/debug/rxray`、`testenv/certs/h3.crt|h3.key`、Node（http2/https）、
`target/debug/examples/doh_h3_mock`（`cargo build --offline --example doh_h3_mock`）。

直接跑：

```bash
XRAY_LOCATION_ASSET=testenv/bin python3 testenv/doh/doh_e2e.py
```

脚本默认**自带**四个 mock（`DOH_NO_MOCK=1` 可关掉，自己起）：

- 8443 `mock_doh.js`（h2）
- 8444 `mock_doh_h1.js`（只 ALPN http/1.1）
- 8445 `mock_doh_http.js`（明文 http）
- 8446 `doh_h3_mock`（仓内 example，QUIC/h3）

三个 node mock 的 `DNS_UDP` 只能是**端口号**（脚本里 `Number(...)`）；h3 mock 吃 `host:port`，
脚本按各自要求分别传。

`ONLY=<n>` 跑单例。期望 SUMMARY：11 个 `ok`（1,2,3,10,11,7,8,9,12,13,14）+ 3 个 `err`
（4 缺 tlsConfig / 5 指定 `nextProtocol=[h3]` 但 URL 落在 h2-only 的 8443 / 6 `ftp://`）。
