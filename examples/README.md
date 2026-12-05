# examples

可直接运行的示例，以及只服务于 e2e 的 cargo example。

| 文件 | 用途 |
|---|---|
| [client-reality-vision.json](client-reality-vision.json) | 客户端最小可用配置：VLESS + REALITY + Vision，改 `address` / `id` / `publicKey` 即可用 |
| [server-reality-vision.json](server-reality-vision.json) | 与服务端配对的配置：REALITY 入站，含 `dest` 与短 ID |
| [doh_h3_mock.rs](doh_h3_mock.rs) | DoH over HTTP/3 的 mock 服务，仅 e2e 使用，不进 `rxray` 二进制 |

```bash
cargo run -c examples/client-reality-vision.json      # 客户端
cargo run -test -c examples/server-reality-vision.json # 只校验配置，不启动
cargo build --example doh_h3_mock                      # 构建 e2e 用的 mock
```

`doh_h3_mock.rs` 必须留在 `examples/` 根目录，cargo 只在该层识别 example。

更多按场景分类的配置在 [../testenv/configs/](../testenv/configs/)。