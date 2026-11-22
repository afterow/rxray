# rxray — Rust 自研 Xray 兼容内核（客户端/服务端）

独立仓库，不影响 `v2rayN` 主项目。目标：用自写 Rust 实现官方 Go 版 Xray 的可观察行为（配置兼容、协议互通），而不是包装官方二进制。

## 当前进度（2026-11-22）

| 能力 | 状态 | 证据 |
|---|---|---|
| Xray JSON 配置解析（socks 入站 / vless 出站 / tcp / reality） | ✅ | `src/config.rs` |
| SOCKS5 入站（CONNECT，域名/IPv4/IPv6） | ✅ | `src/socks.rs` |
| VLESS 出站请求头（version/uuid/addon/command/port/地址） | ✅ | `src/vless.rs` |
| **自写 TLS 1.3 客户端**（ClientHello 构造、X25519、HKDF 密钥调度、Finished 校验、AES-128-GCM 记录层） | ✅ | `src/tls13.rs` |
| **REALITY 客户端**（session_id 密封：HKDF-SHA256 + AES-256-GCM，AAD=零化 session_id 的 ClientHello） | ✅ | `src/tls13.rs` |
| Vision（`xtls-rprx-vision`） | △ 兼容模式：忽略 flow，按普通 VLESS 发送（官方服务端接受） | 实测 200 |
| REALITY 服务端（校验 session_id、伪装证书、转发未认证流量到 dest） | ⬜ 未实现 | 下一步 |
| XHTTP / WS / gRPC 传输 | ⬜ 未实现 | 后续 |
| 统计 API / 路由 / DNS | ⬜ 未实现 | 后续 |

## 已验证的互通（官方 Xray 26.11.9 作服务端）

```
REALITY + Vision 服务端 127.0.0.1:24443
  └─ 官方 xray 客户端   200 / 740 B  md5 2a3f1989e72d749472433bd1c1716a77
  └─ rxray 客户端       200 / 740 B  md5 2a3f1989e72d749472433bd1c1716a77
```

说明：`md5` 一致即证明不是「连上了但回落到别的路径」，而是真的经 REALITY/VLESS 隧道拿到同一份内容。

## 构建与运行

```bash
cargo build --release
./target/release/rxray run -c examples/client-reality-vision.json
curl -x socks5h://127.0.0.1:10808 http://127.0.0.1:39181/
```

配置与 v2rayN 生成的 Xray JSON 同构（`inbounds` + `outbounds` + `streamSettings.realitySettings`）。

## 实现要点（与官方源码对齐）

1. **ClientHello 的 session_id**：`[ver_x, ver_y, ver_z, 0, ts(4, BE), shortId(8), 0...]`，前 16 字节作为明文。
2. **authKey**：`HKDF-SHA256(ECDH(eph_client, server_static_pub), salt=client_random[:20], info="REALITY")`，32 字节。
3. **密封**：AES-256-GCM，nonce = `client_random[20..32]`，AAD = 零化 session_id 后的完整 ClientHello 握手消息，输出 16+16 字节覆盖 session_id。
4. **TLS 1.3 密钥调度**：early_secret = HKDF-Extract(zeros32, zeros32)，handshake_secret = Extract(DeriveSecret(early,"derived"), ECDHE)，`c hs traffic`/`s hs traffic` → `key`/`iv`（AES-128-GCM），Finished = HMAC(finished_key, transcript)。
5. 客户端在 ServerHello 后校验 cipher（仅支持 0x1301）、解析 key_share，校验 server Finished 后才发 client Finished。

## 已知限制（不藏着）

- 只实现 TLS_AES_128_GCM_SHA256；服务端若选 1302/1303 会直接报错。
- 不校验服务端证书链，也未做 REALITY 的 ed25519/HMAC 证书校验（官方客户端会校验；本客户端当前只完成会话密钥与隧道）。
- Vision 未实现 padding/流控，属兼容模式。
- 无 WS/XHTTP/H2。
- 服务端尚未实现。

## 路线

1. REALITY 服务端（session_id 校验、ed25519 证书 + HMAC 签名、dest 回退）。
2. Vision 真实实现（padding、early data 语义）。
3. XHTTP（h2 + xmux + packet-up/stream-up）。
4. 与 v2rayN 的适配器（`ECoreType.xrayRust`，`run -config {0}`），保留官方兜底。
