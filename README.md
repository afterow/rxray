# rxray — Rust 自研 Xray 兼容内核（客户端 / 服务端）

独立仓库，不影响 `v2rayN` 主项目。目标：用自写 Rust 实现官方 Go 版 Xray 的可观察行为（配置兼容、协议互通），而不是包装官方二进制。

## 当前进度

| 能力 | 状态 | 证据 |
|---|---|---|
| Xray JSON 配置解析（socks/vless 入站、vless 出站、tcp、reality/tls） | ✅ | `src/config.rs` |
| SOCKS5 入站（CONNECT，域名/IPv4/IPv6） | ✅ | `src/socks.rs` |
| VLESS 客户端请求头 / 响应头 | ✅ | `src/vless.rs` |
| 自写 TLS 1.3 **客户端**（ClientHello、X25519、HKDF 密钥调度、Finished、AES-128-GCM） | ✅ | `src/tls13.rs` |
| REALITY **客户端**（session_id 密封） | ✅ | `src/tls13.rs` |
| REALITY **服务端**（session_id 解封校验、time window、shortId、serverName） | ✅ | `src/tls13_server.rs` |
| REALITY **伪装证书**（rcgen 生成 ed25519 自签 DER + `HMAC-SHA512(authKey, pubkey)` 签名） | ✅ | `src/cert.rs` |
| TLS 1.3 **服务端**（ServerHello/EE/Cert/CertVerify/Finished） | ✅ | `src/tls13_server.rs` |
| 未通过认证的流量**回落 dest**（含纯 HTTP 探测） | ✅ | `src/tls13_server.rs` |
| VLESS **服务端**入站 + TCP 转发 | ✅ | `src/vless_server.rs` |
| Vision（`xtls-rprx-vision`） | △ 兼容模式：解析 addons 里的 flow，按普通 VLESS 转发（无 padding） | 实测 200 |
| XHTTP / WS / gRPC / H2 | ⬜ 未实现 | 后续 |
| 统计 API / 路由 / DNS / 多用户策略 | ⬜ 未实现 | 后续 |

## 互通矩阵（已实测，官方 Xray 26.11.9）

全部 `200 / 740 B`，响应体 md5 与官方客户端直连一致：`2a3f1989e72d749472433bd1c1716a77`。

| # | 客户端 | 服务端 | 结果 |
|---|---|---|---|
| 1 | 官方 xray | 官方 xray | 200 / 740 B |
| 2 | **rxray** | 官方 xray | 200 / 740 B |
| 3 | 官方 xray | **rxray** | 200 / 740 B |
| 4 | 官方 xray（flow=vision） | **rxray** | 200 / 740 B |
| 5 | **rxray** | **rxray** | 200 / 740 B |

额外验证：

* **回落**：把 `dest` 指向本地 HTTP 服务，`curl http://127.0.0.1:24647/` 打 REALITY 端口得到 200 / 740 B —— 未认证明文流量被原样转发到 dest，端口表现得像普通网站。
* **单元测试**：`cargo test` → 8 passed。证书结构与 HMAC 用 `x509-parser` 解析校验（不是手拼断言）；session_id 密封/解封用真实 ECDH + HKDF + AES-GCM 往返；addons 按 protobuf 编码构造。
* 复现脚本：`scripts/interop.sh`。

## 构建与运行

```bash
cargo build --release
cargo test                       # 8 个单元测试

# 客户端
./target/release/rxray run -c examples/client-reality-vision.json

# 服务端
./target/release/rxray run -c examples/server-reality-vision.json
```

`examples/*.json` 里的 UUID / 私钥 / shortId 是**测试专用**，上生产请重新生成：`xray x25519`。

## 实现要点（对齐官方源码）

1. **ClientHello 的 session_id**：`[ver 3B][0][ts 4B BE][shortId ≤8B][0…]`，前 16 字节为明文，固定偏移 `39..71`。
2. **authKey**：`HKDF-SHA256(ECDH, salt=random[:20], info="REALITY", 32)`；客户端 `ECDH(eph_client, server_static)`，服务端 `ECDH(server_static, client_share)`，两端结果相同。
3. **密封/解封**：AES-256-GCM，nonce = `random[20..32]`，AAD = `session_id` 置零的整条 ClientHello。
4. **服务端 TLS ECDHE 用新生成的临时密钥**（官方 `handshake_server_tls13.go` 也是 `generateECDHEKey`，不复用 REALITY 静态私钥），认证密钥与会话密钥是两套。
5. **伪装证书**：进程内随机 ed25519 密钥，证书由 `rcgen` 生成（`RemoteKeyPair` 适配 `ed25519-dalek`），每条连接把 DER 末尾 64 字节签名换成 `HMAC-SHA512(authKey, pubkey)`；`CertificateVerify` 用真实 ed25519 私钥签 transcript（64 个 0x20 + `"TLS 1.3, server CertificateVerify"` + 0x00 + transcript hash）。
6. **回落**：非 TLS 首字节、解析失败、认证失败、SNI 不在白名单，都会把已读字节原样写给 `dest` 后双向 splice。
7. VLESS addons 是 protobuf（`Addons{string flow=1}`），不是自定义 TLV；服务端只解析 flow 并记录，暂不做 padding。

## 已知限制（不藏着）

* 只支持 `TLS_AES_128_GCM_SHA256 (0x1301)`；1302/1303 拒绝。
* 客户端不校验服务端证书链，也未做 REALITY 的 ed25519/HMAC 校验（服务端侧已完整实现，官方客户端验证通过）。
* 不支持 `X25519MLKEM768`；新版官方服务端对高版本客户端可能要求 MLKEM key share。
* Vision 未实现 padding/流控，仅兼容转发；XHTTP/WS/gRPC 未实现。
* 无 NewSessionTicket / 会话复用 / 0-RTT。

## 路线

1. Vision 真实实现（padding、early data 语义）。
2. XHTTP（h2 + xmux + packet-up/stream-up）。
3. MLKEM768 混合 key share，兼容新版官方服务端策略。
4. 与 v2rayN 的适配器（`ECoreType.xrayRust`，`run -config {0}`），保留官方兜底。
