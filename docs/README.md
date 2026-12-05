# docs

两类内容，用途不同，别混着读。

## self-hosted-xray-rust/ —— 自研内核文档

阶段 0 能力审计的留存，回答「官方有什么、我们覆盖到哪」。**权威口径只有两份**：

| 文档 | 内容 |
|---|---|
| [COMPATIBILITY.md](self-hosted-xray-rust/COMPATIBILITY.md) | 当前兼容矩阵与缺口清单，与 `KNOWN-DIFF.md` 冲突时以其为准 |
| [KNOWN-DIFF.md](../KNOWN-DIFF.md)（仓库根） | 逐条差异台账与取证依据 |

其余文档的职责：

- [FEATURE_INVENTORY.md](self-hosted-xray-rust/FEATURE_INVENTORY.md)：官方功能穷举
- [PROTOCOL_MATRIX.md](self-hosted-xray-rust/PROTOCOL_MATRIX.md) / [CONFIG_MATRIX.md](self-hosted-xray-rust/CONFIG_MATRIX.md) / [ERROR_MATRIX.md](self-hosted-xray-rust/ERROR_MATRIX.md)：协议、配置、错误三条矩阵
- [TEST_MATRIX.md](self-hosted-xray-rust/TEST_MATRIX.md)：门禁规模与用例分布
- [FIDELITY_LEVELS.md](self-hosted-xray-rust/FIDELITY_LEVELS.md)：保真等级定义
- [UNCOVERED.md](self-hosted-xray-rust/UNCOVERED.md)：明确不做的部分
- [API.md](self-hosted-xray-rust/API.md) / [API_INVENTORY.md](self-hosted-xray-rust/API_INVENTORY.md)：控制面 API
- [VERSION_MATRIX.md](self-hosted-xray-rust/VERSION_MATRIX.md)：上游版本与基线对应
- [MIGRATION.md](self-hosted-xray-rust/MIGRATION.md) / [ROADMAP.md](self-hosted-xray-rust/ROADMAP.md) / [RUST_ANYTHING_INTEGRATION.md](self-hosted-xray-rust/RUST_ANYTHING_INTEGRATION.md)：迁移、路线图、与 rust-anything 的对接

这些文档停在阶段 0 审计的批次，不逐批刷新；正文顶部有统一横幅标注基线批次。

## xray-docs-next/ —— 官方文档快照

官方文档站的中英俄快照，用于查字段语义、确认默认值与错误文案出处。只读参考，不参与构建，也不要往里面改内容。