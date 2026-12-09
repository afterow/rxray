# docs

两类东西：官方文档快照用来查字段语义，工程备注记录踩过的坑。

## xray-docs-next/ —— 官方文档快照

来自 <https://github.com/XTLS/Xray-docs-next/tree/main/docs>，保留中英俄三语的 Markdown 原文。

- 只读参考，不参与构建
- 不要往里面改内容；要对照新版本就整体换快照
- 快照基线版本记录在仓库根 `README.md` 的「上游与许可」一节

## engineering-notes.md —— 工程备注

README 放不下的细节：e2e 并行时端口怎么隔开、流量统计口径、API 动态用户的语义、以及几处容易记错的行为差异。改对应模块之前先扫一眼。
