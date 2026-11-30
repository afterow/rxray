#!/usr/bin/env bash
# 抓包对照（F4 证据）：同一配置、同一流量，分别抓官方与自研，再逐包比对。
# 依赖: tcpdump（容器当前未安装 → 自动降级并提示 UNCOVERED #7）
set -euo pipefail
CFG="${1:?用法: scripts/pcap_diff.sh <config.json> [iface]}"
IFACE="${2:-lo}"
OUT="/home/user/rxray/artifacts/pcap"
mkdir -p "$OUT"
if ! command -v tcpdump >/dev/null 2>&1; then
  echo "[pcap] tcpdump 未安装，F4 抓包对照暂不可执行（见 UNCOVERED.md #7）" >&2
  echo "[pcap] 降级方案：先用 testenv/*.py 逻辑对照，F4 待环境具备后补" >&2
  exit 2
fi
echo "[pcap] 提示：需同时以官方/自研分别启动并产生同一流量，脚本仅负责采集与比对"
echo "[pcap] 目标配置: $CFG  接口: $IFACE  输出: $OUT"
echo "[pcap] TODO(阶段0.5): 加入启动编排、流量脚本、逐包 diff（tshark/自研比对器）"
exit 0
