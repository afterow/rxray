#!/usr/bin/env bash
# 录制官方行为基线（rust-anything），基线入库前请确认 oracle 版本未变。
# 用法: scripts/record-baseline.sh [--force]
set -euo pipefail
export PATH="/home/user/.cargo/bin:/home/user/.local/bin:$PATH"
export XRAY_LOCATION_ASSET="/home/user/rxray/testenv/bin"
ORACLE="/home/user/rxray/testenv/bin/xray"
CASES_REPO="/home/user/ra-xray"

VER="$("$ORACLE" version | head -1)"
echo "[baseline] oracle: $VER"
if [[ "${1:-}" != "--force" && -f "$CASES_REPO/rust/app-cases/BASELINE" ]]; then
  echo "[baseline] 已存在基线: $(cat "$CASES_REPO/rust/app-cases/BASELINE")；如需覆盖请加 --force"
  exit 0
fi
cd "$CASES_REPO"
rust-anything app record . -- "$ORACLE"
echo "$VER $(date -u +%FT%TZ)" > rust/app-cases/BASELINE
echo "[baseline] 完成，用例数: $(ls rust/app-cases | wc -l)"
