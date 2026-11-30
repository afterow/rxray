#!/usr/bin/env bash
# 回放对照：官方录制基线 vs 自研二进制（CI 阶段）
set -euo pipefail
export PATH="/home/user/.cargo/bin:/home/user/.local/bin:$PATH"
export XRAY_LOCATION_ASSET="/home/user/rxray/testenv/bin"
cd /home/user/rxray && cargo build --release
cd /home/user/ra-xray
rust-anything app replay . --build /home/user/rxray/target/release/rxray
