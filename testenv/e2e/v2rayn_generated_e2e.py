#!/usr/bin/env python3
"""阶段 8 验收：用 v2rayN 自己的配置生成器导出 `ECoreType.xrayRust` 客户端配置，
再让 rxray 内核实跑（mixed 入站 + vless/reality/vision 出站 → 官方 Xray 服务端）。

前置：
  - `/home/user/v2rayN` 存在且 `~/.dotnet/dotnet` 可用（导出配置靠 ServiceLib.Tests 里的导出用例）；
  - 官方 Xray 服务端 `127.0.0.1:24443`（`testenv/configs/go-server-vision.json`）在跑。

用法：python3 testenv/v2rayn_generated_e2e.py
端口：mixed 12424（由 v2rayN 配置决定）、metrics 由生成配置决定、本地 HTTP 源 12425。
"""
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # 仓库根
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "target", "debug", "rxray")
V2RAYN = "/home/user/v2rayN"
DOTNET = os.path.expanduser("~/.dotnet/dotnet")
SERVER_PORT = 24443
MIXED_PORT = 12424
ORIGIN_PORT = 12425

results = []


def check(name, ok, detail=""):
    results.append((name, ok, detail))
    print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail else ""))


def wait_port(port, timeout=5.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), 0.2):
                return True
        except OSError:
            time.sleep(0.1)
    return False


def main():
    if not os.path.exists(BIN):
        print(f"missing binary: {BIN} (run cargo build first)")
        return 2
    if not os.path.exists(DOTNET) or not os.path.isdir(V2RAYN):
        print("dotnet 或 v2rayN 不可用，跳过（这条验收只能在有 v2rayN 仓的机器上跑）")
        return 0
    if not wait_port(SERVER_PORT, 1.0):
        print(f"官方 Xray 服务端 {SERVER_PORT} 未监听（先 testenv/run.sh up），跳过")
        return 0
    if wait_port(MIXED_PORT, 0.1):
        print(f"port {MIXED_PORT} already in use; stop the stale core first")
        return 2

    cfg_path = os.path.join(tempfile.mkdtemp(prefix="v2rayn-e2e-"), "client.json")
    env = dict(os.environ, DOTNET_CLI_TELEMETRY_OPTOUT="1", DOTNET_NOLOGO="1",
               RXRAY_E2E_CONFIG=cfg_path)
    gen = subprocess.run(
        [DOTNET, "test", f"{V2RAYN}/v2rayN/ServiceLib.Tests/ServiceLib.Tests.csproj",
         "--filter", "FullyQualifiedName~XrayRustConfigExportTests", "-v", "q"],
        capture_output=True, text=True, timeout=900, env=env, cwd=V2RAYN,
    )
    ok = os.path.exists(cfg_path)
    check("v2rayN 生成 xrayRust 客户端配置", ok, (gen.stdout or "")[-160:].strip().replace("\n", " "))
    if not ok:
        return 1

    cfg = json.load(open(cfg_path))
    check("配置里 socks 侧是 mixed 入站", cfg["inbounds"][0]["protocol"] == "mixed", cfg["inbounds"][0]["protocol"])
    proxy = next(o for o in cfg["outbounds"] if o["tag"] == "proxy")
    check("proxy 出站走 vless+reality+vision（扁平 settings）",
          proxy["protocol"] == "vless"
          and proxy["streamSettings"]["security"] == "reality"
          and proxy["settings"].get("flow") == "xtls-rprx-vision"
          and "vnext" not in proxy["settings"],
          json.dumps(proxy["settings"], ensure_ascii=False)[:120])
    check("带 stats/metrics/policy.system", all(k in cfg for k in ("stats", "metrics", "policy")), "")
    metrics_port = int(cfg["metrics"]["listen"].rsplit(":", 1)[1])

    origin = subprocess.Popen([sys.executable, "-m", "http.server", str(ORIGIN_PORT), "--bind", "127.0.0.1"],
                              cwd=os.path.dirname(cfg_path), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    proc = subprocess.Popen([BIN, "run", "-c", cfg_path], cwd=os.path.dirname(cfg_path),
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        check("origin http up", wait_port(ORIGIN_PORT, 3.0))
        check("mixed inbound up", wait_port(MIXED_PORT))
        check("metrics endpoint up", wait_port(metrics_port))

        socks = subprocess.run(
            ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}",
             "--socks5-hostname", f"127.0.0.1:{MIXED_PORT}", "--noproxy", "",
             f"http://127.0.0.1:{ORIGIN_PORT}/"],
            capture_output=True, text=True, timeout=20,
        )
        check("mixed/SOCKS5 经 vless+reality 取回 200", socks.stdout.strip() == "200", socks.stdout.strip())

        http = subprocess.run(
            ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--noproxy", "",
             "-x", f"http://127.0.0.1:{MIXED_PORT}", f"http://127.0.0.1:{ORIGIN_PORT}/"],
            capture_output=True, text=True, timeout=20,
        )
        check("mixed/HTTP 经 vless+reality 取回 200", http.stdout.strip() == "200", http.stdout.strip())

        body = ""
        for _ in range(10):
            with urllib.request.urlopen(f"http://127.0.0.1:{metrics_port}/debug/vars", timeout=5) as r:
                body = r.read().decode()
            doc = json.loads(body)
            out = doc.get("stats", {}).get("outbound", {})
            if out:
                break
            time.sleep(0.3)
        out = json.loads(body).get("stats", {}).get("outbound", {})
        check("统计记在 outbound.proxy（v2rayN 只认 proxy 前缀）",
              (out.get("proxy") or {}).get("downlink", 0) > 0, json.dumps(out, ensure_ascii=False)[:120])
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        origin.terminate()
        try:
            origin.wait(timeout=5)
        except subprocess.TimeoutExpired:
            origin.kill()

    fails = [r for r in results if not r[1]]
    print(f"\nSUMMARY: {len(results) - len(fails)} passed, {len(fails)} failed")
    for name, _, detail in fails:
        print(f"  FAILED {name} {detail}")
    return 0 if not fails else 1


if __name__ == "__main__":
    sys.exit(main())
