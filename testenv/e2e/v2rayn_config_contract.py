#!/usr/bin/env python3
"""8-b 契约：rxray 必须能吃下 v2rayN 实际生成的 Xray 配置（stats/metrics/policy + 常见段），
并让 `outbound>>>proxy>>>traffic` 计数可读，v2rayN 的 StatisticsXrayService 只认 `proxy` 前缀与 `direct`。

用法：python3 testenv/v2rayn_config_contract.py
端口：socks 12422、metrics 12087、本地 HTTP 源 12423。
"""
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # 仓库根
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "target", "debug", "rxray")

SOCKS_PORT = 12422
METRICS_PORT = 12087
ORIGIN_PORT = 12423

results = []


def check(name, ok, detail=""):
    results.append((name, ok, detail))
    print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail else ""))


def http_get(url, timeout=5):
    with urllib.request.urlopen(url, timeout=timeout) as r:
        return r.status, r.read().decode("utf-8", "replace")


def wait_port(port, timeout=5.0):
    import socket
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), 0.2):
                return True
        except OSError:
            time.sleep(0.1)
    return False


def v2rayn_style_config():
    """按 v2rayN 的生成形状写：log/dns/sniffing/allocate/routing.domainMatcher/
    stats+metrics+policy.system，outbound tag 固定 proxy/direct/block。"""
    return {
        "log": {"loglevel": "warning", "access": "none", "error": "none", "dnsLog": False},
        "dns": {"servers": ["1.1.1.1", "8.8.8.8"], "queryStrategy": "UseIP", "tag": "dns_inbound"},
        "inbounds": [
            {
                "tag": "socks",
                "listen": "127.0.0.1",
                "port": SOCKS_PORT,
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": True},
                "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"], "routeOnly": False},
                "allocate": {"strategy": "none", "refresh": 5, "concurrency": 3},
            }
        ],
        "outbounds": [
            {"tag": "proxy", "protocol": "freedom", "settings": {}},
            {"tag": "direct", "protocol": "freedom", "settings": {}},
            {"tag": "block", "protocol": "blackhole", "settings": {}},
        ],
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "domainMatcher": "hybrid",
            "rules": [{"type": "field", "outboundTag": "block", "domain": ["domain:ads.example"]}],
        },
        "stats": {},
        "metrics": {"listen": f"127.0.0.1:{METRICS_PORT}"},
        "policy": {"system": {"statsOutboundUplink": True, "statsOutboundDownlink": True}},
    }


def main():
    workdir = sys.argv[1] if len(sys.argv) > 1 else tempfile.mkdtemp(prefix="8b-v2rayn-")
    os.makedirs(workdir, exist_ok=True)
    if not os.path.exists(BIN):
        print(f"missing binary: {BIN} (run cargo build first)")
        return 2
    for port in (SOCKS_PORT, METRICS_PORT, ORIGIN_PORT):
        if wait_port(port, 0.1):
            print(f"port {port} already in use; stop the stale process first")
            return 2

    cfg = os.path.join(workdir, "v2rayn-style.json")
    with open(cfg, "w") as f:
        json.dump(v2rayn_style_config(), f)

    # 1) v2rayN 形状的配置必须过 -test（v2rayN 侧不调 -test，但配置本身要合法）
    p = subprocess.run([BIN, "run", "-test", "-c", cfg], capture_output=True, text=True, timeout=20)
    check("v2rayn-style config passes -test", p.returncode == 0 and "Configuration OK." in p.stdout,
          f"rc={p.returncode} {p.stdout.strip()[:80]} {p.stderr.strip()[:80]}")

    # 2) 起内核 + 本地源，走 socks 打真实流量
    origin = subprocess.Popen(
        [sys.executable, "-m", "http.server", str(ORIGIN_PORT), "--bind", "127.0.0.1"],
        cwd=workdir, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    proc = subprocess.Popen([BIN, "run", "-c", cfg], cwd=workdir,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        check("origin http up", wait_port(ORIGIN_PORT, 3.0))
        check("socks inbound up", wait_port(SOCKS_PORT))
        check("metrics endpoint up", wait_port(METRICS_PORT))

        payload = os.path.join(workdir, "payload.bin")
        with open(payload, "wb") as f:
            f.write(b"y" * 8192)
        rc = subprocess.run(
            ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}",
             "--socks5-hostname", f"127.0.0.1:{SOCKS_PORT}", "--noproxy", "",
             f"http://127.0.0.1:{ORIGIN_PORT}/payload.bin"],
            capture_output=True, text=True, timeout=20,
        )
        check("socks fetch 200", rc.stdout.strip() == "200", rc.stdout.strip())

        status, body = http_get(f"http://127.0.0.1:{METRICS_PORT}/debug/vars")
        check("/debug/vars 200", status == 200, f"status={status}")
        doc = json.loads(body)
        out_bucket = doc.get("stats", {}).get("outbound", {})
        # Xray 的 expvar 计数是按需创建的：没流量的出站不出现。所以只校验
        # 「流量确实记到了 proxy 这个 tag 上」，而不是要求三个 tag 都在。
        check("counters recorded under the proxy tag", "proxy" in out_bucket, str(sorted(out_bucket)))
        check("no stray counters under unimplemented tags",
              set(out_bucket) <= {"proxy", "direct", "block"}, str(sorted(out_bucket)))
        proxy = out_bucket.get("proxy") or {}
        check("outbound proxy uplink/downlink counted (>0 / >=8192)",
              proxy.get("uplink", 0) > 0 and proxy.get("downlink", 0) >= 8192, str(proxy))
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
