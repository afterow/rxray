#!/usr/bin/env python3
"""8-a 契约端到端测试：CLI（run/-test/version/help/legacy/api）+ metrics /debug/vars。

用法：python3 testenv/cli_contract.py [workdir]
端口：socks 39088、metrics 10085、api 10086、本地 HTTP 源 39089。
"""
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # 仓库根
BIN = os.path.join(ROOT, "target", "debug", "rxray")

SOCKS_PORT = 39088
METRICS_PORT = 12085
API_PORT = 12086
ORIGIN_PORT = 39089

results = []


def check(name, ok, detail=""):
    results.append((name, ok, detail))
    print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail else ""))


def run_cmd(args, cwd=None, timeout=20):
    p = subprocess.run([BIN] + args, cwd=cwd, capture_output=True, text=True, timeout=timeout)
    return p.returncode, p.stdout, p.stderr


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


def main():
    workdir = sys.argv[1] if len(sys.argv) > 1 else tempfile.mkdtemp(prefix="8a-cli-")
    os.makedirs(workdir, exist_ok=True)
    if not os.path.exists(BIN):
        print(f"missing binary: {BIN} (run cargo build first)")
        return 2
    # A leftover listener would silently serve the wrong origin/core and the
    # assertions would pass against someone else's process.
    for port in (SOCKS_PORT, METRICS_PORT, API_PORT, ORIGIN_PORT):
        if wait_port(port, 0.1):
            print(f"port {port} already in use; stop the stale process first")
            return 2

    # ---- CLI: version / help --------------------------------------------
    rc, out, err = run_cmd(["version"])
    check("version exits 0", rc == 0, f"rc={rc}")
    check("version line starts with Xray", out.strip().startswith("Xray "), out.strip()[:60])
    check("version line carries semver", "0.1.0" in out, "")
    check("version carries compat version 26.11.9", "Xray 26.11.9" in out, out.strip()[:40])
    check("version prints official two-line banner", len(out.strip().splitlines()) == 2, "")
    check("version second line is tagline", "A unified platform for anti-censorship." in out, "")

    rc, out, _ = run_cmd(["help"])
    check("help exits 0", rc == 0)
    check("help mentions run/version/api", all(k in out for k in ("run", "version", "api")), "")
    check("help uses official Go-style header", "Usage:" in out and "The commands are:" in out, "")
    check("help footer points to help <command>", 'help <command>" for more information' in out, "")

    # ---- CLI: -test -----------------------------------------------------
    good = os.path.join(workdir, "good.json")
    with open(good, "w") as f:
        json.dump(
            {
                "inbounds": [{"protocol": "socks", "port": SOCKS_PORT, "listen": "127.0.0.1", "tag": "socks-in", "settings": {"auth": "noauth"}}],
                "outbounds": [{"protocol": "freedom", "tag": "direct"}],
                "metrics": {"listen": f"127.0.0.1:{METRICS_PORT}"},
                "api": {"tag": "api", "services": ["StatsService"], "listen": f"127.0.0.1:{API_PORT}"},
                "stats": {},
                "policy": {"system": {"statsOutboundUplink": True, "statsOutboundDownlink": True}},
            },
            f,
        )
    rc, out, err = run_cmd(["run", "-test", "-c", good])
    check("run -test good rc=0", rc == 0, f"rc={rc} {err.strip()[:60]}")
    check("run -test prints version banner first", out.strip().splitlines()[0].startswith("Xray "), out.strip()[:40])
    check("run -test prints serial Reading config line", "[Info] infra/conf/serial: Reading config:" in out, "")
    check("run -test prints Configuration OK.", "Configuration OK." in out, out.strip()[:60])
    check("run -test ends with Configuration OK.", out.strip().endswith("Configuration OK."), out.strip()[-40:])

    # 官方 26.11.9 对空配置（无入站无出站）同样报 Configuration OK（rc=0），
    # 这里跟随官方：不再把「空配置」当作错误。
    empty = os.path.join(workdir, "empty.json")
    with open(empty, "w") as f:
        f.write('{"inbounds": [], "outbounds": []}')
    rc, out, _ = run_cmd(["run", "-test", "-c", empty])
    check("run -test empty rc=0", rc == 0, f"rc={rc}")
    check("run -test empty says Configuration OK.", "Configuration OK." in out, out.strip()[:60])

    malformed = os.path.join(workdir, "malformed.json")
    with open(malformed, "w") as f:
        f.write("{not json")
    rc, out, _ = run_cmd(["run", "-test", "-c", malformed])
    check("malformed json rc=23", rc == 23, f"rc={rc}")

    # legacy form: `rxray -test -c file` (no subcommand)
    rc, out, _ = run_cmd(["-test", "-c", good])
    check("legacy -test rc=0", rc == 0, f"rc={rc}")

    # ---- runtime: metrics + socks traffic + api CLI ---------------------
    origin = subprocess.Popen(
        [sys.executable, "-m", "http.server", str(ORIGIN_PORT), "--bind", "127.0.0.1"],
        cwd=workdir,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    proc = subprocess.Popen(
        [BIN, "run", "-c", good],
        cwd=workdir,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        # The origin is a separate process; if its bind failed every curl would
        # return 000 and the counter assertions would look like core breakage.
        check("origin http up", wait_port(ORIGIN_PORT, 3.0), f"port {ORIGIN_PORT}")
        check("socks inbound up", wait_port(SOCKS_PORT), f"port {SOCKS_PORT}")
        check("metrics endpoint up", wait_port(METRICS_PORT), f"port {METRICS_PORT}")
        check("stats api up", wait_port(API_PORT), f"port {API_PORT}")
        if not (wait_port(METRICS_PORT, 0.1) and wait_port(API_PORT, 0.1)):
            print("（端口未起，跳过后面的 metrics/api 用例）")
        else:
            # generate real traffic through the socks inbound
            payload = os.path.join(workdir, "payload.bin")
            with open(payload, "wb") as f:
                f.write(b"x" * 4096)
            rc = subprocess.run(
                [
                    "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}",
                    "--socks5-hostname", f"127.0.0.1:{SOCKS_PORT}",
                    # curl honours no_proxy even for SOCKS; the VM sets
                    # no_proxy=127.0.0.1, which would bypass the core silently.
                    "--noproxy", "",
                    f"http://127.0.0.1:{ORIGIN_PORT}/payload.bin",
                ],
                capture_output=True, text=True, timeout=20,
            )
            check("socks fetch 200", rc.stdout.strip() == "200", rc.stdout.strip())

            status, body = http_get(f"http://127.0.0.1:{METRICS_PORT}/debug/vars")
            check("/debug/vars 200", status == 200, f"status={status}")
            doc = json.loads(body)
            out_bucket = doc.get("stats", {}).get("outbound", {})
            check("stats has inbound/outbound/user buckets",
                  all(k in doc.get("stats", {}) for k in ("inbound", "outbound", "user")), "")
            direct = out_bucket.get("direct")
            check("outbound 'direct' counter present", direct is not None, str(sorted(out_bucket)))
            if direct:
                check("uplink/downlink are numbers with traffic",
                      isinstance(direct.get("uplink"), int) and isinstance(direct.get("downlink"), int)
                      and direct["uplink"] > 0 and direct["downlink"] >= 4096,
                      f"{direct}")

            # unknown path -> 404 like http.DefaultServeMux
            try:
                s404, _ = http_get(f"http://127.0.0.1:{METRICS_PORT}/nope")
                check("/nope 404", s404 == 404, f"status={s404}")
            except urllib.error.HTTPError as e:
                check("/nope 404", e.code == 404, f"status={e.code}")

            # api CLI against the gRPC StatsService
            rc, out, err = run_cmd(["api", "statsquery", f"--server=127.0.0.1:{API_PORT}", "-pattern", "outbound>>>direct"])
            check("api statsquery rc=0", rc == 0, f"rc={rc} {err.strip()[:80]}")
            try:
                q = json.loads(out)
                stats = q.get("stat", [])
                names = [s.get("name") for s in stats]
                check("api statsquery returns stat entries", bool(stats), str(names)[:80])
                check("api statsquery sees direct uplink",
                      any(n.endswith("outbound>>>direct>>>traffic>>>uplink") and s.get("value", 0) > 0
                          for n, s in zip(names, stats)), str(stats)[:100])
            except json.JSONDecodeError:
                check("api statsquery output is json", False, out[:60])

            rc, out, _ = run_cmd(["api", "stats", f"--server=127.0.0.1:{API_PORT}",
                                  "-name=outbound>>>direct>>>traffic>>>uplink"])
            check("api stats rc=0", rc == 0, f"rc={rc}")
            try:
                g = json.loads(out)
                check("api stats returns name/value", g.get("stat", {}).get("name") == "outbound>>>direct>>>traffic>>>uplink",
                      str(g)[:80])
            except json.JSONDecodeError:
                check("api stats output is json", False, out[:60])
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
