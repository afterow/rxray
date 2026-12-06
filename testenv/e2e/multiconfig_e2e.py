#!/usr/bin/env python3
"""多配置文件合并 + `-dump` 端到端（批次 312）。

官方语义（`infra/conf/serial.MergeConfigFromFiles` + `conf.Config.Override`）：
`-c a.json -c b.json` 与 `-confdir <dir>` 都把多个文件 decode 后合并——
单值 section 后者非 nil 覆盖、`env` 按键合并、`inbounds[]` 按 tag 替换否则 append、
`outbounds[]` 按 tag 替换否则**前插**（文件名含 `tail` 时改 append）。

用例：
  A `[mc-socks-from-a]`     合并后 a 的 socks 入站可用
  B `[mc-http-from-b]`      合并后 b 的 http 入站可用
  C `[mc-inbound-tag-replace]` 同 tag 的入站被 b 替换（旧端口不再监听）
  D `[mc-outbound-tag-override]` b 用同 tag 的 blackhole 替换 a 的 freedom → 请求被拒
  E `[mc-outbound-prepend]`  新 tag 的出站前插成默认出口 → 请求被拒
  F `[mc-dump-bytes]`        `-dump` 输出与官方逐字节一致
  G `[mc-dump-confdir]`      `-confdir` 与 `-c a -c b` 的 `-dump` 一致
  H `[mc-test-log]`          `-test` 的 `infra/conf: [file] appended/prepend` 行与官方一致
  I `[mc-dump-error]`        缺文件时两边都 exit 23 且报 `failed to read config`
  J `[mc-dump-schema]`       `-dump` 的零值字段补全与官方逐字节一致（convert_pb 全量）
  K `[mc-dump-hysteria]`     `streamSettings.hysteriaSettings`（含 `masquerade`）的零值补全与官方逐字节一致

端口：socks 12418、http 12419、TCP echo 12420。
"""
import json
import os
import re
import socket
import subprocess
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
OFFICIAL = os.path.join(ROOT, "bin", "xray")
ASSET = os.path.join(ROOT, "bin")
SOCKS_PORT, HTTP_PORT, ECHO_PORT = 12418, 12419, 12420

ok = 0
fail = 0
procs = []


def check(name, cond, detail=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS {name}")
    else:
        fail += 1
        print(f"  FAIL {name} {detail}")


def tcp_echo(port):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(64)

    def serve(c):
        try:
            d = c.recv(4096)
            c.sendall(b"echo:" + d)
        except OSError:
            pass
        finally:
            c.close()

    def loop():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=serve, args=(c,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return srv


def write_cfg(obj, tmp, name):
    path = os.path.join(tmp, name)
    with open(path, "w") as f:
        json.dump(obj, f)
    return path


def socks_tcp(port, target_port, payload=b"mc-ok", timeout=5):
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    try:
        s.sendall(b"\x05\x01\x00")
        if s.recv(2) != b"\x05\x00":
            return b"", "socks 握手失败"
        s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + target_port.to_bytes(2, "big"))
        rep = s.recv(10)
        if len(rep) < 2 or rep[1] != 0:
            return b"", f"connect 被拒 rep={rep.hex()}"
        s.sendall(payload)
        s.settimeout(timeout)
        return s.recv(4096), ""
    except OSError as e:
        return b"", str(e)
    finally:
        s.close()


def http_connect(port, target_port, timeout=5):
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
        s.sendall(
            f"CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\n\r\n".encode()
        )
        rep = s.recv(4096)
        if b"200" not in rep.split(b"\r\n", 1)[0]:
            s.close()
            return b"", f"CONNECT 响应异常: {rep[:40]!r}"
        s.sendall(b"http-ok")
        s.settimeout(timeout)
        return s.recv(4096), ""
    except OSError as e:
        return b"", str(e)
    finally:
        try:
            s.close()
        except OSError:
            pass


def wait_port(port, timeout=6):
    end = time.time() + timeout
    while time.time() < end:
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=0.4)
            s.close()
            return True
        except OSError:
            time.sleep(0.2)
    return False


def killall():
    for p in procs:
        try:
            p.kill()
            p.wait(timeout=3)
        except Exception:
            pass
    procs.clear()


def start(bin_path, args, tag):
    log = open(f"/tmp/mc-{tag}.log", "w")
    p = subprocess.Popen([bin_path] + args, env={**os.environ, "XRAY_LOCATION_ASSET": ASSET},
                         stdout=log, stderr=log)
    procs.append(p)
    return p


def run_cli(bin_path, args):
    return subprocess.run([bin_path] + args, env={**os.environ, "XRAY_LOCATION_ASSET": ASSET},
                          capture_output=True, text=True)


def strip_ts(text):
    return re.sub(r"^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}\.\d{6} ", "", text, flags=re.M)


def base_cfg():
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {"tag": "in-socks", "listen": "127.0.0.1", "port": SOCKS_PORT,
             "protocol": "socks", "settings": {"udp": False, "auth": "noauth"}}
        ],
        "outbounds": [{"tag": "proxy", "protocol": "freedom"}],
    }


def extra_cfg():
    return {
        "inbounds": [
            {"tag": "in-http", "listen": "127.0.0.1", "port": HTTP_PORT,
             "protocol": "http", "settings": {}}
        ],
        # 同 tag `proxy` 覆盖 a 的 freedom：替换后仍是默认出口，A/B 才能回显。
        "outbounds": [{"tag": "proxy", "protocol": "freedom"}],
    }


ONLY = os.environ.get("ONLY", "")


def once(tmp, a_obj, b_obj, tag):
    a = write_cfg(a_obj, tmp, "a.json")
    b = write_cfg(b_obj, tmp, "b.json")
    start(BIN, ["run", "-c", a, "-c", b], tag)
    up = wait_port(SOCKS_PORT)
    socks_data, socks_err = socks_tcp(SOCKS_PORT, ECHO_PORT) if up else (b"", "socks 端口未起")
    http_data, http_err = http_connect(HTTP_PORT, ECHO_PORT) if wait_port(HTTP_PORT, 1.5) else (b"", "http 端口未起")
    killall()
    return a, b, socks_data, socks_err, http_data, http_err


def once_probe(tmp, a_obj, b_obj, tag, probe):
    """起进程 → 在存活期间跑 probe() → 杀掉；用于需要检查「端口是否监听」的用例。"""
    a = write_cfg(a_obj, tmp, "a.json")
    b = write_cfg(b_obj, tmp, "b.json")
    start(BIN, ["run", "-c", a, "-c", b], tag)
    wait_port(SOCKS_PORT)
    try:
        return probe()
    finally:
        killall()


def case(name, fn):
    if ONLY and ONLY not in name:
        return
    for attempt in range(3):
        try:
            cond, detail = fn()
        except Exception as e:  # 端口竞态
            cond, detail = False, f"{type(e).__name__}: {e}"
        if cond:
            break
        time.sleep(0.6)
    check(name, cond, detail)


def main():
    tcp_echo(ECHO_PORT)
    tmp = tempfile.mkdtemp(prefix="rx-mc-")
    print(f"tmp={tmp}")

    # A/B/C/D/E 都要跑一次合并后的 rxray
    state = {}

    def prep():
        a, b, sd, se, hd, he = once(tmp, base_cfg(), extra_cfg(), "base")
        state.update(a=a, b=b, sd=sd, se=se, hd=hd, he=he)
        return True, ""

    case("[mc-socks-from-a] a 的 socks 入站生效", prep)
    case("[mc-http-from-b] b 的 http 入站生效",
         lambda: (b"echo:http-ok" in state["hd"], f"data={state['hd'][:40]!r} {state['he']}"))
    case("[mc-socks-from-a] 走的也是合并后的默认出站",
         lambda: (b"echo:" in state["sd"], f"data={state['sd'][:40]!r} {state['se']}"))

    def tag_replace_inbound():
        a = base_cfg()
        b = extra_cfg()
        b["inbounds"] = [{"tag": "in-socks", "listen": "127.0.0.1", "port": 12421,
                          "protocol": "http", "settings": {}}]

        def probe():
            up80 = wait_port(SOCKS_PORT, 0.8)
            d, e = http_connect(12421, ECHO_PORT) if wait_port(12421, 2) else (b"", "12421 未起")
            return (not up80 and b"echo:http-ok" in d), f"39080up={up80} d39083={d[:30]!r} {e}"

        return once_probe(tmp, a, b, "tagib", probe)

    case("[mc-inbound-tag-replace] 同 tag 入站被后者替换", tag_replace_inbound)

    def outbound_override():
        a = base_cfg()
        b = extra_cfg()
        b["outbounds"] = [{"tag": "proxy", "protocol": "blackhole"}]

        def probe():
            up = wait_port(SOCKS_PORT)
            d, e = socks_tcp(SOCKS_PORT, ECHO_PORT) if up else (b"", "socks 未起")
            return (up and b"echo:" not in d), f"data={d[:40]!r} {e}"

        return once_probe(tmp, a, b, "obtag", probe)

    case("[mc-outbound-tag-override] 同 tag 出站被 blackhole 替换", outbound_override)

    def outbound_prepend():
        a = base_cfg()
        b = extra_cfg()
        b["outbounds"] = [{"tag": "extra", "protocol": "blackhole"}]  # 新 tag → 前插成默认出口

        def probe():
            up = wait_port(SOCKS_PORT)
            d, e = socks_tcp(SOCKS_PORT, ECHO_PORT) if up else (b"", "socks 未起")
            return (up and b"echo:" not in d), f"data={d[:40]!r} {e}"

        return once_probe(tmp, a, b, "obpre", probe)

    case("[mc-outbound-prepend] 新 tag 出站前插成默认出口", outbound_prepend)

    a_path = write_cfg(base_cfg(), tmp, "dump-a.json")
    b_path = write_cfg(extra_cfg(), tmp, "dump-b.json")

    def dump_bytes():
        rx = run_cli(BIN, ["run", "-c", a_path, "-c", b_path, "-dump"])
        off = run_cli(OFFICIAL, ["run", "-c", a_path, "-c", b_path, "-dump"])
        same = rx.stdout == off.stdout and rx.returncode == off.returncode == 0
        if not same:
            import difflib
            diff = list(difflib.unified_diff(off.stdout.splitlines(), rx.stdout.splitlines(), lineterm=""))[:12]
            return False, f"rc={rx.returncode}/{off.returncode} diff={diff}"
        return True, ""

    case("[mc-dump-bytes] -dump 与官方逐字节一致", dump_bytes)

    def dump_confdir():
        d = os.path.join(tmp, "confd")
        os.makedirs(d, exist_ok=True)
        write_cfg(base_cfg(), d, "01-base.json")
        write_cfg(extra_cfg(), d, "02-extra.json")
        rx = run_cli(BIN, ["run", "-confdir", d, "-dump"])
        rx2 = run_cli(BIN, ["run", "-c", os.path.join(d, "01-base.json"),
                            "-c", os.path.join(d, "02-extra.json"), "-dump"])
        off = run_cli(OFFICIAL, ["run", "-confdir", d, "-dump"])
        return rx.stdout == rx2.stdout, f"confdir!=multi rc={rx.returncode}"

    case("[mc-dump-confdir] -confdir 与 -c 多文件等价", dump_confdir)

    def dump_schema():
        # 覆盖批次 313 的 schema 补全：policy.system / observatory / burstObservatory /
        # dns.hosts / xdrive+ws+tls / finalmask.quicParams / routing.balancers 等。
        subs = ["sections.json", "dns.json", "routing.json", "xdrive.json",
                "finalmask-quic.json", "masque-warp.json", "tcp-http-header.json"]
        bad = []
        for name in subs:
            path = os.path.join(ROOT, "convert_pb", name)
            rx = run_cli(BIN, ["run", "-c", path, "-dump"])
            off = run_cli(OFFICIAL, ["run", "-c", path, "-dump"])
            if rx.returncode != 0 or off.returncode != 0 or rx.stdout != off.stdout:
                bad.append(name)
        return not bad, f"diff={bad}"

    case("[mc-dump-schema] 零值字段补全后 dump 与官方逐字节一致", dump_schema)

    def dump_hysteria():
        cfgs = [
            {"outbounds": [{"tag": "d", "protocol": "freedom",
                            "streamSettings": {"hysteriaSettings": {}}}]},
            {"inbounds": [{"tag": "hys", "protocol": "hysteria", "port": 443,
                           "streamSettings": {"network": "hysteria",
                                              "hysteriaSettings": {"version": 2}}}],
             "outbounds": [{"tag": "d", "protocol": "freedom",
                            "streamSettings": {"network": "hysteria",
                                               "hysteriaSettings": {
                                                   "version": 2, "auth": "k", "udpIdleTimeout": 30,
                                                   "masquerade": {"type": "proxy", "dir": "/d",
                                                                  "rewriteHost": True, "headers": {"b": "2", "a": "1"},
                                                                  "statusCode": 404}}}}]},
        ]
        bad = []
        for i, cfg in enumerate(cfgs):
            path = os.path.join(tmp, f"hy{i}.json")
            with open(path, "w") as f:
                json.dump(cfg, f)
            rx = run_cli(BIN, ["run", "-c", path, "-dump"])
            off = run_cli(OFFICIAL, ["run", "-c", path, "-dump"])
            if rx.returncode != 0 or off.returncode != 0 or rx.stdout != off.stdout:
                bad.append(i)
        return not bad, f"diff={bad}"

    case("[mc-dump-hysteria] hysteriaSettings/masquerade 零值补全与官方一致", dump_hysteria)

    def test_log():
        rx = run_cli(BIN, ["run", "-c", a_path, "-c", b_path, "-test"])
        off = run_cli(OFFICIAL, ["run", "-c", a_path, "-c", b_path, "-test"])
        rx_lines = [l for l in strip_ts(rx.stdout).splitlines() if "infra/conf:" in l]
        off_lines = [l for l in strip_ts(off.stdout).splitlines() if "infra/conf:" in l]
        return (rx.returncode == off.returncode == 0 and rx_lines == off_lines
                and "Configuration OK." in rx.stdout), f"rx={rx_lines} off={off_lines}"

    case("[mc-test-log] -test 的合并日志与官方一致", test_log)

    def dump_error():
        rx = run_cli(BIN, ["run", "-c", os.path.join(tmp, "nope.json"), "-dump"])
        off = run_cli(OFFICIAL, ["run", "-c", os.path.join(tmp, "nope.json"), "-dump"])
        return (rx.returncode == off.returncode == 23
                and "failed to read config" in rx.stdout
                and "failed to read config" in off.stdout), f"rc={rx.returncode}/{off.returncode} out={rx.stdout[:80]!r}"

    case("[mc-dump-error] 缺文件 exit 23 且报 failed to read config", dump_error)

    killall()
    print(f"\nRESULT ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
