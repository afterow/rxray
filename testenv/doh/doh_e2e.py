import json, os, socket, subprocess, sys, time
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
WORK = os.environ.get("DOH_WORK", "/tmp/dh")
os.makedirs(WORK, exist_ok=True)
RXRAY = os.environ.get("RXRAY_BIN", os.path.join(ROOT, "target/debug/rxray"))
CERT = os.environ.get("TLS_CRT", os.path.join(ROOT, "testenv/certs/h3.crt"))
PIN = "3c7f75578ffde88883f689310ef79b4cb693c0e2b990e55aec310bd3c64099be"
KEY = os.environ.get("TLS_KEY", os.path.join(ROOT, "testenv/certs/h3.key"))
PORT_SRV, PORT_SOCKS, ECHO = 39645, 24821, 25070
UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
ENV = dict(os.environ, XRAY_LOCATION_ASSET=os.path.join(ROOT, "testenv/bin"))
DOH = os.environ.get("DOH_URL", "https://localhost:8443/dns-query")

def srv_cfg(mask):
    ss = {"network": "hysteria", "security": "tls",
          "tlsSettings": {"alpn": ["h3"], "certificates": [{"certificateFile": CERT, "keyFile": KEY}]},
          "hysteriaSettings": {"version": 2, "auth": "sekret"}}
    if mask: ss["finalmask"] = mask
    return {"log": {"loglevel": "warning"},
            "inbounds": [{"tag": "in", "listen": "127.0.0.1", "port": PORT_SRV, "protocol": "vless",
                          "settings": {"clients": [{"id": UUID}], "decryption": "none"}, "streamSettings": ss}],
            "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow", "port": str(ECHO)}]}}]}

def cli_cfg(mask):
    ss = {"network": "hysteria", "security": "tls",
          "tlsSettings": {"serverName": "localhost", "alpn": ["h3"], "pinnedPeerCertSha256": PIN},
          "hysteriaSettings": {"version": 2, "auth": "sekret"}}
    if mask: ss["finalmask"] = mask
    return {"log": {"loglevel": "warning"},
            "inbounds": [{"protocol": "socks", "listen": "127.0.0.1", "port": PORT_SOCKS}],
            "outbounds": [{"protocol": "vless",
                           "settings": {"vnext": [{"address": "127.0.0.1", "port": PORT_SRV,
                                                   "users": [{"id": UUID, "encryption": "none"}]}]},
                           "streamSettings": ss}]}

def srv_mask():
    return {"udp": [{"type": "xdns", "settings": {
        "domains": [{"names": ["a.example.com"], "types": [16], "edns0": 4096},
                    {"names": ["b.example.com"], "types": [16], "edns0": 4096}],
        "resolvers": [{"type": "udp", "addr": "127.0.0.1:39645", "worker": 8}]}}]}

def cli_mask(names=("a.example.com",), worker=8, tls=True, nextproto=None, url=DOH, extra=None, quic=None):
    r = {"type": "https", "addr": url, "worker": worker}
    if quic: r["quicConfig"] = quic
    if tls:
        t = {"serverName": "localhost", "pinnedPeerCertSha256": PIN}
        if nextproto: t["nextProtocol"] = nextproto
        r["tlsConfig"] = t
    s = {"domains": [{"names": list(names), "types": [16], "edns0": 4096}], "resolvers": [r]}
    if extra: s.update(extra)
    return {"udp": [{"type": "xdns", "settings": s}]}

def echo_server(port):
    ls = socket.socket(); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(("127.0.0.1", port)); ls.listen(8)
    def run():
        while True:
            try: c, _ = ls.accept()
            except OSError: return
            try:
                d = c.recv(64); c.sendall(b"pong:" + d)
            except Exception: pass
            finally: c.close()
    import threading; threading.Thread(target=run, daemon=True).start()

def wait_port(port, timeout=8):
    t0 = time.time()
    while time.time() - t0 < timeout:
        try: socket.create_connection(("127.0.0.1", port), 0.5).close(); return True
        except OSError: time.sleep(0.15)
    return False

def probe():
    try:
        s = socket.create_connection(("127.0.0.1", PORT_SOCKS), timeout=6)
        s.sendall(b"\x05\x01\x00")
        if s.recv(2)[:2] != b"\x05\x00": return "socks-fail"
        s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + (ECHO).to_bytes(2, "big"))
        r = s.recv(10)
        if not r or r[1] != 0: return f"connect-fail {r!r}"
        s.settimeout(6)
        buf = b""
        for _ in range(3):
            time.sleep(0.4)
            s.sendall(b"ping")
            if b"pong:ping" in buf: break
            try:
                while True:
                    d = s.recv(64)
                    if not d: break
                    buf += d
                    if b"pong:ping" in buf: break
            except socket.timeout:
                continue
        s.close()
        return "ok" if b"pong:ping" in buf else f"bad-payload {buf[:40]!r}"
    except Exception as e:
        return f"err {e}"

def h3_conns():
    f = os.path.join(WORK, "h3_conns")
    try:
        return int(open(f).read().strip() or 0)
    except Exception:
        return 0

def CASE15(label, mask):
    """h3 空闲回收：`RXRAY_DOH_IDLE_MS=300`，mock 数 QUIC 连接，探针 3 次 ping 跨空闲点 → 必须重拨。"""
    def check(r):
        n = h3_conns()
        return r if (r == "ok" and n >= 2) else f"{r} conns={n}"
    return run(label, mask, env_extra={"RXRAY_DOH_IDLE_MS": "300"}, check=check)

def run(label, cli_mask_, srv_mask_=None, env_extra=None, check=None, probes=1, gap=0.6):
    cs, cc = os.path.join(WORK, "doh_srv.json"), os.path.join(WORK, "doh_cli.json")
    json.dump(srv_cfg(srv_mask_ or srv_mask()), open(cs, "w"))
    json.dump(cli_cfg(cli_mask_), open(cc, "w"))
    f1 = open(os.path.join(WORK, "o_srv.log"), "w"); f2 = open(os.path.join(WORK, "o_cli.log"), "w")
    ps = subprocess.Popen([RXRAY, "run", "-c", cs], env=ENV, stdout=f1, stderr=subprocess.STDOUT, text=True)
    time.sleep(1.4)
    pc = subprocess.Popen([RXRAY, "run", "-c", cc], env=dict(ENV, **(env_extra or {})), stdout=f2, stderr=subprocess.STDOUT, text=True)
    ready = wait_port(PORT_SOCKS)
    time.sleep(0.8)
    res = probe()
    for _ in range(probes - 1):
        time.sleep(gap)
        r2 = probe()
        if r2 != "ok":
            res = r2
            break
    if check:
        res = check(res)
    ps.terminate(); pc.terminate()
    try: ps.wait(timeout=3); pc.wait(timeout=3)
    except Exception: ps.kill(); pc.kill()
    f1.close(); f2.close()
    print(f"{label}: {res} (cli-ready={ready})", flush=True)
    if res != "ok":
        print("  cli:", open(os.path.join(WORK, "o_cli.log")).read().strip().replace("\n", " | ")[-1200:], flush=True)
    time.sleep(0.4)
    return res

MOCK_PROCS = []


def start_mocks():
    """默认自带四个 mock（无 `DOH_NO_MOCK=1` 时），让这套 e2e 自洽：
    8443 h2 / 8444 h1.1 / 8445 明文 http（node 脚本），8446 h3（仓内 example 二进制）。
    """
    if os.environ.get("DOH_NO_MOCK") == "1":
        return
    here = os.path.join(ROOT, "testenv/doh")
    node = os.environ.get("NODE_BIN", "node")
    for script, port in (("mock_doh.js", 8443), ("mock_doh_h1.js", 8444), ("mock_doh_http.js", 8445)):
        # node 脚本的 DNS_UDP 只吃端口号（`Number(...)`），h3 mock 才吃 host:port。
        env = dict(os.environ, DOH_PORT=str(port), TLS_CRT=CERT, TLS_KEY=KEY,
                   DNS_UDP=str(PORT_SRV), DOH_LOG=os.path.join(WORK, f"mock_{port}.log"))
        log = open(os.path.join(WORK, f"mock_{port}.log"), "w")
        MOCK_PROCS.append(subprocess.Popen([node, os.path.join(here, script)], env=env,
                                           stdout=log, stderr=subprocess.STDOUT))
        if not wait_port(port):
            print(f"  WARN mock {port} 未就绪", flush=True)
    h3 = os.path.join(ROOT, "target/debug/examples/doh_h3_mock")
    if os.path.exists(h3):
        env = dict(os.environ, DOH_PORT="8446", DNS_UDP=f"127.0.0.1:{PORT_SRV}")
        log = open(os.path.join(WORK, "mock_8446.log"), "w")
        MOCK_PROCS.append(subprocess.Popen([h3], env=env, stdout=log, stderr=subprocess.STDOUT))
    else:
        print("  WARN 缺 target/debug/examples/doh_h3_mock（cargo build --offline --example doh_h3_mock）", flush=True)


if __name__ == "__main__":
    echo_server(ECHO)
    start_mocks()
    only = os.environ.get("ONLY")
    cases = {
        "1": ("doh single-domain", lambda: cli_mask()),
        "2": ("doh worker=2 + multi-domain", lambda: cli_mask(("a.example.com", "b.example.com"), worker=2)),
        "3": ("doh extraPoll=2", lambda: cli_mask(extra={"extraPoll": 2})),
        "4": ("doh 无 tlsConfig（负例）", lambda: cli_mask(tls=False)),
        "5": ("doh nextProtocol=[h3]（8446 无服务端时的负例）", lambda: cli_mask(nextproto=["h3"])),
        "10": ("doh h1.1-only mock（回落）", lambda: cli_mask(url="https://localhost:8444/dns-query")),
        "11": ("doh h1.1-only mock worker=4", lambda: cli_mask(worker=4, url="https://localhost:8444/dns-query")),
        "7": ("doh worker=8 + multi-domain", lambda: cli_mask(("a.example.com", "b.example.com"), worker=8)),
        "8": ("doh worker=2 single-domain", lambda: cli_mask(worker=2)),
        "9": ("doh worker=4 single-domain", lambda: cli_mask(worker=4)),
        "12": ("doh quicConfig=brutal（h2 不受影响）", lambda: cli_mask(quic={"congestion": "brutal", "brutalUp": "50 mbps", "brutalDown": "20 mbps", "maxIdleTimeout": 10})),
        "13": ("doh 明文 http:// mock", lambda: cli_mask(url="http://localhost:8445/dns-query", worker=2)),
        "14": ("doh over h3（进程外 mock udp 8446）", lambda: cli_mask(worker=2, url="https://localhost:8446/dns-query", nextproto=["h3"])),
        "6": ("doh url=ftp://（非 http/https，负例）", lambda: cli_mask(url="ftp://localhost:8443/dns-query")),
    }
    results = []
    for k, entry in cases.items():
        if only and k != only: continue
        results.append(run(f"{k}. {entry[0]}", entry[1]()))
    print("SUMMARY:", results)
    for p in MOCK_PROCS:
        p.terminate()
    for p in MOCK_PROCS:
        try:
            p.wait(timeout=3)
        except Exception:
            p.kill()
