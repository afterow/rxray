#!/usr/bin/env python3
"""浏览器拨号器 + 真 Chrome（playwright 驱动本机 chromium）。

此前 `browser_dialer_e2e.py` 用「假浏览器」按协议手搓了一遍页面逻辑，
页面里真正的 JS（WebSocket 代拨、fetch 流式、cookie 搬运）没被真浏览器执行过。
这里用 playwright 起真 Chrome 打开 `XRAY_BROWSER_DIALER` 的页面，让页面自己跑：

  1. 页面加载、内嵌 token 生效，页面主动连回 `/websocket?token=…`；
  2. socks → trojan(ws) 出站 → 页面代拨 → trojan(ws) 入站 → echo，字节一致；
  3. 页面确实主动拨了上游（注入的 WebSocket 计数器 >= 1）；
  4. 页面无 JS 报错（console error 为空）。

用法：python3 testenv/e2e/browser_dialer_chrome_e2e.py
环境：CHROME_BIN 可覆盖 chromium 路径；缺 chromium 或 playwright 时 SKIP。
"""

import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
CHROME = os.environ.get("CHROME_BIN") or "/usr/local/bin/chromium"
PW = "pa55word"
UUID = "b2c3d4e5-6789-4abc-8def-0123456789ab"
PATH = "/bd-chrome"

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


def free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def wait_port(port, timeout=20.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.connect(("127.0.0.1", port))
            return True
        except OSError:
            time.sleep(0.05)
        finally:
            s.close()
    return False


def echo_server():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 0))
    s.listen(32)
    stop = {"v": False}

    def loop():
        while not stop["v"]:
            try:
                c, _ = s.accept()
            except OSError:
                return
            try:
                while True:
                    d = c.recv(4096)
                    if not d:
                        break
                    c.sendall(d)
            except OSError:
                pass
            finally:
                try:
                    c.close()
                except OSError:
                    pass

    threading.Thread(target=loop, daemon=True).start()

    def close():
        stop["v"] = True
        try:
            s.close()
        except OSError:
            pass

    return s.getsockname()[1], close


def launch(cfg, name, env_extra=None):
    fd, path = tempfile.mkstemp(prefix=f"bdchrome-{name}-", suffix=".json")
    with os.fdopen(fd, "w") as f:
        json.dump(cfg, f)
    logf = open(f"/tmp/bdchrome-{name}.log", "wb")
    env = {k: v for k, v in os.environ.items()
           if not k.lower().startswith(("http_proxy", "https_proxy", "all_proxy"))}
    env["XRAY_LOCATION_ASSET"] = os.path.join(ROOT, "bin")
    if env_extra:
        env.update(env_extra)
    p = subprocess.Popen([BIN, "run", "-c", path], stdout=logf, stderr=subprocess.STDOUT, env=env)
    procs.append((p, path, logf))
    return p, path, logf


def stop(p, path, logf):
    if p.poll() is None:
        p.terminate()
        try:
            p.wait(5)
        except subprocess.TimeoutExpired:
            p.kill()
    logf.close()
    try:
        os.unlink(path)
    except OSError:
        pass


def roundtrip(socks_port, echo_port, payload, timeout=30.0):
    s = socket.create_connection(("127.0.0.1", socks_port), 8)
    s.settimeout(timeout)
    try:
        s.sendall(b"\x05\x01\x00")
        if s.recv(2) != b"\x05\x00":
            return None
        s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + echo_port.to_bytes(2, "big"))
        rep = s.recv(10)
        if len(rep) < 2 or rep[1] != 0:
            return None
        s.sendall(payload)
        got = b""
        deadline = time.time() + timeout
        while len(got) < len(payload) and time.time() < deadline:
            d = s.recv(4096)
            if not d:
                break
            got += d
        return got
    finally:
        s.close()


def server_cfg(port):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "tj-in", "listen": "127.0.0.1", "port": port,
            "protocol": "trojan",
            "settings": {"clients": [{"password": PW, "email": "a@b"}]},
            "streamSettings": {"network": "ws", "security": "none", "wsSettings": {"path": PATH}},
        }],
        "outbounds": [{"protocol": "freedom", "tag": "direct",
                       "settings": {"finalRules": [{"action": "allow"}]}}],
    }


def client_cfg(srv_port, socks_port):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "socks-in", "listen": "127.0.0.1", "port": socks_port,
            "protocol": "socks", "settings": {"udp": False},
        }],
        "outbounds": [{
            "protocol": "trojan", "tag": "tj-out",
            "settings": {"servers": [{"address": "127.0.0.1", "port": srv_port, "password": PW}]},
            "streamSettings": {"network": "ws", "security": "none", "wsSettings": {"path": PATH}},
        }],
    }


def xhttp_server_cfg(port):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "listen": "127.0.0.1", "port": port, "protocol": "vless",
            "settings": {"clients": [{"id": UUID}], "decryption": "none"},
            "streamSettings": {"network": "xhttp", "security": "none",
                               "xhttpSettings": {"path": "/up", "mode": "packet-up"}},
        }],
        "outbounds": [{"protocol": "freedom",
                       "settings": {"finalRules": [{"action": "allow"}]}}],
    }


def xhttp_client_cfg(srv_port, socks_port):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{"listen": "127.0.0.1", "port": socks_port, "protocol": "socks",
                      "settings": {"udp": False}}],
        "outbounds": [{
            "protocol": "vless",
            "settings": {"vnext": [{"address": "127.0.0.1", "port": srv_port,
                                    "users": [{"id": UUID, "encryption": "none"}]}]},
            "streamSettings": {"network": "xhttp", "security": "none",
                               "xhttpSettings": {"path": "/up", "mode": "packet-up"}},
        }],
    }


WS_COUNTER = """
    window.__wsUrls = [];
    const OrigWS = window.WebSocket;
    window.WebSocket = function (url, proto) {
        window.__wsUrls.push(String(url));
        return new OrigWS(url, proto);
    };
    window.WebSocket.prototype = OrigWS.prototype;
"""


def open_chrome_page(playwright, dialer_port, console_errors):
    browser = playwright.chromium.launch(
        executable_path=CHROME, headless=True,
        # 拨号页与 xhttp 服务端不同端口：放行跨源请求（官方用户侧靠服务端 CORS 头，
        # 这里再加一层浏览器开关，避免 headless 环境把 preflight 拦掉）。
        args=["--no-sandbox", "--disable-dev-shm-usage", "--disable-web-security"],
    )
    page = browser.new_page()
    page.on("console", lambda m: console_errors.append(m.text) if m.type == "error" else None)
    page.add_init_script(WS_COUNTER)
    page.goto(f"http://127.0.0.1:{dialer_port}/", wait_until="load", timeout=20000)
    return browser, page


def scenario_xhttp(playwright):
    """xhttp（packet-up）的 GET 流式 + POST 分支，同样交给页面里的真 Chrome。"""
    echo_port, echo_close = echo_server()
    srv_port, socks_port, dialer_port = free_port(), free_port(), free_port()
    sp = cp = None
    browser = None
    try:
        sp, spath, slogf = launch(xhttp_server_cfg(srv_port), "xhttp-srv")
        if not wait_port(srv_port):
            check("xhttp 服务端监听", False, "")
            return
        cp, cpath, clogf = launch(xhttp_client_cfg(srv_port, socks_port), "xhttp-cli",
                                  {"XRAY_BROWSER_DIALER": f"127.0.0.1:{dialer_port}"})
        if not wait_port(socks_port) or not wait_port(dialer_port):
            check("xhttp 客户端/拨号器监听", False, "")
            return
        errs = []
        browser, page = open_chrome_page(playwright, dialer_port, errs)
        try:
            page.wait_for_function("window.__wsUrls.some(u => u.includes('/websocket'))", timeout=15000)
            connected = True
        except Exception:
            connected = False
        check("xhttp：页面连回 /websocket", connected, str(page.evaluate("window.__wsUrls")))
        payload = b"CHROME-XHTTP-" + bytes(range(256)) * 16
        try:
            got = roundtrip(socks_port, echo_port, payload, timeout=40.0)
        except OSError:
            got = None
        check(f"xhttp：真 Chrome GET 流式 + POST 往返（{len(payload)}B）", got == payload,
              f"got={0 if got is None else len(got)}")
        check("xhttp：页面无 JS 报错", not errs, "; ".join(errs[:6]))
    finally:
        if browser is not None:
            try:
                browser.close()
            except Exception:
                pass
        for p, path, lf in ((cp, cpath, clogf) if cp else None, (sp, spath, slogf) if sp else None):
            if p is not None:
                stop(p, path, lf)
        echo_close()


def resolve_chrome():
    """优先 `CHROME_BIN` / `/usr/local/bin/chromium`，否则问 playwright 自己装在哪。

    CI 上用 `python -m playwright install chromium` 装到 `~/.cache/ms-playwright`，
    与系统 chromium 不在一处；不做这步就得在 workflow 里手动拼 `CHROME_BIN` 路径。
    """
    global CHROME
    if os.path.exists(CHROME):
        return True
    try:
        from playwright.sync_api import sync_playwright

        with sync_playwright() as p:
            cand = p.chromium.executable_path
    except Exception:
        return False
    if cand and os.path.exists(cand):
        CHROME = cand
        print(f"  chromium 由 playwright 提供：{CHROME}")
        return True
    return False


def main():
    if not os.path.exists(BIN):
        print(f"  FAIL 找不到 rxray 二进制：{BIN}")
        return 1
    try:
        from playwright.sync_api import sync_playwright
    except Exception as e:
        print(f"  SKIP 缺少 playwright（{e}）")
        return 0
    if not resolve_chrome():
        print(f"  SKIP 找不到 chromium（{CHROME}），可用 CHROME_BIN 指定")
        return 0

    echo_port, echo_close = echo_server()
    srv_port, socks_port, dialer_port = free_port(), free_port(), free_port()
    sp, spath, slogf = launch(server_cfg(srv_port), "srv")
    cp = cpath = clogf = None
    browser = None
    try:
        if not wait_port(srv_port):
            check("trojan ws 服务端监听", False, "")
            return 1
        cp, cpath, clogf = launch(
            client_cfg(srv_port, socks_port), "cli",
            {"XRAY_BROWSER_DIALER": f"127.0.0.1:{dialer_port}"},
        )
        if not wait_port(socks_port):
            check("客户端监听", False, "")
            return 1
        if not wait_port(dialer_port):
            check("浏览器拨号器监听", False, "")
            return 1

        console_errors = []
        with sync_playwright() as p:
            browser = p.chromium.launch(
                executable_path=CHROME, headless=True,
                # 拨号页与 xhttp 服务端不同端口：放行跨源请求（官方用户侧靠服务端 CORS 头，
        # 这里再加一层浏览器开关，避免 headless 环境把 preflight 拦掉）。
        args=["--no-sandbox", "--disable-dev-shm-usage", "--disable-web-security"],
            )
            page = browser.new_page()
            page.on("console", lambda m: console_errors.append(m.text) if m.type == "error" else None)
            page.add_init_script(WS_COUNTER)
            page.goto(f"http://127.0.0.1:{dialer_port}/", wait_until="load", timeout=20000)
            check("真 Chrome 打开拨号页", page.title() == "Browser Dialer", page.title())
            # 页面用 setInterval(check, 1000) 建连，要等这一拍。
            try:
                page.wait_for_function(
                    "window.__wsUrls.some(u => u.includes('/websocket'))", timeout=15000)
                connected = True
            except Exception:
                connected = False
            check("页面主动连回 /websocket?token=…", connected, str(page.evaluate("window.__wsUrls")))

            payload = b"CHROME-DIALER-" + bytes(range(256)) * 16
            got = roundtrip(socks_port, echo_port, payload)
            check(f"真 Chrome 代拨后回声字节一致（{len(payload)}B）", got == payload,
                  f"got={0 if got is None else len(got)}")

            dialed = [u for u in page.evaluate("window.__wsUrls") if "/websocket" not in u]
            check("页面确实拨了上游 ws", len(dialed) >= 1, str(dialed))
            check("页面无 JS 报错", not console_errors, "; ".join(console_errors[:3]))

            # 反向对照：换错 token 的页面连不上拨号器（证明 token 校验在真浏览器里也生效）。
            bad = page.evaluate("""() => new Promise((res) => {
                const ws = new WebSocket('ws://127.0.0.1:%d/websocket?token=bad-token');
                ws.onopen = () => res('opened');
                ws.onerror = () => res('rejected');
                ws.onclose = () => res('rejected');
                setTimeout(() => res('timeout'), 3000);
            })""" % dialer_port)
            check("错误 token 在浏览器里也拒绝升级", bad == "rejected", str(bad))
            browser.close()
            browser = None
            scenario_xhttp(p)
    finally:
        if browser is not None:
            try:
                browser.close()
            except Exception:
                pass
        for p, path, lf in ((cp, cpath, clogf), (sp, spath, slogf)):
            if p is not None:
                stop(p, path, lf)
        echo_close()

    print(f"RESULT ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    finally:
        for p, _, logf in procs:
            if p.poll() is None:
                p.kill()
            try:
                logf.close()
            except OSError:
                pass
