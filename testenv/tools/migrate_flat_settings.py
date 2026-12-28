#!/usr/bin/env python3
"""把 testenv 用例里 26.11 以前的出站旧写法迁移到 26.12.22 的扁平 schema。

官方 26.12.22 把出站配置从「嵌套列表」改成「单服务器平铺」：

  vless   vnext: [{address, port, users: [{id, flow, ...}]}]
       →  {address, port, id, flow, encryption, ...}
  vmess   vnext: [{address, port, users: [{id, security, ...}]}]
       →  {address, port, id, security, ...}
  ss      servers: [{address, port, method, password}]
       →  {address, port, method, password}
  trojan  servers: [{address, port, password}]
       →  {address, port, password}
  socks   servers: [{address, port, users: [{user, pass}]}]
       →  {address, port, user, pass}
  http    servers: [{address, port, users: [{user, pass}]}]
       →  {address, port, user, pass}

只动 `settings` 块内部的 vnext/servers：`dns.servers` 这类同名合法字段、以及
专门验证旧写法报迁移错的用例都要跳过。

  python3 testenv/tools/migrate_flat_settings.py --dry-run --show 5
  python3 testenv/tools/migrate_flat_settings.py --skip "tools/,e2e/settingsbuild_e2e.py"
"""

import argparse
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCAN_EXT = (".py", ".json")
VFLAT = {"vless", "vmess"}
SFLAT = {"shadowsocks", "ss", "trojan", "socks", "http"}


def match_bracket(text, i, open_ch="{", close_ch="}"):
    depth = 0
    while i < len(text):
        if text[i] == open_ch:
            depth += 1
        elif text[i] == close_ch:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return None


def settings_scopes(text):
    """[(key_start, brace_pos, brace_end)]"""
    out = []
    for m in re.finditer(r'"settings"\s*:\s*\{', text):
        brace = m.end() - 1
        end = match_bracket(text, brace)
        if end is None:
            continue
        out.append((m.start(), brace, end))
    return out


def protocol_of(text, key_start):
    window = text[max(0, key_start - 600) : key_start]
    found = None
    for m in re.finditer(r'"protocol"\s*:\s*"([A-Za-z0-9_-]+)"', window):
        found = m.group(1).lower()
    return found


def split_elements(body):
    elems = []
    depth, arr, cur = 0, 0, None
    for i, ch in enumerate(body):
        if ch == "[":
            arr += 1
        elif ch == "]":
            arr -= 1
        elif ch == "{":
            if depth == 0 and arr == 0:
                cur = i
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0 and arr == 0 and cur is not None:
                elems.append((cur, i))
    return elems


def make_flats(proto, server):
    if not isinstance(server, dict):
        return None
    out = {}
    users = server.get("users")
    if proto in VFLAT:
        if not isinstance(users, list) or len(users) != 1 or not isinstance(users[0], dict):
            return None
        for k, v in server.items():
            if k != "users":
                out[k] = v
        for k, v in users[0].items():
            out.setdefault(k, v)
        if proto == "vmess":
            out.setdefault("security", "auto")
        return out
    for k, v in server.items():
        if k == "users":
            if isinstance(v, list) and len(v) == 1 and isinstance(v[0], dict):
                if "user" in v[0]:
                    out["user"] = v[0]["user"]
                if "pass" in v[0]:
                    out["pass"] = v[0]["pass"]
            continue
        out[k] = v
    return out



def split_kv(body):
    """把对象体按顶层 `"key": value` 切成 [(key, value_text)]（不解析值）。"""
    out = []
    i, n = 0, len(body)
    while i < n:
        m = re.compile(r'\s*"([^"]+)"\s*:\s*').match(body, i)
        if not m:
            i += 1
            continue
        key = m.group(1)
        vs = m.end()
        depth, j, in_str = 0, vs, False
        while j < n:
            ch = body[j]
            if in_str:
                if ch == "\\":
                    j += 2
                    continue
                if ch == '"':
                    in_str = False
            elif ch == '"':
                in_str = True
            elif ch in "[{(":
                depth += 1
            elif ch in "]})":
                depth -= 1
            elif ch == "," and depth == 0:
                break
            j += 1
        out.append((key, body[vs:j].strip()))
        i = j + 1
    return out


def flat_pairs(proto, server_body):
    """返回迁移后应挂在 settings 上的 [(key, value_text)]。"""
    pairs = split_kv(server_body)
    out = []
    users_val = None
    for k, v in pairs:
        if k == "users":
            users_val = v
        else:
            out.append((k, v))
    if proto in ("vless", "vmess"):
        if users_val is None or not users_val.startswith("[") or not users_val.endswith("]"):
            return None
        inner = users_val[1:-1].strip()
        if not inner.startswith("{"):
            return None
        ubody = inner[1 : inner.rindex("}")]
        upairs = split_kv(ubody)
        if not upairs:
            return None
        have = {k for k, _ in out}
        for k, v in upairs:
            if k not in have:
                out.append((k, v))
        if proto == "vmess" and "security" not in {k for k, _ in out}:
            out.append(("security", '"auto"'))
        return out
    if users_val:
        if not users_val.startswith("[") or not users_val.endswith("]"):
            return None
        inner = users_val[1:-1].strip()
        if inner.startswith("{"):
            ubody = inner[1 : inner.rindex("}")]
            for k, v in split_kv(ubody):
                if k == "user":
                    out.append(("user", v))
                elif k == "pass":
                    out.append(("pass", v))
    return out

def json_inline(d):
    return json.dumps(d, ensure_ascii=False, separators=(", ", ": "))


def migrate_once(text, stats):
    """处理第一个可迁移块，返回 (new_text, handled)。"""
    for key_start, brace, brace_end in settings_scopes(text):
        proto = protocol_of(text, key_start)
        if proto is None:
            continue
        if proto in VFLAT:
            keys = ("vnext",)
        elif proto in SFLAT:
            keys = ("servers",)
        else:
            continue
        body_start, body_end = brace + 1, brace_end
        for key in keys:
            m = re.compile(r'"%s"\s*:\s*\[' % re.escape(key)).search(text, body_start, body_end)
            if not m:
                continue
            lstart = text.index("[", m.start())
            lend = match_bracket(text, lstart, "[", "]")
            if lend is None:
                continue
            body = text[lstart + 1 : lend]
            elems = split_elements(body)
            if len(elems) != 1:
                stats["multi"].append((proto, key, len(elems)))
                return text, False
            # 元素体里可能有 python 变量（如 vmess_port），所以走文本级键值切分，
            # 不做 JSON 解析，保留原表达式原文。
            server_body = body[elems[0][0] + 1 : elems[0][1]]
            flat = flat_pairs(proto, server_body)
            if not flat:
                stats["skip"].append((proto, key))
                return text, False
            after = lend + 1
            if text[after : after + 1] == ",":
                after += 1
            # 旧块通常独占几行，整行删掉，别留空行和多余缩进
            line_s = text.rfind("\n", 0, m.start()) + 1
            line_e = text.find("\n", after)
            if text[line_s : m.start()].strip() == "" and (
                line_e == -1 or text[after:line_e].strip() == ""
            ):
                text = text[:line_s] + (text[line_e + 1 :] if line_e != -1 else "")
            else:
                text = text[: m.start()] + text[after:]
            # 重新定位同一个 settings 块（偏移已变）
            brace2 = text.index("{", key_start + len('"settings"'))
            end2 = match_bracket(text, brace2)
            head = text[:end2].rstrip()
            need_comma = not head.endswith("{") and not head.endswith(",")
            line_start = text.rfind("\n", 0, end2) + 1
            closing_indent = text[line_start:end2]
            closing_indent = (
                closing_indent if closing_indent.strip() == "" else ""
            )
            indent = closing_indent + "    "
            lines = [
                indent + '"%s": %s%s' % (k, v.strip(), "," if idx < len(flat) - 1 else "")
                for idx, (k, v) in enumerate(flat)
            ]
            frag = (
                (",\n" if need_comma else "\n")
                + "\n".join(lines)
                + "\n"
                + closing_indent
            )
            text = head + frag + text[end2:]
            stats["flat"] += 1
            return text, True
    return text, False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--show", type=int, default=0)
    ap.add_argument("--skip", default="tools/")
    args = ap.parse_args()

    stats = {"flat": 0, "multi": [], "skip": [], "files": []}
    for dirpath, _dirs, files in os.walk(ROOT):
        if "/bin" in dirpath or ".git" in dirpath or "/artifacts" in dirpath:
            continue
        for name in files:
            if not name.endswith(SCAN_EXT):
                continue
            path = os.path.join(dirpath, name)
            rel = os.path.relpath(path, ROOT)
            if any(f and f in rel for f in args.skip.split(",")):
                continue
            with open(path, encoding="utf-8") as fh:
                text = fh.read()
            if '"vnext"' not in text and '"servers"' not in text:
                continue
            before = text
            for _ in range(40):
                text, handled = migrate_once(text, stats)
                if not handled:
                    break
            if text != before:
                stats["files"].append(rel)
                if not args.dry_run:
                    with open(path, "w", encoding="utf-8") as fh:
                        fh.write(text)
    print("扁平化: %d" % stats["flat"])
    print("多元素跳过: %d %s" % (len(stats["multi"]), stats["multi"][:4]))
    print("无法映射: %d %s" % (len(stats["skip"]), stats["skip"][:4]))
    print("涉及文件: %d" % len(stats["files"]))
    for p in stats["files"][: args.show]:
        print("  ", p)
    return 0


if __name__ == "__main__":
    sys.exit(main())
