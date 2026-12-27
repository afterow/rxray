#!/usr/bin/env python3
"""convert pb 的 wire 层边界对拍：畸形 varint / 长度前缀 / 字段号 / 分组等。

用法: python3 testenv/tools/pb_wire_edge_diff.py --rxray $PWD/target/debug/rxray
"""
import argparse, os, random, subprocess, sys, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OFFICIAL = os.path.join(ROOT, "testenv", "bin", "xray")

CASES = {
    "empty": b"",
    "varint_truncated": b"\x08",
    "varint_overlong": b"\x08" + b"\xff" * 11,
    "varint_10ff": b"\x08" + b"\xff" * 9 + b"\x01",
    "len_truncated": b"\x12\x05ab",
    "len_huge": b"\x12\xff\xff\xff\xff\x0f",
    "field0_varint": b"\x00\x01",
    "group_start": b"\x0b",
    "group_end_only": b"\x0c",
    "fixed32_short": b"\x0d\x01",
    "fixed64_short": b"\x09\x01\x02",
    "two_fields_second_bad": b"\x08\x01" + b"\x12\x05ab",
    "nested_bad": b"\x12\x02\x08",
    "wire6": b"\x0e\x00",
    "wire7": b"\x0f\x00",
    "text_json_as_pb": b'{"log":{}}',
    "utf8_invalid": b"\x12\x02\xff\xfe",
}


def mutations(n, seed):
    """以真实 config.pb 为底做字节级变异（翻位/删字节/插字节/替换）。"""
    base = open(os.path.join(ROOT, "testenv", "pb", "ok.pb"), "rb").read()
    rnd = random.Random(seed)
    out = {}
    for i in range(n):
        b = bytearray(base)
        op = rnd.randrange(4)
        if op == 0:
            j = rnd.randrange(len(b))
            b[j] ^= 1 << rnd.randrange(8)
        elif op == 1:
            del b[rnd.randrange(len(b))]
        elif op == 2:
            b.insert(rnd.randrange(len(b) + 1), rnd.randrange(256))
        else:
            j = rnd.randrange(len(b))
            b[j] = rnd.randrange(256)
        out[f"mut{i:03d}"] = bytes(b)
    return out


def run(binary, argv, env):
    p = subprocess.run([binary] + argv, capture_output=True, timeout=20, env=env)
    return (p.returncode, (p.stdout or b"").decode("utf-8", "surrogateescape"),
            (p.stderr or b"").decode("utf-8", "surrogateescape"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rxray", required=True)
    ap.add_argument("--mutations", type=int, default=60, help="真实 config.pb 的字节变异条数")
    ap.add_argument("--seed", type=int, default=20260101)
    args = ap.parse_args()
    env = dict(os.environ)
    env.setdefault("XRAY_LOCATION_ASSET", os.path.join(ROOT, "testenv", "bin"))
    diff = 0
    with tempfile.TemporaryDirectory() as d:
        allcases = dict(CASES)
        allcases.update(mutations(args.mutations, args.seed))
        for name, data in allcases.items():
            f = os.path.join(d, name + ".pb")
            open(f, "wb").write(data)
            for argv in (["convert", "pb", f], ["convert", "pb", "-f", "pb", f]):
                a = run(OFFICIAL, argv, env)
                b = run(args.rxray, argv, env)
                if a == b:
                    continue
                diff += 1
                print(f"DIFF {name} argv={argv[1:]!r}")
                print(f"  官方 rc={a[0]} out={a[1]!r} err={a[2]!r}")
                print(f"  rxray rc={b[0]} out={b[1]!r} err={b[2]!r}")
    total = (len(CASES) + max(0, args.mutations)) * 2
    print(f"\n共 {total} 条，差异 {diff} 条")
    return 1 if diff else 0


if __name__ == "__main__":
    sys.exit(main())
