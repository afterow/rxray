import socket, os, hmac, hashlib, struct, sys, time

PROBE_PORT = int(os.environ.get("PROBE_PORT", "24463"))
KEYLOG = os.environ.get("KEYLOG", "/home/user/rxray/testenv/probe/keylog.txt")

def ex(s, i, h=hashlib.sha256): return hmac.new(s, i, h).digest()
def expand(p, info, l, h=hashlib.sha256):
    o = b""; t = b""
    for n in range(1, 3):
        t = hmac.new(p, t + info + bytes([n]), h).digest(); o += t
        if len(o) >= l: break
    return o[:l]
def L(s, lbl, c, l, h=hashlib.sha256):
    f = b"tls13 " + lbl.encode()
    return expand(s, bytes([l]) + bytes([len(f)]) + f + bytes([len(c)]) + c, l, h)

def default_exts(pub, sni=True, groups=(0x1d,), sig=True, versions_early=False, extra_note=None):
    exts = []
    if sni:
        host = b"www.microsoft.com"
        exts.append((0x0000, (2 + 1 + len(host)).to_bytes(2, "big") + b"\x00" + len(host).to_bytes(2, "big") + host))
    if not versions_early:
        pass
    exts.append((0x000a, (2 * len(groups)).to_bytes(2, "big") + b"".join(struct.pack(">H", g) for g in groups)))
    if sig:
        exts.append((0x000d, b"\x00\x0a" + b"\x08\x07\x08\x04\x04\x03\x05\x03\x06\x03"))
    ks = (4 + len(pub)).to_bytes(2, "big") + struct.pack(">H", 0x1d) + len(pub).to_bytes(2, "big") + pub
    if versions_early:
        exts.append((0x002b, b"\x02\x03\x04"))
        exts.append((0x0033, ks))
    else:
        exts.append((0x0033, ks))
        exts.append((0x002b, b"\x02\x03\x04"))
    return exts

def build(sid_len=32, **kw):
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    priv = X25519PrivateKey.generate()
    pub = priv.public_key().public_bytes_raw()
    rnd = os.urandom(32)
    eb = b"".join(struct.pack(">HH", t, len(b)) + b for t, b in default_exts(pub, **kw))
    ciphers = (0x1301,)
    body = (b"\x03\x03" + rnd + bytes([sid_len]) + (os.urandom(sid_len) if sid_len else b"") +
            (2 * len(ciphers)).to_bytes(2, "big") + b"".join(struct.pack(">H", c) for c in ciphers) +
            b"\x01\x00" + len(eb).to_bytes(2, "big") + eb)
    return priv, b"\x01" + len(body).to_bytes(3, "big") + body

def send(priv, ch):
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
    sock = socket.create_connection(("127.0.0.1", PROBE_PORT))
    sock.sendall(b"\x16\x03\x01" + len(ch).to_bytes(2, "big") + ch)
    sock.settimeout(5)
    hdr = sock.recv(5)
    if len(hdr) < 5: raise RuntimeError("server closed: %r" % hdr)
    ln = int.from_bytes(hdr[3:5], "big"); body = b""
    while len(body) < ln:
        chunk = sock.recv(ln - len(body))
        if not chunk: break
        body += chunk
    sock.close()
    sh = body
    o = 4 + 2 + 32; sid = sh[o]; o += 1 + sid; o += 3
    el = int.from_bytes(sh[o:o + 2], "big"); o += 2; end = o + el; spub = None
    while o < end:
        et = int.from_bytes(sh[o:o + 2], "big"); le = int.from_bytes(sh[o + 2:o + 4], "big")
        if et == 51: spub = sh[o + 8:o + 8 + 32]
        o += 4 + le
    shared = priv.exchange(X25519PublicKey.from_public_bytes(spub))
    th = hashlib.sha256(ch + sh).digest(); z = b"\x00" * 32
    early = ex(z, z); der = L(early, "derived", b"", 32); hs = ex(der, shared)
    return dict(random=ch[6:38].hex(), c=L(hs, "c hs traffic", th, 32).hex(),
                s=L(hs, "s hs traffic", th, 32).hex(), shlen=len(sh))

def go_secret(rnd):
    got = []
    for line in open(KEYLOG):
        f = line.split()
        if len(f) == 3 and f[0] == "CLIENT_HANDSHAKE_TRAFFIC_SECRET" and f[1] == rnd:
            got.append(f[2])
    return got

VARIANTS = [
    ("baseline sid32", dict()),
    ("sid0", dict(sid_len=0)),
    ("no sni", dict(sni=False)),
    ("versions first", dict(versions_early=True)),
    ("no sigalgs", dict(sig=False)),
    ("groups x25519+mlkem", dict(groups=(0x11ec, 0x1d))),
]

def main():
  for name, kw in VARIANTS:
      priv, ch = build(**kw)
      r = send(priv, ch)
      time.sleep(0.2)
      go = go_secret(r["random"])
      ok = any(g == r["c"] for g in go)
      print(f"{name:22s} len={len(ch):4d} sh={r['shlen']:3d} mine={r['c'][:16]} go={go[-1][:16] if go else '-':16s} {'MATCH' if ok else 'DIFF'}")

if __name__ == "__main__":
    main()
