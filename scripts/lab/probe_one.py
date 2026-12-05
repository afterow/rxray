import socket, os, sys, time, hashlib
sys.path.insert(0, '/home/user/rxray/lab')
import chbisect as cb
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey

priv, ch = cb.build()
sock = socket.create_connection(("127.0.0.1", 24463))
sock.sendall(b"\x16\x03\x01" + len(ch).to_bytes(2, "big") + ch)
sock.settimeout(5)
hdr = sock.recv(5); ln = int.from_bytes(hdr[3:5], "big"); body = b""
while len(body) < ln: body += sock.recv(ln - len(body))
sock.close()
sh = body
rnd = ch[6:38].hex()
time.sleep(0.3)
go = cb.go_secret(rnd)[-1]
print("CH", ch.hex()); print("SH", sh.hex()); print("GO", go); print("RND", rnd)
def calc(spub):
    shared = priv.exchange(X25519PublicKey.from_public_bytes(spub))
    th = hashlib.sha256(ch + sh).digest(); z = b"\x00" * 32
    early = cb.ex(early_salt := z, z) if False else cb.ex(z, z)
    der = cb.L(early, "derived", b"", 32); hs = cb.ex(der, shared)
    return cb.L(hs, "c hs traffic", th, 32).hex(), cb.L(hs, "s hs traffic", th, 32).hex()
print("--- sweep SH windows")
for i in range(0, len(sh) - 32):
    try: c, s = calc(sh[i:i+32])
    except Exception: continue
    if c == go: print("HIT offset", i, "c", c)
# also sweep CH windows as extra sanity
print("done")
