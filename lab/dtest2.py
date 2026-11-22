import socket, sys, time, hashlib
sys.path.insert(0, '/home/user/rxray/lab')
import chbisect as cb
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
KEYLOG = cb.KEYLOG

def keylog(rnd):
    d = {}
    for line in open(KEYLOG):
        f = line.split()
        if len(f) == 3 and f[1] == rnd: d[f[0]] = f[2]
    return d

priv, ch = cb.build()
s = socket.create_connection(("127.0.0.1", 24463)); s.settimeout(3)
s.sendall(b"\x16\x03\x01" + len(ch).to_bytes(2, "big") + ch)
recs = []
def readrec():
    hdr = b""
    while len(hdr) < 5:
        try: d = s.recv(5 - len(hdr))
        except socket.timeout: return None
        if not d: return None
        hdr += d
    ln = int.from_bytes(hdr[3:5], "big"); body = b""
    while len(body) < ln:
        try: d = s.recv(ln - len(body))
        except socket.timeout: break
        body += d
    return (hdr[0], body)
while len(recs) < 4:
    r = readrec()
    if r is None: break
    recs.append(r)
s.close()
sh = recs[0][1]; rnd = ch[6:38].hex(); time.sleep(0.5)
kl = keylog(rnd)
print("keylog labels:", list(kl))
o = 4+2+32; sid = sh[o]; o += 1+sid+3
el = int.from_bytes(sh[o:o+2], "big"); o += 2; end = o+el; spub=None
while o < end:
    et = int.from_bytes(sh[o:o+2],"big"); le = int.from_bytes(sh[o+2:o+4],"big")
    if et == 51: spub = sh[o+8:o+8+32]
    o += 4+le
shared = priv.exchange(X25519PublicKey.from_public_bytes(spub))
th = hashlib.sha256(ch+sh).digest(); z=b"\x00"*32
hs = cb.ex(cb.L(cb.ex(z,z),"derived",b"",32), shared)
mine_c = cb.L(hs,"c hs traffic",th,32); mine_s = cb.L(hs,"s hs traffic",th,32)
print("mine c", mine_c.hex()[:20], "\ngo   c", kl.get("CLIENT_HANDSHAKE_TRAFFIC_SECRET","")[:20])
print("mine s", mine_s.hex()[:20], "\ngo   s", kl.get("SERVER_HANDSHAKE_TRAFFIC_SECRET","")[:20])

def dec(secret, body, seq=0):
    k = AESGCM(cb.L(secret,"key",b"",16)); iv = cb.L(secret,"iv",b"",12)
    nonce = bytes(a^b for a,b in zip(iv, seq.to_bytes(12,"big")))
    try: return "OK "+k.decrypt(nonce, body, b"").hex()[:24]
    except Exception: return "FAIL"
cand = {"mine_s": mine_s, "mine_c": mine_c,
        "go_s": bytes.fromhex(kl["SERVER_HANDSHAKE_TRAFFIC_SECRET"]) if "SERVER_HANDSHAKE_TRAFFIC_SECRET" in kl else b"",
        "go_c": bytes.fromhex(kl["CLIENT_HANDSHAKE_TRAFFIC_SECRET"]) if "CLIENT_HANDSHAKE_TRAFFIC_SECRET" in kl else b""}
for name, sec in cand.items():
    if not sec: continue
    print(name, "->", dec(sec, recs[2][1]))
