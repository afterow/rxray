import socket, sys, time, hashlib, hmac
sys.path.insert(0, '/home/user/rxray/lab')
import chbisect as cb
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

priv, ch = cb.build()
sock = socket.create_connection(("127.0.0.1", 24463))
sock.sendall(b"\x16\x03\x01" + len(ch).to_bytes(2, "big") + ch)
sock.settimeout(5)
recs = []
# read all available records for a moment
def readrec():
    hdr = b""
    while len(hdr) < 5:
        try: d = sock.recv(5 - len(hdr))
        except socket.timeout: return None
        if not d: return None
        hdr += d
    ln = int.from_bytes(hdr[3:5], "big"); body = b""
    while len(body) < ln:
        try: d = sock.recv(ln - len(body))
        except socket.timeout: break
        if not d: break
        body += d
    return (hdr[0], body)
while True:
    r = readrec()
    if r is None: break
    recs.append(r)
    if len(recs) > 8: break
sock.close()
sh = recs[0][1]
print("records:", [(t, len(b)) for t, b in recs])
rnd = ch[6:38].hex(); time.sleep(0.4)
go = cb.go_secret(rnd)[-1]
o = 4 + 2 + 32; sid = sh[o]; o += 1 + sid + 3
el = int.from_bytes(sh[o:o+2], "big"); o += 2; end = o + el; spub = None
while o < end:
    et = int.from_bytes(sh[o:o+2], "big"); le = int.from_bytes(sh[o+2:o+4], "big")
    if et == 51: spub = sh[o+8:o+8+32]
    o += 4 + le
shared = priv.exchange(X25519PublicKey.from_public_bytes(spub))
th = hashlib.sha256(ch + sh).digest(); z = b"\x00"*32
early = cb.ex(z, z); der = cb.L(early, "derived", b"", 32); hs = cb.ex(der, shared)
my_s = cb.L(hs, "s hs traffic", th, 32)
print("my s_hs ", my_s.hex()[:16], " go s_hs", go[:16])
def key(secret): return AESGCM(bytes.fromhex(cb.L(secret, "key", b"", 16).hex()))
def try_dec(secret, body, seq):
    k = key(secret)
    iv = bytes.fromhex(cb.L(secret, "iv", b"", 12).hex())
    nonce = bytes(a ^ b for a, b in zip(iv, (seq).to_bytes(12, "big")))
    try:
        p = k.decrypt(nonce, body, None); return "OK " + p[:16].hex()
    except Exception as e: return "FAIL"
seq = 0
for idx, (t, b) in enumerate(recs[1:], start=0):
    if t != 23: continue
    print("rec", idx, "seq", seq, "mine:", try_dec(my_s, b, seq), "| go:", try_dec(bytes.fromhex(go), b, seq))
    seq += 1
