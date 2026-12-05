import socket, sys, time, hashlib, subprocess
sys.path.insert(0, '/home/user/rxray/lab')
import chbisect as cb
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey

priv, ch = cb.build()
sock = socket.create_connection(("127.0.0.1", 24463))
sock.sendall(b"\x16\x03\x01" + len(ch).to_bytes(2, "big") + ch)
sock.settimeout(5)
hdr = sock.recv(5); ln = int.from_bytes(hdr[3:5], "big"); body = b""
while len(body) < ln: body += sock.recv(ln - len(body))
sock.close(); sh = body
rnd = ch[6:38].hex(); time.sleep(0.4)
go = cb.go_secret(rnd)[-1]

o = 4 + 2 + 32; sid = sh[o]; o += 1 + sid + 3
el = int.from_bytes(sh[o:o+2], "big"); o += 2; end = o + el; spub = None
while o < end:
    et = int.from_bytes(sh[o:o+2], "big"); le = int.from_bytes(sh[o+2:o+4], "big")
    if et == 51: spub = sh[o+8:o+8+32]; off = o + 8
    o += 4 + le
shared = priv.exchange(X25519PublicKey.from_public_bytes(spub))
print("puboffset", off, "splen32", len(spub))
th = hashlib.sha256(ch + sh).digest(); z = b"\x00"*32
early = cb.ex(z, z); der = cb.L(early, "derived", b"", 32); hs = cb.ex(der, shared)
mine = cb.L(hs, "c hs traffic", th, 32).hex()
print("mine ", mine)
print("go   ", go)
out = subprocess.run(["go", "run", "kdf.go", (ch+sh).hex(), shared.hex()], cwd="/home/user/rxray/oracle",
                     capture_output=True, text=True).stdout
print(out)
