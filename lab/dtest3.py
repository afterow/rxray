import socket, sys, time, hashlib
sys.path.insert(0, '/home/user/rxray/lab')
import chbisect as cb
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def keylog(rnd):
    d = {}
    for line in open(cb.KEYLOG):
        f = line.split()
        if len(f) == 3 and f[1] == rnd: d[f[0]] = f[2]
    return d

priv, ch = cb.build()
s = socket.create_connection(("127.0.0.1", 24463)); s.settimeout(3)
s.sendall(b"\x16\x03\x01" + len(ch).to_bytes(2,"big") + ch)
recs=[]
def rr():
    h=b""
    while len(h)<5:
        try: d=s.recv(5-len(h))
        except socket.timeout: return None
        if not d: return None
        h+=d
    ln=int.from_bytes(h[3:5],"big"); b=b""
    while len(b)<ln:
        try: d=s.recv(ln-len(b))
        except socket.timeout: break
        b+=d
    return (h[0],b)
while len(recs)<4:
    r=rr(); 
    if r is None: break
    recs.append(r)
s.close(); sh=recs[0][1]; rnd=ch[6:38].hex(); time.sleep(0.5); kl=keylog(rnd)

o=4+2+32; sid=sh[o]; o+=1+sid+3
el=int.from_bytes(sh[o:o+2],"big"); o+=2; end=o+el; spub=None
while o<end:
    et=int.from_bytes(sh[o:o+2],"big"); le=int.from_bytes(sh[o+2:o+4],"big")
    if et==51: spub=sh[o+8:o+8+32]
    o+=4+le
my=priv.public_key().public_bytes_raw()
chpub=ch[ch.index(b"\x00\x1d\x00\x20")+3+2:][:32] if b"\x00\x1d\x00\x20" in ch else None
print("priv pub", my.hex()); print("ch  pub", chpub.hex() if chpub else None, "eq", chpub==my)
print("sh  pub", spub.hex())
shared=priv.exchange(X25519PublicKey.from_public_bytes(spub))
th=hashlib.sha256(ch+sh).digest(); z=b"\x00"*32
hs=cb.ex(cb.L(cb.ex(z,z),"derived",b"",32),shared)
mine_c=cb.L(hs,"c hs traffic",th,32); mine_s=cb.L(hs,"s hs traffic",th,32)
print("mine c",mine_c.hex()); print("go   c",kl.get("CLIENT_HANDSHAKE_TRAFFIC_SECRET"))
print("mine s",mine_s.hex()); print("go   s",kl.get("SERVER_HANDSHAKE_TRAFFIC_SECRET"))
def dec(sec, body, seq=0):
    k=AESGCM(cb.L(sec,"key",b"",16)); iv=cb.L(sec,"iv",b"",12)
    n=bytes(a^b for a,b in zip(iv, seq.to_bytes(12,"big")))
    try: return "OK "+k.decrypt(n,body,b"").hex()[:20]
    except Exception as e: return "FAIL"
print("decrypt recs[2] with go_s:", dec(bytes.fromhex(kl["SERVER_HANDSHAKE_TRAFFIC_SECRET"]), recs[2][1]))
print("decrypt recs[2] with mine_s:", dec(mine_s, recs[2][1]))
