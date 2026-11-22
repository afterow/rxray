import socket, sys, time, hashlib
sys.path.insert(0,'/home/user/rxray/lab'); import chbisect as cb
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def handshake(port):
    priv, ch = cb.build()
    s = socket.create_connection(("127.0.0.1", port)); s.settimeout(3)
    s.sendall(b"\x16\x03\x01"+len(ch).to_bytes(2,"big")+ch)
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
        return (h[0], b)
    while len(recs)<3:
        r=rr()
        if r is None: break
        recs.append(r)
    s.close()
    sh = recs[0][1]
    o=4+2+32; sid=sh[o]; o+=1+sid+3
    el=int.from_bytes(sh[o:o+2],"big"); o+=2; end=o+el; spub=None
    while o<end:
        et=int.from_bytes(sh[o:o+2],"big"); le=int.from_bytes(sh[o+2:o+4],"big")
        if et==51: spub=sh[o+8:o+8+32]
        o+=4+le
    shared=priv.exchange(X25519PublicKey.from_public_bytes(spub))
    th=hashlib.sha256(ch+sh).digest(); z=b"\x00"*32
    hs=cb.ex(cb.L(cb.ex(z,z),"derived",b"",32),shared)
    return dict(rnd=ch[6:38].hex(), ch=ch, sh=sh, recs=recs,
                c=cb.L(hs,"c hs traffic",th,32), s=cb.L(hs,"s hs traffic",th,32))

def keylog(path):
    d={}
    for line in open(path, errors="ignore"):
        f=line.split()
        if len(f)==3: d[(f[1], f[0].replace("_TRAFFIC_SECRET_0","").replace("_HANDSHAKE_TRAFFIC_SECRET","_HS"))]=f[2]
    return d

r = handshake(24490)
kl = {}
for line in open("/tmp/ssl.keys"):
    f=line.split()
    if len(f)==3 and f[1]==r["rnd"]: kl[f[0]]=f[2]
print("openssl rnd match:", bool(kl))
print("mine c", r["c"].hex()); print("ossl c", kl.get("CLIENT_HANDSHAKE_TRAFFIC_SECRET"))
print("mine s", r["s"].hex()); print("ossl s", kl.get("SERVER_HANDSHAKE_TRAFFIC_SECRET"))
def dec(sec, body, seq=0, aad=b""):
    k=AESGCM(cb.L(sec,"key",b"",16)); iv=cb.L(sec,"iv",b"",12)
    n=bytes(a^b for a,b in zip(iv, seq.to_bytes(12,"big")))
    try: return k.decrypt(n, body, aad).hex()[:24]
    except Exception: return "FAIL"
enc = [x for x in r["recs"][1:] if x[0]==23]
if enc and "SERVER_HANDSHAKE_TRAFFIC_SECRET" in kl:
    print("decrypt with ossl_s:", dec(bytes.fromhex(kl["SERVER_HANDSHAKE_TRAFFIC_SECRET"]), enc[0][1], 0, b""))
    print("decrypt with mine_s:", dec(r["s"], enc[0][1], 0, b""))
