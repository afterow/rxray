import socket, sys, time, hashlib
sys.path.insert(0,'/home/user/rxray/lab'); import chbisect as cb
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

priv, ch = cb.build()
s=socket.create_connection(("127.0.0.1",24463)); s.settimeout(3)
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
    return (h,b)
while len(recs)<6:
    r=rr()
    if r is None: break
    recs.append(r)
s.close(); time.sleep(0.5)
print([(r[0][0], len(r[1])) for r in recs])
lines=[l.split() for l in open(cb.KEYLOG) if len(l.split())==3][-8:]
def dec(sec,body,seq):
    k=AESGCM(cb.L(sec,"key",b"",16)); iv=cb.L(sec,"iv",b"",12)
    n=bytes(a^b for a,b in zip(iv,seq.to_bytes(12,"big")))
    try: return k.decrypt(n,body,b"").hex()[:16]
    except Exception: return None
for lbl,rnd,sec in lines:
    for ri in (2,3,4,5):
        for seq in (0,1,2):
            p=dec(bytes.fromhex(sec),recs[ri][1],seq)
            if p: print("HIT",lbl,rnd[:8],"rec",ri,"seq",seq,"->",p)
print("done")
