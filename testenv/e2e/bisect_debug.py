import socket, sys

path = sys.argv[1] if len(sys.argv) > 1 else 'hello.bin'
port = int(sys.argv[2]) if len(sys.argv) > 2 else 24463

d = open(path, 'rb').read()
b = d[5:]
p = 4 + 2 + 32
sl = b[p]
p += 1 + sl
cn = int.from_bytes(b[p:p + 2], 'big')
p += 2 + 2 * cn
cl = b[p]
p += 1 + cl
pre = b[:p]
el = int.from_bytes(b[p:p + 2], 'big')
p += 2
exts = []
start = p
while p < start + el:
    t = int.from_bytes(b[p:p + 2], 'big')
    ln = int.from_bytes(b[p + 2:p + 4], 'big')
    exts.append((t, bytes(b[p:p + 4 + ln])))
    p += 4 + ln
print('suites', cn, 'exts', [(hex(t), len(x) - 4) for t, x in exts],
      'declared_ext_len', el, 'consumed', p - start)


def build(sub):
    total = b''.join(x for _, x in sub)
    hb = bytearray(pre) + bytearray(len(total).to_bytes(2, 'big')) + bytearray(total)
    hb[1:4] = (len(hb) - 4).to_bytes(3, 'big')
    return b'\x16\x03\x01' + len(hb).to_bytes(2, 'big') + bytes(hb)


def probe(data, label):
    s = socket.create_connection(('127.0.0.1', port))
    s.sendall(data)
    try:
        s.settimeout(1.5)
        r = s.recv(48)
        kind = 'SERVERHELLO' if r[:1] == b'\x16' else 'ALERT ' + r.hex()
    except Exception:
        kind = 'TIMEOUT/RST'
    s.close()
    print(f'{label:22s} -> {kind}')


probe(d, 'as-is')
for i, (t, x) in enumerate(exts):
    probe(build([e for j, e in enumerate(exts) if j != i]), f'without {t:#06x}')
