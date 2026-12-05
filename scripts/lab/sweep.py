import sys, time, json, hashlib, hmac
sys.path.insert(0, '/home/user/rxray/lab')
from chbisect import build, ex, L, go_secret
import chbisect as cb
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey

priv, ch = build()
r = cb.send_with_sh(priv, ch) if hasattr(cb, 'send_with_sh') else None
