"""Darmiyan primitive + v1 (as in the whitepaper) and v2 (revised) block rules."""
import hashlib, struct
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.exceptions import InvalidSignature

P = (1 << 61) - 1

def _sqrt5():
    # 5^((P+1)/4) works only if P%4==3; P = 2^61-1, P%4 == 3
    assert P % 4 == 3
    r = pow(5, (P + 1) // 4, P)
    assert r * r % P == 5
    return r

SQRT5 = _sqrt5()
INV2 = pow(2, P - 2, P)
PHI = (1 + SQRT5) * INV2 % P
assert PHI * PHI % P == (PHI + 1) % P

F = (PHI, P - 1, 1, 0)
G = (2, 1, 1, 1)

def mul(X, Y):
    a, b, c, d = X; e, f, g, h = Y
    return ((a*e + b*g) % P, (a*f + b*h) % P, (c*e + d*g) % P, (c*f + d*h) % P)

A = mul(F, G)   # bit 0
B = mul(G, F)   # bit 1
I = (1, 0, 0, 1)

def det(X):
    a, b, c, d = X
    return (a*d - b*c) % P

assert det(A) == 1 and det(B) == 1

# ---- W : bytes -> SL2(F_P), MSB-first bit order -------------------------
_BYTE = []
for _v in range(256):
    m = I
    for _k in range(7, -1, -1):
        m = mul(m, B if (_v >> _k) & 1 else A)
    _BYTE.append(m)

def W(data: bytes):
    m = I
    for byte in data:
        m = mul(m, _BYTE[byte])
    return m

def head_bytes(H) -> bytes:
    for limb in H:
        assert 0 <= limb < P, "non-canonical limb"
    return struct.pack('>4Q', *H)

def bytes_head(b: bytes):
    H = struct.unpack('>4Q', b)
    for limb in H:
        if limb >= P:
            raise ValueError("non-canonical head encoding")
    return H

def genesis(chain_id: bytes):
    return W(hashlib.sha256(b"DARMIYAN-GENESIS-v1" + chain_id).digest())

# ---- keys ----------------------------------------------------------------
def keypair():
    sk = Ed25519PrivateKey.generate()
    pk = sk.public_key().public_bytes_raw()
    return sk, pk

def sign(sk, msg): return sk.sign(msg)

def verify(pk: bytes, sig: bytes, msg: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(pk).verify(sig, msg)
        return True
    except InvalidSignature:
        return False
