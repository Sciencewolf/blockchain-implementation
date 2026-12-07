"""
Elliptic curve arithmetic and ECDSA, implemented from scratch.

Curve:  y^2 = x^3 + a*x + b  over F_p        (NIST P-256)
Same code as the ECC-digital-signature project; here it signs and verifies the
transactions of the blockchain.

The point at infinity O (the identity of the group) is represented by None.
"""

import hashlib
import secrets

# --- Curve parameters: NIST P-256 -------------------------------------------
p  = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
a  = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC
b  = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
Gx = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
Gy = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
n  = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
G  = (Gx, Gy)


def check_curve_parameters():
    """p > 3 and 4a^3 + 27b^2 != 0 (mod p), otherwise the curve is singular."""
    if p <= 3:
        raise ValueError("p must be a prime greater than 3")
    if (4 * a ** 3 + 27 * b ** 2) % p == 0:
        raise ValueError("singular curve: 4a^3 + 27b^2 = 0 (mod p)")
    if not on_curve(G):
        raise ValueError("generator point is not on the curve")


def on_curve(P):
    """Evaluate the curve equation with the point's coordinates."""
    if P is None:
        return True
    x, y = P
    return 0 <= x < p and 0 <= y < p and (y * y - (x * x * x + a * x + b)) % p == 0


def point_neg(P):
    if P is None:
        return None
    x, y = P
    return (x, -y % p)


def point_double(P):
    """2P. If y = 0 the tangent is vertical and 2P = O; also 2O = O."""
    if P is None:
        return None

    x1, y1 = P
    if y1 % p == 0:
        return None

    lam = (3 * x1 * x1 + a) * pow(2 * y1, -1, p) % p
    x3 = (lam * lam - 2 * x1) % p
    y3 = (lam * (x1 - x3) - y1) % p
    return (x3, y3)


def point_add(P, Q):
    """P + Q, with P + O = P, O + Q = Q, P + (-P) = O and P + P = 2P."""
    if P is None:
        return Q
    if Q is None:
        return P

    x1, y1 = P
    x2, y2 = Q

    if x1 == x2 and (y1 + y2) % p == 0:
        return None

    if P == Q:
        return point_double(P)

    lam = (y2 - y1) * pow(x2 - x1, -1, p) % p
    x3 = (lam * lam - x1 - x2) % p
    y3 = (lam * (x1 - x3) - y1) % p
    return (x3, y3)


def scalar_mul(k, P):
    """Double-and-add: R = O, A = P; while k > 0: if k is odd R += A; A = 2A; k //= 2."""
    R = None
    A = P
    while k > 0:
        if k & 1:
            R = point_add(R, A)
        A = point_double(A)
        k >>= 1
    return R


def hash_message(msg):
    return int.from_bytes(hashlib.sha256(msg).digest(), "big")


def generate_keys():
    """Private key d in {1, ..., n-1}, public key Q = d*G."""
    d = secrets.randbelow(n - 1) + 1
    Q = scalar_mul(d, G)
    return d, Q


def sign(d, msg):
    z = hash_message(msg)
    while True:
        k = secrets.randbelow(n - 1) + 1
        x1, _ = scalar_mul(k, G)
        r = x1 % n

        if r == 0:
            continue

        s = pow(k, -1, n) * (z + d * r) % n
        if s == 0:
            continue

        return (r, s)


def verify(Q, msg, signature):
    r, s = signature
    if not (1 <= r < n and 1 <= s < n):
        return False

    z = hash_message(msg)
    w = pow(s, -1, n)
    u1 = z * w % n
    u2 = r * w % n

    X = point_add(scalar_mul(u1, G), scalar_mul(u2, Q))
    if X is None:
        return False

    return X[0] % n == r


def _check_hex(text, length, what):
    if not isinstance(text, str) or len(text) != length or any(
        c not in "0123456789abcdefABCDEF" for c in text
    ):
        raise ValueError(f"invalid {what}: expected {length} hex characters")


def key_to_hex(Q):
    return f"{Q[0]:064x}{Q[1]:064x}"


def key_from_hex(text):
    _check_hex(text, 128, "public key")
    Q = (int(text[:64], 16), int(text[64:], 16))
    if not on_curve(Q):
        raise ValueError("invalid public key: point is not on the curve")

    return Q


def sig_to_hex(signature):
    return f"{signature[0]:064x}{signature[1]:064x}"


def sig_from_hex(text):
    _check_hex(text, 128, "signature")
    return (int(text[:64], 16), int(text[64:], 16))


check_curve_parameters()
