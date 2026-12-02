"""
Elliptic curve y^2 = x^3 + a*x + b over F_p, with the secp256k1
parameters (the curve Bitcoin and much of banking-adjacent tooling
uses). Point addition, doubling and scalar multiplication are all
implemented by hand -- no `ecdsa` / `coincurve` / etc. library.
"""

from dataclasses import dataclass
from .field import mod_inverse

# --- secp256k1 domain parameters (SEC 2, section 2.4.1) ---
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
A = 0
B = 7
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
H = 1  # cofactor


@dataclass(frozen=True)
class Point:
    """A point on the curve, or the point at infinity when x is None."""
    x: int = None
    y: int = None

    def is_infinity(self) -> bool:
        return self.x is None and self.y is None

    def __eq__(self, other):
        return isinstance(other, Point) and self.x == other.x and self.y == other.y


INFINITY = Point(None, None)
G = Point(GX, GY)


def is_on_curve(pt: Point) -> bool:
    """Checks y^2 = x^3 + a*x + b (mod p). Required reading every
    externally-supplied point (e.g. a public key) before using it --
    skipping this check is itself a known class of ECC vulnerability
    (invalid curve attacks)."""
    if pt.is_infinity():
        return True
    x, y = pt.x, pt.y
    if not (0 <= x < P and 0 <= y < P):
        return False
    return (y * y - (x ** 3 + A * x + B)) % P == 0


def point_add(p1: Point, p2: Point) -> Point:
    """Group law: point addition / doubling, with the point at
    infinity acting as the identity element."""
    if p1.is_infinity():
        return p2
    if p2.is_infinity():
        return p1

    if p1.x == p2.x and (p1.y + p2.y) % P == 0:
        # p1 == -p2 -> sum is the point at infinity
        return INFINITY

    if p1.x == p2.x and p1.y == p2.y:
        # doubling: slope of the tangent line
        if p1.y == 0:
            return INFINITY
        lam = (3 * p1.x * p1.x + A) * mod_inverse(2 * p1.y, P) % P
    else:
        # distinct points: slope of the secant line
        lam = (p2.y - p1.y) * mod_inverse((p2.x - p1.x) % P, P) % P

    x3 = (lam * lam - p1.x - p2.x) % P
    y3 = (lam * (p1.x - x3) - p1.y) % P
    return Point(x3, y3)


def point_neg(pt: Point) -> Point:
    if pt.is_infinity():
        return pt
    return Point(pt.x, (-pt.y) % P)


def scalar_mult_double_and_add(k: int, pt: Point) -> Point:
    """O(log k) scalar multiplication via double-and-add.
    NOT constant-time -- fine for this project's purposes (we are
    attacking the nonce, not the multiplication's timing), but the
    report calls this limitation out explicitly."""
    k = k % N
    result = INFINITY
    addend = pt
    while k:
        if k & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return result


def scalar_mult_montgomery_ladder(k: int, pt: Point) -> Point:
    """Constant-time-shaped alternative: at every iteration we do
    exactly one addition and one doubling regardless of the bit
    value, which is the standard first step towards defending
    scalar multiplication against simple timing / power attacks."""
    k = k % N
    r0, r1 = INFINITY, pt
    for i in range(k.bit_length() - 1, -1, -1):
        bit = (k >> i) & 1
        if bit == 0:
            r1 = point_add(r0, r1)
            r0 = point_add(r0, r0)
        else:
            r0 = point_add(r0, r1)
            r1 = point_add(r1, r1)
    return r0


# Default scalar multiplication used by the rest of the project.
scalar_mult = scalar_mult_double_and_add
