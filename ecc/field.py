"""
Arithmetic over a finite field F_p (p prime).

Everything here is built from scratch with plain Python integers
(which are arbitrary precision) -- no external big-number library.
"""


def mod_inverse(a: int, p: int) -> int:
    """
    Modular inverse of a mod p, via the extended Euclidean algorithm.

    Works for any modulus (prime or not) as long as gcd(a, p) == 1,
    which is what we actually need for correctness; Fermat's little
    theorem (pow(a, p-2, p)) only works when p is prime, so we don't
    rely on that assumption here.
    """
    a = a % p
    if a == 0:
        raise ZeroDivisionError("inverse of 0 does not exist")

    old_r, r = a, p
    old_s, s = 1, 0
    while r != 0:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_s, s = s, old_s - q * s

    if old_r != 1:
        raise ValueError(f"{a} and {p} are not coprime, no inverse exists")

    return old_s % p


def mod_sqrt(a: int, p: int) -> int:
    """
    Square root of a mod p, for p = 3 (mod 4) (true for secp256k1's field
    prime), via the simple formula a^((p+1)/4) mod p. Only used by tests
    / point decompression, not by the core signing path.
    """
    if p % 4 != 3:
        raise NotImplementedError("mod_sqrt only implemented for p = 3 mod 4")
    r = pow(a, (p + 1) // 4, p)
    if (r * r) % p != a % p:
        raise ValueError("a is not a quadratic residue mod p")
    return r
