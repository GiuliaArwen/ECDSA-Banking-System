"""
ECDSA signing and verification over secp256k1, built on top of our
own curve.py. Supports several nonce ("k") generation modes so the
same code base can run in a deliberately vulnerable mode (for the
attack demo) and a secure mode (RFC 6979 deterministic nonces).
"""

import hashlib
import hmac
import secrets

from .curve import G, N, P, Point, is_on_curve, point_add, scalar_mult, mod_inverse

# --- keys -------------------------------------------------------------


def generate_keypair():
    """Private key d in [1, n-1], public key Q = d*G."""
    d = secrets.randbelow(N - 1) + 1
    Q = scalar_mult(d, G)
    return d, Q


# --- hashing ------------------------------------------------------------


def _hash_to_int(message: bytes) -> int:
    """SHA-256 the message, then reduce to an integer mod n, left-
    truncating if the hash is longer than n's bit length (per
    SEC1 / FIPS 186-4)."""
    h = hashlib.sha256(message).digest()
    e = int.from_bytes(h, "big")
    n_bitlen = N.bit_length()
    h_bitlen = len(h) * 8
    if h_bitlen > n_bitlen:
        e >>= (h_bitlen - n_bitlen)
    return e


# --- nonce generation -----------------------------------------------------


def nonce_csprng(_d: int, _h: int) -> int:
    """Secure baseline: a fresh, uniformly random k in [1, n-1] from the
    OS CSPRNG for every signature."""
    return secrets.randbelow(N - 1) + 1


def nonce_fixed(_d: int, _h: int, *, value: int = 1234567890) -> int:
    """DELIBERATELY VULNERABLE: always returns the same k. Simulates a
    buggy RNG / hard-coded nonce (e.g. the 2010 Sony PS3 ECDSA bug).
    Never use outside the attack demo."""
    return value % N or 1


def nonce_rfc6979(d: int, h: int) -> int:
    """
    Deterministic nonce generation per RFC 6979, using HMAC-SHA256.

    Rationale: removes the RNG from the attack surface entirely --
    the same (private key, message) pair always derives the same k,
    but two different messages derive two different (unpredictable,
    unrelated) nonces, so nonce reuse across distinct messages
    becomes structurally impossible instead of merely "shouldn't
    happen if the RNG behaves".
    """
    qlen = N.bit_length()
    holen = hashlib.sha256().digest_size

    def bits2int(b):
        v = int.from_bytes(b, "big")
        blen = len(b) * 8
        if blen > qlen:
            v >>= (blen - qlen)
        return v

    def int2octets(x):
        return x.to_bytes((qlen + 7) // 8, "big")

    def bits2octets(b):
        z1 = bits2int(b)
        z2 = z1 - N if z1 >= N else z1
        return int2octets(z2 % N)

    h1 = h.to_bytes(32, "big") if isinstance(h, int) else h
    # h is already reduced mod n as an int in this codebase; re-derive
    # the raw bits2octets input from it directly.
    x = int2octets(d)
    hbits = bits2octets(h1)

    V = b"\x01" * holen
    K = b"\x00" * holen
    K = hmac.new(K, V + b"\x00" + x + hbits, hashlib.sha256).digest()
    V = hmac.new(K, V, hashlib.sha256).digest()
    K = hmac.new(K, V + b"\x01" + x + hbits, hashlib.sha256).digest()
    V = hmac.new(K, V, hashlib.sha256).digest()

    while True:
        T = b""
        while len(T) < (qlen + 7) // 8:
            V = hmac.new(K, V, hashlib.sha256).digest()
            T += V
        k = bits2int(T)
        if 1 <= k < N:
            return k
        K = hmac.new(K, V + b"\x00", hashlib.sha256).digest()
        V = hmac.new(K, V, hashlib.sha256).digest()


NONCE_MODES = {
    "csprng": nonce_csprng,
    "rfc6979": nonce_rfc6979,
    "fixed": nonce_fixed,  # vulnerable, demo-only
}


# --- sign / verify ------------------------------------------------------


def sign(message: bytes, d: int, nonce_mode: str = "rfc6979", k: int = None,
         low_s: bool = True):
    """Returns (r, s). If k is not supplied, it's derived from
    `nonce_mode`. Loops in the (astronomically unlikely) case r or s
    comes out 0, as the spec requires.

    `low_s` normalizes the result to the canonical low-s signature
    (BIP-62): if s > n/2, return n - s. Both (r, s) and (r, n-s) are
    valid ECDSA signatures, but signing servers that enforce the low-s
    anti-malleability rule will reject the high-s twin, so a well-behaved
    signer should emit the canonical form. The vulnerable fixed-nonce
    demo passes low_s=False so the raw equation stays simple for the
    nonce-reuse key recovery.
    """
    h = _hash_to_int(message)
    nonce_fn = NONCE_MODES[nonce_mode]
    explicit_nonce = (k is not None) or (nonce_mode == "fixed")

    while True:
        kk = k if k is not None else nonce_fn(d, h)
        R = scalar_mult(kk, G)
        r = R.x % N
        if r == 0:
            k = None
            continue
        s = (mod_inverse(kk, N) * (h + r * d)) % N
        if s == 0:
            k = None
            continue
        if not explicit_nonce and low_s and s > N // 2:
            s = N - s
        return r, s


def verify(message: bytes, Q: Point, r: int, s: int) -> bool:
    """Standard ECDSA verification. Rejects out-of-range r/s and
    off-curve public keys up front -- both are real-world attack
    surfaces (invalid curve / invalid signature parameter attacks),
    not just pedantry."""
    if not (1 <= r < N and 1 <= s < N):
        return False
    if not is_on_curve(Q) or Q.is_infinity():
        return False

    h = _hash_to_int(message)
    w = mod_inverse(s, N)
    u1 = (h * w) % N
    u2 = (r * w) % N
    R = point_add(scalar_mult(u1, G), scalar_mult(u2, Q))
    if R.is_infinity():
        return False
    return (R.x % N) == r


def is_low_s(s: int) -> bool:
    """BIP-62 / malleability-fix style rule: only accept the 'low'
    member of the (s, n-s) pair that both verify for the same
    message. Enforcing this at the server blocks the classic
    signature-malleability trick."""
    return s <= N // 2
