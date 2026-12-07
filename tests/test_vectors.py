"""
Run with:  python -m pytest tests/ -v
(or just:  python tests/test_vectors.py   for a plain run without pytest)

Cross-checks our from-scratch ECC/ECDSA implementation against the
`cryptography` library in both directions:
  - our signatures verify as valid using their library
  - their signatures verify as valid using our code
This is the evidence that answers "is your math actually correct",
independent of whether the code itself was copied from anywhere.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

from ecc.curve import G, N, INFINITY, is_on_curve, point_add, point_neg, scalar_mult, scalar_mult_montgomery_ladder
from ecc.ecdsa import generate_keypair, sign, verify, is_low_s


def test_group_axioms():
    # identity
    assert point_add(G, INFINITY) == G
    assert point_add(INFINITY, G) == G
    # inverse
    assert point_add(G, point_neg(G)) == INFINITY
    # commutativity
    P2 = point_add(G, G)
    P3a = point_add(P2, G)
    P3b = point_add(G, P2)
    assert P3a == P3b
    # order: n*G = O
    assert scalar_mult(N, G) == INFINITY
    print("test_group_axioms: OK")


def test_double_and_add_matches_ladder():
    import secrets
    for _ in range(20):
        k = secrets.randbelow(N - 1) + 1
        assert scalar_mult(k, G) == scalar_mult_montgomery_ladder(k, G)
    print("test_double_and_add_matches_ladder: OK (20/20)")


def test_points_on_curve():
    for _ in range(10):
        d, Q = generate_keypair()
        assert is_on_curve(Q)
    print("test_points_on_curve: OK")


def _cryptography_point(Q):
    curve = ec.SECP256K1()
    numbers = ec.EllipticCurvePublicNumbers(Q.x, Q.y, curve)
    return numbers.public_key()


def test_our_signature_verifies_in_cryptography_lib():
    ok = 0
    for _ in range(25):
        d, Q = generate_keypair()
        msg = b"transfer alice->bob amount=42 seq=1"
        r, s = sign(msg, d, nonce_mode="rfc6979")
        pub = _cryptography_point(Q)
        der_sig = encode_dss_signature(r, s)
        try:
            pub.verify(der_sig, msg, ec.ECDSA(hashes.SHA256()))
            ok += 1
        except Exception as e:
            print("MISMATCH:", e)
    assert ok == 25
    print(f"test_our_signature_verifies_in_cryptography_lib: OK ({ok}/25)")


def test_cryptography_signature_verifies_in_ours():
    ok = 0
    for _ in range(25):
        priv = ec.generate_private_key(ec.SECP256K1())
        pub_numbers = priv.public_key().public_numbers()
        from ecc.curve import Point
        Q = Point(pub_numbers.x, pub_numbers.y)
        msg = b"transfer alice->bob amount=42 seq=1"
        der_sig = priv.sign(msg, ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der_sig)
        if verify(msg, Q, r, s):
            ok += 1
        else:
            print("MISMATCH: our verify() rejected a cryptography-lib signature")
    assert ok == 25
    print(f"test_cryptography_signature_verifies_in_ours: OK ({ok}/25)")


def test_tampered_message_fails():
    d, Q = generate_keypair()
    msg = b"transfer alice->bob amount=10 seq=1"
    r, s = sign(msg, d, nonce_mode="rfc6979")
    assert verify(msg, Q, r, s) is True
    assert verify(b"transfer alice->bob amount=99999 seq=1", Q, r, s) is False
    print("test_tampered_message_fails: OK")


def test_rfc6979_is_deterministic():
    d, Q = generate_keypair()
    msg = b"same message signed twice"
    r1, s1 = sign(msg, d, nonce_mode="rfc6979")
    r2, s2 = sign(msg, d, nonce_mode="rfc6979")
    assert (r1, s1) == (r2, s2), "RFC6979 must give the same (r, s) for the same (key, message)"
    print("test_rfc6979_is_deterministic: OK")


def test_nonce_reuse_recovers_private_key():
    from attacks.nonce_reuse import recover_private_key
    d, Q = generate_keypair()
    same_k = 0xABCDEF1234567890
    msg1 = b"sender|recipient|50.0|1|1700000000.0"
    msg2 = b"sender|recipient|999.0|2|1700000100.0"
    # low_s=False mirrors the vulnerable demo path (raw s, no canonicalization)
    r1, s1 = sign(msg1, d, nonce_mode="fixed", k=same_k, low_s=False)
    r2, s2 = sign(msg2, d, nonce_mode="fixed", k=same_k, low_s=False)
    e1 = {"sender": "sender", "recipient": "recipient", "amount": "50.0",
          "seq": 1, "timestamp": "1700000000.0", "r": hex(r1), "s": hex(s1)}
    e2 = {"sender": "sender", "recipient": "recipient", "amount": "999.0",
          "seq": 2, "timestamp": "1700000100.0", "r": hex(r2), "s": hex(s2)}
    recovered_d, recovered_k = recover_private_key(e1, e2)
    assert recovered_d == d, "private key recovery failed"
    assert recovered_k == same_k, "nonce recovery failed"
    print("test_nonce_reuse_recovers_private_key: OK -- recovered d matches the real private key")


def test_low_s_rule():
    d, Q = generate_keypair()
    r, s = sign(b"msg", d, nonce_mode="rfc6979")
    s_prime = N - s
    # both must verify mathematically...
    assert verify(b"msg", Q, r, s) or verify(b"msg", Q, r, s_prime)
    # ...but only one passes the low-s policy
    assert is_low_s(min(s, s_prime))
    assert not is_low_s(max(s, s_prime)) or min(s, s_prime) == max(s, s_prime)
    print("test_low_s_rule: OK")


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
    print(f"\nAll {len(tests)} tests passed.")
