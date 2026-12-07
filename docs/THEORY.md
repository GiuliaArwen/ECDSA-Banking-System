# Mathematical Foundations of ECDSA

This document collects the definitions, properties and proofs behind the
implementation in [`ecc/`](../ecc). It is intended as the theory section of
the project report.

---

## 1. The finite field `F_p`

Let `p` be a prime. The set `F_p = {0, 1, ..., p-1}` together with addition
and multiplication modulo `p` is a **field**: every non-zero element has a
multiplicative inverse.

**Inverse.** For `a != 0 mod p`, the extended Euclidean algorithm gives
`u, v` with `u*a + v*p = gcd(a, p) = 1`, hence `u*a ≡ 1 (mod p)` and
`a^-1 = u mod p`. This is implemented by `field.mod_inverse`.

---

## 2. Elliptic curves over `F_p`

**Definition.** An elliptic curve over `F_p` is the set of points `(x, y)` in
`F_p^2` satisfying

```
y^2 = x^3 + a*x + b      (mod p)
```

together with a distinguished **point at infinity** `O`.

**Regularity.** The curve is *regular* (non-singular) iff its discriminant

```
Δ = 4*a^3 + 27*b^2  ≠ 0   (mod p)
```

If `Δ = 0` the curve has a singular point and does not form a group.

`secp256k1` (used here) has `a = 0`, `b = 7`, a 256-bit prime `p`, and a
generator `G` whose order is the prime `n`:

```
n*G = O.
```

These constants live in [`ecc/curve.py`](../ecc/curve.py).

---

## 3. The group law

### 3.1 Geometric definition

For two points `P, Q` on the curve, the line through them meets the curve in
a third point `S` (counting tangency/multiplicity). Define

```
P + Q = -S,
```

where `-S` is the reflection of `S` across the x-axis. With `O` acting as the
identity, this makes `(E, +)` an abelian group.

### 3.2 Algebraic formulas (implemented in `point_add`)

For `P = (x1, y1)`, `Q = (x2, y2)`:

- If `P = O`, return `Q`; if `Q = O`, return `P`.
- If `x1 = x2` and `y1 + y2 ≡ 0`, then `P = -Q`, so `P + Q = O`.
- If `P = Q` (doubling) and `y1 != 0`:

  ```
  λ = (3*x1^2 + a) / (2*y1)     (mod p)
  ```

  If `y1 = 0`, the tangent is vertical and `2P = O`.
- Otherwise (distinct points):

  ```
  λ = (y2 - y1) / (x2 - x1)     (mod p)
  ```

Then

```
x3 = λ^2 - x1 - x2      (mod p)
y3 = λ*(x1 - x3) - y1   (mod p)
P + Q = (x3, y3).
```

Division is multiplication by the modular inverse (`mod_inverse`).

### 3.3 Proof that `(E, +)` is an abelian group

- **Closure.** The sum point is constructed from a line/cubic intersection,
  so by definition it lies on the curve (and the formulas above produce a
  point satisfying the curve equation). `O` is included by convention.
- **Identity.** `P + O = O + P = P` by the first case of the formula; `O`
  plays the role of zero.
- **Inverse.** For `P = (x, y)`, the point `-P = (x, -y)` lies on the curve
  since only `y^2` appears. Then `P + (-P)` hits the vertical line, giving
  `O`. Every element has an inverse.
- **Commutativity.** The line through `P, Q` is the same as the line through
  `Q, P`, so `P + Q = Q + P`.
- **Associativity.** Holds for the chord–tangent construction; an elementary
  proof uses the fact that two cubics meeting in eight points meet in a
  ninth (a special case of Bézout / the Cayley–Bacharach theorem), which
  forces `(P+Q)+R = P+(Q+R)`. Algebraically it can also be verified directly
  from the formulas. This is the one axiom that is asserted here rather
  than expanded line-by-line.

---

## 4. Scalar multiplication and ECDLP

Repeated addition defines scalar multiplication:

```
k*P = P + P + ... + P    (k times),   0*P = O.
```

It is computed in `O(log k)` group operations by **double-and-add**
(`scalar_mult_double_and_add`), and a constant-time-shaped alternative is
provided (`scalar_mult_montgomery_ladder`). That scalar multiplication is
one-way is the security assumption of ECC:

**Elliptic Curve Discrete Logarithm Problem (ECDLP).** Given points `P` and
`Q = k*P`, find `k`. No efficient classical algorithm is known for a
well-chosen curve; the best known attacks are exponential in the bit length
of `n`. This is why 256-bit ECC gives roughly the security of 3072-bit RSA.

---

## 5. ECDSA

### 5.1 Key generation

1. Choose private key `d` uniformly in `[1, n-1]`.
2. Public key `Q = d*G`.

### 5.2 Signing a message `m`

1. Compute `h = Hash(m)` reduced to an integer mod `n` (`_hash_to_int`).
2. Choose a **secret, fresh, unpredictable** nonce `k` in `[1, n-1]`.
3. Compute `R = k*G` and `r = R.x mod n`. If `r = 0`, restart.
4. Compute `s = k^-1 * (h + r*d) mod n`. If `s = 0`, restart.
5. Signature is `(r, s)`.

### 5.3 Verification

Given `(r, s)`, message hash `h`, and public key `Q`:

1. Reject unless `1 <= r, s < n` and `Q` is a valid point on the curve.
2. `w = s^-1 mod n`.
3. `u1 = h*w mod n`, `u2 = r*w mod n`.
4. `R' = u1*G + u2*Q`.
5. Accept iff `R'` is not `O` and `R'.x mod n = r`.

### 5.4 Proof of correctness

We must show that a correctly produced signature always verifies. Starting
from the signing equation

```
s = k^-1 (h + r d)  (mod n),
```

multiply both sides by `s^-1 k`:

```
k = s^-1 (h + r d) = s^-1 h + s^-1 r d = u1 + u2 d   (mod n).
```

Now multiply by the generator `G` (scalar multiplication is a group
homomorphism: `(α+β)G = αG + βG`):

```
k G = u1 G + u2 (d G) = u1 G + u2 Q = R'.
```

Hence `R' = k*G = R`. Therefore `R'.x mod n = R.x mod n = r`, so the
verification condition holds. Conversely, forging a signature without `d`
would require solving ECDLP or guessing `k`, which is infeasible.

---

## 6. The nonce and the nonce-reuse attack

The nonce `k` must be **secret, used once, and unpredictable**. If the same
`k` signs two different messages `m1, m2` with hashes `h1, h2`, then both
signatures share the same `r` (because `r` depends only on `k`):

```
s1 = k^-1 (h1 + r d)   (mod n)
s2 = k^-1 (h2 + r d)   (mod n)
```

Subtracting:

```
s1 - s2 = k^-1 (h1 - h2)   (mod n)
```

so the nonce is recoverable:

```
k = (h1 - h2) * (s1 - s2)^-1   (mod n)
```

and then the private key falls out of either equation:

```
d = (s1 * k - h1) * r^-1   (mod n).
```

This is exactly what [`attacks/nonce_reuse.py`](../attacks/nonce_reuse.py)
does: it recovers `d`, then signs and submits a brand-new transfer that the
bank accepts as the victim's. The same class of bug broke the Sony PS3
signing key and several Bitcoin wallets.

**Countermeasure — RFC 6979.** Derive `k` deterministically from
`(d, h)` using HMAC-SHA256 instead of an RNG
(`nonce_rfc6979` in [`ecc/ecdsa.py`](../ecc/ecdsa.py)). Different messages
yield different, unpredictable nonces, so a repeated `k` is structurally
impossible. This does **not** defend against side-channel leakage of `k`
(e.g. timing attacks on a non-constant-time scalar multiplication); that is
a separate concern, which is why a Montgomery-ladder variant is included as
a discussion point.

---

## 7. Signature malleability and replay

**Malleability.** Because verification uses `s` only through `s^-1`, both
`(r, s)` and `(r, n - s)` are valid for the same message and key. An
attacker can therefore produce a *different-looking* valid signature for an
observed transaction. The server enforces the **low-`s` rule**
(`s <= n/2`), rejecting the high-`s` twin.

**Replay.** Resubmitting an already-accepted transaction verbatim is blocked
by a per-sender **sequence number** that must equal `last_seq + 1`, plus a
timestamp freshness window.

---

## References

- SEC 2: Recommended Elliptic Curve Domain Parameters (secp256k1).
- FIPS 186-4, Digital Signature Standard (DSS).
- RFC 6979, Deterministic Usage of DSA and ECDSA.
- W. Stallings, *Cryptography and Network Security*.
- C. Paar & J. Pelzl, *Understanding Cryptography*.
