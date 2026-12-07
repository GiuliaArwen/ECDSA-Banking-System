# Securing Banking Transactions Using ECDSA

A from-scratch ECDSA implementation (secp256k1), a toy bank that verifies
transfers live, and a set of real attacks against the nonce, replay
protection and signature malleability -- with one of them, the nonce-reuse
attack, actually recovering a private key and forging a transaction.

## 1. Setup

All dependencies are listed in [`requirements.txt`](requirements.txt).

**Linux / macOS**

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

**Windows**

```cmd
py -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
```

Everything else (the curve math, ECDSA itself) is written from scratch in
`ecc/` -- `cryptography` is only used by the test suite, to cross-check our
implementation against an independent one.

## 2. Run the tests first

```cmd
python tests/test_vectors.py
```

This checks, among other things:
- the group axioms (identity, inverse, order n*G = O)
- that our double-and-add scalar multiplication agrees with a Montgomery
  ladder implementation
- that **our** signatures verify under the `cryptography` library, and
  **its** signatures verify under our code (both directions)
- that RFC 6979 nonce derivation is deterministic
- that the nonce-reuse key-recovery math actually recovers a known test
  private key

## 3. Interactive playground (no terminal needed)

`bank/static/ecdsa-bank-app.html` is a second, self-contained implementation of
the same curve/ECDSA math, written in JavaScript (BigInt + the browser's
built-in `crypto.subtle` for SHA-256/HMAC -- no server, no dependencies).
It gives you a point-and-click version of everything below: create
accounts, send transfers with different nonce modes, capture traffic, and
run the nonce-reuse/replay/malleability attacks from buttons. A separate
Tests tab is the only part that runs automatically (correctness checks
against known vectors, on click).

Open it either way:
- **directly**, by double-clicking `bank/static/ecdsa-bank-app.html` (works with
  the server off, since it needs nothing but a browser), or
- **through the server**, at `http://127.0.0.1:5000/simulator` once
  `python -m bank.server` is running (same page, just served over HTTP
  alongside the live ledger dashboard at `/`).

This is a second, independent implementation for demoing and poking at
interactively -- the Python code in `ecc/` and `bank/` (cross-checked
against the `cryptography` library in `tests/`) is the actual deliverable
for grading.

## 4. Run the live demo

```git bash
bash demo/run_demo.sh
```

Open `http://127.0.0.1:5000/` in a browser *before* or *while* it runs to
watch the ledger update live. The script:

1. starts the bank server and registers three accounts (alice, bob, mallory)
2. sends one normal, securely-signed (RFC 6979) transfer
3. switches alice's wallet into a deliberately **vulnerable** nonce mode
   and sends two payments that reuse the same nonce `k`
4. runs the **attack**: recovers alice's private key from the two reused-r
   signatures, and forges + submits a brand-new transfer that the bank
   accepts as genuinely signed by alice
5. runs two bonus attacks (replay, signature malleability) and shows the
   server rejecting both
6. switches alice back to RFC 6979 and re-runs the exact same nonce-reuse
   attack script against the new traffic, to show it no longer finds a
   usable pair

## 5. Project layout

```
ecc/
  field.py   modular inverse (extended Euclid), modular sqrt
  curve.py   secp256k1 params, point add/double, double-and-add + Montgomery ladder
  ecdsa.py   keygen, sign, verify, nonce modes (csprng / rfc6979 / fixed-vulnerable)
bank/
  transaction.py  canonical encoding that gets signed
  server.py       Flask server: verification + replay + malleability checks
  client.py       CLI: register accounts, send signed transfers
  static/dashboard.html   live-polling dashboard for the Python server (no build step)
  static/ecdsa-bank-app.html   standalone interactive playground, pure JS, works with no server
attacks/
  nonce_reuse.py   THE main attack: key recovery + forged transaction
  replay.py        naive replay (blocked by sequence numbers)
  malleability.py  s vs n-s (blocked by the low-s rule)
tests/
  test_vectors.py  correctness + cross-checks + the attack's own math
demo/
  run_demo.sh      orchestrates the whole story end to end
docs/
  THEORY.md          definitions and proofs (group law, ECDSA correctness, nonce attack)
  REPORT_OUTLINE.md  suggested report and oral structure mapped to the brief
.github/workflows/
  tests.yml          CI: runs the test suite on every push / PR
```

## 6. The math behind the main attack (for the report / oral defense)

ECDSA signs with `s = k^-1 (h + r*d) mod n`, where `r = (k*G).x mod n`.
If the **same** k is used for two different messages (h1, h2):

```
s1 = k^-1 (h1 + r*d)  mod n
s2 = k^-1 (h2 + r*d)  mod n
s1 - s2 = k^-1 (h1 - h2)  mod n
      k = (h1 - h2) * (s1 - s2)^-1   mod n
      d = (s1*k - h1) * r^-1          mod n
```

Both unknowns, the nonce and the private key, fall out directly from two
signatures that merely happen to share `r`. This is exactly what
`attacks/nonce_reuse.py` does, and it's the same bug behind real
incidents (the Sony PS3 signing key, and several Bitcoin wallets that used
a broken RNG).

RFC 6979 closes this specific hole by deriving `k` deterministically from
`(private key, message hash)` via HMAC-SHA256, so two different messages
always get two different, unrelated nonces -- there's no RNG left to fail.
It does **not** by itself defend against side-channel leakage of `k` (e.g.
timing attacks on a non-constant-time scalar multiplication) -- that's a
separate concern, which is why the project also includes a constant-time-
*shaped* Montgomery ladder (`scalar_mult_montgomery_ladder` in `curve.py`)
as a discussion point, even though the rest of the code uses the simpler
double-and-add for clarity.

## 7. Known limitations (be upfront about these in the report)

- The server is an in-memory simulation (no persistence, no real
  authentication of *which* human is submitting on behalf of an account);
  that's intentional -- the point is the signature layer, not building a
  real bank.
- Double-and-add is not constant time; the Montgomery ladder variant
  exists in the code and is tested, but isn't wired into the default path.
- The timestamp freshness window (5 minutes) is a coarse replay defense on
  top of sequence numbers, not a substitute for clock synchronization in a
  real deployment.
- No HTTPS/transport security is layered on top -- the "eavesdropper
  capturing traffic" in the demo is simulated by the client printing what
  goes over the wire, standing in for a real packet capture.
