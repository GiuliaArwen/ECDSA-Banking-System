# Report & Oral Outline

A suggested structure mapping the project brief to the deliverables. Pair the
theory sections with [`THEORY.md`](THEORY.md) and the security sections with
the scripts in [`attacks/`](../attacks).

## Report

1. **Introduction** — objective: secure banking transactions with ECDSA;
   scope and deliverables.
2. **Mathematical foundations** — finite field `F_p`, elliptic curve,
   discriminant, group law + proof that `(E, +)` is a group, scalar
   multiplication, ECDLP. (See `THEORY.md` §1–4.)
3. **ECDSA protocol** — key generation, signing, verification, and the
   correctness proof. (See `THEORY.md` §5.)
4. **Implementation** — architecture (`ecc/` → `bank/` → `attacks/`), the
   from-scratch choice, and the cross-check against the `cryptography`
   library. Include the test output (`tests/test_vectors.py`).
5. **Banking demonstration** — the transaction format, the server's
   verification pipeline, and the `demo/run_demo.sh` walkthrough.
6. **Security analysis** — the nonce (why it must be secret/fresh/random),
   nonce reuse with the key-recovery derivation and live demo, replay
   (sequence numbers + timestamp), malleability (low-`s` rule), and
   countermeasures (RFC 6979, CSPRNG, constant-time scalar multiplication).
   (See `THEORY.md` §6–7.)
7. **Limitations** — in-memory server, double-and-add not constant time,
   coarse timestamp window, no transport security. (See README §7.)
8. **Conclusion** — results, lessons, and what a production system would
   change (HSM, hardware RNG, audited libraries).

## Oral (12–15 slides)

1. Title + team.
2. Problem: why digital signatures for banking.
3. Elliptic curves & the group law (one picture, the addition rule).
4. ECDLP: why it's hard, why ECC uses small keys.
5. ECDSA: keygen → sign → verify (one diagram).
6. Correctness proof (the `R' = kG` argument).
7. Our implementation + independent cross-check evidence.
8. Live demo: normal transaction accepted.
9. The nonce bug (vulnerable mode).
10. **Live attack**: recover private key, forge a transfer → accepted.
11. Replay + malleability (blocked) — defenses.
12. RFC 6979 and the other countermeasures.
13. Limitations and conclusion.

**Rehearsal checklist:** run `demo/run_demo.sh` on the presentation machine
beforehand; every member can explain the nonce-reuse math and the group law.
