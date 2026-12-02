"""
Canonical encoding of a bank transaction. Signing a canonical byte
string (rather than, say, a JSON dict with unordered keys) matters:
if two different encodings of "the same" transaction could produce
different signed bytes, an attacker could potentially re-encode a
message to dodge replay/sequence protections while keeping a valid
signature. We fix one encoding and sign exactly that.
"""


def encode(sender: str, recipient: str, amount: str, seq: int, timestamp: str) -> bytes:
    """amount is kept as a string (e.g. "123.45") to avoid float
    rounding changing the signed bytes."""
    fields = [sender, recipient, str(amount), str(seq), str(timestamp)]
    return "|".join(fields).encode("utf-8")


def to_dict(sender, recipient, amount, seq, timestamp, r, s):
    return {
        "sender": sender,
        "recipient": recipient,
        "amount": str(amount),
        "seq": seq,
        "timestamp": timestamp,
        "r": hex(r),
        "s": hex(s),
    }
