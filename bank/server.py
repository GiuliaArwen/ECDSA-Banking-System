"""
Minimal "bank" that accepts digitally-signed transfer orders over
HTTP and verifies them live with our own ECDSA implementation.

Security checks performed on every /transfer, in order:
  1. sender/recipient exist, amount is well-formed and positive
  2. signature parameters r, s are in the valid range
  3. low-s rule enforced (anti-malleability)
  4. sequence number must be exactly last_seq + 1 for that sender
     (this is what stops replay: the exact same message, same
     signature, submitted twice, is rejected the second time)
  5. timestamp must be within a freshness window of "now"
  6. the ECDSA signature itself must verify against the sender's
     registered public key

Every attempt (accepted or rejected, with a reason) is kept in
`LEDGER` so the dashboard can show it live.
"""

import sys
import time
import threading
from pathlib import Path

from flask import Flask, jsonify, request, send_from_directory

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from ecc.curve import Point, is_on_curve
from ecc.ecdsa import verify, is_low_s
from bank import transaction, settings

app = Flask(__name__, static_folder=None)
LOCK = threading.Lock()

ACCOUNTS = {}   # name -> {"Q": Point, "balance": float, "last_seq": int}
LEDGER = []     # list of dicts: the full attempt log, newest last

TIMESTAMP_WINDOW_SECONDS = 300


def _log(entry: dict):
    entry["server_time"] = time.time()
    LEDGER.append(entry)


@app.post("/register")
def register():
    data = request.get_json(force=True)
    name = data["name"]
    x, y = int(data["x"], 16), int(data["y"], 16)
    Q = Point(x, y)
    if not is_on_curve(Q) or Q.is_infinity():
        return jsonify({"ok": False, "error": "public key is not a valid curve point"}), 400
    with LOCK:
        ACCOUNTS[name] = {
            "Q": Q,
            "balance": float(data.get("initial_balance", 1000.0)),
            "last_seq": 0,
        }
    return jsonify({"ok": True, "name": name, "balance": ACCOUNTS[name]["balance"]})


@app.get("/accounts")
def accounts():
    with LOCK:
        return jsonify({name: {"balance": acc["balance"], "last_seq": acc["last_seq"]}
                         for name, acc in ACCOUNTS.items()})


@app.get("/ledger")
def ledger():
    with LOCK:
        return jsonify(LEDGER[-200:])


@app.post("/transfer")
def transfer():
    data = request.get_json(force=True)
    sender = data.get("sender")
    recipient = data.get("recipient")
    amount_raw = data.get("amount")
    seq = data.get("seq")
    timestamp = data.get("timestamp")
    r = int(data.get("r"), 16)
    s = int(data.get("s"), 16)

    attempt = {"sender": sender, "recipient": recipient, "amount": amount_raw,
               "seq": seq, "timestamp": timestamp, "status": "rejected", "reason": None}

    with LOCK:
        if sender not in ACCOUNTS or recipient not in ACCOUNTS:
            attempt["reason"] = "unknown account"
            _log(attempt)
            return jsonify(attempt), 400

        try:
            amount = float(amount_raw)
        except (TypeError, ValueError):
            attempt["reason"] = "malformed amount"
            _log(attempt)
            return jsonify(attempt), 400
        if amount <= 0:
            attempt["reason"] = "non-positive amount"
            _log(attempt)
            return jsonify(attempt), 400

        if not is_low_s(s):
            attempt["reason"] = "high-s signature rejected (malleability rule)"
            _log(attempt)
            return jsonify(attempt), 400

        acc = ACCOUNTS[sender]
        expected_seq = acc["last_seq"] + 1
        if seq != expected_seq:
            attempt["reason"] = f"bad sequence number (expected {expected_seq}, got {seq}) -- likely a replay"
            _log(attempt)
            return jsonify(attempt), 400

        try:
            ts = float(timestamp)
        except (TypeError, ValueError):
            attempt["reason"] = "malformed timestamp"
            _log(attempt)
            return jsonify(attempt), 400
        if abs(time.time() - ts) > TIMESTAMP_WINDOW_SECONDS:
            attempt["reason"] = "timestamp outside freshness window"
            _log(attempt)
            return jsonify(attempt), 400

        msg = transaction.encode(sender, recipient, str(amount_raw), seq, timestamp)
        if not verify(msg, acc["Q"], r, s):
            attempt["reason"] = "invalid ECDSA signature"
            _log(attempt)
            return jsonify(attempt), 400

        if acc["balance"] < amount:
            attempt["reason"] = "insufficient funds"
            _log(attempt)
            return jsonify(attempt), 400

        # all checks passed: commit
        acc["balance"] -= amount
        ACCOUNTS[recipient]["balance"] += amount
        acc["last_seq"] = seq
        attempt["status"] = "accepted"
        attempt["reason"] = "ok"
        _log(attempt)
        return jsonify(attempt)


@app.get("/")
def dashboard():
    return send_from_directory(Path(__file__).resolve().parent / "static", "dashboard.html")


@app.get("/simulator")
def simulator():
    """Self-contained interactive playground (its own JS re-implementation
    of the ECC/ECDSA math) -- served here purely for convenience; it also
    works opened directly from disk with no server at all."""
    return send_from_directory(Path(__file__).resolve().parent / "static", "ecdsa-bank-app.html")


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=settings.PORT, debug=False)
