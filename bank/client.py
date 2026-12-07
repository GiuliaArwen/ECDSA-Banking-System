"""
Command-line bank client.

Examples:
  python -m bank.client register alice
  python -m bank.client register bob
  python -m bank.client pay --sender alice --recipient bob --amount 50 \
      --nonce-mode rfc6979 --keyfile alice.key
"""

import argparse
import json
import sys
import time
from pathlib import Path

import requests

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from ecc.curve import G, scalar_mult
from ecc.ecdsa import generate_keypair, sign
from bank import transaction, settings

SERVER = settings.URL


def keyfile_path(name):
    return Path(__file__).resolve().parent.parent / "demo" / f"{name}.key"


def cmd_register(args):
    d, Q = generate_keypair()
    keyfile_path(args.name).write_text(json.dumps({"d": hex(d)}))
    resp = requests.post(f"{SERVER}/register", json={
        "name": args.name, "x": hex(Q.x), "y": hex(Q.y),
        "initial_balance": args.balance,
    })
    print(resp.json())


def cmd_pay(args):
    key = json.loads(keyfile_path(args.sender).read_text())
    d = int(key["d"], 16)

    # ask the server what the next sequence number should be
    accounts = requests.get(f"{SERVER}/accounts").json()
    seq = accounts[args.sender]["last_seq"] + 1
    timestamp = str(time.time())

    msg = transaction.encode(args.sender, args.recipient, args.amount, seq, timestamp)
    k = int(args.force_k, 16) if args.force_k else None
    # The deliberately vulnerable fixed-nonce mode keeps the raw s so the
    # nonce-reuse recovery stays simple; every real/safe mode emits the
    # canonical low-s form that the server's anti-malleability rule accepts.
    r, s = sign(msg, d, nonce_mode=args.nonce_mode, k=k,
                low_s=(args.nonce_mode != "fixed"))

    payload = {
        "sender": args.sender, "recipient": args.recipient, "amount": args.amount,
        "seq": seq, "timestamp": timestamp, "r": hex(r), "s": hex(s),
    }
    resp = requests.post(f"{SERVER}/transfer", json=payload)
    print(json.dumps(resp.json(), indent=2))
    # also print what a network attacker would see, for the demo scripts
    print("[wire data an eavesdropper sees]", json.dumps(payload))


def main():
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)

    pr = sub.add_parser("register")
    pr.add_argument("name")
    pr.add_argument("--balance", type=float, default=1000.0)
    pr.set_defaults(func=cmd_register)

    pp = sub.add_parser("pay")
    pp.add_argument("--sender", required=True)
    pp.add_argument("--recipient", required=True)
    pp.add_argument("--amount", required=True)
    pp.add_argument("--nonce-mode", choices=["csprng", "rfc6979", "fixed"], default="rfc6979")
    pp.add_argument("--force-k", default=None, help="hex nonce to force (demo/attack use only)")
    pp.set_defaults(func=cmd_pay)

    args = p.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
