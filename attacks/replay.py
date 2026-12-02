"""
Replay attack: an attacker who observes a valid, already-accepted
transfer simply resends the exact same wire bytes again, hoping the
bank will execute it a second time.

Our server blocks this with the per-sender sequence number check
(seq must be exactly last_seq + 1) -- a replayed message always
carries a seq that's now in the past, so it's rejected.

Usage:
    python -m attacks.replay traffic.jsonl --victim alice
"""

import argparse
import json
from pathlib import Path

import requests

SERVER = "http://127.0.0.1:5000"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("traffic_file")
    ap.add_argument("--victim", required=True)
    args = ap.parse_args()

    entries = [json.loads(l) for l in Path(args.traffic_file).read_text().splitlines() if l.strip()]
    victim_entries = [e for e in entries if e["sender"] == args.victim]
    if not victim_entries:
        print("No captured transactions for that sender.")
        return

    captured = victim_entries[0]
    print(f"[*] Replaying a captured transaction verbatim: seq={captured['seq']}")
    resp = requests.post(f"{SERVER}/transfer", json=captured)
    print(json.dumps(resp.json(), indent=2))


if __name__ == "__main__":
    main()
