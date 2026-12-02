#!/usr/bin/env bash
# Full live demo of the project. Run from the project root:
#   bash demo/run_demo.sh
set -e
cd "$(dirname "$0")/.."

TRAFFIC=demo/traffic.jsonl
rm -f demo/*.key "$TRAFFIC"

echo "=== 0. Starting the bank server ==="
python -m bank.server &
SERVER_PID=$!
trap "kill $SERVER_PID 2>/dev/null" EXIT
sleep 1.5
echo "Dashboard: http://127.0.0.1:5000/   (open this in a browser now)"
echo

echo "=== 1. Registering accounts ==="
python -m bank.client register alice --balance 1000
python -m bank.client register bob --balance 1000
python -m bank.client register mallory --balance 0
echo

echo "=== 2. A normal, securely-signed transaction (RFC 6979) ==="
python -m bank.client pay --sender alice --recipient bob --amount 50 --nonce-mode rfc6979 \
  | tee -a /dev/null | grep -A3 '"status"'
sleep 0.5
echo

echo "=== 3. VULNERABLE MODE: alice's wallet reuses the nonce across two payments ==="
echo "    (simulating a buggy RNG -- e.g. the real-world Sony PS3 / some Bitcoin wallet bugs)"
python -m bank.client pay --sender alice --recipient bob --amount 10 --nonce-mode fixed \
  | grep '\[wire data' | sed 's/\[wire data an eavesdropper sees\] //' >> "$TRAFFIC"
sleep 0.3
python -m bank.client pay --sender alice --recipient bob --amount 20 --nonce-mode fixed \
  | grep '\[wire data' | sed 's/\[wire data an eavesdropper sees\] //' >> "$TRAFFIC"
sleep 0.5
echo "    (captured $(wc -l < $TRAFFIC) transactions into $TRAFFIC, as an eavesdropper would)"
echo

echo "=== 4. ATTACK: recover alice's private key from the two reused-nonce signatures ==="
python -m attacks.nonce_reuse "$TRAFFIC" --victim alice --attacker mallory --amount 900
echo
echo "    ^ mallory never had alice's key, yet the bank just accepted a transfer 'from' alice."
sleep 1

echo
echo "=== 5. Bonus: replay attack (should be REJECTED by the sequence-number check) ==="
python -m attacks.replay "$TRAFFIC" --victim alice
echo

echo "=== 6. Bonus: malleability attack (should be REJECTED by the low-s rule) ==="
python -m attacks.malleability "$TRAFFIC" --victim alice
echo

echo "=== 7. FIX: alice now ONLY ever signs with RFC 6979 (deterministic nonces) ==="
rm -f "$TRAFFIC"
python -m bank.client pay --sender alice --recipient bob --amount 10 --nonce-mode rfc6979 \
  | grep '\[wire data' | sed 's/\[wire data an eavesdropper sees\] //' >> "$TRAFFIC"
sleep 0.3
python -m bank.client pay --sender alice --recipient bob --amount 20 --nonce-mode rfc6979 \
  | grep '\[wire data' | sed 's/\[wire data an eavesdropper sees\] //' >> "$TRAFFIC"
echo "    (two NEW signatures captured -- RFC6979 means they will NOT share r)"
echo
echo "=== 8. SAME ATTACK, now against the fixed wallet: should find no reusable pair ==="
python -m attacks.nonce_reuse "$TRAFFIC" --victim alice --attacker mallory --amount 900
echo
echo "=== Final balances ==="
curl -s http://127.0.0.1:5000/accounts | python -m json.tool
echo
echo "Demo complete. Server is still running at http://127.0.0.1:5000/ -- Ctrl+C to stop."
wait $SERVER_PID
