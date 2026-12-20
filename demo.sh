#!/usr/bin/env bash
# demo.sh — exercise the pair. Run after `docker compose up -d`.
set -e

ALICE=${ALICE:-http://localhost:7701}
BOB=${BOB:-http://localhost:7702}

wait_up() {
  for i in {1..30}; do
    if curl -sf $1/status >/dev/null; then return 0; fi
    sleep 1
  done
  echo "timeout waiting for $1"; exit 1
}

wait_bootstrap() {
  for i in {1..30}; do
    if curl -s $1/status | python3 -c 'import sys,json; sys.exit(0 if json.load(sys.stdin).get("bootstrapped") else 1)' 2>/dev/null; then
      return 0
    fi
    sleep 1
  done
  echo "timeout waiting for $1 to bootstrap"; exit 1
}

echo "=== waiting for alice and bob to be up ==="
wait_up $ALICE
wait_up $BOB

echo "=== waiting for both to bootstrap the chain ==="
wait_bootstrap $ALICE
wait_bootstrap $BOB

echo
echo "=== status (both should now see each other) ==="
curl -s $ALICE/status | python3 -m json.tool
echo
curl -s $BOB/status | python3 -m json.tool

echo
echo "=== 1. alice proposes a HOME block ==="
curl -s -XPOST $ALICE/action -H 'content-type: application/json' \
  -d '{"event_type": 0}' | python3 -m json.tool

echo
echo "=== 2. bob proposes a TURN block with two events ==="
curl -s -XPOST $BOB/action -H 'content-type: application/json' \
  -d '{"event_type": 3, "events": ["hello", "from bob"]}' | python3 -m json.tool

echo
echo "=== 3. alice proposes a CLOCKS block (produces a commitment) ==="
CLOCKS_RESP=$(curl -s -XPOST $ALICE/action -H 'content-type: application/json' \
  -d '{"event_type": 1, "events": ["pay by height 10"], "produces_commit": true}')
echo "$CLOCKS_RESP" | python3 -m json.tool
CMT=$(echo "$CLOCKS_RESP" | python3 -c 'import sys,json; d=json.load(sys.stdin); print(d.get("produces") or "")')
if [ -z "$CMT" ]; then
  echo "ERROR: CLOCKS block did not produce a commitment id; aborting"
  exit 1
fi
echo "   commitment id: $CMT"

echo
echo "=== 4. bob tries to settle it via TICKS ==="
curl -s -XPOST $BOB/action -H 'content-type: application/json' \
  -d "{\"event_type\": 2, \"events\": [\"settled\"], \"consumes\": \"$CMT\"}" | python3 -m json.tool

echo
echo "=== 5. bob tries to settle it AGAIN (should fail: double-spend by rule 10) ==="
curl -s -XPOST $BOB/action -H 'content-type: application/json' \
  -d "{\"event_type\": 2, \"events\": [\"settled twice?\"], \"consumes\": \"$CMT\"}" | python3 -m json.tool

echo
echo "=== 6. final status ==="
curl -s $ALICE/status | python3 -m json.tool
echo
curl -s $BOB/status | python3 -m json.tool

echo
echo "=== chain length on each side (should be equal) ==="
echo -n "alice: "; curl -s $ALICE/chain | python3 -c 'import sys,json; print(len(json.load(sys.stdin)["chain"]))'
echo -n "bob:   "; curl -s $BOB/chain | python3 -c 'import sys,json; print(len(json.load(sys.stdin)["chain"]))'
