#!/usr/bin/env bash
# demo_fraud.sh — alice equivocates, bob convicts her, from two blocks alone.
#
# Start the pair with alice willing to equivocate:
#   DARMIYAN_BYZANTINE=1 docker-compose up -d --build
# then:
#   ./demo.sh && ./demo_fraud.sh
set -e
ALICE=${ALICE:-http://localhost:7701}
BOB=${BOB:-http://localhost:7702}
pp() { python3 -m json.tool; }

for u in $ALICE $BOB; do
  for i in {1..30}; do curl -sf $u/status >/dev/null && break; sleep 1; done
done
for i in {1..30}; do
  curl -s $ALICE/status | python3 -c 'import sys,json;sys.exit(0 if json.load(sys.stdin).get("bootstrapped") else 1)' 2>/dev/null && break
  sleep 1
done

echo "=== alice's key ==="
curl -s $ALICE/status | python3 -c 'import sys,json;print(json.load(sys.stdin)["pubkey"])'

echo
echo "=== 1. alice signs two different blocks at one position ==="
PAIR=$(curl -s -X POST $ALICE/equivocate -H 'Content-Type: application/json' -d '{}')
PAIR="$PAIR" python3 - <<'PY'
import os, sys, json
d = json.loads(os.environ["PAIR"])
if "error" in d:
    print(json.dumps(d, indent=2))
    print()
    print("Start alice with:  DARMIYAN_BYZANTINE=1 docker-compose up -d --build")
    sys.exit(1)
for k in ("a", "b"):
    b = d[k]
    print("  %s: height=%s author_seq=%s epoch=%s events=%s" %
          (k, b["height"], b["author_seq"], b["author_epoch"], b["events"]))
PY

echo
echo "=== 2. bob is handed the two blocks and nothing else ==="
curl -s -X POST $BOB/fraud -H 'Content-Type: application/json' -d "$PAIR" | pp

echo
echo "=== 3. the same verifier on two honest consecutive blocks ==="
CHAIN=$(curl -s $BOB/chain)
HONEST=$(CHAIN="$CHAIN" python3 - <<'PY'
import os, json
c = json.loads(os.environ["CHAIN"])["chain"]
print(json.dumps({"a": c[0], "b": c[1]}) if len(c) > 1 else "")
PY
)
if [ -n "$HONEST" ]; then
  curl -s -X POST $BOB/fraud -H 'Content-Type: application/json' -d "$HONEST" | pp
else
  echo "  (run ./demo.sh first so there are blocks to check)"
fi
