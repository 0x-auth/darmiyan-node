# darmiyan-node

Minimal reference implementation of the chain described in Zenodo **10.5281/zenodo.25440534** (Spending the head twice: Darmiyan, a chain of co-witnessed events).

Two nodes, one pair, one shared chain. No external registry. The chain identifier is derived from the member set. The paper is one PUT away from a DOI; this is the thing it describes, running.

## What's here

```
core.py              SL₂(𝔽_P) Cayley hash, blocks, state, validity (rules 1-11)
node.py              one node: keypair, HTTP server, peer co-signing
Dockerfile           python:3.12-slim + cryptography; copies core.py + node.py
docker-compose.yml   two nodes (alice on :7701, bob on :7702) on a private network
demo.sh              exercises the pair end-to-end
```

## Run

```
colima start         # or any other docker daemon
cd darmiyan_node
docker compose up -d --build
./demo.sh
```

The demo:
1. Waits for both nodes
2. Alice proposes HOME (equilibrium ping)
3. Bob proposes TURN with two events
4. Alice proposes CLOCKS, producing a commitment id
5. Bob settles it with TICKS (consumes the commitment)
6. Bob tries to settle it AGAIN → fails with `rule-10: consumed id not in open set`
7. Final chain length on both sides is identical

Expected output includes the double-spend refusal:
```
{"error": "rule-10: consumed id not in open set"}
```
That one line IS the whole point. The chain has a state (`open`), the state says the commitment was already settled, and the second attempt is refused by lookup.

## What this implements from the paper

| Paper § | What it says | Here |
|---|---|---|
| §4 header | `prev_head ‖ height ‖ event_type ‖ merkle_root ‖ author ‖ author_seq ‖ author_epoch ‖ cosigners ‖ consumes ‖ produces ‖ note` | `core.Block.header()` |
| §4 chain_id | `SHA-256("DARMIYAN-PAIR-v2\0" ‖ k ‖ sorted(pks) ‖ label)[0:16]` | `core.chain_id()` |
| §4 genesis | `H_0 = W(SHA-256("DARMIYAN-GENESIS-v1" ‖ chain_id))` | `core.genesis_head()` |
| §4 commitment id | `SHA-256(tag ‖ chain_id ‖ height ‖ author ‖ author_seq)` | `core.commitment_id()` |
| §5 state | `{head, height, open, ever, seq}` | `core.State` |
| §6 validity | 11 rules | `core.validate()` |
| §9 Merkle | leaf = `SHA-256(0x00 ‖ e)`, node = `SHA-256(0x01 ‖ L ‖ R)`, root = `SHA-256("DARMIYAN-MERKLE-v2\0" ‖ u32(count) ‖ top)` | `core.merkle_root()` |

## What this does NOT implement yet

- **author_epoch across pairs.** Each node keeps `MY_EPOCH` as a counter strictly +1 across any chain it is in. This node only has one chain; the across-pair equivocation proof needs a second peer. Add a third container to the compose file and give alice two peer URLs to exercise.
- **Freshness checkpoint protocol (§8).** The co-signer freshness nonce for suffix-withholding detection. Easy add: an endpoint that returns a signed `(chain_id, height, head, nonce)` for a nonce the peer supplies.
- **Fraud proofs (§7).** Sequence-reuse and fork-overlap conviction. One-shot verifiers that take two block headers and name the culprit. Easy add; ~30 lines each.
- **Persistent chain.** CHAIN is in memory. State survives a restart only via the key file. Easy add: write each block to disk after append.

## Credits

Paper: Abhishek Srivastava, Zenodo DOI `10.5281/zenodo.25440534`.
This implementation: written in the same session as the paper, reference use.
Primitives: framework-math v3 §3 and `github.com/0x-auth/math-ledger`.
