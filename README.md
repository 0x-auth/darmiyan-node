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
colima start                      # or any other docker daemon
cd darmiyan-node
docker-compose up -d --build      # docker-compose v1; use `docker compose` if you have the v2 plugin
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

Both sides end on `my_epoch: 2`. A refused proposal costs nothing, because a block is
validated before it is signed: a signed block that is not in the chain would be
indistinguishable from an equivocation, and the next proposal would reuse its `author_seq`.

## Run the fraud proofs

```
docker-compose down -v
DARMIYAN_BYZANTINE=1 docker-compose up -d --build
./demo.sh && ./demo_fraud.sh
```

Alice signs two different blocks at one position. Bob is handed the two blocks and
nothing else — no chain, no state, no replay — and names her key:

```
{
    "sequence_reuse": "255f6ce6...",
    "epoch_reuse":    "255f6ce6...",
    "fork_overlap":  ["255f6ce6..."],
    "verdict": "fraud",
    "proof_bytes": 882
}
```

Then the same verifier runs on two honest consecutive blocks and returns
`no fraud` in 880 bytes. That second result matters more than the first: a proof
that fires on honest behaviour is worse than no proof.

Alice only equivocates because `DARMIYAN_BYZANTINE=1` is set. Without it she refuses
her own proposal — every node records each position it has signed, keyed on exactly
the two predicates the proofs fire on, and will not produce a second signature at the
same `author_seq` or the same `(height, prev_head)`. An honest node is structurally
incapable of equivocating, which is what makes a conviction mean something.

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
| §7 sequence reuse | one chain, one author, one `author_seq`, two digests → that key | `fraud.sequence_reuse()` |
| §7 fork overlap | one chain, one `(height, prev_head)`, two digests → everyone who signed both | `fraud.fork_overlap()` |
| §2 epoch reuse | one author, one `author_epoch`, **different chains** → that key | `fraud.epoch_reuse()` |
| §6 sign only what validates | validate → claim the position → spend an epoch → sign | `node.build_block()`, `node._claim_position()` |

`python3 test_fraud.py` exercises all three verifiers, including that they convict
nobody on honest input and reject a block whose events no longer match its root.

## Value layer (`value/`)

A separate track: the chain never holds value, it tracks claims on a deposit held
elsewhere, and the fraud proof is what moves that deposit. `FUND` is block 0 and the
only block that may create balance; every later block conserves it. A strictly greater
`author_seq` provably supersedes an earlier co-signed state, so there are no revocation
secrets to leak — the monotone counter is the revocation. Two states at one sequence is
fraud, and the custodian convicts from 1,056 bytes with no replay.

```
python3 value/test_value.py
```

## What this does NOT implement yet

- **A node in more than one chain.** `node.py` holds one `STATE` and one `PEER_URL`,
  so `epoch_reuse` is proven in `test_fraud.py` but has no live three-container demo.
  Carol needs the node restructured around a dict of chains keyed by `chain_id`, with
  every endpoint routing on it. This is a restructure, not a patch.
- **Freshness checkpoint protocol (§8).** The co-signer nonce for suffix-withholding
  detection: an endpoint returning a signed `(chain_id, height, head, nonce)` for a
  nonce the peer supplies.
- **Multi-hop value.** Two-party channels are covered by `value/`. Routing A→B→C
  without B being able to steal in the middle needs a hash-lock or equivalent, and is
  neither built nor tested.
- **Persistent chain.** `CHAIN` is in memory; only the keys survive a restart.

## Credits

Paper: Abhishek Srivastava, Zenodo DOI `10.5281/zenodo.25440534`.
This implementation: written in the same session as the paper, reference use.
Primitives: framework-math v3 §3 and `github.com/0x-auth/math-ledger`.
