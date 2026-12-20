#!/usr/bin/env python3
"""Darmiyan fraud proofs (paper sec 7).

Two verifiers. Each takes two block headers and their signatures and nothing
else: no chain, no state, no replay, no ordering service. That is the whole
point -- anyone can check one, including a contract holding a deposit.

  sequence reuse : one author signed twice at one point in their own numbering.
                   Convicts exactly one key. Works across different chains.
  fork overlap   : two successors to one head. Convicts everyone who signed both.

Both return None on honest input. A proof that fires on honest behaviour is
worse than no proof at all, so that case is tested, not assumed.
"""
import sys, json
from cryptography.hazmat.primitives.asymmetric import ed25519
from core import Block, merkle_root


def _author_signed(b: Block) -> bool:
    if b.author not in b.cosigners:
        return False
    if len(b.signatures) != len(b.cosigners):
        return False
    # The events must match the root the signature actually covers. Without this
    # a block can be handed over with its event list swapped: the digest still
    # verifies, and the "proof" shows a contradiction nobody ever signed.
    if b.merkle_root != merkle_root(b.events):
        return False
    sig = b.signatures[b.cosigners.index(b.author)]
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(b.author).verify(sig, b.digest())
        return True
    except Exception:
        return False


def sequence_reuse(b1: Block, b2: Block):
    """Same chain, same author, same author_seq, two digests -> that author."""
    if b1.digest() == b2.digest():
        return None
    if (b1.chain_id, b1.author, b1.author_seq) != (b2.chain_id, b2.author, b2.author_seq):
        return None
    if not (_author_signed(b1) and _author_signed(b2)):
        return None
    return b1.author


def epoch_reuse(b1: Block, b2: Block):
    """Same author, same author_epoch, two digests -> that author.
    Unlike sequence_reuse this does NOT require the same chain, so it catches
    a participant telling one story in one pair and another story in another."""
    if b1.digest() == b2.digest():
        return None
    if (b1.author, b1.author_epoch) != (b2.author, b2.author_epoch):
        return None
    if not (_author_signed(b1) and _author_signed(b2)):
        return None
    return b1.author


def fork_overlap(b1: Block, b2: Block):
    """Same chain, same height, same prev_head, two digests -> everyone who signed both."""
    if b1.digest() == b2.digest():
        return set()
    if (b1.chain_id, b1.height, b1.prev_head) != (b2.chain_id, b2.height, b2.prev_head):
        return set()
    for b in (b1, b2):
        if b.merkle_root != merkle_root(b.events) or len(b.signatures) != len(b.cosigners):
            return set()
    guilty = set()
    for pk in set(b1.cosigners) & set(b2.cosigners):
        ok = True
        for b in (b1, b2):
            sig = b.signatures[b.cosigners.index(pk)]
            try:
                ed25519.Ed25519PublicKey.from_public_bytes(pk).verify(sig, b.digest())
            except Exception:
                ok = False
        if ok:
            guilty.add(pk)
    return guilty


def check(b1: Block, b2: Block) -> dict:
    out = {}
    s = sequence_reuse(b1, b2)
    e = epoch_reuse(b1, b2)
    f = fork_overlap(b1, b2)
    if s: out['sequence_reuse'] = s.hex()
    if e: out['epoch_reuse'] = e.hex()
    if f: out['fork_overlap'] = sorted(k.hex() for k in f)
    out['verdict'] = 'fraud' if out else 'no fraud: these two blocks are consistent'
    out['proof_bytes'] = sum(len(b.header()) + sum(len(x) for x in b.signatures) for b in (b1, b2))
    return out


if __name__ == '__main__':
    if len(sys.argv) != 3:
        print('usage: fraud.py <block1.json> <block2.json>   (wire format, as /chain returns)')
        sys.exit(2)
    a = Block.from_wire(json.load(open(sys.argv[1])))
    b = Block.from_wire(json.load(open(sys.argv[2])))
    print(json.dumps(check(a, b), indent=2))
