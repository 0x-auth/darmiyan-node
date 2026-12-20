"""
Darmiyan core: SL₂(𝔽_P) Cayley hash, blocks, state, validity.
Implements exactly what the Zenodo paper (DOI 10.5281/zenodo.25440534) describes.
"""
import hashlib
import json
import struct
from dataclasses import dataclass, field, asdict
from typing import Set, Dict, List, Optional, Tuple

try:
    from cryptography.hazmat.primitives.asymmetric import ed25519
    from cryptography.hazmat.primitives import serialization
except ImportError as e:
    raise SystemExit("pip install cryptography") from e

# ------------------------- SL₂(𝔽_P) primitive -------------------------
P = (1 << 61) - 1

def _mat(a, b, c, d): return (a % P, b % P, c % P, d % P)
def _mm(X, Y):
    a1,b1,c1,d1 = X; a2,b2,c2,d2 = Y
    return _mat(a1*a2+b1*c2, a1*b2+b1*d2, c1*a2+d1*c2, c1*b2+d1*d2)

def _sqrt_mod_p(n, p=P):
    if pow(n,(p-1)//2,p)!=1: return None
    q,s = p-1, 0
    while q%2==0: q//=2; s+=1
    if s==1: return pow(n,(p+1)//4,p)
    z=2
    while pow(z,(p-1)//2,p)!=p-1: z+=1
    m,c,t,r = s, pow(z,q,p), pow(n,q,p), pow(n,(q+1)//2,p)
    while True:
        if t==1: return r
        i,tmp=0,t
        while tmp!=1: tmp=tmp*tmp%p; i+=1
        b = pow(c, 1<<(m-i-1), p)
        m,c,t,r = i, b*b%p, t*b*b%p, r*b%p

PHI_MOD_P = (1 + _sqrt_mod_p(5)) * pow(2, P-2, P) % P
F = _mat(PHI_MOD_P, -1, 1, 0)
G = _mat(2, 1, 1, 1)
A = _mm(F, G)   # bit 0
B = _mm(G, F)   # bit 1
I = _mat(1, 0, 0, 1)

def W(data: bytes) -> Tuple[int,int,int,int]:
    """The Cayley hash. Monoid homomorphism: W(x||y) = W(x)·W(y)."""
    h = I
    for byte in data:
        for i in range(7, -1, -1):
            h = _mm(h, A if ((byte >> i) & 1) == 0 else B)
    return h

def head_bytes(h: Tuple[int,int,int,int]) -> bytes:
    return b''.join(x.to_bytes(8, 'big') for x in h)

# ------------------------- Chain ID from the pair -------------------------
def chain_id(pubkeys: List[bytes], label: bytes = b'') -> bytes:
    sorted_pks = sorted(pubkeys)
    k = len(sorted_pks)
    buf = b'DARMIYAN-PAIR-v2\x00' + bytes([k]) + b''.join(sorted_pks) + label
    return hashlib.sha256(buf).digest()[:16]

def genesis_head(cid: bytes) -> Tuple[int,int,int,int]:
    return W(hashlib.sha256(b'DARMIYAN-GENESIS-v1' + cid).digest())

# ------------------------- Tagged Merkle with leaf-count binding -------------------------
def _leaf(e: bytes) -> bytes: return hashlib.sha256(b'\x00' + e).digest()
def _node(l: bytes, r: bytes) -> bytes: return hashlib.sha256(b'\x01' + l + r).digest()

def merkle_root(events: List[bytes]) -> bytes:
    layer = [_leaf(e) for e in events] if events else [b'']
    while len(layer) > 1:
        if len(layer) % 2 == 1: layer.append(layer[-1])
        layer = [_node(layer[i], layer[i+1]) for i in range(0, len(layer), 2)]
    top = layer[0]
    return hashlib.sha256(b'DARMIYAN-MERKLE-v2\x00' + struct.pack('>I', len(events)) + top).digest()

# ------------------------- Block structure -------------------------
HOME, CLOCKS, TICKS, TURN, PRESTIGE = 0, 1, 2, 3, 4
TYPE_NAMES = {0:'HOME', 1:'CLOCKS', 2:'TICKS', 3:'TURN', 4:'PRESTIGE'}

@dataclass
class Block:
    chain_id: bytes
    height: int
    prev_head: Tuple[int,int,int,int]
    event_type: int
    author: bytes               # Ed25519 public key of the proposer
    author_seq: int             # position in this chain
    author_epoch: int           # position in author's own signing life
    cosigners: List[bytes]      # sorted lex, author must be inside
    consumes: bytes             # 32-byte commitment id or zeros
    produces: bytes             # 32-byte commitment id or zeros
    merkle_root: bytes
    events: List[bytes]
    event_count: int
    note: bytes
    signatures: List[bytes] = field(default_factory=list)

    def header(self) -> bytes:
        sorted_co = sorted(self.cosigners)
        assert sorted_co == self.cosigners, "cosigners must be sorted"
        k = len(sorted_co)
        parts = [
            b'DARMIYAN-BLOCK-v2\x00',
            self.chain_id,                              # 16
            self.height.to_bytes(8, 'big'),             # 8
            head_bytes(self.prev_head),                 # 32
            bytes([self.event_type]),                   # 1
            self.author,                                # 32
            self.author_seq.to_bytes(8, 'big'),         # 8
            self.author_epoch.to_bytes(8, 'big'),       # 8
            bytes([k]),                                 # 1
            b''.join(sorted_co),                        # 32k
            self.consumes,                              # 32
            self.produces,                              # 32
            self.merkle_root,                           # 32
            self.event_count.to_bytes(4, 'big'),        # 4
            len(self.note).to_bytes(4, 'big'),          # 4
            self.note,                                  # note_len
        ]
        return b''.join(parts)

    def digest(self) -> bytes:
        return hashlib.sha256(self.header()).digest()

    def to_wire(self) -> dict:
        return {
            'chain_id': self.chain_id.hex(),
            'height': self.height,
            'prev_head': [str(x) for x in self.prev_head],
            'event_type': self.event_type,
            'author': self.author.hex(),
            'author_seq': self.author_seq,
            'author_epoch': self.author_epoch,
            'cosigners': [c.hex() for c in self.cosigners],
            'consumes': self.consumes.hex(),
            'produces': self.produces.hex(),
            'merkle_root': self.merkle_root.hex(),
            'events': [e.hex() for e in self.events],
            'event_count': self.event_count,
            'note': self.note.hex(),
            'signatures': [s.hex() for s in self.signatures],
        }

    @classmethod
    def from_wire(cls, d: dict) -> 'Block':
        return cls(
            chain_id=bytes.fromhex(d['chain_id']),
            height=d['height'],
            prev_head=tuple(int(x) for x in d['prev_head']),
            event_type=d['event_type'],
            author=bytes.fromhex(d['author']),
            author_seq=d['author_seq'],
            author_epoch=d['author_epoch'],
            cosigners=[bytes.fromhex(c) for c in d['cosigners']],
            consumes=bytes.fromhex(d['consumes']),
            produces=bytes.fromhex(d['produces']),
            merkle_root=bytes.fromhex(d['merkle_root']),
            events=[bytes.fromhex(e) for e in d['events']],
            event_count=d['event_count'],
            note=bytes.fromhex(d['note']),
            signatures=[bytes.fromhex(s) for s in d['signatures']],
        )

# ------------------------- Commitment id -------------------------
def commitment_id(cid: bytes, height: int, author: bytes, author_seq: int, tag: bytes = b'commit') -> bytes:
    buf = tag + cid + height.to_bytes(8, 'big') + author + author_seq.to_bytes(8, 'big')
    return hashlib.sha256(buf).digest()

# ------------------------- State -------------------------
@dataclass
class State:
    chain_id: bytes
    head: Tuple[int,int,int,int]
    height: int
    pubkeys: Set[bytes]                              # the pair / set
    open_: Set[bytes] = field(default_factory=set)   # commitments awaiting settlement
    ever: Set[bytes] = field(default_factory=set)    # every commitment id ever produced
    seq: Dict[bytes, int] = field(default_factory=dict)  # author -> highest author_seq seen

    @classmethod
    def genesis(cls, pubkeys: List[bytes]) -> 'State':
        cid = chain_id(pubkeys)
        return cls(
            chain_id=cid,
            head=genesis_head(cid),
            height=0,
            pubkeys=set(pubkeys),
        )

# ------------------------- Validity (rules 1..11 from §6 of the paper) -------------------------
def validate(state: State, block: Block, signature_check: str = 'all') -> Tuple[bool, str]:
    """signature_check:
         'all'    every cosigner's signature must verify (appending a finished block)
         'author' only the author's signature must verify (deciding whether to co-sign)
         'none'   no signatures yet (deciding whether this node may sign at all)
       The other ten rules are identical in all three modes, which is the point:
       a signature must mean 'I checked this against my state', not 'I received it'."""
    # 1. chain_id matches
    if block.chain_id != state.chain_id:
        return False, 'rule-1: chain_id mismatch'
    # 2. height equals state's
    if block.height != state.height:
        return False, f'rule-2: height {block.height} != state {state.height}'
    # 3. prev_head equals state's
    if block.prev_head != state.head:
        return False, 'rule-3: prev_head mismatch'
    # 4. author is a cosigner; every cosigner is a known participant
    if block.author not in block.cosigners:
        return False, 'rule-4a: author not in cosigners'
    for c in block.cosigners:
        if c not in state.pubkeys:
            return False, 'rule-4b: unknown cosigner'
    # 5. cosigner list sorted and unique
    if block.cosigners != sorted(block.cosigners) or len(set(block.cosigners)) != len(block.cosigners):
        return False, 'rule-5: cosigners not sorted/unique'
    # 6. author_seq is exactly one more than last seen from this author
    last = state.seq.get(block.author, 0)
    if block.author_seq != last + 1:
        return False, f'rule-6: author_seq {block.author_seq} != {last+1}'
    # 7. header recomputes to the same bytes
    #    (built from fields; if they don't match whatever we were given, signatures would already fail)
    # 8. signature set matches cosigner set and each verifies against digest
    if signature_check != 'none':
        if len(block.signatures) != len(block.cosigners):
            return False, 'rule-8a: signature count mismatch'
        dig = block.digest()
        want = block.cosigners if signature_check == 'all' else [block.author]
        for pk in want:
            sig = block.signatures[block.cosigners.index(pk)]
            try:
                ed25519.Ed25519PublicKey.from_public_bytes(pk).verify(sig, dig)
            except Exception:
                return False, 'rule-8b: signature verify failed'
    # 9. event type rules
    zeros = b'\x00' * 32
    et = block.event_type
    if et == HOME:
        if block.event_count or block.consumes != zeros or block.produces != zeros:
            return False, 'rule-9-HOME: must carry nothing and touch no commitment'
    elif et == CLOCKS:
        if block.consumes != zeros or block.produces == zeros:
            return False, 'rule-9-CLOCKS: must produce, must not consume'
    elif et == TICKS:
        if block.consumes == zeros or block.produces != zeros:
            return False, 'rule-9-TICKS: must consume, must not produce'
    elif et == TURN:
        # TURN may produce but does not have to; may not consume
        if block.consumes != zeros:
            return False, 'rule-9-TURN: must not consume'
    elif et == PRESTIGE:
        if block.consumes != zeros or block.produces != zeros:
            return False, 'rule-9-PRESTIGE: must neither produce nor consume'
    else:
        return False, f'rule-9: unknown event type {et}'
    # 10. if consumes set, must be currently open
    if block.consumes != zeros:
        if block.consumes not in state.open_:
            return False, 'rule-10: consumed id not in open set'
    # 11. if produces set, must be derived id and not already in ever
    if block.produces != zeros:
        derived = commitment_id(block.chain_id, block.height, block.author, block.author_seq)
        if block.produces != derived:
            return False, 'rule-11a: produces id does not match derivation'
        if block.produces in state.ever:
            return False, 'rule-11b: produced id already in ever'
    # merkle root also check
    if block.merkle_root != merkle_root(block.events):
        return False, 'merkle_root mismatch'
    return True, 'ok'

def apply_block(state: State, block: Block) -> None:
    """Assumes validate(state, block) returned ok."""
    state.head = _mm(state.head, W(block.header()))
    state.height += 1
    state.seq[block.author] = block.author_seq
    zeros = b'\x00' * 32
    if block.consumes != zeros:
        state.open_.discard(block.consumes)
    if block.produces != zeros:
        state.open_.add(block.produces)
        state.ever.add(block.produces)

# ------------------------- Keypair -------------------------
def gen_keypair():
    sk = ed25519.Ed25519PrivateKey.generate()
    pk = sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return sk, pk

def sign_block(block: Block, sks: Dict[bytes, 'ed25519.Ed25519PrivateKey']) -> None:
    """Fills block.signatures in cosigner order; sks maps pk->sk for each cosigner."""
    dig = block.digest()
    block.signatures = [sks[pk].sign(dig) for pk in block.cosigners]
