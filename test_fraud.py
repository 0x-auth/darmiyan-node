"""Do the verifiers convict the guilty and spare the innocent?"""
from core import *
from fraud import sequence_reuse, epoch_reuse, fork_overlap, check
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
ok=0;tot=0
def t(n,c,d=""):
    global ok,tot;tot+=1;ok+=bool(c);print(f"[{'PASS' if c else 'FAIL'}] {n}"+(f"\n       {d}" if d else ""))
def kp():
    sk=Ed25519PrivateKey.generate(); return sk, sk.public_key().public_bytes_raw()
ska,pka=kp(); skb,pkb=kp(); skc,pkc=kp()

def blk(state, sk, pk, etype, events, seq=None, epoch=1, cos=None, others=()):
    cos = cos or sorted(state.pubkeys)
    b = Block(chain_id=state.chain_id, height=state.height, prev_head=state.head,
              event_type=etype, author=pk,
              author_seq=state.seq.get(pk,0)+1 if seq is None else seq,
              author_epoch=epoch, cosigners=cos, consumes=b'\x00'*32, produces=b'\x00'*32,
              merkle_root=merkle_root(events), events=events, event_count=len(events), note=b'')
    km={pk:sk}; km.update({p:s for s,p in others})
    b.signatures=[km[p].sign(b.digest()) if p in km else b'\x00'*64 for p in cos]
    return b

st = State.genesis([pka,pkb])
h1 = blk(st, ska,pka, HOME, [], others=[(skb,pkb)])
assert validate(st,h1)[0]; apply_block(st,h1)

# guilty: alice signs two different blocks at one seq
g1 = blk(st, ska,pka, TURN, [b"arrived"],      seq=2, epoch=5, others=[(skb,pkb)])
g2 = blk(st, ska,pka, TURN, [b"never arrived"],seq=2, epoch=5, others=[(skb,pkb)])
t("sequence reuse convicts the author", sequence_reuse(g1,g2)==pka)
t("fork overlap convicts everyone who signed both", fork_overlap(g1,g2)=={pka,pkb},
  "alice authored both and bob co-signed both, so both are in the overlap")

# cross-pair: alice in a second chain with carol, same epoch
st2 = State.genesis([pka,pkc])
x1 = blk(st,  ska,pka, TURN, [b"arrived"],       seq=2, epoch=7, others=[(skb,pkb)])
x2 = blk(st2, ska,pka, TURN, [b"never arrived"], seq=1, epoch=7, others=[(skc,pkc)])
t("epoch reuse convicts across two different chains", epoch_reuse(x1,x2)==pka,
  "different chain_id, different cosigners, different heads -- only her own epoch is shared")
t("sequence reuse cannot see across chains", sequence_reuse(x1,x2) is None,
  "which is exactly why the per-person epoch exists")

# innocent
i1 = blk(st, ska,pka, TURN, [b"a"], seq=2, epoch=5, others=[(skb,pkb)])
st_after = State.genesis([pka,pkb]); apply_block(st_after,h1); apply_block(st_after,i1)
i2 = blk(st_after, skb,pkb, TURN, [b"b"], seq=1, epoch=6, others=[(ska,pka)])
t("honest consecutive blocks convict nobody",
  sequence_reuse(i1,i2) is None and epoch_reuse(i1,i2) is None and fork_overlap(i1,i2)==set())
t("a block against itself is not fraud", sequence_reuse(g1,g1) is None and fork_overlap(g1,g1)==set())

# tampered
import copy
bad = copy.deepcopy(g2); bad.events=[b"tampered"]
t("a doctored block is not a proof", sequence_reuse(g1,bad) is None,
  "the header no longer recomputes to the digest that was signed")

r = check(g1,g2)
t("the whole proof is small", r['proof_bytes'] < 1200, f"{r['proof_bytes']} bytes for both blocks")
print(f"\n{ok}/{tot}")
