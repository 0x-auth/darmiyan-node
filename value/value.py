"""v3: value on top of v2. The chain never holds value. It tracks CLAIMS on a
deposit held elsewhere, and the fraud proof is what moves that deposit."""
import hashlib, struct
from darmiyan_sl2 import *

DOM_B   = b"DARMIYAN-BLOCK-v3\x00"
DOM_PAIR= b"DARMIYAN-PAIR-v2\x00"
ZERO32  = b"\x00"*32
FUND, PAY, CLOSE, HOME = 0, 1, 2, 3
NAMES = {FUND:"FUND", PAY:"PAY", CLOSE:"CLOSE", HOME:"HOME"}

def chain_id(pks, label=b""):
    return hashlib.sha256(DOM_PAIR + bytes([len(pks)]) + b"".join(sorted(pks))
                          + struct.pack('>I', len(label)) + label).digest()[:16]

def header(cid, height, prev, etype, author, seq, epoch, cos, payload):
    return (DOM_B + cid + struct.pack('>Q',height) + head_bytes(prev) + bytes([etype])
            + author + struct.pack('>Q',seq) + struct.pack('>Q',epoch)
            + bytes([len(cos)]) + b"".join(cos)
            + hashlib.sha256(payload).digest() + struct.pack('>I',len(payload)))

def make(cid, height, prev, etype, author_key, seq, epoch, cosigner_keys, payload=b""):
    sk, pk = author_key
    keys = list(cosigner_keys) + [author_key]
    cos  = sorted({p for _,p in keys})
    hdr  = header(cid, height, prev, etype, pk, seq, epoch, cos, payload)
    d    = hashlib.sha256(hdr).digest()
    km   = {p:s for s,p in keys}
    return dict(hdr=hdr, digest=d, sigs={p: sign(km[p], d) for p in cos},
                cid=cid, height=height, prev=prev, etype=etype, author=pk,
                seq=seq, epoch=epoch, cos=cos, payload=payload)

def enc_fund(assets):      # [(pubkey, amount)] in integer minor units
    out = bytes([len(assets)])
    for pk, amt in sorted(assets): out += pk + struct.pack('>Q', amt)
    return out

def enc_pay(to, amount):   return to + struct.pack('>Q', amount)

class State:
    def __init__(self, cid, members):
        self.cid=cid; self.members=set(members)
        self.head=genesis(cid); self.height=0
        self.seq={p:-1 for p in members}
        self.epoch={p:-1 for p in members}
        self.balance=None          # None until FUND
        self.funded=0
        self.closed=False

def check(st, b):
    if b['cid']!=st.cid:                       return "chain_id mismatch"
    if st.closed:                              return "chain is closed"
    if b['height']!=st.height:                 return "height mismatch"
    if b['prev']!=st.head:                     return "prev_head mismatch"
    if b['author'] not in b['cos']:            return "author not a cosigner"
    if any(p not in st.members for p in b['cos']): return "unknown cosigner"
    if set(b['cos'])!=st.members:              return "value blocks need every member to sign"
    if b['seq']!=st.seq[b['author']]+1:        return "author_seq not next"
    if b['epoch']<=st.epoch[b['author']]:      return "author_epoch did not advance"
    if header(b['cid'],b['height'],b['prev'],b['etype'],b['author'],b['seq'],
              b['epoch'],b['cos'],b['payload'])!=b['hdr']: return "header mismatch"
    if set(b['sigs'])!=set(b['cos']):          return "signature set != cosigner set"
    for p in b['cos']:
        if not verify(p,b['sigs'][p],b['digest']): return "bad signature"

    if b['etype']==FUND:
        if st.balance is not None:             return "already funded"
        if b['height']!=0:                     return "FUND must be block 0"
        n=b['payload'][0]; off=1; bal={}
        for _ in range(n):
            pk=b['payload'][off:off+32]; amt=struct.unpack('>Q',b['payload'][off+32:off+40])[0]
            off+=40
            if pk not in st.members:           return "funding a non-member"
            bal[pk]=amt
        if set(bal)!=st.members:               return "every member needs a funded balance"
        return None
    if st.balance is None:                     return "chain is not funded"
    if b['etype']==PAY:
        to=b['payload'][:32]; amt=struct.unpack('>Q',b['payload'][32:40])[0]
        if to not in st.members:               return "payee is not a member"
        if to==b['author']:                    return "payment to self"
        if amt==0:                             return "zero payment"
        if st.balance[b['author']]<amt:        return "insufficient balance"
        return None
    if b['etype']==CLOSE:  return None
    if b['etype']==HOME:   return None if b['payload']==b"" else "HOME carries nothing"
    return "unknown event type"

def apply(st, b):
    why=check(st,b)
    if why: return why
    if b['etype']==FUND:
        n=b['payload'][0]; off=1; bal={}
        for _ in range(n):
            pk=b['payload'][off:off+32]; bal[pk]=struct.unpack('>Q',b['payload'][off+32:off+40])[0]; off+=40
        st.balance=bal; st.funded=sum(bal.values())
    elif b['etype']==PAY:
        to=b['payload'][:32]; amt=struct.unpack('>Q',b['payload'][32:40])[0]
        st.balance[b['author']]-=amt; st.balance[to]+=amt
    elif b['etype']==CLOSE:
        st.closed=True
    st.seq[b['author']]=b['seq']; st.epoch[b['author']]=b['epoch']
    st.head=mul(st.head, W(b['hdr'])); st.height+=1
    assert st.balance is None or sum(st.balance.values())==st.funded, "conservation broken"
    return None

# ---- what the custodian of the deposit runs. No chain, no replay, no state. ----
def slash(fund_block, b1, b2):
    """Two co-signed blocks, one author, one author_seq, two digests.
    Returns the key to be slashed, or None. The custodian needs nothing else."""
    if b1['digest']==b2['digest']: return None
    if (b1['cid'],b1['author'],b1['seq'])!=(b2['cid'],b2['author'],b2['seq']): return None
    if b1['cid']!=fund_block['cid']: return None
    for b in (b1,b2):
        if header(b['cid'],b['height'],b['prev'],b['etype'],b['author'],b['seq'],
                  b['epoch'],b['cos'],b['payload'])!=b['hdr']: return None
        if hashlib.sha256(b['hdr']).digest()!=b['digest']: return None
        if not verify(b['author'], b['sigs'][b['author']], b['digest']): return None
    return b1['author']

def later(b1, b2):
    """Of two co-signed states by the same author, which supersedes.
    A strictly greater seq wins: no revocation secrets needed."""
    if b1['author']!=b2['author'] or b1['cid']!=b2['cid']: return None
    if b1['seq']==b2['seq']: return None            # that is fraud, not staleness
    return b1 if b1['seq']>b2['seq'] else b2

def proof_bytes(fund_block, b1, b2):
    n=lambda b: len(b['hdr'])+sum(len(s) for s in b['sigs'].values())
    return n(fund_block)+n(b1)+n(b2)
