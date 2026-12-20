import struct, copy
from darmiyan_sl2 import *
from value import *

ok=0;tot=0
def t(n,c,d=""):
    global ok,tot;tot+=1;ok+=bool(c);print(f"[{'PASS' if c else 'FAIL'}] {n}"+(f"\n       {d}" if d else ""))

(ska,pka)=keypair(); (skb,pkb)=keypair()
A=(ska,pka); B=(skb,pkb); M=[pka,pkb]
CID=chain_id(M)
st=State(CID,M)
EP=[0]
def nxt(st,key):                      # correct seq/epoch for this author
    EP[0]+=1
    return st.seq[key[1]]+1, EP[0]

def mk(st,etype,author,other,payload=b"",seq=None,epoch=None,height=None,prev=None):
    s,e = nxt(st,author)
    return make(CID, st.height if height is None else height,
                st.head if prev is None else prev, etype, author,
                s if seq is None else seq, e if epoch is None else epoch,
                other, payload)

# ---------- the genesis block ----------
fund = mk(st, FUND, A, [B], enc_fund([(pka,100_000),(pkb,0)]))
t("genesis: FUND is block 0, co-signed, the only block that may create balance",
  apply(st,fund) is None and st.funded==100_000,
  f"chain_id {CID.hex()}  deposit 100,000 minor units, all on A's side at open")
t("no second funding", check(st, mk(st,FUND,B,[A],enc_fund([(pka,1),(pkb,1)]))) is not None)

# ---------- payments ----------
p1 = mk(st, PAY, A, [B], enc_pay(pkb,30_000))
t("a payment moves value and conserves the total",
  apply(st,p1) is None and (st.balance[pka],st.balance[pkb])==(70_000,30_000)
  and sum(st.balance.values())==100_000)

over = mk(st, PAY, B, [A], enc_pay(pka,30_001))
w = check(st,over)
t("cannot pay more than you hold", w=="insufficient balance",
  f"B holds 30,000 and tries 30,001 -> {w}")

solo = make(CID, st.height, st.head, PAY, A, st.seq[pka]+1, 99, [], enc_pay(pkb,1))
t("a payment needs the counterparty's signature", check(st,solo) is not None,
  f"rejected: {check(st,solo)}")

# ---------- staleness vs fraud ----------
p2 = mk(st, PAY, A, [B], enc_pay(pkb,20_000))
apply(st,p2)
t("a later co-signed state supersedes an earlier one by sequence alone", later(p1,p2) is p2,
  f"seq {p2['seq']} beats seq {p1['seq']}. No revocation keys, no secrets to leak -- the monotone counter IS the revocation")

h, pv = st.height, st.head
f1 = mk(st, PAY, A, [B], enc_pay(pkb,10_000), height=h, prev=pv)
f2 = make(CID, h, pv, PAY, A, f1['seq'], f1['epoch'], [B], enc_pay(pkb,1))
t("two states at one sequence is fraud, not staleness", later(f1,f2) is None)
t("the custodian convicts from the two blocks alone", slash(fund,f1,f2)==pka,
  f"slashed {pka.hex()[:16]}... = A")
t("honest states never slash", slash(fund,p1,p2) is None and slash(fund,fund,p1) is None)
bad = copy.deepcopy(f2); bad['payload']=enc_pay(pkb,99_999)
t("a doctored proof is refused", slash(fund,f1,bad) is None,
  "the header stops matching its fields before any signature is checked")
n = proof_bytes(fund,f1,f2)
t("dispute resolution is O(1) and small", n < 2000,
  f"{n} bytes: funding block + the two contradicting blocks. No replay, no history, no ordering service")

# ---------- close ----------
cl = mk(st, CLOSE, B, [A])
t("either side can close with both signatures", apply(st,cl) is None and st.closed)
t("nothing follows a close", check(st, mk(st,PAY,A,[B],enc_pay(pkb,1))) is not None)
print(f"\nfinal: A={st.balance[pka]:,}  B={st.balance[pkb]:,}  total={sum(st.balance.values()):,}")
print(f"\n{ok}/{tot}")
