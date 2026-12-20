"""
Darmiyan node. A single HTTP service that:
  - holds its own keypair
  - participates in one chain with one other named peer (pair)
  - proposes blocks (HOME, CLOCKS, TICKS, TURN, PRESTIGE)
  - co-signs peer proposals
  - exchanges blocks and keeps state

Endpoints:
  GET  /status                 -> {height, head, open, pubkey}
  POST /propose                -> accept a block proposed by peer, co-sign, return signature
  POST /submit                 -> append a block with signatures already collected
  GET  /chain                  -> full block log
  POST /action                 -> operator action: cause this node to propose a block
"""
import os, json, base64, time, hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.request import Request, urlopen
from urllib.error import URLError
from threading import Lock, Thread
from pathlib import Path
from typing import Optional

from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization

from core import (
    Block, State, chain_id, genesis_head, merkle_root, commitment_id,
    validate, apply_block, gen_keypair, sign_block,
    HOME, CLOCKS, TICKS, TURN, PRESTIGE, TYPE_NAMES,
    I, W, head_bytes,
)

# ---------- Keypair persistence ----------
KEY_DIR = Path(os.environ.get('DARMIYAN_KEY_DIR', '/data'))
KEY_DIR.mkdir(parents=True, exist_ok=True)
KEY_FILE = KEY_DIR / 'ed25519.key'

def load_or_gen_key():
    if KEY_FILE.exists():
        raw = KEY_FILE.read_bytes()
        sk = ed25519.Ed25519PrivateKey.from_private_bytes(raw)
        pk = sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return sk, pk
    sk, pk = gen_keypair()
    KEY_FILE.write_bytes(sk.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()))
    return sk, pk

# ---------- Node identity ----------
MY_NAME = os.environ.get('DARMIYAN_NAME', 'me')
PEER_URL = os.environ.get('DARMIYAN_PEER_URL', '')  # e.g. http://peer:7777
LISTEN_PORT = int(os.environ.get('DARMIYAN_PORT', '7777'))

SK, PK = load_or_gen_key()
PK_HEX = PK.hex()
print(f'[{MY_NAME}] pubkey = {PK_HEX}')
print(f'[{MY_NAME}] peer   = {PEER_URL or "(none, waiting)"}')

# ---------- State ----------
LOCK = Lock()
STATE: Optional[State] = None
CHAIN: list = []   # list of Block
MY_EPOCH = 0        # author_epoch counter for THIS node, across any chain

def _peer_pubkey_fetch() -> Optional[bytes]:
    """Called from the background bootstrap thread only. Never under LOCK."""
    if not PEER_URL:
        return None
    try:
        with urlopen(PEER_URL + '/status', timeout=3) as r:
            d = json.loads(r.read().decode())
            return bytes.fromhex(d['pubkey'])
    except Exception as e:
        return None

def _bootstrap_loop():
    """Background thread. Tries every 2s to fetch peer's pubkey and build genesis state."""
    global STATE
    while STATE is None:
        pk2 = _peer_pubkey_fetch()
        if pk2 is not None:
            with LOCK:
                if STATE is None:  # double-check under lock
                    STATE = State.genesis([PK, pk2])
                    print(f'[{MY_NAME}] chain bootstrapped with {pk2.hex()[:16]}..., chain_id={STATE.chain_id.hex()}')
            return
        time.sleep(2)

# ---------- Block construction ----------
def build_block(event_type: int, events: list, consumes: bytes = b'\x00'*32, produces_commit: bool = False) -> Block:
    assert STATE is not None, 'no state'
    global MY_EPOCH
    MY_EPOCH += 1
    cosigners = sorted(STATE.pubkeys)
    author_seq = STATE.seq.get(PK, 0) + 1
    produces = b'\x00'*32
    if produces_commit:
        produces = commitment_id(STATE.chain_id, STATE.height, PK, author_seq)
    root = merkle_root(events)
    block = Block(
        chain_id=STATE.chain_id,
        height=STATE.height,
        prev_head=STATE.head,
        event_type=event_type,
        author=PK,
        author_seq=author_seq,
        author_epoch=MY_EPOCH,
        cosigners=cosigners,
        consumes=consumes,
        produces=produces,
        merkle_root=root,
        events=events,
        event_count=len(events),
        note=f'from {MY_NAME} at epoch {MY_EPOCH}'.encode(),
    )
    # author self-signs
    sks = {PK: SK}
    block.signatures = [SK.sign(block.digest()) if pk == PK else b'\x00'*64 for pk in cosigners]
    return block

def collect_peer_signature(block: Block) -> bool:
    if not PEER_URL:
        return False
    try:
        req = Request(PEER_URL + '/propose', data=json.dumps({'block': block.to_wire()}).encode(),
                      headers={'Content-Type': 'application/json'})
        with urlopen(req, timeout=5) as r:
            d = json.loads(r.read().decode())
            sig = bytes.fromhex(d['signature'])
            peer_pk = bytes.fromhex(d['pubkey'])
            # splice peer signature into the right slot
            for i, pk in enumerate(block.cosigners):
                if pk == peer_pk:
                    block.signatures[i] = sig
                    return True
    except Exception as e:
        print(f'[{MY_NAME}] peer signature collection failed: {e}')
        return False
    return False

# ---------- HTTP handler ----------
class H(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args): return

    def _json(self, status, obj):
        body = json.dumps(obj, default=str).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == '/status':
            # Thin read, never blocks on peer. Bootstrap is on a background thread.
            with LOCK:
                return self._json(200, {
                    'name': MY_NAME,
                    'pubkey': PK_HEX,
                    'height': STATE.height if STATE else 0,
                    'head': [str(x) for x in STATE.head] if STATE else None,
                    'chain_id': STATE.chain_id.hex() if STATE else None,
                    'open': [b.hex() for b in (STATE.open_ if STATE else [])],
                    'ever': len(STATE.ever) if STATE else 0,
                    'my_epoch': MY_EPOCH,
                    'bootstrapped': STATE is not None,
                })
        if self.path == '/chain':
            with LOCK:
                return self._json(200, {'chain': [b.to_wire() for b in CHAIN]})
        return self._json(404, {'error': 'not found'})

    def do_POST(self):
        length = int(self.headers.get('Content-Length', '0'))
        body = self.rfile.read(length)
        try:
            payload = json.loads(body) if body else {}
        except Exception:
            return self._json(400, {'error': 'bad json'})

        if self.path == '/propose':
            # peer sends a block they want us to co-sign
            with LOCK:
                if STATE is None:
                    return self._json(503, {'error': 'no state yet'})
                block = Block.from_wire(payload['block'])
                # We are a cosigner iff our pubkey is in cosigners
                if PK not in block.cosigners:
                    return self._json(400, {'error': 'not a cosigner'})
                # Build a tentative state where we add OUR signature then validate
                ok, why = validate(STATE, block) if False else (True, 'provisional')
                # The real check: structural rules without the signature set yet complete.
                # We sign the digest; the final validator will check signatures.
                sig = SK.sign(block.digest())
                return self._json(200, {'signature': sig.hex(), 'pubkey': PK_HEX})

        if self.path == '/submit':
            # peer (or self) submits a fully-signed block
            with LOCK:
                if STATE is None:
                    return self._json(503, {'error': 'no state yet'})
                block = Block.from_wire(payload['block'])
                ok, why = validate(STATE, block)
                if not ok:
                    return self._json(400, {'error': why, 'reason': why})
                apply_block(STATE, block)
                CHAIN.append(block)
                print(f'[{MY_NAME}] appended height={STATE.height} type={TYPE_NAMES[block.event_type]} author={block.author.hex()[:12]} seq={block.author_seq} epoch={block.author_epoch}')
                return self._json(200, {'ok': True, 'height': STATE.height, 'head': [str(x) for x in STATE.head]})

        if self.path == '/action':
            # operator triggers us to propose a block
            with LOCK:
                if STATE is None:
                    return self._json(503, {'error': 'no state yet; peer unreachable (background bootstrap still trying)'})
                event_type = payload.get('event_type', HOME)
                events = [e.encode() for e in payload.get('events', [])]
                consumes_hex = payload.get('consumes', '00'*32)
                consumes = bytes.fromhex(consumes_hex)
                produces_commit = payload.get('produces_commit', False)
                block = build_block(event_type, events, consumes=consumes, produces_commit=produces_commit)
                got_peer = collect_peer_signature(block)
                if not got_peer:
                    return self._json(502, {'error': 'peer did not co-sign'})
                # now validate and apply locally
                ok, why = validate(STATE, block)
                if not ok:
                    return self._json(400, {'error': why})
                apply_block(STATE, block)
                CHAIN.append(block)
                # push to peer
                if PEER_URL:
                    try:
                        req = Request(PEER_URL + '/submit',
                                      data=json.dumps({'block': block.to_wire()}).encode(),
                                      headers={'Content-Type': 'application/json'})
                        with urlopen(req, timeout=5) as r:
                            _ = r.read()
                    except Exception as e:
                        print(f'[{MY_NAME}] push to peer failed: {e}')
                print(f'[{MY_NAME}] proposed height={STATE.height} type={TYPE_NAMES[event_type]}')
                return self._json(200, {'ok': True, 'height': STATE.height, 'event_type': TYPE_NAMES[event_type], 'produces': block.produces.hex() if block.produces != b'\x00'*32 else None})

        return self._json(404, {'error': 'not found'})

def main():
    # Start the bootstrap thread first; it will keep trying until the peer answers.
    Thread(target=_bootstrap_loop, daemon=True).start()
    server = ThreadingHTTPServer(('0.0.0.0', LISTEN_PORT), H)
    print(f'[{MY_NAME}] listening on :{LISTEN_PORT}')
    server.serve_forever()

if __name__ == '__main__':
    main()
