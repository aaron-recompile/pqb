"""r2g4 / pqgen -- a PRODUCTION-SCALE generator for the QSB-family no-fork PQ spending script.

Parameterised by (R, t, n, m, per-stage predicate, sharing mode, selection gadget, gates, K).
Emits:  script bytes, scriptSig bytes, and a machine-readable manifest of EVERY constant emitted.

Everything is real except the R+1 hash-to-signature puzzles (each needs a ~2^43 offline grind).
Those are replaced by exactly-counted OP_NOPs with IDENTICAL opcode count, byte count and net stack
effect; every substitution is recorded in manifest['elided'].  Real: the hardcoded 56-byte
signatures, FindAndDelete, the legacy sighash, key recovery at the post-deletion sighash, the HORS
commitments and preimages, the OP_MIN clamps, the OP_ROLL depth arithmetic, CHECKMULTISIGVERIFY and
its nKeysCount surcharge.

Layout invariant that makes the script bytes SUBSET-INDEPENDENT (H7's e2 did not have it):
a 1-byte sentinel is pushed immediately below every table block, and every clamp cap is computed
from the sentinel's live position.  Deriving the cap from "the deepest surviving table item" --
what a naive live-stack model does -- makes the cap, hence the script bytes, hence the funding
txid, depend on the subset the owner has not chosen yet.
"""
# --- pqb vendoring shim (tools/vendor.py) -----------------------------------------------------
# The line below is the ONLY edit to this file.  Upstream pinned its imports and its consensus
# harness to absolute paths on one machine; these names re-derive them from this file's location.
import os as _os
_PQ_DIR = _os.path.dirname(_os.path.abspath(__file__))
_PQ_VENDOR = _os.path.join(_PQ_DIR, '_vendor')
_PQ_SXLAB = _os.environ.get('PQB_SXLAB') or _os.path.join(_PQ_DIR, 'lab', 'sxlab')
_PQ_T03LAB = _os.environ.get('PQB_T03LAB') or _os.path.join(_PQ_DIR, 'lab', 't03lab')
# ----------------------------------------------------------------------------------------------
import sys, hashlib, json, itertools
sys.path.insert(0, _PQ_DIR)
sys.path.insert(0, _PQ_VENDOR)
from test_framework.script import hash160, sha256
import coincurve

N_ORD = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
P_F   = 2**256 - 2**32 - 977

CONSENSUS = ["P2SH", "DERSIG", "NULLDUMMY", "CHECKLOCKTIMEVERIFY",
             "CHECKSEQUENCEVERIFY", "WITNESS", "TAPROOT"]

# ---------------------------------------------------------------- opcodes
OP = dict(
    ZERO=0x00, TRUE=0x51, ONE=0x51,
    DEPTH=0x74, NOP=0x61, VERIFY=0x69, DROP=0x75, TWODROP=0x6d, DUP=0x76, NIP=0x77, OVER=0x78,
    PICK=0x79, ROLL=0x7a, ROT=0x7b, SWAP=0x7c, TUCK=0x7d,
    SIZE=0x82, EQUAL=0x87, EQUALVERIFY=0x88, ADD=0x93, MIN=0xa3, MAX=0xa4,
    RIPEMD160=0xa6, SHA1=0xa7, SHA256=0xa8, HASH160=0xa9, HASH256=0xaa,
    CHECKSIG=0xac, CHECKSIGVERIFY=0xad, CHECKMULTISIG=0xae, CHECKMULTISIGVERIFY=0xaf,
)
OPNAME = {0x00: 'ZERO', 0x4f: '1NEGATE', 0x51: 'TRUE/ONE', 0x61: 'NOP', 0x69: 'VERIFY',
          0x74: 'DEPTH',
          0x6d: '2DROP', 0x75: 'DROP', 0x76: 'DUP', 0x77: 'NIP', 0x78: 'OVER', 0x79: 'PICK',
          0x7a: 'ROLL', 0x7b: 'ROT', 0x7c: 'SWAP', 0x7d: 'TUCK', 0x82: 'SIZE', 0x87: 'EQUAL',
          0x88: 'EQUALVERIFY', 0x93: 'ADD', 0xa3: 'MIN', 0xa4: 'MAX', 0xa6: 'RIPEMD160',
          0xa7: 'SHA1', 0xa8: 'SHA256', 0xa9: 'HASH160', 0xaa: 'HASH256', 0xac: 'CHECKSIG',
          0xad: 'CHECKSIGVERIFY', 0xae: 'CHECKMULTISIG', 0xaf: 'CHECKMULTISIGVERIFY'}
for _v in range(2, 17):
    OPNAME[0x50 + _v] = str(_v)
SIG_OPS = {0xac, 0xad, 0xae, 0xaf}
VERIFY_SIG_OPS = {0xad, 0xaf}
HASHOP = {'ripemd160': 0xa6, 'sha1': 0xa7, 'sha256': 0xa8, 'hash160': 0xa9, 'hash256': 0xaa}
# p = P(a uniform digest parses as consensus-valid DER AND yields a recoverable key), in bits.
# Measured in r1-h7 (lab/h7der.cpp) and re-derived closed-form in exp/r1_p20_vs_p32.py.
PRED_BITS = {'ripemd160': 46.846, 'sha1': 46.846, 'hash160': 46.846,
             'sha256': 46.012, 'hash256': 46.012}
# ---------------------------------------------------------------- R6/N2 landed fix
# PIN_WIRING  'fixed' (default) -- the pinning puzzle's pubkey operand is fetched through the live
#             stack model, and no stack-permuting opcode sits inside an elided span (rules 4/4a of
#             notes/r6-n2-elision.md).  Costs +2 script bytes and 0 charged opcodes on R2*A/B/C,
#             and turns them from unspendable-as-emitted into Core-accepted when de-elided.
#             'r2' -- the Rounds 1-2 shape, kept to reproduce the published hashes.
PIN_WIRING = 'fixed'

MAX_OPS, MAX_SCRIPT, MAX_STACK, MAX_KEYS = 201, 10000, 1000, 20


# ---------------------------------------------------------------- push encoding
def scriptnum_bytes(v):
    if v == 0:
        return b''
    neg, a = v < 0, abs(v)
    b = bytearray(a.to_bytes((a.bit_length() + 7) // 8, 'little'))
    if b[-1] & 0x80:
        b.append(0x80 if neg else 0x00)
    elif neg:
        b[-1] |= 0x80
    return bytes(b)


def scriptnum_val(b, maxsize=4):
    if len(b) > maxsize:
        raise OverflowError('scriptnum too big')
    if not b:
        return 0
    v = int.from_bytes(b, 'little')
    if b[-1] & 0x80:
        v = -(v & ~(0x80 << (8 * (len(b) - 1))))
    return v


def push_data(b, minimal=True):
    """Encode a data push.  minimal=False forces PUSHDATA1 -- the footgun that silently kills
    FindAndDelete (00-FINDINGS: 'the minimal-push footgun')."""
    if not minimal:
        assert len(b) <= 255
        return bytes([0x4c, len(b)]) + b
    if len(b) == 0:
        return b'\x00'
    if len(b) == 1 and 1 <= b[0] <= 16:
        return bytes([0x50 + b[0]])
    if len(b) == 1 and b[0] == 0x81:
        return b'\x4f'
    assert len(b) < 76, 'table entries must stay under OP_PUSHDATA1'
    return bytes([len(b)]) + b


def push_num(v):
    return push_data(scriptnum_bytes(v))


def minimal_encoding_of(data):
    return push_data(data, minimal=True)


# ---------------------------------------------------------------- script parsing
def parse_script(s):
    """-> [(pc, opcode, data|None, total_len)] using Core's GetOp framing."""
    out, pc = [], 0
    while pc < len(s):
        start = pc
        op = s[pc]; pc += 1
        data = None
        if op < 0x4c:
            data = s[pc:pc + op]
            if len(data) != op:
                raise ValueError('truncated push at %d' % start)
            pc += op
        elif op == 0x4c:
            ln = s[pc]; pc += 1
            data = s[pc:pc + ln]; pc += ln
        elif op == 0x4d:
            ln = int.from_bytes(s[pc:pc + 2], 'little'); pc += 2
            data = s[pc:pc + ln]; pc += ln
        elif op == 0x4e:
            ln = int.from_bytes(s[pc:pc + 4], 'little'); pc += 4
            data = s[pc:pc + ln]; pc += ln
        out.append((start, op, data, pc - start))
    return out


def core_find_and_delete(script, pattern):
    """Bit-exact port of CScript::FindAndDelete (script.cpp) -> (new_script, nFound).
    Matches only at opcode boundaries, which is why a PUSHDATA1-encoded table is never deleted."""
    if not pattern:
        return script, 0
    n_found, result, pc, pc2 = 0, bytearray(), 0, 0
    while True:
        result += script[pc2:pc]
        while len(script) - pc >= len(pattern) and script[pc:pc + len(pattern)] == pattern:
            pc += len(pattern); n_found += 1
        pc2 = pc
        if pc >= len(script):
            break
        op = script[pc]; pc += 1
        if op < 0x4c:
            pc += op
        elif op == 0x4c:
            if pc >= len(script): break
            pc += 1 + script[pc]
        elif op == 0x4d:
            if pc + 1 >= len(script): break
            pc += 2 + int.from_bytes(script[pc:pc + 2], 'little')
        elif op == 0x4e:
            if pc + 3 >= len(script): break
            pc += 4 + int.from_bytes(script[pc:pc + 4], 'little')
        if pc > len(script):
            break
    if n_found > 0:
        result += script[pc2:]
        return bytes(result), n_found
    return script, 0


def apply_deletions(script, patterns):
    """FindAndDelete every signature the way OP_CHECKMULTISIG does -> (scriptCode, total nFound)."""
    tot = 0
    for pat in patterns:
        script, k = core_find_and_delete(script, minimal_encoding_of(pat))
        tot += k
    return script, tot


# ---------------------------------------------------------------- EC
def lift_x(x, odd=False):
    if not (0 < x < P_F):
        return None
    y2 = (pow(x, 3, P_F) + 7) % P_F
    y = pow(y2, (P_F + 1) // 4, P_F)
    if (y * y) % P_F != y2:
        return None
    if (y % 2 == 1) != odd:
        y = P_F - y
    return coincurve.PublicKey(b'\x04' + x.to_bytes(32, 'big') + y.to_bytes(32, 'big'))


def recover_pubkey(r, s, z, recid=0):
    """P = r^-1 (sR - zG)."""
    R = lift_x(r, odd=bool(recid & 1))
    if R is None:
        return None
    rinv = pow(r, N_ORD - 2, N_ORD)
    sR = coincurve.PublicKey(R.format(False)).multiply((s % N_ORD).to_bytes(32, 'big'))
    negz = (N_ORD - (z % N_ORD)) % N_ORD
    tmp = sR if negz == 0 else coincurve.PublicKey.combine_keys(
        [sR, coincurve.PublicKey.from_secret(negz.to_bytes(32, 'big'))])
    return tmp.multiply(rinv.to_bytes(32, 'big'))


def der_encode(r, s):
    def enc(v):
        b = v.to_bytes((v.bit_length() + 7) // 8 or 1, 'big')
        if b[0] & 0x80:
            b = b'\x00' + b
        return b'\x02' + bytes([len(b)]) + b
    body = enc(r) + enc(s)
    return b'\x30' + bytes([len(body)]) + body


def der_sig(r, s, ht=1):
    return der_encode(r, s) + bytes([ht])


_XOK = [r for r in range(1, 128) if lift_x(r, False) is not None]


def dummy_pool(n, block=0):
    """n distinct 9-byte DER signatures (1-byte r that is a real x-coordinate, 1-byte s).
    `block` selects a disjoint pool so two tables never share an entry."""
    out = []
    for rr in _XOK[block::4]:
        for ss in range(1, 128):
            out.append((rr, ss))
            if len(out) == n:
                return out
    raise RuntimeError('dummy signature pool exhausted at n=%d (block %d)' % (n, block))


def big_sig(tag):
    """A 56-byte consensus-valid DER signature whose r is a real x-coordinate ('sig_nonce')."""
    # the top bit of r MUST be set: IsValidSignatureEncoding rejects a 0x00 pad byte unless the
    # next byte has 0x80 set, and a 33-byte R always carries that pad byte.
    base = int.from_bytes(hashlib.sha256(b'r2g4-signonce-' + tag.encode()).digest(), 'big')
    base = (base | (1 << 255)) & ~(1 << 254)
    for d in range(1 << 17):
        r = base + d
        if r == 0 or lift_x(r, False) is None:
            continue
        s = int.from_bytes(b'\x20' + hashlib.sha256(b's-' + tag.encode()).digest()[:15], 'big')
        sig = bytes([0x30, 0x35, 0x02, 0x21, 0x00]) + r.to_bytes(32, 'big') + \
              bytes([0x02, 0x10]) + s.to_bytes(16, 'big') + b'\x01'
        assert len(sig) == 56
        return sig, r, s
    raise RuntimeError('no big sig')


# ---------------------------------------------------------------- self-committing menu (G2)
def make_menu(tag, K, hashname='sha1'):
    """K gadget signatures DER(r, s0 + j*delta) with r a real x-coordinate (top bit clear, so no
    DER pad byte) and s0, delta SECRET ~248-bit scalars.  The entries live in the scriptSig and are
    self-committing: CM_j = H(G_j) is the only menu datum in the script, so FindAndDelete never
    touches an entry and z is constant across the whole menu (G2 s1.1).

    H is SHA1 by default, and that choice is load-bearing in this build: the K-1 unopened
    commitments stay on the stack while the round's selections run, and with the per-selection
    OP_MIN clamps removed by the depth guard a selection index can reach them.  Every HORS rung is
    RIPEMD160(SHA256^k(.)); making the menu commitment SHA1 puts it in a different hash family, so
    no rung output can ever equal a menu commitment and an out-of-table selection aimed at one dies
    at OP_EQUALVERIFY rather than at a 2^-46.4 DER accident.
    """
    hf = {'sha1': lambda b: hashlib.sha1(b).digest(),
          'hash160': hash160,
          'sha256': lambda b: hashlib.sha256(b).digest()}[hashname]
    seed = hashlib.sha256(b'r2f-menu-' + tag.encode()).digest()
    delta = (int.from_bytes(hashlib.sha256(b'delta-' + seed).digest(), 'big') >> 8) | (1 << 247)
    s0 = (int.from_bytes(hashlib.sha256(b's0-' + seed).digest(), 'big') >> 6) | (1 << 250)
    base = int.from_bytes(hashlib.sha256(b'r-' + seed).digest(), 'big') & ((1 << 255) - 1)
    r = None
    for d in range(1 << 18):
        cand = (base + d) % (1 << 255)
        if cand and lift_x(cand, False) is not None and cand < N_ORD:
            r = cand
            break
    assert r is not None
    sigs, svals = [], []
    for j in range(K):
        sj = s0 + j * delta
        assert 0 < sj < N_ORD, 'menu scalar must stay a valid DER integer below the group order'
        g = der_sig(r, sj)
        assert 9 <= len(g) <= 73, len(g)
        sigs.append(g); svals.append(sj)
    assert len({x for x in sigs}) == K
    comm = [hf(g) for g in sigs]
    assert len(set(comm)) == K
    return dict(sigs=sigs, comm=comm, r=r, s0=s0, delta=delta, s=svals,
                hashname=hashname, hashop=HASHOP.get(hashname, OP_SHA1_CODE))


OP_SHA1_CODE = 0xa7

# ---------------------------------------------------------------- emitter + live stack model
class Emit:
    def __init__(self, initial_slots):
        self.st = list(initial_slots)
        self.buf = bytearray()
        self.rec = []
        self.nops = 0
        self.peak = len(self.st)
        self._ctx = 'init'

    def ctx(self, c):
        self._ctx = c

    def _touch(self):
        self.peak = max(self.peak, len(self.st))

    def pos(self, slot):
        return self.st.index(slot)

    def depth(self, slot):
        return len(self.st) - 1 - self.st.index(slot)

    # ---- emission
    def push(self, slot, data, minimal=True, role='data'):
        enc = push_data(data, minimal)
        self.rec.append(dict(off=len(self.buf), kind='push', role=role, ctx=self._ctx, slot=slot,
                             data=data.hex(), minimal=minimal, enc=enc.hex()))
        self.buf += enc
        self.st.append(slot); self._touch()

    def push_const(self, v, role='const'):
        enc = push_num(v)
        self.rec.append(dict(off=len(self.buf), kind='push', role=role, ctx=self._ctx,
                             slot='#const', value=v, data=scriptnum_bytes(v).hex(),
                             minimal=True, enc=enc.hex()))
        self.buf += enc
        self.st.append('#const'); self._touch()

    def op(self, code, extra=0, role=''):
        self.rec.append(dict(off=len(self.buf), kind='op', op=OPNAME.get(code, hex(code)),
                             opcode=code, role=role or OPNAME.get(code, hex(code)),
                             ctx=self._ctx, surcharge=extra))
        self.buf.append(code)
        self.nops += 1 + extra

    # ---- stack model
    def _move_to_top(self, d):
        v = self.st.pop(len(self.st) - 1 - d)
        self.st.append(v)

    def roll_slot(self, slot, role='roll'):
        """<depth> OP_ROLL with a SCRIPT-CONSTANT depth (never witness-derived)."""
        d = self.depth(slot)
        self.push_const(d, role=role + ':depth')
        self.st.pop()
        self.op(OP['ROLL'], role=role)
        self._move_to_top(d)
        return d

    def table_fetch(self, sentinel, k, name):
        """Model OP_ROLL with a witness-derived index: pop the index, remove one table item and
        push it.  Which item is removed is subset-dependent at runtime but irrelevant to every
        depth the generator emits (all of them are measured from the sentinel or from named
        scriptSig slots, and every item the index can reach lies above the sentinel)."""
        self.st.pop()                        # the index OP_ROLL consumed
        q = self.pos(sentinel)
        self.st.pop(q + k)
        self.st.append(name); self._touch()

    def const_binop(self, v, code, role_const, role_op, out='#binop'):
        """<v> OP_x  where OP_x pops two and pushes one.  Net stack effect: 0."""
        self.push_const(v, role=role_const)          # +1
        self.op(code, role=role_op)
        self.st.pop(); self.st.pop()                 # -2
        self.st.append(out)                          # +1   => net 0 overall

    def drop(self, k=1):
        for _ in range(k):
            self.st.pop()

    def dup(self, name=None):
        self.st.append(name or self.st[-1]); self._touch()

    def swap(self):
        self.st[-1], self.st[-2] = self.st[-2], self.st[-1]


def rung_ops(k):
    """Opcodes computing RIPEMD160(SHA256^k(w)) -- HASH160 collapses one SHA256 rung for free."""
    if k == 0:
        return [0xa6]                              # OP_RIPEMD160
    if k == 1:
        return [0xa9]                              # OP_HASH160
    return [0xa8] * (k - 1) + [0xa9]               # OP_SHA256 ... OP_HASH160


def rung_apply(w, k):
    for _ in range(k - 1 if k >= 1 else 0):
        w = hashlib.sha256(w).digest()
    return hashlib.new('ripemd160', hashlib.sha256(w).digest()).digest() if k >= 1 \
        else hashlib.new('ripemd160', w).digest()


# ---------------------------------------------------------------- parameters
DEFAULTS = dict(
    R=2,                        # rounds (stages = 1 pinning + R rounds)
    t=8,                        # signed selections per round
    n=180,                      # table entries
    m=6,                        # 6 = all accepted key encodings; 2 = OP_SIZE <33> guard
    predicate=None,             # list of R+1 hash names, [pinning, round0, round1, ...]
    sharing='shared_chained',   # 'disjoint' | 'shared_sig' | 'shared_chained'
    gadget='chain9',            # 'chain9' | 'qsb9' | 'stride3'
    gates=0,                    # HORS-gated menu on the PINNING stage, 0 or 1  (costs 8 ops)
    round_gates=0,              # HORS-gated menus on the first `round_gates` rounds (7 ops each)
    K=16,                       # menu size
    menu_hash='sha1',           # hash binding a menu entry to its commitment
    depth_guard=False,          # OP_DEPTH <W> OP_EQUALVERIFY instead of the per-selection clamps
    wpad=0,                     # extra scriptSig items the depth guard must expect (measurement)
    real_puzzles=False,         # True = emit the real predicate opcodes (needs a solved 2^43 grind)
    # ---- deliberate defects, for the self-audit demonstration -----------------
    bug_unconsumed_cms=False,   # round 0 ends in OP_CHECKMULTISIG, result left on the stack
    bug_pushdata1_table=False,  # table entries pushed with PUSHDATA1
    bug_stale_cap=0,            # add this to every clamp cap in rounds > 0
    bug_no_clamp=False,         # emit a clamp cap of 2^31-1, i.e. no clamp at all
)

LAYOUT = {'qsb9': 'blocks', 'chain9': 'pairs', 'stride3': 'triples'}


def build(**kw):
    p = dict(DEFAULTS); p.update(kw)
    R, t, n, m, K = p['R'], p['t'], p['n'], p['m'], p['K']
    shr, gad = p['sharing'], p['gadget']
    preds = list(p['predicate']) if p['predicate'] else ['ripemd160'] * (R + 1)
    assert len(preds) == R + 1
    assert shr in ('disjoint', 'shared_sig', 'shared_chained')
    assert gad in ('chain9', 'qsb9', 'stride3')
    if shr == 'shared_sig':
        assert gad == 'qsb9', 'a shared signature table needs the two-block (qsb9) layout'
    if shr == 'shared_chained':
        assert gad in ('chain9', 'stride3'), 'a shared chained table must be interleaved'
        assert R <= 3, 'HASH160 = RIPEMD160 . SHA256 offers exactly three rungs'

    # ---------------- HORS material -------------------------------------------
    if shr == 'shared_chained':
        rung = [R - 1 - r for r in range(R)]            # round r applies SHA256^rung[r], then RIPEMD160
        sec = [hashlib.sha256(b'r2g4-hors-%d' % j).digest() for j in range(n)]
        wit = []
        cur = list(sec)
        for r in range(R):
            wit.append(list(cur))
            cur = [hashlib.sha256(x).digest() for x in cur]
        comm = [rung_apply(wit[0][j], rung[0]) for j in range(n)]
        for r in range(R):
            assert all(rung_apply(wit[r][j], rung[r]) == comm[j] for j in range(n))
        comm_tab = [comm] * R
    else:
        rung = [1] * R
        wit = [[hashlib.sha256(b'r2g4-hors-%d-%d' % (r, j)).digest() for j in range(n)]
               for r in range(R)]
        comm_tab = [[hash160(wit[r][j]) for j in range(n)] for r in range(R)]

    if shr == 'disjoint':
        dsig = [[der_sig(a, b) for (a, b) in dummy_pool(n, block=r)] for r in range(R)]
    else:
        one = [der_sig(a, b) for (a, b) in dummy_pool(n, block=0)]
        dsig = [one] * R

    sig_nonce = [big_sig('round%d' % r) for r in range(R)]
    pin_sig = big_sig('pin')

    rg = p['round_gates']
    assert 0 <= rg <= R, 'round_gates must be <= R'
    assert p['gates'] in (0, 1)
    menu = make_menu('pin', K, p['menu_hash']) if p['gates'] else None
    # G2 s2.3: two revealed entries of one arithmetic progression publish the whole menu, so every
    # gated stage gets its OWN (r, s0, delta).  Never share a progression across stages.
    rmenu = [make_menu('round%d' % r, K, p['menu_hash']) if r < rg else None for r in range(R)]
    if menu is not None or any(rmenu):
        allc = [c for mm in ([menu] + rmenu) if mm for c in mm['comm']]
        assert len(set(allc)) == len(allc), 'menu commitments must be globally distinct'

    # ---------------- scriptSig slot order (bottom .. top) --------------------
    slots = []
    for r in range(R):
        slots += ['kn%d' % r, 'X%d' % r] + ['k%d_%d' % (r, a) for a in range(t)]
    for r in reversed(range(R)):
        slots += ['pre%d_%d' % (r, a) for a in reversed(range(t))]
    for r in reversed(range(R)):
        slots += ['i%d_%d' % (r, a) for a in reversed(range(t))]
    for r in range(R):
        if rmenu[r] is not None:
            slots += ['msig%d' % r, 'midx%d' % r]
    if p['gates']:
        slots += ['menu_sig', 'menu_idx']
    slots += ['Xpin', 'knpin']

    e = Emit(slots)
    man = dict(params=dict(p), predicates=preds, slots=list(slots), rounds=[], elided=[],
               caps=[], sentinels=[], rungs=rung, tables={})

    # ---------------- the depth guard (G6) ------------------------------------
    # OP_DEPTH pushes stack.size(); as the FIRST opcode of a bare scriptPubKey that is exactly the
    # number of items the scriptSig left behind.  Pinning it forbids the attacker's one free move
    # -- appending spare items at the BOTTOM of his scriptSig, which costs him nothing because it
    # leaves every existing depth-from-top unchanged -- and a faked selection needs strictly more
    # witness slots than an honest one.  It replaces R*t per-selection OP_MIN clamps with 2
    # opcodes, and it fails LOUDLY (the honest spend stops verifying) where a wrong clamp cap fails
    # silently.
    W = len(slots) + p['wpad']
    if p['depth_guard']:
        e.ctx('depth guard')
        e.op(OP['DEPTH'], role='depth guard: push stack.size()')
        e.st.append('#depth'); e._touch()
        e.push_const(W, role='depth guard: expected scriptSig item count')
        e.op(OP['EQUALVERIFY'], role='depth guard: pin the witness item count'); e.drop(2)
        man['depth_guard'] = dict(W=W)

    # ---------------- stage 0: pinning ----------------------------------------
    e.ctx('pinning')
    if p['gates']:
        e.push('MSENT', b'\x01', role='sentinel: menu commitment table')
        man['sentinels'].append('MSENT')
        for i, c in enumerate(menu['comm']):
            e.push('MC_%d' % i, c, not p['bug_pushdata1_table'], 'menu commitment %d' % i)
        e.roll_slot('menu_idx', role='gate:index')
        # the gate has ONE fetch and no OP_DUP, so OP_ROLL indexes into a stack of length L-1
        # (the selections' caps are measured in a stack of length L because of their OP_DUP)
        L = len(e.st)
        cap = (L - 1) - 1 - (e.pos('MSENT') + 1)
        e.const_binop(cap, OP['MIN'], 'gate:clamp_cap', 'gate:clamp', '#clamped')
        man['caps'].append(dict(ctx='gate', cap=cap, stack_len_at_roll=L,
                                sentinel='MSENT', sentinel_pos=e.pos('MSENT'), offset=1))
        e.op(OP['ROLL'], role='gate:fetch menu commitment')
        e.table_fetch('MSENT', 1, 'MC_sel')
        e.roll_slot('menu_sig', role='gate:fetch menu entry')
        e.op(OP['TUCK'], role='gate:tuck'); e.st.insert(len(e.st) - 2, e.st[-1]); e._touch()
        e.op(menu['hashop'], role='gate:hash entry (%s)' % menu['hashname'])
        e.op(OP['EQUALVERIFY'], role='gate:bind menu index to the HORS commitment'); e.drop(2)
        # The K-1 unspent menu commitments now sit BETWEEN the spender's key_nonce and the top of
        # the stack, so OP_OVER can no longer reach it: the gate costs 8 opcodes, not 7.
        e.roll_slot('knpin', role='pin: bring key_nonce up past the menu table')
        e.op(OP['TUCK'], role='pin: copy key_nonce under the menu entry')
        e.st.insert(len(e.st) - 2, e.st[-1]); e._touch()
    else:
        e.push('pinsig', pin_sig[0], minimal=True, role='hardcoded sig_nonce (pinning)')
        e.op(OP['OVER'], role='pin: copy key_nonce'); e.dup(e.st[-2])
    e.op(OP['CHECKSIGVERIFY'], role='pin: key_nonce := Recover(sig_nonce, z_pin)'); e.drop(2)
    if m == 2:
        e.op(OP['SIZE'], role='m-guard: OP_SIZE'); e.dup('#size')
        e.push_const(33, role='m-guard: 33'); e.st.pop()
        e.op(OP['EQUALVERIFY'], role='m-guard: only the 33-byte encoding'); e.drop(1)
    if PIN_WIRING == 'r2':
        # the shape Rounds 1-2 published: the hash and the SWAP are INSIDE the elided span
        # (rule 4a) and the SWAP assumes Xpin sits directly under the digest, which a GATED
        # pinning stage makes false (R5/M4 s7).  Kept only to reproduce the published hashes.
        if p['real_puzzles']:
            e.op(HASHOP[preds[0]], role='pin puzzle: hash key_nonce')
            e.op(OP['SWAP'], role='pin puzzle: swap'); e.swap()
            e.op(OP['CHECKSIGVERIFY'], role='pin puzzle: the digest must be a DER signature'); e.drop(2)
        else:
            e.op(OP['NOP'], role='ELIDED OP_%s' % preds[0].upper())
            e.op(OP['NOP'], role='ELIDED OP_SWAP')
            e.op(OP['TWODROP'], role='ELIDED OP_CHECKSIGVERIFY (net -2)'); e.drop(2)
            man['elided'].append(dict(stage='pinning', predicate=preds[0],
                                      real='OP_%s OP_SWAP OP_CHECKSIGVERIFY' % preds[0].upper(),
                                      sub='OP_NOP OP_NOP OP_2DROP',
                                      ops_real=3, ops_sub=3, bytes_real=3, bytes_sub=3, net_stack=-2))
    else:
        # R6/N2: the hash and the pubkey fetch are REAL in both modes (rule 4a), and the fetch
        # goes through the live model (rule 4).  +1..2 script bytes, 0 charged opcodes.
        e.op(HASHOP[preds[0]], role='pin puzzle: hash key_nonce')
        d = e.depth('Xpin')
        man.setdefault('pin_wiring', []).append(
            dict(stage='pinning', xpin_depth=d,
                 emitted='OP_SWAP' if d == 1 else '<%d> OP_ROLL' % d))
        if d == 1:
            e.op(OP['SWAP'], role='pin puzzle: swap (Xpin already at depth 1)'); e.swap()
        else:
            e.roll_slot('Xpin', role='pin puzzle: fetch Xpin past the menu (R6/N2 fix)')
        if p['real_puzzles']:
            e.op(OP['CHECKSIGVERIFY'], role='pin puzzle: the digest must be a DER signature'); e.drop(2)
        else:
            e.op(OP['TWODROP'], role='ELIDED OP_CHECKSIGVERIFY (1 op, 1 B, net -2)'); e.drop(2)
            man['elided'].append(dict(stage='pinning', predicate=preds[0],
                                      real='OP_CHECKSIGVERIFY', sub='OP_2DROP',
                                      ops_real=1, ops_sub=1, bytes_real=1, bytes_sub=1,
                                      net_stack=-2))

    # ---------------- tables ---------------------------------------------------
    minimal = not p['bug_pushdata1_table']

    def push_table(tag, r):
        """Push one table block in the layout the gadget wants.  Returns (csent, dsent)."""
        if gad == 'qsb9':
            e.push('CSENT' + tag, b'\x01', role='sentinel: commitments ' + tag)
            man['sentinels'].append('CSENT' + tag)
            for j in range(n):
                e.push('C%s_%d' % (tag, j), comm_tab[r][j], minimal, 'commitment ' + tag)
            e.push('DSENT' + tag, b'\x01', role='sentinel: dummy signatures ' + tag)
            man['sentinels'].append('DSENT' + tag)
            for j in range(n):
                e.push('D%s_%d' % (tag, j), dsig[r][j], minimal, 'dummy signature ' + tag)
            return 'CSENT' + tag, 'DSENT' + tag
        e.push('TSENT' + tag, b'\x01', role='sentinel: interleaved table ' + tag)
        man['sentinels'].append('TSENT' + tag)
        for j in range(n):
            if gad == 'stride3':
                e.push('D%s_%d' % (tag, j), dsig[r][j], minimal, 'dummy signature ' + tag)
                e.push('F%s_%d' % (tag, j), b'\x01', role='stride-3 filler')
                e.push('C%s_%d' % (tag, j), comm_tab[r][j], minimal, 'commitment ' + tag)
            else:
                e.push('C%s_%d' % (tag, j), comm_tab[r][j], minimal, 'commitment ' + tag)
                e.push('D%s_%d' % (tag, j), dsig[r][j], minimal, 'dummy signature ' + tag)
        return 'TSENT' + tag, 'TSENT' + tag

    sentinels = []
    if shr == 'disjoint':
        for r in range(R):
            e.ctx('table r%d' % r)
            sentinels.append(push_table('r%d' % r, r))
    elif shr == 'shared_sig':
        for r in range(R):                                    # per-round commitment blocks
            e.ctx('commitments r%d' % r)
            e.push('CSENTr%d' % r, b'\x01', role='sentinel: commitments r%d' % r)
            man['sentinels'].append('CSENTr%d' % r)
            for j in range(n):
                e.push('Cr%d_%d' % (r, j), comm_tab[r][j], minimal, 'commitment r%d' % r)
        e.ctx('shared dummy-signature table')
        e.push('DSENT', b'\x01', role='sentinel: shared dummy signatures')
        man['sentinels'].append('DSENT')
        for j in range(n):
            e.push('D_%d' % j, dsig[0][j], minimal, 'shared dummy signature')
        sentinels = [('CSENTr%d' % r, 'DSENT') for r in range(R)]
    else:
        e.ctx('shared chained table')
        csent, dsent = push_table('', 0)
        sentinels = [(csent, dsent) for _ in range(R)]

    man['tables'] = dict(n=n, layout=LAYOUT[gad], sharing=shr,
                         bytes_per_entry=(31 if gad != 'stride3' else 32),
                         commitments=[c.hex() for c in comm_tab[0]],
                         dummy_sigs=[d.hex() for d in dsig[0]],
                         sig_nonces=[s[0].hex() for s in sig_nonce], pin_sig=pin_sig[0].hex(),
                         menu_commitments=[c.hex() for c in menu['comm']] if menu else None)

    # ---------------- rounds ----------------------------------------------------
    for r in range(R):
        e.ctx('round %d' % r)
        csent, dsent = sentinels[r]
        rm = dict(r=r, predicate=preds[r + 1], rung=rung[r], selections=[], gated=rmenu[r] is not None)
        if rmenu[r] is not None:
            # G2 s1.3: the menu commitment table goes in BEFORE the NULLDUMMY push and the gate runs
            # LAST in the round, so the opened entry lands as the shallowest signature of the group
            # and no opcode is needed to seat it.  (Gate first and the K-1 unopened commitments end
            # up between the dummy and sig_1, which NULLDUMMY rejects as consensus; repairing that
            # costs back exactly the opcode this ordering saves.)
            e.push('MSENT%d' % r, b'\x01', role='sentinel: menu commitments r%d' % r)
            man['sentinels'].append('MSENT%d' % r)
            for i, c in enumerate(rmenu[r]['comm']):
                e.push('MC%d_%d' % (r, i), c, minimal, 'menu commitment r%d' % r)
        e.push('dummy%d' % r, b'', role='CHECKMULTISIG NULLDUMMY placeholder')
        if rmenu[r] is None:
            e.push('sn%d' % r, sig_nonce[r][0], True, 'hardcoded sig_nonce round %d' % r)

        for a in range(t):
            sel = dict(a=a)
            sel['idx_depth'] = e.roll_slot('i%d_%d' % (r, a), role='sel%d.%d index' % (r, a))
            L = len(e.st)                      # stack the first table OP_ROLL will index into
            if gad == 'chain9':
                off = 2                        # sentinel, C_0, D_0  -> deepest fetchable sig
                base = dsent
            elif gad == 'stride3':
                off = 3                        # sentinel, D_0, F_0, C_0
                base = csent
            else:
                off = 2                        # sentinel, D_0 ; the C fetch is idx+ADD, see below
                base = dsent
            cap = L - 1 - (e.pos(base) + off)
            if r > 0:
                cap += p['bug_stale_cap']
            if p['bug_no_clamp']:
                cap = 2 ** 31 - 1
            if p['depth_guard']:
                sel['cap'] = None            # the depth guard does this job for the whole script
            else:
                e.const_binop(cap, OP['MIN'], 'sel%d.%d clamp cap' % (r, a),
                              'sel%d.%d clamp' % (r, a), '#clamped')
                sel['cap'] = cap
                man['caps'].append(dict(round=r, sel=a, cap=cap, stack_len_at_roll=L,
                                        sentinel=base, sentinel_pos=e.pos(base), offset=off))

            if gad == 'chain9':
                e.op(OP['DUP'], role='sel%d.%d dup index' % (r, a)); e.dup()
                e.op(OP['ROLL'], role='sel%d.%d fetch dummy signature' % (r, a))
                e.table_fetch(dsent, 2, 'SIG%d_%d' % (r, a))
                e.op(OP['SWAP'], role='sel%d.%d swap' % (r, a)); e.swap()
                e.op(OP['ROLL'], role='sel%d.%d fetch commitment' % (r, a))
                e.table_fetch(dsent, 1, 'CSEL%d_%d' % (r, a))
                sel['pre_depth'] = e.roll_slot('pre%d_%d' % (r, a),
                                               role='sel%d.%d preimage' % (r, a))
                for oc in rung_ops(rung[r]):
                    e.op(oc, role='sel%d.%d rung(%d)' % (r, a, rung[r]))
                e.op(OP['EQUALVERIFY'], role='sel%d.%d bind commitment' % (r, a)); e.drop(2)
            elif gad == 'stride3':
                e.op(OP['DUP'], role='sel%d.%d dup index' % (r, a)); e.dup()
                e.op(OP['ROLL'], role='sel%d.%d fetch commitment' % (r, a))
                e.table_fetch(csent, 3, 'CSEL%d_%d' % (r, a))
                sel['pre_depth'] = e.roll_slot('pre%d_%d' % (r, a),
                                               role='sel%d.%d preimage' % (r, a))
                for oc in rung_ops(rung[r]):
                    e.op(oc, role='sel%d.%d rung(%d)' % (r, a, rung[r]))
                e.op(OP['EQUALVERIFY'], role='sel%d.%d bind commitment' % (r, a)); e.drop(2)
                e.op(OP['ROLL'], role='sel%d.%d fetch dummy signature' % (r, a))
                e.table_fetch(csent, 1, 'SIG%d_%d' % (r, a))
            else:   # qsb9 -- two blocks, commitment fetched at index + off
                e.op(OP['DUP'], role='sel%d.%d dup index' % (r, a)); e.dup()
                tbl_off = e.pos(dsent) - e.pos(csent) + 1
                e.const_binop(tbl_off, OP['ADD'], 'sel%d.%d table offset' % (r, a),
                              'sel%d.%d index + offset' % (r, a), '#shifted')
                e.op(OP['ROLL'], role='sel%d.%d fetch commitment' % (r, a))
                e.table_fetch(csent, 1, 'CSEL%d_%d' % (r, a))
                sel['pre_depth'] = e.roll_slot('pre%d_%d' % (r, a),
                                               role='sel%d.%d preimage' % (r, a))
                for oc in rung_ops(rung[r]):
                    e.op(oc, role='sel%d.%d rung(%d)' % (r, a, rung[r]))
                e.op(OP['EQUALVERIFY'], role='sel%d.%d bind commitment' % (r, a)); e.drop(2)
                e.op(OP['ROLL'], role='sel%d.%d fetch dummy signature' % (r, a))
                e.table_fetch(dsent, 1, 'SIG%d_%d' % (r, a))
                sel['table_offset'] = tbl_off
            rm['selections'].append(sel)

        if rmenu[r] is not None:
            # ---- the 7-opcode self-committing gate (G2 s1.1), run last -------------------
            e.roll_slot('midx%d' % r, role='r%d gate: index' % r)
            L = len(e.st)
            cap = (L - 1) - 1 - (e.pos('MSENT%d' % r) + 1)
            e.const_binop(cap, OP['MIN'], 'r%d gate: clamp cap' % r, 'r%d gate: clamp' % r,
                          '#clamped')
            man['caps'].append(dict(ctx='gate r%d' % r, cap=cap, stack_len_at_roll=L,
                                    sentinel='MSENT%d' % r, sentinel_pos=e.pos('MSENT%d' % r),
                                    offset=1))
            e.op(OP['ROLL'], role='r%d gate: fetch menu commitment' % r)
            e.table_fetch('MSENT%d' % r, 1, 'MC_sel%d' % r)
            e.roll_slot('msig%d' % r, role='r%d gate: fetch menu entry' % r)
            e.op(OP['TUCK'], role='r%d gate: tuck' % r)
            e.st.insert(len(e.st) - 2, e.st[-1]); e._touch()
            e.op(rmenu[r]['hashop'], role='r%d gate: hash entry (%s)'
                 % (r, rmenu[r]['hashname']))
            e.op(OP['EQUALVERIFY'], role='r%d gate: bind the menu index' % r); e.drop(2)
            rm['gate_cap'] = cap

        M = t + 1
        e.push_const(M, role='r%d nSigsCount' % r)
        # OP_CHECKMULTISIG matches the LAST-pushed signature against the LAST-pushed key and walks
        # both groups down together (interpreter.cpp ikey=2, isig=nKeysCount+3), so the key push
        # order must mirror the signature push order.  Ungated, sig_nonce is pushed first among the
        # signatures, so key_nonce is rolled first among the keys; gated, the menu entry is pushed
        # LAST, so key_nonce is rolled last.
        if rmenu[r] is None:
            rm['kn_depth'] = e.roll_slot('kn%d' % r, role='r%d key_nonce' % r)
        else:
            for a in range(t):
                e.roll_slot('k%d_%d' % (r, a), role='r%d pubkey %d' % (r, a))
            rm['kn_depth'] = e.roll_slot('kn%d' % r, role='r%d key_nonce (last)' % r)
        if m == 2:
            e.op(OP['SIZE'], role='m-guard r%d: OP_SIZE' % r); e.dup('#size')
            e.push_const(33, role='m-guard r%d: 33' % r); e.st.pop()
            e.op(OP['EQUALVERIFY'], role='m-guard r%d' % r); e.drop(1)
        if PIN_WIRING == 'r2':
            if p['real_puzzles']:
                e.op(OP['DUP'], role='r%d puzzle: copy key_nonce' % r); e.dup()
                e.op(HASHOP[preds[r + 1]], role='r%d puzzle: hash' % r)
                e.roll_slot('X%d' % r, role='r%d puzzle key' % r)
                e.op(OP['CHECKSIGVERIFY'], role='r%d puzzle: digest must be a DER signature' % r)
                e.drop(2)
            else:
                # rule 4a violation: OP_DUP is inside the span, so the <d> this branch emits is
                # ONE LESS than the <d> the real branch emits.  Measured: exp/r6n2/e6_pqgen.py.
                e.op(OP['NOP'], role='ELIDED OP_DUP')
                e.op(OP['NOP'], role='ELIDED OP_%s' % preds[r + 1].upper())
                e.roll_slot('X%d' % r, role='r%d puzzle key (REAL roll)' % r)
                e.op(OP['DROP'], role='ELIDED OP_CHECKSIGVERIFY (net -1)'); e.drop(1)
                man['elided'].append(dict(stage='round %d' % r, predicate=preds[r + 1],
                                          real='OP_DUP OP_%s <d> OP_ROLL OP_CHECKSIGVERIFY'
                                               % preds[r + 1].upper(),
                                          sub='OP_NOP OP_NOP <d> OP_ROLL OP_DROP',
                                          ops_real=4, ops_sub=4, bytes_real='same',
                                          bytes_sub='same', net_stack=-1))
        else:
            # R6/N2: only the terminal signature opcode is elided, so both builds emit the same
            # <d>.  0 charged opcodes, 0 script bytes against the 'r2' shape.
            e.op(OP['DUP'], role='r%d puzzle: copy key_nonce' % r); e.dup()
            e.op(HASHOP[preds[r + 1]], role='r%d puzzle: hash' % r)
            e.roll_slot('X%d' % r, role='r%d puzzle key' % r)
            if p['real_puzzles']:
                e.op(OP['CHECKSIGVERIFY'], role='r%d puzzle: digest must be a DER signature' % r)
                e.drop(2)
            else:
                e.op(OP['TWODROP'], role='ELIDED OP_CHECKSIGVERIFY (1 op, 1 B, net -2)'); e.drop(2)
                man['elided'].append(dict(stage='round %d' % r, predicate=preds[r + 1],
                                          real='OP_CHECKSIGVERIFY', sub='OP_2DROP',
                                          ops_real=1, ops_sub=1, bytes_real=1, bytes_sub=1,
                                          net_stack=-2))
        if rmenu[r] is None:
            for a in range(t):
                e.roll_slot('k%d_%d' % (r, a), role='r%d pubkey %d' % (r, a))
        e.push_const(M, role='r%d nKeysCount' % r)
        if p['bug_unconsumed_cms'] and r == 0:
            e.op(OP['CHECKMULTISIG'], extra=M, role='r%d DEFECT: non-VERIFY form' % r)
            del e.st[-(2 * M + 3):]
            e.st.append('CMS_RESULT_r%d' % r); e._touch()
        else:
            e.op(OP['CHECKMULTISIGVERIFY'], extra=M, role='r%d CHECKMULTISIGVERIFY' % r)
            del e.st[-(2 * M + 3):]
        rm['M'] = M
        man['rounds'].append(rm)

    e.ctx('tail')
    # OP_TRUE is OP_1 -- a PUSH, so Core's nOpCount does not charge for it (interpreter.cpp:462)
    e.rec.append(dict(off=len(e.buf), kind='push', role='explicit TRUE: no leftover stack item is '
                      'load-bearing', ctx='tail', slot='TRUE', data='01', minimal=True, enc='51'))
    e.buf.append(OP['TRUE'])
    e.st.append('TRUE'); e._touch()

    man['script_hex'] = bytes(e.buf).hex()
    man['script_bytes'] = len(e.buf)
    man['model_ops'] = e.nops
    man['model_peak_stack'] = e.peak
    man['final_stack_model'] = list(e.st)
    man['emissions'] = e.rec
    return dict(script=bytes(e.buf), slots=slots, manifest=man, sim=e, params=p,
                comm=comm_tab, wit=wit, dsig=dsig, sig_nonce=sig_nonce, pin_sig=pin_sig,
                menu=menu, rmenu=rmenu, rung=rung, sentinels=sentinels, preds=preds,
                W=W)


# ---------------------------------------------------------------- accounting
def security(p, preds=None):
    """SEC = sum over stages of (log2(1/p_stage) - log2 m_stage)."""
    p = dict(DEFAULTS, **p)
    preds = preds or (p['predicate'] or ['ripemd160'] * (p['R'] + 1))
    import math
    per = [PRED_BITS[x] - math.log2(p['m']) for x in preds]
    sec = sum(per)
    ent = math.log2(math.comb(p['n'], p['t'])) if p['t'] else 0.0
    need = max(per[1:]) if p['R'] else 0.0
    return dict(per_stage=per, sec=sec, grover=sec / 2, subset_entropy=ent, need_per_round=need,
                short_bits=max(0.0, need - ent))


def grind_cost(p, preds=None, cand_per_s=4.58e7, usd_per_gpu_h=0.30):
    """Honest offline work: a SUM over stages, with a re-pinning penalty when C(n,t) < 2^E."""
    import math
    p = dict(DEFAULTS, **p)
    s = security(p, preds)
    # r1-h6 s4a: when a round's choice space C(n,t) is not comfortably above 2^E the owner must
    # re-pin the transaction whenever a round has no solution.  Expected work over
    # (pinning + R rounds) is 2^E (1 + q + ... ) / q^R with q = 1 - exp(-C / 2^E); at q -> 1 this
    # is the plain sum R+1.
    q = 1 - math.exp(-(2 ** s['subset_entropy']) / (2 ** max(s['per_stage'][1:], default=0)))
    q = max(q, 1e-12)
    R = p['R']
    tot = sum(2 ** b for b in s['per_stage']) / (q ** R) if R else 2 ** s['per_stage'][0]
    if R:
        tot = (2 ** s['per_stage'][0] + sum(2 ** b * (q ** (R - 1 - k))
                                            for k, b in enumerate(s['per_stage'][1:]))) / (q ** R)
    gpu_h = tot / cand_per_s / 3600.0
    return dict(candidates=tot, gpu_hours=gpu_h, usd=gpu_h * usd_per_gpu_h, q=q,
                margin=s['subset_entropy'] - s['need_per_round'])


# ---------------------------------------------------------------- R6/N2: elision wiring check
# RULE 4 (elision discipline).  An elision is admissible only if, in the emitter's live stack model
# at the point of substitution, the cells the REAL gadget would consume are the cells its operand
# contract names.  Equal charged opcodes, equal script bytes and equal NET stack effect are
# necessary and NOT sufficient -- OP_2DROP drops two items whatever they are, which is how R5/M4 s7
# (the gated pinning stage handing a 20-byte menu commitment to CHECKSIGVERIFY) survived three
# rounds, six published rows and four attack tracks.
# RULE 4a.  A stack-PERMUTING opcode (SWAP/ROLL/OVER/DUP/TUCK/ROT) may never sit inside the elided
# span: the substitute then sees a different stack from the real gadget and no counter tells them
# apart.  (r2f/pqgen violates this; every generator from k6gen on does not.)
#
# Verified silent on 306 randomised full-scale configurations and on all 35 published rows
# (exp/r6n2/e7_sweep.py, e5_guard.py); it fires on exactly the 18 rows that carry R5/M4 s7 when the
# defect is re-injected.
_N2_WANT = {'OP_CHECKSIGVERIFY': ('witness', 'X'),      # pubkey := the SPENDER's puzzle key
            'OP_CHECKSIG':       ('script_const', ''),  # pubkey := the constant pushed just above
            'OP_EQUALVERIFY':    ('table_entry', '')}   # merged bind := the fetched entry


class ElisionWiringError(AssertionError):
    pass


def _n2_class(nm):
    if nm.startswith('X'):
        return 'witness'
    if nm.startswith('SIG'):
        return 'table_entry'
    if nm.startswith(('#', 'MC_', 'MSENT', 'CSENT', 'DSENT', 'TSENT')) or \
            (len(nm) > 1 and nm[0] in 'CDFT' and nm[1:2].isupper() is False and '_' in nm):
        return 'script_const'
    return 'live'


_n2_orig_op = Emit.op


def _n2_op(self, code, extra=0, role=''):
    if 'ELIDED' in role:
        real = 'OP_CHECKSIGVERIFY' if 'OP_CHECKSIGVERIFY' in role else (
               'OP_CHECKSIG' if 'OP_CHECKSIG' in role else (
               'OP_EQUALVERIFY' if 'OP_EQUALVERIFY' in role else None))
        if real is not None:
            want, pfx = _N2_WANT[real]
            if len(self.st) < 2:
                raise ElisionWiringError('%s: stack too shallow for %s' % (role, real))
            top, sec = self.st[-1], self.st[-2]
            got = _n2_class(top)
            if got != want or (pfx and not top.startswith(pfx)):
                raise ElisionWiringError(
                    'ELISION WIRING VIOLATION at byte %d: %s stands in for %s, whose pubkey/entry '
                    'operand must be %s%s -- the emitter has %r (%s) there.  See notes/'
                    'r6-n2-elision.md rule 4.'
                    % (len(self.buf), role.split('(')[0].strip(), real, want,
                       (' named %s*' % pfx) if pfx else '', top, got))
            if _n2_class(sec) == 'script_const':
                raise ElisionWiringError(
                    'ELISION WIRING VIOLATION at byte %d: %s stands in for %s, whose signature/'
                    'digest operand must be a live computed value -- the emitter has the script '
                    'constant %r there.' % (len(self.buf), role.split('(')[0].strip(), real, sec))
    return _n2_orig_op(self, code, extra=extra, role=role)


Emit.op = _n2_op
