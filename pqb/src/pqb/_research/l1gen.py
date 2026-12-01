"""r3k6 / k6gen -- r2f/pqgen extended for the K6 joint optimisation.

Added, all Core-checked: a per-stage HORS-gated PUZZLE-HASH SELECTOR (the ladder of exp/r3k6/
ladder.py), per-stage m, per-stage menu width K, per-round t.  The ladder is emitted for REAL --
only the final OP_CHECKSIGVERIFY of each stage is stubbed, by OP_2DROP, which is 1 opcode, 1 byte
and the same net stack effect.

ORIGINAL HEADER
r2g4 / pqgen -- a PRODUCTION-SCALE generator for the QSB-family no-fork PQ spending script.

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
    DEPTH=0x74, NOP=0x61, VERIFY=0x69, DROP=0x75, TWODROP=0x6d, TWODUP=0x6e, DUP=0x76, NIP=0x77, OVER=0x78,
    PICK=0x79, ROLL=0x7a, ROT=0x7b, SWAP=0x7c, TUCK=0x7d,
    SIZE=0x82, EQUAL=0x87, EQUALVERIFY=0x88, ADD=0x93, MIN=0xa3, MAX=0xa4,
    RIPEMD160=0xa6, SHA1=0xa7, SHA256=0xa8, HASH160=0xa9, HASH256=0xaa,
    CHECKSIG=0xac, CHECKSIGVERIFY=0xad, CHECKMULTISIG=0xae, CHECKMULTISIGVERIFY=0xaf,
)
OPNAME = {0x00: 'ZERO', 0x4f: '1NEGATE', 0x51: 'TRUE/ONE', 0x61: 'NOP', 0x69: 'VERIFY',
          0x74: 'DEPTH',
          0x6d: '2DROP', 0x6e: '2DUP', 0x75: 'DROP', 0x76: 'DUP', 0x77: 'NIP', 0x78: 'OVER', 0x79: 'PICK',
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


def is_strict_der(sig):
    """Bitcoin Core's IsValidSignatureEncoding (interpreter.cpp), on a signature WITH its
    hashtype byte -- the check DERSIG applies to every non-empty signature at consensus."""
    sig = bytes(sig)
    if len(sig) < 9 or len(sig) > 73 or sig[0] != 0x30 or sig[1] != len(sig) - 3:
        return False
    lr = sig[3]
    if 5 + lr >= len(sig):
        return False
    ls = sig[5 + lr]
    if lr + ls + 7 != len(sig) or sig[2] != 0x02 or lr == 0 or sig[4] & 0x80:
        return False
    if lr > 1 and sig[4] == 0 and not sig[5] & 0x80:
        return False
    if sig[lr + 4] != 0x02 or ls == 0 or sig[lr + 6] & 0x80:
        return False
    if ls > 1 and sig[lr + 6] == 0 and not sig[lr + 7] & 0x80:
        return False
    return True


class DERCollisionError(AssertionError):
    """A script constant the pick2 gadget may hand to OP_CHECKMULTISIG as a signature parses as
    strict DER.  ~2^-40 per 20-byte push: re-derive the key material (another seed or index)."""


def der_screen(script, under_table=None):
    """The pick2 soundness condition, on the script bytes.  Returns [(offset, data hex, why)]
    for every 20-byte push and for the item directly under the table (`under_table`: its bytes,
    or None when it is not a script constant) that parses as strict DER.  Empty = sound.

    Why: OP_PICK leaves C_j in place, so after D_j is consumed C_{j-1} and C_j are adjacent and
    a forger can re-select C_j: the ROLL then hands C_{j-1} (a 20-byte push) to CHECKMULTISIG as
    a signature -- or, at the bottom, the item under the table.  DERSIG fails the spend unless
    that item parses as strict DER, which is what keeps nFound == t meaning t DISTINCT openings."""
    hits = []
    for off, op, data, _ln in parse_script(script):
        if data is not None and len(data) == 20 and is_strict_der(data):
            hits.append((off, data.hex(), '20-byte push'))
    if under_table is not None and is_strict_der(under_table):
        hits.append((None, bytes(under_table).hex(), 'item directly under the table'))
    return hits


_XOK = [r for r in range(1, 128) if lift_x(r, False) is not None]


# --- pqb declared patch: caller-supplied key material -----------------------------------------
def _secret(seed, label):
    """One 32-byte secret.

    `seed=None` returns the frozen research constant, so every published row keeps its sha256 and
    the regression golden still holds.  `seed=<>= 32 random bytes>` returns a secret only the
    holder of that seed can compute, which is what a script anybody funds requires: the HORS
    preimages, the ladder preimages and the menu scalars are the ENTIRE spending authority.
    """
    if seed is None:
        return hashlib.sha256(label).digest()
    if not isinstance(seed, (bytes, bytearray)) or len(seed) < 32:
        raise ValueError('seed must be None or at least 32 bytes of entropy')
    return hashlib.sha256(b'pqb/v1|' + bytes(seed) + b'|' + label).digest()
# ----------------------------------------------------------------------------------------------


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
def make_menu(tag, K, hashname='sha1', small_r=False, master_seed=None):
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
    seed = _secret(master_seed, b'r2f-menu-' + tag.encode())
    delta = (int.from_bytes(hashlib.sha256(b'delta-' + seed).digest(), 'big') >> 8) | (1 << 247)
    s0 = (int.from_bytes(hashlib.sha256(b's0-' + seed).digest(), 'big') >> 6) | (1 << 250)
    if small_r == 'r1':
        # R14 (Robin Linus, 2026-11-13): r = 1 for a 2-recovery-point stage.  x = 1 is on the
        # curve and 1 + n is not, so r = 1 has exactly the two points (m = 6 with three
        # encodings) a large r has, and its DER integer is 1 byte instead of 32: -31 B per
        # revealed entry.  Nobody knows the discrete log of the point at x = 1 any more than of a
        # random R; the menu's unforgeability lives in the secret s_j.  r = 1 is also the r of
        # dummy-pool block 0, which G2 audit rule 6 forbids for a SCRIPT-resident menu.  Here the
        # menu is gated: its entries live in the scriptSig, never in scriptCode, and a menu entry
        # (32-byte secret s) can never be byte-identical to a 9-byte dummy, so FindAndDelete
        # cannot confuse the two in either direction.
        r = 1
        assert lift_x(1, False) is not None and lift_x(1 + N_ORD, False) is None
    elif small_r:
        # K6: m = 12 needs FOUR recovery points, i.e. an r for which BOTH x = r and x = r + n are
        # on the curve (00-FINDINGS s4a measured r = 2 -> 12 accepted keys, r = 1 -> 6).  The
        # menu's unforgeability lives entirely in the SECRET s0 and delta, not in r, so a 1-byte r
        # costs nothing -- it only has to differ from every dummy-signature r (G2 audit rule 6).
        r = None
        for cand in range(2, 200):
            if lift_x(cand, False) is None or lift_x(cand, True) is None:
                continue
            if cand + N_ORD >= P_F or lift_x(cand + N_ORD, False) is None:
                continue
            if cand in _XOK:
                continue                       # would collide with a dummy signature and be deleted
            r = cand
            break
        assert r is not None, 'no small r with four recovery points outside the dummy pool'
    else:
        base = int.from_bytes(hashlib.sha256(b'r-' + seed).digest(), 'big') & ((1 << 255) - 1)
        r = None
        for d in range(1 << 18):
            cand = (base + d) % (1 << 255)
            if cand and lift_x(cand, False) is not None and cand < N_ORD:
                r = cand
                break
        assert r is not None
    sigs, svals = [], []
    if MENU_SCALARS == 'independent':
        # R6/N1: INDEP.  K independent secrets drawn uniformly from [2^250, 2^251) -- the DER
        # integer is then exactly 32 bytes with no pad, so every entry is byte-length-IDENTICAL
        # to every other and to the progression's, and the length closure the whole design rests
        # on is untouched (R5 audit rule 4).  The seed string is kept byte-for-byte from
        # exp/r5close/rz_fixes.py so the published Round-5 rows keep their sha256.
        iseed = _secret(master_seed, b'r5close-indep-menu-' + tag.encode())
        for j in range(K):
            x = int.from_bytes(hashlib.sha256(iseed + b'|%d' % j).digest(), 'big')
            sj = (x >> 6) | (1 << 250)
            assert 0 < sj < N_ORD
            g = der_sig(r, sj)
            assert 9 <= len(g) <= 73, len(g)
            sigs.append(g); svals.append(sj)
        assert len({len(g) for g in sigs}) == 1, 'menu entries must be byte-length-identical'
        s0 = delta = None
    elif MENU_SCALARS == 'ap':
        for j in range(K):
            sj = s0 + j * delta
            assert 0 < sj < N_ORD, 'menu scalar must stay a valid DER integer below the group order'
            g = der_sig(r, sj)
            assert 9 <= len(g) <= 73, len(g)
            sigs.append(g); svals.append(sj)
    else:
        raise ValueError('MENU_SCALARS must be "independent" or "ap"')
    assert len({x for x in sigs}) == K
    comm = [hf(g) for g in sigs]
    assert len(set(comm)) == K
    return dict(sigs=sigs, comm=comm, r=r, s0=s0, delta=delta, s=svals,
                hashname=hashname, hashop=HASHOP.get(hashname, OP_SHA1_CODE))


OP_SHA1_CODE = 0xa7

# ---------------------------------------------------------------- R6/N1 landed fixes
# Round 5 found three defects and fixed all three OUTSIDE the generators, in
# exp/r5close/rz_fixes.py and exp/r5m2/p2_menu.py.  R6/N1 lands them here, so the script this
# file emits is the script SCOREBOARD.md prices and the one somebody would actually fund.
#
#   PIN   (R5/M4 s7)  the pinning puzzle's OP_CHECKSIGVERIFY must take the SPENDER's puzzle key
#         Xpin as its pubkey.  A GATED pinning stage leaves the K-1 unopened menu commitments and
#         the gate sentinel between the digest and Xpin, so the bare OP_SWAP emitted through
#         Rounds 2-4 handed a 20-byte COMMITMENT to CHECKSIGVERIFY: the stage is unsatisfiable and
#         the six rows built on it could not be spent by any solved 2^46 grind.  Fixed
#         unconditionally at the emission site below: fetch Xpin by its live model depth.
#         0 charged opcodes, +1..2 script bytes (0 when the depth really is 1, i.e. un-gated).
#         The emitted depth is recorded in manifest['pin_wiring'] so the wiring is auditable
#         without de-eliding (SCOREBOARD Round-5 audit rule 9).
#
#   PK33  (R5/M2 s3.5)  the DER-only puzzle tail's 1-byte OP_0 pubkey fails STRICTENC with
#         SCRIPT_ERR_PUBKEYTYPE, and STRICTENC fires BEFORE NULLFAIL -- so an OP_0 build stands
#         behind THREE separable policy rules, not two.  A hardcoded 33-byte pubkey removes the
#         STRICTENC dependence for 0 charged opcodes and +33 script bytes per DER-only stage.
#         Build parameter `der_pk33`, DEFAULT True.  Pass der_pk33=False to reproduce the
#         Round-4 hashes.
#         CORRECTION (R14, Robin Linus, 2026-11-13): this never removed the STRICTENC
#         dependence.  Core runs CheckSignatureEncoding -- whose STRICTENC branch rejects an
#         undefined hashtype byte -- BEFORE CheckPubKeyEncoding (interpreter.cpp, EvalChecksig
#         PreTapscript), and a ground digest's last byte is a uniformly random hashtype (only
#         the SINGLE class is filtered), so ~250/256 per stage fail SIG_HASHTYPE first.  The
#         mined mainnet spend d85acaef fails STRICTENC on exactly that byte.  DERSIG (consensus)
#         is still enforced on the digest either way, and the result is dropped.  The default
#         stays True only so the frozen research rows keep their sha256; PQB ships
#         der_pk33=False (OP_0, -33 B per DER-only stage).
#
#   INDEP (R5/M2 s2.2, measured R5/M5 s4)  a self-committing menu's entries must be K INDEPENDENT
#         secret scalars.  s_j = s0 + j*delta lets two revealed entries reconstruct all K:
#         Core-measured 32,768/32,768 forgeries accepted (15.00 SEC bits) against 8/32,768 (3.00).
#         Module switch MENU_SCALARS, DEFAULT 'independent'.  0 charged opcodes, 0 script bytes,
#         0 witness bytes -- the script's sha256 moves because the commitments do, its LENGTH does
#         not.  Set MENU_SCALARS = 'ap' to reproduce the Round-4 hashes.
MENU_SCALARS = 'independent'          # 'independent' | 'ap'
DER_PUBKEY33 = bytes.fromhex('0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798')


def push_der_pubkey(e, p, stage):
    """The pubkey operand of the DER-only puzzle tail (PK33 above)."""
    if p.get('der_pk33', True):
        e.push('#pk33', DER_PUBKEY33, minimal=True,
               role='%s: hardcoded 33-byte pubkey (R5/M2 s3.5 fix)' % stage)
    else:
        e.push_const(0, role='%s: empty pubkey (OP_0)' % stage)


def emit_pin_pubkey(e, man):
    """Bring the spender's pinning puzzle key Xpin to the top of the stack (PIN above).

    Returns the model depth Xpin was found at.  Emits OP_SWAP when that depth is 1 -- which is
    exactly what the pre-R6 generators emitted, and is correct there -- and `<d> OP_ROLL`
    otherwise, which is the case the gate creates and the case that was broken."""
    d = e.depth('Xpin')
    man.setdefault('pin_wiring', []).append(
        dict(stage='pinning', xpin_depth=d,
             emitted='OP_SWAP' if d == 1 else '<%d> OP_ROLL' % d,
             note='R5/M4 s7: a gated pinning stage puts the unopened menu commitments in between'))
    if d == 1:
        e.op(OP['SWAP'], role='pin puzzle: swap (Xpin already at depth 1)'); e.swap()
    else:
        e.roll_slot('Xpin', role='pin puzzle: fetch Xpin past the menu (R5/M4 s7 fix)')
    return d


def cosig_key(secret):
    """The co-signature key pair from 32 bytes: d = int(secret) mod (n-1) + 1, so d is in
    [1, n-1] and never zero.  Returns (d, 33-byte compressed public key)."""
    d = int.from_bytes(secret, 'big') % (N_ORD - 1) + 1
    return d, coincurve.PublicKey.from_secret(d.to_bytes(32, 'big')).format(True)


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

    # ---- the puzzle-hash selector ladder (K6).  Contract: the value to hash is on TOP on entry,
    # the stage digest is on top on exit; every ROLL depth comes from this live model.
    def ladder(self, variant, L, pred, CU, stage, man, sha1_chain=False):
        HOP = dict(SHA1=0xa7, DUP=0x76, EQUAL=0x87, EQUALVERIFY=0x88, IF=0x63, ELSE=0x67,
                   ENDIF=0x68, SHA256=0xa8, HASH256=0xaa, RIPEMD160=0xa6)
        n32 = pred in ('sha256', 'hash256')
        s1 = sha1_chain and not n32
        if variant == 'none' or L == 0:
            self.op(HASHOP[pred], role='%s puzzle: hash (no selector)' % stage)
            return
        if n32:
            self.op(HOP['SHA256'], role='%s ladder: base SHA256' % stage)
        elif s1:
            # R4/L1: the 20-byte predicate on OP_SHA1.  One compression per option, 20-byte output
            # at every tap, no RIPEMD160 anywhere.  There is no SHA-1 doubling opcode, so level i
            # costs 2^i charged opcodes instead of the SHA-256 ladder's 2^(i-1) OP_HASH256.
            self.op(HOP['SHA1'], role='%s ladder: base SHA1' % stage)
        for i in range(L):
            if s1:
                hs = [HOP['SHA1']] * (2 ** i)
            else:
                hs = [HOP['SHA256']] if i == 0 else [HOP['HASH256']] * (2 ** (i - 1))
            if variant == 'ungated':
                self.roll_slot('%s_b%d' % (stage, i), role='%s ladder L%d: bit' % (stage, i))
                self.op(HOP['IF'], role='%s ladder L%d: IF' % (stage, i)); self.drop(1)
                for c in hs:
                    self.op(c, role='%s ladder L%d: hash' % (stage, i))
                self.op(HOP['ENDIF'], role='%s ladder L%d: ENDIF' % (stage, i))
                continue
            self.roll_slot('%s_u%d' % (stage, i), role='%s ladder L%d: preimage' % (stage, i))
            self.op(HOP['SHA1'], role='%s ladder L%d: SHA1' % (stage, i))
            if variant == 'sound10':
                self.op(HOP['DUP'], role='%s ladder L%d: dup digest' % (stage, i)); self.dup()
                self.push('#CU', CU[i][1], True, '%s ladder L%d: CU^1 (bit probe)' % (stage, i))
                self.op(HOP['EQUAL'], role='%s ladder L%d: bit := (u opens CU^1)' % (stage, i))
                self.drop(1)
            else:
                self.roll_slot('%s_b%d' % (stage, i), role='%s ladder L%d: bit' % (stage, i))
            self.op(HOP['IF'], role='%s ladder L%d: IF' % (stage, i)); self.drop(1)
            self.push('#CU', CU[i][1], True, '%s ladder L%d: CU^1' % (stage, i))
            self.op(HOP['EQUALVERIFY'], role='%s ladder L%d: open CU^1' % (stage, i)); self.drop(2)
            for c in hs:
                self.op(c, role='%s ladder L%d: hash' % (stage, i))
            self.op(HOP['ELSE'], role='%s ladder L%d: ELSE' % (stage, i))
            self.push('#CU', CU[i][0], True, '%s ladder L%d: CU^0' % (stage, i)); self.drop(1)
            self.op(HOP['EQUALVERIFY'], role='%s ladder L%d: open CU^0' % (stage, i))
            self.op(HOP['ENDIF'], role='%s ladder L%d: ENDIF' % (stage, i))
        if not n32 and not s1:
            self.op(HOP['RIPEMD160'], role='%s ladder: final RIPEMD160' % stage)
        man.setdefault('ladders', []).append(dict(stage=stage, variant=variant, L=L,
                                                  H=2 ** L, predicate=pred))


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
    seed=None,                  # pqb: 32+ bytes of entropy for ALL secret key material.
                                #   None reproduces the frozen research constants, whose
                                #   preimages are public -- reproduction only, never funding.
    R=2,                        # rounds (stages = 1 pinning + R rounds)
    t=8,                        # signed selections per round
    n=180,                      # table entries
    m=6,                        # 6 = all accepted key encodings; 2 = OP_SIZE <33> guard
    predicate=None,             # list of R+1 hash names, [pinning, round0, round1, ...]
    sharing='shared_chained',   # 'disjoint' | 'shared_sig' | 'shared_chained'
    gadget='chain9',            # 'chain9' | 'qsb9' | 'stride3' | 'pick2'
                                #   pick2 (PQB v1): table D_0 C_0 D_1 C_1 ... with no filler, and
                                #   the selection  <i> ROLL DUP PICK <pre> ROLL <rung> EQUALVERIFY
                                #   ROLL : PICK copies C_j, which EQUALVERIFY binds at once, and the
                                #   ROLL at the same index then consumes the D_j directly under it.
                                #   Sound only while no 20-byte push and no item directly under the
                                #   table parses as strict DER (see der_screen): build() asserts it.
    gates=0,                    # HORS-gated menu on the PINNING stage, 0 or 1  (costs 8 ops)
    round_gates=0,              # HORS-gated menus on the first `round_gates` rounds (7 ops each)
    K=16,                       # menu size (int, or a list of R+1 per-stage widths)
    hsel=None,                  # per-stage puzzle-hash selector: list of R+1 (variant, L) pairs
                                #   variant in {'none','ungated','sound9','sound10'}
    t_list=None,                # per-round t; overrides t
    m_list=None,                # per-stage m in {2,4,6,12}; overrides m
    menu_hash='sha1',           # hash binding a menu entry to its commitment
    depth_guard=False,          # OP_DEPTH <W> OP_EQUALVERIFY instead of the per-selection clamps
    wpad=0,                     # extra scriptSig items the depth guard must expect (measurement)
    real_puzzles=False,         # True = emit the real predicate opcodes (needs a solved 2^43 grind)
    der_pk33=True,              # R6/N1 (R5/M2 s3.5): hardcode a 33-byte pubkey in the
                                #   DER-only puzzle tail instead of OP_0, removing the STRICTENC
                                #   dependence.  0 charged opcodes, +33 script bytes per DER-only
                                #   stage.  False reproduces the Round-4 emission.
    der_only=False,             # R4/L1: per-stage bool (or one bool) -- drop 'a key is recoverable'
                                #   from the stage predicate by using OP_CHECKSIG+OP_DROP instead
                                #   of OP_CHECKSIGVERIFY.  p rises from 2^-46.011 to 2^-45.426
                                #   (32 B) / 2^-46.840 to 2^-46.425 (20 B).  Same charged opcodes,
                                #   same script bytes, ONE FEWER witness item per stage.
    sha1_chain=False,           # R4/L1: run the 20-byte predicate and its selector ladder on
                                #   OP_SHA1 throughout instead of RIPEMD160(SHA256^k(.))
    cosig=None,                 # 'p2pkh': the scriptSig's top two items are an ECDSA signature and
                                #   its public key, checked right after the depth guard by
                                #   OP_DUP OP_HASH160 <h160> OP_EQUALVERIFY OP_CHECKSIGVERIFY.
                                #   4 charged opcodes, +25 script bytes.  The key comes from
                                #   cosig_key(); the signer must use SIGHASH_ALL (0x01).
    pin_keep_false=False,       # leave the DER-only pinning puzzle's OP_CHECKSIG result on the
                                #   stack instead of OP_DROPping it: nothing reads it, and the
                                #   table's leftover items already make the final stack unclean.
                                #   -1 charged opcode, -1 script byte.
    pin_r1=False,               # R14: the pinning menu's r is 1 (1-byte DER integer, still two
                                #   recovery points) instead of a 32-byte x-coordinate.  Needs a
                                #   gated pinning stage with m = 2 or 6.  0 opcodes, 0 script
                                #   bytes, -31 scriptSig bytes.
    pin_gate_last=False,        # gated DER-only pinning in the order OP_2DUP OP_CHECKSIGVERIFY,
                                #   puzzle, gate -- the gate then needs neither OP_TUCK and
                                #   key_nonce is already on top.  -2 charged opcodes, -3 bytes;
                                #   scriptSig order ... menu_idx, menu_sig, knpin.
    hors_secret_bytes=32,       # length of the shared-chained table's round-0 HORS preimages
                                #   (the later rungs are SHA-256 outputs, 32 B whatever this is)
    no_msent=False,             # drop the 1-byte sentinel under each HORS-gated menu commitment
                                #   table: the gate's clamp is measured from MC_0 itself.  -1
                                #   script byte per gated stage, 0 opcodes.
    tail_cms=False,             # end the script with the LAST round's multisig in its non-VERIFY
                                #   form, OP_CHECKMULTISIG, and no explicit OP_TRUE after it.
                                #   VerifyScript accepts a bare script iff the final stack is
                                #   non-empty and its top is true; the multisig result IS that top
                                #   item, so exactly the same spends pass and fail.  This is not
                                #   QSB's unread-CHECKMULTISIG defect (bug_unconsumed_cms): there
                                #   the result was buried under later items; here nothing follows
                                #   it.  0 charged opcodes (OP_1 is an uncharged push), -1 script
                                #   byte.  Suggested by Robin Linus.
    # ---- deliberate defects, for the self-audit demonstration -----------------
    bug_unconsumed_cms=False,   # round 0 ends in OP_CHECKMULTISIG, result left on the stack
    bug_pushdata1_table=False,  # table entries pushed with PUSHDATA1
    bug_stale_cap=0,            # add this to every clamp cap in rounds > 0
    bug_no_clamp=False,         # emit a clamp cap of 2^31-1, i.e. no clamp at all
)

LAYOUT = {'qsb9': 'blocks', 'chain9': 'pairs', 'stride3': 'triples', 'pick2': 'sigpairs'}


def build(**kw):
    p = dict(DEFAULTS); p.update(kw)
    R, t, n, m, K = p['R'], p['t'], p['n'], p['m'], p['K']
    # ---- K6: per-stage dials.  Stage 0 is the pinning stage, stage r+1 is round r.
    S = R + 1
    tl = list(p['t_list']) if p['t_list'] else [t] * R
    assert len(tl) == R
    ml = list(p['m_list']) if p['m_list'] else [m] * S
    assert len(ml) == S and all(x in (2, 4, 6, 12) for x in ml)
    Kl = list(K) if isinstance(K, (list, tuple)) else [K] * S
    assert len(Kl) == S
    hs = list(p['hsel']) if p['hsel'] else [('none', 0)] * S
    assert len(hs) == S
    hs = [(v, l) for (v, l) in hs]
    shr, gad = p['sharing'], p['gadget']
    preds = list(p['predicate']) if p['predicate'] else ['ripemd160'] * (R + 1)
    do = p['der_only']
    DO = list(do) if isinstance(do, (list, tuple)) else [bool(do)] * (R + 1)
    assert len(DO) == R + 1
    S1C = bool(p['sha1_chain'])
    assert len(preds) == R + 1
    assert shr in ('disjoint', 'shared_sig', 'shared_chained')
    assert gad in ('chain9', 'qsb9', 'stride3', 'pick2')
    if shr == 'shared_sig':
        assert gad == 'qsb9', 'a shared signature table needs the two-block (qsb9) layout'
    if shr == 'shared_chained':
        assert gad in ('chain9', 'stride3', 'pick2'), 'a shared chained table must be interleaved'
        assert R <= 3, 'HASH160 = RIPEMD160 . SHA256 offers exactly three rungs'

    # ---------------- HORS material -------------------------------------------
    if shr == 'shared_chained':
        rung = [R - 1 - r for r in range(R)]            # round r applies SHA256^rung[r], then RIPEMD160
        sec = [_secret(p['seed'], b'r2g4-hors-%d' % j) for j in range(n)]
        hb = p['hors_secret_bytes']
        assert 20 <= hb <= 32, 'hors_secret_bytes must be in [20, 32]'
        sec = [x[:hb] for x in sec]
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
        assert p['hors_secret_bytes'] == 32, 'hors_secret_bytes applies to the shared chained table'
        wit = [[_secret(p['seed'], b'r2g4-hors-%d-%d' % (r, j)) for j in range(n)]
               for r in range(R)]
        comm_tab = [[hash160(wit[r][j]) for j in range(n)] for r in range(R)]

    if shr == 'disjoint':
        dsig = [[der_sig(a, b) for (a, b) in dummy_pool(n, block=r)] for r in range(R)]
    else:
        one = [der_sig(a, b) for (a, b) in dummy_pool(n, block=0)]
        dsig = [one] * R

    # K6: per-stage, per-level Lamport pairs for the selector.  NEVER shared across stages (the
    # same reason a menu progression is never shared: one reveal per stage is the whole budget).
    LAD_U, LAD_CU = [], []
    for st_i in range(S):
        v, L = hs[st_i]
        u = [[_secret(p['seed'], b'k6-lad-%d-%d-%d' % (st_i, i, b)) for b in (0, 1)]
             for i in range(L)]
        LAD_U.append(u)
        LAD_CU.append([[hashlib.sha1(x[0]).digest(), hashlib.sha1(x[1]).digest()] for x in u])

    sig_nonce = [big_sig('round%d' % r) for r in range(R)]
    pin_sig = big_sig('pin')

    cosig = None
    if p['cosig'] is not None:
        assert p['cosig'] == 'p2pkh', "cosig must be None or 'p2pkh'"
        cd, cpk = cosig_key(_secret(p['seed'], b'cosig-key'))
        cosig = dict(form='p2pkh', d=cd, pk=cpk, h160=hash160(cpk), hashtype=1)
    if p['pin_gate_last']:
        assert p['gates'] and DO[0] and (hs[0][0] == 'none' or hs[0][1] == 0), \
            'pin_gate_last needs a gated, DER-only pinning stage with no selector ladder'

    rg = p['round_gates']
    assert 0 <= rg <= R, 'round_gates must be <= R'
    assert p['gates'] in (0, 1)
    if p['pin_r1']:
        assert p['gates'] and ml[0] in (2, 6), 'pin_r1 needs a gated, 2-recovery-point pinning stage'
    menu = make_menu('pin', Kl[0], p['menu_hash'],
                     'r1' if p['pin_r1'] else ml[0] in (4, 12),
                     p['seed']) if p['gates'] else None
    # G2 s2.3: two revealed entries of one arithmetic progression publish the whole menu, so every
    # gated stage gets its OWN (r, s0, delta).  Never share a progression across stages.
    rmenu = [make_menu('round%d' % r, Kl[r + 1], p['menu_hash'], ml[r + 1] in (4, 12),
                       p['seed'])
             if r < rg else None for r in range(R)]
    if menu is not None or any(rmenu):
        allc = [c for mm in ([menu] + rmenu) if mm for c in mm['comm']]
        assert len(set(allc)) == len(allc), 'menu commitments must be globally distinct'

    # ---------------- scriptSig slot order (bottom .. top) --------------------
    slots = []
    for r in range(R):
        slots += (['kn%d' % r] + ([] if DO[r + 1] else ['X%d' % r])
                  + ['k%d_%d' % (r, a) for a in range(tl[r])])
    for r in reversed(range(R)):
        slots += ['pre%d_%d' % (r, a) for a in reversed(range(tl[r]))]
    for r in reversed(range(R)):
        slots += ['i%d_%d' % (r, a) for a in reversed(range(tl[r]))]
    for r in range(R):
        if rmenu[r] is not None:
            slots += ['msig%d' % r, 'midx%d' % r]
    if p['gates']:
        slots += (['menu_idx', 'menu_sig'] if p['pin_gate_last'] else ['menu_sig', 'menu_idx'])
    # K6: the selector's witness items.  sound9/sound10 reveal one 32-byte Lamport preimage per
    # level; ungated and sound9 also carry a raw bit.  (sound10 derives the bit in-script, so its
    # only witness item has a length a forger cannot choose -- see e2_ladder_neg.)
    for st_i in range(S):
        v, L = hs[st_i]
        tag = 'pin' if st_i == 0 else 'r%d' % (st_i - 1)
        for i in range(L):
            if v in ('sound9', 'sound10'):
                slots.append('%s_u%d' % (tag, i))
            if v in ('ungated', 'sound9'):
                slots.append('%s_b%d' % (tag, i))
    slots += ([] if DO[0] else ['Xpin']) + ['knpin']
    if cosig is not None:
        slots += ['cosig_sig', 'cosig_pk']                   # the public key on top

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

    # ---------------- the co-signature --------------------------------------
    # An ordinary P2PKH check on the scriptSig's top two items, ANDed with everything below it.
    # Its sighash is the full script with nothing deleted.  The script cannot pin the signature's
    # hashtype byte (no opcode is left to do it), so the signer must: SIGHASH_ALL only.
    if cosig is not None:
        e.ctx('co-signature')
        e.op(OP['DUP'], role='co-signature: copy the public key'); e.dup()
        e.op(OP['HASH160'], role='co-signature: hash the public key'); e.st[-1] = '#cosig_hash'
        e.push('#cosig_h160', cosig['h160'], role='co-signature: HASH160 of the owner public key')
        e.op(OP['EQUALVERIFY'], role='co-signature: bind the public key to its hash'); e.drop(2)
        e.op(OP['CHECKSIGVERIFY'], role='co-signature: the owner ECDSA signature'); e.drop(2)
        man['cosig'] = dict(form='p2pkh', pubkey_hash160=cosig['h160'].hex(), hashtype=1)

    # ---------------- stage 0: pinning ----------------------------------------
    e.ctx('pinning')

    msent = not p['no_msent']
    # the clamp's reference item: the sentinel (fetch offset 1) or, with no_msent, MC_0 itself
    gref = (lambda s: s) if msent else (lambda s: s.replace('MSENT', 'MC') + '_0')
    goff = 1 if msent else 0

    def pin_gate():
        if msent:
            e.push('MSENT', b'\x01', role='sentinel: menu commitment table')
            man['sentinels'].append('MSENT')
        for i, c in enumerate(menu['comm']):
            e.push('MC_%d' % i, c, not p['bug_pushdata1_table'], 'menu commitment %d' % i)
        e.roll_slot('menu_idx', role='gate:index')
        # the gate has ONE fetch and no OP_DUP, so OP_ROLL indexes into a stack of length L-1
        # (the selections' caps are measured in a stack of length L because of their OP_DUP)
        L = len(e.st)
        ref = gref('MSENT')
        cap = (L - 1) - 1 - (e.pos(ref) + goff)
        e.const_binop(cap, OP['MIN'], 'gate:clamp_cap', 'gate:clamp', '#clamped')
        man['caps'].append(dict(ctx='gate', cap=cap, stack_len_at_roll=L,
                                sentinel=ref, sentinel_pos=e.pos(ref), offset=goff))
        e.op(OP['ROLL'], role='gate:fetch menu commitment')
        e.table_fetch(ref, goff, 'MC_sel')
        e.roll_slot('menu_sig', role='gate:fetch menu entry')

    def pin_der_puzzle():
        # R4/L1: DERSIG hard-fails a non-DER signature BEFORE CheckECDSASignature is reached, and
        # NULLFAIL is not consensus, so OP_CHECKSIG enforces "valid DER" and nothing else.
        push_der_pubkey(e, p, 'pin puzzle')
        keep = p['pin_keep_false']
        if p['real_puzzles']:
            e.op(OP['CHECKSIG'], role='pin puzzle: digest must be valid DER'
                 + ('; the result is never read' if keep else '')); e.drop(2)
            e.st.append('#false'); e._touch()
            if not keep:
                e.op(OP['DROP'], role='pin puzzle: discard the false'); e.drop(1)
        elif keep:
            # OP_EQUAL of the 32-byte digest and the 33-byte key: 1 opcode, 1 byte, and the same
            # empty false OP_CHECKSIG leaves
            e.op(OP['EQUAL'], role='ELIDED OP_CHECKSIG (1 op, 1 B, leaves the same empty false)')
            e.drop(2); e.st.append('#false'); e._touch()
            man['elided'].append(dict(stage='pinning', predicate=preds[0],
                                      real='OP_CHECKSIG', sub='OP_EQUAL',
                                      ops_real=1, ops_sub=1, bytes_real=1, bytes_sub=1,
                                      net_stack=-1))
        else:
            e.op(OP['DROP'], role='ELIDED OP_CHECKSIG (1 op, 1 B, net -1)'); e.drop(1)
            e.op(OP['DROP'], role='ELIDED OP_DROP'); e.drop(1)
            man['elided'].append(dict(stage='pinning', predicate=preds[0],
                                      real='OP_0 OP_CHECKSIG OP_DROP', sub='OP_0 OP_DROP OP_DROP',
                                      ops_real=2, ops_sub=2, bytes_real=3, bytes_sub=3,
                                      net_stack=-1))

    if p['pin_gate_last']:
        # menu_sig sits directly under knpin: check the pair, run the puzzle on knpin, then open
        # the gate on menu_sig.  Same three predicates as the gate-first order.
        e.op(OP['TWODUP'], role='pin: copy (menu entry, key_nonce)')
        e.st += e.st[-2:]; e._touch()
        e.op(OP['CHECKSIGVERIFY'], role='pin: key_nonce := Recover(menu entry, z_pin)'); e.drop(2)
        if ml[0] in (2, 4):
            e.op(OP['SIZE'], role='m-guard: OP_SIZE'); e.dup('#size')
            e.push_const(33, role='m-guard: 33'); e.st.pop()
            e.op(OP['EQUALVERIFY'], role='m-guard: only the 33-byte encoding'); e.drop(1)
        e.ladder(hs[0][0], hs[0][1], preds[0], LAD_CU[0], 'pin', man, S1C)
        pin_der_puzzle()
        pin_gate()
        e.op(menu['hashop'], role='gate:hash entry (%s)' % menu['hashname'])
        e.op(OP['EQUALVERIFY'], role='gate:bind menu entry to its commitment'); e.drop(2)
    else:
        if p['gates']:
            pin_gate()
            e.op(OP['TUCK'], role='gate:tuck'); e.st.insert(len(e.st) - 2, e.st[-1]); e._touch()
            e.op(menu['hashop'], role='gate:hash entry (%s)' % menu['hashname'])
            e.op(OP['EQUALVERIFY'], role='gate:bind menu index to the HORS commitment'); e.drop(2)
            # The K-1 unspent menu commitments now sit BETWEEN the spender's key_nonce and the top
            # of the stack, so OP_OVER can no longer reach it: the gate costs 8 opcodes, not 7.
            e.roll_slot('knpin', role='pin: bring key_nonce up past the menu table')
            e.op(OP['TUCK'], role='pin: copy key_nonce under the menu entry')
            e.st.insert(len(e.st) - 2, e.st[-1]); e._touch()
        else:
            e.push('pinsig', pin_sig[0], minimal=True, role='hardcoded sig_nonce (pinning)')
            e.op(OP['OVER'], role='pin: copy key_nonce'); e.dup(e.st[-2])
        e.op(OP['CHECKSIGVERIFY'], role='pin: key_nonce := Recover(sig_nonce, z_pin)'); e.drop(2)
        if ml[0] in (2, 4):
            e.op(OP['SIZE'], role='m-guard: OP_SIZE'); e.dup('#size')
            e.push_const(33, role='m-guard: 33'); e.st.pop()
            e.op(OP['EQUALVERIFY'], role='m-guard: only the 33-byte encoding'); e.drop(1)
        # the ladder is emitted for REAL in both modes; only OP_CHECKSIGVERIFY is stubbed.
        e.ladder(hs[0][0], hs[0][1], preds[0], LAD_CU[0], 'pin', man, S1C)
        if DO[0]:
            pin_der_puzzle()
        else:
            assert not p['pin_keep_false'], 'pin_keep_false needs a DER-only pinning stage'
            emit_pin_pubkey(e, man)
            if p['real_puzzles']:
                e.op(OP['CHECKSIGVERIFY'], role='pin puzzle: the digest must be a DER signature')
                e.drop(2)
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
            if gad == 'pick2':
                e.push('D%s_%d' % (tag, j), dsig[r][j], minimal, 'dummy signature ' + tag)
                e.push('C%s_%d' % (tag, j), comm_tab[r][j], minimal, 'commitment ' + tag)
            elif gad == 'stride3':
                e.push('D%s_%d' % (tag, j), dsig[r][j], minimal, 'dummy signature ' + tag)
                e.push('F%s_%d' % (tag, j), b'\x01', role='stride-3 filler')
                e.push('C%s_%d' % (tag, j), comm_tab[r][j], minimal, 'commitment ' + tag)
            else:
                e.push('C%s_%d' % (tag, j), comm_tab[r][j], minimal, 'commitment ' + tag)
                e.push('D%s_%d' % (tag, j), dsig[r][j], minimal, 'dummy signature ' + tag)
        return 'TSENT' + tag, 'TSENT' + tag

    under_table = []                     # pick2: (slot, bytes or None) directly under each D_0
    _push_table = push_table

    def push_table(tag, r):              # noqa: F811 -- pick2 also records what sits under D_0
        out = _push_table(tag, r)
        if gad == 'pick2':
            q = e.pos('D%s_0' % tag)
            below = e.st[q - 1] if q else None
            data = [bytes.fromhex(x['data']) for x in e.rec
                    if x['kind'] == 'push' and x.get('slot') == below]
            under_table.append((below, data[-1] if data else None))
        return out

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
            if msent:
                e.push('MSENT%d' % r, b'\x01', role='sentinel: menu commitments r%d' % r)
                man['sentinels'].append('MSENT%d' % r)
            for i, c in enumerate(rmenu[r]['comm']):
                e.push('MC%d_%d' % (r, i), c, minimal, 'menu commitment r%d' % r)
        e.push('dummy%d' % r, b'', role='CHECKMULTISIG NULLDUMMY placeholder')
        if rmenu[r] is None:
            e.push('sn%d' % r, sig_nonce[r][0], True, 'hardcoded sig_nonce round %d' % r)

        for a in range(tl[r]):
            sel = dict(a=a)
            sel['idx_depth'] = e.roll_slot('i%d_%d' % (r, a), role='sel%d.%d index' % (r, a))
            L = len(e.st)                      # stack the first table OP_ROLL will index into
            if gad == 'chain9':
                off = 2                        # sentinel, C_0, D_0  -> deepest fetchable sig
                base = dsent
            elif gad == 'pick2':
                off = 2                        # sentinel, D_0, C_0  -> deepest copyable commitment
                base = csent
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
            elif gad == 'pick2':
                # PICK copies C_j and leaves it in place; EQUALVERIFY binds the copy at once; the
                # ROLL at the same index then reaches one item deeper -- the D_j directly under
                # C_j -- and consumes it.  The model keeps C_j and removes one D (which one is
                # subset-dependent at runtime and irrelevant to every emitted depth).
                e.op(OP['DUP'], role='sel%d.%d dup index' % (r, a)); e.dup()
                e.op(OP['PICK'], role='sel%d.%d copy commitment' % (r, a))
                e.st.pop(); e.st.append('CSEL%d_%d' % (r, a)); e._touch()
                sel['pre_depth'] = e.roll_slot('pre%d_%d' % (r, a),
                                               role='sel%d.%d preimage' % (r, a))
                for oc in rung_ops(rung[r]):
                    e.op(oc, role='sel%d.%d rung(%d)' % (r, a, rung[r]))
                e.op(OP['EQUALVERIFY'], role='sel%d.%d bind commitment' % (r, a)); e.drop(2)
                e.op(OP['ROLL'], role='sel%d.%d fetch dummy signature' % (r, a))
                e.table_fetch(csent, 1, 'SIG%d_%d' % (r, a))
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
            ref = gref('MSENT%d' % r)
            cap = (L - 1) - 1 - (e.pos(ref) + goff)
            e.const_binop(cap, OP['MIN'], 'r%d gate: clamp cap' % r, 'r%d gate: clamp' % r,
                          '#clamped')
            man['caps'].append(dict(ctx='gate r%d' % r, cap=cap, stack_len_at_roll=L,
                                    sentinel=ref, sentinel_pos=e.pos(ref), offset=goff))
            e.op(OP['ROLL'], role='r%d gate: fetch menu commitment' % r)
            e.table_fetch(ref, goff, 'MC_sel%d' % r)
            e.roll_slot('msig%d' % r, role='r%d gate: fetch menu entry' % r)
            e.op(OP['TUCK'], role='r%d gate: tuck' % r)
            e.st.insert(len(e.st) - 2, e.st[-1]); e._touch()
            e.op(rmenu[r]['hashop'], role='r%d gate: hash entry (%s)'
                 % (r, rmenu[r]['hashname']))
            e.op(OP['EQUALVERIFY'], role='r%d gate: bind the menu index' % r); e.drop(2)
            rm['gate_cap'] = cap

        M = tl[r] + 1
        e.push_const(M, role='r%d nSigsCount' % r)
        # OP_CHECKMULTISIG matches the LAST-pushed signature against the LAST-pushed key and walks
        # both groups down together (interpreter.cpp ikey=2, isig=nKeysCount+3), so the key push
        # order must mirror the signature push order.  Ungated, sig_nonce is pushed first among the
        # signatures, so key_nonce is rolled first among the keys; gated, the menu entry is pushed
        # LAST, so key_nonce is rolled last.
        if rmenu[r] is None:
            rm['kn_depth'] = e.roll_slot('kn%d' % r, role='r%d key_nonce' % r)
        else:
            for a in range(tl[r]):
                e.roll_slot('k%d_%d' % (r, a), role='r%d pubkey %d' % (r, a))
            rm['kn_depth'] = e.roll_slot('kn%d' % r, role='r%d key_nonce (last)' % r)
        if ml[r + 1] in (2, 4):
            e.op(OP['SIZE'], role='m-guard r%d: OP_SIZE' % r); e.dup('#size')
            e.push_const(33, role='m-guard r%d: 33' % r); e.st.pop()
            e.op(OP['EQUALVERIFY'], role='m-guard r%d' % r); e.drop(1)
        e.op(OP['DUP'], role='r%d puzzle: copy key_nonce' % r); e.dup()
        e.ladder(hs[r + 1][0], hs[r + 1][1], preds[r + 1], LAD_CU[r + 1], 'r%d' % r, man, S1C)
        if DO[r + 1]:
            push_der_pubkey(e, p, 'r%d puzzle' % r)
            if p['real_puzzles']:
                e.op(OP['CHECKSIG'], role='r%d puzzle: digest must be valid DER' % r); e.drop(2)
                e.st.append('#false'); e._touch()
                e.op(OP['DROP'], role='r%d puzzle: discard the false' % r); e.drop(1)
            else:
                e.op(OP['DROP'], role='ELIDED OP_CHECKSIG (1 op, 1 B, net -1)'); e.drop(1)
                e.op(OP['DROP'], role='ELIDED OP_DROP'); e.drop(1)
                man['elided'].append(dict(stage='round %d' % r, predicate=preds[r + 1],
                                          real='OP_0 OP_CHECKSIG OP_DROP',
                                          sub='OP_0 OP_DROP OP_DROP',
                                          ops_real=2, ops_sub=2, bytes_real=3, bytes_sub=3,
                                          net_stack=-1))
        else:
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
            for a in range(tl[r]):
                e.roll_slot('k%d_%d' % (r, a), role='r%d pubkey %d' % (r, a))
        e.push_const(M, role='r%d nKeysCount' % r)
        if p['bug_unconsumed_cms'] and r == 0:
            e.op(OP['CHECKMULTISIG'], extra=M, role='r%d DEFECT: non-VERIFY form' % r)
            del e.st[-(2 * M + 3):]
            e.st.append('CMS_RESULT_r%d' % r); e._touch()
        elif p['tail_cms'] and r == R - 1:
            # tail_cms: the script's LAST opcode; its result is the final top item VerifyScript
            # reads, so it is enforced exactly as CHECKMULTISIGVERIFY OP_TRUE would enforce it
            e.op(OP['CHECKMULTISIG'], extra=M,
                 role='r%d CHECKMULTISIG: the script\'s last opcode, its result is the final '
                      'stack top VerifyScript reads' % r)
            del e.st[-(2 * M + 3):]
            e.st.append('RESULT'); e._touch()
        else:
            e.op(OP['CHECKMULTISIGVERIFY'], extra=M, role='r%d CHECKMULTISIGVERIFY' % r)
            del e.st[-(2 * M + 3):]
        rm['M'] = M
        man['rounds'].append(rm)

    if p['tail_cms']:
        assert R >= 1 and not (p['bug_unconsumed_cms'] and R == 1), \
            'tail_cms needs a last round that ends in its own multisig'
    else:
        e.ctx('tail')
        # OP_TRUE is OP_1 -- a PUSH, so Core's nOpCount does not charge for it (interpreter.cpp:462)
        e.rec.append(dict(off=len(e.buf), kind='push', role='explicit TRUE: no leftover stack item '
                          'is load-bearing', ctx='tail', slot='TRUE', data='01', minimal=True,
                          enc='51'))
        e.buf.append(OP['TRUE'])
        e.st.append('TRUE'); e._touch()

    if gad == 'pick2':
        # REQUIRED (see der_screen): fail loudly on the ~2^-40 event rather than ship a script
        # in which nFound == t no longer proves t distinct openings.
        for below, data in under_table:
            if data is None:
                raise DERCollisionError('pick2: the item directly under the table (%s) is not a '
                                        'script constant, so it cannot be screened' % below)
        hits = []
        for below, data in under_table:
            hits += der_screen(bytes(e.buf), data)
        hits = sorted(set(hits), key=lambda h: (h[0] is None, h[0] or 0))
        if hits:
            raise DERCollisionError(
                'pick2: %d script constant(s) parse as strict DER (%s); OP_CHECKMULTISIG would '
                'accept one as a signature after a re-selected commitment, so nFound == t would '
                'no longer prove t distinct openings.  Re-derive the key material (another seed '
                'or wallet index).' % (len(hits), ', '.join('%s at byte %s' % (h[2], h[0])
                                                            for h in hits)))
        man['der_screen'] = dict(pushes20=sum(1 for _o, _op, d, _l in parse_script(bytes(e.buf))
                                              if d is not None and len(d) == 20),
                                 under_table=[b for b, _d in under_table], hits=0)

    man['script_hex'] = bytes(e.buf).hex()
    man['script_bytes'] = len(e.buf)
    man['model_ops'] = e.nops
    man['model_peak_stack'] = e.peak
    man['final_stack_model'] = list(e.st)
    man['emissions'] = e.rec
    return dict(script=bytes(e.buf), slots=slots, manifest=man, sim=e, params=p,
                comm=comm_tab, wit=wit, dsig=dsig, sig_nonce=sig_nonce, pin_sig=pin_sig,
                menu=menu, rmenu=rmenu, rung=rung, sentinels=sentinels, preds=preds,
                W=W, hs=hs, lad_u=LAD_U, lad_cu=LAD_CU, tl=tl, ml=ml, Kl=Kl, cosig=cosig)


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
