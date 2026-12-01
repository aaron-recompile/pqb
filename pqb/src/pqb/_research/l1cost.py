"""K6 / cost -- a fast opcode / byte / stack model, derived by DIFFERENCING the generator
(exp/r3k6/e3_calib.py) and validated to 0 opcodes of error against it.  Bytes and stack are
deliberately CONSERVATIVE (every depth constant is charged its 3-byte maximum), so a configuration
the sweep calls feasible really is; every reported row is then rebuilt and handed to Core.

Measured components, all from the generator, itself exact against Core's own GetOp walk:
  selection      stride3 9 charged (7 + pubkey roll + nKeysCount), chain9/qsb9 10
  per-selection OP_MIN clamp   +1 opcode, +4 bytes    (replaced by the 2-opcode depth guard)
  OP_SIZE <33> guard (m in {2,4})  +2 opcodes, +4 bytes per stage
  HORS-gated menu   +8 opcodes on the pinning stage, +7 on a round; 21K bytes + ~13
  selector level    ungated 3 + hashops, sound9 8 + hashops, sound10 9 + hashops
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
import sys
sys.path.insert(0, _PQ_DIR)
from ladder import hashops

def hashops_n(i, s1):
    """R4/L1: with an OP_SHA1 chain there is no doubling opcode, so level i costs 2^i."""
    return [0xa7] * (2 ** i) if s1 else hashops(i)

SEL_OPS  = {'stride3': 7, 'chain9': 8, 'qsb9': 8, 'merged8': 7, 'merged7': 6}
SEL_BYTE = {'stride3': 13, 'chain9': 14, 'qsb9': 17, 'merged8': 13, 'merged7': 12}
ENT_BYTE = {'stride3': 32, 'chain9': 31, 'qsb9': 31, 'merged8': 21, 'merged7': 21}
ENT_STK  = {'stride3': 3, 'chain9': 2, 'qsb9': 2, 'merged8': 1, 'merged7': 1}
LAD_PER  = {'ungated': 3, 'sound9': 8, 'sound10': 9}
LAD_B    = {'ungated': 7, 'sound9': 55, 'sound10': 76}      # per level, 1 hash op

def lad_ops(v, L, s1=False):
    return 1 if v == 'none' or L == 0 else 1 + sum(LAD_PER[v] + len(hashops_n(i, s1)) for i in range(L))

def lad_bytes(v, L, s1=False):
    return 1 if v == 'none' or L == 0 else 1 + sum(LAD_B[v] - 1 + len(hashops_n(i, s1)) for i in range(L))

def lad_slots(v, L):
    return 0 if v == 'none' or L == 0 else L * (2 if v == 'sound9' else 1)

def table(R, n, gadget, sharing):
    """-> (script bytes of the table blocks, stack items they occupy)"""
    if sharing == 'shared_chained':
        return n * ENT_BYTE[gadget] + 1, n * ENT_STK[gadget]
    if sharing == 'merged':
        return n * 21 + 1, n
    if sharing == 'shared_sig':                       # R commitment blocks + 1 dummy block
        return R * (n * 21 + 1) + (n * 10 + 1), R * n + n
    return R * (n * 21 + 1 + n * 10 + 1), 2 * R * n   # disjoint

def evaluate(R, t_list, n, gadget, dg, preds, ms, Ks, gated, Hs, sharing='shared_chained',
             der_only=None, sha1_chain=False, der_pk33=False):
    """R6/N1 adds `der_pk33`: the DER-only puzzle tail's pubkey operand is a hardcoded 33-byte
    key (a 34-byte push) instead of OP_0 (1 byte), which buys off the STRICTENC dependence.
    DEFAULT False, so every pre-R6 caller is untouched; the GENERATOR's own default is True."""
    S = R + 1
    DO = list(der_only) if der_only else [False] * S
    s1 = [bool(sha1_chain) and ('sha1' in preds[i]) for i in range(S)]
    so, sb, eb, es = SEL_OPS[gadget], SEL_BYTE[gadget], ENT_BYTE[gadget], ENT_STK[gadget]
    # a shared CHAINED table addresses round r at rung R-1-r; rung k costs k opcodes for k >= 2
    rungx = [max(0, (R - 1 - r) - 1) if sharing == 'shared_chained' else 0 for r in range(R)]
    # ---------------- opcodes (EXACT)
    ops = 2 if dg else 0
    ops += (9 if gated[0] else 1) + 1 + (2 if ms[0] in (2, 4) else 0) \
        + lad_ops(Hs[0][0], Hs[0][1], s1[0]) + (2 if DO[0] else 1 + 1)
    for r in range(R):
        t = t_list[r]
        ops += t * (so + 1 + rungx[r]) + (0 if dg else t) + (7 if gated[r + 1] else 0) + 1 \
            + (2 if ms[r + 1] in (2, 4) else 0) + 1 + lad_ops(Hs[r+1][0], Hs[r+1][1], s1[r+1]) + (2 if DO[r+1] else 1 + 1) + 1 + (t + 1)
    # ---------------- bytes (conservative: 3-byte depth constants)
    tb, tstk = table(R, n, gadget, sharing)
    by = (4 if dg else 0) + 1 + tb
    # pinning
    by += (1 + Ks[0] * 21 + 13 + 4 + 1) if gated[0] else (57 + 1)
    # R6/N1: the pinning tail is `<pk> OP_CHECKSIG OP_DROP` (DER-only) or, since the M4 s7 fix,
    # `<d> OP_ROLL OP_CHECKSIGVERIFY` -- 4 B when the stage is gated (2-byte depth push), 2 B when
    # it is not and the emitter keeps OP_SWAP.
    pin_tail = (36 if der_pk33 else 3) if DO[0] else (4 if gated[0] else 2)
    by += 1 + (4 if ms[0] in (2, 4) else 0) + lad_bytes(Hs[0][0], Hs[0][1], s1[0]) + pin_tail
    for r in range(R):
        t = t_list[r]
        by += (1 + Ks[r + 1] * 21 + 13) if gated[r + 1] else 57
        by += 1                                                     # the OP_0 NULLDUMMY push
        by += t * (sb + 4 + rungx[r]) + (0 if dg else 4 * t)
        rnd_tail = (36 if der_pk33 else 3) if DO[r + 1] else (4 + 1)
        by += 4 + (4 if ms[r+1] in (2,4) else 0) + 1 + lad_bytes(Hs[r+1][0], Hs[r+1][1], s1[r+1]) + rnd_tail
        by += 2 + 2 + 1                                             # <M> <M> CHECKMULTISIGVERIFY
    by += 1 + 60                                                    # OP_TRUE + generator slack
    # ---------------- stack (conservative) and scriptSig
    stk = tstk + 3 * max(t_list) + max(Ks) + 30 + sum(lad_slots(*h) for h in Hs) \
        + sum(t_list) * 6 + 60
    sig = 34 + sum(34 * (t_list[r] + 1) + 36 * t_list[r] for r in range(R)) \
        + sum(75 if gated[i] else 0 for i in range(S)) \
        + sum(33 * lad_slots(*Hs[i]) for i in range(S)) \
        - 34 * sum(1 for i in range(S) if DO[i])
    stk -= sum(1 for i in range(S) if DO[i])
    return ops, by, stk, sig
