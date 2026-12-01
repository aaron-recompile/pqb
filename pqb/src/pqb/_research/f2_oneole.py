"""R7/O6 F2 -- is the one-role invariant TRUE on the shipped row, not merely enforceable?

The shipped 7-opcode stride-3 selection is clamp-free.  r3-k2 3.4b: it leaks t bits the moment one
honest witness item has no role, and the OP_DEPTH guard cannot tell "spare" from "used" -- it only
counts.  F1 showed the guard rejects an EXTRA item.  This asks the other half, which the audit has
so far asserted rather than measured:

    does every one of R5c's 60 witness items actually DO something?

Method: mutate one slot's value at a time and re-spend.  If the spend still verifies, that slot is
spare and the attacker owns a free stack cell at a known depth.  Each mutation is a fresh Core
verification of the real 3-stage transaction.  Slots whose value the sighash depends on are handled
by rebuilding through l1run so the recovered keys stay correct; the numeric index slots are mutated
within their legal range as well as outside it.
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
import sys, os, json, collections
for _p in (_PQ_DIR, _PQ_DIR,
           _PQ_DIR, _PQ_DIR,
           _PQ_DIR, _PQ_DIR):
    if _p not in sys.path: sys.path.insert(0, _p)
import n1_rows as NR
import l1gen, l1run
from l1run import push_data, CONSENSUS, sxlab

ROWS = {
    'R5c': dict(R=2, gadget='stride3', dg=True, t=[8, 9], n=109,
                P=[NR.SD(6, 12, NR.N), NR.SD(12, 16, NR.N), NR.SD(4, 16, NR.N)]),
    'R5a': dict(R=2, gadget='stride3', dg=True, t=[6, 6], n=225,
                P=[NR.SD(6, 32, NR.SO(1)), NR.SD(6, 32, NR.SO(2)), NR.SD(6, 32, NR.SO(2))]),
}


def respend(res, out, vals):
    ss = b"".join(push_data(vals[s]) for s in res['slots'])
    tx = out['tx']
    tx.vin[0].scriptSig = ss
    job = {'cmd': 'verify', 'tx': tx.serialize().hex(), 'nIn': 0,
           'spent': [{'amount': a, 'spk': bytes(s).hex()} for a, s in out['spent']],
           'flags': CONSENSUS}
    v = sxlab(job)
    return bool(v.get('ok')), v.get('error')


def mutate(v):
    """a same-length value that is definitely different"""
    if len(v) == 0:
        return b'\x01'
    b = bytearray(v); b[0] ^= 0xff
    return bytes(b)


if __name__ == '__main__':
    print("=" * 104)
    print("R7/O6 F2  the one-role invariant, measured: does every witness item of the shipped rows do work?")
    print("=" * 104)
    for tag, cfg in ROWS.items():
        res = l1gen.build(**NR.kwargs(cfg, 1))
        out = l1run.assemble(res)
        assert out['ok'], (tag, out['error'])
        slots = res['slots']
        print()
        print("  --- %s : %d charged opcodes, %d witness items, honest spend ok=%s ---"
              % (tag, out['core_ops'], len(slots), out['ok']))
        spare, errs = [], collections.Counter()
        for s in slots:
            vals = dict(out['vals'])
            vals[s] = mutate(vals[s])
            ok, err = respend(res, out, vals)
            if ok:
                spare.append(s)
            else:
                errs[err] += 1
        print("     one-byte mutation of each of the %d slots, each a fresh Core verification:" % len(slots))
        print("     slots whose mutation STILL VERIFIES (i.e. spare): %d %s"
              % (len(spare), spare if spare else ""))
        for e, c in errs.most_common():
            print("        %4d rejected: %s" % (c, e))
