"""R6/N1 step 1c -- the operand audit at every elided site, on every published row.

The universal elision (`OP_CHECKSIGVERIFY` -> `OP_2DROP`, `OP_0 OP_CHECKSIG OP_DROP` ->
`OP_0 OP_DROP OP_DROP`) guarantees opcode, byte and NET-STACK equality and nothing else.  That is
exactly how the pinning mis-wiring survived three rounds: OP_2DROP drops two items whatever they
are.  This prints, for every elided site in every published row, the two stack-model entries the
REAL opcode would have consumed -- i.e. the (sig, pubkey) pair -- so the wiring is checked and
not assumed (SCOREBOARD Round-5 audit rule 9, generalised).

No Core call: this is the emitter's own live stack model, which Core has already validated to
0/0/0 on opcodes, bytes and peak stack for every one of these rows.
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
for p in (_PQ_DIR, _PQ_DIR,
          _PQ_DIR, _PQ_DIR,
          _PQ_DIR, _PQ_DIR):
    if p not in sys.path: sys.path.insert(0, p)
import n1_rows as NR
import l1gen, m3gen, m1gen
GEN = {'l1': l1gen, 'm3': m3gen, 'm1': m1gen}

# the pubkey operand a stage's terminal check must see
def ok_pubkey(stage, v, der):
    if der:
        return v in ('#pk33', '#const')          # the hardcoded 33-byte key, or OP_0
    # stage is 'pinning' or 'round <r>'; the spender's puzzle key is Xpin / X<r>
    return v == ('Xpin' if stage == 'pinning' else 'X%s' % stage.split()[-1])


def trace(mod, kw):
    """Build with a spy on Emit.op; return [(role, sig_operand, pubkey_operand)] per elided site."""
    seen = []
    orig = mod.Emit.op
    def spy(self, code, extra=0, role=''):
        if role.startswith('ELIDED OP_CHECKSIGVERIFY') or role.startswith('ELIDED OP_CHECKSIG '):
            seen.append((self._ctx, role, self.st[-2], self.st[-1]))
        return orig(self, code, extra=extra, role=role)
    mod.Emit.op = spy
    try:
        res = mod.build(**kw)
    finally:
        mod.Emit.op = orig
    return res, seen


def run(rows, m1rows):
    bad = 0
    print('%-5s %-8s %-30s %-14s %-10s %s' % ('row', 'stage', 'elided opcode', 'sig operand',
                                              'pubkey', 'verdict'))
    for item in rows:
        tag, gen, sec, desc, cfg, pk33, pub = item
        res, seen = trace(GEN[gen], NR.kwargs(cfg, pk33))
        pw = res['manifest'].get('pin_wiring', [{}])[0]
        for ctx, role, sig, pk in seen:
            stage = 'pinning' if ctx.startswith('pin') else ctx
            der = 'CHECKSIG ' in role
            good = ok_pubkey(stage, pk, der)
            bad += (not good)
            print('%-5s %-8s %-30s %-14s %-10s %s'
                  % (tag, stage, role.split(' (')[0], sig, pk, 'ok' if good else '*** WRONG ***'))
        print('%-5s %-8s pinning pubkey emitted as %-17s Xpin at model depth %s'
              % ('', '', pw.get('emitted'), pw.get('xpin_depth')))
    for tag, sharing, tl, n, P, pub in m1rows:
        res, seen = trace(m1gen, NR.m1kwargs(sharing, tl, n, P))
        pw = res['manifest'].get('pin_wiring', [{}])[0]
        for ctx, role, sig, pk in seen:
            stage = 'pinning' if ctx.startswith('pin') else ctx
            der = 'CHECKSIG ' in role
            good = ok_pubkey(stage, pk, der)
            bad += (not good)
            print('%-5s %-8s %-30s %-14s %-10s %s'
                  % (tag, stage, role.split(' (')[0], sig, pk, 'ok' if good else '*** WRONG ***'))
        print('%-5s %-8s pinning pubkey emitted as %-17s Xpin at model depth %s'
              % ('', '', pw.get('emitted'), pw.get('xpin_depth')))
    return bad


if __name__ == '__main__':
    print('=== N1 s1c  operand audit at every elided site, all published rows (LANDED gens) ===')
    bad = run(NR.ROWS, NR.M1ROWS)
    print('\nsites with a wrong pubkey operand: %d' % bad)
    sys.exit(1 if bad else 0)
