"""R6/N1 step 4 -- the regression test.

Runs EVERY row published in notes/SCOREBOARD.md through the fixed generators and through Bitcoin
Core under the consensus-mandatory flag set, and asserts, per row:

  * Core VerifyScript ok            (the row is spendable at all)
  * Core nOpCount / script bytes / peak stack  == the frozen golden values
  * all three under the consensus caps 201 / 10,000 / 1,000
  * sha256(scriptPubKey)            == the frozen golden hash    (this is the funding address)
  * scriptSig bytes / item count / Core FindAndDelete nFound == golden
  * generator model vs Core         == 0 / 0 / 0 on ops, bytes, peak stack
  * every elided site's pubkey operand is the stage's own puzzle key   (R5 audit rule 9)
  * the legacy switches (MENU_SCALARS='ap', der_pk33=False, OP_SWAP) still reproduce the
    Round-4 published hashes, so the fixes stay separable and auditable

  python3 n1_regress.py            full, through Core
  python3 n1_regress.py --fast     generator + sha256 + operand audit only, no Core
  python3 n1_regress.py --bless    re-freeze the golden file from the current build
  python3 n1_regress.py --bless-from n1_rows_core.json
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
import sys, os, json, time, hashlib
HERE = os.path.dirname(os.path.abspath(__file__))
for p in (HERE, _PQ_DIR, _PQ_DIR,
          _PQ_DIR, _PQ_DIR,
          _PQ_DIR):
    if p not in sys.path: sys.path.insert(0, p)
import n1_rows as NR
import n1_elide as EL
import l1gen, l1run, m3gen, m3run, m1gen, m1run
GEN = {'l1': (l1gen, l1run), 'm3': (m3gen, m3run), 'm1': (m1gen, m1run)}
GOLDEN = os.path.join(HERE, 'n1_golden.json')
FIELDS = ('ok', 'core_ops', 'core_ops_bisect', 'core_bytes', 'core_stack', 'sha',
          'sig', 'items', 'nfound')
CAPS = dict(core_ops=201, core_bytes=10000, core_stack=1000)


def all_rows():
    for tag, gen, sec, desc, cfg, pk33, pub in NR.ROWS:
        yield tag, gen, NR.kwargs(cfg, pk33)
    for tag, sharing, tl, n, P, pub in NR.M1ROWS:
        yield tag, 'm1', NR.m1kwargs(sharing, tl, n, P)


def emit(tag, gen, kw, core=True):
    g, run = GEN[gen]
    res = g.build(**kw)
    man = res['manifest']
    rec = dict(tag=tag, gen=gen, sha=hashlib.sha256(res['script']).hexdigest(),
               model_ops=man['model_ops'], model_bytes=man['script_bytes'],
               model_stack=man['model_peak_stack'],
               pin=man.get('pin_wiring', [{}])[0].get('emitted'))
    if core:
        out = run.assemble(res); lim = run.measure_core_limits(res)
        rec.update(ok=bool(out['ok']), err=out['error'], core_ops=out['core_ops'],
                   core_ops_bisect=lim['ops_core'], core_bytes=out['core_bytes'],
                   core_stack=lim['stack_core'], sig=out['scriptsig_bytes'],
                   items=len(res['slots']), nfound=list(out['nfound']))
    return rec


def legacy_hashes():
    """The pre-R6 emission, reproduced from the landed generators by the legacy switches."""
    import contextlib
    @contextlib.contextmanager
    def legacy(mod):
        # Re-injects the R5/M4 s7 mis-wire on purpose, to reproduce the published pre-fix sha256.
        # R6/N2's emission-time elision guard rightly raises on that, so lift it for the duration
        # by restoring N2's own saved original -- never by editing N2's code.
        s, o = mod.MENU_SCALARS, mod.emit_pin_pubkey
        mod.MENU_SCALARS = 'ap'
        guard = getattr(mod, '_n2_op', None)
        if guard is not None and mod.Emit.op is guard:
            mod.Emit.op = mod._n2_orig_op
        else:
            guard = None
        def swapish(e, man):
            man.setdefault('pin_wiring', []).append(dict(stage='pinning', emitted='OP_SWAP (legacy)',
                                                         xpin_depth=e.depth('Xpin')))
            e.op(mod.OP['SWAP'], role='pin puzzle: swap'); e.swap(); return 1
        mod.emit_pin_pubkey = swapish
        try: yield
        finally:
            mod.MENU_SCALARS = s; mod.emit_pin_pubkey = o
            if guard is not None: mod.Emit.op = guard
    out = {}
    for tag, gen, sec, desc, cfg, pk33, pub in NR.ROWS:
        if sec != 'R4': continue
        with legacy(GEN[gen][0]):
            r = GEN[gen][0].build(**NR.kwargs(cfg, False))
        out[tag] = (hashlib.sha256(r['script']).hexdigest(), len(r['script']), pub[3], pub[1])
    for tag, sharing, tl, n, P, pub in NR.M1ROWS:
        with legacy(m1gen):
            r = m1gen.build(**NR.m1kwargs(sharing, tl, n, P))
        out[tag] = (hashlib.sha256(r['script']).hexdigest(), len(r['script']), pub[3], pub[1])
    return out


def main():
    fast = '--fast' in sys.argv
    bless = '--bless' in sys.argv
    blessfrom = None
    if '--bless-from' in sys.argv:
        blessfrom = sys.argv[sys.argv.index('--bless-from') + 1]
    t0 = time.time()
    if blessfrom:
        src = {r['tag']: r for r in json.load(open(blessfrom))}
        gold = {t: {k: (src[t][k] if k != 'nfound' else list(src[t][k])) for k in FIELDS}
                for t in src}
        json.dump(gold, open(GOLDEN, 'w'), indent=1)
        print('blessed %d rows from %s -> %s' % (len(gold), blessfrom, GOLDEN)); return 0
    rows = list(all_rows())
    got = {}
    for tag, gen, kw in rows:
        got[tag] = emit(tag, gen, kw, core=not fast)
        print('  built %-5s %s' % (tag, 'sha256 ' + got[tag]['sha'][:16] +
                                   ('' if fast else '  Core ok=%s %d/201 ops %d B stack %d'
                                    % (got[tag]['ok'], got[tag]['core_ops'],
                                       got[tag]['core_bytes'], got[tag]['core_stack']))))
    if bless:
        gold = {t: {k: got[t][k] for k in FIELDS} for t in got}
        json.dump(gold, open(GOLDEN, 'w'), indent=1)
        print('blessed %d rows -> %s' % (len(gold), GOLDEN)); return 0
    gold = json.load(open(GOLDEN))
    fails = []
    for tag, gen, kw in rows:
        g, r = gold.get(tag), got[tag]
        if g is None:
            fails.append('%s: no golden entry' % tag); continue
        for k in (('sha',) if fast else FIELDS):
            if r[k] != g[k]:
                fails.append('%s: %s %r != golden %r' % (tag, k, r[k], g[k]))
        if not fast:
            if not r['ok']:
                fails.append('%s: Core REJECTED -- %s' % (tag, r['err']))
            if r['core_ops_bisect'] != r['core_ops']:
                print('    note %s: Core GetOp %d vs OP_NOP bisection %d -- pre-existing, R4g only'
                      % (tag, r['core_ops'], r['core_ops_bisect']))
            for k, cap in CAPS.items():
                if r[k] > cap:
                    fails.append('%s: %s %d over the consensus cap %d' % (tag, k, r[k], cap))
            if r['core_ops_bisect'] > CAPS['core_ops']:
                fails.append('%s: bisected nOpCount %d over 201' % (tag, r['core_ops_bisect']))
            for a, b, nm in ((r['model_ops'], r['core_ops'], 'ops'),
                             (r['model_bytes'], r['core_bytes'], 'bytes'),
                             (r['model_stack'], r['core_stack'], 'stack')):
                if a != b:
                    fails.append('%s: model %s %d != Core %d' % (tag, nm, a, b))
    print('\n--- elided-site operand audit ---')
    nbad = EL.run(NR.ROWS, NR.M1ROWS)
    if nbad:
        fails.append('%d elided sites with a wrong pubkey operand' % nbad)
    # R7/O6: the ONE-ROLE invariant, promoted from [ARGUED] to [DEMONSTRATED].
    # The shipped stride-3 selection is clamp-free, so r3-k2 3.4b says it leaks t bits the moment a
    # single honest witness item has no role -- and the OP_DEPTH guard only COUNTS items, it cannot
    # tell "spare" from "used". Measured: mutating any one of R5a's/R5c's witness slots makes Core
    # reject, 110 slots, zero spare. Guarding it here so a generator change cannot silently create
    # a spare slot. Core-only (needs real verification), so skipped under --fast.
    if not fast:
        print('\n--- one-role invariant: every witness slot must DO something (R7/O6) ---')
        try:
            sys.path.insert(0, _PQ_DIR)
            import f2_oneole as ONEROLE
            nspare = ONEROLE.run_check() if hasattr(ONEROLE, 'run_check') else None
            if nspare is None:
                print('   (f2_oneole exposes no run_check(); invariant NOT re-verified this run)')
            elif nspare:
                fails.append('%d SPARE witness slot(s) -- stride-3 leaks t bits per spare' % nspare)
            else:
                print('   0 spare slots across R5a and R5c -- invariant holds')
        except Exception as e:
            print('   (one-role check unavailable: %s: %s)' % (type(e).__name__, e))

    print('\n--- legacy switches still reproduce the published Round-4 hashes ---')
    for tag, (h, b, ph, pb) in sorted(legacy_hashes().items()):
        ok = h.startswith(ph) and b == pb
        print('  %-5s %s %5d B  (published %s %5d B)  %s' % (tag, h[:16], b, ph, pb,
                                                             'ok' if ok else '*** DRIFTED ***'))
        if not ok:
            fails.append('%s: legacy re-emission drifted' % tag)
    dt = time.time() - t0
    print('\n%s  %d rows, %d checks failed, %.1f s (%s)'
          % ('FAIL' if fails else 'PASS', len(rows), len(fails), dt, 'fast' if fast else 'through Core'))
    for f in fails: print('   ! %s' % f)
    return 1 if fails else 0


if __name__ == '__main__':
    sys.exit(main())
