#!/usr/bin/env python3
"""Freeze src/pqb/data/published.json from the vendored research code.

Every number pqb prints about PQB comes from this file. Nothing is typed in by hand except
the prose in `ROLE` below.

  script geometry   each version's research row built with its script options (pqb.versions),
                    measured on the built script and an assembled spend
  security          rc_model.evaluate()
  grind / dollars   rc_model x the sighash-position correction, re-evaluated on PQB's own
                    script; chain bytes move by the measured script and scriptSig deltas
                    against the research row
  exposure          rc_model.grover_after()

The research tree carries many rows under research names; each `pqb.versions.Version` names
the one it is built from. The file is keyed by version id; `latest` names pqb.versions.LATEST.

    python3 tools/freeze_published.py            # write
    python3 tools/freeze_published.py --check    # re-derive and diff (used by tests)
"""
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(HERE, 'src'))
import pqb._research  # noqa: E402,F401  (puts the vendored modules on sys.path)
from pqb.configs import TAG  # noqa: E402
from pqb import versions as VERSIONS  # noqa: E402
from pqb import oracle as ORACLE  # noqa: E402
import n1_rows as NR      # noqa: E402
import rc_model as RC     # noqa: E402
import l1gen              # noqa: E402
import l1run              # noqa: E402

DATA = os.path.join(HERE, 'src', 'pqb', 'data')
OUT = os.path.join(DATA, 'published.json')

# The only hand-written content (besides each version's label and summary in pqb.versions):
# what the shipped construction is for.
ROLE = ('minimum total cost at NIST Category 1',
        'The cheapest design on the frontier the research froze, and half the script size of the '
        'min-grind point: it costs 2.6x the grind to save 33% of the total. This is what pqb '
        'ships.')


def _cfg_dict(cfg, pk33):
    d = dict(cfg)
    d['pk33'] = pk33
    return d


def _model(cfg, pk33):
    return RC.evaluate(_cfg_dict(cfg, pk33), grover_min=0.0)


def _menu_blind(cfg, pk33):
    """The same row priced for a grinder that does not get the menu (K collapses to 1)."""
    blind = _cfg_dict(cfg, pk33)
    blind['P'] = [(p[0], p[1], 1, p[3]) for p in cfg['P']]
    return RC.evaluate(blind, grover_min=0.0)


# Sighash-position law (exp/r7o5/propagate.py): ns per z-block for each stage. A round stage
# re-hashes every 64-byte block from its first deleted byte to the end of the preimage; the
# pinning stage's z moves only in the transaction tail, so a midstate covers it.
_NSB, _GH, _GE, _COMB, _AP = 37.81, 322.0, 302.0, 4800.0, 105.0
_H_PIN, _H_RND = 72.0, 400.0
_THASH = {1: 51.53, 2: 44.09, 4: 41.04, 8: 39.66, 16: 38.46, 32: 37.85}


def _position_factor(cfg, res, out):
    script, sel = res['script'], out['sel']
    pub = real = 0.0
    for s, (_pred, m, K, lad) in enumerate(cfg['P']):
        H = 2 ** lad[1] if lad[0] != 'none' else 1
        npts = 4 if m >= 12 else 2
        if s == 0:
            h_pub = h_real = _H_PIN
        else:
            offs = [script.find(bytes([len(d)]) + d)
                    for d in (res['dsig'][s - 1][j] for j in sel[s - 1])]
            first = min(o for o in offs if o >= 0)
            h_pub, h_real = _H_RND, ((len(script) + 200 + 63) // 64 - first // 64) * _NSB

        def zb(h):
            return h / _GH + _COMB / _GE + K * (npts * _AP / _GE
                                                + m * H * _THASH.get(H, 44.09) / _GH)
        pub += zb(h_pub) / (m * K * H)
        real += zb(h_real) / (m * K * H)
    return real / pub


def _measure(cfg, pk33, options):
    """Build the row with `options`, assemble its spend, and measure both."""
    ORACLE.active()
    kw = NR.kwargs(cfg, pk33)
    kw.update(options)
    res = l1gen.build(**kw)
    out = l1run.assemble(res, flags=ORACLE.CONSENSUS_FLAGS)
    if out['ok'] is False:
        raise SystemExit('the spend does not verify in Bitcoin Core: %s' % out['error'])
    if out['ok'] is None and not _UNVERIFIED_OK:
        raise SystemExit('no consensus oracle, so nothing checks that the spend verifies. Build '
                         'the oracle (_research/lab/build.sh) and set PQB_SXLAB, or pass '
                         '--no-oracle to derive the numbers without that check (--check '
                         'always may: it only compares)')
    if out['core_ops'] != res['manifest']['model_ops']:
        raise SystemExit('opcode count: Core walk %s, model %s'
                         % (out['core_ops'], res['manifest']['model_ops']))
    return res, out, {
        'sha256': hashlib.sha256(res['script']).hexdigest(), 'bytes': len(res['script']),
        'opcodes': out['core_ops'], 'peak_stack': res['manifest']['model_peak_stack'],
        'scriptsig_bytes': out['scriptsig_bytes'], 'scriptsig_items': len(res['slots']),
        'find_and_delete_nfound': list(out['nfound'])}


def _version(ver, golden, corr, handover):
    """One version's published.json entry: measured, Core-verified, priced."""
    rrow = ver.research_row
    row = {r[0]: r for r in NR.ROWS}[rrow]
    _tag, gen, _section, _desc, cfg, pk33, _pub = row
    g = golden.get(rrow, {})
    base_res, base_out, base = _measure(cfg, pk33, {})
    if (base['sha256'], base['bytes'], base['scriptsig_bytes']) != (g['sha'], g['core_bytes'],
                                                                    g['sig']):
        raise SystemExit('the research row no longer reproduces its golden')
    res, spend, geom = _measure(cfg, pk33, ver.script_options)
    pos = _position_factor(cfg, res, spend) / _position_factor(cfg, base_res, base_out)
    d_vb = (geom['bytes'] - base['bytes']) + (geom['scriptsig_bytes'] - base['scriptsig_bytes'])
    v = _model(cfg, pk33)
    blind = _menu_blind(cfg, pk33)
    role, why = ROLE

    # The research table publishes grind and total; chain is the remainder.
    gpu_h, grind_usd, total_usd = handover[rrow]
    row_chain_usd = round(round(total_usd, 2) - round(grind_usd, 2), 2)
    usd_per_vb = v['chain'] / v['vb']
    gpu_h *= pos
    grind_usd = round(gpu_h * RC.USD_H, 2)
    chain_vb = v['vb'] + d_vb
    chain_usd = round(row_chain_usd + d_vb * usd_per_vb, 2)
    cost = {'gpu_hours': round(gpu_h, 3), 'grind_usd': grind_usd,
            'chain_vb': chain_vb, 'chain_usd': chain_usd,
            'total_usd': round(grind_usd + chain_usd, 2),
            'source': 'research handover table (rc_model x the R7/O5 sighash-position '
                      'correction), re-evaluated on this script'}
    live = v['gpu_h'] * corr[rrow] * pos
    cost['live_model_gpu_hours'] = round(live, 3)
    cost['live_vs_published_pct'] = round(100 * (live / gpu_h - 1), 3)
    cost['menu_blind_gpu_hours'] = round(blind['gpu_h'] * corr[rrow] * pos, 2)
    cost['menu_blind_factor'] = round(blind['gpu_h'] / v['gpu_h'], 1)

    sec = {'sec_bits': round(v['sec'], 3), 'grover_bits': round(v['grover'], 3),
           'nist_category_1': v['grover'] >= 64.0,
           'der_trials_log2': round(v['log2der'], 3),
           'source': 'rc_model.evaluate()'}
    exposure = {
        'second_broadcast_grover': round(RC.grover_after(v, k=2), 3),
        'one_extra_preimage_grover': round(RC.grover_after(v, k=1, e=1), 3),
        'menu_disclosed_grover': round(RC.grover_after(v, k=1, ap_menu=True), 3),
    }

    return {
        'tag': TAG, 'version': ver.id, 'label': ver.label, 'summary': ver.summary,
        'research_row': rrow, 'script_options': dict(ver.script_options),
        'generator': gen, 'role': role, 'why': why,
        'nullfail_dependence': any(p[0].endswith('_der') for p in cfg['P']),
        'depth_guard': cfg['dg'],
        'trusted_setup': gen == 'm1',
        'rounds': cfg['R'], 't': list(cfg['t']), 'n': cfg['n'],
        'gadget': ver.script_options.get('gadget', cfg['gadget']),
        'stages': [{'predicate': p[0], 'm': p[1], 'menu_K': p[2],
                    'selector': p[3][0], 'selector_levels': p[3][1]} for p in cfg['P']],
        'script': dict(geom, measured_by=(
            "the built script and an assembled spend; opcodes by Bitcoin Core's GetOp walk "
            "(lab/t03lab, or its Python port). tests/test_reproduction.py checks every figure "
            "against Bitcoin Core")),
        'cosig': {'form': 'p2pkh', 'hashtype': 'SIGHASH_ALL',
                  'script': 'OP_DUP OP_HASH160 <20> OP_EQUALVERIFY OP_CHECKSIGVERIFY',
                  'classical_bits': 128,
                  'offset': min(r['off'] for r in res['manifest']['emissions']
                                if r['ctx'] == 'co-signature')},
        'security': sec,
        'cost': cost,
        'exposure': exposure,
    }


def build():
    golden = json.load(open(os.path.join(HERE, 'src', 'pqb', '_research', 'n1_golden.json')))
    corr = json.load(open(os.path.join(DATA, 'grind_corrections.json')))
    handover = json.load(open(os.path.join(DATA, 'corrected_rows.json')))

    out = {
        'note': 'Generated by tools/freeze_published.py. Do not edit by hand.',
        'assumptions': {
            'fee_sat_per_vb': RC.evaluate(_cfg_dict(NR.ROWS[0][4], NR.ROWS[0][5]),
                                          grover_min=0.0)['fee'],
            'btc_usd': RC.BTC,
            'usd_per_gpu_hour': RC.USD_H,
            'gpu': 'RTX 4070 SUPER hours, priced at RTX 4090 rates -- a unit slip that inflates '
                   'every figure equally, so the ratios stand. A real 4090 is about 1.97x faster.',
            'consensus_flags': l1gen.CONSENSUS,
            'caps': {'opcodes': 201, 'script_bytes': 10000, 'stack_items': 1000},
        },
        'versions': {},
    }

    for ver in VERSIONS.VERSIONS:
        out['versions'][ver.id] = _version(ver, golden, corr, handover)
    out['latest'] = VERSIONS.LATEST
    return out


def check_consistency(out):
    """grind + chain must equal total, to the cent."""
    bad = []
    for tag, c in sorted(out['versions'].items()):
        k = c.get('cost') or {}
        g, ch, tot = k.get('grind_usd'), k.get('chain_usd'), k.get('total_usd')
        if g is None:
            continue
        if ch is None or tot is None:
            bad.append('%s: chain or total missing (%r, %r)' % (tag, ch, tot))
        elif abs(g + ch - tot) > 0.015:
            bad.append('%s: grind %.2f + chain %.2f = %.2f, total says %.2f'
                       % (tag, g, ch, g + ch, tot))
    if bad:
        raise SystemExit('published.json is internally inconsistent:\n  ' + '\n  '.join(bad))
    return len(out['versions'])


#: Whether the numbers may be derived without Bitcoin Core verifying the spend they come from.
_UNVERIFIED_OK = False


def main():
    global _UNVERIFIED_OK
    _UNVERIFIED_OK = '--check' in sys.argv or '--no-oracle' in sys.argv
    want = build()
    check_consistency(want)
    if '--check' in sys.argv:
        got = json.load(open(OUT))
        if got == want:
            print('published.json matches the re-derivation (%d versions)' % len(want['versions']))
            return 0
        for k in sorted(set(got.get('versions', {})) | set(want['versions'])):
            a, b = got.get('versions', {}).get(k), want['versions'].get(k)
            if a != b:
                print('DRIFT in %s' % k)
                for f in sorted(set(a or {}) | set(b or {})):
                    if (a or {}).get(f) != (b or {}).get(f):
                        print('   %-12s on-disk %r\n   %-12s derived %r'
                              % (f, (a or {}).get(f), '', (b or {}).get(f)))
        for k in ('assumptions', 'latest'):
            if got.get(k) != want[k]:
                print('DRIFT in %s' % k)
        return 1
    with open(OUT, 'w') as f:
        json.dump(want, f, indent=1, sort_keys=True)
        f.write('\n')
    print('wrote %s (%d versions, latest %s)' % (OUT, len(want['versions']), want['latest']))
    return 0


if __name__ == '__main__':
    sys.exit(main())
