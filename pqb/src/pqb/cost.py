"""What a spend costs, and where each number comes from.

PUBLISHED is the frozen figure in data/published.json. LIVE is `rc_model.evaluate()` re-run now,
times the sighash-position correction; the two agree to 0.015%.

Chain fees are priced at 1 sat/vB (`pqb cost --feerate N` for another rate) and $85,000/BTC;
the frozen figures in published.json were computed at 5 sat/vB. GPU-hours are RTX 4070 SUPER
hours priced at RTX 4090 rates. A real 4090 is about 1.97x faster: PQB's grind is about 11.6
hours on one by this model, and 8.0 at the CUDA grinder's measured rates (fleet.expected_hours).
"""
from .configs import Config, assumptions, get


def _cfg(c):
    """A Config, or a tag / 'PQB-v1' naming one (latest version by default)."""
    return c if isinstance(c, Config) else get(c)


def published(tag):
    """The frozen numbers."""
    c = _cfg(tag)
    return {'tag': c.tag, 'version': c.version, 'label': c.label, 'role': c.role,
            'security': c.security, 'cost': c.cost, 'exposure': c.exposure, 'script': c.script,
            'assumptions': assumptions()}


def live(tag):
    """Re-derive the numbers from the research cost model."""
    import json
    import os
    from . import _research  # noqa: F401
    import n1_rows as NR
    import rc_model as RC
    c = _cfg(tag)
    row = {r[0]: r for r in NR.ROWS}[c.research_row]
    cfg = dict(row[4])
    cfg['pk33'] = row[5]
    try:
        v = RC.evaluate(cfg, grover_min=0.0)
    except Exception as e:
        return {'available': False,
                'reason': 'the live model cannot price %s (%s: %s). The published figure stands; '
                          'it was produced by the generator this script was built by.'
                          % (c.label, type(e).__name__, e)}
    if v is None:
        return {'available': False, 'reason': 'the live model rejected %s as infeasible' % c.label}
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'data',
                        'grind_corrections.json')
    with open(path) as f:
        k = json.load(f).get(c.research_row, 1.0)
    return {
        'available': True,
        'gpu_hours_uncorrected': v['gpu_h'],
        'sighash_position_correction': k,
        'gpu_hours': v['gpu_h'] * k,
        'grind_usd': v['gpu_h'] * k * RC.USD_H,
        'chain_vb': v['vb'], 'chain_usd': v['chain'],
        'total_usd': v['gpu_h'] * k * RC.USD_H + v['chain'],
        'sec_bits': v['sec'], 'grover_bits': v['grover'],
        'der_trials_log2': v['log2der'],
        're_pin_probabilities': v['q'],
        'grind_floor_gpu_hours': v['floor'],
        'published_gpu_hours': (c.cost or {}).get('gpu_hours'),
    }


def repriced(tag, feerate=None, btc_usd=None):
    """The same spend at a different fee rate and bitcoin price."""
    c = _cfg(tag)
    a = assumptions()
    k = c.cost
    fee = a['fee_sat_per_vb'] if feerate is None else float(feerate)
    price = a['btc_usd'] if btc_usd is None else float(btc_usd)
    vb = k.get('chain_vb')
    if vb is None:
        return None
    if fee == a['fee_sat_per_vb'] and price == a['btc_usd'] and k.get('total_usd') is not None:
        # the published assumptions: return the published figures, not a re-sum of an already
        # rounded grind cost (which can land a cent off the frozen total)
        chain, total = k['chain_usd'], k['total_usd']
    else:
        chain = vb * fee * price / 1e8
        total = round(k['grind_usd'] + chain, 2)
    return {'tag': c.tag, 'version': c.version, 'fee_sat_per_vb': fee, 'btc_usd': price,
            'chain_vb': vb,
            'grind_usd': k['grind_usd'], 'chain_usd': chain,
            'total_usd': total,
            'script_bytes': c.script['bytes'], 'scriptsig_bytes': c.script['scriptsig_bytes']}


def sensitivity(tags, rates=(1, 2, 3, 5, 10, 20, 50), btc_usd=None):
    """[(rate, {tag: total_usd})] -- how the bill moves with the fee market."""
    return [(r, {t: repriced(t, r, btc_usd)['total_usd'] for t in tags
                 if repriced(t, r, btc_usd)}) for r in rates]


def source_text(src):
    """A frozen `source` string without the research's internal rule labels."""
    return src.replace('the R7/O5 sighash-position correction', 'the sighash-position correction')


def rows_for(configs, feerate=None):
    """Table rows; with `feerate`, the chain and total columns are repriced at that rate."""
    out = []
    for c in configs:
        s, k = c.security, dict(c.cost)
        r = repriced(c, feerate) if feerate is not None and k else None
        if r:
            k.update(chain_usd=r['chain_usd'], total_usd=r['total_usd'])
        out.append({
            'tag': c.label, 'role': c.role,
            'grover': s.get('grover_bits'), 'cat1': s.get('nist_category_1'),
            'gpu_hours': k.get('gpu_hours'), 'grind_usd': k.get('grind_usd'),
            'chain_usd': k.get('chain_usd'), 'total_usd': k.get('total_usd'),
            'script_bytes': c.script.get('bytes'), 'opcodes': c.script.get('opcodes'),
            'scriptsig_bytes': c.script.get('scriptsig_bytes'),
            'nullfail': c.nullfail_dependence,
            'menu_blind_gpu_hours': k.get('menu_blind_gpu_hours'),
            'second_broadcast_grover': (c.exposure or {}).get('second_broadcast_grover'),
        })
    return out


#: Quantum-Safe Bitcoin, the deployment this work audits. Its grind figure predates StarkWare's
#: September 2026 grinding contest.
STARKWARE = {
    'name': "StarkWare QSB, as published",
    'reference': 'first mainnet QSB spend, block 964,199, 2026-08-26',
    'gpu_hours': 457.0, 'grind_usd': 137.0, 'total_usd': 184.0,
    'grover_bits': 37.0, 'script_bytes': 9923,
    'note': '457 GPU-h is their $137 divided by our assumed $0.30/GPU-h, not a figure StarkWare '
            'published; their dollar figure is for a Blackwell RTX PRO 6000. Their September 2026 '
            "grinding contest cut QSB's grind to $60; PQB's costs ~$3, 20x cheaper (the same "
            "kernels would speed PQB's grind only 1.05-1.5x). The bigger difference is security: "
            'QSB as deployed is about Grover 37 because one round is unenforced (about 59 as '
            'specified); PQB is 64.05.',
}


def render_table(rows):
    """Money and bytes. GPU-hours mean nothing without naming the card, so they stay in
    `pqb cost`."""
    fmt = '%-7s %-39s %7s %9s %9s %8s %8s'
    L = [fmt % ('config', 'role', 'Grover', 'grind $', 'total $', 'lock B', 'unlock B')]
    L.append('-' * 92)
    for r in rows:
        L.append(fmt % (
            r['tag'], r['role'][:39],
            '%.2f' % r['grover'] if r['grover'] else '-',
            '$%.2f' % r['grind_usd'] if r['grind_usd'] else '-',
            '$%.2f' % r['total_usd'] if r['total_usd'] else '-',
            '{:,}'.format(r['script_bytes']) if r['script_bytes'] else '-',
            '{:,}'.format(r['scriptsig_bytes']) if r.get('scriptsig_bytes') else '-'))
    return '\n'.join(L)
