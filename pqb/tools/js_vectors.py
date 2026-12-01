"""Reference vectors for the TypeScript port (js/), from the Python reference implementation.

    PYTHONPATH=src python3 tools/js_vectors.py > ../js/test/vectors.json   # from pqb/

The TypeScript library must reproduce every byte: the scripts (published and seeded, elided
and real-puzzle) and their co-signature keys, the co-signature in every spend, the BIP85
children, the per-vault seed binding, the deposit address and a signed deposit sweep.
`js/src/configs.json` (the generator parameters of every construction version, and which one is
latest) is written alongside so the two cannot drift.

The seeds here are fixed test values. Nothing derived from them has ever held value.
"""
import hashlib
import json
import os
import sys

from pqb import bip85 as b
from pqb import seedcli
from pqb.configs import LATEST, TAG, all_configs, get
from pqb.chain import descriptor
from pqb.lock import Lock

#: Every construction version pqb ships (pqb.versions), oldest first: @pqb/core ports them all.
SUPPORTED = [c.version for c in all_configs()]
SEEDS = [bytes(range(32)), hashlib.sha256(b'pqb-js-vector-1').digest(),
         hashlib.sha256(b'pqb-js-vector-2').digest()]
ROOT = ('xprv9s21ZrQH143K2LBWUUQRFXhucrQqBpKdRRxNVq2zBqsx8HVqFk2uYo8kmbaLLHRdqtQpUm98uKfu3'
        'vca1LqdGhUtyoFnCNkfmXRyPXLjbKb')          # BIP85's published test root


def configs():
    out = {'tag': TAG, 'latest': LATEST, 'versions': {}}
    for ver in SUPPORTED:
        c = get(TAG, ver)
        kw = c.build_kwargs(None)
        kw.pop('seed', None)
        row = {k: (list(v) if isinstance(v, tuple) else v) for k, v in kw.items()}
        row['hsel'] = [list(x) for x in kw['hsel']] if kw.get('hsel') else None
        out['versions'][ver] = {'label': c.label, 'params': row}
    return out


def scripts():
    rows = []
    for ver in SUPPORTED:
        cfg = get(TAG, ver)
        pub = Lock.reproduce(cfg)
        rows.append({'config': TAG, 'version': ver, 'seed': None, 'real_puzzles': False,
                     'sha256': pub.sha256, 'script': pub.scriptpubkey_hex,
                     'descriptor': descriptor(pub.script),
                     'published': cfg.as_dict()['script']['sha256'],
                     'cosig_pubkey': pub.cosig_pubkey.hex(),
                     'cosig_hash160': pub.cosig_hash160.hex()})
        for seed in SEEDS:
            for real in (False, True):
                lk = Lock.build(cfg, seed, _elide=not real)
                rows.append({'config': TAG, 'version': ver, 'seed': seed.hex(),
                             'real_puzzles': real, 'sha256': lk.sha256,
                             'script': lk.scriptpubkey_hex,
                             'cosig_pubkey': lk.cosig_pubkey.hex(),
                             'cosig_hash160': lk.cosig_hash160.hex()})
    return rows


def keys():
    root = b.Root.from_xprv(ROOT)
    out = {'root_xprv': ROOT, 'root_fingerprint': root.fingerprint(), 'children': []}
    for i in range(3):
        e, words, path = b.child(root, i)
        binds = {'%s|%s|%s|%s' % (TAG, ver, r, n):
                 b.vault_seed(e, TAG, r, n, version=ver).hex()
                 for ver in SUPPORTED for r in (True, False) for n in ('main', 'regtest')}
        out['children'].append({'index': i, 'path': path, 'entropy': e.hex(), 'words': words,
                                'seeds': binds})
    return out


def deposits():
    rows = []
    for seed in SEEDS:
        for net in ('main', 'regtest'):
            d = seedcli._deposit_for_seed(seed, net)
            rows.append({'seed': seed.hex(), 'network': net, 'address': d['address'],
                         'pubkey': d['pubkey'], 'script_pubkey': d['script_pubkey']})
    utxos = [{'txid': 'aa' * 32, 'vout': 1, 'value': 300_000, 'height': 5},
             {'txid': 'bb' * 32, 'vout': 0, 'value': 100_000, 'height': 6}]
    vault = Lock.build(get(), SEEDS[0])
    tx, fee = seedcli.build_spend_of_deposit(SEEDS[1], utxos, vault.script, lambda vs: 3 * vs)
    sweep = {'seed': SEEDS[1].hex(), 'utxos': utxos, 'out_script': vault.scriptpubkey_hex,
             'sat_per_vb': 3, 'fee': fee, 'tx': tx.serialize_with_witness().hex(),
             'txid': tx.txid_hex}
    return rows, sweep


def spends():
    """Assembled spends: default and chosen selections, menu and ladder picks, a pinning nonce,
    and a solved puzzle key -- every input a real withdrawal varies."""
    from pqb.spend import Spend
    rows = []
    funding = {'txid': 'cc' * 32, 'vout': 1, 'amount': 250_000}
    out_spk = bytes.fromhex('0014') + bytes(range(20))
    for ver in SUPPORTED:
        cfg = get(TAG, ver)
        for real in (False, True):
            lk = Lock.build(cfg, SEEDS[1], _elide=not real)
            res = lk._res
            cases = [dict()]
            tl = res['tl']
            custom = [list(range(5, 5 + tl[0])), list(range(40, 40 + tl[1]))]
            hp = {'pin': 1, 'r0': 3, 'r1': 2} if any(L for _v, L in res['hs']) else None
            cases.append(dict(selection=custom, menu_pick={'pin': 1, 0: 2, 1: 3},
                              hash_pick=hp, pin_nonce=123456789012345678))
            key = bytes.fromhex('02' + '11' * 32)
            cases.append(dict(selection=custom, pin_nonce=5, puzzle_keys={'kn0': key}))
            for c in cases:
                sp = Spend.assemble(lk, funding, [(242_000, out_spk)], **c)
                rows.append({'config': TAG, 'version': ver, 'real_puzzles': real,
                             'seed': SEEDS[1].hex(),
                             'funding': funding, 'outputs': [[242_000, out_spk.hex()]],
                             'selection': c.get('selection'),
                             'menu_pick': {str(k): v for k, v in
                                           (c.get('menu_pick') or {}).items()},
                             'hash_pick': c.get('hash_pick'),
                             'pin_nonce': str(c['pin_nonce']) if 'pin_nonce' in c else None,
                             'puzzle_keys': {k: v.hex() for k, v in
                                             (c.get('puzzle_keys') or {}).items()},
                             'tx': sp.raw_hex, 'txid': sp.txid, 'nfound': sp.nfound,
                             'z': sp.sighashes, 'z_cosig': '%064x' % sp._out['z_cosig'],
                             'cosig_sig': sp._out['vals']['cosig_sig'].hex(),
                             'revealed': sorted(v.hex() for v in
                                                sp.revealed_secrets.values())})
    return rows


HERE = os.path.dirname(os.path.abspath(__file__))
# The monorepo root: the TypeScript library is js/ beside pqb/.
JS = os.path.join(HERE, '..', '..', 'js')
# A solved grind directory of a real-puzzle vault (stage*.packet.json, stage*.result.json).
# Packets hold no secret. Set it to pin the TypeScript on real solutions as well as on trials;
# without it the packets come from a fixed seeded vault and carry no solution.
E2E = os.environ.get('PQB_E2E_GRIND_DIR')


def _e2e_stages():
    """[(packet raw dict, solution or None)] per stage."""
    import glob
    if E2E:
        out = []
        for ppath in sorted(glob.glob(os.path.join(E2E, 'stage*.packet.json'))):
            raw = json.load(open(ppath))
            rpath = ppath.replace('.packet.', '.result.')
            sol = json.load(open(rpath))['solution'] if os.path.isfile(rpath) else None
            out.append((raw, sol))
        return out
    from pqb import grind as _g
    from pqb.spend import Spend
    lock = Lock.build(get(), SEEDS[2])
    funding = {'txid': 'ee' * 32, 'vout': 0, 'amount': 300_000, 'network': 'regtest'}
    tx_hex = Spend.assemble(lock, funding, [(291_000, bytes.fromhex('0014') + bytes(20))],
                            oracle=_oracle_none()).raw_hex
    pk = _g.packets_for_lock(lock, tx_hex, pin_nonce=987654321012,
                             prior_selections=[[3, 14, 15, 26, 53, 58, 79, 97]])
    return [(p.raw, None) for p in pk]


def grind():
    """The GPU problem and the digest maths, per stage.

    Per stage: the packet, the problem pqb builds from it, a spread of ordinary trials with the
    digest and sighash the Python computes for each (so the TypeScript is pinned on arbitrary
    points of the search space), and -- from a solved grind directory -- the solved hit line,
    checked through the full HitChecker.
    """
    from pqb import gpu as _gpu
    from pqb import grind as _g
    rows = []
    for k, (raw, sol) in enumerate(_e2e_stages()):
        packet = _g.Packet(raw)
        prob = _gpu.problem_from_packet(packet)
        ck = _gpu.HitChecker(packet, prob)
        nvar = len(ck.variants)
        nmenu = len(ck.variants[0]['points'])
        nenc = 1 if packet['only_33_byte_keys'] else 3
        nlad = 1 << packet['ladder_levels']
        trials = []
        for i in range(12):
            nonce = (i * 7919) % 100000
            var, j = i % nvar, (i * 5) % nmenu
            enc, lad = i % nenc, i % nlad
            z = ck._z_of(nonce)
            d = ck._digest(nonce, var, j, enc, lad, z)
            trials.append({'line': _line_for(packet, nonce, var, j, enc, lad),
                           'nonce': str(nonce), 'variant': var, 'menu_index': j, 'encoding': enc,
                           'ladder': lad, 'z': '%d' % z,
                           'digest': d.hex() if d else None,
                           'der_prefix_bytes': _g.der_prefix_bytes(d) if d else 0,
                           'solves': bool(d and _g.solves(packet, d, z))})
            # the slow canonical path must agree, which is what the TS test also checks
            d2, z2 = _g.evaluate(packet, nonce, var, j, enc, lad, with_z=True)
            assert (d2, z2) == (d, z), (k, i)
        solved = None
        if sol:
            d, z = _g.evaluate(packet, int(sol['nonce']), sol['variant'], sol['menu_index'],
                               sol['encoding'], sol['ladder'], with_z=True)
            solved = {'line': _hit_line(packet, sol), 'digest': d.hex(), 'z': '%d' % z,
                      'der_prefix_bytes': _g.der_prefix_bytes(d),
                      'solves': _g.solves(packet, d, z),
                      'nonce': str(sol['nonce']), 'variant': sol['variant'],
                      'menu_index': sol['menu_index'], 'encoding': sol['encoding'],
                      'ladder': sol['ladder']}
        rows.append({'stage': packet['stage'], 'packet': packet.raw, 'problem': _prob_json(prob),
                     'problem_txt': _gpu.problem_txt(prob), 'trials': trials, 'solved': solved,
                     'geometry': {'variants': nvar, 'menu': nmenu, 'encodings': nenc,
                                  'ladder': nlad}})
    return rows


def export_vectors():
    """Packets the TypeScript must build byte-identically, and the witness plan a solved set
    produces. Built from a seeded PQB vault, funded at a fixed outpoint."""
    from pqb import grind as _g
    cfg = get()
    lock = Lock.build(cfg, SEEDS[0])
    funding = {'txid': 'dd' * 32, 'vout': 0, 'amount': 300_000, 'network': 'regtest'}
    out_spk = bytes.fromhex('0014') + bytes(range(20))
    from pqb.spend import Spend
    tx_hex = Spend.assemble(lock, funding, [(291_000, out_spk)],
                            oracle=_oracle_none()).raw_hex
    rows = []
    sel0 = [3, 9, 17, 22, 40, 55, 61, 70]
    for pin, prior in ((None, []), (12345678901, []), (12345678901, [sel0])):
        pk = _g.packets_for_lock(lock, tx_hex, pin_nonce=pin, prior_selections=prior)
        rows.append({'pin_nonce': None if pin is None else str(pin),
                     'prior_selections': prior,
                     'packets': [{'stage': p['stage'], 'sha256': p.digest, 'raw': p.raw}
                                 for p in pk]})
    return {'config': TAG, 'version': cfg.version, 'seed': SEEDS[0].hex(), 'funding': funding,
            'outputs': [[291_000, out_spk.hex()]], 'tx_template_source': tx_hex, 'cases': rows}


#: a strict-DER 32-byte digest (r: 13 bytes, s: 12 bytes) with its last byte left free
_DER32 = bytes([0x30, 0x1d, 0x02, 0x0d]) + bytes([1] * 13) + bytes([0x02, 0x0c]) + bytes([1] * 12)


def single_filter(export):
    """rules.packet_filter_needed on the export vectors' fully-searchable packets and on
    mutations of them (each must fail closed), and grind.solves on SINGLE-class digests."""
    from pqb import grind as _g
    from pqb import rules as _r
    case = len(export['cases']) - 1
    packets = [p['raw'] for p in export['cases'][case]['packets']]
    pin_off = packets[0]['puzzle_tail']['checksig_offset'] if packets[0]['puzzle_tail'] else 0
    muts = [{}, {'single_class_filter': True}, {'verify_form': True}, {'puzzle_tail': None},
            {'single_class_filter': None}, {'pqb_packet': 2, 'single_class_filter': None,
                                            'puzzle_tail': None}]
    rows = []
    for raw in packets:
        tail = raw.get('puzzle_tail') or {}
        per = list(muts)
        if tail:
            per += [{'puzzle_tail': dict(tail, pubkey='G')},
                    {'puzzle_tail': dict(tail, checksig_offset=tail['checksig_offset'] + 1)},
                    {'puzzle_tail': dict(tail, checksig_offset=str(tail['checksig_offset']))},
                    {'puzzle_tail': dict(tail, result='unread' if tail['result'] == 'dropped'
                                         else 'dropped')},
                    {'puzzle_tail': dict(tail, checksig_offset=pin_off, result='dropped')},
                    {'kind': 'round' if raw['kind'] == 'pinning' else 'pinning'}]
        for m in per:
            got = dict(raw)
            for k, v in m.items():
                if v is None and k != 'puzzle_tail':
                    got.pop(k, None)
                else:
                    got[k] = v
            digests = []
            for ht in (0x01, 0x03, 0x83, 0x23):
                d = _DER32 + bytes([ht])
                digests.append({'digest': d.hex(), 'solves': _g.solves(got, d, 1)})
            rows.append({'stage': raw['stage'], 'set': m,
                         'filter_needed': _r.packet_filter_needed(got), 'digests': digests})
    return {'case': case, 'rows': rows}


def _oracle_none():
    from pqb import oracle as _o
    return _o.active()


def _prob_json(prob):
    out = {}
    for k, v in prob.items():
        if isinstance(v, bytes):
            out[k] = v.hex()
        elif isinstance(v, tuple):
            out[k] = [str(x) for x in v]
        elif isinstance(v, list) and v and isinstance(v[0], list):
            out[k] = [[[str(x) for x in pt] for pt in row] for row in v]
        else:
            out[k] = v
    return out


def _line_for(packet, nonce, var, j, enc, lad):
    from pqb import grind as _g
    if packet['kind'] == 'pinning':
        lt, seq = _g.pin_fields(nonce)
        return '%d %d %d %d %d %d' % (seq, lt, j, var, enc, lad + 1)
    live = packet.get('live_slots') or list(range(packet['table_n']))
    pos = _g.unrank_subset(nonce, len(live), packet['t'])
    return '%s %d %d %d %d' % (','.join(str(x) for x in pos), j, var, enc, lad + 1)


def _hit_line(packet, sol):
    return _line_for(packet, int(sol['nonce']), sol['variant'], sol['menu_index'],
                     sol['encoding'], sol['ladder'])


def main():
    cfg = configs()
    with open(os.path.join(JS, 'src', 'configs.json'), 'w') as f:
        json.dump(cfg, f, indent=1, sort_keys=True)
        f.write('\n')
    with open(os.path.join(HERE, '..', 'src', 'pqb', 'data', 'bip39-english.txt')) as f:
        words = f.read().split()
    with open(os.path.join(JS, 'src', 'bip39-english.json'), 'w') as f:
        json.dump(words, f)
        f.write('\n')
    dep, sweep = deposits()
    exp = export_vectors()
    json.dump({'_note': 'generated by tools/js_vectors.py from the Python reference; do not edit',
               'configs': cfg, 'scripts': scripts(), 'bip85': keys(), 'deposits': dep,
               'sweep': sweep, 'spends': spends(), 'grind': grind(), 'export': exp,
               'single_filter': single_filter(exp),
               'constants': {'min_vault_sats': seedcli.MIN_VAULT_SATS}},
              sys.stdout, indent=1, sort_keys=True)
    sys.stdout.write('\n')


if __name__ == '__main__':
    main()
