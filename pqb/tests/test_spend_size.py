"""The worst-case spend size `Spend.vsize_bound` gives the fee estimate.

A grind's fee is fixed before its witness exists, so the fee is priced on an upper bound: a
stand-in spend plus each variable scriptSig slot's worst case, derived from the built lock.
These tests hold every real spend under that bound -- random selections, pin nonces, menu
picks, key encodings and output types, plus one constructed worst case per lock -- and trip if
a slot outside the bound's rules ever varies in size.
"""
import hashlib
import random
import unittest

import coincurve

from pqb import _research  # noqa: F401
from pqb.grind import PIN_NONCE_SPACE, encodings, stages_from_lock
from pqb.lock import Lock
from pqb.spend import Spend

import l1gen

N_LOCKS, N_SPENDS = 12, 8
#: the bound may overshoot the constructed worst case by at most this much (vB). In v1 it is
#: exact (0): the deepest selection's indices already take two bytes, which is also what the
#: consensus stack limit allows. Untightened menu indices would add 4.
MAX_WORST_SLACK = 2
#: the first funding tag whose stand-in spend has a 70-byte co-signature (v1 with pick2)
SHORT_COSIG_HINT = 85


def _seed(tag):
    return hashlib.sha256(b'pqb size bound: ' + tag).digest()


def _funding(tag):
    return {'txid': hashlib.sha256(b'fund' + tag).hexdigest(), 'vout': 0, 'amount': 50000}


def _key_slots(lock):
    return {('knpin' if s.index == 0 else 'kn%d' % (s.index - 1)): s.only_33
            for s in stages_from_lock(lock)}


def _push_lengths(sp):
    vals = sp._out['vals']
    return {s: len(l1gen.push_data(vals[s])) for s in sp.lock._res['slots']}


def _spend(lock, fund, outputs, kw, keys_long):
    """Assemble with real stage keys; `keys_long` picks the 65-byte encoding where allowed."""
    vals = Spend.assemble(lock, fund, outputs, **kw)._out['vals']
    keys = {}
    for s, only33 in _key_slots(lock).items():
        enc = encodings(coincurve.PublicKey(vals[s]), only33)
        keys[s] = enc[-1] if keys_long(s) else enc[0]
    return Spend.assemble(lock, fund, outputs, puzzle_keys=keys, **kw)


def _worst_case(lock, fund, outputs):
    """Deepest selection, pick 0 everywhere, 65-byte keys where allowed, a 72-byte co-signature."""
    res = lock._res
    t = res['params']['t_list']
    pick = {r: 0 for r, mm in enumerate(res['rmenu']) if mm is not None}
    if res['params']['gates']:
        pick['pin'] = 0
    for nonce in range(400):
        sp = _spend(lock, fund, outputs,
                    dict(selection=[list(range(t[0])), list(range(t[0], t[0] + t[1]))],
                         pin_nonce=nonce, menu_pick=pick), lambda s: True)
        if res.get('cosig') is None or len(sp._out['vals']['cosig_sig']) == 72:
            return sp
    raise AssertionError('no 72-byte co-signature in 400 pin nonces')


def _spk(rng):
    return rng.choice([
        b'\x00\x14' + rng.randbytes(20),                            # P2WPKH
        b'\x51\x20' + rng.randbytes(32),                            # P2TR
        b'\x00\x20' + rng.randbytes(32),                            # P2WSH
        b'\x76\xa9\x14' + rng.randbytes(20) + b'\x88\xac'])        # P2PKH


class TestSpendSizeBound(unittest.TestCase):

    def _check(self, lock, probe, sp, worst, bound):
        self.assertLessEqual(sp.vsize, bound)
        for s, n in _push_lengths(sp).items():
            if s in worst:
                self.assertLessEqual(n, worst[s], s)

    def test_random_and_worst_spends_stay_under_the_bound(self):
        rng = random.Random(20261114)
        worst_slack, total_saving = [], 0
        for li in range(N_LOCKS):
            tag = b'%d' % li
            lock = Lock.new('PQB', seed=_seed(tag))
            res = lock._res
            p = res['params']
            n, t = p['n'], p['t_list']
            fund = _funding(tag)
            spk = _spk(rng)
            probe = Spend.assemble(lock, fund, [(48000, spk)])
            bound = Spend.vsize_bound(lock, probe)
            worst = Spend.worst_push_lengths(lock, probe)
            total_saving += probe.vsize + 32 * (p['R'] + 1) + 1 - bound
            fixed = {}                     # slot -> the push lengths seen, for slots not bounded
            for k in range(N_SPENDS):
                s0 = sorted(rng.sample(range(n), t[0]))
                s1 = sorted(rng.sample([j for j in range(n) if j not in s0], t[1]))
                pick = {r: rng.randrange(len(mm['sigs'])) for r, mm in enumerate(res['rmenu'])
                        if mm is not None}
                if p['gates']:
                    pick['pin'] = rng.randrange(len(res['menu']['sigs']))
                kw = dict(selection=[s0, s1], pin_nonce=rng.randrange(PIN_NONCE_SPACE),
                          menu_pick=pick)
                long_ = rng.random() < .7
                outputs = [(48000 - rng.randrange(5000), spk)]   # the fee does not change size
                sp = _spend(lock, fund, outputs, kw, lambda s: long_ or rng.random() < .5)
                self._check(lock, probe, sp, worst, bound)
                for s, ln in _push_lengths(sp).items():
                    if s not in worst:
                        fixed.setdefault(s, set()).add(ln)
            sp = _worst_case(lock, fund, [(47000, spk)])
            self._check(lock, probe, sp, worst, bound)
            worst_slack.append(bound - sp.vsize)
            for s, ln in _push_lengths(sp).items():
                if s not in worst:
                    fixed.setdefault(s, set()).add(ln)
            # tripwire: a slot the bound does not cover must never change size. A new witness item
            # of variable size needs a rule in `Spend.worst_push_lengths`.
            probe_len = _push_lengths(probe)
            for s, seen in fixed.items():
                self.assertEqual(seen, {probe_len[s]},
                                 'slot %s varies in size but has no worst-case rule' % s)
        self.assertLessEqual(max(worst_slack), MAX_WORST_SLACK, worst_slack)
        # the derived bound beats the old pad of 32 * (R + 1) + 1 vB on every lock
        self.assertGreater(total_saving, 0)

    def test_short_cosig_probe(self):
        """A probe whose co-signature is 70 bytes: a constant pad of 32 * R + 3 + 1 = 68 vB (the
        65-byte keys plus one byte of co-signature) falls short here; the bound does not."""
        lock = Lock.new('PQB', seed=_seed(b'short cosig'))
        out = [(48000, bytes.fromhex('0014' + '00' * 20))]
        # ~1 funding in 500 gives a co-signature this short. Start at the one that does for the
        # current script; a construction change only makes the scan longer.
        for i in range(SHORT_COSIG_HINT, SHORT_COSIG_HINT + 5000):
            fund = _funding(b'%d' % i)
            probe = Spend.assemble(lock, fund, out)
            if len(probe._out['vals']['cosig_sig']) <= 70:
                break
        self.assertLessEqual(len(probe._out['vals']['cosig_sig']), 70)
        bound = Spend.vsize_bound(lock, probe)
        sp = _worst_case(lock, fund, out)
        self.assertLessEqual(sp.vsize, bound)
        R = lock._res['params']['R']
        self.assertGreater(sp.vsize, probe.vsize + 32 * R + 3 + 1)

    def test_untightened_bound_is_looser(self):
        lock = Lock.new('PQB', seed=_seed(b'0'))
        probe = Spend.assemble(lock, _funding(b'0'), [(48000, bytes.fromhex('0014' + '00' * 20))])
        self.assertGreaterEqual(Spend.vsize_bound(lock, probe, tighten_menu=False),
                                Spend.vsize_bound(lock, probe))


if __name__ == '__main__':
    unittest.main()
