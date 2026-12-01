"""The Metal grinder (grinder/metal/) and `pqb grind local`, on this Mac's GPU.

Skipped unless this is an Apple-silicon Mac with the Xcode command-line tools: pqb builds the
grinder into a throwaway cache, then checks it against pqb's own CPU reference on real packets of
every stage kind (pin, round 0, round 1), runs the same known-answer self-test a rented box runs,
imports its hits with `pqb grind gpu-import`, and drives whole grinds through the local driver:
every stage at --partial 2, a round searched to exhaustion (each prefix once, then a re-pin), and
a round interrupted and resumed from its saved ledger.
"""
import io
import json
import math
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

from pqb import fleet, gpu, grind, grinderbin, localgrind, metal
from pqb.errors import PqbError
from pqb.lock import Lock

# a throwaway grinder cache: never the user's real one (nor its learned GPU rates)
os.environ[grinderbin.CACHE_ENV] = tempfile.mkdtemp()

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from test_gpu import _tx_hex  # noqa: E402


def _toolchain():
    if not metal.supported() or not metal.default_dir():
        return False
    return subprocess.run(['xcrun', '--find', 'clang++'], capture_output=True).returncode == 0


HAVE_METAL = _toolchain()
_EXE = []
REAL_LEDGER = fleet.RoundLedger


def exe():
    if not _EXE:
        _EXE.append(metal.binary())
    return _EXE[0]


def _packets(seed=bytes(range(32))):
    lock = Lock.new('PQB', seed=seed)
    return lock, grind.packets_for_lock(lock, _tx_hex(), pin_nonce=987654321012,
                                        prior_selections=[[3, 14, 15, 26, 53, 58, 79, 97]])


def _run(args, timeout=120):
    p = subprocess.run([exe()] + args, capture_output=True, text=True, timeout=timeout)
    if p.returncode != 0:
        raise AssertionError('grinder exit %d: %s' % (p.returncode, p.stderr[-500:]))
    return p.stdout


def _records(out, tag):
    return [json.loads(ln[len(tag):]) for ln in out.splitlines() if ln.startswith(tag)]


class TestNotOnThisMachine(unittest.TestCase):
    def test_a_machine_without_apple_silicon_is_refused_plainly(self):
        with mock.patch.object(metal.sys, 'platform', 'linux'), \
                mock.patch.object(metal.platform, 'machine', lambda: 'x86_64'):
            self.assertFalse(metal.supported())
            with self.assertRaises(PqbError) as e:
                metal.require()
        self.assertIn('Apple-silicon Mac', str(e.exception))
        self.assertIn('pqb cloud grind', str(e.exception))

    def test_the_cuda_digest_does_not_cover_the_metal_sources(self):
        # the shipped CUDA binary is pinned to a digest of grinder/*.cu|*.cuh only
        d = fleet.default_grinder_dir()
        if not d:
            self.skipTest('no grinder/ in this checkout')
        self.assertFalse(any(n.startswith('metal') for n in fleet.grinder_sources(d)))
        self.assertIn(grinderbin.source_digest(fleet.grinder_sources(d)), grinderbin.PREBUILT)


@unittest.skipUnless(HAVE_METAL, 'needs an Apple-silicon Mac with the Xcode command-line tools')
class TestMetalGrinder(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lock, cls.packets = _packets()

    def test_build_is_cached_by_source_digest(self):
        path = exe()
        self.assertTrue(path.startswith(os.environ[grinderbin.CACHE_ENV]))
        self.assertEqual(metal.binary(), path)                        # no second build
        self.assertTrue(metal.device(path).startswith('Apple'))

    def test_known_answer_self_test(self):
        self.assertTrue(metal.self_test(exe()))

    def _hits_by_nonce(self, packet, prob, gate, lines):
        by = {}
        for ln in lines:
            nonce, var, j, enc, lad = gpu.parse_hit(packet, ln)
            by.setdefault(nonce, set()).add((var, j, enc, lad))
        return by

    def _expected_at(self, ck, packet, nonce):
        """Every (variant, menu index, encoding, ladder) of `nonce` that passes the gate, from
        pqb's own arithmetic."""
        want, z = set(), ck._z_of(nonce)
        for var, v in enumerate(ck.variants):
            for j in range(len(v['points'])):
                for enc in range(3):
                    for lad in range(1 << packet['ladder_levels']):
                        d = ck._digest(nonce, var, j, enc, lad, z)
                        if d is not None and (int.from_bytes(d[:4], 'big') >> ck.shift) == ck.want:
                            want.add((var, j, enc, lad))
        return want

    def test_every_stage_kind_matches_the_cpu_reference(self):
        """At an 8-bit gate, every z-block the GPU visits reports hits; for a sample of them the
        GPU's hits are exactly the ones pqb computes, and a few go through grind.evaluate."""
        gate = 8
        for p in self.packets:
            with self.subTest(stage=p['stage']), tempfile.TemporaryDirectory() as d:
                prob = gpu.problem_from_packet(p, gate_bits=gate)
                path = gpu.write_problem(prob, os.path.join(d, 'P.json'))
                hits = os.path.join(d, 'h.txt')
                args = ['--problem', path, '--hits', hits, '--seconds', '3']
                if p['kind'] == 'round':
                    total = math.comb(prob['n_slots'] - 1, prob['t'] - 1)
                    r = random.Random(p['stage']).randrange(total - 40)
                    with open(os.path.join(d, 'q.txt'), 'w') as f:
                        f.write('0 4\n%d %d\n%d %d\n' % (r, r + 30, total - 4, total))
                    args += ['--queue', os.path.join(d, 'q.txt')]
                out = _run(args)
                self.assertTrue(_records(out, '@batch'))
                with open(hits) as f:
                    lines = [ln.strip() for ln in f if ln.strip()]
                ck = gpu.HitChecker(p, prob, gate_bits=gate, canonical_first=5)
                for ln in lines[:: max(1, len(lines) // 50)]:
                    ck.check(ln)                       # the first 5 also via grind.evaluate
                by = self._hits_by_nonce(p, prob, gate, lines)
                rng = random.Random(1)
                for nonce in rng.sample(sorted(by), min(12, len(by))):
                    self.assertEqual(by[nonce], self._expected_at(ck, p, nonce), nonce)
                if p['kind'] == 'pinning':             # z-blocks: real nSequence x nLockTime
                    zb = sum(b['z'] for b in _records(out, '@batch'))
                    want = zb * p['tries_per_nonce'] / 2.0 ** gate
                    self.assertLess(abs(len(lines) - want), 5 * math.sqrt(want) + 5)

    def test_queue_done_each_range_once_and_a_restart_skips_done(self):
        p = self.packets[1]
        gate = max(1, int(math.log2(p['tries_per_nonce'] / 24.0)))
        with tempfile.TemporaryDirectory() as d:
            prob = gpu.problem_from_packet(p, gate_bits=gate)
            path = gpu.write_problem(prob, os.path.join(d, 'P.json'))
            n, t = prob['n_slots'], prob['t']
            total = math.comb(n - 1, t - 1)
            q, done = os.path.join(d, 'q.txt'), os.path.join(d, 'd.txt')
            with open(q, 'w') as f:
                f.write('0 3\n%d %d\n' % (total - 6, total))
            args = ['--problem', path, '--queue', q, '--done', done, '--seconds', '2.5']
            out = _run(args + ['--hits', os.path.join(d, 'a.txt')])
            self.assertEqual(_records(out, '@space'), [{'prefixes': total}])
            led = fleet.RoundLedger(n, t)
            got = sorted((b['lo'], b['hi']) for b in _records(out, '@batch'))
            self.assertEqual(sum(b['z'] for b in _records(out, '@batch')),
                             led.z_at(3) - led.z_at(0) + led.z_at(total) - led.z_at(total - 6))
            for (a, b), (c, _e) in zip(got, got[1:]):
                self.assertLessEqual(b, c)                     # no prefix twice
            with open(os.path.join(d, 'a.txt')) as f:
                seen = {tuple(int(x) for x in ln.split()[0].split(',')) for ln in f if ln.strip()}
            want = set()
            for lo, hi in ((0, 3), (total - 6, total)):
                for r in range(lo, hi):
                    pre = grind.unrank_subset(r, n - 1, t - 1)
                    want |= {tuple(pre + [x]) for x in range(pre[-1] + 1, n)}
            self.assertEqual(seen, want)
            with open(q, 'a') as f:                            # 0..2 done: only 3..5 is new
                f.write('0 6\n')
            out = _run(args + ['--hits', os.path.join(d, 'b.txt')])
            self.assertEqual(sorted((b['lo'], b['hi']) for b in _records(out, '@batch')),
                             [(3, 6)])

    def test_partial_hits_are_accepted_by_gpu_import(self):
        from pqb import cli
        for p in self.packets:
            with self.subTest(stage=p['stage']), tempfile.TemporaryDirectory() as d:
                ppath = os.path.join(d, 'stage%d.packet.json' % p['stage'])
                p.save(ppath)
                prob = gpu.problem_from_packet(p)
                path = gpu.write_problem(prob, os.path.join(d, 'P.json'))
                hits = os.path.join(d, 'hits.txt')
                args = ['--problem', path, '--hits', hits, '--seconds', '3']
                if p['kind'] == 'round':
                    total = math.comb(prob['n_slots'] - 1, prob['t'] - 1)
                    with open(os.path.join(d, 'q.txt'), 'w') as f:
                        f.write('%d %d\n' % (total // 3, total))
                    args += ['--queue', os.path.join(d, 'q.txt')]
                _run(args)
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = cli.main(['--vault', os.path.join(d, 'no-vault'), 'grind',
                                   'gpu-import', ppath, hits, '--partial', '2', '--out', d])
                self.assertEqual(rc, 0, buf.getvalue())
                res = grind.load_result(os.path.join(d, 'stage%d.result.json' % p['stage']))
                out = grind.verify(self.lock, p, res)
                self.assertEqual(out['digest'][:6], '301d02')

    def test_bench_reports_every_track(self):
        got, name = metal.bench(exe(), seconds=1.5)
        self.assertEqual(sorted(got), ['pin', 'round0', 'round1'])
        self.assertTrue(all(r > 1e6 for r in got.values()), got)
        self.assertEqual(metal.known_rates(name) and sorted(metal.known_rates(name)),
                         ['pin', 'round0', 'round1'])


@unittest.skipUnless(HAVE_METAL, 'needs an Apple-silicon Mac with the Xcode command-line tools')
class TestLocalDriver(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.log = []

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def _stage0(self, lock):
        p0 = grind.packets_for_lock(lock, _tx_hex())[0]
        p0.save(os.path.join(self.d, 'stage0.packet.json'))

    def test_partial_two_runs_every_stage_in_order(self):
        lock = Lock.new('PQB')
        self._stage0(lock)
        rep = localgrind.run(lock, self.d, exe(), partial=2, log=self.log.append)
        self.assertEqual(rep['outcome'], 'solved', self.log)
        self.assertEqual([s['stage'] for s in rep['stages']], [0, 1, 2])
        plan = grind.witness_plan(lock, self.d, require_full=False)
        self.assertTrue(plan['complete'])
        self.assertFalse(grind.witness_plan(lock, self.d, require_full=True))   # partial only
        self.assertEqual(localgrind.run(lock, self.d, exe(), partial=2)['outcome'],
                         'already solved')

    def _round(self, prefixes_z):
        """The round-0 packet of a fixed lock, and a RoundLedger factory cut down to the last
        prefix ranks worth about `prefixes_z` subsets."""
        lock, packets = _packets()
        p = packets[1]
        made = []
        real = REAL_LEDGER

        def small(n, t, chunks=fleet.CHUNKS, window=None):
            full = real(n, t, chunks=1)
            top = full.prefixes
            lo = full._rank_at_z(full.z_at(top) - prefixes_z)
            led = real(n, t, chunks=16, window=(lo, top))
            made.append(led)
            return led
        return lock, p, small, made

    def test_an_empty_round_is_searched_once_then_repinned(self):
        lock, p, small, made = self._round(3000)
        seq = [(1, p)]
        ran, repins = [], []
        rec = REAL_LEDGER.record

        def record(led, iid, g, lo, hi):
            ran.append((lo, hi))
            return rec(led, iid, g, lo, hi)

        with mock.patch.object(fleet, 'RoundLedger', small), \
                mock.patch.object(REAL_LEDGER, 'record', record), \
                mock.patch.object(fleet, 'next_stage',
                                  lambda lock, d, require_full=True:
                                  seq.pop(0) if seq else (None, None)), \
                mock.patch.object(fleet, 'repin', lambda d, s, why: repins.append(
                    (s, made[0].exhausted(), made[0].coverage(), why)) or d):
            rep = localgrind.run(lock, self.d, exe(), log=self.log.append)
        led = made[0]
        self.assertEqual(rep['repins'], 1)
        self.assertEqual(rep['stages'][0]['outcome'], 'exhausted')
        self.assertEqual(repins[0][:3], (1, True, 1.0))
        self.assertIn('each once', repins[0][3])
        ran.sort()
        for (a, b), (c, _e) in zip(ran, ran[1:]):
            self.assertLessEqual(b, c)                         # no prefix searched twice
        self.assertEqual((ran[0][0], ran[-1][1]), (led.bounds[0], led.bounds[-1]))
        self.assertEqual(sum(led.z_at(b) - led.z_at(a) for a, b in ran), led.space)

    def test_an_interrupted_round_resumes_where_it_stopped(self):
        lock, p, small, made = self._round(4000000)
        ran = []
        rec = REAL_LEDGER.record

        def record(led, iid, g, lo, hi):
            ran.append((len(made), lo, hi))
            return rec(led, iid, g, lo, hi)

        def ctrl_c(msg):                  # Ctrl-C once some of the round is credited
            m = re.search(r'([0-9.]+)% of space searched', msg)
            if m and float(m.group(1)) > 0:
                raise KeyboardInterrupt

        once = lambda lock, d, require_full=True: (1, p)          # noqa: E731
        with mock.patch.object(fleet, 'RoundLedger', small), \
                mock.patch.object(REAL_LEDGER, 'record', record), \
                mock.patch.object(fleet, 'next_stage', once):
            with self.assertRaises(KeyboardInterrupt):
                localgrind.run(lock, self.d, exe(), log=ctrl_c, status_s=0.3)
            first = made[0].coverage()
            self.assertGreater(first, 0)
            self.assertLess(first, 1)
            self.assertAlmostEqual(fleet.saved_coverage(self.d, p), first)
        seq, launches, real_launch = [(1, p)], [], localgrind._launch

        def launch(*a, **k):
            launches.append(1)
            return real_launch(*a, **k)
        with mock.patch.object(fleet, 'RoundLedger', small), \
                mock.patch.object(REAL_LEDGER, 'record', record), \
                mock.patch.object(fleet, 'next_stage',
                                  lambda lock, d, require_full=True:
                                  seq.pop(0) if seq else (None, None)), \
                mock.patch.object(fleet, 'repin', lambda d, s, why: d), \
                mock.patch.object(localgrind, 'RESTART_S', 1.5), \
                mock.patch.object(localgrind, '_launch', launch):   # restarting on the way
            rep = localgrind.run(lock, self.d, exe(), log=self.log.append)
        self.assertEqual(rep['repins'], 1)
        self.assertGreater(len(launches), 1)
        led = made[1]
        self.assertTrue(any('resuming' in m for m in self.log), self.log)
        runs = [sorted((lo, hi) for k, lo, hi in ran if k == i) for i in (1, 2)]
        both = sorted(runs[0] + runs[1])
        for (a, b), (c, _e) in zip(both, both[1:]):
            self.assertLessEqual(b, c)                         # the second run repeats nothing
        self.assertEqual(sum(led.z_at(b) - led.z_at(a) for a, b in runs[1]),
                         round(led.space * (1 - first)))
        self.assertEqual(fleet.saved_coverage(self.d, p), 0.0)  # dropped at the re-pin


if __name__ == '__main__':
    unittest.main()
