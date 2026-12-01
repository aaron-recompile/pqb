"""The GPU grinder on a real packet. Skipped unless a grinder is available.

Set PQB_GPU_GRINDER to a built grinder binary and PQB_GPU_CANDIDATE to its kernel directory
(for example the repository's grinder/, built with nvcc). The grinder searches a real pqb packet
at a 24-bit gate; every hit is re-derived here from the packet, and the best one is verified by
the vault's own scalars.
"""
import json
import math
import os
import random
import subprocess
import tempfile
import time
import unittest

from pqb import gpu, grind
from pqb.lock import Lock

GRINDER = os.environ.get('PQB_GPU_GRINDER')
CANDIDATE = os.environ.get('PQB_GPU_CANDIDATE')


@unittest.skipUnless(GRINDER and CANDIDATE, 'set PQB_GPU_GRINDER and PQB_GPU_CANDIDATE')
class TestGpuGrinderOnARealPacket(unittest.TestCase):
    def _grind(self, packet, seconds=6):
        with tempfile.TemporaryDirectory() as d:
            prob = gpu.problem_from_packet(packet)
            path = gpu.write_problem(prob, os.path.join(d, 'P.json'))
            hits = os.path.join(d, 'hits.txt')
            out = subprocess.run([GRINDER, '--problem', path, '--hits', hits, '--seconds',
                                  str(seconds), '--candidate-dir', CANDIDATE],
                                 capture_output=True, text=True, timeout=seconds + 60)
            self.assertEqual(out.returncode, 0, out.stderr)
            done = [ln for ln in out.stdout.splitlines() if ln.startswith('@done')][-1]
            zblocks = json.loads(done[len('@done'):])['zblocks']
            best, stats = gpu.import_hits(packet, hits)
        return zblocks, best, stats

    def test_every_stage(self):
        lock = Lock.new('PQB')
        tx = _tx_hex()
        packets = grind.packets_for_lock(lock, tx, pin_nonce=987654321012,
                                         prior_selections=[[3, 14, 15, 26, 53, 58, 79, 97]])
        for p in packets:
            with self.subTest(stage=p['stage']):
                zblocks, best, stats = self._grind(p)
                # hits are what 24 bits predict: a grinder that silently drops trials fails here
                want = zblocks * p['tries_per_nonce'] / 2.0 ** 24
                self.assertLess(abs(stats['checked'] - want), 5 * math.sqrt(want) + 5,
                                '%d hits, %.0f expected' % (stats['checked'], want))
                self.assertGreater(stats['checked'], 0)
                self.assertGreaterEqual(best.der_bytes, 3)
                result = {'packet_sha256': p.digest, 'stage': p['stage'],
                          'solution': best.as_dict()}
                out = grind.verify(lock, p, result)
                self.assertEqual(out['digest'], best.digest.hex())


@unittest.skipUnless(GRINDER and CANDIDATE, 'set PQB_GPU_GRINDER and PQB_GPU_CANDIDATE')
class TestGpuGrinderDeterministicRounds(unittest.TestCase):
    """--queue/--done: the round stages search exactly the queued prefix-rank ranges, once.

    A low gate makes nearly every subset report hits, so the subsets the hits name are the
    subsets the kernels visited: they must be exactly the queued ranges' subsets, which checks
    the GPU's unranking against pqb.grind.unrank_subset at the edges and at random ranks."""

    @classmethod
    def setUpClass(cls):
        lock = Lock.new('PQB', seed=bytes(range(32)))
        cls.packets = [p for p in grind.packets_for_lock(
            lock, _tx_hex(), pin_nonce=987654321012,
            prior_selections=[[3, 14, 15, 26, 53, 58, 79, 97]]) if p['kind'] == 'round']

    def _setup(self, d, packet):
        # ~24+ hits per z-block: P(a visited subset reports none) < e^-24
        gate = max(1, int(math.log2(packet['tries_per_nonce'] / 24.0)))
        prob = gpu.problem_from_packet(packet, gate_bits=gate)
        path = gpu.write_problem(prob, os.path.join(d, 'P.json'))
        return prob, gate, path

    def _run(self, d, path, tag, seconds=2.5, append=None):
        hits = os.path.join(d, 'hits.%s.txt' % tag)
        cmd = [GRINDER, '--problem', path, '--hits', hits, '--seconds', str(seconds),
               '--candidate-dir', CANDIDATE, '--queue', os.path.join(d, 'q.txt'),
               '--done', os.path.join(d, 'done.txt')]
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        if append:
            for delay, text in append:      # a controller appending while the grinder runs
                time.sleep(delay)
                with open(os.path.join(d, 'q.txt'), 'a') as f:
                    f.write(text)
        out, err = p.communicate(timeout=seconds + 60)
        self.assertEqual(p.returncode, 0, err)
        lines = out.splitlines()
        space = [json.loads(ln[len('@space'):]) for ln in lines if ln.startswith('@space')]
        batches = [json.loads(ln[len('@batch'):]) for ln in lines if ln.startswith('@batch')]
        with open(hits) as f:
            got = [ln.strip() for ln in f if ln.strip()]
        return space, batches, got

    @staticmethod
    def _expected(prob, ranges):
        n, t = prob['n_slots'], prob['t']
        want = set()
        for lo, hi in ranges:
            for r in range(lo, hi):
                pre = grind.unrank_subset(r, n - 1, t - 1)
                for last in range(pre[-1] + 1, n):
                    want.add(tuple(pre + [last]))
        return want

    def _check(self, packet, prob, gate, ranges, batches, hits):
        want = self._expected(prob, ranges)
        self.assertEqual(sum(b['z'] for b in batches), len(want))
        for b in batches:                    # every batch lies inside one queued range
            self.assertTrue(any(lo <= b['lo'] < b['hi'] <= hi for lo, hi in ranges), b)
        seen = set(tuple(int(x) for x in ln.split()[0].split(',')) for ln in hits)
        self.assertEqual(seen, want)
        ck = gpu.HitChecker(packet, prob, gate_bits=gate, canonical_first=3)
        for ln in hits[:: max(1, len(hits) // 40)]:
            ck.check(ln)

    def test_queue_done_and_append(self):
        for packet in self.packets:
            with self.subTest(stage=packet['stage']), tempfile.TemporaryDirectory() as d:
                prob, gate, path = self._setup(d, packet)
                total = math.comb(prob['n_slots'] - 1, prob['t'] - 1)
                rng = random.Random(packet['stage'])
                mids = [(r, r + 2) for r in sorted(rng.randrange(total - 2) for _ in range(4))]
                first = [(0, 3), (total - 6, total)] + mids     # both edges of the rank space
                with open(os.path.join(d, 'q.txt'), 'w') as f:
                    f.write(''.join('%d %d\n' % r for r in first))
                space, batches, hits = self._run(d, path, 'a')
                self.assertEqual(space, [{'prefixes': total}])
                self._check(packet, prob, gate, first, batches, hits)
                with open(os.path.join(d, 'done.txt')) as f:
                    done = sorted(tuple(map(int, ln.split())) for ln in f)
                self.assertEqual(done, sorted((b['lo'], b['hi']) for b in batches))

                # a restart reads the whole queue again and skips what done.txt records; a
                # range the controller appends mid-run (written in two pieces) is picked up
                late = (total // 2, total // 2 + 3)
                again = (0, 5)                                   # 0..2 already done
                with open(os.path.join(d, 'q.txt'), 'a') as f:
                    f.write('%d %d\n' % again)
                _s, batches, hits = self._run(
                    d, path, 'b', seconds=4,
                    append=[(1.5, '%d ' % late[0]), (0.5, '%d\n' % late[1])])
                self._check(packet, prob, gate, [(3, 5), late], batches, hits)


def _tx_hex():
    from test_framework.messages import CTransaction, CTxIn, CTxOut, COutPoint, CTxInWitness
    tx = CTransaction()
    tx.version = 2
    tx.vin.append(CTxIn(COutPoint(int('11' * 32, 16), 0), b'', 0xFFFFFFFF))
    tx.vout.append(CTxOut(90000, bytes.fromhex('0014' + '11' * 20)))
    tx.wit.vtxinwit = [CTxInWitness()]
    return tx.serialize().hex()


if __name__ == '__main__':
    unittest.main()
