"""The repo reproduces the frozen research artefacts, byte for byte.

pqb vendors the research generators rather than reimplementing them, so the published
sha256 of every configuration has to come back out unchanged -- including after the one declared
patch that threads a caller-supplied seed through the key material.
"""
import io
import os
import subprocess
import sys
import unittest

import pqb
from pqb import _research  # noqa: F401
from pqb.configs import all_configs, get
from pqb.lock import Lock
from pqb.oracle import active

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SLOW = os.environ.get('PQB_SLOW_TESTS') == '1'


class TestPublishedArtefacts(unittest.TestCase):
    def test_every_config_rebuilds_to_its_published_sha256(self):
        """The generator still emits the exact bytes the research published."""
        for c in all_configs():
            with self.subTest(config=c.tag):
                lock = Lock.reproduce(c)
                self.assertEqual(lock.sha256, c.frozen_sha256)

    def test_geometry_matches_bitcoin_cores_own_measurements(self):
        """Opcodes, bytes and peak stack, against the golden Core itself produced."""
        for c in all_configs():
            with self.subTest(config=c.tag):
                lock = Lock.reproduce(c)
                self.assertEqual(lock.opcodes, c.script['opcodes'])
                self.assertEqual(len(lock.script), c.script['bytes'])
                self.assertEqual(lock.peak_stack, c.script['peak_stack'])

    def test_the_shipped_script_is_inside_the_consensus_caps(self):
        for c in all_configs():
            with self.subTest(config=c.tag):
                self.assertLessEqual(c.script['opcodes'], 201)
                self.assertLessEqual(c.script['bytes'], 10000)
                self.assertLessEqual(c.script['peak_stack'], 1000)

    def test_the_shipped_configuration_clears_nist_category_1(self):
        for c in all_configs():
            with self.subTest(config=c.tag):
                self.assertGreaterEqual(c.security['grover_bits'], 64.0)


class TestRegression(unittest.TestCase):
    """The research regression itself, run from the vendored copy."""

    def _run(self, *args):
        import n1_regress
        argv, out = sys.argv, io.StringIO()
        stdout = sys.stdout
        try:
            sys.argv = ['n1_regress'] + list(args)
            sys.stdout = out
            rc = n1_regress.main()
        finally:
            sys.argv, sys.stdout = argv, stdout
        return rc, out.getvalue()

    def test_fast_regression_passes(self):
        rc, text = self._run('--fast')
        self.assertEqual(rc, 0, text[-3000:])
        self.assertIn('PASS  24 rows, 0 checks failed', text)

    @unittest.skipUnless(SLOW, 'set PQB_SLOW_TESTS=1 (about 10 minutes, needs lab/sxlab)')
    def test_full_regression_through_core(self):
        if not active().can_verify_script:
            self.skipTest('no linked consensus oracle')
        rc, text = self._run()
        self.assertEqual(rc, 0, text[-3000:])
        self.assertIn('PASS  24 rows, 0 checks failed', text)


class TestVendoring(unittest.TestCase):
    """The vendored copies are still the mechanical transform of the originals."""

    def test_manifest_lists_every_vendored_file(self):
        path = os.path.join(ROOT, 'src', 'pqb', '_research', 'MANIFEST.tsv')
        rows = [ln.split('\t') for ln in open(path).read().splitlines() if not ln.startswith('#')]
        self.assertGreaterEqual(len(rows), 30)
        for src, dst, sha in rows:
            self.assertEqual(len(sha), 64, src)
            self.assertTrue(os.path.exists(os.path.join(ROOT, dst)), dst)

    def test_vendor_check_reproduces_the_tree(self):
        tree = os.environ.get('PQB_RESEARCH_TREE')
        if not tree or not os.path.isdir(tree):
            self.skipTest('set PQB_RESEARCH_TREE to the research tree to re-derive _research/')
        r = subprocess.run([sys.executable, os.path.join(ROOT, 'tools', 'vendor.py'),
                            '--from', tree, '--check'], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_published_numbers_re_derive(self):
        r = subprocess.run([sys.executable, os.path.join(ROOT, 'tools', 'freeze_published.py'),
                            '--check'], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


class TestSeeding(unittest.TestCase):
    """The one declared patch: caller-supplied key material, inert in frozen mode."""

    def test_a_seed_changes_the_script_but_not_its_cost(self):
        for tag in (pqb.TAG,):
            with self.subTest(config=tag):
                frozen = Lock.reproduce(get(tag))
                a = Lock.new(tag)
                b = Lock.new(tag)
                self.assertNotEqual(a.sha256, frozen.sha256)
                self.assertNotEqual(a.sha256, b.sha256)
                # identical geometry, which is why every published number carries over
                for lock in (a, b):
                    self.assertEqual(lock.opcodes, frozen.opcodes)
                    self.assertEqual(len(lock.script), len(frozen.script))
                    self.assertEqual(lock.peak_stack, frozen.peak_stack)

    def test_every_secret_actually_changes(self):
        frozen = Lock.reproduce(get('PQB'))
        seeded = Lock.new('PQB')
        self.assertNotEqual(seeded._res['wit'][0][0], frozen._res['wit'][0][0])
        self.assertNotEqual(seeded._res['menu']['sigs'][0], frozen._res['menu']['sigs'][0])
        self.assertNotEqual(seeded._res['comm'][0][0], frozen._res['comm'][0][0])
        # dummy signature table is script data, not a secret
        self.assertEqual(seeded._res['dsig'][0][0], frozen._res['dsig'][0][0])

    def test_the_same_seed_rebuilds_the_same_script(self):
        seed = bytes(range(32))
        self.assertEqual(Lock.build(get('PQB'), seed).sha256,
                         Lock.build(get('PQB'), seed).sha256)

    def test_a_public_seed_lock_refuses_to_be_built_by_accident(self):
        with self.assertRaises(pqb.PublicSeed):
            Lock.build(get('PQB'), None)

    def test_a_short_seed_is_refused(self):
        with self.assertRaises(ValueError):
            Lock.new('PQB', seed=b'too short')

    def test_merged_rows_cannot_be_seeded(self):
        with self.assertRaises(pqb.ConfigError):
            Lock.new('M1a')


if __name__ == '__main__':
    unittest.main()
