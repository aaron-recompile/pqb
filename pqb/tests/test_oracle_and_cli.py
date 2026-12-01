"""The consensus oracles, and a smoke test for every CLI verb that needs no node.

When `lab/sxlab` is not built, pqb computes the legacy sighash in Python -- the most
security-critical serialiser in the construction. Whenever the linked oracle is available, the
two are diffed on a real full-scale script.
"""
import io
import json
import os
import stat
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

import pqb
from pqb import cli, oracle
from pqb.configs import get
from pqb.lock import Lock


class TestOracle(unittest.TestCase):
    def test_python_and_core_agree(self):
        cc = oracle.cross_check()
        if not cc['available']:
            self.skipTest(cc['reason'])
        self.assertTrue(cc['sighash_match'],
                        'python %s != core %s' % (cc['sighash_python'], cc['sighash_core']))
        self.assertTrue(cc['opcount_match'],
                        'python %s != core %s' % (cc['opcount_python'], cc['opcount_core']))

    def test_the_python_opcount_matches_the_generator_model(self):
        lock = Lock.reproduce(get())
        self.assertEqual(oracle.core_opcount(lock.script)['total_opcount'], lock.opcodes)

    def test_a_python_only_oracle_admits_it_cannot_verify(self):
        o = oracle.Oracle(sxlab=None, t03lab=None)
        self.assertEqual(o.level, 'python')
        self.assertFalse(o.can_verify_script)
        out = o.verify_job({'cmd': 'verify'})
        self.assertIsNone(out['ok'])
        self.assertIn('no consensus oracle', out['error'])

    def test_platform_tags(self):
        self.assertEqual(oracle.platform_tag('Darwin', 'arm64'), 'darwin-arm64')
        self.assertEqual(oracle.platform_tag('Darwin', 'x86_64'), 'darwin-x86_64')
        self.assertEqual(oracle.platform_tag('Linux', 'aarch64'), 'linux-aarch64')
        self.assertEqual(oracle.platform_tag('Linux', 'x86_64'), 'linux-x86_64')

    def test_the_included_checker_wins_unless_you_point_at_your_own(self):
        research = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__('shutil').rmtree(research))
        included = os.path.join(research, 'lab', 'prebuilt', 'darwin-arm64')
        os.makedirs(included)
        bundled = os.path.join(included, 'sxlab')
        own = os.path.join(research, 'mine')
        local = os.path.join(research, 'lab', 'sxlab')
        for path in (bundled, own, local):
            with open(path, 'w') as f:
                f.write('#!/bin/sh\n')
            os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR)

        with mock.patch.dict(os.environ, {'PQB_SXLAB': own}):
            path, origin = oracle.locate_binary('sxlab', 'PQB_SXLAB', research, tag='darwin-arm64')
        self.assertEqual((path, origin), (own, 'environment'))

        with mock.patch.dict(os.environ, {'PQB_SXLAB': os.path.join(research, 'missing')}):
            path, origin = oracle.locate_binary('sxlab', 'PQB_SXLAB', research, tag='darwin-arm64')
        self.assertEqual((path, origin), (None, 'environment'))

        env = {k: v for k, v in os.environ.items() if k != 'PQB_SXLAB'}
        with mock.patch.dict(os.environ, env, clear=True):
            path, origin = oracle.locate_binary('sxlab', 'PQB_SXLAB', research, tag='darwin-arm64')
        self.assertEqual((path, origin), (bundled, 'included'))

        os.remove(bundled)
        with mock.patch.dict(os.environ, env, clear=True):
            path, origin = oracle.locate_binary('sxlab', 'PQB_SXLAB', research, tag='darwin-arm64')
        self.assertEqual((path, origin), (local, 'local'))

    def test_installing_an_oracle_rebinds_the_research_runners(self):
        import l1run
        o = oracle.Oracle(sxlab=None, t03lab=None).install()
        self.assertEqual(l1run.sxlab.__func__, oracle.Oracle.sxlab)
        self.assertIs(l1run.sxlab.__self__, o)
        oracle.active().install()                       # put the real one back for other tests


class TestCliSmoke(unittest.TestCase):
    """Every verb that needs no node must run, exit 0, and say something."""

    def run_cli(self, *argv):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli.main(list(argv))
        return rc, buf.getvalue()

    def test_help(self):
        rc, out = self.run_cli()
        self.assertEqual(rc, 0)
        self.assertIn('pqb new', out)

    def test_json_after_the_subcommand(self):
        rc, out = self.run_cli('rules', '--json')
        self.assertEqual(rc, 0)
        self.assertIn('correctness', json.loads(out))

    def test_configs(self):
        rc, out = self.run_cli('configs')
        self.assertEqual(rc, 0)
        self.assertIn(pqb.TAG, out)
        self.assertIn('broadcast once', out)

    def test_configs_json(self):
        rc, out = self.run_cli('--json', 'configs')
        self.assertEqual(rc, 0)
        import json
        got = json.loads(out)
        self.assertEqual([c['tag'] for c in got], [pqb.TAG])     # one shipped configuration

    def test_cost(self):
        rc, out = self.run_cli('cost', 'PQB')
        self.assertEqual(rc, 0)
        self.assertIn('1 sat/vB', out)
        self.assertIn('6,303 vB = $5.36', out)          # chain fees at 1 sat/vB, $85,000
        self.assertIn('$12.21', out)                    # the research grind ($6.85) + chain
        self.assertIn('Grover 64.054', out)
        self.assertIn('a second witness', out)

    def test_cost_totals_equal_published_at_the_published_assumptions(self):
        """At the frozen assumptions (5 sat/vB, $85,000) the total is the frozen total exactly
        (not a re-sum of the rounded grind cost and the unrounded chain cost)."""
        from pqb import cost as _cost
        from pqb.configs import assumptions
        k = get().cost
        r = _cost.repriced('PQB')
        self.assertEqual(r['total_usd'], k['total_usd'])
        self.assertEqual(r['chain_usd'], k['chain_usd'])
        rate = assumptions()['fee_sat_per_vb']
        rc, out = self.run_cli('cost', 'PQB', '--feerate', str(rate))
        self.assertEqual(rc, 0)
        self.assertIn('TOTAL                  $%.2f' % k['total_usd'], out)

    def test_cost_live_agrees_with_published(self):
        rc, out = self.run_cli('cost', 'PQB', '--live')
        self.assertEqual(rc, 0)
        self.assertIn('live model agrees to', out)

    def test_inspect(self):
        rc, out = self.run_cli('inspect', 'PQB')
        self.assertEqual(rc, 0)
        self.assertIn('ELIDED', out)
        self.assertIn(str(get().script['bytes']), out.replace(',', ''))
        self.assertIn('PQB -- ', out)
        self.assertNotIn('PQB %s' % get().version, out)       # no version talk
        self.assertIn('co-signature', out)
        self.assertIn('hybrid signature scheme', out)

    def test_inspect_witness_and_disasm(self):
        rc, out = self.run_cli('inspect', 'PQB', '--witness')
        self.assertEqual(rc, 0)
        self.assertIn('HORS preimage', out)
        rc, out = self.run_cli('inspect', 'PQB', '--disasm', '--limit', '40')
        self.assertEqual(rc, 0)
        self.assertIn('OP_DEPTH', out)

    def test_rules(self):
        rc, out = self.run_cli('rules')
        self.assertEqual(rc, 0)
        self.assertIn('[THEOREM]', out)
        self.assertIn('Broadcast once', out)

    def test_check_on_a_published_row(self):
        rc, out = self.run_cli('check', 'PQB')
        self.assertEqual(rc, 1)                          # K0 fails: the frozen seed is public
        self.assertIn('FAIL -- 1 failing: the key material is secret', out)
        self.assertIn('frozen research seed', out)

    def test_check_on_a_real_vault(self):
        with tempfile.TemporaryDirectory() as d:
            vault = os.path.join(d, 'v')
            rc, _out = self.run_cli('--vault', vault, 'init', 'PQB')
            self.assertEqual(rc, 0)
            rc, out = self.run_cli('--vault', vault, 'check')
            self.assertEqual(rc, 0, out)
            self.assertIn('PASS', out)

    def test_init_then_address_then_status(self):
        with tempfile.TemporaryDirectory() as d:
            vault = os.path.join(d, 'v')
            rc, out = self.run_cli('--vault', vault, 'init', 'PQB')
            self.assertEqual(rc, 0)
            self.assertIn('entire spending authority', out)
            rc, out = self.run_cli('--vault', vault, 'address')
            self.assertEqual(rc, 0)
            self.assertIn('There is no address', out)
            self.assertIn('miner-direct', out)
            rc, out = self.run_cli('--vault', vault, 'status')
            self.assertEqual(rc, 0)
            self.assertIn('broadcast', out)

    def test_grind_export_refuses_before_funding(self):
        """Packets are bound to a real transaction, so there has to be one."""
        with tempfile.TemporaryDirectory() as d:
            vault = os.path.join(d, 'v')
            self.run_cli('--vault', vault, 'init', 'PQB')
            rc, out = self.run_cli('--vault', vault, 'grind', 'export')
            self.assertEqual(rc, 1)
            self.assertIn('not funded yet', out)

    def test_a_partial_solve_does_not_unlock_the_round_packets(self):
        """Until the pinning stage really lands, a round search is against a moving sighash."""
        from pqb import grind
        from pqb.cli import _stage0_solution
        with tempfile.TemporaryDirectory() as d:
            self.assertIsNone(_stage0_solution(d))
            partial = bytes.fromhex('301d6cddd70424a663d2b215c42fb81c4c25c371e67e7ccc6e662be4'
                                    '46fa4560')
            self.assertEqual(grind.der_prefix_bytes(partial), 2)
            grind.write_result(os.path.join(d, 'stage0.result.json'), _FakePacket(),
                               _FakeCandidate(partial), 1, 1.0)
            self.assertIsNone(_stage0_solution(d), 'a 2-byte DER prefix is not a solution')

    def test_sign_before_funding_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            vault = os.path.join(d, 'v')
            self.run_cli('--vault', vault, 'init', 'PQB')
            rc, out = self.run_cli('--vault', vault, 'sign')
            self.assertEqual(rc, 1)
            self.assertIn('not funded', out)


class _FakePacket:
    digest = 'x' * 64

    raw = {'stage': 0, 'config': 'PQB', 'version': 'v1', 'script_sha256': 'y' * 64}

    def __getitem__(self, k):
        return self.raw[k]

    def get(self, k, d=None):
        return self.raw.get(k, d)


class _FakeCandidate:
    def __init__(self, digest):
        self.digest = digest

    def as_dict(self):
        from pqb import grind
        return {'nonce': 1, 'variant': 0, 'menu_index': 0, 'encoding': 0, 'ladder': 0,
                'digest': self.digest.hex(),
                'der_prefix_bytes': grind.der_prefix_bytes(self.digest)}


if __name__ == '__main__':
    unittest.main()
