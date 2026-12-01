"""Construction versions: one registry (pqb.versions), recorded in every artefact a lock makes,
and the latest by default."""
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout

from pqb import cli, grind, versions
from pqb.configs import LATEST, all_configs, get
from pqb.errors import ConfigError, VaultError
from pqb.lock import Lock
from pqb.vault import Vault


class TestRegistry(unittest.TestCase):
    def test_latest_is_the_last_version_and_the_default(self):
        self.assertEqual(versions.LATEST, versions.VERSIONS[-1].id)
        self.assertEqual(LATEST, 'v1')
        self.assertEqual(get().version, LATEST)
        self.assertEqual(get('PQB').version, LATEST)
        self.assertTrue(get().is_latest)

    def test_every_version_is_frozen(self):
        self.assertEqual([c.version for c in all_configs()], versions.ids())
        for v in versions.VERSIONS:
            c = get(None, v.id)
            self.assertEqual((c.tag, c.version, c.label, c.research_row),
                             ('PQB', v.id, v.label, v.research_row))
            self.assertEqual(c.as_dict()['script_options'], v.script_options)

    def test_naming_a_version(self):
        self.assertEqual(get('PQB-v1').version, 'v1')
        self.assertEqual(get('pqb/V1').version, 'v1')
        self.assertEqual(get(None, 'V1').id, 'PQB-v1')
        for bad in (('PQB', 'v0'), ('PQB-v99', None), ('QSB', None)):
            with self.assertRaises(ConfigError):
                get(*bad)

    def test_the_generator_options_come_from_the_registry(self):
        kw = get().build_kwargs()
        for k, val in versions.get().script_options.items():
            self.assertEqual(kw[k], val, k)


class TestLocksRecordTheirVersion(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.tmp.cleanup()

    def test_new_defaults_to_latest_and_records_it(self):
        lock = Lock.new()
        self.assertEqual(lock.version, LATEST)
        self.assertEqual(Lock.new('PQB', version='v1').version, 'v1')
        rec = lock.public_record()
        self.assertEqual((rec['config'], rec['version'], rec['pqb_format']), ('PQB', LATEST, 2))

    def test_a_vault_reloads_with_its_recorded_version(self):
        path = os.path.join(self.tmp.name, 'v')
        v = Vault.init(path, get(None, 'v1'), _elide=True)
        self.assertEqual(Vault.open(path).lock.version, 'v1')
        self.assertEqual(v.state()['version'], 'v1')
        self.assertEqual(v.journal()[0]['version'], 'v1')

    def test_a_pre_version_vault_is_refused_clearly(self):
        path = os.path.join(self.tmp.name, 'v')
        Vault.init(path, get(), _elide=True)
        lp = os.path.join(path, 'lock.json')
        rec = json.load(open(lp))
        rec['pqb_format'] = 1
        del rec['version']
        json.dump(rec, open(lp, 'w'))
        with self.assertRaises(VaultError) as e:
            Lock.load(path)
        self.assertIn('made by an earlier pqb release', str(e.exception))

    def test_packets_carry_the_version(self):
        from test_grind import _all_packets
        for p in _all_packets(Lock.new()):
            self.assertEqual((p['config'], p['version']), ('PQB', LATEST))
            self.assertIsInstance(p, grind.Packet)


class TestCli(unittest.TestCase):
    def run_cli(self, *argv):
        out = io.StringIO()
        with redirect_stdout(out):
            rc = cli.main(list(argv))
        return rc, out.getvalue()

    def test_init_takes_a_version_but_the_text_never_names_one(self):
        with tempfile.TemporaryDirectory() as d:
            v = os.path.join(d, 'v')
            rc, out = self.run_cli('--vault', v, 'init', '--version', 'v1')
            self.assertEqual(rc, 0, out)
            self.assertIn('PQB -- ', out)
            self.assertNotIn('PQB v1', out)
            rc, out = self.run_cli('--vault', v, 'status')
            self.assertEqual(rc, 0, out)
            self.assertIn('PQB', out)
            self.assertNotIn('PQB v1', out)
            self.assertNotIn('latest', out)
            rc, out = self.run_cli('--vault', v, 'status', '--json')
            self.assertEqual(json.loads(out)['state']['version'], 'v1')

    def test_help_does_not_advertise_version(self):
        for cmd in ('init', 'cost', 'inspect'):
            out = io.StringIO()
            with redirect_stdout(out), self.assertRaises(SystemExit):
                cli.main([cmd, '--help'])
            self.assertNotIn('--version', out.getvalue(), cmd)

    def test_an_unknown_version_is_refused(self):
        with tempfile.TemporaryDirectory() as d, redirect_stdout(io.StringIO()), \
                self.assertRaises(SystemExit):
            cli.main(['--vault', os.path.join(d, 'v'), 'init', '--version', 'v0'])

    def test_configs_presents_one_construction(self):
        rc, out = self.run_cli('configs')
        self.assertEqual(rc, 0)
        self.assertIn('PQB  minimum total cost', out)
        for vid in versions.ids():
            self.assertNotIn('PQB %s' % vid, out)
        rc, out = self.run_cli('configs', '--json')
        self.assertEqual([c['version'] for c in json.loads(out)], versions.ids())
        rc, out = self.run_cli('inspect', '--version', 'v1')
        self.assertEqual(rc, 0)
        self.assertIn(get(None, 'v1').frozen_sha256, out)


if __name__ == '__main__':
    unittest.main()
