"""The vault, and the interlock that makes broadcast-once hard to violate by accident.

`AlreadyBroadcast` has no override anywhere in pqb. These tests exist so that stays true:
if somebody adds a `force=True`, one of them fails.
"""
import json
import os
import stat
import tempfile
import unittest

import pqb
from pqb.lock import Lock
from pqb.vault import MARKER, Vault

import rehearsal


class VaultCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self._tmp.name, 'vault')

    def tearDown(self):
        self._tmp.cleanup()

    def new(self, tag='PQB'):
        return Vault.init(self.path, tag)


class TestVaultLifecycle(VaultCase):
    def test_init_writes_a_public_record_and_a_private_seed(self):
        v = self.new()
        rec = json.load(open(os.path.join(v.path, 'lock.json')))
        self.assertEqual(rec['config'], 'PQB')
        self.assertNotIn('seed', json.dumps(rec).lower().replace('seed_fingerprint', ''))
        self.assertNotIn(v.lock.seed.hex(), json.dumps(rec))

    def test_the_seed_file_is_not_readable_by_anyone_else(self):
        v = self.new()
        mode = stat.S_IMODE(os.stat(os.path.join(v.path, 'seed.key')).st_mode)
        self.assertEqual(mode & (stat.S_IRGRP | stat.S_IROTH | stat.S_IWGRP | stat.S_IWOTH), 0)

    def test_a_loose_seed_file_is_refused(self):
        v = self.new()
        os.chmod(os.path.join(v.path, 'seed.key'), 0o644)
        with self.assertRaises(pqb.VaultError):
            Vault.open(v.path)

    def test_reopening_rebuilds_the_identical_script(self):
        v = self.new()
        self.assertEqual(Vault.open(v.path).lock.sha256, v.lock.sha256)

    def test_a_tampered_lock_record_is_caught(self):
        v = self.new()
        p = os.path.join(v.path, 'lock.json')
        rec = json.load(open(p))
        rec['scriptpubkey'] = '00' + rec['scriptpubkey'][2:]
        json.dump(rec, open(p, 'w'))
        with self.assertRaises(pqb.VaultError):
            Vault.open(v.path)

    def test_a_second_lock_in_one_vault_is_refused(self):
        v = self.new()
        with self.assertRaises(pqb.VaultError):
            Vault.init(v.path, 'PQB')


class TestBroadcastOnce(VaultCase):
    def test_the_journal_is_append_only_in_practice(self):
        v = self.new()
        v.record('a')
        v.record('b')
        events = [r['event'] for r in v.journal()]
        self.assertEqual(events[-2:], ['a', 'b'])
        self.assertEqual(events[0], 'init')

    def test_arming_locks_the_vault_before_anything_is_published(self):
        """The marker goes down first, so a crash mid-submission cannot allow a second witness."""
        v = self.new()
        self.assertIsNone(v.broadcast_record())
        v.arm_broadcast('ab' * 32, 'generateblock', 'regtest', [b'\x01' * 32])
        self.assertIsNotNone(v.broadcast_record())
        self.assertTrue(os.path.isfile(os.path.join(v.path, MARKER)))
        v.note_submit_failed('ab' * 32, 'node said no')
        with self.assertRaises(pqb.AlreadyBroadcast):
            v.assert_not_broadcast('retry')

    def test_a_witness_may_be_replaced_only_by_one_revealing_the_same_secrets(self):
        """Exposure counts revealed preimages, not transactions. A different selection is a
        different one-time signature, and keeping both is how a vault gets two witnesses."""
        v = self.new()
        self.assertFalse(v.assert_witness_replaceable(['aa', 'bb']))   # nothing stored yet
        v.set_spend({'revealed_preimage_fingerprints': ['aa', 'bb'], 'raw': '00'})
        self.assertTrue(v.assert_witness_replaceable(['bb', 'aa']))    # same set, any order
        with self.assertRaises(pqb.VaultError) as cm:
            v.assert_witness_replaceable(['aa', 'cc'])
        self.assertIn('1 new, 1 dropped', str(cm.exception))
        with self.assertRaises(pqb.VaultError):
            v.assert_witness_replaceable(['aa', 'bb', 'cc'])

    def test_a_second_broadcast_is_refused(self):
        v = self.new()
        v.arm_broadcast('ab' * 32, 'generateblock', 'regtest', [b'\x01' * 32])
        with self.assertRaises(pqb.AlreadyBroadcast):
            v.assert_not_broadcast('broadcast')
        with self.assertRaises(pqb.AlreadyBroadcast):
            v.arm_broadcast('cd' * 32, 'generateblock', 'regtest', [b'\x02' * 32])

    def test_the_refusal_quotes_the_measured_cost(self):
        v = self.new()
        v.arm_broadcast('ab' * 32, 'generateblock', 'regtest', [b'\x01' * 32])
        try:
            v.assert_not_broadcast('broadcast')
            self.fail('no refusal')
        except pqb.AlreadyBroadcast as e:
            msg = str(e)
            self.assertIn('64.05', msg)                  # PQB now
            self.assertIn('44.94', msg)                  # PQB after a second witness
            self.assertIn('no flag', msg)

    def test_deleting_the_journal_does_not_clear_the_state(self):
        v = self.new()
        v.arm_broadcast('ab' * 32, 'generateblock', 'regtest', [b'\x01' * 32])
        os.remove(v.journal_path)
        self.assertTrue(os.path.isfile(os.path.join(v.path, MARKER)))
        with self.assertRaises(pqb.AlreadyBroadcast):
            Vault.open(v.path).assert_not_broadcast('broadcast')

    def test_the_journal_records_fingerprints_not_preimages(self):
        v = self.new()
        secret = bytes(range(32))
        v.arm_broadcast('ab' * 32, 'generateblock', 'regtest', [secret])
        blob = open(v.journal_path).read()
        self.assertNotIn(secret.hex(), blob)
        rec = [r for r in v.journal() if r['event'] == 'broadcast'][0]
        self.assertEqual(len(rec['revealed_preimage_fingerprints']), 1)

    #: Parameter and flag names that would be an escape hatch. Classmethods are checked too:
    #: `inspect.isfunction` misses them, which is how `Spend.assemble` once grew `override=`.
    BANNED = ('force', 'override', 'unsafe', 'ignore', 'allow_second', 'skip_check', 'no_check',
              'second_broadcast', 'again', 'bypass', 'yolo')

    #: Deliberate exceptions, each with the reason it is not an escape hatch. Adding to this list
    #: is the point: it has to be a decision, not an accident.
    ALLOWED = {
        '_fault_inject': 'Spend.assemble: replaces witness slots with wrong values so the '
                         'negative controls can prove a verifier verifies. Underscored, and it '
                         'cannot skip a check -- it makes one fail.',
        'allow_unverified': 'Spend.assert_ready_to_broadcast: chooses which oracle is trusted, '
                            'not whether broadcast-once applies.',
        '--accept-node-as-oracle': 'the same choice on the command line; most users have no '
                                   'linked oracle and the node is the only judge available.',
        '--confirm-single-broadcast': 'skips the typed prompt for scripts. The journal interlock '
                                      'is unaffected.',
    }

    def _params(self, cls_or_fn):
        """Every parameter of every callable on an object, including classmethods."""
        import inspect
        out = []
        if inspect.isfunction(cls_or_fn):
            return [(cls_or_fn.__name__, p) for p in inspect.signature(cls_or_fn).parameters]
        for name, raw in vars(cls_or_fn).items():
            fn = raw.__func__ if isinstance(raw, (classmethod, staticmethod)) else raw
            if not inspect.isfunction(fn):
                continue
            out += [(name, p) for p in inspect.signature(fn).parameters]
        return out

    def test_no_pqb_api_takes_an_escape_hatch(self):
        """If somebody adds one, this is where it gets noticed."""
        import inspect

        from pqb import cli, grind as grindmod, lock as lockmod, spend as spendmod, \
            vault as vaultmod
        found = []
        for mod in (vaultmod, lockmod, spendmod, grindmod):
            for objname, obj in vars(mod).items():
                if getattr(obj, '__module__', None) != mod.__name__:
                    continue
                if not (inspect.isclass(obj) or inspect.isfunction(obj)):
                    continue
                for fnname, param in self._params(obj):
                    if param in self.ALLOWED:
                        continue
                    for word in self.BANNED:
                        if word in param.lower():
                            found.append('%s.%s.%s takes %r' % (mod.__name__, objname, fnname,
                                                                param))
        for action in cli.build_parser()._actions:
            for opt in getattr(action, 'option_strings', []):
                if opt in self.ALLOWED:
                    continue
                for word in self.BANNED:
                    if word in opt.lower().lstrip('-'):
                        found.append('CLI flag %s' % opt)
        self.assertEqual(found, [], 'escape hatches: %s' % found)

    def test_the_hatch_test_can_actually_see_a_classmethod(self):
        """The positive control for the test above: it must catch what it missed before."""
        class Sneaky:
            @classmethod
            def assemble(cls, x, force=False):
                pass
        params = [p for _fn, p in self._params(Sneaky)]
        self.assertIn('force', params)

    def test_assert_not_broadcast_takes_nothing_that_could_disable_it(self):
        import inspect
        self.assertEqual(len(inspect.signature(Vault.assert_not_broadcast).parameters), 2)


class TestPublicSeedRefusal(VaultCase):
    def test_a_public_seed_lock_refuses_to_be_funded(self):
        lock = Lock.reproduce(pqb.config('PQB'))
        for net in ('mainnet', 'regtest', 'signet'):
            with self.assertRaises(pqb.PublicSeed):
                lock.assert_fundable(net)

    def test_an_elided_script_is_allowed_on_regtest_and_nowhere_else(self):
        """Core spells mainnet `main`. A refuse-list missed it; this is an allow-list now."""
        lock = rehearsal.lock()
        self.assertTrue(lock.puzzles_elided)
        lock.assert_fundable('regtest')
        # Core's own names, util/chaintype.cpp
        for net in ('main', 'test', 'testnet4', 'signet',
                    # and anything else at all, including what an older pqb listed
                    'mainnet', 'bitcoin', 'REGTEST', '', None):
            with self.subTest(chain=net):
                with self.assertRaises(pqb.VaultError):
                    lock.assert_fundable(net)

    def test_a_real_puzzle_script_is_fundable_anywhere(self):
        lock = Lock.new('PQB')
        self.assertFalse(lock.puzzles_elided)
        self.assertEqual(lock.elided_sites, [])
        for net in ('regtest', 'signet', 'test', 'main'):
            lock.assert_fundable(net)

    def test_the_witness_record_is_not_world_readable(self):
        """spend.json holds the assembled scriptSig, i.e. the revealed HORS preimages."""
        v = self.new()
        v.set_spend({'raw': 'deadbeef'})
        mode = stat.S_IMODE(os.stat(os.path.join(v.path, 'spend.json')).st_mode)
        self.assertEqual(mode & (stat.S_IRGRP | stat.S_IROTH), 0)
        jmode = stat.S_IMODE(os.stat(v.journal_path).st_mode)
        self.assertEqual(jmode & (stat.S_IRGRP | stat.S_IROTH), 0)

    def test_a_record_written_0644_by_an_older_pqb_is_tightened(self):
        v = self.new()
        p = os.path.join(v.path, 'spend.json')
        with open(p, 'w') as f:
            f.write('{}')
        os.chmod(p, 0o644)
        v.set_spend({'raw': 'deadbeef'})
        self.assertEqual(stat.S_IMODE(os.stat(p).st_mode) & (stat.S_IRGRP | stat.S_IROTH), 0)

    def test_the_spent_marker_is_not_world_readable(self):
        v = self.new()
        v.arm_broadcast('ab' * 32, 'generateblock', 'regtest', [b'\x01' * 32])
        mode = stat.S_IMODE(os.stat(v.marker_path).st_mode)
        self.assertEqual(mode & (stat.S_IRGRP | stat.S_IROTH), 0)

    def test_a_missing_seed_is_named_as_missing(self):
        """Not rebuilt from the public research seed and reported as a mismatch."""
        v = self.new()
        os.rename(os.path.join(v.path, 'seed.key'), os.path.join(self._tmp.name, 'elsewhere'))
        with self.assertRaisesRegex(pqb.VaultError, 'no seed'):
            Vault.open(v.path)
        old = os.environ.get('PQB_SEED_FILE')
        try:
            os.environ['PQB_SEED_FILE'] = os.path.join(self._tmp.name, 'nowhere')
            with self.assertRaisesRegex(pqb.VaultError, 'PQB_SEED_FILE'):
                Vault.open(v.path)
            os.environ['PQB_SEED_FILE'] = os.path.join(self._tmp.name, 'elsewhere')
            self.assertEqual(Vault.open(v.path).lock.sha256, v.lock.sha256)
        finally:
            if old is None:
                os.environ.pop('PQB_SEED_FILE', None)
            else:
                os.environ['PQB_SEED_FILE'] = old

    def test_the_seed_is_written_before_the_public_record(self):
        """Otherwise a crash leaves a fundable scriptPubKey with no seed that can spend it."""
        import inspect
        src = inspect.getsource(Lock.save)
        self.assertLess(src.index('seed.key'), src.index('lock.json'))
        self.assertIn('fsync', src)


if __name__ == '__main__':
    unittest.main()
