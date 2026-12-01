"""The short path: ~/.pqb (the master seed and named vaults), `new`, `list`, vault selection,
`deposit` and `restore` from the master seed, and `spend`'s guards. Offline: every chain is fake,
and PQB_HOME is a temporary directory."""
import contextlib
import io
import os
import re
import shutil
import stat
import tempfile
import unittest
from unittest import mock

from pqb import bip85 as b
from pqb import chain as _chain_mod
from pqb import cli, home, seedcli, spendcli
from pqb.address import from_script
from pqb.configs import LATEST, get
from pqb.lock import Lock
from pqb.vault import Vault

from test_bip85 import FakeChain


def p2wpkh(byte):
    return bytes.fromhex('0014') + bytes([byte]) * 20


class HomeCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = os.path.join(self.tmp.name, 'pqbhome')
        self.env = mock.patch.dict(os.environ, {'PQB_HOME': self.home, 'PQB_VAULT': ''})
        self.env.start()
        self.cwd = os.getcwd()
        os.chdir(self.tmp.name)                 # no ./pqvault from anywhere else
        self._chain = seedcli._chain
        self.chain = FakeChain()
        seedcli._chain = lambda a, network: self.chain

    def tearDown(self):
        seedcli._chain = self._chain
        os.chdir(self.cwd)
        self.env.stop()
        self.tmp.cleanup()

    def run_cli(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = cli.main(list(argv))
        return rc, out.getvalue()

    def new(self, *argv):
        rc, out = self.run_cli('new', '--network', 'regtest', *argv)
        self.assertEqual(rc, 0, out)
        return out

    def vault(self, name):
        return os.path.join(self.home, 'vaults', name)

    def expected_seed(self, index, network='regtest'):
        with open(os.path.join(self.home, 'seed')) as f:
            root = b.Root.from_seed(bytes.fromhex(f.read().strip()))
        return b.vault_seed(b.child(root, index)[0], 'PQB', True, network, version=LATEST)


class TestMasterSeed(HomeCase):
    def test_first_new_makes_the_seed_and_the_second_reuses_it(self):
        out = self.new()
        p = os.path.join(self.home, 'seed')
        mode = stat.S_IMODE(os.stat(p).st_mode)
        self.assertEqual(mode, 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(self.home).st_mode), 0o700)
        with open(p) as f:
            text = f.read()
        self.assertRegex(text, r'^[0-9a-f]{64}\n$')
        self.assertNotIn(text.strip(), out)            # never printed
        self.assertIn('created now', out)
        out2 = self.new()
        with open(p) as f:
            self.assertEqual(f.read(), text)
        self.assertNotIn('created now', out2)
        self.assertNotIn(text.strip(), out2)
        # the vault seed is BIP85 #i of the master seed, bound like `init --bip85`
        for i in (0, 1):
            v = Vault.open(self.vault('regtest-%d' % i))
            self.assertEqual(v.lock.seed, self.expected_seed(i))
            o = v.origin
            self.assertEqual((o['source'], o['index'], o['network'], o['root']),
                             ('bip85', i, 'regtest', home.HOME_ROOT))

    def test_a_malformed_seed_file_is_refused_without_echoing_it(self):
        os.makedirs(self.home)
        fd = os.open(os.path.join(self.home, 'seed'), os.O_WRONLY | os.O_CREAT, 0o600)
        with os.fdopen(fd, 'w') as f:
            f.write('not a seed at all\n')
        rc, out = self.run_cli('new', '--network', 'regtest')
        self.assertEqual(rc, 1)
        self.assertIn('64 hex', out)
        self.assertNotIn('not a seed at all', out)


class TestNaming(HomeCase):
    def test_next_index_names_and_custom_names(self):
        self.new()
        self.new()
        self.new('savings')
        self.assertEqual(home.names(), ['regtest-0', 'regtest-1', 'savings'])
        self.assertEqual(Vault.open(self.vault('savings')).origin['index'], 2)
        self.new()
        self.assertEqual(Vault.open(self.vault('regtest-3')).origin['index'], 3)
        rc, out = self.run_cli('new', '--network', 'regtest', 'savings')
        self.assertEqual(rc, 1)
        self.assertIn('already holds a vault', out)
        rc, out = self.run_cli('new', '--network', 'regtest', 'bad/name')
        self.assertEqual(rc, 1)

    def test_an_index_used_on_chain_is_refused(self):
        self.new()
        shutil.rmtree(self.vault('regtest-0'))
        spk = Lock.build(get('PQB'), self.expected_seed(0)).script
        self.chain = FakeChain(paid=[spk])
        rc, out = self.run_cli('new', '--network', 'regtest')
        self.assertEqual(rc, 1)
        self.assertIn('already has a vault', out)

    def test_testnet_alias(self):
        self.chain = FakeChain(network='testnet4')
        rc, out = self.run_cli('new', '--testnet')
        self.assertEqual(rc, 0, out)
        self.assertEqual(Vault.open(self.vault('testnet4-0')).origin['network'], 'testnet4')
        rc, out = self.run_cli('new', '--testnet', '--network', 'main')
        self.assertEqual(rc, 1)
        self.assertIn('disagree', out)

    def test_list(self):
        self.new()
        self.new('b')
        rc, out = self.run_cli('list')
        self.assertEqual(rc, 0, out)
        self.assertRegex(out, r'regtest-0\s+regtest\s+new')
        self.assertIn('b ', out)


class TestVaultSelection(HomeCase):
    def parsed(self, *argv):
        a = cli.build_parser().parse_args(list(argv))
        cli.resolve_context(a)
        return a

    def test_name_or_path(self):
        vd = os.path.join(self.home, 'vaults')
        self.assertEqual(home.vault_path('main-0'), os.path.join(vd, 'main-0'))
        self.assertEqual(home.vault_path('./v0'), os.path.join(os.getcwd(), 'v0'))
        self.assertEqual(home.vault_path('/x/y'), '/x/y')
        self.assertEqual(home.vault_path('~/pqvaults/main-12'),
                         os.path.expanduser('~/pqvaults/main-12'))
        os.mkdir('here')                               # an existing directory is a path
        self.assertEqual(home.vault_path('here'), os.path.abspath('here'))

    def test_a_vault_folder_anywhere_keeps_working(self):
        path = os.path.join(self.tmp.name, 'old', 'v0')
        Vault.init(path, get('PQB'))
        self.assertEqual(self.parsed('--vault', path, 'status').vault, path)
        rc, out = self.run_cli('--vault', path, 'status')
        self.assertEqual(rc, 0, out)
        self.assertIn(path, out)

    def test_the_newest_vault_is_the_default(self):
        rc, out = self.run_cli('status')
        self.assertEqual(rc, 1)
        self.assertIn('pqb new', out)
        self.new()
        self.assertEqual(self.parsed('status').vault, self.vault('regtest-0'))
        rc, out = self.run_cli('status')
        self.assertEqual(rc, 0, out)
        rc, out = self.run_cli('new', '--network', 'regtest')
        self.assertIn('pqb deposit', out)                # the quickstart works for vault #2 too
        self.assertNotIn('--vault', out.split('Next')[-1])
        self.assertEqual(self.parsed('status').vault, self.vault('regtest-1'))
        rc, out = self.run_cli('list')
        self.assertIn('<- the default', out)
        # with no record of the newest, two vaults need a name
        os.remove(os.path.join(self.home, 'current'))
        rc, out = self.run_cli('status')
        self.assertEqual(rc, 1)
        self.assertIn('regtest-0, regtest-1', out)
        self.assertEqual(self.parsed('--vault', 'regtest-1', 'status').vault,
                         self.vault('regtest-1'))
        with mock.patch.dict(os.environ, {'PQB_VAULT': 'regtest-0'}):
            self.assertEqual(self.parsed('status').vault, self.vault('regtest-0'))
        # commands that need no vault do not care
        self.assertEqual(self.run_cli('configs')[0], 0)

    def test_the_network_comes_from_the_vault(self):
        self.new()
        a = self.parsed('status')
        self.assertEqual((a.network, a.esplora), ('regtest', None))
        rc, out = self.run_cli('--network', 'main', 'status')
        self.assertEqual(rc, 1)
        self.assertIn('regtest vault', out)
        self.chain = FakeChain(network='testnet4')
        self.run_cli('new', '--testnet')
        a = self.parsed('--vault', 'testnet4-0', 'status')
        self.assertEqual((a.network, a.esplora), ('testnet4', 'default'))
        a = self.parsed('--vault', 'testnet4-0', '--node', 'http://u:p@h:1', 'status')
        self.assertEqual((a.network, a.esplora, a.node), ('testnet4', None, 'http://u:p@h:1'))


class TestDepositAndRestore(HomeCase):
    def test_deposit_address_comes_from_the_home_seed(self):
        self.new()
        rc, out = self.run_cli('deposit', 'address', '--no-qr')
        self.assertEqual(rc, 0, out)
        want = seedcli._deposit_for_seed(self.expected_seed(0), 'regtest')['address']
        self.assertIn(want, out)

    def test_deposit_alone_waits_then_sweeps(self):
        self.new()
        seed = self.expected_seed(0)
        dspk = bytes.fromhex(seedcli._deposit_for_seed(seed, 'regtest')['script_pubkey'])
        self.chain = FakeChain(utxos={dspk: [{'txid': 'ab' * 32, 'vout': 0, 'value': 100_000,
                                              'height': 5}]})
        with mock.patch.object(_chain_mod, 'open_chain', lambda a, network=None: self.chain):
            rc, out = self.run_cli('deposit', '--no-qr', '--fee-sats', '2000', '--via', 'file')
        self.assertEqual(rc, 0, out)
        v = Vault.open(self.vault('regtest-0'))
        self.assertEqual(v.funding['amount'], 98_000)
        self.assertIn('spend --to ADDRESS', out)
        rc, out = self.run_cli('deposit')
        self.assertEqual(rc, 0, out)
        self.assertIn('already funded', out)

    def test_restore_one_and_all_from_the_home_seed(self):
        self.new()
        self.new()
        sha = [Vault.open(self.vault('regtest-%d' % i)).lock.sha256 for i in (0, 1)]
        spk1 = Lock.build(get('PQB'), self.expected_seed(1)).script
        for i in (0, 1):
            shutil.rmtree(self.vault('regtest-%d' % i))
        rc, out = self.run_cli('restore', '--network', 'regtest', '--index', '0')
        self.assertEqual(rc, 0, out)
        v = Vault.open(self.vault('regtest-0'))
        self.assertEqual(v.lock.sha256, sha[0])
        self.assertEqual(v.origin['root'], home.HOME_ROOT)
        self.assertTrue(os.path.isfile(v.restored_path))
        # without --index: every index the chain shows was used, until a gap
        self.chain = FakeChain(utxos={spk1: [{'txid': 'cd' * 32, 'vout': 0, 'value': 50_000,
                                              'height': 9}]})
        rc, out = self.run_cli('restore', '--network', 'regtest')
        self.assertEqual(rc, 0, out)
        v1 = Vault.open(self.vault('regtest-1'))
        self.assertEqual(v1.lock.sha256, sha[1])
        self.assertEqual(v1.funding['amount'], 50_000)
        self.assertEqual(home.names(), ['regtest-0', 'regtest-1'])

    def test_restore_without_a_seed_says_where_it_goes(self):
        rc, out = self.run_cli('restore', '--network', 'regtest')
        self.assertEqual(rc, 1)
        self.assertIn('no master seed', out)


class TestSpendGuards(HomeCase):
    def funded(self):
        self.new()
        v = Vault.open(self.vault('regtest-0'))
        v.set_funding({'txid': 'ef' * 32, 'vout': 0, 'amount': 100_000, 'network': 'regtest',
                       'confirmed': True})
        return v

    def test_a_different_destination_after_export_is_refused(self):
        self.funded()
        bound = from_script(p2wpkh(1), 'regtest')
        other = from_script(p2wpkh(2), 'regtest')
        summary = {'outputs': [{'value': 90_000, 'script_pubkey': p2wpkh(1).hex(),
                                'address': bound}], 'fee_sats': 10_000}
        with mock.patch.object(spendcli, '_grind_summary', lambda v: summary):
            rc, out = self.run_cli('spend', '--to', other)
            self.assertEqual(rc, 1)
            self.assertIn('already bound to %s' % bound, out)
            rc, out = self.run_cli('spend', '--to', bound, '--fee-sats', '9000')
            self.assertEqual(rc, 1)
            self.assertIn('10,000 sat fee', out)

    def test_spend_needs_a_destination_and_a_funded_vault(self):
        self.new()
        rc, out = self.run_cli('spend', '--to', from_script(p2wpkh(1), 'regtest'))
        self.assertEqual(rc, 1)
        self.assertIn('pqb deposit', out)
        v = Vault.open(self.vault('regtest-0'))
        v.set_funding({'txid': 'ef' * 32, 'vout': 0, 'amount': 100_000, 'network': 'regtest'})
        rc, out = self.run_cli('spend')
        self.assertEqual(rc, 1)
        self.assertIn('--to ADDRESS', out)
        rc, out = self.run_cli('spend', '--to', from_script(p2wpkh(1), 'main'))
        self.assertEqual(rc, 1)

    def test_nothing_runs_without_the_confirmation(self):
        self.funded()
        to = from_script(p2wpkh(1), 'regtest')
        v = Vault.open(self.vault('regtest-0'))
        coins = FakeChain(utxos={bytes(v.lock.script): [{'txid': 'ef' * 32, 'vout': 0,
                                                         'value': 100_000, 'height': 3}]})
        steps = []
        with mock.patch.object(_chain_mod, 'open_chain', lambda a, network=None: coins), \
                mock.patch.object(spendcli, '_step', lambda *x, **k: steps.append(x) or 0), \
                mock.patch('builtins.input', lambda prompt='': 'no'):
            rc, out = self.run_cli('spend', '--to', to, '--fee-sats', '3000')
        self.assertEqual(rc, 1)
        self.assertEqual(steps, [])
        self.assertIn('97,000 sats to %s' % to, out)
        self.assertTrue(re.search(r'nothing was rented or sent', out))


class TestSpendResumes(HomeCase):
    """`spend` runs only the steps the vault has not done, in order."""

    def setUp(self):
        super().setUp()
        self.new()
        self.v = Vault.open(self.vault('regtest-0'))
        self.v.set_funding({'txid': 'ef' * 32, 'vout': 0, 'amount': 100_000,
                            'network': 'regtest', 'confirmed': True})
        self.to = from_script(p2wpkh(1), 'regtest')
        self.coins = FakeChain(utxos={bytes(self.v.lock.script): [
            {'txid': 'ef' * 32, 'vout': 0, 'value': 100_000, 'height': 3}]})

    def spend(self, summary, plans, *argv):
        steps, plans = [], list(plans)

        def plan(*a, **k):
            return plans.pop(0) if len(plans) > 1 else plans[0]
        with mock.patch.object(_chain_mod, 'open_chain', lambda a, network=None: self.coins), \
                mock.patch.object(spendcli, '_step',
                                  lambda a, v, title, argv: steps.append(argv[0]) or 0), \
                mock.patch.object(spendcli, '_grind_summary', lambda v: summary), \
                mock.patch('pqb.grind.witness_plan', plan), \
                mock.patch('builtins.input', lambda prompt='': 'yes'):
            rc, out = self.run_cli('spend', *argv)
        return rc, out, steps

    def bound(self):
        return {'outputs': [{'value': 97_000, 'script_pubkey': p2wpkh(1).hex(),
                             'address': self.to}], 'fee_sats': 3_000}

    def test_from_the_start(self):
        rc, out, steps = self.spend(None, [None, None], '--to', self.to, '--fee-sats', '3000')
        self.assertEqual(steps, ['grind', 'cloud', 'cloud'])     # export, check, grind
        self.assertEqual(rc, 2, out)                             # the grind did not finish
        self.assertIn('continues from here', out)

    def test_after_the_grind(self):
        done = {'complete': True, 'stages': [{}, {}, {}]}
        rc, out, steps = self.spend(self.bound(), [done], '--to', self.to)
        self.assertEqual((rc, steps), (0, ['sign', 'broadcast']), out)
        self.v._write('spend.json', {'txid': '00' * 32})
        rc, out, steps = self.spend(self.bound(), [done])         # --to may be left out now
        self.assertEqual((rc, steps), (0, ['broadcast']), out)

    def test_local_grinds_on_this_mac_and_quotes_time_not_dollars(self):
        with mock.patch('pqb.metal.require', lambda: None), \
                mock.patch('pqb.localgrind.spend_estimate',
                           lambda lock, solved, log=None: (288.0, 'Apple M1 Pro')):
            rc, out, steps = self.spend(None, [None, None], '--local', '--to', self.to,
                                        '--fee-sats', '3000')
        self.assertEqual(steps, ['grind', 'grind'], out)          # export, then grind local
        self.assertIn('on this Mac\'s GPU (Apple M1 Pro): about 12d00h expected', out)
        self.assertNotIn('vast.ai', out)
        self.assertNotIn('$', out)
        self.assertEqual(rc, 2, out)                              # the grind did not finish
        self.assertIn('continues from here', out)

    def test_local_is_refused_without_apple_silicon(self):
        with mock.patch('pqb.metal.supported', lambda: False):
            rc, out, steps = self.spend(None, [None], '--local', '--to', self.to)
        self.assertEqual((rc, steps), (1, []))
        self.assertIn('Apple-silicon Mac', out)

    def test_mainnet_needs_the_core_oracle_before_anything_is_rented(self):
        self.chain = FakeChain(network='main')
        self.run_cli('new')
        v = Vault.open(self.vault('main-0'))
        v.set_funding({'txid': 'ef' * 32, 'vout': 0, 'amount': 100_000, 'network': 'main',
                       'confirmed': True})
        none = mock.Mock(can_verify_script=False)
        with mock.patch('pqb.oracle.active', lambda: none):
            rc, out = self.run_cli('--vault', 'main-0', 'spend', '--to',
                                   from_script(p2wpkh(1), 'main'))
        self.assertEqual(rc, 1)
        self.assertIn('core-linked', out)


if __name__ == '__main__':
    unittest.main()
