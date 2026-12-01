"""Guards against mistakes that are easy to make by accident and cost the bitcoin, or its
security, when they happen."""
import os
import tempfile
import types
import unittest

from pqb import cli
from pqb.chain import REGTEST_GENESIS, ChainError, EsploraChain
from pqb.errors import PqbError, VaultError
from pqb.lock import read_seed_file
from pqb.vault import Vault

import rehearsal


class TestSeedReuse(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.d = self._tmp.name
        self.v = Vault.init(os.path.join(self.d, 'a'), 'PQB')
        self.seed_path = os.path.join(self.v.path, 'seed.key')

    def tearDown(self):
        self._tmp.cleanup()

    def test_a_seed_file_names_its_script(self):
        seed, owner = read_seed_file(self.seed_path)
        self.assertEqual(seed, self.v.lock.seed)
        self.assertEqual(owner, self.v.lock.sha256[:16])

    def test_the_same_script_can_be_rebuilt_from_its_seed(self):
        seed, owner = read_seed_file(self.seed_path)
        v2 = Vault.init(os.path.join(self.d, 'restore'), 'PQB', seed=seed, seed_owner=owner)
        self.assertEqual(v2.lock.scriptpubkey_hex, self.v.lock.scriptpubkey_hex)

    def test_the_real_build_refuses_a_rehearsal_seed(self):
        r = rehearsal.vault(os.path.join(self.d, 'rehearsal'))
        seed, owner = read_seed_file(os.path.join(r.path, 'seed.key'))
        with self.assertRaises(VaultError):
            Vault.init(os.path.join(self.d, 'real'), 'PQB', seed=seed, seed_owner=owner)
        self.assertFalse(os.path.exists(os.path.join(self.d, 'real', 'lock.json')))

    def test_a_seed_bound_to_another_script_refuses_to_build_this_one(self):
        """The header names the script the seed belongs to (realistically: a seed copied from
        another vault); a mismatch must stop before any file is written."""
        seed, _owner = read_seed_file(self.seed_path)
        with self.assertRaises(VaultError):
            Vault.init(os.path.join(self.d, 'other'), 'PQB', seed=seed, seed_owner='0' * 16)
        self.assertFalse(os.path.exists(os.path.join(self.d, 'other', 'lock.json')))

    def test_init_never_overwrites_an_existing_seed(self):
        d = os.path.join(self.d, 'restored')
        os.makedirs(d)
        with open(self.seed_path) as f, open(os.path.join(d, 'seed.key'), 'w') as g:
            g.write(f.read())
        before = open(os.path.join(d, 'seed.key')).read()
        with self.assertRaises(VaultError):
            Vault.init(d, 'PQB')
        self.assertEqual(open(os.path.join(d, 'seed.key')).read(), before)


class _Resp:
    def __init__(self, body):
        self.body = body

    def read(self):
        return self.body

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class TestRegtestClaim(unittest.TestCase):
    def esplora(self, genesis):
        return EsploraChain('http://localhost:3002', 'regtest',
                            urlopen=lambda req, timeout=None: _Resp(genesis.encode()))

    def test_a_real_regtest_esplora_is_believed(self):
        self.assertEqual(self.esplora(REGTEST_GENESIS).network(), 'regtest')

    def test_a_mainnet_esplora_called_regtest_is_refused(self):
        main = '000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f'
        with self.assertRaises(ChainError):
            self.esplora(main).network()


class TestFundingMustBeLive(unittest.TestCase):
    """`broadcast` publishes the secrets; it must not do so against an outpoint that is not a
    confirmed, unspent output of this script."""

    def setUp(self):
        self.txid = 'ab' * 32
        prevout = types.SimpleNamespace(hash=int(self.txid, 16), n=0)
        self.sp = types.SimpleNamespace(tx=types.SimpleNamespace(
            vin=[types.SimpleNamespace(prevout=prevout)]))
        self.v = types.SimpleNamespace(funding={'txid': self.txid, 'vout': 0},
                                       lock=types.SimpleNamespace(script=b'\x51'))

    def chain(self, rows):
        return types.SimpleNamespace(utxos=lambda spk: rows, describe=lambda: 'fake')

    def test_confirmed_and_unspent_passes(self):
        cli._assert_funding_live(self.v, self.sp, self.chain(
            [{'txid': self.txid, 'vout': 0, 'value': 1, 'height': 100}]))

    def test_a_missing_output_is_refused(self):
        with self.assertRaises(PqbError):
            cli._assert_funding_live(self.v, self.sp, self.chain(
                [{'txid': 'cd' * 32, 'vout': 0, 'value': 1, 'height': 100}]))

    def test_an_unconfirmed_output_is_refused(self):
        with self.assertRaises(PqbError):
            cli._assert_funding_live(self.v, self.sp, self.chain(
                [{'txid': self.txid, 'vout': 0, 'value': 1, 'height': 0}]))

    def test_a_witness_for_another_outpoint_is_refused(self):
        self.v.funding = {'txid': 'ef' * 32, 'vout': 0}
        with self.assertRaises(PqbError):
            cli._assert_funding_live(self.v, self.sp, self.chain([]))


if __name__ == '__main__':
    unittest.main()
