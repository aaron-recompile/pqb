"""Deposit addresses of vaults whose lock.json predates construction versions.

This pqb cannot rebuild such a vault's locking script, so every command that needs it refuses.
The deposit address derives from the seed alone, so `deposit address | status | refund` still
work. The vaults here are synthetic, in a temp dir, with a fresh random seed.
"""
import contextlib
import io
import json
import os
import secrets
import stat
import tempfile
import unittest

from pqb import cli, seedcli
from pqb.vault import MARKER, Vault


class RefundChain:
    """A regtest backend that holds coins at one script and remembers what was broadcast."""

    def __init__(self, utxos=None):
        self._utxos = dict(utxos or {})
        self.sent = []

    def network(self):
        return 'regtest'

    def utxos(self, spk):
        return list(self._utxos.get(bytes(spk), []))

    def fee_rate(self, blocks):
        return 1.0

    def broadcast(self, raw):
        self.sent.append(raw)
        return None


def make_legacy_vault(path, seed, journal=(), marker=False, deposit_network=None):
    os.makedirs(path)
    with open(os.path.join(path, 'lock.json'), 'w') as f:
        json.dump({'pqb_format': 1, 'config': 'PQB', 'generator': 'l1',
                   'script_sha256': 'ab' * 32, 'scriptpubkey': '00', 'real_puzzles': True,
                   'reproduces_published_artefact': False}, f)
    fd = os.open(os.path.join(path, 'seed.key'), os.O_WRONLY | os.O_CREAT, stat.S_IRUSR |
                 stat.S_IWUSR)
    with os.fdopen(fd, 'w') as f:
        f.write('# pqb seed -- synthetic test vault\n%s\n' % seed.hex())
    with open(os.path.join(path, 'journal.jsonl'), 'w') as f:
        for rec in journal:
            f.write(json.dumps(rec) + '\n')
    if marker:
        with open(os.path.join(path, MARKER), 'w') as f:
            f.write('spent\n')
    if deposit_network:
        with open(os.path.join(path, 'deposit.json'), 'w') as f:
            json.dump({'address': seedcli._deposit_for_seed(seed, deposit_network)['address'],
                       'network': deposit_network}, f)
    return path


class TestLegacyDeposit(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.seed = secrets.token_bytes(32)
        self.dep = seedcli._deposit_for_seed(self.seed, 'regtest')
        self.spk = bytes.fromhex(self.dep['script_pubkey'])
        self.to = seedcli._deposit_for_seed(secrets.token_bytes(32), 'regtest')
        self._chain = seedcli._chain

    def tearDown(self):
        seedcli._chain = self._chain
        self.tmp.cleanup()

    def vault(self, name='v', **kw):
        return make_legacy_vault(os.path.join(self.tmp.name, name), self.seed, **kw)

    def run_cli(self, *argv, chain=None):
        if chain is not None:
            seedcli._chain = lambda a, network: chain
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = cli.main(list(argv))
        return rc, out.getvalue()

    def coins(self, *values):
        return RefundChain({self.spk: [{'txid': '%02x' % (i + 1) * 32, 'vout': 0, 'value': x,
                                        'height': 5} for i, x in enumerate(values)]})

    def journal(self, path):
        with open(os.path.join(path, 'journal.jsonl')) as f:
            return [json.loads(ln) for ln in f if ln.strip()]

    def test_other_commands_still_refuse(self):
        v = self.vault()
        with self.assertRaisesRegex(Exception, 'made by an earlier pqb release'):
            Vault.open(v)
        rc, out = self.run_cli('--network', 'regtest', '--vault', v, 'status')
        self.assertEqual(rc, 1)
        self.assertIn('made by an earlier pqb release', out)

    def test_address_and_status(self):
        v = self.vault()
        rc, out = self.run_cli('--network', 'regtest', '--vault', v, '--json', 'deposit',
                               'address')
        self.assertEqual(rc, 0, out)
        got = json.loads(out)
        self.assertEqual(got['address'], self.dep['address'])
        self.assertFalse(got['vault_funded'])
        with open(os.path.join(v, 'deposit.json')) as f:
            self.assertEqual(json.load(f)['address'], self.dep['address'])
        # the network now comes from deposit.json
        rc, out = self.run_cli('--vault', v, '--json', 'deposit', 'status',
                               chain=self.coins(30_000))
        self.assertEqual(rc, 0, out)
        got = json.loads(out)
        self.assertEqual((got['address'], got['confirmed_sats'], got['vault_funded']),
                         (self.dep['address'], 30_000, False))
        rc, out = self.run_cli('--vault', v, 'deposit', 'status', chain=self.coins(30_000))
        self.assertEqual(rc, 0, out)
        self.assertIn(self.dep['address'], out)

    def test_network_from_the_journal(self):
        v = self.vault(journal=[{'event': 'funded', 'network': 'regtest', 'txid': 'aa' * 32}])
        rc, out = self.run_cli('--vault', v, '--json', 'deposit', 'status',
                               chain=self.coins(1_000))
        self.assertEqual(rc, 0, out)
        self.assertTrue(json.loads(out)['vault_funded'])

    def test_sweep_refuses(self):
        v = self.vault(deposit_network='regtest')
        rc, out = self.run_cli('--vault', v, 'deposit', 'sweep', chain=self.coins(90_000))
        self.assertEqual(rc, 1)
        self.assertIn('cannot rebuild its script to sweep', out)

    def test_refund_before_funding_needs_yes(self):
        v = self.vault(deposit_network='regtest')
        chain = self.coins(30_000)
        rc, out = self.run_cli('--vault', v, 'deposit', 'refund', '--to', self.to['address'],
                               chain=chain)
        self.assertEqual(rc, 1)
        self.assertIn('--yes', out)
        self.assertEqual(chain.sent, [])
        rc, out = self.run_cli('--vault', v, '--json', 'deposit', 'refund', '--to',
                               self.to['address'], '--yes', chain=chain)
        self.assertEqual(rc, 0, out)
        self.assertEqual(len(chain.sent), 1)
        tx = self.decode(chain.sent[0])
        self.assertEqual([o.scriptPubKey for o in tx.vout],
                         [bytes.fromhex(self.to['script_pubkey'])])
        rec = [r for r in self.journal(v) if r['event'] == 'deposit-refunded']
        self.assertEqual(len(rec), 1)
        self.assertEqual((rec[0]['to'], rec[0]['amount'] + rec[0]['fee']),
                         (self.to['address'], 30_000))

    def test_refund_after_funding_in_the_journal(self):
        v = self.vault(deposit_network='regtest',
                       journal=[{'event': 'funded', 'network': 'regtest', 'txid': 'aa' * 32}])
        chain = self.coins(20_000, 6_000)
        rc, out = self.run_cli('--vault', v, 'deposit', 'refund', '--to', self.to['address'],
                               '--amount', '15000', chain=chain)
        self.assertEqual(rc, 0, out)
        tx = self.decode(chain.sent[0])
        self.assertEqual(len(tx.vin), 2)
        self.assertEqual([(o.nValue, o.scriptPubKey) for o in tx.vout][0],
                         (15_000, bytes.fromhex(self.to['script_pubkey'])))
        self.assertEqual(tx.vout[1].scriptPubKey, self.spk)       # change back to the deposit
        rec = [r for r in self.journal(v) if r['event'] == 'deposit-refunded'][0]
        self.assertEqual(rec['amount'], 15_000)
        self.assertEqual(rec['fee'], 26_000 - 15_000 - tx.vout[1].nValue)

    def test_refund_with_only_the_spent_marker(self):
        v = self.vault(deposit_network='regtest', marker=True)
        chain = self.coins(25_000)
        rc, out = self.run_cli('--vault', v, 'deposit', 'refund', '--to', self.to['address'],
                               chain=chain)
        self.assertEqual(rc, 0, out)
        self.assertEqual(len(chain.sent), 1)

    def test_no_seed_is_refused(self):
        v = self.vault()
        os.unlink(os.path.join(v, 'seed.key'))
        env = {k: os.environ.pop(k) for k in ('PQB_SEED', 'PQB_SEED_FILE') if k in os.environ}
        try:
            rc, out = self.run_cli('--network', 'regtest', '--vault', v, 'deposit', 'address')
        finally:
            os.environ.update(env)
        self.assertEqual(rc, 1)
        self.assertIn('no seed', out)

    @staticmethod
    def decode(raw):
        from pqb import _research  # noqa: F401
        from test_framework.messages import tx_from_hex
        return tx_from_hex(raw)


if __name__ == '__main__':
    unittest.main()
