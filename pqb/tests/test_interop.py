"""Standard-tool interop: addresses, PSBT, Electrum script syntax, chain backends, broadcast
routes -- and, with docker, the whole external-wallet flow against Bitcoin Core itself:

  pqb fund --request   ->  Core fundrawtransaction + signrawtransactionwithwallet
  pqb fund --import    ->  pqb watch (and Core watching the raw() descriptor)
  pqb sign --psbt      ->  Core decodepsbt / finalizepsbt extract the same transaction
  pqb broadcast --via file  ->  mined by hand (a stand-in for Slipstream)  ->  pqb watch
"""
import hashlib
import io
import json
import os
import shutil
import subprocess
import stat
import tempfile
import unittest
import urllib.error
from unittest import mock

from pqb import address as A
from pqb import broadcast as B
from pqb import chain as C
from pqb import electrum_script as E
from pqb import psbt as P
from pqb.errors import PqbError
from pqb.lock import Lock

import rehearsal

# sha256 of @pqb/core fundingTemplate(bytes((i*7)&255 for i in range(300)), 123456)
JS_TEMPLATE_SHA256_PREFIX = 'd790fb7f654d43b7'


def _docker_running():
    """The docker CLI is installed AND its daemon answers (Docker Desktop can be stopped)."""
    if shutil.which('docker') is None:
        return False
    try:
        return subprocess.run(['docker', 'info'], capture_output=True, timeout=20).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


HAVE_DOCKER = _docker_running()
CONTAINER = os.environ.get('PQB_INTEROP_CONTAINER', 'pqb-interop-test')


class TestAddresses(unittest.TestCase):
    # BIP173 / BIP350 test vectors (mainnet and testnet), and well-known base58 addresses
    VALID = [
        ('BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4', 'main',
         '0014751e76e8199196d454941c45d1b3a323f1433bd6'),
        ('tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7', 'testnet4',
         '00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262'),
        ('bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0', 'main',
         '512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798'),
        ('1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2', 'main',
         '76a91477bff20c60e522dfaa3350c39b030a5d004e839a88ac'),
        ('3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy', 'main',
         'a914b472a266d0bd89c13706a4132ccfb16f7c3b9fcb87'),
        ('BC1SW50QGDZ25J', 'main', '6002751e'),                 # BIP350: v16, bech32m
        ('bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs', 'main',
         '5210751e76e8199196d454941c45d1b3a323'),               # BIP350: v2, bech32m
    ]
    INVALID = [
        ('bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5', 'main'),        # bad checksum
        ('bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd', 'main'),  # v1, bech32
        ('tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7', 'main'),
        ('1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN3', 'main'),                # base58 checksum
        ('bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh', 'regtest'),
    ]

    def test_vectors(self):
        for addr, net, spk in self.VALID:
            with self.subTest(addr=addr):
                self.assertEqual(A.to_script(addr, net).hex(), spk)
                self.assertEqual(A.from_script(bytes.fromhex(spk), net), addr.lower()
                                 if addr[:2].lower() in ('bc', 'tb') else addr)
        for addr, net in self.INVALID:
            with self.subTest(addr=addr):
                with self.assertRaises(A.AddressError):
                    A.to_script(addr, net)

    def test_another_chains_bech32_address_is_named(self):
        for addr, net, other in (
                ('tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7', 'main',
                 'testnet4'),
                ('BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4', 'regtest', 'mainnet'),
                ('bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4', 'testnet4', 'mainnet')):
            with self.subTest(addr=addr, net=net):
                with self.assertRaisesRegex(A.AddressError, 'that is a %s address' % other):
                    A.to_script(addr, net)

    def test_script_hashes(self):
        spk = bytes.fromhex('0014751e76e8199196d454941c45d1b3a323f1433bd6')
        self.assertEqual(A.esplora_scripthash(spk),
                         '%064x' % int.from_bytes(__import__('hashlib').sha256(spk).digest(),
                                                  'big'))
        self.assertEqual(A.electrum_scripthash(spk),
                         bytes.fromhex(A.esplora_scripthash(spk))[::-1].hex())


class TestElectrumScript(unittest.TestCase):
    def test_a_vault_script_round_trips(self):
        spk = Lock.new('PQB').script
        self.assertEqual(E.from_electrum(E.to_electrum(spk)), spk)

    def test_non_minimal_pushes_are_refused(self):
        for bad in ('0105', '4c0101', '4c02aabb'):
            with self.assertRaises(PqbError):
                E.to_electrum(bytes.fromhex(bad))

    @unittest.skipUnless(os.environ.get('PQB_ELECTRUM_PY'), 'set PQB_ELECTRUM_PY to an '
                         'Electrum venv python to cross-check against Electrum itself')
    def test_matches_electrum(self):
        import subprocess
        spk = Lock.new('PQB').script
        code = ('import sys, electrum.payment_identifier as m; s=bytes.fromhex(sys.argv[1]); '
                'print(m.script_to_string(s))')
        got = subprocess.run([os.environ['PQB_ELECTRUM_PY'], '-c', code, spk.hex()],
                             capture_output=True, text=True, check=True).stdout.strip()
        self.assertEqual(got, E.to_electrum(spk))


class TestPsbt(unittest.TestCase):
    def _tx(self):
        from test_framework.messages import CTransaction, CTxIn, CTxOut, COutPoint
        tx = CTransaction()
        tx.version = 2
        tx.nLockTime = 1234567890
        tx.vin.append(CTxIn(COutPoint(0x11, 0), b'\x51\x52', 0x80000001))
        tx.vout.append(CTxOut(5000, bytes.fromhex('0014' + '22' * 20)))
        return tx

    def test_build_parse_extract(self):
        tx = self._tx()
        data = P.build(tx, [{'final_scriptsig': b'\x51\x52', 'non_witness_utxo': b'\x00' * 10,
                             'proprietary': {P.PQ_CONFIG: b'PQB'}}])
        p = P.parse(P.b64(data))
        self.assertEqual(p['tx'].vin[0].scriptSig, b'')                 # unsigned
        self.assertEqual(P.proprietary(p, 0), {P.PQ_CONFIG: b'PQB'})
        self.assertEqual(P.extract(p).serialize().hex(), tx.serialize().hex())
        self.assertEqual(P.parse(data.hex())['tx'].serialize(), p['tx'].serialize())

    def test_unfinalized_and_garbage(self):
        p = P.parse(P.build(self._tx(), [{}]))
        with self.assertRaises(P.PsbtError):
            P.extract(p)
        for junk in (b'not a psbt', b'psbt\xff\x01', 'cHNidP8='):
            with self.assertRaises(P.PsbtError):
                P.parse(junk)

    def test_funding_template(self):
        """One output paying the vault script, one null placeholder input a wallet replaces,
        and the same bytes as @pqb/core's fundingTemplate for this input (checked against it)."""
        script = bytes((i * 7) & 255 for i in range(300))
        data = P.funding_template(script, 123456)
        p = P.parse(P.b64(data))
        self.assertEqual([(o.nValue, o.scriptPubKey) for o in p['tx'].vout], [(123456, script)])
        self.assertEqual(len(p['tx'].vin), 1)
        self.assertEqual(p['tx'].vin[0].prevout.hash, 0)
        self.assertEqual(hashlib.sha256(data).hexdigest()[:16], JS_TEMPLATE_SHA256_PREFIX)
        with self.assertRaises(P.PsbtError):
            P.extract(p)                                    # nothing signed: never broadcastable

    def test_read_tx_or_psbt(self):
        tx = self._tx()
        got, form = P.read_tx_or_psbt(tx.serialize().hex())
        self.assertEqual((got.serialize(), form), (tx.serialize(), 'hex'))
        data = P.build(tx, [{'final_scriptsig': b'\x51\x52'}])
        got, form = P.read_tx_or_psbt(P.b64(data))
        self.assertEqual((got.serialize(), form), (tx.serialize(), 'psbt'))


class TestPsbtRobustness(unittest.TestCase):
    """Found by fuzzing: the vendored parser trusts count fields."""

    def test_a_huge_input_count_is_refused_at_once(self):
        import time
        raw = bytes.fromhex('02000000') + b'\xfe\xff\xff\x4c\x00' + b'\x00' * 60
        t = time.time()
        with self.assertRaises(P.PsbtError):
            P.read_tx_or_psbt(raw.hex())
        with self.assertRaises(P.PsbtError):
            P.parse(P.MAGIC + b'\x01\x00' + bytes([len(raw)]) + raw + b'\x00')
        self.assertLess(time.time() - t, 1.0)

    def test_junk_is_a_clean_refusal(self):
        junks = (b'\xff\xfe\x00garbage', 'not hex at all',
                 b'psbt\xff\x01\x00\xff' + b'\xff' * 8, b'\x80' * 50)
        for junk in junks:
            with self.assertRaises(P.PsbtError):
                P.read_tx_or_psbt(junk)

    def test_mutations_never_crash_or_hang(self):
        import random
        import time
        tx = TestPsbt._tx(None)
        inp = {'final_scriptsig': b'\x51\x52', 'non_witness_utxo': b'\x00' * 10}
        seeds = [P.build(tx, [inp]), tx.serialize()]
        rng = random.Random(3)
        t = time.time()
        for _ in range(3000):
            d = bytearray(rng.choice(seeds))
            for _k in range(rng.randint(1, 5)):
                if not d:
                    break
                i = rng.randrange(len(d))
                r = rng.random()
                if r < 0.5:
                    d[i] = rng.randrange(256)
                elif r < 0.75:
                    del d[i:i + rng.randint(1, 20)]
                else:
                    d[i:i] = bytes(rng.randrange(256) for _ in range(rng.randint(1, 8)))
            try:
                P.read_tx_or_psbt(bytes(d))
            except PqbError:
                pass
        self.assertLess(time.time() - t, 30)


class TestSlipstream(unittest.TestCase):
    def _api(self, replies, client_code=''):
        seen = []

        def urlopen(req, timeout=30):
            seen.append((req.get_method(), req.full_url, req.data))
            code, body = replies.pop(0)
            if code != 200:
                raise urllib.error.HTTPError(req.full_url, code, 'x', {},
                                             io.BytesIO(json.dumps(body).encode()))
            return _Resp(json.dumps(body).encode())
        return B.Slipstream('main', urlopen=urlopen, sleep=lambda s: None,
                            client_code=client_code), seen

    def test_rates_submit_and_refusal(self):
        api, seen = self._api([(200, {'submit_fee_rate': 2.5}),
                               (200, {'status': 'success', 'message': 'ab' * 32}),
                               (400, {'status': 'error', 'message': 'min fee not met'})])
        self.assertEqual(api.rates(), 2.5)
        self.assertEqual(api.submit('00ff'), (True, 'ab' * 32))
        self.assertEqual(api.submit('00ff'), (False, 'min fee not met'))
        self.assertEqual(seen[1][:2], ('POST', 'https://slipstream.mara.com/api/transactions'))
        self.assertEqual(json.loads(seen[1][2]), {'tx_hex': '00ff'})
        with self.assertRaises(B.BroadcastError):
            B.Slipstream('regtest')          # no Slipstream where you mine your own blocks

    def test_a_client_code_goes_in_the_submission_body_only(self):
        api, seen = self._api([(200, {'submit_fee_rate': 1.0}),
                               (200, {'status': 'success', 'message': 'ab' * 32})],
                              client_code='code-from-mara')
        self.assertTrue(api.has_client_code)
        api.rates()
        api.submit('00ff')
        self.assertIsNone(seen[0][2])                                  # not on GETs
        self.assertNotIn('code-from-mara', seen[0][1])
        self.assertEqual(json.loads(seen[1][2]),
                         {'tx_hex': '00ff', 'client_code': 'code-from-mara'})

    def test_client_code_comes_from_env_or_a_file(self):
        self.assertIsNone(B.load_client_code({}))
        self.assertEqual(B.load_client_code({B.CLIENT_CODE_ENV: ' abc \n'}), 'abc')
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, 'code')
            with open(path, 'w') as f:
                f.write('fromfile\n')
            self.assertEqual(B.load_client_code({B.CLIENT_CODE_FILE_ENV: path}), 'fromfile')
            with self.assertRaises(B.BroadcastError):
                B.load_client_code({B.CLIENT_CODE_FILE_ENV: path + '-missing'})

    def test_the_bytes_are_on_disk_before_the_api_is_called(self):
        api, _seen = self._api([(400, {'status': 'error', 'message': 'nope'})])
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(B.BroadcastError):
                B.submit('00ff', 'slipstream', None, d, 's.hex', network='main', slipstream=api)
            with open(os.path.join(d, 's.hex')) as f:
                self.assertEqual(f.read().strip(), '00ff')

    def test_fee_floor_uses_slipstream_rates(self):
        api, _seen = self._api([(200, {'submit_fee_rate': 12.0})])
        rate, want, warn = B.fee_floor(8000, 1563, None, slipstream=api)
        self.assertEqual(want, 12.0)
        self.assertIn('cannot be raised', warn)

    def test_no_libre_relay_claim(self):
        with self.assertRaises(B.BroadcastError) as e:
            B.check_method(None, 'main')
        self.assertIn('Libre Relay', str(e.exception))
        self.assertIn('refuses', str(e.exception))


class TestSlipstreamIsTheRelay(unittest.TestCase):
    def test_default_routes(self):
        self.assertEqual(B.default_method('main'), 'slipstream')
        self.assertEqual(B.default_method('testnet4'), 'slipstream')
        self.assertEqual(B.default_method('regtest'), 'generateblock')
        # Every network the tool offers has a route to a miner, which is the reason it offers
        # these three and not signet or testnet3: a spend is refused by every mempool on every
        # chain, so a lock made where nothing will mine it could be funded and never opened.
        for net in A.NETWORKS:
            self.assertIsNotNone(B.default_method(net), net)
        # and a network with no route is still refused rather than silently dropped
        with self.assertRaises(B.BroadcastError) as e:
            B.check_method(B.default_method('signet'), 'signet')
        self.assertIn('signet', str(e.exception))

    def test_auto_fee(self):
        class SS:
            def rates(self):
                return 3.0

        class Ch:
            def fee_rate(self, blocks):
                return 7.0
        fee, rate, why = B.auto_fee(1563, Ch(), SS())
        self.assertEqual(rate, 10.5)                         # max(3, 7) x 1.5
        self.assertEqual(fee, 16412)                         # ceil(1563 x 10.5)
        self.assertIn('Slipstream floor 3.00', why)
        fee, rate, _ = B.auto_fee(1000, None, None)
        self.assertEqual((fee, rate), (3000, 3.0))           # no live rate: 2 sat/vB x 1.5

        class TestSS:
            network = 'testnet4'

            def rates(self):
                return 1.0

        class TestCh:
            def fee_rate(self, blocks):
                return 1.0
        fee, rate, why = B.auto_fee(1581, TestCh(), TestSS())
        self.assertEqual((fee, rate), (1581, 1.0))           # testnet4: the bare floor
        self.assertNotIn('headroom', why)

    def test_fee_argument(self):
        from pqb.cli import _fee_arg
        self.assertEqual(_fee_arg('auto'), 'auto')
        self.assertEqual(_fee_arg('AUTO'), 'auto')
        self.assertEqual(_fee_arg('8000'), 8000)
        import argparse
        for bad in ('0', '-5', 'lots'):
            with self.assertRaises(argparse.ArgumentTypeError):
                _fee_arg(bad)


class TestSlipstreamInWatchAndFund(unittest.TestCase):
    """watch reports Slipstream's view; fund refuses a fee Slipstream would refuse."""

    def setUp(self):
        from pqb.vault import Vault
        self.tmp = tempfile.TemporaryDirectory()
        self.v = Vault.init(os.path.join(self.tmp.name, 'v'), 'PQB')

    def tearDown(self):
        self.tmp.cleanup()

    def test_watch_shows_slipstream_status(self):
        from pqb import cli
        self.v.set_funding({'txid': 'cd' * 32, 'vout': 0, 'amount': 5000, 'network': 'main',
                            'via': 'slipstream', 'confirmed': False, 'raw': '00'})

        class Chain:
            kind = 'esplora'

            def network(self):
                return 'main'

            def describe(self):
                return 'fake'

            def utxos(self, spk):
                return []

            def outspend(self, txid, vout):
                return {'spent': False, 'txid': None}
        asked = []

        def status(self, txid):
            asked.append(txid)
            return {'message': 'Transaction is in the Slipstream mempool'}
        out = io.StringIO()
        with mock.patch('pqb.chain.open_chain', lambda a, network=None: Chain()), \
                mock.patch.object(B.Slipstream, 'status', status), mock.patch('sys.stdout', out):
            rc = cli.main(['--vault', self.v.path, '--json', 'watch'])
        info = json.loads(out.getvalue())
        self.assertEqual(rc, 0)
        self.assertEqual(asked, ['cd' * 32])
        self.assertIn('Slipstream, funding: Transaction is in the Slipstream mempool',
                      info['events'])

    def test_funding_under_the_floor_is_refused_before_sending(self):
        from test_framework.messages import CTransaction, CTxIn, CTxOut, COutPoint
        from pqb import cli
        prev = CTransaction()
        prev.version = 2
        prev.vin.append(CTxIn(COutPoint(1, 0), b'\x51'))
        prev.vout.append(CTxOut(100_000, b'\x51'))
        tx = CTransaction()
        tx.version = 2
        tx.vin.append(CTxIn(COutPoint(int(prev.txid_hex, 16), 0), b'\x51' * 100))
        tx.vout.append(CTxOut(99_990, self.v.lock.script))          # a 10 sat fee

        class Chain:
            def tx_hex(self, txid):
                return prev.serialize().hex()
        with mock.patch.object(B.Slipstream, 'rates', lambda self: 2.0), \
                mock.patch('sys.stdout', io.StringIO()):
            with self.assertRaises(PqbError) as e:
                cli._check_funding_fee(tx, Chain(), 'main')
            self.assertIn('Nothing was sent', str(e.exception))
            tx.vout[0].nValue = 80_000             # 20,000 sats on this ~5 kvB tx: ~4 sat/vB
            cli._check_funding_fee(tx, Chain(), 'main')


class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class TestEsplora(unittest.TestCase):
    def test_queries_use_the_unreversed_hash_and_https(self):
        seen = []
        spk = b'\x51'

        def urlopen(req, timeout=30):
            seen.append(req.full_url)
            if req.full_url.endswith('/utxo'):
                return _Resp(json.dumps([{'txid': 'ab' * 32, 'vout': 1, 'value': 7,
                                          'status': {'block_height': 9}}]).encode())
            raise AssertionError(req.full_url)
        c = C.EsploraChain('https://example.org/api/', 'main', urlopen=urlopen,
                           sleep=lambda s: None)
        self.assertEqual(c.utxos(spk), [{'txid': 'ab' * 32, 'vout': 1, 'value': 7,
                                         'height': 9}])
        self.assertIn(A.esplora_scripthash(spk), seen[0])
        with self.assertRaises(C.ChainError):
            C.EsploraChain('http://example.org/api', 'main')
        C.EsploraChain('http://127.0.0.1:3000', 'regtest')           # local is fine

    def test_retries_then_reports(self):
        calls = []

        def urlopen(req, timeout=30):
            calls.append(1)
            raise urllib.error.HTTPError(req.full_url, 503, 'busy', {}, io.BytesIO(b'busy'))
        c = C.EsploraChain('https://example.org/api', 'main', urlopen=urlopen,
                           sleep=lambda s: None)
        with self.assertRaises(C.ChainError):
            c.tx_hex('00' * 32)
        self.assertEqual(len(calls), 5)

    def test_descriptor_checksum(self):
        from test_framework.descriptors import descsum_check
        self.assertTrue(descsum_check(C.descriptor(b'\x51\x52')))


class TestBroadcastRoutes(unittest.TestCase):
    def test_methods(self):
        self.assertEqual(B.default_method('regtest'), 'generateblock')
        with self.assertRaises(B.BroadcastError):
            B.check_method(None, 'main')                     # mainnet must say how
        with self.assertRaises(B.BroadcastError):
            B.check_method('generateblock', 'main')
        self.assertEqual(B.check_method('slipstream', 'main'), 'slipstream')

    def test_file_route_is_private(self):
        with tempfile.TemporaryDirectory() as d:
            res = B.submit('00ff', 'file', None, d, 'x.hex')
            self.assertEqual(stat.S_IMODE(os.stat(res['file']).st_mode), 0o600)
            res = B.submit('00ff', 'slipstream', None, d, 'y.hex', network='regtest')
            self.assertIn('unavailable', res['api'])                # no Slipstream on regtest

    def test_fee_floor(self):
        class Ch:
            def fee_rate(self, blocks):
                return 12.0
        rate, want, warn = B.fee_floor(8000, 1563, Ch())
        self.assertAlmostEqual(rate, 5.12, places=2)
        self.assertIn('cannot be raised', warn)
        self.assertNotIn('Slipstream', warn)            # it was the chain's estimate that asked
        self.assertIsNone(B.fee_floor(30000, 1563, Ch())[2])

    def test_floor_is_two_with_no_live_rate(self):
        """Slipstream takes the higher of twice the mempool priority rate and 2 sat/vB. With no
        live rate to read, 2 is the floor, so a spend priced under it has to be warned about
        while its fee can still be changed -- afterwards it never can."""
        class Mute:
            def rates(self):
                raise B.BroadcastError('unreachable')
        self.assertEqual(B.SLIPSTREAM_MIN_SAT_VB, 2.0)
        rate, want, warn = B.fee_floor(1645, 1606, None, Mute())   # 1.02 sat/vB, the old floor
        self.assertAlmostEqual(rate, 1.02, places=2)
        self.assertIsNone(want)
        self.assertIn('at least 2.00', warn)
        self.assertIsNone(B.fee_floor(3300, 1606, None, Mute())[2])   # 2.05 sat/vB clears it

    def test_a_live_floor_beats_the_mainnet_constant(self):
        """The floor is per network. teststream answers 1.00 while mainnet Slipstream is at
        2.00, so holding the mainnet number as a global minimum refuses testnet4 spends that
        teststream would take -- which is exactly what it did to 26c6e618 at 1.04 sat/vB."""
        class Test4:
            def rates(self):
                return 1.0
        rate, want, warn = B.fee_floor(1645, 1577, None, Test4())
        self.assertAlmostEqual(rate, 1.04, places=2)
        self.assertEqual(want, 1.0)
        self.assertIsNone(warn)                             # 1.04 clears teststream's 1.00

        class Main:
            def rates(self):
                return 2.0
        self.assertIn('at least 2.00', B.fee_floor(1645, 1577, None, Main())[2])


@unittest.skipUnless(HAVE_DOCKER, 'needs a running docker daemon')
class TestWithBitcoinCore(unittest.TestCase):
    """The external-wallet flow, with Bitcoin Core as the wallet and the judge."""

    @classmethod
    def setUpClass(cls):
        from pqb.node import Node
        cls.node = Node.up(container=CONTAINER)
        cls.tmp = tempfile.TemporaryDirectory()

    @classmethod
    def tearDownClass(cls):
        from pqb.node import Node
        cls.tmp.cleanup()
        if os.environ.get('PQB_KEEP_NODE') != '1':
            Node.down(container=CONTAINER)

    def pq(self, *argv, typed=''):
        """pqb, with `init` making a rehearsal (elided) vault: these tests spend on regtest."""
        out = io.StringIO()
        with mock.patch('sys.stdout', out), mock.patch('builtins.input', lambda p='': typed):
            rc = rehearsal.main(['--node', 'docker:' + CONTAINER] + list(argv))
        return rc, out.getvalue()

    def core(self, *args, wallet='pqw'):
        return self.node.call(*args, wallet=wallet)

    def test_external_wallet_psbt_and_handoff(self):
        d = self.tmp.name
        v = os.path.join(d, 'vault')
        self.assertEqual(self.pq('--vault', v, 'init', 'PQB')[0], 0)
        rc, out = self.pq('--vault', v, '--network', 'regtest', 'fund', '--request',
                          os.path.join(d, 'req'), '--amount', '0.002')
        self.assertEqual(rc, 0, out)
        with open(os.path.join(d, 'req', 'unfunded.hex')) as f:
            unfunded = f.read().strip()
        funded = self.core('fundrawtransaction', unfunded, json.dumps({'fee_rate': 5}),
                           'false')['hex']
        signed = self.core('signrawtransactionwithwallet', funded)
        self.assertTrue(signed['complete'])
        path = os.path.join(d, 'signed.hex')
        with open(path, 'w') as f:
            f.write(signed['hex'])
        rc, out = self.pq('--vault', v, 'fund', '--import', path, '--via', 'generateblock')
        self.assertEqual(rc, 0, out)
        self.assertIn('scriptpubkey', out)                  # the mempool said no, as it should

        rc, out = self.pq('--vault', v, '--json', 'watch')
        info = json.loads(out)
        self.assertEqual([u['value'] for u in info['utxos']], [200000])
        # Core watches the vault with no pqb and no keys: the raw() descriptor
        self.node.call('createwallet', 'pqwatch', 'true', 'true', '', 'false', 'true')
        got = self.core('importdescriptors',
                        json.dumps([{'desc': info['descriptor'], 'timestamp': 0}]),
                        wallet='pqwatch')
        self.assertTrue(got[0]['success'])
        bal = self.core('getbalances', wallet='pqwatch')['mine']['trusted']
        self.assertAlmostEqual(float(bal), 0.002)

        psbt = os.path.join(d, 'spend.psbt')
        rc, out = self.pq('--vault', v, 'sign', '--psbt', psbt)
        self.assertEqual(rc, 0, out)
        with open(psbt) as f:
            text = f.read().strip()
        dec = self.core('decodepsbt', text)
        self.assertIn('final_scriptSig', dec['inputs'][0])
        prop = dec['inputs'][0]['proprietary']
        self.assertEqual(len(prop), 4)               # script sha256, config, note, version
        self.assertIn(b'v1'.hex(), [x['value'] for x in prop])
        fin = self.core('finalizepsbt', text)
        with open(os.path.join(v, 'spend.json')) as f:
            spend = json.load(f)
        self.assertTrue(fin['complete'])
        self.assertEqual(fin['hex'], spend['raw'])

        rc, out = self.pq('--vault', v, 'broadcast', '--via', 'file', '--accept-node-as-oracle',
                          '--confirm-single-broadcast')
        self.assertEqual(rc, 0, out)
        outbox = os.path.join(v, 'outbox')
        name = [n for n in os.listdir(outbox) if n.startswith('spend-')][0]
        with open(os.path.join(outbox, name)) as f:
            raw = f.read().strip()
        self.assertEqual(raw, spend['raw'])
        rc, out = self.pq('--vault', v, 'broadcast', '--via', 'file', '--accept-node-as-oracle',
                          '--confirm-single-broadcast')
        self.assertEqual(rc, 1)                              # broadcast-once holds
        addr = self.core('getnewaddress')
        self.node.call('generateblock', addr, json.dumps([raw]))   # Slipstream, by hand
        rc, out = self.pq('--vault', v, '--json', 'watch')
        self.assertEqual(json.loads(out)['events'], ['the spend is on chain'])
        rc, out = self.pq('--vault', v, '--json', 'watch')
        self.assertEqual(json.loads(out)['events'], [])     # recorded once

    def test_auto_fee_export(self):
        v = os.path.join(self.tmp.name, 'vault-auto')
        self.pq('--vault', v, 'init', 'PQB')
        self.assertEqual(self.pq('--vault', v, 'fund', '--amount', '0.001')[0], 0)
        addr = self.core('getnewaddress')
        rc, out = self.pq('--vault', v, 'grind', 'export', '--to', addr, '--fee-sats', 'auto')
        self.assertEqual(rc, 0, out)
        self.assertIn('automatic fee', out)
        from pqb import grind
        p = grind.Packet.load(os.path.join(v, 'grind', 'stage0.packet.json'))
        from test_framework.messages import tx_from_hex
        fee = 100000 - sum(o.nValue for o in tx_from_hex(p['tx_template']).vout)
        self.assertGreaterEqual(fee, 2 * 1400)               # >= 2 sat/vB on a ~1.5 kvB spend

    def test_observed_funding_and_double_payment(self):
        d = self.tmp.name
        v = os.path.join(d, 'vault2')
        self.assertEqual(self.pq('--vault', v, 'init', 'PQB')[0], 0)
        from pqb.vault import Vault
        spk = Vault.open(v).lock.script.hex()
        from test_framework.messages import CTransaction, CTxOut
        for _ in range(2):
            tx = CTransaction()
            tx.version = 2
            tx.vout.append(CTxOut(150000, bytes.fromhex(spk)))
            f = self.core('fundrawtransaction', tx.serialize_without_witness().hex(),
                          json.dumps({'fee_rate': 5}), 'false')['hex']
            s = self.core('signrawtransactionwithwallet', f)['hex']
            self.node.call('generateblock', self.core('getnewaddress'), json.dumps([s]))
            if _ == 0:
                rc, out = self.pq('--vault', v, 'watch', '--record')
                self.assertIn('recorded the funding', out)
        rc, out = self.pq('--vault', v, 'watch')
        self.assertIn('paid 2 times', out)

    def test_a_spend_the_vault_did_not_make_raises_an_alert(self):
        from pqb.address import to_script
        from pqb.spend import Spend
        from pqb.vault import Vault
        v = os.path.join(self.tmp.name, 'vault3')
        self.pq('--vault', v, 'init', 'PQB')
        self.assertEqual(self.pq('--vault', v, 'fund', '--amount', '0.001')[0], 0)
        vv = Vault.open(v)
        f = vv.funding
        # an elided script has no anti-replay: anyone who could build a witness can redirect it
        other = Spend.assemble(vv.lock, f, [(f['amount'] - 5000, to_script(
            'bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080', 'regtest'))])
        self.node.call('generateblock', self.core('getnewaddress'), json.dumps([other.raw_hex]))
        rc, out = self.pq('--vault', v, '--json', 'watch')
        self.assertEqual(rc, 2)
        self.assertTrue(json.loads(out)['events'][0].startswith('ALERT'))
