"""End to end against a real bitcoind: fund, spend, and prove the node was really checking.

Skipped unless docker is available. Turns "Bitcoin Core's script interpreter accepts it" into
"a node put it in a block".
"""
import os
import shutil
import subprocess
import tempfile
import unittest

import pqb
from pqb.node import Node
from pqb.spend import Spend, default_outputs
from pqb.vault import Vault

import rehearsal

CONTAINER = os.environ.get('PQB_TEST_CONTAINER', 'pqb-test')


def _docker_running():
    """The docker CLI is installed AND its daemon answers (Docker Desktop can be stopped)."""
    if shutil.which('docker') is None:
        return False
    try:
        return subprocess.run(['docker', 'info'], capture_output=True, timeout=20).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


HAVE_DOCKER = _docker_running()


@unittest.skipUnless(HAVE_DOCKER, 'needs a running docker daemon')
class TestOnARealNode(unittest.TestCase):
    node = None
    tmp = None

    @classmethod
    def setUpClass(cls):
        cls.node = Node.up(container=CONTAINER)
        cls.tmp = tempfile.TemporaryDirectory()

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()
        if os.environ.get('PQB_KEEP_NODE') != '1':
            Node.down(container=CONTAINER)

    def _vault(self, name, tag='PQB'):
        """A rehearsal (elided) vault: a real one cannot be spent without the 2^46 grind."""
        return rehearsal.vault(os.path.join(self.tmp.name, name), tag)

    def _fund(self, v, sats=100000):
        from pqb.cli import _build_funding_tx
        raw = _build_funding_tx(self.node, v.lock, sats, 5)
        txid = self.node.txid_of(raw)
        relay = self.node.relay_check(raw)
        self.node.submit_miner_direct(raw)
        vout, got = self.node.find_output(txid, v.lock.scriptpubkey_hex)
        v.set_funding({'txid': txid, 'vout': vout, 'amount': got,
                       'network': self.node.info()['chain']})
        return relay, txid, vout, got

    def test_node_is_the_expected_shape(self):
        info = self.node.info()
        self.assertEqual(info['chain'], 'regtest')
        self.assertGreaterEqual(info['blocks'], 101)

    def test_the_funding_transaction_is_non_standard(self):
        """Not just the spend: a bare multi-kilobyte output makes the FUNDING tx unrelayable."""
        v = self._vault('nonstd')
        relay, _txid, _vout, _got = self._fund(v)
        self.assertFalse(relay['accepted'])
        self.assertIn('scriptpubkey', relay['reason'])

    def test_fund_spend_and_confirm(self):
        v = self._vault('happy')
        _relay, ftxid, vout, got = self._fund(v)
        outputs, _dest = default_outputs(self.node, got, 5000)
        sp = Spend.assemble(v.lock, v.funding, outputs)

        # the spend is non-standard too, for a different reason: its INPUT is
        relay = self.node.relay_check(sp.raw_hex)
        self.assertFalse(relay['accepted'])

        block = self.node.submit_miner_direct(sp.raw_hex)
        self.assertTrue(self.node.block_contains(block, sp.txid))
        self.assertFalse(self.node.outpoint_is_unspent(ftxid, vout))
        v.arm_broadcast(sp.txid, 'generateblock', 'regtest', sp.revealed_secrets.values())
        with self.assertRaises(pqb.AlreadyBroadcast):
            v.assert_not_broadcast('broadcast')

    def test_multiple_outputs_are_accepted(self):
        """Plain SIGHASH_ALL, so the transaction shape is not constrained -- unlike QSB, whose
        dummy signatures need the input index to be at least the number of outputs."""
        for nout in (1, 2, 3, 5):
            with self.subTest(outputs=nout):
                v = self._vault('nout%d' % nout)
                _r, _f, _vo, got = self._fund(v)
                per = (got - 6000) // nout
                addr = self.node.call('getnewaddress', wallet=self.node.wallet)
                spk = self.node.call('getaddressinfo', addr,
                                     wallet=self.node.wallet)['scriptPubKey']
                sp = Spend.assemble(v.lock, v.funding,
                                    [(per, bytes.fromhex(spk)) for _ in range(nout)])
                block = self.node.submit_miner_direct(sp.raw_hex)
                self.assertTrue(self.node.block_contains(block, sp.txid))

    def test_negative_controls_are_rejected_at_the_right_opcode(self):
        """A verifier that accepts anything proves nothing. Two faults, two distinct opcodes."""
        v = self._vault('control')
        _r, _f, _vo, got = self._fund(v)
        outputs, _dest = default_outputs(self.node, got, 5000)
        good = Spend.assemble(v.lock, v.funding, outputs)
        self.assertTrue(good.core_ok is not False, good.core_error)

        cases = [
            ({'pre0_0': bytes(32)}, 'OP_EQUALVERIFY'),
            ({'kn0': bytes(bytearray(good._out['vals']['kn0'][:-1])
                           + bytes([good._out['vals']['kn0'][-1] ^ 1]))},
             'OP_CHECKMULTISIGVERIFY'),
        ]
        for fault, want_op in cases:
            with self.subTest(fault=list(fault)[0]):
                bad = Spend.assemble(v.lock, v.funding, outputs, _fault_inject=fault)
                with self.assertRaises(pqb.NodeError) as cm:
                    self.node.submit_miner_direct(bad.raw_hex)
                self.assertIn(want_op, str(cm.exception))
        block = self.node.submit_miner_direct(good.raw_hex)
        self.assertTrue(self.node.block_contains(block, good.txid))

    def test_grind_packets_bind_to_the_real_spend(self):
        """A packet ground against a placeholder output solves a puzzle for a tx that never
        exists."""
        from pqb import grind
        from pqb.cli import _grind_tx_hex
        v = self._vault('grindbind')
        self._fund(v)
        addr = self.node.call('getnewaddress', wallet=self.node.wallet)
        tx_hex, dest = _grind_tx_hex(v, self.node, addr, 8000)
        self.assertEqual(dest, addr)
        packets = grind.packets_for_lock(v.lock, tx_hex)
        self.assertEqual(packets[0]['tx_template'], tx_hex)
        # the template spends the vault's actual outpoint, not a placeholder
        self.assertIn(v.funding['txid'], _reversed_hex(packets[0]['tx_template']))
        # and a different fee is a different template, so a different search
        other, _d = _grind_tx_hex(v, self.node, addr, 9000)
        self.assertNotEqual(other, tx_hex)

    def test_a_pinning_solution_past_2_32_confirms(self):
        """Grind with a weakened predicate (two DER bytes instead of a full solve) at nonces
        nLockTime alone could never reach, then verify, sign and mine through the CLI.

        The puzzles are elided, so Core does not check the predicate; what this proves is the
        nonce itself: the fields are consensus-final (nLockTime enforced, BIP68 off), the grinder,
        `grind verify` and `sign` agree on the sighash, and the result is bound to the spend.
        """
        from pqb import cli, grind
        import io
        from contextlib import redirect_stdout

        def run(*argv):
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = rehearsal.main(['--vault', v.path, '--node', 'docker:' + CONTAINER]
                                    + list(argv))
            return rc, buf.getvalue()

        starts = {
            'just past 2^32': (1 << 32) + 1,
            'nLockTime near its top, nSequence non-final': 6 * grind.PIN_LT_N - 400,
            'high nSequence bits': (1 << 60) + 12345,
        }
        for label, start in starts.items():
            with self.subTest(start=label):
                v = self._vault('pin-%x' % start)
                self._fund(v)
                addr = self.node.call('getnewaddress', wallet=self.node.wallet)
                rc, out = run('grind', 'export', '--stage', '0', '--to', addr, '--fee-sats', '8000')
                self.assertEqual(rc, 0, out)
                packet_path = os.path.join(v.grind_dir, 'stage0.packet.json')
                rc, out = run('grind', 'run', packet_path, '--partial', '2',
                              '--start', str(start), '--count', '30000')
                self.assertEqual(rc, 0, out)
                result = grind.load_result(os.path.join(v.grind_dir, 'stage0.result.json'))
                nonce = result['solution']['nonce']
                self.assertGreaterEqual(nonce, start)
                self.assertGreater(nonce, 1 << 32)
                rc, out = run('grind', 'verify', os.path.join(v.grind_dir, 'stage0.result.json'))
                self.assertIn('matches the claim      yes', out)
                z = grind.verify(v.lock, grind.Packet.load(packet_path), result)['z']

                # signing with a different fee is refused: the solution is for the other spend
                rc, out = run('sign', '--to', addr, '--fee-sats', '8001', '--pin-nonce', str(nonce))
                self.assertEqual(rc, 1, out)
                self.assertIn('not the one the pinning stage was ground against', out)
                rc, out = run('sign', '--to', addr, '--fee-sats', '8000', '--pin-nonce', str(nonce))
                self.assertEqual(rc, 0, out)

                v = Vault.open(v.path)
                sp = cli._rebuild_spend(v)
                self.assertEqual((sp.tx.nLockTime, sp.tx.vin[0].nSequence),
                                 grind.pin_fields(nonce))
                self.assertLess(sp.tx.vin[0].nSequence, 0xFFFFFFFF, 'nLockTime not enforced')
                self.assertEqual(sp.sighashes[0], z, 'sign and the grinder disagree on stage 0')
                if label == 'just past 2^32':
                    # negative control: the node does enforce nLockTime with this nSequence
                    mtp = self.node.call('getblockchaininfo')['mediantime']
                    late = Spend.assemble(v.lock, v.funding,
                                          [(o.nValue, o.scriptPubKey) for o in sp.tx.vout],
                                          locktime=mtp + 86400, sequence=grind.pin_fields(nonce)[1])
                    with self.assertRaises(pqb.NodeError) as cm:
                        self.node.submit_miner_direct(late.raw_hex)
                    self.assertIn('non-final', str(cm.exception))
                block = self.node.submit_miner_direct(sp.raw_hex)
                self.assertTrue(self.node.block_contains(block, sp.txid))

    def test_every_stage_from_the_grind_confirms(self):
        """The whole pipeline through the CLI, every stage from a grind result: export, search,
        export the next round on that result, ..., sign from the results, broadcast.

        Partial solves stand in for full ones (the script's puzzles are elided), so what this
        proves is the plumbing: the pinning nonce, round 1 avoiding round 0's picks, the menu
        entries, and each puzzle key in the exact encoding and recovery variant the grinder
        solved all reach the witness, sign's sighashes are the ones the grinder searched, and
        Core accepts the transaction.
        """
        from pqb import cli, grind
        import io
        from contextlib import redirect_stdout

        v = self._vault('fullgrind')
        self._fund(v)
        addr = self.node.call('getnewaddress', wallet=self.node.wallet)

        def run(*argv):
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = rehearsal.main(['--vault', v.path, '--node', 'docker:' + CONTAINER]
                                    + list(argv))
            return rc, buf.getvalue()

        for stage in range(3):
            rc, out = run('grind', 'export', '--to', addr, '--fee-sats', '7000',
                          rehearsal.PARTIAL)
            self.assertEqual(rc, 0, out)
            packet = os.path.join(v.grind_dir, 'stage%d.packet.json' % stage)
            self.assertTrue(os.path.isfile(packet), out)
            rc, out = run('grind', 'run', packet, '--partial', '2', '--count', '20000')
            self.assertEqual(rc, 0, out)
        results = [grind.load_result(os.path.join(v.grind_dir, 'stage%d.result.json' % k))
                   for k in range(3)]
        sel0, sel1 = results[1]['solution']['selection'], results[2]['solution']['selection']
        self.assertFalse(set(sel0) & set(sel1), 'round 1 reused a slot round 0 consumed')

        # partial solves are not a spend: only the rehearsal helper builds on them
        self.assertIsNone(grind.witness_plan(v.lock, v.grind_dir))
        rc, out = run('sign', rehearsal.PARTIAL)
        self.assertEqual(rc, 0, out)
        self.assertIn('every stage', out)

        v = Vault.open(v.path)
        sp = cli._rebuild_spend(v)
        plan = grind.witness_plan(v.lock, v.grind_dir, require_full=False)
        self.assertEqual(sp.selection, [sel0, sel1])
        self.assertEqual(sp.sighashes, [st['z'] for st in plan['stages']])
        self.assertEqual([d.hex() for d in sp.puzzle_digests],
                         [r['solution']['digest'] for r in results])
        for slot, key in plan['puzzle_keys'].items():
            self.assertEqual(sp._out['vals'][slot], key)
        self.assertEqual(sp.tx.vout[0].nValue, v.funding['amount'] - 7000)

        rc, out = run('broadcast', '--confirm-single-broadcast', '--accept-node-as-oracle')
        self.assertEqual(rc, 0, out)
        self.assertFalse(self.node.outpoint_is_unspent(v.funding['txid'], v.funding['vout']))

    def test_core_accepts_every_encoding_and_recovery_variant(self):
        """A solution can land on any serialisation (compressed, uncompressed, hybrid) and any
        recovery point (recid 2 and 3 are x = r + n). The witness must carry exactly that key,
        so Core has to accept each of them in the menu's CHECKSIG."""
        from pqb import grind
        import coincurve
        import l1gen
        v = self._vault('encodings')
        self._fund(v)
        outputs, _dest = default_outputs(self.node, v.funding['amount'], 5000)
        base = Spend.assemble(v.lock, v.funding, outputs)
        res, N = v.lock._res, l1gen.N_ORD

        def key(menu, j, variant, enc, z, only33):
            r, s = menu['r'], menu['s'][j]
            pt = grind.recovery_points(r, 4 if variant > 1 else 2)[variant]
            rinv = pow(r, N - 2, N)
            A = coincurve.PublicKey(pt['point'].format(False)).multiply(
                ((rinv * s) % N).to_bytes(32, 'big'))
            neg = (N - (rinv * int(z, 16)) % N) % N
            q = coincurve.PublicKey.combine_keys(
                [A, coincurve.PublicKey.from_secret(neg.to_bytes(32, 'big'))])
            return grind.encodings(q, only33)[enc]

        z = base.sighashes
        keys = {'knpin': key(res['menu'], 5, 1, 2, z[0], False),         # hybrid
                'kn0': key(res['rmenu'][0], 7, 3, 1, z[1], False),           # recid 3, 65 B
                'kn1': key(res['rmenu'][1], 2, 2, 0, z[2], True)}            # recid 2, 33 B
        sp = Spend.assemble(v.lock, v.funding, outputs, menu_pick={'pin': 5, 0: 7, 1: 2},
                            puzzle_keys=keys)
        self.assertEqual(len(sp._out['vals']['knpin']), 65)
        block = self.node.submit_miner_direct(sp.raw_hex)
        self.assertTrue(self.node.block_contains(block, sp.txid))

    def test_a_real_puzzle_script_is_rejected_until_it_is_solved(self):
        """The real script: the rehearsal's size and shape, unspendable without the grind."""
        elided = self._vault('elided-twin').lock
        v = Vault.init(os.path.join(self.tmp.name, 'realpuz'), 'PQB')
        self.assertFalse(v.lock.puzzles_elided)
        self.assertEqual((v.lock.opcodes, len(v.lock.script), v.lock.peak_stack),
                         (elided.opcodes, len(elided.script), elided.peak_stack))
        self._fund(v)
        outputs, _dest = default_outputs(self.node, v.funding['amount'], 5000)
        sp = Spend.assemble(v.lock, v.funding, outputs)
        with self.assertRaises(pqb.NodeError) as cm:
            self.node.submit_miner_direct(sp.raw_hex)
        self.assertIn('Non-canonical DER signature', str(cm.exception))

    def test_every_recommended_row_confirms(self):
        for tag in (pqb.TAG,):
            with self.subTest(config=tag):
                v = self._vault('row-%s' % tag.replace('+', 'p'), tag)
                _r, _f, _vo, got = self._fund(v)
                outputs, _dest = default_outputs(self.node, got, 8000)
                sp = Spend.assemble(v.lock, v.funding, outputs)
                block = self.node.submit_miner_direct(sp.raw_hex)
                self.assertTrue(self.node.block_contains(block, sp.txid),
                                '%s did not confirm' % tag)
                self.assertEqual(sp.nfound[1:], v.lock.config.t)


def _reversed_hex(tx_hex):
    """Outpoint txids are serialised little-endian; search the byte-reversed form."""
    raw = bytes.fromhex(tx_hex)
    return raw[::-1].hex()


if __name__ == '__main__':
    unittest.main()
