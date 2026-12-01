"""The ECDSA co-signature: the classical check a classical attacker has to break as well.

Derivation, signing, the two rules that guard it (R8 on the script, R9 on the witness) with
their negative controls, and Bitcoin Core's own verdict on honest and forged spends.
"""
import hashlib
import unittest

from pqb import rules
from pqb.configs import get
from pqb.errors import VaultError
from pqb.lock import Lock
from pqb.oracle import CONSENSUS_FLAGS, active

import rehearsal
from pqb.spend import Spend

FUNDING = {'txid': '11' * 32, 'vout': 0, 'amount': 100000}
DEST = [(99000, bytes.fromhex('0014' + '00' * 20))]
SEED = bytes(range(32))
N = rules.N_ORDER

#: Policy flags on top of consensus that an honest co-signature must also satisfy.
POLICY = CONSENSUS_FLAGS + ['STRICTENC', 'LOW_S', 'NULLFAIL', 'MINIMALDATA', 'SIGPUSHONLY']


def h160(b):
    return hashlib.new('ripemd160', hashlib.sha256(b).digest()).digest()


def _status(lock, rid, spend=None):
    for r, s, d in rules.run_all(lock, spend):
        if r.id == rid:
            return s, d
    raise AssertionError('no rule %s' % rid)


class _Patched:
    """A lock whose script bytes were edited after the build (for the script-rule controls)."""

    def __init__(self, lock, script):
        self.script, self.config, self.manifest = script, lock.config, lock.manifest
        self._res = lock._res
        self.seed = lock.seed


class TestDerivation(unittest.TestCase):
    def test_the_key_is_a_function_of_the_seed(self):
        a, b = Lock.build(get(), SEED), Lock.build(get(), SEED)
        c = Lock.build(get(), bytes(32) + b'\x01' * 32)
        self.assertEqual(a.cosig_pubkey, b.cosig_pubkey)
        self.assertNotEqual(a.cosig_pubkey, c.cosig_pubkey)
        self.assertEqual(len(a.cosig_pubkey), 33)
        self.assertIn(a.cosig_pubkey[0], (2, 3))

    def test_derivation_is_the_documented_one(self):
        """d = int(SHA256("pqb/v1|" || seed || "|cosig-key")) mod (n-1) + 1."""
        import coincurve
        secret = hashlib.sha256(b'pqb/v1|' + SEED + b'|cosig-key').digest()
        d = int.from_bytes(secret, 'big') % (N - 1) + 1
        want = coincurve.PublicKey.from_secret(d.to_bytes(32, 'big')).format(True)
        lock = Lock.build(get(), SEED)
        self.assertEqual(lock.cosig_pubkey, want)
        self.assertEqual(lock._res['cosig']['d'], d)

    def test_the_public_research_seed_has_a_public_key_too(self):
        import coincurve
        d = int.from_bytes(hashlib.sha256(b'cosig-key').digest(), 'big') % (N - 1) + 1
        lock = Lock.reproduce(get())
        self.assertEqual(lock.cosig_pubkey,
                         coincurve.PublicKey.from_secret(d.to_bytes(32, 'big')).format(True))

    def test_the_key_is_not_any_other_secret(self):
        lock = Lock.build(get(), SEED)
        d = lock._res['cosig']['d'].to_bytes(32, 'big')
        others = list(lock._res['wit'][0]) + list(lock._res['wit'][1])
        self.assertNotIn(d, others)
        self.assertNotIn(d[:20], [x[:20] for x in others])

    def test_the_script_commits_to_its_hash(self):
        lock = Lock.build(get(), SEED)
        self.assertTrue(lock.assert_cosig_matches())
        self.assertIn(h160(lock.cosig_pubkey), lock.script[:40])
        self.assertEqual(lock.public_record()['cosig_pubkey_hash160'],
                         h160(lock.cosig_pubkey).hex())
        self.assertNotIn(lock.cosig_pubkey, lock.script)           # only the hash is published

    def test_a_mismatched_seed_is_refused_before_any_grind(self):
        lock = Lock.build(get(), SEED)
        other = Lock.build(get(), b'\x07' * 32)
        lock._res = dict(lock._res, cosig=other._res['cosig'])
        with self.assertRaises(VaultError):
            lock.assert_cosig_matches()

    def test_the_private_key_never_reaches_a_record(self):
        lock = Lock.build(get(), SEED)
        d = lock._res['cosig']['d']
        sp = Spend.assemble(lock, FUNDING, DEST)
        for form in ('%064x' % d, '%x' % d, str(d), d.to_bytes(32, 'big').hex()):
            for record in (lock.public_record(), lock.manifest, sp.record()):
                self.assertNotIn(form, repr(record))
                self.assertNotIn(form, str(record))


class TestSigning(unittest.TestCase):
    def test_rfc6979_agrees_with_an_independent_implementation(self):
        """libsecp256k1 (coincurve) against Bitcoin Core's Python test framework."""
        import l1run
        from test_framework.key import ECKey
        for d, z in ((1, 1), (0xdeadbeef, 2 ** 255 + 12345), (N - 1, N - 2),
                     (int.from_bytes(hashlib.sha256(b'a').digest(), 'big') % N,
                      int.from_bytes(hashlib.sha256(b'b').digest(), 'big'))):
            k = ECKey()
            k.set(d.to_bytes(32, 'big'), True)
            want = k.sign_ecdsa(z.to_bytes(32, 'big'), low_s=True, rfc6979=True) + b'\x01'
            self.assertEqual(l1run.cosig_sign(d, z), want)

    def test_deterministic_and_low_s(self):
        import l1run
        a = l1run.cosig_sign(12345, 6789)
        self.assertEqual(a, l1run.cosig_sign(12345, 6789))
        self.assertTrue(rules.strict_der(a))
        self.assertLessEqual(rules._der_rs(a)[1], N // 2)
        self.assertEqual(a[-1], 0x01)

    def test_the_cosig_signs_the_full_script_sighash(self):
        lock = Lock.build(get(), SEED)
        sp = Spend.assemble(lock, FUNDING, DEST)
        from pqb.oracle import python_legacy_sighash
        want = int.from_bytes(bytes.fromhex(python_legacy_sighash(
            sp.tx.serialize().hex(), lock.script, 0, 1))[::-1], 'big')
        self.assertEqual(sp._out['z_cosig'], want)
        self.assertIsNone(rules.cosig_problem(sp._out['vals']['cosig_sig'],
                                              sp._out['vals']['cosig_pk'],
                                              h160(lock.cosig_pubkey), want))


class TestRules(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lock = Lock.build(get(), SEED)
        cls.sp = Spend.assemble(cls.lock, FUNDING, DEST)

    def test_R8_passes_on_the_shipped_script(self):
        s, d = _status(self.lock, 'R8')
        self.assertEqual(s, rules.PASS, d)

    def test_K0_names_the_co_signing_key(self):
        s, d = _status(self.lock, 'K0')
        self.assertEqual(s, rules.PASS, d)
        self.assertIn('co-signing key', d)

    def test_K0_fires_on_the_public_co_signing_key(self):
        """A seeded lock whose co-signing key is the research one (as if the seed never reached
        the co-signature derivation) is caught."""
        public = Lock.reproduce(get()).cosig_pubkey

        class Unseeded:
            seed, script, config, manifest = SEED, self.lock.script, self.lock.config, None
            cosig_pubkey = public
            _res = self.lock._res
        s, d = _status(Unseeded(), 'K0')
        self.assertEqual(s, rules.FAIL, d)
        self.assertIn('public research key', d)

    def test_R8_fires_without_the_DUP(self):
        """The 3-opcode form: the hash and the signature land on two different keys."""
        bad = bytearray(self.lock.script)
        self.assertEqual(bad[4], 0x76)
        del bad[4]
        s, d = rules._r8_cosig_script(_Patched(self.lock, bytes(bad)), None)
        self.assertEqual(s, rules.FAIL, d)

    def test_R8_fires_on_the_non_VERIFY_form(self):
        bad = bytearray(self.lock.script)
        self.assertEqual(bad[28], 0xad)
        bad[28] = 0xac                                     # OP_CHECKSIG
        s, d = rules._r8_cosig_script(_Patched(self.lock, bytes(bad)), None)
        self.assertEqual(s, rules.FAIL, d)

    def test_R8_fires_when_the_cosig_is_missing(self):
        import l1gen
        cfg = get()
        kw = dict(cfg.build_kwargs(seed=SEED), cosig=None)
        lock = Lock(cfg, SEED, l1gen.build(**kw))
        s, d = _status(lock, 'R8')
        self.assertEqual(s, rules.FAIL, d)

    def test_R8_fires_on_a_foreign_hash(self):
        bad = bytearray(self.lock.script)
        bad[7:27] = h160(b'not the key')
        s, d = rules._r8_cosig_script(_Patched(self.lock, bytes(bad)), None)
        self.assertEqual(s, rules.FAIL, d)
        self.assertIn('cannot be spent', d)

    def test_R9_passes_on_the_honest_witness(self):
        s, d = _status(self.lock, 'R9', self.sp)
        self.assertEqual(s, rules.PASS, d)

    def _r9(self, sig=None, pk=None):
        inj = {}
        if sig is not None:
            inj['cosig_sig'] = sig
        if pk is not None:
            inj['cosig_pk'] = pk
        sp = Spend.assemble(self.lock, FUNDING, DEST, _fault_inject=inj)
        return _status(self.lock, 'R9', sp)

    def test_R9_fires_on_every_other_hashtype(self):
        sig = self.sp._out['vals']['cosig_sig']
        for ht in (0x02, 0x03, 0x81, 0x82, 0x83, 0x00):
            s, d = self._r9(sig=sig[:-1] + bytes([ht]))
            self.assertEqual(s, rules.FAIL, (ht, d))
            self.assertIn('SIGHASH_ALL', d)

    def test_R9_fires_on_high_s(self):
        sig = self.sp._out['vals']['cosig_sig']
        r, s_ = rules._der_rs(sig)
        from l1gen import der_sig
        s, d = self._r9(sig=der_sig(r, N - s_))
        self.assertEqual(s, rules.FAIL, d)
        self.assertIn('LOW_S', d)

    def test_R9_fires_on_a_wrong_key(self):
        import coincurve
        import l1run
        other = 0x1234567
        pk = coincurve.PublicKey.from_secret(other.to_bytes(32, 'big')).format(True)
        s, d = self._r9(sig=l1run.cosig_sign(other, self.sp._out['z_cosig']), pk=pk)
        self.assertEqual(s, rules.FAIL, d)
        self.assertIn('does not hash', d)

    def test_R9_fires_on_a_signature_over_another_transaction(self):
        import l1run
        d_ = self.lock._res['cosig']['d']
        s, d = self._r9(sig=l1run.cosig_sign(d_, self.sp._out['z_cosig'] ^ 1))
        self.assertEqual(s, rules.FAIL, d)
        self.assertIn('does not verify', d)

    def test_R9_fires_on_an_uncompressed_key(self):
        import coincurve
        pk = coincurve.PublicKey(self.lock.cosig_pubkey).format(False)
        s, d = self._r9(pk=pk)
        self.assertEqual(s, rules.FAIL, d)

    def test_R1_accepts_only_the_declared_unread_pin_puzzle(self):
        lock = Lock.build(get(), SEED)
        s, d = _status(lock, 'R1')
        self.assertEqual(s, rules.PASS, d)
        man = dict(lock.manifest, params=dict(lock.manifest['params'], pin_keep_false=False))

        class Undeclared:
            script, config, manifest, puzzles_elided = lock.script, lock.config, man, False
        s, d = rules._r1_verify_form(Undeclared(), None)
        self.assertEqual(s, rules.FAIL, d)


@unittest.skipUnless(active().can_verify_script, 'needs lab/sxlab (Bitcoin Core VerifyScript)')
class TestCore(unittest.TestCase):
    """Bitcoin Core decides. The puzzles are elided here (a rehearsal: a real spend needs the
    grind); every other check is real."""

    @classmethod
    def setUpClass(cls):
        cls.lock = rehearsal.build(get(), SEED)
        cls.sp = Spend.assemble(cls.lock, FUNDING, DEST)

    def _verify(self, script, scriptsig, flags=CONSENSUS_FLAGS, tx=None):
        tx = tx or self.sp.tx
        tx.vin[0].scriptSig = scriptsig
        job = {'cmd': 'verify', 'tx': tx.serialize().hex(), 'nIn': 0,
               'spent': [{'amount': FUNDING['amount'], 'spk': script.hex()}], 'flags': flags}
        return active().sxlab(job)

    def test_the_honest_spend_verifies_under_consensus_and_policy(self):
        self.assertTrue(self.sp.core_ok, self.sp.core_error)
        got = self._verify(self.lock.script, self.sp.scriptsig, flags=POLICY)
        self.assertTrue(got.get('ok'), got)

    def test_forged_cosigs_fail(self):
        import coincurve
        import l1run
        z = self.sp._out['z_cosig']
        d = self.lock._res['cosig']['d']
        other = 0x1234567
        opk = coincurve.PublicKey.from_secret(other.to_bytes(32, 'big')).format(True)
        cases = {
            'attacker key and signature': {'cosig_pk': opk,
                                           'cosig_sig': l1run.cosig_sign(other, z)},
            'owner key, attacker signature': {'cosig_sig': l1run.cosig_sign(other, z)},
            'owner signature over another tx': {'cosig_sig': l1run.cosig_sign(d, z ^ 1)},
            'empty signature': {'cosig_sig': b''},
            'uncompressed owner key': {
                'cosig_pk': coincurve.PublicKey(self.lock.cosig_pubkey).format(False)},
        }
        for name, inj in cases.items():
            sp = Spend.assemble(self.lock, FUNDING, DEST, _fault_inject=inj)
            self.assertFalse(sp.core_ok, name)

    def test_the_cosig_does_not_carry_over_to_another_coin(self):
        """Same script, another outpoint: the signature commits to the prevout."""
        sp2 = Spend.assemble(self.lock, dict(FUNDING, txid='22' * 32), DEST,
                             _fault_inject={'cosig_sig': self.sp._out['vals']['cosig_sig']})
        self.assertFalse(sp2.core_ok)
        self.assertTrue(Spend.assemble(self.lock, dict(FUNDING, txid='22' * 32), DEST).core_ok)

    def test_why_the_template_needs_its_DUP(self):
        """Negative control for R8. With OP_DUP dropped (and the owner's key pushed separately),
        an attacker's key and signature verify under the owner's hash."""
        import coincurve
        import l1run
        from l1gen import push_data
        owner = self.lock.cosig_pubkey
        other = 0x1234567
        opk = coincurve.PublicKey.from_secret(other.to_bytes(32, 'big')).format(True)
        tx = self.sp.tx
        for script, ss, want in (
                (bytes([0xa9, 20]) + h160(owner) + bytes([0x88, 0xad, 0x51]), None, True),
                (bytes([0x76, 0xa9, 20]) + h160(owner) + bytes([0x88, 0xad, 0x51]), None, False)):
            from pqb.oracle import python_legacy_sighash
            z = int.from_bytes(bytes.fromhex(python_legacy_sighash(
                tx.serialize().hex(), script, 0, 1))[::-1], 'big')
            sig = l1run.cosig_sign(other, z)
            if want:
                ss = push_data(sig) + push_data(opk) + push_data(owner)
            else:
                ss = push_data(sig) + push_data(opk)
            got = self._verify(script, ss)
            self.assertEqual(bool(got.get('ok')), want, got)

    def test_why_the_cosig_must_be_SIGHASH_ALL(self):
        """Negative control for R9. A SIGHASH_SINGLE co-signature on an input with no matching
        output signs the constant 1, so Bitcoin Core accepts the same signature for ANY coin under
        the same key: here two unrelated transactions spending two different outpoints."""
        import copy
        import l1run
        from l1gen import push_data
        from test_framework.messages import COutPoint, CTxIn
        owner = self.lock.cosig_pubkey
        script = bytes([0x76, 0xa9, 20]) + h160(owner) + bytes([0x88, 0xad, 0x51])
        d = self.lock._res['cosig']['d']
        sig, zs = None, set()
        for prev in ('33' * 32, '44' * 32):
            tx = copy.deepcopy(self.sp.tx)                    # one output, so input 1 has none
            tx.vin.append(CTxIn(COutPoint(int(prev, 16), 0), b'', 0xffffffff))
            z = l1run.z_from_core_hex(active().sxlab(
                {'cmd': 'sighash', 'tx': tx.serialize().hex(), 'nIn': 1, 'scriptCode': script.hex(),
                 'hashtype': 3, 'amount': FUNDING['amount'], 'sigversion': 'base'})['sighash'])
            zs.add(z)
            if sig is None:                                   # signed once, for the first tx
                sig = l1run.cosig_sign(d, z)[:-1] + b'\x03'
            tx.vin[1].scriptSig = push_data(sig) + push_data(owner)
            job = {'cmd': 'verify', 'tx': tx.serialize().hex(), 'nIn': 1,
                   'spent': [{'amount': FUNDING['amount'], 'spk': script.hex()}] * 2,
                   'flags': CONSENSUS_FLAGS}
            got = active().sxlab(job)
            self.assertTrue(got.get('ok'), (prev, got))
        self.assertEqual(len(zs), 1)                          # the constant ONE, both times
        sp = Spend.assemble(self.lock, FUNDING, DEST, _fault_inject={'cosig_sig': sig})
        self.assertEqual(_status(self.lock, 'R9', sp)[0], 'fail')

    def test_an_unread_der_puzzle_result_is_harmless_and_its_der_check_is_real(self):
        """The pinning stage's real OP_CHECKSIG: a DER-valid digest that is not a signature
        leaves an empty false and the script runs on; a non-DER one fails the script."""
        from l1gen import DER_PUBKEY33, push_data
        script = push_data(DER_PUBKEY33) + bytes([0xac, 0x51])      # <pk33> CHECKSIG OP_1
        good = bytes.fromhex('3006020101020101') + b'\x01'          # DER, but not a signature
        self.assertTrue(self._verify(script, push_data(good)).get('ok'))
        bad = b'\x31' + good[1:]                                    # not DER
        self.assertFalse(self._verify(script, push_data(bad)).get('ok'))


if __name__ == '__main__':
    unittest.main()
