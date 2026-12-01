"""Bitcoin Core decides whether a SIGHASH_SINGLE-class puzzle digest matters (rules.filter_needed).

A DER-only puzzle tail is `<digest> OP_0 OP_CHECKSIG`, then OP_DROP (rounds) or nothing (the
pinning stage's unread false). Core's CheckECDSASignature returns false on the empty pubkey before
it reads the hashtype byte or calls SignatureHash, so a SINGLE-class digest there selects no
sighash mode, even with nIn >= nOut, where the legacy SIGHASH_SINGLE bug would make the sighash
the constant 1. Toy scale: the real tails' bytes, cut out of a PQB v1 script, with a hand-made
DER digest in front of them. The negative control is the same digest where the pubkey is real.
"""
import copy
import unittest

from pqb import rules
from pqb.lock import Lock
from pqb.oracle import CONSENSUS_FLAGS, active

from test_rules import _lock_with

AMOUNT = 100000
#: strict DER, 32 bytes with the hashtype: r and s of 13 and 12 bytes; the last byte is free
DER31 = bytes([0x30, 0x1d, 0x02, 0x0d]) + b'\x01' * 13 + bytes([0x02, 0x0c]) + b'\x01' * 12
OP_1, OP_CHECKSIG, OP_CHECKSIGVERIFY = 0x51, 0xac, 0xad
#: the SIGHASH_SINGLE bug's constant, as uint256::GetHex() prints it
ONE_HEX = '00' * 31 + '01'


def _push(b):
    from l1gen import push_data
    return push_data(b)


@unittest.skipUnless(active().can_verify_script, 'needs lab/sxlab (Bitcoin Core VerifyScript): '
                     'set PQB_SXLAB and PQB_T03LAB')
class TestSingleClassInAnOp0Tail(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import l1run
        cls.lock = Lock.new('PQB', seed=bytes(range(7, 39)))
        tails = rules.der_tails(cls.lock)
        s = cls.lock.script
        cls.pin_tail = s[tails[0]['checksig_offset'] - 1:tails[0]['checksig_offset'] + 1]
        cls.round_tail = s[tails[1]['checksig_offset'] - 1:tails[1]['checksig_offset'] + 2]
        # two inputs, one output, spending input 1: nIn >= nOut, the SINGLE bug condition
        cls.tx = l1run.make_tx(nout=1, nin=2)

    def _verify(self, script, scriptsig, tx=None, n_in=1):
        tx = copy.deepcopy(tx or self.tx)
        tx.vin[n_in].scriptSig = scriptsig
        job = {'cmd': 'verify', 'tx': tx.serialize().hex(), 'nIn': n_in,
               'spent': [{'amount': AMOUNT, 'spk': script.hex()}] * len(tx.vin),
               'flags': CONSENSUS_FLAGS}
        return active().sxlab(job)

    def _sighash(self, script, ht, tx=None):
        return active().sxlab({'cmd': 'sighash', 'tx': (tx or self.tx).serialize().hex(), 'nIn': 1,
                               'scriptCode': script.hex(), 'hashtype': ht, 'amount': AMOUNT,
                               'sigversion': 'base'})['sighash']

    def test_these_are_the_shipped_tails(self):
        self.assertEqual(self.pin_tail, bytes([0x00, OP_CHECKSIG]))
        self.assertEqual(self.round_tail, bytes([0x00, OP_CHECKSIG, 0x75]))
        self.assertEqual([rules.filter_needed(self.lock, i) for i in range(3)],
                         [False, False, False])

    def test_the_bug_condition_holds(self):
        self.assertGreaterEqual(1, len(self.tx.vout))           # nIn = 1 >= nOut = 1
        script = self.round_tail + bytes([OP_1])
        for ht in (0x03, 0x83):
            self.assertEqual(self._sighash(script, ht), ONE_HEX, hex(ht))

    def test_a_single_class_digest_verifies_in_both_tails(self):
        for ht in (0x03, 0x83):
            dig = DER31 + bytes([ht])
            self.assertEqual(dig[-1] & 0x1f, 3)
            self.assertFalse(rules.is_spendable_der(dig))
            for name, tail in (('round (dropped)', self.round_tail),
                               ('pinning (unread)', self.pin_tail)):
                got = self._verify(tail + bytes([OP_1]), _push(dig))
                self.assertTrue(got.get('ok'), (hex(ht), name, got))

    def test_dersig_is_still_enforced_there(self):
        """The tail still checks what it is for: a non-DER digest fails under consensus."""
        bad = bytes([0x30, 0x1e]) + DER31[2:] + b'\x03'
        got = self._verify(self.round_tail + bytes([OP_1]), _push(bad))
        self.assertFalse(got.get('ok'), got)
        self.assertIn('DER', str(got.get('error', '')).upper())

    def test_the_op0_result_is_false_even_for_a_signature_the_bug_validates(self):
        """A real signature over the bug's constant 1, SINGLE-class: under OP_0 the check is
        false whatever the signature, so nothing observes the hashtype."""
        import l1gen
        import l1run
        sig = l1run.cosig_sign(1, l1run.z_from_core_hex(ONE_HEX))[:-1] + b'\x03'
        # result left on top: OP_0 makes it false, so the script fails
        got = self._verify(bytes([0x00, OP_CHECKSIG]), _push(sig))
        self.assertFalse(got.get('ok'), got)
        # negative control: the same bytes with a real pubkey (der_pk33=True pushes G, whose
        # private key is 1) -- now Core computes the sighash, hits the bug, and the check is TRUE
        g = l1gen.DER_PUBKEY33
        got = self._verify(_push(g) + bytes([OP_CHECKSIG]), _push(sig))
        self.assertTrue(got.get('ok'), got)
        lock = _lock_with(der_pk33=True, real_puzzles=True)
        self.assertEqual([rules.filter_needed(lock, i) for i in range(3)], [True, True, True])

    def test_the_filter_still_applies_to_a_verify_form_check(self):
        """Negative control, the theft itself: a VERIFY-form check on a SINGLE-class signature
        at nIn >= nOut signs the constant 1, so the same scriptSig spends into another
        transaction. The predicate keeps the filter on for such a stage."""
        import coincurve
        import l1run
        d = 0x5eed
        pk = coincurve.PrivateKey(d.to_bytes(32, 'big')).public_key.format(True)
        script = _push(pk) + bytes([OP_CHECKSIGVERIFY, OP_1])
        for ht in (0x03, 0x83):
            sig = l1run.cosig_sign(d, l1run.z_from_core_hex(ONE_HEX))[:-1] + bytes([ht])
            self.assertTrue(self._verify(script, _push(sig)).get('ok'), hex(ht))
            other = copy.deepcopy(self.tx)
            other.nLockTime, other.vout[0].nValue = 123, 1           # another spend entirely
            self.assertTrue(self._verify(script, _push(sig), tx=other).get('ok'), hex(ht))
        lock = _lock_with(der_only=[True, False, True], real_puzzles=True)
        self.assertTrue(rules.filter_needed(lock, 1))


if __name__ == '__main__':
    unittest.main()
