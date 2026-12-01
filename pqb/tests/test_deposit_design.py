"""Why a vault's deposit address is an ordinary key, and not a "Nick's method" address.

A Nick's-method address has no private key: you pick a signature (r, s) and a message hash z,
recover the one public key that makes them valid, and pay its address. Only that signature can
ever spend it. For funding a vault that would be ideal -- an address any wallet can pay, whose
bitcoin can only move into the vault -- except that the signature has to exist BEFORE the funding
does, and a Bitcoin signature commits to the input it spends.

These tests pin that, so the idea is not proposed again without the evidence:

  * every usable sighash mode commits to the funding outpoint, so no spend can be pre-signed
    for a payment nobody has made yet;
  * the one exception, the legacy SIGHASH_SINGLE bug, gives the constant hash 1 -- which is
    exactly why it is useless here: a signature over it commits to nothing at all, so whoever
    sees it can send the bitcoin anywhere. That is strictly worse than an ordinary key, where only
    the seed holder can move them.

What pqb does instead: `pqb deposit address` is an ordinary P2WPKH address whose key
comes from the vault's own seed, so any wallet can pay it and only the seed holder can sweep it.
See tests/test_bip85.py for the recoverability of that address.
"""
import unittest

from pqb import _research  # noqa: F401
from pqb import seedcli
from pqb.lock import Lock
from pqb.configs import get
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxOut
from test_framework.script import (CScript, LegacySignatureHash, SIGHASH_ALL, SIGHASH_NONE,
                                   SIGHASH_SINGLE)

#: the legacy SIGHASH_SINGLE bug returns this instead of a hash (uint256 1, little-endian)
HASH_ONE = '01' + '00' * 31


def _sighash(prev_txid, hashtype, nout=1, amount=90000):
    tx = CTransaction()
    tx.version = 2
    tx.vin = [CTxIn(COutPoint(int(prev_txid, 16), 0), b'', 0xffffffff)]
    tx.vout = [CTxOut(amount, CScript([0x00, bytes(20)]))] * nout
    return LegacySignatureHash(CScript([0x51]), tx, 0, hashtype)[0].hex()


class TestNicksMethodCannotPreSignAVaultFunding(unittest.TestCase):
    def test_every_usable_mode_commits_to_the_funding_outpoint(self):
        a, b = 'aa' * 32, 'bb' * 32
        for name, ht in (('ALL', SIGHASH_ALL), ('NONE', SIGHASH_NONE), ('SINGLE', SIGHASH_SINGLE)):
            self.assertNotEqual(_sighash(a, ht), _sighash(b, ht),
                                'SIGHASH_%s would let a spend be signed before the funding '
                                'exists' % name)

    def test_the_single_bug_signs_a_constant_and_so_commits_to_nothing(self):
        a, b = 'aa' * 32, 'bb' * 32
        # no output at the input's index: Core returns 1 rather than a hash
        self.assertEqual(_sighash(a, SIGHASH_SINGLE, nout=0), HASH_ONE)
        self.assertEqual(_sighash(b, SIGHASH_SINGLE, nout=0), HASH_ONE)
        # ... for any destination and any amount too, which is the whole problem: a signature
        # over it authorises sending the bitcoin anywhere, to anyone who has seen it
        self.assertEqual(_sighash(a, SIGHASH_SINGLE, nout=0, amount=1), HASH_ONE)

    def test_pqb_uses_an_ordinary_key_from_the_vault_seed_instead(self):
        seed = bytes(range(32))
        for net, prefix in (('main', 'bc1q'), ('testnet4', 'tb1q'), ('regtest', 'bcrt1q')):
            dep = seedcli._deposit_for_seed(seed, net)
            self.assertTrue(dep['address'].startswith(prefix))
            self.assertEqual(dep, seedcli._deposit_for_seed(seed, net))       # deterministic
        # a different vault seed gives a different address, and the vault's own script differs
        other = seedcli._deposit_for_seed(bytes(range(1, 33)), 'main')['address']
        self.assertNotEqual(other, seedcli._deposit_for_seed(seed, 'main')['address'])
        lock = Lock.build(get('PQB'), seed)
        self.assertNotIn(seedcli._deposit_for_seed(seed, 'main')['script_pubkey'],
                         lock.scriptpubkey_hex)


if __name__ == '__main__':
    unittest.main()
