"""integrations/mara/pqb_match.py, the stdlib-only allow-list matcher we give MARA, recognises
current-version PQB locks and spends, nothing else, never raises on bad input, and its VERSIONS
table equals what the library builds (gen_pqb_match.py --check)."""
import importlib.util
import os
import random
import secrets
import unittest

from pqb.lock import Lock
from pqb.spend import Spend

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
MARA = os.path.join(ROOT, 'integrations', 'mara')
FIXTURES = os.path.join(ROOT, 'explorer', 'test', 'fixtures')
REG_FUND = 'regtest-d6ac5e288bdcd050c0f5e8436fe331c45318f68cdb364ad41ffbdd7dca5f6ba2.hex'
REG_SPEND = 'regtest-32ddded68e0b202bd01a8e190569920a471e71a318b234f3802be81ebf1fd219.hex'
# Real broadcast v1 fundings (read only if present on this machine).
BROADCAST = [os.path.expanduser('~/pqvaults/test-5/outbox/funding-cab358a3d8b08341ebaf38172b09e0f0'
                                'd95c8d696c7668e48a80bdac1f55f900.hex'),
             os.path.expanduser('~/pqvaults/main-11/outbox/funding-7bad128d9968b6256977061ea896b8'
                                '38fd2564a51d1dd6ecc9c95bc4c0d66788.hex')]


def _load(name):
    spec = importlib.util.spec_from_file_location(name, os.path.join(MARA, name + '.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _read(*path):
    with open(os.path.join(*path)) as fh:
        return fh.read().strip()


def _tx(script_sigs, spks, witness=False):
    """A version-2 raw tx; with `witness`, every input gets one 1-byte witness item."""
    vi = lambda n: bytes([n]) if n < 0xfd else b'\xfd' + n.to_bytes(2, 'little')  # noqa: E731
    out = b'\x02\x00\x00\x00' + (b'\x00\x01' if witness else b'') + vi(len(script_sigs))
    for s in script_sigs:
        out += secrets.token_bytes(32) + bytes(4) + vi(len(s)) + s + b'\xff' * 4
    out += vi(len(spks)) + b''.join(bytes(8) + vi(len(s)) + s for s in spks)
    return out + (b'\x01\x01\x07' * len(script_sigs) if witness else b'') + bytes(4)


class TestMaraMatch(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m, cls.gen = _load('pqb_match'), _load('gen_pqb_match')
        cls.locks = [Lock.new('PQB', seed=secrets.token_bytes(32)) for _ in range(3)]
        fund = {'txid': secrets.token_hex(32), 'vout': 0, 'amount': 50000}
        cls.spends = [Spend.assemble(L, fund, [(48000, b'\x00\x14' + bytes(20))])
                      for L in cls.locks]
        cls.v1 = cls.locks[0].script
        cls.p2wpkh = b'\x00\x14' + bytes(range(20))

    def test_table_matches_library(self):
        """Same as gen_pqb_match.py --check: the published constants cannot silently drift."""
        self.assertEqual(self.gen.derive_all(), self.m.VERSIONS)
        self.assertEqual(self.m.VERSIONS['v1'][0], 4696)

    def test_v1_locks(self):
        m = self.m
        for L in self.locks:
            self.assertEqual(m.lock_version(L.script), 'v1')
            self.assertEqual(m.lock_version(L.scriptpubkey_hex), 'v1')
            for witness in (False, True):
                tx = _tx([b''], [self.p2wpkh, L.script], witness)
                self.assertTrue(m.match_tx(tx))
                self.assertTrue(m.match_tx(tx.hex()))
        self.assertEqual(m.lock_version(_read(FIXTURES, 'pqb-lock-real-puzzles.hex')), 'v1')

    def test_broadcast_v1_fundings(self):
        found = [p for p in BROADCAST if os.path.exists(p)]
        if not found:
            self.skipTest('no ~/pqvaults on this machine')
        for path in found:
            self.assertTrue(self.m.match_tx(_read(path)), path)

    def test_v1_spends(self):
        m = self.m
        for sp, L in zip(self.spends, self.locks):
            self.assertTrue(m.match_tx(sp.raw_hex, [L.script]))
            self.assertTrue(m.match_tx(sp.raw_hex, [L.scriptpubkey_hex]))
            self.assertTrue(m.match_tx(sp.raw_hex, [self.locks[0].script]))  # any v1 prevout
            self.assertFalse(m.match_tx(sp.raw_hex))                          # prevout not given
            self.assertFalse(m.match_tx(sp.raw_hex, [self.p2wpkh]))

    def test_core_verified_regtest_pair(self):
        """d6ac5e28/32ddded6 were mined on regtest; that lock has stubbed puzzle stages (pqb
        refuses to fund one), so it is not matched, but its spend's scriptSig has the v1 shape."""
        m = self.m
        fund, spend = _read(FIXTURES, REG_FUND), _read(FIXTURES, REG_SPEND)
        stub = m.parse_tx(fund)[1][0]
        self.assertEqual(len(stub), 4696)
        self.assertFalse(m.match_tx(fund))
        self.assertFalse(m.match_tx(spend, [stub]))
        self.assertTrue(m.match_tx(spend, [self.v1]))
        self.assertIsNone(m.lock_version(Lock.reproduce('PQB').script))       # published stub

    def test_old_4908_and_4887_formats(self):
        m = self.m
        for fmt, lock, spend in (('4908', '0c3e8dfd', '3b53187f'),
                                 ('4887', '4dc28fb1', 'd85acaef')):
            lock_tx = _read(MARA, 'testdata', 'legacy-%s-lock-%s.hex' % (fmt, lock))
            spend_tx = _read(MARA, 'testdata', 'legacy-%s-spend-%s.hex' % (fmt, spend))
            old = m.parse_tx(lock_tx)[1][0]
            self.assertEqual(len(old), int(fmt))
            self.assertFalse(m.match_tx(lock_tx))
            self.assertFalse(m.match_tx(spend_tx, [old]))

    def test_mutated_locks(self):
        m, spk = self.m, self.v1
        ops, i = [], 0
        while i < len(spk):
            ops.append((i, spk[i]))
            i += 1 + (spk[i] if spk[i] <= 0x4b else 0)
        p20 = [o for o, op in ops if op == 20]
        other = [o for o, op in ops if 1 <= op <= 0x4b and op != 20]
        opcode = [o for o, op in ops if op > 0x60]
        flip = lambda at: spk[:at] + bytes([spk[at] ^ 1]) + spk[at + 1:]  # noqa: E731
        self.assertEqual(m.lock_version(flip(p20[0] + 5)), 'v1')         # per-vault data
        for what, s in {'non-20-byte push data': flip(other[0] + 1),
                        'last non-20-byte push data': flip(other[-1] + 1),
                        'opcode': flip(opcode[3]),
                        'push 20 -> 21': spk[:p20[0]] + b'\x15' + spk[p20[0] + 1:],
                        'extra byte': spk + b'\x61', 'missing byte': spk[:-1]}.items():
            self.assertIsNone(m.lock_version(s), what)

    def test_mutated_spends(self):
        m, sp = self.m, self.spends[0]
        sig, first = sp.scriptsig, 1 + len(m._ops(sp.scriptsig)[0][1])
        for what, s in {'item added': b'\x51' + sig, 'item dropped': sig[:-34],
                        'non-push opcode': sig + b'\x61',
                        'PUSHDATA1': b'\x4c\x01\x01' + sig[first:],
                        'truncated': sig[:-1]}.items():
            self.assertFalse(m.match_tx(_tx([s], [self.p2wpkh]), [self.v1]), what)
        self.assertTrue(m.match_tx(_tx([sig], [self.p2wpkh]), [self.v1]))

    def test_malformed_input_never_raises(self):
        m = self.m
        raw = bytes.fromhex(self.spends[0].raw_hex)
        for n in range(len(raw)):
            self.assertFalse(m.match_tx(raw[:n], [self.v1]))
        rng = random.Random(7)
        for _ in range(300):
            junk = bytes(rng.randrange(256) for _ in range(rng.randrange(200)))
            self.assertFalse(m.match_tx(junk, [self.v1]))
            self.assertIsNone(m.lock_version(junk))
            self.assertIsNone(m.spend_version(junk, self.v1))
        for junk in (None, 7, 'zz', '0', [], {}, b'\xfd' * 9, raw + b'\x00'):
            self.assertIsNone(m.lock_version(junk))
            self.assertIsNone(m.spend_version(junk, junk))
            self.assertFalse(m.match_tx(junk, [self.v1]))
        for prevs in (None, 5, 'x', [None], [b'\x00'], {0: 3}, [[1]]):
            self.assertFalse(m.match_tx(raw, prevs))

    def test_relay_policy_flags(self):
        self.assertEqual(sorted(self.m.RELAXED_POLICY_FLAGS),
                         ['SCRIPT_VERIFY_CLEANSTACK', 'SCRIPT_VERIFY_CONST_SCRIPTCODE',
                          'SCRIPT_VERIFY_NULLFAIL', 'SCRIPT_VERIFY_STRICTENC'])


if __name__ == '__main__':
    unittest.main()
