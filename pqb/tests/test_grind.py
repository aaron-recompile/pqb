"""The grind: the DER predicate, the work packets, and the cheap verification.

The pipeline is pinned to a result the research produced independently. Searching `nLockTime`
against a real full-scale script, recovering a key from a fixed gadget signature and hashing it,
the first digest with two bytes of DER structure is at `nLockTime = 133050`. If this repo's
sighash, key recovery, serialisation or hashing were wrong by one byte, that number would be
different.
"""
import hashlib
import json
import os
import tempfile
import unittest

import pqb
from pqb import grind
from pqb.configs import get
from pqb.lock import Lock

SLOW = os.environ.get('PQB_SLOW_TESTS') == '1'

#: A partial solve measured by the research's independent implementation, on its min-grind row
#: rather than on PQB, so the script is built straight from the vendored table. Re-pinning it to
#: PQB would mean computing the expected digest with the code under test.
RESEARCH_MIN_GRIND_ROW = 'R5a'
RESEARCH_NLOCKTIME = 133050
RESEARCH_DIGEST = '301d6cddd70424a663d2b215c42fb81c4c25c371e67e7ccc6e662be446fa4560'


class TestDerPredicate(unittest.TestCase):
    def test_a_real_signature_parses(self):
        import l1gen
        sig = l1gen.der_encode(0x7f11, 0x2233) + b'\x01'
        self.assertIsNotNone(grind.parse_strict_der(sig))

    def test_the_frozen_partial_solve_is_not_valid_der(self):
        d = bytes.fromhex(RESEARCH_DIGEST)
        self.assertEqual(grind.der_prefix_bytes(d), 2)
        self.assertIsNone(grind.parse_strict_der(d))

    def test_rejects_the_usual_malformations(self):
        good = bytes.fromhex('3006020101020101') + b'\x01'
        self.assertIsNotNone(grind.parse_strict_der(good))
        for bad in (b'\x31' + good[1:],                       # wrong sequence tag
                    good[:1] + b'\x07' + good[2:],            # wrong length
                    good[:2] + b'\x03' + good[3:],            # wrong integer tag
                    good[:3] + b'\x00' + good[4:]):           # zero-length r
            self.assertIsNone(grind.parse_strict_der(bad), bad.hex())

    def test_probability_is_in_the_right_ballpark(self):
        """A crude sanity check that p is astronomically small, not merely small."""
        hits = sum(1 for i in range(20000)
                   if grind.parse_strict_der(hashlib.sha256(b'%d' % i).digest()))
        self.assertEqual(hits, 0)


class TestLadder(unittest.TestCase):
    def test_no_selector_is_one_hash(self):
        key = b'\x02' + bytes(32)
        self.assertEqual(grind.ladder_digest('sha256', 0, False, key, 0),
                         hashlib.sha256(key).digest())
        self.assertEqual(grind.ladder_digest('ripemd160', 0, False, key, 0),
                         hashlib.new('ripemd160', key).digest())

    def test_each_level_adds_one_more_hash(self):
        key = b'\x02' + bytes(32)
        d0 = grind.ladder_digest('sha256', 2, False, key, 0)
        self.assertEqual(d0, hashlib.sha256(key).digest())
        for k in range(1, 4):
            self.assertEqual(grind.ladder_digest('sha256', 2, False, key, k),
                             hashlib.sha256(grind.ladder_digest('sha256', 2, False, key,
                                                                k - 1)).digest())

    def test_a_20_byte_predicate_with_a_selector_ends_in_ripemd160(self):
        key = b'\x02' + bytes(32)
        d = grind.ladder_digest('ripemd160', 1, False, key, 0)
        self.assertEqual(len(d), 20)
        self.assertEqual(d, hashlib.new('ripemd160', hashlib.sha256(key).digest()).digest())


class TestPipelineAgainstTheResearch(unittest.TestCase):
    def _research_z(self, nlocktime):
        import l1gen
        import n1_rows as NR
        from test_framework.messages import CTransaction, CTxIn, CTxOut, COutPoint
        from test_framework.script import CScript, LegacySignatureHash
        row = {r[0]: r for r in NR.ROWS}[RESEARCH_MIN_GRIND_ROW]
        script = l1gen.build(**NR.kwargs(row[4], row[5]))['script']
        tx = CTransaction()
        tx.version = 2
        tx.vin.append(CTxIn(COutPoint(int('11' * 32, 16), 0), b'', 0xFFFFFFFE))
        tx.vout.append(CTxOut(90000, CScript([0x00, b'\x00' * 20])))
        tx.nLockTime = nlocktime
        return int.from_bytes(
            LegacySignatureHash(CScript(script), tx, 0, 1)[0], 'big') % l1gen.N_ORD

    def test_reproduces_the_research_partial_solve(self):
        """One point, but a decisive one: script bytes, sighash, recovery, serialisation, hash."""
        import l1gen
        z = self._research_z(RESEARCH_NLOCKTIME)
        q = l1gen.recover_pubkey(2, 3, z, 0) or l1gen.recover_pubkey(2, 3, z, 1)
        self.assertEqual(hashlib.sha256(q.format(True)).hexdigest(), RESEARCH_DIGEST)

    @unittest.skipUnless(SLOW, 'set PQB_SLOW_TESTS=1 (about two minutes)')
    def test_133050_is_the_first_such_nonce(self):
        import l1gen
        for lt in range(RESEARCH_NLOCKTIME):
            z = self._research_z(lt)
            q = l1gen.recover_pubkey(2, 3, z, 0) or l1gen.recover_pubkey(2, 3, z, 1)
            if q is None:
                continue
            d = hashlib.sha256(q.format(True)).digest()
            self.assertFalse(d[0] == 0x30 and d[1] == 29, 'earlier hit at %d' % lt)


class TestMenuPointExport(unittest.TestCase):
    """The exported points reproduce the same keys as the scalars, without being the scalars."""

    def test_points_and_scalars_recover_the_same_keys(self):
        import coincurve
        import l1gen
        lock = Lock.new('PQB')
        menu = lock._res['menu']
        N = l1gen.N_ORD
        rinv = pow(menu['r'], N - 2, N)
        for recid in (0, 1):
            R = l1gen.lift_x(menu['r'], odd=bool(recid))
            base = coincurve.PublicKey(R.format(False))
            for j, s in enumerate(menu['s'][:4]):
                A = base.multiply(((rinv * s) % N).to_bytes(32, 'big'))
                for z in (0x1234567, (1 << 200) + 7):
                    neg = (N - (rinv * z) % N) % N
                    B = coincurve.PublicKey.from_secret(neg.to_bytes(32, 'big'))
                    got = coincurve.PublicKey.combine_keys([A, B]).format(True)
                    want = l1gen.recover_pubkey(menu['r'], s, z, recid).format(True)
                    self.assertEqual(got.hex(), want.hex())

    def test_a_packet_carries_no_secret(self):
        lock = Lock.new('PQB')
        packets = _all_packets(lock)
        self.assertEqual(len(packets), 3)
        blob = json.dumps([p.raw for p in packets])
        secrets = []
        for tab in lock._res['comm']:
            pass
        for r_wit in lock._res['wit']:
            secrets.extend(r_wit)
        secrets.extend(lock._res['menu']['sigs'])
        for m in lock._res['rmenu']:
            if m:
                secrets.extend(m['sigs'])
        secrets.append(lock.seed)
        for s in secrets:
            self.assertNotIn(s.hex(), blob, 'a secret leaked into a work packet')
        for m in [lock._res['menu']] + [x for x in lock._res['rmenu'] if x]:
            for s in m['s']:
                self.assertNotIn('%064x' % s, blob)

    def test_a_packet_carries_no_secret_from_an_assembled_template(self):
        """A caller may hand in a fully assembled spend, whose scriptSig IS the witness. The
        template a packet carries is the bare transaction, so contains_no_secret stays true."""
        from pqb.spend import Spend
        lock = Lock.new('PQB')
        funding = {'txid': 'dd' * 32, 'vout': 0, 'amount': 300_000, 'network': 'regtest'}
        sp = Spend.assemble(lock, funding, [(291_000, bytes.fromhex('0014') + bytes(range(20)))])
        self.assertGreaterEqual(len(sp.revealed_secrets), 18)
        packets = grind.packets_for_lock(lock, sp.raw_hex, pin_nonce=PIN,
                                         prior_selections=[SEL0])
        blob = json.dumps([p.raw for p in packets])
        for name, v in sp.revealed_secrets.items():
            self.assertNotIn(v.hex(), blob, 'the spend\'s secret %s leaked into a packet' % name)
        for pk in packets:
            self.assertTrue(pk['contains_no_secret'])
            tx = grind.template_tx(pk['tx_template'])
            self.assertEqual([bytes(i.scriptSig) for i in tx.vin], [b''])


class TestSearchAndVerify(unittest.TestCase):
    def test_a_partial_solve_round_trips_through_verification(self):
        # a FIXED seed: a 2-byte DER prefix turns up about once in 65,536 tries, so a random
        # seed made this test fail roughly one run in a hundred. This one lands at try 7,176.
        seed = hashlib.sha256(b'pqb-test-partial-0').digest()
        lock = Lock.build(get('PQB'), seed)
        with tempfile.TemporaryDirectory() as d:
            packet = grind.packets_for_lock(lock, _tx_hex())[0]
            packet.save(os.path.join(d, 'stage0.packet.json'))
            cand, searched, elapsed = grind.search(packet, count=4000, target_der_bytes=2)
            self.assertIsNotNone(cand)
            self.assertGreaterEqual(cand.der_bytes, 2)
            path = os.path.join(d, 'stage0.result.json')
            grind.write_result(path, packet, cand, searched, elapsed)
            out = grind.verify(lock, packet, grind.load_result(path))
            self.assertEqual(out['digest'], cand.digest.hex())
            self.assertTrue(out['outside_single_class'])
            self.assertFalse(out['valid_der'])

    def test_verification_rejects_a_tampered_result(self):
        lock = Lock.new('PQB')
        packet = grind.packets_for_lock(lock, _tx_hex())[0]
        cand, searched, elapsed = grind.search(packet, count=500, target_der_bytes=1)
        result = {'packet_sha256': packet.digest, 'stage': 0,
                  'solution': dict(cand.as_dict(), nonce=cand.nonce + 1)}
        with self.assertRaises(pqb.GrindError):
            grind.verify(lock, packet, result)

    def test_verification_rejects_a_packet_for_another_script(self):
        a, b = Lock.new('PQB'), Lock.new('PQB')
        packet = grind.packets_for_lock(a, _tx_hex())[0]
        cand, searched, elapsed = grind.search(packet, count=200, target_der_bytes=1)
        result = {'packet_sha256': packet.digest, 'stage': 0, 'solution': cand.as_dict()}
        with self.assertRaises(pqb.GrindError):
            grind.verify(b, packet, result)

    def test_a_round_packet_searches_subsets(self):
        lock = Lock.new('PQB')
        packet = _all_packets(lock)[1]
        self.assertEqual(packet['kind'], 'round')
        self.assertEqual(packet['nonce_space'], grind.subset_count(packet['table_n'], packet['t']))
        cand, searched, _e = grind.search(packet, count=40, target_der_bytes=2)
        self.assertGreater(searched, 40)

    def test_menu_point_budget_shrinks_the_packet(self):
        lock = Lock.new('PQB')
        full = grind.packets_for_lock(lock, _tx_hex())[0]
        one = grind.packets_for_lock(lock, _tx_hex(), menu_point_budget=1)[0]
        self.assertEqual(full['menu']['disclosed'], 12)
        self.assertEqual(one['menu']['disclosed'], 1)
        self.assertLess(len(json.dumps(one.raw)), len(json.dumps(full.raw)))


#: m x K x H per stage, worked by hand from docs/CONFIGURATION.md: m = recovery points x
#: encodings (6 = 2x3, 12 = 4x3, 4 = 4x1), K the menu width, H = 2**selector_levels.
TRIES_PER_NONCE = {
    'PQB': [6 * 12 * 1, 12 * 16 * 1, 4 * 16 * 1],         # 72, 192, 64
}

#: Where rules.filter_needed holds, SIGHASH_SINGLE-class digests are rejected and a solved
#: digest survives with p = 31/32. PQB v1's pinning stage is an OP_0 DER-only tail, so 1.
SINGLE_FILTER = 31 / 32


def _pin_solutions_expected(tag, nonce_space):
    """Expected pinning solutions in the whole space, from the real m, K, H and predicate."""
    from pqb import _research  # noqa: F401
    from pqb import rules
    import rc_model
    st = get(tag).stages[0]
    tries = st['m'] * st['menu_K'] * (1 << st['selector_levels'])
    filt = SINGLE_FILTER if rules.filter_needed(Lock.reproduce(get(tag)), 0) else 1.0
    p = 2.0 ** -rc_model.BITS[st['predicate']] * filt
    return nonce_space * tries * p


class TestPinningSpaceIsSolvable(unittest.TestCase):
    """The pinning stage must be solvable, not merely searchable.

    With nLockTime alone (2^32 nonces) PQB held 0.006 expected solutions: a real spend would stall
    at stage 0 more than 99% of the time and never reach a round.
    """

    def test_the_pinning_stage_expects_at_least_64_solutions(self):
        space = grind.packets_for_lock(Lock.reproduce(get()), _tx_hex())[0]['nonce_space']
        self.assertGreaterEqual(_pin_solutions_expected(pqb.DEFAULT, space), 64)
        self.assertGreaterEqual(space, 1 << 48)

    def test_the_predicate_probability_is_the_one_the_cost_rests_on(self):
        from pqb import _research  # noqa: F401
        import rc_model
        self.assertAlmostEqual(rc_model.BITS['sha256'], 46.011, places=3)
        self.assertAlmostEqual(rc_model.BITS['sha256_der'], 45.426, places=3)
        # the NULLFAIL-dependent form: DERSIG hard-fails before the signature is checked, so the
        # stage costs 2^-45.426 rather than the 2^-46.011 of the CHECKSIGVERIFY form.
        self.assertEqual(get().stages[0]['predicate'], 'sha256_der')


class TestTriesPerNonce(unittest.TestCase):
    def test_every_stage_matches_the_hand_computed_figure(self):
        for tag, want in TRIES_PER_NONCE.items():
            with self.subTest(config=tag):
                lock = Lock.reproduce(get(tag))
                self.assertEqual([st.tries_per_z for st in grind.stages_from_lock(lock)], want)
                self.assertEqual([p['tries_per_nonce'] for p in _all_packets(lock)], want)
                self.assertEqual([s['m'] * s['menu_K'] * (1 << s['selector_levels'])
                                  for s in get(tag).stages], want)

    def test_the_cli_breakdown_agrees(self):
        from pqb.cli import _tries_per_nonce
        lock = Lock.reproduce(get())
        packets = _all_packets(lock)
        self.assertEqual(len(packets), 3)
        for p, want in zip(packets, TRIES_PER_NONCE['PQB']):
            self.assertTrue(_tries_per_nonce(p).startswith('%d = ' % want), _tries_per_nonce(p))

    def test_a_menu_budget_shrinks_it(self):
        lock = Lock.reproduce(get('PQB'))
        st = grind.stages_from_lock(lock, menu_point_budget=1)[0]
        self.assertEqual(st.tries_per_z, 6)


class TestPinNonceEncoding(unittest.TestCase):
    def test_round_trips_and_stays_final(self):
        for nonce in (0, 1, grind.PIN_LT_N - 1, grind.PIN_LT_N, (1 << 32) + 5, 1 << 60,
                      grind.PIN_NONCE_SPACE - 1):
            lt, seq = grind.pin_fields(nonce)
            self.assertEqual(grind.pin_nonce_of(lt, seq), nonce)
            # a UNIX-time lock, already in the past on every network with real block times
            self.assertGreaterEqual(lt, 500000000)
            self.assertLessEqual(lt, grind.PIN_LOCKTIME_MAX)
            # BIP68 disable flag always set, and never final: nLockTime is always enforced
            self.assertTrue(seq & (1 << 31))
            self.assertLessEqual(seq, 0xFFFFFFFD)
        self.assertEqual(grind.PIN_LOCKTIME_MAX, 1699999999)          # 2023-11-14T22:13:19Z
        self.assertGreater(grind.PIN_NONCE_SPACE, 1 << 61)

    def test_the_ranges_are_the_gpu_grinders(self):
        """The GPU judge's pin_ok (the research harness). Any GPU hit must map to a nonce here."""
        self.assertEqual(grind.pin_fields(0), (500000000, 0x80000000))
        self.assertEqual(grind.pin_fields(grind.PIN_NONCE_SPACE - 1), (1699999999, 0xFFFFFFFD))
        for lt, seq in ((499999999, 0x80000000), (1700000000, 0x80000000),
                        (500000000, 0x7FFFFFFF), (500000000, 0xFFFFFFFE)):
            self.assertIsNone(grind.pin_nonce_of(lt, seq))

    def test_out_of_range_nonces_are_refused(self):
        for bad in (-1, grind.PIN_NONCE_SPACE):
            with self.assertRaises(pqb.GrindError):
                grind.pin_fields(bad)

    def test_the_packet_template_is_at_nonce_zero(self):
        from test_framework.messages import tx_from_hex
        p = grind.packets_for_lock(Lock.new('PQB'), _tx_hex())[0]
        tx = tx_from_hex(p['tx_template'])
        self.assertEqual((tx.nLockTime, tx.vin[0].nSequence), grind.pin_fields(0))
        self.assertEqual(p['nonce_field'], 'nSequence+nLockTime')
        self.assertEqual(p['pqb_packet'], 3)

    def test_the_nonce_bytes_come_after_the_script_in_the_preimage(self):
        """The midstate over the multi-kilobyte scriptCode must survive every nonce."""
        from test_framework.messages import tx_from_hex
        from test_framework.script import CScript
        lock = Lock.new('PQB')
        tx = tx_from_hex(_tx_hex())
        tx.vin[0].scriptSig = CScript(lock.script)
        pre0 = grind.apply_pin_nonce(tx, 0).serialize_without_witness()
        pre1 = grind.apply_pin_nonce(tx, grind.PIN_NONCE_SPACE - 1).serialize_without_witness()
        first = next(i for i in range(len(pre0)) if pre0[i] != pre1[i])
        self.assertGreater(first, len(lock.script))

    def test_a_v1_packet_is_refused_with_a_reason(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, 'stage0.packet.json')
            p = grind.packets_for_lock(Lock.new('PQB'), _tx_hex())[0]
            p.raw['pqb_packet'] = 1
            p.save(path)
            with self.assertRaises(pqb.GrindError) as cm:
                grind.Packet.load(path)
            self.assertIn('2^32', str(cm.exception))
            self.assertIn('Re-export', str(cm.exception))

    def test_progress_from_another_packet_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            grind.save_progress(d, 0, 12345, 1, 1.0, packet_sha256='a' * 64)
            self.assertEqual(grind.load_progress(d, 0, 'a' * 64)['nonce_next'], 12345)
            with self.assertRaises(pqb.GrindError):
                grind.load_progress(d, 0, 'b' * 64)


class TestSolutionsAreBoundToTheSpend(unittest.TestCase):
    """Change the fee or the destination and a pinning solution is void."""

    @classmethod
    def setUpClass(cls):
        cls.lock = Lock.new('PQB')
        cls.packet = grind.packets_for_lock(cls.lock, _tx_hex())[0]
        start = (1 << 32) + 777                                   # past what nLockTime could reach
        cand, searched, elapsed = grind.search(cls.packet, start=start, count=20000,
                                               target_der_bytes=2)
        cls.cand = cand
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, 'stage0.result.json')
            grind.write_result(path, cls.packet, cand, searched, elapsed)
            cls.result = grind.load_result(path)

    def test_a_search_reports_where_to_resume(self):
        state = {}
        start = self.cand.nonce + 1
        best, _n, _e = grind.search(self.packet, start=start, count=30, target_der_bytes=4,
                                    state=state)
        self.assertEqual(state['nonce_next'], start + 30)
        self.assertLess(best.nonce, state['nonce_next'])

    def test_the_solution_is_past_2_32_and_verifies(self):
        self.assertGreaterEqual(self.cand.nonce, 1 << 32)
        self.assertEqual(self.result['pqb_result'], 3)
        out = grind.verify(self.lock, self.packet, self.result)
        self.assertEqual(out['digest'], self.cand.digest.hex())
        self.assertEqual(list(out['pin_fields']), [self.result['solution']['nlocktime'],
                                                   self.result['solution']['nsequence']])

    def test_a_different_fee_voids_it(self):
        other = _tx_hex(amount=90000 - 1)
        with self.assertRaises(pqb.GrindError):
            grind.verify(self.lock, self.packet, self.result, tx_hex=other)
        with self.assertRaises(pqb.GrindError):
            grind.assert_bound(self.packet, grind.template_tx(other, self.cand.nonce),
                               self.cand.nonce)

    def test_a_different_destination_voids_it(self):
        other = _tx_hex(spk='0014' + '22' * 20)
        with self.assertRaises(pqb.GrindError):
            grind.verify(self.lock, self.packet, self.result, tx_hex=other)
        with self.assertRaises(pqb.GrindError):
            grind.assert_bound(self.packet, grind.template_tx(other, self.cand.nonce),
                               self.cand.nonce)

    def test_a_different_nonce_field_voids_it(self):
        sol = dict(self.result['solution'], nsequence=self.result['solution']['nsequence'] ^ 1)
        with self.assertRaises(pqb.GrindError):
            grind.verify(self.lock, self.packet, dict(self.result, solution=sol))
        with self.assertRaises(pqb.GrindError):
            grind.assert_bound(self.packet, grind.template_tx(_tx_hex(), self.cand.nonce + 1),
                               self.cand.nonce)

    def test_the_exact_spend_is_accepted(self):
        grind.assert_bound(self.packet, grind.template_tx(_tx_hex(), self.cand.nonce),
                           self.cand.nonce)

    def test_an_old_result_format_is_refused(self):
        with self.assertRaises(pqb.GrindError):
            grind.verify(self.lock, self.packet, dict(self.result, pqb_result=1))


class TestRoundPackets(unittest.TestCase):
    """Rounds share one table, and a round runs on the transaction stage 0 pinned."""

    @classmethod
    def setUpClass(cls):
        cls.lock = Lock.new('PQB')
        cls.packets = _all_packets(cls.lock)

    def test_rounds_wait_for_their_inputs(self):
        self.assertEqual([p['stage'] for p in grind.packets_for_lock(self.lock, _tx_hex())], [0])
        self.assertEqual([p['stage'] for p in grind.packets_for_lock(
            self.lock, _tx_hex(), pin_nonce=PIN)], [0, 1])

    def test_a_round_is_pinned_at_the_solved_nonce(self):
        from test_framework.messages import tx_from_hex
        for p in self.packets[1:]:
            tx = tx_from_hex(p['tx_template'])
            self.assertEqual((tx.nLockTime, tx.vin[0].nSequence), grind.pin_fields(PIN))
            self.assertEqual(p['pin_nonce'], PIN)

    def test_round_1_cannot_pick_what_round_0_consumed(self):
        r0, r1 = self.packets[1], self.packets[2]
        self.assertEqual(r0['table_n'], 109)
        self.assertEqual(r1['used_slots'], SEL0)
        self.assertEqual(r1['table_n'], 101)
        self.assertEqual(r1['nonce_space'], grind.subset_count(101, 9))
        for n in (0, 1, 12345678, r1['nonce_space'] - 1):
            sel = grind.round_selection(r1, n)
            self.assertFalse(set(sel) & set(SEL0))
            self.assertEqual(grind.round_nonce(r1, sel), n)
        with self.assertRaises(pqb.GrindError):
            grind.round_nonce(r1, [SEL0[0]] + list(range(100, 108)))

    def test_rank_inverts_unrank(self):
        for n, t in ((6, 3), (109, 8), (101, 9)):
            total = grind.subset_count(n, t)
            for rank in (0, 1, total // 3, total - 1):
                self.assertEqual(grind.rank_subset(grind.unrank_subset(rank, n, t), n), rank)


class TestGpuProblem(unittest.TestCase):
    """The GPU grinder's problem format, written from real packets and checked against pqb."""

    def test_every_stage_reproduces_the_sighash(self):
        from pqb import gpu
        lock = Lock.reproduce(get())
        for p in _all_packets(lock):
            prob = gpu.problem_from_packet(p)
            self.assertTrue(gpu.check_problem(p, prob, samples=3))
            self.assertEqual(prob['K'] * prob['npts'] * prob['nenc'] * prob['H'],
                             p['tries_per_nonce'])

    def test_pqb_matches_the_benchmark_geometry(self):
        """The research GPU harness measures the same PQB spend: these are its numbers."""
        from pqb import gpu
        probs = [gpu.problem_from_packet(p) for p in _all_packets(Lock.new('PQB'))]
        self.assertEqual([p['preimage_len'] for p in probs], [4784] * 3)
        self.assertEqual((probs[0]['seq_off'], probs[0]['lt_off']), (4740, 4776))
        # every deletion site (a 10-byte dummy-signature push) is 31 B from the next -- the pick2
        # table is D_j C_j with no filler -- so two adjacent deletions leave exactly the 21-byte
        # commitment push between them. grind.cu's stream_block() merges at most 3 boundaries
        # inside a 64-byte block, so it needs that gap >= 21 B (its host check: slot_len + 21);
        # pick2 meets it with zero slack. Checked end to end on the -DQG_EMU build: every hit,
        # adjacent slots included, re-derives through grind.evaluate.
        self.assertEqual(probs[1]['slot_len'], 10)
        self.assertEqual(probs[1]['slot_offs'], [340 + 31 * e for e in range(109)])
        self.assertTrue(all(b - a >= probs[1]['slot_len'] + 21 for a, b in
                            zip(probs[1]['slot_offs'], probs[1]['slot_offs'][1:])))
        self.assertEqual(probs[2]['n_slots'], 101)
        self.assertEqual([(p['K'], p['npts'], p['nenc']) for p in probs],
                         [(12, 2, 3), (16, 4, 3), (16, 4, 1)])

    def test_a_problem_carries_no_secret(self):
        from pqb import gpu
        lock = Lock.new('PQB')
        with tempfile.TemporaryDirectory() as d:
            blob = ''
            for p in _all_packets(lock):
                path = os.path.join(d, 'P%d.json' % p['stage'])
                gpu.write_problem(gpu.problem_from_packet(p), path)
                blob += open(path).read() + open(path[:-5] + '.txt').read()
        for m in [lock._res['menu']] + [x for x in lock._res['rmenu'] if x]:
            for s in m['s']:
                self.assertNotIn('%064x' % s, blob)
            for sig in m['sigs']:
                self.assertNotIn(sig.hex(), blob)
        self.assertNotIn(lock.seed.hex(), blob)

    def test_hits_import_and_a_wrong_hit_is_an_error(self):
        """Hits in the grinder's line format, found here with a 16-bit gate (30 1D)."""
        from pqb import gpu
        lock = Lock.new('PQB')
        for p in _all_packets(lock):
            cand, _n, _e = grind.search(p, count=20000, target_der_bytes=2)
            if p['kind'] == 'pinning':
                lt, seq = grind.pin_fields(cand.nonce)
                head = '%d %d' % (seq, lt)
            else:
                live = p['live_slots']
                head = ','.join(str(live.index(j)) for j in grind.round_selection(p, cand.nonce))
            line = '%s %d %d %d %d' % (head, cand.menu_index, cand.variant, cand.encoding,
                                       cand.ladder + 1)
            with tempfile.TemporaryDirectory() as d:
                path = os.path.join(d, 'hits.txt')
                with open(path, 'w') as f:
                    f.write(line + '\n')
                best, stats = gpu.import_hits(p, path, gate_bits=16)
                self.assertEqual(best.digest, cand.digest)
                self.assertEqual(best.nonce, cand.nonce)
                self.assertEqual(stats['checked'], 1)
                bad = line.split()
                bad[-4 if p['kind'] != 'pinning' else 2] = str((cand.menu_index + 1) % 12)
                with open(path, 'w') as f:
                    f.write(' '.join(bad) + '\n')
                with self.assertRaises(pqb.GrindError):
                    gpu.import_hits(p, path, gate_bits=16)


class TestSubsetRanking(unittest.TestCase):
    def test_unrank_enumerates_lexicographically(self):
        seen = [grind.unrank_subset(i, 6, 3) for i in range(grind.subset_count(6, 3))]
        self.assertEqual(len(set(map(tuple, seen))), 20)
        self.assertEqual(seen[0], [0, 1, 2])
        self.assertEqual(seen[-1], [3, 4, 5])
        self.assertEqual(seen, sorted(seen))


#: A solved-looking state for exporting every stage: a pinning nonce and round 0's table picks.
PIN = 987654321012
SEL0 = [3, 14, 15, 26, 53, 58, 79, 97]


def _all_packets(lock, **kw):
    """Every stage's packet, as if stage 0 and round 0 had been solved."""
    return grind.packets_for_lock(lock, _tx_hex(), pin_nonce=PIN, prior_selections=[SEL0], **kw)


def _tx_hex(amount=90000, spk='0014' + '11' * 20):
    from test_framework.messages import CTransaction, CTxIn, CTxOut, COutPoint, CTxInWitness
    tx = CTransaction()
    tx.version = 2
    tx.vin.append(CTxIn(COutPoint(int('11' * 32, 16), 0), b'', 0xFFFFFFFF))
    tx.vout.append(CTxOut(amount, bytes.fromhex(spk)))
    tx.wit.vtxinwit = [CTxInWitness()]
    return tx.serialize().hex()


if __name__ == '__main__':
    unittest.main()
