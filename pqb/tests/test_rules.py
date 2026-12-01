"""The correctness rules, with working negative controls.

Every rule is tested twice: once on a good script, and once on a script built with the matching
defect. The research generators keep switches for this; each defect was a real one.
"""
import copy
import hashlib
import unittest

import pqb
from pqb import rules
from pqb.configs import get
from pqb.lock import Lock
from pqb.oracle import active

import rehearsal
from pqb.spend import Spend

FUNDING = {'txid': '11' * 32, 'vout': 0, 'amount': 100000}
DEST = [(99000, bytes.fromhex('0014' + '00' * 20))]


def _lock_with(**bug):
    """A full-scale PQB lock built with one deliberate defect."""
    import l1gen
    cfg = get('PQB')
    kw = dict(cfg.build_kwargs(seed=bytes(range(32))), **bug)
    return Lock(cfg, bytes(range(32)), l1gen.build(**kw))


def _DER20():
    """A 20-byte strict-DER signature (r a real x-coordinate), the shape a pick2 commitment
    must never take."""
    import l1gen
    r = 0x1234567890ab
    while l1gen.lift_x(r) is None:
        r += 1
    sig = (bytes([0x30, 0x11, 0x02, 0x06]) + r.to_bytes(6, 'big') + bytes([0x02, 0x07])
           + (0x0123456789abcd).to_bytes(7, 'big') + b'\x01')
    assert len(sig) == 20 and rules.strict_der(sig) and l1gen.is_strict_der(sig)
    return sig


def _status(lock, rid, spend=None):
    for r, s, d in rules.run_all(lock, spend):
        if r.id == rid:
            return s, d
    raise AssertionError('no rule %s' % rid)


#: The rules that must actually fire on a good elided script, i.e. not be allowed to SKIP.
#: R5 is genuinely inapplicable when the puzzles are stubbed (no digest becomes a hashtype) and
#: R6 needs one Core verification per witness slot, so it is a `--deep` check.
MUST_NOT_SKIP = ('R1', 'R2', 'R3', 'R4', 'R7', 'R10', 'C0', 'K0')


class TestRulesPassOnGoodScripts(unittest.TestCase):
    def test_all_rules_pass_on_every_recommended_row(self):
        for tag in (pqb.TAG,):
            with self.subTest(config=tag):
                # A fixed seed: an unground spend's digests are random. R5 would fail one whose
                # digest lands in the SIGHASH_SINGLE family at a stage that needs the filter;
                # PQB v1 has none (every stage is an OP_0 DER-only tail, rule R10).
                lock = Lock.new(tag, seed=hashlib.sha256(b'pqb-test-rules').digest())
                sp = Spend.assemble(lock, FUNDING, DEST)
                got = {r.id: (st, d) for r, st, d in rules.run_all(lock, sp)}
                for rid, (st, d) in got.items():
                    self.assertIn(st, (rules.PASS, rules.SKIP), '%s: %s' % (rid, d))
                # a SKIP is not a pass: these have to have really run
                for rid in MUST_NOT_SKIP:
                    self.assertEqual(got[rid][0], rules.PASS,
                                     '%s did not run: %s' % (rid, got[rid][1]))

    def test_r5_only_skips_because_the_puzzles_are_elided(self):
        lock = rehearsal.lock('PQB')
        sp = Spend.assemble(lock, FUNDING, DEST)
        got = {r.id: (st, d) for r, st, d in rules.run_all(lock, sp)}
        self.assertEqual(got['R5'][0], rules.SKIP)
        self.assertIn('elided', got['R5'][1])
        self.assertTrue(lock.puzzles_elided)

    def test_core_accepts_every_recommended_row(self):
        if not active().can_verify_script:
            self.skipTest('no linked consensus oracle')
        for tag in (pqb.TAG,):
            with self.subTest(config=tag):
                sp = Spend.assemble(rehearsal.lock(tag), FUNDING, DEST)
                self.assertTrue(sp.core_ok, sp.core_error)


class TestNegativeControls(unittest.TestCase):
    def test_R1_fires_on_the_live_mainnet_defect(self):
        """OP_CHECKMULTISIG where OP_CHECKMULTISIGVERIFY was meant."""
        lock = _lock_with(bug_unconsumed_cms=True)
        s, d = _status(lock, 'R1')
        self.assertEqual(s, rules.FAIL, d)
        self.assertIn('OP_CHECKMULTISIG', d)

    def test_R1_admits_only_a_script_final_OP_CHECKMULTISIG(self):
        """v1 ends in the last round's OP_CHECKMULTISIG: its result is the final stack top, which
        VerifyScript reads. The same opcode with anything after it is the QSB defect."""
        lock = Lock.new('PQB')
        self.assertTrue(lock.manifest['params']['tail_cms'])
        self.assertEqual(lock.script[-1], 0xae)
        s, d = rules._r1_verify_form(lock, None)
        self.assertEqual(s, rules.PASS, d)
        self.assertIn('OP_CHECKMULTISIG at byte %d' % (len(lock.script) - 1), d)
        for tail in (b'\x51', b'\x61', b'\x00', b'\x75\x51'):     # OP_1, OP_NOP, OP_0, DROP 1

            class Trailing:
                script = lock.script + tail
                config = lock.config
                manifest = lock.manifest
            s, d = rules._r1_verify_form(Trailing(), None)
            self.assertEqual(s, rules.FAIL, (tail, d))
            self.assertIn('OP_CHECKMULTISIG at byte %d is not the script\'s last opcode'
                          % (len(lock.script) - 1), d)

    def test_tail_cms_is_one_byte_and_no_opcodes(self):
        """The same lock with CHECKMULTISIGVERIFY OP_1: one byte longer, same charged opcodes,
        identical up to the final opcode."""
        new = _lock_with()
        old = _lock_with(tail_cms=False)
        self.assertEqual(len(old.script), len(new.script) + 1)
        self.assertEqual(old.script[:-2], new.script[:-1])
        self.assertEqual(old.script[-2:], b'\xaf\x51')
        self.assertEqual(new.script[-1:], b'\xae')
        self.assertEqual(old.opcodes, new.opcodes)
        self.assertEqual(new.manifest['final_stack_model'][-1], 'RESULT')
        self.assertEqual(new.manifest['final_stack_model'].count('#false'), 1)
        self.assertNotIn('tail', {r['ctx'] for r in new.manifest['emissions']})
        self.assertEqual(rules._r1_verify_form(old, None)[0], rules.PASS)
        self.assertEqual([rules.filter_needed(new, i) for i in range(3)],
                         [rules.filter_needed(old, i) for i in range(3)])

    def test_R3_fires_when_FindAndDelete_matches_nothing(self):
        """A PUSHDATA1-encoded table: the script still verifies, the round binds no entropy."""
        lock = _lock_with(bug_pushdata1_table=True)
        sp = Spend.assemble(lock, FUNDING, DEST)
        s, d = _status(lock, 'R3', sp)
        self.assertEqual(s, rules.FAIL, d)
        self.assertIn('FindAndDelete', d)
        self.assertEqual(sp.nfound[1:], [0, 0])

    def test_R2_fires_when_the_selection_index_is_unclamped(self):
        """An index a witness can drive past the table reaches the unopened menu commitments."""
        lock = _lock_with(depth_guard=False, bug_no_clamp=True)
        s, d = _status(lock, 'R2')
        self.assertEqual(s, rules.FAIL, d)
        self.assertIn('do not bound anything', d)
        self.assertIn('2147483647', d)

    def test_R2_fires_on_OP_PICK(self):
        """OP_PICK copies instead of consuming: one preimage reaches 2^t deletion sets."""
        lock = Lock.new('PQB')
        picky = bytes(lock.script).replace(b'\x7a', b'\x79')      # OP_ROLL -> OP_PICK

        class Picky:
            script = picky
            config = lock.config
            manifest = lock.manifest
        s, d = rules._r2_roll_not_pick(Picky(), None)
        self.assertEqual(s, rules.FAIL, d)
        self.assertIn('OP_PICK', d)

    def _with_byte(self, lock, off, val):
        bad = bytearray(lock.script)
        bad[off] = val

        class Tampered:
            script = bytes(bad)
            config = lock.config
            manifest = lock.manifest
            _res = lock._res
        return Tampered()

    def test_R2_passes_the_pick2_selection(self):
        """The shipped table: OP_PICK only in the bound form, every fetch an OP_ROLL."""
        lock = Lock.new('PQB')
        s, d = rules._r2_roll_not_pick(lock, None)
        self.assertEqual(s, rules.PASS, d)
        self.assertIn('OP_DUP OP_PICK <const> OP_ROLL <rung> OP_EQUALVERIFY OP_ROLL', d)
        self.assertEqual(sum(1 for t in rules._ops(lock) if t[1] == rules.OP_PICK),
                         sum(lock.config.t))

    def test_R2_fires_on_a_stray_OP_PICK(self):
        """OP_PICK anywhere but `OP_DUP OP_PICK <const> OP_ROLL <rung> OP_EQUALVERIFY OP_ROLL`."""
        lock = Lock.new('PQB')
        roles = ('gate:fetch menu commitment', 'r0 gate: fetch menu commitment',
                 'sel0.3 fetch dummy signature', 'sel1.0 preimage', 'r1 pubkey 2')
        for role in roles:
            with self.subTest(role=role):
                off = [r['off'] for r in lock.manifest['emissions']
                       if r['kind'] == 'op' and r['role'] == role]
                self.assertEqual(len(off), 1, role)
                self.assertEqual(lock.script[off[0]], rules.OP_ROLL)
                s, d = rules._r2_roll_not_pick(self._with_byte(lock, off[0], rules.OP_PICK), None)
                self.assertEqual(s, rules.FAIL, d)
                self.assertIn('OP_PICK at byte', d)

    def test_R2_fires_on_a_DER_parsable_commitment(self):
        """With PICK, a re-selected commitment hands its neighbour to OP_CHECKMULTISIG as a
        signature; only DERSIG stops that, so no 20-byte push may parse as strict DER."""
        lock = Lock.new('PQB')
        der20 = _DER20()
        com = [r for r in lock.manifest['emissions']
               if r['kind'] == 'push' and r['role'].startswith('commitment')][40]
        bad = bytearray(lock.script)
        start = com['off'] + 1
        self.assertEqual(bytes(bad[start:start + 20]).hex(), com['data'])
        bad[start:start + 20] = der20

        class Tampered:
            script = bytes(bad)
            config = lock.config
            manifest = lock.manifest
            _res = lock._res
        s, d = rules._r2_roll_not_pick(Tampered(), None)
        self.assertEqual(s, rules.FAIL, d)
        self.assertIn('strict DER', d)
        self.assertIn('byte %d' % com['off'], d)

    def test_R4_fires_on_a_wrong_hashtype(self):
        """The byte that pins the sighash mode, flipped to SIGHASH_SINGLE in one dummy signature."""
        lock = Lock.new('PQB')
        sig_off, sig = rules._der_pushes(lock)[3]
        bad = bytearray(lock.script)
        bad[sig_off + len(sig)] = 0x03                      # the trailing hashtype byte

        class Tampered:
            script = bytes(bad)
            config = lock.config
            manifest = lock.manifest
        s, d = rules._r4_hashtype(Tampered(), None)
        self.assertEqual(s, rules.PASS, 'the byte-level check reads the manifest, not the script')
        # the real check is that the manifest-sourced signatures all end 0x01; corrupt one there
        man = copy.deepcopy(lock.manifest)
        for rec in man['emissions']:
            if rec['kind'] == 'push' and rec['role'].startswith('dummy signature'):
                rec['data'] = rec['data'][:-2] + '03'
                break

        class BadManifest:
            script = lock.script
            config = lock.config
            manifest = man
        s, d = rules._r4_hashtype(BadManifest(), None)
        self.assertEqual(s, rules.FAIL, d)
        self.assertIn('hashtype 0x03', d)

    def test_R1_fires_when_a_bare_OP_CHECKSIG_is_not_dropped(self):
        """A round's DER-only puzzle is OP_CHECKSIG OP_DROP. Without the DROP it is just a leak.

        Needs the real script: an elided build has no OP_CHECKSIG at all, it has OP_DROP OP_DROP.
        """
        lock = Lock.new('PQB')
        # turn the OP_DROP after a round puzzle's OP_CHECKSIG into an OP_NOP
        toks = rules._ops(lock)
        pin = rules._unread_pin_puzzle(lock)
        offs = [(i, off) for i, (off, op, _d, _l) in enumerate(toks) if op == 0xac and off != pin]
        self.assertTrue(offs)
        _i, off = offs[0]
        nxt = toks[_i + 1][0]
        bad = bytearray(lock.script)
        self.assertEqual(bad[nxt], 0x75)
        bad[nxt] = 0x61                                     # OP_NOP

        class NoDrop:
            script = bytes(bad)
            config = lock.config
            manifest = lock.manifest
        s, d = rules._r1_verify_form(NoDrop(), None)
        self.assertEqual(s, rules.FAIL, d)
        self.assertIn('not followed by OP_DROP', d)

    def test_R7_fires_on_an_arithmetic_progression_menu(self):
        """Two revealed entries publish the whole menu: 12.00 SEC bits, measured."""
        import l1gen
        old = l1gen.MENU_SCALARS
        try:
            l1gen.MENU_SCALARS = 'ap'
            lock = _lock_with()
            s, d = _status(lock, 'R7')
        finally:
            l1gen.MENU_SCALARS = old
        self.assertEqual(s, rules.FAIL, d)
        self.assertIn('arithmetic progression', d)

    def test_K0_fires_on_the_public_research_seed(self):
        lock = Lock.reproduce(get('PQB'))
        s, d = _status(lock, 'K0')
        self.assertEqual(s, rules.FAIL, d)
        self.assertIn('frozen research seed', d)

    def test_K0_names_the_same_fingerprint_as_lock_json(self):
        lock = Lock.new('PQB')
        s, d = _status(lock, 'K0')
        self.assertEqual(s, rules.PASS, d)
        self.assertIn(lock.seed_fingerprint, d)

    def test_a_deep_check_that_raises_is_a_failed_check(self):
        def broken(lock, spend):
            raise RuntimeError('boom')
        saved = dict(rules.DEEP)
        try:
            rules.DEEP['R6'] = broken
            got = {r.id: (st, d) for r, st, d in rules.run_all(Lock.new('PQB'), deep=True)}
        finally:
            rules.DEEP.clear()
            rules.DEEP.update(saved)
        self.assertEqual(got['R6'][0], rules.FAIL)
        self.assertIn('boom', got['R6'][1])

    def test_C0_fires_when_a_script_is_over_a_cap(self):
        lock = Lock.new('PQB')

        class Over:
            script = lock.script
            opcodes = 202
            peak_stack = lock.peak_stack
        s, d = rules._caps(Over(), None)
        self.assertEqual(s, rules.FAIL)
        self.assertIn('opcodes 202', d)


class TestSingleClassFilter(unittest.TestCase):
    """Rule 5: a solved digest becomes a hashtype byte, and 1 in 32 is demonstrated theft."""

    def test_the_filter_rejects_exactly_the_single_family(self):
        rejected = [b for b in range(256) if not rules.is_spendable_der(bytes([b]))]
        self.assertEqual(len(rejected), 8)                       # 256 / 32
        self.assertTrue(all(b & 0x1f == 3 for b in rejected))
        self.assertIn(0x03, rejected)                            # SIGHASH_SINGLE
        self.assertIn(0x83, rejected)                            # SIGHASH_SINGLE|ANYONECANPAY
        self.assertNotIn(0x01, rejected)                         # SIGHASH_ALL
        self.assertNotIn(0x81, rejected)                         # SIGHASH_ALL|ANYONECANPAY

    def test_the_grinder_applies_it_only_where_needed(self):
        """PQB v1: all three stages are OP_0 DER-only tails, so every packet carries the filter
        off, with the tail that justifies it, and the bytes agree."""
        from pqb import grind
        v = Lock.new('PQB')
        packets = grind.packets_for_lock(v, _tx_hex(), pin_nonce=0,
                                         prior_selections=[list(range(8))])
        self.assertEqual(len(packets), 3)
        self.assertEqual([p['single_class_filter'] for p in packets], [False, False, False])
        self.assertEqual([p['puzzle_tail']['result'] for p in packets],
                         ['unread', 'dropped', 'dropped'])
        self.assertEqual([p.single_class_filter for p in packets], [False, False, False])
        self.assertEqual([rules.filter_needed(v, i) for i in range(3)], [False, False, False])

    def test_a_single_class_digest_solves_only_where_the_filter_is_off(self):
        from pqb import grind
        v = Lock.new('PQB')
        p = grind.packets_for_lock(v, _tx_hex())[0]
        der = bytes([0x30, 0x1d, 0x02, 0x0d]) + b'\x01' * 13 + bytes([0x02, 0x0c]) + b'\x01' * 12
        for ht in (0x03, 0x83, 0x23):
            self.assertTrue(grind.solves(p, der + bytes([ht]), 1), hex(ht))
            forced = dict(p.raw, single_class_filter=True)
            self.assertFalse(grind.solves(forced, der + bytes([ht]), 1), hex(ht))
            self.assertTrue(grind.solves(forced, der + b'\x01', 1))

    def test_the_packet_predicate_fails_closed(self):
        from pqb import grind
        v = Lock.new('PQB')
        packets = grind.packets_for_lock(v, _tx_hex(), pin_nonce=0,
                                         prior_selections=[list(range(8))])
        for p in packets:
            raw, tail = p.raw, p['puzzle_tail']
            self.assertFalse(rules.packet_filter_needed(raw))
            for bad in ({'single_class_filter': True}, {'verify_form': True},
                        {'puzzle_tail': None}, {'single_class_filter': 'false'},
                        {'puzzle_tail': dict(tail, pubkey='02' * 33)},
                        {'puzzle_tail': dict(tail, checksig_offset=tail['checksig_offset'] - 1)},
                        {'puzzle_tail': dict(tail, result='verified')},
                        {'scriptpubkey': 'zz'}):
                self.assertTrue(rules.packet_filter_needed(dict(raw, **bad)), (p['stage'], bad))
            gone = dict(raw)
            del gone['single_class_filter']
            self.assertTrue(rules.packet_filter_needed(gone))
        # an unread result is admissible in the pinning stage only
        r = dict(packets[1].raw, kind='round',
                 puzzle_tail=dict(packets[0]['puzzle_tail']))
        self.assertTrue(rules.packet_filter_needed(r))

    def test_a_real_pubkey_keeps_the_filter_on(self):
        """Negative control: der_pk33=True pushes a 33-byte G instead of OP_0, so Core would
        compute the sighash; the predicate, R5 and the packets keep the filter everywhere."""
        from pqb import grind
        lock = _lock_with(der_pk33=True, real_puzzles=True)
        self.assertEqual([rules.filter_needed(lock, i) for i in range(3)], [True, True, True])
        s, d = _status(lock, 'R10')
        self.assertEqual(s, rules.FAIL, d)
        self.assertIn('OP_0', d)
        packets = grind.packets_for_lock(lock, _tx_hex(), pin_nonce=0,
                                         prior_selections=[list(range(8))])
        self.assertTrue(all(p['single_class_filter'] and p['puzzle_tail'] is None
                            for p in packets))

    def test_a_dropped_pinning_result_is_still_unobservable(self):
        """pin_keep_false=False drops the pinning false instead: still OP_0, still off."""
        lock = _lock_with(pin_keep_false=False, real_puzzles=True)
        tails = rules.der_tails(lock)
        self.assertEqual(tails[0]['result'], 'dropped')
        self.assertFalse(rules.filter_needed(lock, 0))
        self.assertEqual(_status(lock, 'R10')[0], rules.PASS)

    def test_a_verify_form_stage_keeps_the_filter_on(self):
        lock = _lock_with(der_only=[True, False, True], real_puzzles=True)
        self.assertEqual([rules.filter_needed(lock, i) for i in range(3)], [False, True, False])
        self.assertEqual(rules.der_tails(lock)[1]['form'], 'verify')

    def test_r5_checks_only_where_needed(self):
        class Spend:
            puzzles_elided = False
            puzzle_digests = [b'\x30' * 31 + b'\x03'] * 3
        lock = Lock.new('PQB')
        s, d = rules._r5_single_filter(lock, Spend())
        self.assertEqual(s, rules.PASS, d)
        self.assertIn('N/A', d)
        s, d = rules._r5_single_filter(_lock_with(der_pk33=True, real_puzzles=True), Spend())
        self.assertEqual(s, rules.FAIL, d)


class TestHashtypePinning(unittest.TestCase):
    """Rule 4: every hard-coded signature ends 0x01, on every published row."""

    def test_on_every_configuration(self):
        for c in pqb.all_configs():
            with self.subTest(config=c.tag):
                lock = Lock.reproduce(c)
                s, d = _status(lock, 'R4')
                self.assertEqual(s, rules.PASS, d)


class TestDeepOneRole(unittest.TestCase):
    """R6: mutate every witness slot in turn; Core must reject every time."""

    def test_no_witness_slot_is_spare(self):
        if not active().can_verify_script:
            self.skipTest('no linked consensus oracle')
        for tag in (pqb.TAG,):
            with self.subTest(config=tag):
                s, d = rules.DEEP['R6'](Lock.reproduce(get(tag)), None)
                self.assertEqual(s, rules.PASS, d)
                self.assertIn('0 spare slots', d)

    def test_the_prover_can_say_yes(self):
        """Otherwise "every mutation was rejected" would be vacuous.

        Same harness, same code path, witness left alone: Core must ACCEPT. Without this, a
        `respend` that always returned False would report a perfect score.
        """
        if not active().can_verify_script:
            self.skipTest('no linked consensus oracle')
        import f2_oneole
        import l1run
        lock = Lock.reproduce(get('PQB'))
        out = l1run.assemble(lock._res)
        ok, err = f2_oneole.respend(lock._res, out, out['vals'])
        self.assertTrue(ok, err)
        one = dict(out['vals'])
        one['pre0_0'] = f2_oneole.mutate(one['pre0_0'])
        ok, err = f2_oneole.respend(lock._res, out, one)
        self.assertFalse(ok)
        self.assertIn('EQUALVERIFY', err)


def _tx_hex():
    from test_framework.messages import CTransaction, CTxIn, CTxOut, COutPoint, CTxInWitness
    tx = CTransaction()
    tx.version = 2
    tx.vin.append(CTxIn(COutPoint(int('11' * 32, 16), 0), b'', 0xFFFFFFFF))
    tx.vout.append(CTxOut(90000, bytes.fromhex('0014' + '11' * 20)))
    tx.wit.vtxinwit = [CTxInWitness()]
    return tx.serialize().hex()


@unittest.skipUnless(active().can_verify_script, 'needs lab/sxlab (Bitcoin Core VerifyScript): '
                     'set PQB_SXLAB and PQB_T03LAB')
class TestFinalCheckMultisigInCore(unittest.TestCase):
    """Bitcoin Core: a FAILING multisig ending the script fails the spend exactly as the VERIFY
    form does, and the same multisig followed by OP_1 (QSB's shape) lets it through."""

    def _verify(self, script, scriptsig):
        import l1run
        from pqb.oracle import CONSENSUS_FLAGS
        tx = l1run.make_tx(nout=1, nin=1)
        tx.vin[0].scriptSig = scriptsig
        job = {'cmd': 'verify', 'tx': tx.serialize().hex(), 'nIn': 0,
               'spent': [{'amount': 100000, 'spk': script.hex()}], 'flags': CONSENSUS_FLAGS}
        return active().sxlab(job)

    def test_a_failing_final_multisig_rejects(self):
        from l1gen import DER_PUBKEY33, push_data
        body = bytes([0x51]) + push_data(DER_PUBKEY33) + bytes([0x51])   # 1 <G> 1
        sig = b'\x00\x00'                                       # NULLDUMMY, an empty signature
        final = self._verify(body + b'\xae', sig)                # ... OP_CHECKMULTISIG
        verify = self._verify(body + b'\xaf\x51', sig)          # ... CHECKMULTISIGVERIFY OP_1
        buried = self._verify(body + b'\xae\x51', sig)          # ... CHECKMULTISIG OP_1 (QSB)
        self.assertFalse(final['ok'], final)
        self.assertFalse(verify['ok'], verify)
        self.assertTrue(buried['ok'], buried)


if __name__ == '__main__':
    unittest.main()


class TestPick2DERScreen(unittest.TestCase):
    """The generator's REQUIRED assertion: a planted DER-parsable commitment fails generation,
    and (with the oracle) the E1 forgery it would enable really verifies in Bitcoin Core."""

    def _planted(self, bypass=False, m=40):
        import l1gen
        kw = get('PQB').build_kwargs(None)
        target = l1gen.build(**kw)['comm'][0][m]
        der20 = _DER20()
        orig, screen = l1gen.rung_apply, l1gen.der_screen

        def planted(w, k):
            o = orig(w, k)
            return der20 if o == target else o
        l1gen.rung_apply = planted
        if bypass:
            l1gen.der_screen = lambda *a, **k: []
        try:
            return l1gen.build(**kw), der20
        finally:
            l1gen.rung_apply, l1gen.der_screen = orig, screen

    def test_generator_refuses_a_DER_parsable_commitment(self):
        import l1gen
        with self.assertRaises(l1gen.DERCollisionError) as cm:
            self._planted()
        self.assertIn('strict DER', str(cm.exception))

    def test_screen_is_silent_on_the_shipped_build(self):
        import l1gen
        res = l1gen.build(**get('PQB').build_kwargs(None))
        self.assertEqual(res['manifest']['der_screen']['hits'], 0)
        self.assertEqual(res['manifest']['der_screen']['under_table'], ['TSENT'])
        self.assertEqual(l1gen.der_screen(res['script'], b'\x01'), [])

    def test_rules_catch_the_planted_commitment(self):
        res, _der = self._planted(bypass=True)
        lock = Lock(get('PQB'), bytes(32), res)
        s, d = rules._r2_roll_not_pick(lock, None)
        self.assertEqual(s, rules.FAIL, d)
        self.assertIn('strict DER', d)

    @unittest.skipUnless(active().can_verify_script, 'needs the consensus oracle (lab/sxlab)')
    def test_E1_forgery_verifies_in_Core_only_when_planted(self):
        """Re-select C_{m+1} after D_{m+1} is consumed: the ROLL hands C_m to CHECKMULTISIG.
        Core accepts that spend iff C_m parses as strict DER -- which the screen forbids."""
        import coincurve
        import l1gen
        import l1run
        m = 40
        der20 = _DER20()
        r, s_ = int.from_bytes(der20[4:10], 'big'), int.from_bytes(der20[12:19], 'big')

        def rec(zz):
            q = l1gen.recover_pubkey(r, s_, zz, 0) or l1gen.recover_pubkey(r, s_, zz, 1)
            return q.format(True)

        def attack(res, fake):
            res['dsig'][0] = list(res['dsig'][0]) + [fake]
            res['comm'][0] = list(res['comm'][0]) + [res['comm'][0][m + 1]]
            res['wit'][0] = list(res['wit'][0]) + [res['wit'][0][m + 1]]
            sel = [[3, 10, 25, m + 1, 60, 70, 80, len(res['dsig'][0]) - 1],
                   [5, 15, 30, 45, 55, 65, 75, 85, 95]]
            return l1run.assemble(res, sel=sel, override={'k0_7': lambda z: rec(z[1])})

        orig = l1run.recover_pubkey
        l1run.recover_pubkey = lambda a, b, c, d=0: orig(a, b, c, d) or \
            coincurve.PublicKey.from_secret(b'\x01' * 32)
        try:
            planted, _ = self._planted(bypass=True, m=m)
            out = attack(planted, der20)
            self.assertIs(out['ok'], True, out['error'])
            self.assertEqual(out['nfound'][1:], get('PQB').t)
            honest = l1gen.build(**get('PQB').build_kwargs(None))
            out = attack(honest, honest['comm'][0][m])
            self.assertIs(out['ok'], False)
            self.assertIn('DER', out['error'])
        finally:
            l1run.recover_pubkey = orig

    @unittest.skipUnless(active().can_verify_script, 'needs the consensus oracle (lab/sxlab)')
    def test_reselecting_a_consumed_entry_fails_in_Core(self):
        """PICK leaves C_j on the stack. Naming it again -- twice in one round, or in round 2
        after round 1 opened it -- hands OP_CHECKMULTISIG the item now under C_j, a 20-byte
        commitment or the floor marker, and Core rejects the spend."""
        import l1gen
        import l1run
        res = l1gen.build(**get('PQB').build_kwargs(None))
        r1 = [5, 15, 25, 35, 45, 55, 65, 75, 85]
        for sel in ([[0, 10, 20, 30, 40, 50, 60, 70], [10] + r1[1:]],    # round 2 reuses 10
                    [[0, 10, 20, 30, 40, 50, 60, 70], [0] + r1[1:]],     # ... the bottom entry
                    [[10, 10, 20, 30, 40, 50, 60, 70], r1]):              # twice in round 1
            with self.subTest(sel=sel):
                try:
                    out = l1run.assemble(res, sel=sel)
                except Exception as e:                 # the assembler itself may refuse
                    self.assertIn('candidate', str(e))
                    continue
                # the honest assembler cannot even supply a key for the item it is handed;
                # test_E1_forgery_* gives the forger every key and shows DERSIG is what stops it
                self.assertIs(out['ok'], False, out['error'])
