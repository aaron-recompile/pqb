"""Building and checking the spending transaction.

The scriptSig holds HORS preimages, the menu entries and Lamport preimages each stage used, keys
recovered from the post-deletion sighash, and on top the ECDSA co-signature and its public key
(SIGHASH_ALL, RFC 6979, low S). Selection indices come from running the emitted script through
the research interpreter, so depths come from the script rather than a second model of it.
"""
import hashlib

from .errors import ConfigError, NotVerified
from . import oracle as _oracle
from . import rules as _rules

CONSENSUS_FLAGS = _oracle.CONSENSUS_FLAGS

MAX_STACK_SIZE = 1000          # consensus: an OP_PICK / OP_ROLL depth is below it
COSIG_SIG_MAX = 72             # low-S DER <= 71 bytes, plus the SIGHASH_ALL byte


def _is_index_slot(name):
    """A slot the assembler fills with a stack depth (as `l1run.assemble` resolves them)."""
    return (name.startswith('i') and '_' in name) or name == 'menu_idx' or \
        name.startswith('midx')


def _compact_size_len(n):
    return 1 if n < 0xfd else 3 if n <= 0xffff else 5


def _is_secret_slot(name):
    if name == 'menu_sig' or name.startswith(('pre', 'msig')):
        return True
    # ladder Lamport preimages: pin_u0, r0_u1, ...
    return '_u' in name and name.rsplit('_u', 1)[-1].isdigit()


class Spend:
    """An assembled spend.  Holding one of these is not dangerous; publishing two is."""

    def __init__(self, lock, out, tx, funding, oracle):
        self.hash_pick, self.menu_pick, self.puzzle_keys = {}, {}, {}
        self.lock = lock
        self._out = out
        self.tx = tx
        self.funding = funding
        self.oracle = oracle

    @classmethod
    def assemble(cls, lock, funding, outputs, selection=None, menu_pick=None, hash_pick=None,
                 locktime=0, version=2, sequence=0xFFFFFFFF, n_in=0, oracle=None,
                 pin_nonce=None, puzzle_keys=None, _fault_inject=None):
        """Build the spending transaction and its scriptSig.

        `funding` is {'txid', 'vout', 'amount'}; `outputs` is [(sats, scriptPubKey bytes)].
        `pin_nonce` sets nLockTime and nSequence (`grind.pin_fields`), overriding `locktime` and
        `sequence`. `puzzle_keys`, `selection`, `menu_pick` and `hash_pick` come from
        `grind.witness_plan`; `selection=None` is the deterministic default an elided rehearsal
        uses.
        """
        from . import _research  # noqa: F401
        import l1run
        import m3run
        import m1run
        from test_framework.messages import CTransaction, CTxIn, CTxOut, COutPoint, CTxInWitness

        oracle = oracle or _oracle.active()
        oracle.install()
        if pin_nonce is not None:
            from .grind import pin_fields
            locktime, sequence = pin_fields(pin_nonce)
        runner = {'l1': l1run, 'm3': m3run, 'm1': m1run}[lock.config.generator]

        tx = CTransaction()
        tx.version = version
        tx.nLockTime = locktime
        tx.vin.append(CTxIn(COutPoint(int(funding['txid'], 16), funding['vout']), b'', sequence))
        for amount, spk in outputs:
            tx.vout.append(CTxOut(int(amount), bytes(spk)))
        tx.wit.vtxinwit = [CTxInWitness() for _ in tx.vin]

        prev_amt = runner.AMT
        try:
            runner.AMT = int(funding.get('amount') or prev_amt)
            override = dict(puzzle_keys or {}, **(_fault_inject or {})) or None
            out = runner.assemble(lock._res, sel=selection, tx=tx, nIn=n_in,
                                  menu_pick=menu_pick, hash_pick=hash_pick,
                                  override=override, flags=CONSENSUS_FLAGS)
        finally:
            runner.AMT = prev_amt
        sp = cls(lock, out, out['tx'], funding, oracle)
        sp.hash_pick = dict(hash_pick or {})
        sp.menu_pick = dict(menu_pick or {})
        sp.puzzle_keys = dict(puzzle_keys or {})
        return sp

    @property
    def raw_hex(self):
        return self.tx.serialize().hex()

    @property
    def txid(self):
        b = bytes.fromhex(self.raw_hex)
        return hashlib.sha256(hashlib.sha256(b).digest()).digest()[::-1].hex()

    @property
    def vsize(self):
        return len(bytes.fromhex(self.raw_hex))          # legacy: no witness, so vsize == size

    @staticmethod
    def worst_push_lengths(lock, probe=None):
        """scriptSig slot -> the longest push the witness can put there, for every slot whose
        size the spend can vary. Slots left out are fixed by the lock (a test holds them to it).

        Derived from the built lock only, never from a slot layout:
          * a stage's recovered key (knpin, kn{i-1}): 33 bytes, or 65 where the stage accepts
            the uncompressed encodings;
          * the ECDSA co-signature: 72 bytes (low-S DER <= 71 + the SIGHASH_ALL byte);
          * a menu entry (menu_sig, msig{r}): the longest entry of that menu;
          * a stack index (i*_*, midx*, menu_idx): the encoding of MAX_STACK_SIZE - 1, as an
            OP_PICK/OP_ROLL depth is below the consensus stack limit.
        With `probe`, a menu's index is tightened to the longest it actually gets: the probe is
        re-assembled once per menu pick, as a menu entry's depth does not depend on the
        selection, the keys or the pin nonce (the size test checks that too).
        """
        from . import _research  # noqa: F401
        import importlib
        from .grind import stages_from_lock
        gen = importlib.import_module(lock.config.generator + 'gen')
        res = lock._res
        w = {}
        for st in stages_from_lock(lock):
            w['knpin' if st.index == 0 else 'kn%d' % (st.index - 1)] = 33 if st.only_33 else 65
        if res.get('cosig') is not None:
            w['cosig_sig'] = COSIG_SIG_MAX
        if res['params']['gates']:
            w['menu_sig'] = max(len(x) for x in res['menu']['sigs'])
        for r, mm in enumerate(res['rmenu']):
            if mm is not None:
                w['msig%d' % r] = max(len(x) for x in mm['sigs'])
        idx_len = len(gen.scriptnum_bytes(MAX_STACK_SIZE - 1))
        for s in res['slots']:
            if _is_index_slot(s):
                w[s] = idx_len
        out = {s: 1 + n for s, n in w.items()}           # a direct push: length byte + data
        names = ['menu_idx'] + ['midx%d' % r for r in range(len(res['rmenu']))]
        menu_idx = [s for s in names if s in out]
        if probe is not None and menu_idx:
            sizes = [len(res['menu']['sigs'])] if res['params']['gates'] else []
            sizes += [len(mm['sigs']) for mm in res['rmenu'] if mm is not None]
            best = dict.fromkeys(menu_idx, 0)
            for k in range(max(sizes)):
                pick = {r: k % len(mm['sigs']) for r, mm in enumerate(res['rmenu'])
                        if mm is not None}
                if res['params']['gates']:
                    pick['pin'] = k % len(res['menu']['sigs'])
                vals = Spend.assemble(lock, probe.funding,
                                      [(o.nValue, o.scriptPubKey) for o in probe.tx.vout],
                                      menu_pick=pick, oracle=probe.oracle)._out['vals']
                for s in menu_idx:
                    best[s] = max(best[s], len(gen.push_data(vals[s])))
            out.update(best)
        return out

    @staticmethod
    def vsize_bound(lock, probe, tighten_menu=True):
        """An upper bound on the vsize of any spend of `lock` with `probe`'s inputs and outputs.

        `probe` is any spend with those outputs (a stand-in witness is fine). Each variable slot
        adds what its worst push has over the probe's; nothing else in the witness varies.
        """
        from . import _research  # noqa: F401
        import importlib
        gen = importlib.import_module(lock.config.generator + 'gen')
        worst = Spend.worst_push_lengths(lock, probe if tighten_menu else None)
        vals = probe._out['vals']
        extra = sum(max(0, worst[s] - len(gen.push_data(vals[s])))
                    for s in lock._res['slots'] if s in worst)
        ss = len(probe._out['scriptsig'])
        return probe.vsize + extra + (_compact_size_len(ss + extra) - _compact_size_len(ss))

    scriptsig = property(lambda self: self._out['scriptsig'])
    scriptsig_bytes = property(lambda self: self._out['scriptsig_bytes'])
    nfound = property(lambda self: list(self._out['nfound']))
    selection = property(lambda self: [list(s) for s in self._out['sel']])
    sighashes = property(lambda self: ['%064x' % z for z in self._out['z']])

    @property
    def deletion_patterns(self):
        """What FindAndDelete removes at each stage: the same list `l1run.assemble` used."""
        res = self.lock._res
        vals = self._out['vals']
        # A gated stage checks the menu entry the witness reveals; Core runs FindAndDelete on
        # it too, so it belongs in the pattern list (it must match nothing in the script).
        pin = vals.get('menu_sig')
        out = [[pin] if res['params']['gates'] and isinstance(pin, bytes) else
               [] if res['params']['gates'] else [res['pin_sig'][0]]]
        for r, picks in enumerate(self.selection):
            msig = vals.get('msig%d' % r)
            if res['rmenu'][r] is not None:
                base = [msig] if isinstance(msig, bytes) else []
            else:
                base = [res['sig_nonce'][r][0]]
            out.append(base + [res['dsig'][r][j] for j in picks])
        return out

    def core_nfound(self):
        """nFound per stage from Bitcoin Core's own FindAndDelete, or None if it cannot answer.
        (`self.nfound` comes from the Python port.)"""
        if not self.oracle.can_verify_script:
            return None
        spk = self.lock.scriptpubkey_hex
        out = []
        for pats in self.deletion_patterns:
            got = self.oracle.t03lab({'cmd': 'fad', 'script': spk,
                                      'values': [p.hex() for p in pats]})
            if 'found' not in got:
                return None
            out.append(got['found'])
        return out

    @property
    def puzzles_elided(self):
        return self.lock.puzzles_elided

    @property
    def puzzle_digests(self):
        """What each stage's puzzle predicate evaluates to for this witness (unchecked when the
        puzzles are elided)."""
        from .grind import ladder_digest
        res = self.lock._res
        vals = self._out['vals']
        out = []
        for i, pred in enumerate(res['preds']):
            slot = 'knpin' if i == 0 else 'kn%d' % (i - 1)
            key = vals.get(slot)
            if key is None:
                out.append(None)
                continue
            _variant, levels = res['hs'][i]
            opt = self.hash_pick.get('pin' if i == 0 else 'r%d' % (i - 1), 0)
            d = ladder_digest(pred, levels, bool(res['params']['sha1_chain']), key, opt)
            out.append(d)
        return out

    @property
    def revealed_secrets(self):
        """Every secret this witness makes public."""
        vals = self._out['vals']
        return {k: v for k, v in vals.items() if _is_secret_slot(k) and isinstance(v, bytes)}

    def exposure_summary(self):
        cfg = self.lock.config
        sec, exp = cfg.security, cfg.exposure
        return {
            'revealed_secret_count': len(self.revealed_secrets),
            'hors_preimages': sum(1 for k in self.revealed_secrets if k.startswith('pre')),
            'menu_entries': sum(1 for k in self.revealed_secrets
                                if k == 'menu_sig' or k.startswith('msig')),
            'ladder_preimages': sum(1 for k in self.revealed_secrets if '_u' in k),
            'grover_now': sec.get('grover_bits'),
            'grover_after_a_second_witness': exp.get('second_broadcast_grover'),
            'grover_after_one_extra_preimage': exp.get('one_extra_preimage_grover'),
        }

    @property
    def core_ok(self):
        """True / False / None. None means no consensus oracle answered."""
        return self._out['ok']

    @property
    def core_error(self):
        return self._out['error']

    @property
    def simulator_error(self):
        return self._out['sim_error']

    def verify(self, deep=False):
        """Everything pqb can check without a node, with the source of each answer named."""
        results = _rules.run_all(self.lock, self, deep=deep)
        oc = self._out
        report = {
            'script_sha256': self.lock.sha256,
            'txid': self.txid,
            'oracle': self.oracle.level,
            'oracle_describe': self.oracle.describe,
            'consensus_flags': CONSENSUS_FLAGS,
            'verify_script': self.core_ok,
            'verify_script_error': self.core_error,
            'simulator_error': self.simulator_error,
            'find_and_delete_nfound': self.nfound,
            'opcodes': oc['core_ops'], 'script_bytes': oc['core_bytes'],
            'scriptsig_bytes': oc['scriptsig_bytes'], 'peak_stack_model': oc['sim_peak'],
            'spend_vsize': self.vsize,
            'rules': [{'id': r.id, 'title': r.title, 'status': s, 'detail': d}
                      for r, s, d in results],
            'rules_failed': [r.id for r, s, _d in results if s == _rules.FAIL],
            'puzzles_elided': self.puzzles_elided,
            'elided_sites': self.lock.elided_sites,
        }
        return report

    def assert_ready_to_broadcast(self, allow_unverified=False):
        rep = self.verify()
        if rep['rules_failed']:
            raise NotVerified('correctness rules failing: %s. See `pqb check`.'
                              % '; '.join(r['title'] for r in rep['rules']
                                          if r['status'] == _rules.FAIL))
        if rep['verify_script'] is False:
            raise NotVerified("Bitcoin Core's VerifyScript rejected this spend: %s"
                              % rep['verify_script_error'])
        if rep['verify_script'] is None and not allow_unverified:
            raise NotVerified(
                'no consensus oracle checked this spend. The package includes one for macOS and '
                'Linux (`pqb doctor`); to compile your own, see `_research/lab/build.sh` and '
                'set PQB_SXLAB and PQB_T03LAB. Or let the node be the judge with '
                '`--accept-node-as-oracle`, which submits it and finds out.')
        return rep

    def record(self):
        return {
            'pqb_format': 1,
            'config': self.lock.config.tag,
            'version': self.lock.config.version,
            'script_sha256': self.lock.sha256,
            'txid': self.txid,
            'raw': self.raw_hex,
            'vsize': self.vsize,
            'scriptsig_bytes': self.scriptsig_bytes,
            'selection': self.selection,
            'menu_pick': {str(k): v for k, v in self.menu_pick.items()},
            'hash_pick': self.hash_pick,
            'puzzle_keys': {k: v.hex() for k, v in self.puzzle_keys.items()},
            'nlocktime': self.tx.nLockTime,
            'nsequence': self.tx.vin[0].nSequence,
            'find_and_delete_nfound': self.nfound,
            'sighash_per_stage': self.sighashes,
            'puzzles_elided': self.puzzles_elided,
            'verify_script': self.core_ok,
            'oracle': self.oracle.level,
            'exposure': self.exposure_summary(),
            'revealed_preimage_fingerprints': sorted(
                hashlib.sha256(v).hexdigest()[:16] for v in self.revealed_secrets.values()),
        }


def default_outputs(node, amount_sats, fee_sats, address=None):
    """One output, paying everything but the fee to `address` (or a fresh one from the node)."""
    address = address or node.call('getnewaddress', wallet=node.wallet)
    spk = node.call('getaddressinfo', address, wallet=node.wallet)['scriptPubKey']
    value = int(amount_sats) - int(fee_sats)
    if value <= 0:
        raise ConfigError('fee %d >= funded amount %d' % (fee_sats, amount_sats))
    return [(value, bytes.fromhex(spk))], address
