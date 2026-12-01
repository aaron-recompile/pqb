"""The rules, as executable checks. `pqb check` runs them against the script you are about to
fund; `pqb broadcast` refuses if any is failing.

CORRECTNESS -- properties of the script and the witness, machine-checkable.
OPERATIONAL -- properties of how you use it; some are enforced by the vault.
"""
import hashlib

SIG_OPCODES = {0xac: 'OP_CHECKSIG', 0xad: 'OP_CHECKSIGVERIFY',
               0xae: 'OP_CHECKMULTISIG', 0xaf: 'OP_CHECKMULTISIGVERIFY'}
OP_PICK, OP_ROLL, OP_DEPTH, OP_MIN, OP_DROP, OP_EQUALVERIFY = 0x79, 0x7a, 0x74, 0xa3, 0x75, 0x88
OP_DUP, OP_HASH160, OP_CHECKSIGVERIFY = 0x76, 0xa9, 0xad
N_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

PASS, FAIL, SKIP, WARN = 'pass', 'fail', 'skip', 'warn'


class Rule:
    def __init__(self, rid, title, why, source, check, needs_spend=False, needs_core=False):
        self.id, self.title, self.why, self.source = rid, title, why, source
        self._check, self.needs_spend, self.needs_core = check, needs_spend, needs_core

    def run(self, lock, spend=None):
        if self.needs_spend and spend is None:
            return SKIP, 'needs an assembled spend'
        try:
            return self._check(lock, spend)
        except Exception as e:                                    # a broken check is a failed check
            return FAIL, '%s: %s' % (type(e).__name__, e)


def _ops(lock):
    """(offset, opcode, data) for every token, using Bitcoin Core's own GetOp framing."""
    import l1gen
    return l1gen.parse_script(lock.script)


#: Pinning/round signature nonces, and the dummy signatures FindAndDelete removes.
_PINNING_SIG_ROLES = ('hardcoded sig_nonce', 'dummy signature', 'shared dummy signature')
#: A merged table entry is also a DER signature, but it is checked at its own sighash and its
#: hashtype byte is deliberately free (priced at 5.42 bits; see `m1gen.der_entry_pool`).
_MERGED_ENTRY_ROLE = 'merged entry'


def _der_pushes(lock):
    """Hard-coded signatures whose hashtype byte pins the sighash mode, found by the generator's
    role rather than by shape (other constants are DER-shaped on purpose)."""
    out = []
    for rec in lock.manifest['emissions']:
        if rec['kind'] != 'push':
            continue
        if not rec['role'].startswith(_PINNING_SIG_ROLES):
            continue
        out.append((rec['off'], bytes.fromhex(rec['data'])))
    return out


def _merged_entries(lock):
    return [rec for rec in lock.manifest['emissions']
            if rec['kind'] == 'push' and rec['role'].startswith(_MERGED_ENTRY_ROLE)]


def _unread_pin_puzzle(lock):
    """Byte offset of the pinning stage's DER-only OP_CHECKSIG whose result is deliberately left
    unread, or None. Needs the build option, the pinning context and exactly one such opcode."""
    if not lock.manifest['params'].get('pin_keep_false'):
        return None
    offs = [rec['off'] for rec in lock.manifest['emissions']
            if rec['kind'] == 'op' and rec['ctx'] == 'pinning' and rec['op'] == 'CHECKSIG'
            and rec['role'].startswith('pin puzzle: digest must be valid DER')]
    return offs[0] if len(offs) == 1 else None


def _r1_verify_form(lock, spend):
    """No signature check may leave its result on the stack for nobody to read -- except the
    pinning puzzle's, whose result carries no meaning: OP_CHECKSIG with a non-DER signature
    fails the script under DERSIG before any boolean exists, so "the digest is valid DER" is
    enforced either way, and the boolean is never read.

    One OP_CHECKMULTISIG is admissible: the script's LAST opcode. Its result is then the final
    stack top, which VerifyScript itself requires to be true, so it is enforced exactly as
    OP_CHECKMULTISIGVERIFY OP_1 would enforce it. QSB's defect is the same opcode with anything
    after it: the result is buried and nothing reads it."""
    toks = _ops(lock)
    nxt = {toks[i][0]: (toks[i + 1][1] if i + 1 < len(toks) else None) for i in range(len(toks))}
    last = toks[-1][0] if toks else None
    unread = _unread_pin_puzzle(lock)
    bad, ok = [], []
    final_cms = None
    for off, op, data, _ln in toks:
        if op not in SIG_OPCODES:
            continue
        if op == 0xae:                                   # OP_CHECKMULTISIG: only as the last opcode
            if off == last:
                final_cms = off
                ok.append(off)
            else:
                bad.append('OP_CHECKMULTISIG at byte %d is not the script\'s last opcode' % off)
        elif op == 0xac:                                 # OP_CHECKSIG: only as the DER-only puzzle
            if not lock.config.nullfail_dependence:
                bad.append('OP_CHECKSIG at byte %d in a non-DER-only row' % off)
            elif off == unread:
                ok.append(off)
            elif nxt.get(off) != OP_DROP:
                # the DER-only puzzle is OP_CHECKSIG OP_DROP; the DROP is what makes discarding
                # the boolean deliberate rather than an oversight
                bad.append('OP_CHECKSIG at byte %d is not followed by OP_DROP' % off)
            else:
                ok.append(off)
        else:
            ok.append(off)
    if bad:
        return FAIL, ('a signature check leaves a boolean nobody reads: %s. This is the live '
                      'mainnet defect: under consensus a failed check just pushes false and '
                      'execution continues, so the round enforces nothing.' % '; '.join(bad))
    der = [off for off, op, _d, _l in toks if op == 0xac and off in ok]
    nv = len(der) + (final_cms is not None)
    detail = '%d signature checks, %d VERIFY-form' % (len(ok), len(ok) - nv)
    if der:
        detail += ('; %d are the DER-only puzzle (OP_CHECKSIG, its result dropped or, '
                   'in the pinning stage, left unread), which is deliberate and is exactly this '
                   'row\'s NULLFAIL dependence' % len(der))
    elif lock.config.nullfail_dependence and lock.puzzles_elided:
        detail += '; the DER-only puzzles are elided in this build'
    if final_cms is not None:
        detail += ('; the last round ends the script in OP_CHECKMULTISIG at byte %d, whose result '
                   'is the final stack top that VerifyScript requires to be true' % final_cms)
    return PASS, detail


#: Opcodes a HORS rung may use: RIPEMD160(SHA256^k(w)) is OP_RIPEMD160, OP_HASH160, or
#: OP_SHA256 ... OP_HASH160.
OP_RIPEMD160, OP_SHA256 = 0xa6, 0xa8


def _rung_len(toks, i):
    """Number of tokens from toks[i] that form one rung, or 0 when they do not."""
    if i < len(toks) and toks[i][1] == OP_RIPEMD160:
        return 1
    k = i
    while k < len(toks) and toks[k][1] == OP_SHA256:
        k += 1
    return (k - i + 1) if k < len(toks) and toks[k][1] == OP_HASH160 else 0


def _table_dummy_offsets(lock):
    """Byte offsets of the table's dummy signatures, by the generator's role."""
    return [rec['off'] for rec in lock.manifest['emissions']
            if rec['kind'] == 'push' and rec['role'].startswith('dummy signature')]


def _push_bytes(op, data):
    """The bytes a push token leaves on the stack (OP_0, OP_1NEGATE and OP_1..OP_16 too), or
    None for an opcode that is not a push."""
    if data is not None:
        return bytes(data)
    if op == 0x00:
        return b''
    if op == 0x4f:
        return b'\x81'
    if 0x51 <= op <= 0x60:
        return bytes([op - 0x50])
    return None


def _pick_problems(lock, toks):
    """Everything that would make an OP_PICK in this script unsound, as a list of reasons.

    The admissible form is  OP_DUP OP_PICK <const> OP_ROLL <rung> OP_EQUALVERIFY OP_ROLL : the
    PICK copies a commitment that EQUALVERIFY binds at once, and the final ROLL, at the same
    (DUPed) index, consumes the item one deeper -- the dummy signature directly under that
    commitment. That is only sound if every table dummy signature is immediately followed by its
    commitment, and if nothing a re-selected commitment could hand to CHECKMULTISIG instead (a
    20-byte push, or the item directly under the table) parses as strict DER."""
    bad = []
    at = {off: i for i, (off, _op, _d, _l) in enumerate(toks)}
    picks = [i for i, t in enumerate(toks) if t[1] == OP_PICK]
    for i in picks:
        off = toks[i][0]
        ok = (i >= 1 and toks[i - 1][1] == OP_DUP and i + 2 < len(toks)
              and _scriptnum(toks[i + 1][1], toks[i + 1][2]) is not None
              and toks[i + 2][1] == OP_ROLL)
        if ok:
            rl = _rung_len(toks, i + 3)
            j = i + 3 + rl
            ok = (rl > 0 and j + 1 < len(toks) and toks[j][1] == OP_EQUALVERIFY
                  and toks[j + 1][1] == OP_ROLL)
        if not ok:
            bad.append('OP_PICK at byte %d is not `OP_DUP OP_PICK <const> OP_ROLL <rung> '
                       'OP_EQUALVERIFY OP_ROLL`. Anywhere else OP_PICK copies rather than '
                       'consumes, so a forger can name one index t times and reach 2^t deletion '
                       'sets from one revealed preimage' % off)
    if not picks:
        return bad
    dummies = _table_dummy_offsets(lock)
    if not dummies:
        bad.append('the script has OP_PICK selections but no table dummy signatures')
        return bad
    for off in dummies:
        i = at.get(off)
        nxt = toks[i + 1] if i is not None and i + 1 < len(toks) else None
        if nxt is None or nxt[2] is None or len(nxt[2]) != 20:
            bad.append('the table dummy signature at byte %d is not immediately followed by a '
                       '20-byte commitment, so the ROLL after a PICK does not consume the '
                       'signature under the commitment it bound' % off)
            break
    first = at.get(min(dummies))
    under = toks[first - 1] if first else None
    ub = _push_bytes(under[1], under[2]) if under is not None else None
    if ub is None:
        bad.append('the item directly under the table is not a script constant, so nothing '
                   'proves it is not strict DER')
    elif strict_der(ub):
        bad.append('the item directly under the table (byte %d) parses as strict DER' % under[0])
    der20 = [off for off, _op, d, _l in toks if d is not None and len(d) == 20 and strict_der(d)]
    if der20:
        bad.append('%d 20-byte push(es) parse as strict DER (byte %s): after a re-selected '
                   'commitment, OP_CHECKMULTISIG would take one as a signature, and nFound == t '
                   'would no longer prove t distinct openings'
                   % (len(der20), ', '.join(str(o) for o in der20[:4])))
    return bad


def _r2_roll_not_pick(lock, spend):
    toks = _ops(lock)
    fetch_ops = [rec['op'] for rec in lock.manifest['emissions']
                 if rec['kind'] == 'op' and 'fetch dummy signature' in rec['role']]
    if any(op != 'ROLL' for op in fetch_ops):
        return FAIL, ('a FindAndDelete (dummy-signature) fetch is not OP_ROLL: a copy leaves the '
                      'signature in place, so one revealed preimage can be counted again')
    bad = _pick_problems(lock, toks)
    if bad:
        return FAIL, '; '.join(bad) + '.'
    picks = sum(1 for _o, op, _d, _l in toks if op == OP_PICK)
    rolls = sum(1 for _o, op, _d, _l in toks if op == OP_ROLL)
    has_depth = any(op == OP_DEPTH for _o, op, _d, _l in toks)
    caps = lock.manifest.get('caps') or []
    clamps = sum(1 for _o, op, _d, _l in toks if op == OP_MIN)
    if not has_depth and clamps == 0:
        return FAIL, ('%d OP_ROLL selections with neither an OP_DEPTH guard nor a single OP_MIN '
                      'clamp: a witness-chosen index can reach past the table.' % rolls)
    # an OP_MIN whose cap exceeds the live stack bounds nothing
    slack = [c for c in caps if c.get('stack_len_at_roll')
             and c['cap'] >= c['stack_len_at_roll']]
    if slack:
        return FAIL, ('%d of %d clamp caps do not bound anything (e.g. cap %d at a stack of %d). '
                      'A cap above the live stack lets a witness-chosen index reach past the '
                      'table into the unopened menu commitments.'
                      % (len(slack), len(caps), slack[0]['cap'], slack[0]['stack_len_at_roll']))
    if has_depth:
        bad = _depth_guard_problem(lock)
        if bad:
            return FAIL, bad
    guard = ('an OP_DEPTH guard' if has_depth else '') + \
            (' and ' if has_depth and clamps else '') + \
            ('%d OP_MIN clamps, all below their live stack' % clamps if clamps else '')
    if picks:
        n20 = sum(1 for _o, _op, d, _l in toks if d is not None and len(d) == 20)
        return PASS, ('%d dummy-signature fetches, all OP_ROLL; %d OP_PICK, each `OP_DUP OP_PICK '
                      '<const> OP_ROLL <rung> OP_EQUALVERIFY OP_ROLL`; every table D directly '
                      'followed by its C; none of %d 20-byte pushes nor the item under the table '
                      'is strict DER; bounded by %s' % (len(fetch_ops), picks, n20, guard))
    return PASS, '%d OP_ROLL selections, no OP_PICK, bounded by %s' % (rolls, guard)


def _scriptnum(op, data):
    if op == 0x00:
        return 0
    if 0x51 <= op <= 0x60:
        return op - 0x50
    if data is None or len(data) > 4:
        return None
    v = int.from_bytes(data, 'little')
    if data and data[-1] & 0x80:
        v = -(v & ~(0x80 << (8 * (len(data) - 1))))
    return v


def _depth_guard_problem(lock):
    """An OP_DEPTH that exists is not a guard. The guard is `OP_DEPTH <W> OP_EQUALVERIFY` as
    the script's first three tokens, with W the number of scriptSig items; anything else lets
    a forger pad the witness and shift every depth-from-bottom."""
    toks = _ops(lock)
    want = len(lock._res['slots'])
    if len(toks) < 3 or toks[0][1] != OP_DEPTH or toks[2][1] != OP_EQUALVERIFY:
        return ('the OP_DEPTH guard is not `OP_DEPTH <W> OP_EQUALVERIFY` at the start of the '
                'script, so it does not pin the witness item count')
    w = _scriptnum(toks[1][1], toks[1][2])
    if w != want:
        return ('the OP_DEPTH guard pins %s witness items, but the scriptSig has %d: a spend '
                'either cannot verify or has a free slot' % (w, want))
    return None


def _r3_nfound(lock, spend):
    core = spend.core_nfound()
    got = list(core if core is not None else spend.nfound)
    who = ("Bitcoin Core's own FindAndDelete" if core is not None else
           'l1gen.core_find_and_delete, a Python port -- no consensus oracle available to confirm')
    want_rounds = lock.config.t
    if len(got) != len(want_rounds) + 1:
        return FAIL, 'expected %d stages of deletions, Core reported %d' % (len(want_rounds) + 1,
                                                                            len(got))
    if got[1:] != want_rounds:
        return FAIL, ('%s deleted %s entries per round, the selection asked for %s. FindAndDelete '
                      'matches only the exact minimal push encoding; any other encoding silently '
                      'deletes nothing while the script still verifies, and the round then binds '
                      'no entropy at all.' % (who, got[1:], want_rounds))
    if core is not None and list(spend.nfound) != core:
        return FAIL, ('Core says %s deletions per stage, the Python port says %s. The port is '
                      'what builds the witness, so this is a real divergence.'
                      % (core, list(spend.nfound)))
    note = ''
    if any(op == OP_PICK for _o, op, _d, _l in _ops(lock)):
        note = ('. With OP_PICK selections that proves t DISTINCT openings only together '
                'with the strict-DER screen in the OP_ROLL check, which passes or fails on its own')
    return PASS, ('%s removed %s entries per round, exactly t=%s%s'
                  % (who, got[1:], want_rounds, note))


def _r4_hashtype(lock, spend):
    sigs = _der_pushes(lock)
    if not sigs:
        return FAIL, 'no hard-coded signature found; the generator emitted something unexpected'
    bad = ['byte %d: hashtype 0x%02x' % (off, data[-1])
           for off, data in sigs if data[-1] != 0x01]
    if bad:
        return FAIL, ('a hard-coded signature does not end in plain SIGHASH_ALL: %s. All 256 '
                      'hashtype bytes are accepted at consensus (STRICTENC is a relay policy '
                      'rule), so this is the byte that pins the sighash mode; a SINGLE-class byte '
                      '(& 0x1f == 3) is demonstrated theft.' % '; '.join(bad[:5]))
    menu = []
    res = getattr(lock, '_res', None) or {}
    for m in [res.get('menu')] + list(res.get('rmenu') or []):
        if m:
            menu.extend(m['sigs'])
    bad = ['hashtype 0x%02x' % sig[-1] for sig in menu if sig[-1] != 0x01]
    if bad:
        return FAIL, ('a menu entry does not end in plain SIGHASH_ALL (%s). Menu entries are '
                      'fixed at funding and checked as the stage signature, so their hashtype '
                      'pins the sighash mode exactly like a hard-coded one.' % '; '.join(bad[:5]))
    detail = ('%d hard-coded signatures and %d menu entries, every one ending 0x01 '
              '(SIGHASH_ALL). None carries a free bit for a forger.' % (len(sigs), len(menu)))
    merged = _merged_entries(lock)
    if merged:
        detail += (' (%d merged table entries also parse as DER, with free hashtype bytes -- that '
                   'is deliberate: each is checked at its own sighash, and the research prices the '
                   'freedom at 5.42 bits inside the entry predicate rather than calling it a '
                   'defect.)' % len(merged))
    return PASS, detail


def is_spendable_der(digest):
    """False for a digest in the SIGHASH_SINGLE family (last byte & 0x1f == 3).

    A solved digest is used as a signature, so its last byte becomes the hashtype; one in 32
    lands in the SINGLE class. Where that signature's sighash is computed and its result
    matters, that is theft (research 4.3). Whether a stage needs this filter at all is
    `filter_needed`. Legacy only: segwit has no SINGLE bug.
    """
    return (digest[-1] & 0x1f) != 3


# ------------------------------------------------------------------ the SINGLE-class predicate
#
# A DER-only puzzle tail is `<digest> OP_0 OP_CHECKSIG`, then OP_DROP (rounds) or nothing (the
# pinning stage, whose false is left at the bottom of the stack and never read). With an empty
# pubkey Bitcoin Core's CheckECDSASignature returns false on `!pubkey.IsValid()` BEFORE it reads
# the hashtype byte or calls SignatureHash (interpreter.cpp), so the digest's last byte selects
# no sighash mode: the SIGHASH_SINGLE bug cannot fire, and the result is a constant false that
# nothing reads anyway. DERSIG (consensus) still runs on the digest first. Anywhere else -- a
# VERIFY-form stage, a real pubkey (der_pk33=True pushes G), an elided puzzle, a tail that does
# not match this shape byte for byte -- the filter stays on. Fail closed.

OP_0 = 0x00
OP_CHECKSIG = 0xac
#: values of a packet's `puzzle_tail.result`
TAIL_DROPPED, TAIL_UNREAD = 'dropped', 'unread'


def _tail_at(script, off):
    """(prev_token, token, next_token) around byte offset `off` of `script`, or None when no
    token starts there. Tokens are Core GetOp framing: (offset, opcode, data, length)."""
    import l1gen
    toks = l1gen.parse_script(script)
    for i, t in enumerate(toks):
        if t[0] == off:
            return (toks[i - 1] if i else None, t, toks[i + 1] if i + 1 < len(toks) else None)
    return None


def tail_shape(script, off):
    """What the script bytes say about the OP_CHECKSIG at byte `off`: 'dropped' when it is
    `OP_0 OP_CHECKSIG OP_DROP`, 'bare' when it is `OP_0 OP_CHECKSIG` followed by anything else,
    and None when it is not an OP_CHECKSIG on an empty pubkey at all."""
    got = _tail_at(script, off)
    if got is None:
        return None
    prev, tok, nxt = got
    if tok[1] != OP_CHECKSIG or prev is None or prev[1] != OP_0 or prev[0] != off - 1:
        return None
    return TAIL_DROPPED if (nxt is not None and nxt[1] == OP_DROP) else 'bare'


def _stage_ctx(stage):
    return 'pinning' if stage == 0 else 'round %d' % (stage - 1)


def der_tails(lock):
    """{stage: fact} for every stage of `lock`, from the script bytes and the emitter manifest.

    fact = {'stage', 'form': 'verify' | 'der_only', 'checksig_offset', 'pubkey', 'result',
    'unobservable', 'why'}. `unobservable` is True only for a DER-only tail whose OP_CHECKSIG
    takes an empty (OP_0) pubkey and whose result is dropped by the next opcode or -- in the
    pinning stage only -- is the single `#false` the emitter's stack model carries to the end
    of the script. The k-th DER-only stage owns the k-th OP_CHECKSIG; the count, the manifest's
    context for that offset and the bytes around it must all agree, or nothing is unobservable.
    """
    man = lock.manifest
    params = man.get('params') or {}
    R = params['R']
    do = params.get('der_only', False)
    der_only = list(do) if isinstance(do, (list, tuple)) else [bool(do)] * (R + 1)
    script = lock.script
    checksigs = [off for off, op, _d, _l in _ops(lock) if op == OP_CHECKSIG]
    ctx_at = {rec['off']: rec.get('ctx') for rec in man.get('emissions') or []
              if rec.get('kind') == 'op'}
    der_stages = [i for i in range(R + 1) if der_only[i]]
    aligned = len(checksigs) == len(der_stages)
    out = {}
    for i in range(R + 1):
        fact = {'stage': i, 'form': 'der_only' if der_only[i] else 'verify',
                'checksig_offset': None, 'pubkey': None, 'result': None,
                'unobservable': False, 'why': ''}
        out[i] = fact
        if not der_only[i]:
            fact['why'] = ('VERIFY-form stage: the digest is a signature whose sighash is '
                           'computed and whose check must pass')
            continue
        if lock.puzzles_elided:
            fact['why'] = 'the puzzle is elided in this build: no OP_CHECKSIG to reason about'
            continue
        if not aligned:
            fact['why'] = ('%d OP_CHECKSIG in the script for %d DER-only stages: cannot tell '
                           'which tail is whose' % (len(checksigs), len(der_stages)))
            continue
        off = checksigs[der_stages.index(i)]
        fact['checksig_offset'] = off
        if ctx_at.get(off) != _stage_ctx(i):
            fact['why'] = ('the OP_CHECKSIG at byte %d belongs to %r in the manifest, not %r'
                           % (off, ctx_at.get(off), _stage_ctx(i)))
            continue
        shape = tail_shape(script, off)
        if shape is None:
            fact['why'] = 'the OP_CHECKSIG at byte %d does not take an empty (OP_0) pubkey' % off
            continue
        fact['pubkey'] = 'OP_0'
        if shape == TAIL_DROPPED:
            fact['result'] = TAIL_DROPPED
        elif i == 0 and _unread_pin_puzzle(lock) == off and \
                (man.get('final_stack_model') or []).count('#false') == 1:
            fact['result'] = TAIL_UNREAD
        else:
            fact['why'] = ('the OP_CHECKSIG at byte %d is neither dropped nor the single unread '
                           'pinning result' % off)
            continue
        fact['unobservable'] = True
        fact['why'] = ('OP_0 OP_CHECKSIG%s: Core fails the empty pubkey before it reads the '
                       'hashtype byte, and the false is %s'
                       % (' OP_DROP' if fact['result'] == TAIL_DROPPED else '',
                          'dropped' if fact['result'] == TAIL_DROPPED else 'never read'))
    return out


def filter_needed(lock, stage):
    """THE predicate: must a solution of `stage` stay outside the SIGHASH_SINGLE family?

    False only when `der_tails` proves the digest's CHECKSIG result unobservable. Anything
    else, including an unknown stage or a check that raises, is True.
    """
    try:
        fact = der_tails(lock).get(stage)
        return not (fact and fact['unobservable'] is True)
    except Exception:                                     # fail closed
        return True


def packet_tail(lock, stage):
    """The `puzzle_tail` a work packet carries for `stage`, or None when the filter applies."""
    fact = der_tails(lock).get(stage)
    if not fact or fact['unobservable'] is not True:
        return None
    return {'checksig_offset': fact['checksig_offset'], 'pubkey': fact['pubkey'],
            'result': fact['result']}


def packet_filter_needed(packet):
    """The same predicate for a consumer that holds only a work packet (a grinder, the fleet's
    hit checker, the JS port). Off only when the packet says so AND its script bytes agree:
    a DER-only stage, an OP_0 pubkey before the OP_CHECKSIG at `puzzle_tail.checksig_offset`,
    and OP_DROP after it -- or, for the pinning stage, the unread result. A missing or unknown
    field, or anything that does not parse, keeps the filter on."""
    try:
        if packet.get('single_class_filter') is not False or packet.get('verify_form') is not False:
            return True
        tail = packet.get('puzzle_tail')
        if not isinstance(tail, dict) or tail.get('pubkey') != 'OP_0':
            return True
        off = tail.get('checksig_offset')
        if not isinstance(off, int) or isinstance(off, bool):
            return True
        shape = tail_shape(bytes.fromhex(packet['scriptpubkey']), off)
        if tail.get('result') == TAIL_DROPPED:
            return shape != TAIL_DROPPED
        if tail.get('result') == TAIL_UNREAD:
            return not (packet.get('kind') == 'pinning' and shape == 'bare')
        return True
    except Exception:                                     # fail closed
        return True


def hashtype_ok(digest, needed):
    """True when `digest` may be used: always where the filter is not needed, else only
    outside the SIGHASH_SINGLE family."""
    return (not needed) or is_spendable_der(digest)


def _r5_single_filter(lock, spend):
    tails = der_tails(lock)
    needed = [i for i in sorted(tails) if filter_needed(lock, i)]
    na = [i for i in sorted(tails) if i not in needed]
    na_why = ('; N/A at stage(s) %s: %s' % (na, tails[na[0]]['why'])) if na else ''
    if not spend.puzzles_elided:
        digests = list(spend.puzzle_digests)
        bad = [i for i in needed
               if i < len(digests) and digests[i] and not is_spendable_der(digests[i])]
        if bad:
            return FAIL, ('stage(s) %s solved to a SIGHASH_SINGLE-family digest (last byte & 0x1f '
                          '== 3), and there the digest\'s sighash is computed and its check '
                          'matters. Re-grind those stages.' % bad)
        if not needed:
            return PASS, ('not needed at any stage%s. A SINGLE-class digest is harmless there.'
                          % na_why)
        return PASS, ('every solved digest at stage(s) %s is outside the SIGHASH_SINGLE '
                      'family%s' % (needed, na_why))
    return SKIP, ('the puzzles are elided in this build, so no digest becomes a hashtype. '
                  'The filter is applied by pqb.grind and covered by tests/test_rules.py')


def _r10_der_tails(lock, spend):
    """Every DER-only puzzle tail is OP_0 OP_CHECKSIG, then OP_DROP or (pinning only) the
    single unread result: the invariant `filter_needed` relies on, checked against the bytes."""
    if lock.puzzles_elided:
        return SKIP, 'the puzzles are elided in this build: no puzzle OP_CHECKSIG to check'
    tails = der_tails(lock)
    der = [f for f in tails.values() if f['form'] == 'der_only']
    bad = [f for f in der if not f['unobservable']]
    if bad:
        return FAIL, ('DER-only stage(s) %s do not have the OP_0 OP_CHECKSIG [OP_DROP] tail: %s. '
                      'Their digest\'s hashtype byte may be read, so the SIGHASH_SINGLE filter '
                      'must stay on there.' % ([f['stage'] for f in bad], bad[0]['why']))
    if not der:
        return PASS, 'no DER-only stage: every puzzle is VERIFY-form and keeps the filter'
    return PASS, ('%d DER-only tails, each OP_0 OP_CHECKSIG at byte %s, result %s'
                  % (len(der), ', '.join(str(f['checksig_offset']) for f in der),
                     ', '.join(f['result'] for f in der)))


def _r6_one_role(lock, spend):
    return SKIP, ('one Core verification per witness slot; run `pqb check --deep`, which '
                  'drives the research one-role prover (f2_oneole) over this exact lock')


def _r6_one_role_deep(lock, spend):
    """Mutate each witness slot in turn and require Bitcoin Core to reject every time, using
    the research prover (`f2_oneole`). One Core verification per slot, about a minute."""
    import f2_oneole
    import l1run
    from .oracle import active
    if not active().can_verify_script:
        return SKIP, 'needs a consensus oracle that can run VerifyScript (lab/sxlab)'
    out = l1run.assemble(lock._res)
    if not out['ok']:
        return FAIL, 'the honest spend does not verify: %s' % out['error']
    spare = []
    for slot in lock._res['slots']:
        vals = dict(out['vals'])
        vals[slot] = f2_oneole.mutate(vals[slot])
        ok, _err = f2_oneole.respend(lock._res, out, vals)
        if ok:
            spare.append(slot)
    if spare:
        return FAIL, ('%d witness slot(s) accept a mutation, i.e. do nothing: %s. The shipped '
                      'PICK+ROLL selection is clamp-free, so every spare slot leaks t bits, and '
                      'the OP_DEPTH guard only counts items -- it cannot tell spare from used.'
                      % (len(spare), ', '.join(spare[:6])))
    return PASS, ('all %d witness slots are used: mutate any one of them and Bitcoin Core '
                  'rejects. 0 spare slots.' % len(lock._res['slots']))


#: The co-signature right after the depth guard. Without the OP_DUP the hash and the signature
#: are checked on different copies of a key, and a forger supplies the owner's key for one.
COSIG_TEMPLATE = (OP_DUP, OP_HASH160, 20, OP_EQUALVERIFY, OP_CHECKSIGVERIFY)


def _cosig_tokens(lock):
    toks = _ops(lock)
    start = 3 if (len(toks) >= 3 and toks[0][1] == OP_DEPTH) else 0
    return toks[start:start + 5]


def _hash160(b):
    return hashlib.new('ripemd160', hashlib.sha256(b).digest()).digest()


def _r8_cosig_script(lock, spend):
    got = _cosig_tokens(lock)
    shape = [t[1] for t in got]
    if shape != list(COSIG_TEMPLATE) or got[2][2] is None or len(got[2][2]) != 20:
        names = ' '.join('0x%02x' % op for op in shape)
        return FAIL, ('the script does not open (after the depth guard) with the co-signature '
                      'OP_DUP OP_HASH160 <20> OP_EQUALVERIFY OP_CHECKSIGVERIFY; it has %s. '
                      'Without the OP_DUP a forger puts the owner\'s key on top for the hash and '
                      'his own key under it for the signature; without the VERIFY form a failed '
                      'signature only pushes false.' % (names or 'nothing'))
    res = getattr(lock, '_res', None) or {}
    cs = res.get('cosig')
    if cs is not None and _hash160(cs['pk']) != got[2][2]:
        return FAIL, ('the HASH160 in the script is not the hash of the co-signature key this '
                      'seed derives: the vault cannot be spent')
    return PASS, ('OP_DUP OP_HASH160 <%s...> OP_EQUALVERIFY OP_CHECKSIGVERIFY at byte %d, ANDed '
                  'with every stage after it' % (got[2][2].hex()[:8], got[0][0]))


def strict_der(sig):
    """Bitcoin Core's IsValidSignatureEncoding, on a signature WITH its hashtype byte."""
    if len(sig) < 9 or len(sig) > 73 or sig[0] != 0x30 or sig[1] != len(sig) - 3:
        return False
    lr = sig[3]
    if 5 + lr >= len(sig):
        return False
    ls = sig[5 + lr]
    if lr + ls + 7 != len(sig) or sig[2] != 0x02 or lr == 0 or sig[4] & 0x80:
        return False
    if lr > 1 and sig[4] == 0 and not sig[5] & 0x80:
        return False
    if sig[lr + 4] != 0x02 or ls == 0 or sig[lr + 6] & 0x80:
        return False
    if ls > 1 and sig[lr + 6] == 0 and not sig[lr + 7] & 0x80:
        return False
    return True


def _der_rs(sig):
    lr = sig[3]
    r = int.from_bytes(sig[4:4 + lr], 'big')
    ls = sig[5 + lr]
    s = int.from_bytes(sig[6 + lr:6 + lr + ls], 'big')
    return r, s


def cosig_problem(sig, pk, h160, z=None):
    """Why a co-signature is not one pqb will publish, or None. `sig` includes its hashtype."""
    if not isinstance(sig, (bytes, bytearray)) or not sig:
        return 'there is no co-signature'
    if sig[-1] != 0x01:
        return ('its hashtype is 0x%02x, not SIGHASH_ALL (0x01). The script cannot pin this '
                'byte, so the signer must: a SINGLE-class signature on an input with no matching '
                'output signs the constant 1 and is a valid co-signature for every output under '
                'this script' % sig[-1])
    if not strict_der(sig):
        return 'it is not a strict DER encoding'
    _r, s_ = _der_rs(sig)
    if s_ > N_ORDER // 2:
        return 'its S is high (LOW_S); a relayer could flip it, so pqb signs low-S only'
    if len(pk) != 33 or pk[0] not in (2, 3):
        return 'its public key is not a 33-byte compressed key'
    if _hash160(pk) != h160:
        return 'its public key does not hash to the HASH160 in the script'
    if z is not None:
        import coincurve
        try:
            ok = coincurve.PublicKey(bytes(pk)).verify(
                bytes(sig[:-1]), z.to_bytes(32, 'big'), hasher=None)
        except Exception:
            ok = False
        if not ok:
            return 'it does not verify over this transaction\'s sighash'
    return None


def _r9_cosig_witness(lock, spend):
    vals = spend._out['vals']
    toks = _cosig_tokens(lock)
    if len(toks) < 3 or toks[2][2] is None:
        return FAIL, 'the script has no co-signature to check'
    bad = cosig_problem(vals.get('cosig_sig'), vals.get('cosig_pk') or b'', toks[2][2],
                        spend._out.get('z_cosig'))
    if bad:
        return FAIL, 'the co-signature is not publishable: %s.' % bad
    return PASS, ('SIGHASH_ALL, strict DER, low-S, compressed key hashing to the script, and it '
                  'verifies over this transaction')


def _r7_menu(lock, spend):
    res = lock._res
    menus = [('pinning', res.get('menu'))] + [('round %d' % r, m)
                                              for r, m in enumerate(res.get('rmenu') or [])]
    menus = [(nm, m) for nm, m in menus if m]
    if not menus:
        return SKIP, 'this row has no gated menu'
    problems, seen = [], set()
    for name, m in menus:
        if m.get('s0') is not None or m.get('delta') is not None:
            problems.append('%s: menu is an arithmetic progression -- two revealed entries publish '
                            'the whole menu (worth 12.00 SEC bits)' % name)
        lens = {len(g) for g in m['sigs']}
        if len(lens) != 1:
            problems.append('%s: menu entries are not byte-length-identical (%s)' % (name, lens))
        if len(set(m['comm'])) != len(m['comm']):
            problems.append('%s: duplicate menu commitments' % name)
        if m['hashname'] != 'sha1':
            problems.append('%s: menu commitments are %s; every HORS rung is RIPEMD160/SHA256'
                            '-based, so the menu must be in a different family or an out-of-table '
                            'selection can aim at a menu commitment' % (name, m['hashname']))
        if seen & set(m['comm']):
            problems.append('%s: a menu commitment is shared with another stage' % name)
        seen |= set(m['comm'])
    hors = {c for tab in res['comm'] for c in tab}
    if hors & seen:
        problems.append('a menu commitment collides with a HORS commitment')
    if problems:
        return FAIL, '; '.join(problems)
    return PASS, ('%d menus, %s independent secrets each, byte-length-identical, SHA-1 '
                  'commitments in a different hash family from every HORS rung'
                  % (len(menus), '/'.join(str(len(m['sigs'])) for _n, m in menus)))


def _caps(lock, spend):
    ops, by, stk = lock.opcodes, len(lock.script), lock.peak_stack
    over = []
    if ops > 201:
        over.append('opcodes %d > 201' % ops)
    if by > 10000:
        over.append('script %d B > 10,000' % by)
    if stk > 1000:
        over.append('peak stack %d > 1,000' % stk)
    if over:
        return FAIL, '; '.join(over)
    return PASS, 'opcodes %d/201, script %d/10,000 B, peak stack %d/1,000' % (ops, by, stk)


def _secret_material(lock, spend):
    if lock.seed is None:
        return FAIL, ('this lock was built from the frozen research seed. Its HORS preimages are '
                      'printed in _research/l1gen.py, so anybody can spend it. Reproduction only.')
    import l1gen
    public = l1gen.cosig_key(l1gen._secret(None, b'cosig-key'))[1]
    if lock.cosig_pubkey == public:
        return FAIL, ('the ECDSA co-signing key is the public research key derived from no seed, '
                      'so the co-signature half of the hybrid signature protects nothing')
    return PASS, ('key material derives from a %d-byte private seed (fingerprint %s); the HORS '
                  'preimages, the ladder preimages, the menu scalars and the ECDSA co-signing '
                  'key are all unique to it' % (len(lock.seed), lock.seed_fingerprint))


def strictenc_pubkey(key):
    """True if Bitcoin Core's STRICTENC accepts this public key (bytes or hex): compressed
    (33 B, 0x02/0x03) or uncompressed (65 B, 0x04). A hybrid-encoded public key (0x06/0x07) is
    consensus-only."""
    k = bytes.fromhex(key) if isinstance(key, str) else bytes(key)
    return (len(k) == 33 and k[0] in (2, 3)) or (len(k) == 65 and k[0] == 4)


def _p1_strictenc(lock, spend):
    bad = {slot: (bytes.fromhex(k) if isinstance(k, str) else bytes(k))[:1].hex()
           for slot, k in sorted(spend.puzzle_keys.items()) if not strictenc_pubkey(k)}
    if bad:
        # grind pulls in coincurve; keep this module dependency-free
        from .grind import HYBRID_KEYS_MINEABLE
        where = '%s (prefix %s)' % (', '.join(bad), ', '.join(sorted(set(bad.values()))))
        if not HYBRID_KEYS_MINEABLE:
            return FAIL, ('recovered key(s) %s are not compressed or uncompressed: '
                          'consensus-valid, but STRICTENC refuses them. This witness can never '
                          'be mined where STRICTENC is enforced.' % where)
        return PASS, ('%d recovered keys, hybrid-encoded: %s. Consensus-valid, and Slipstream '
                      'accepts them.' % (len(spend.puzzle_keys), where))
    return PASS, '%d recovered keys, all compressed or uncompressed' % len(spend.puzzle_keys)


CORRECTNESS = [
    Rule('R1', 'every stage terminates in a VERIFY-form opcode, or in the script\'s last opcode',
         'A boolean left on the stack is not a check. This is a live defect in the deployed '
         'Quantum-Safe Bitcoin script, and no relay policy rule fixes it: the empty signature is '
         'a soft failure under every flag set, and NULLFAIL explicitly exempts it. The one '
         'exception is the script\'s last opcode: its result is the final stack top, which '
         'VerifyScript itself requires to be true.',
         'research 4.1', _r1_verify_form),
    Rule('R2', 'every fetch is OP_ROLL, OP_PICK only copies a bound commitment, and every index '
         'is bounded',
         'Every FindAndDelete (dummy-signature) fetch is OP_ROLL. OP_PICK may appear only as '
         '`OP_DUP OP_PICK <const> OP_ROLL <rung> OP_EQUALVERIFY OP_ROLL`: it copies a commitment '
         'immediately bound by EQUALVERIFY, and the next ROLL at the same index consumes the D '
         'directly under it. Every table D is immediately followed by its C, and no 20-byte push '
         'or under-table item parses as strict DER. Every index is bounded by the depth guard or '
         'a clamp. Anywhere else OP_PICK copies instead of consuming, so one revealed preimage '
         'reaches 2^t deletion sets; an unbounded index reaches past the table into the unopened '
         'menu commitments.',
         'research 4.2', _r2_roll_not_pick),
    Rule('R3', 'FindAndDelete removed exactly t entries per round',
         'FindAndDelete matches only the exact minimal `CScript() << entry` encoding. Any other '
         'encoding deletes nothing, the round binds no entropy, and the script still verifies. '
         'With the PICK+ROLL table, nFound == t no longer by itself proves t DISTINCT openings: a '
         're-selected commitment would hand its neighbour to OP_CHECKMULTISIG as a signature. '
         'What carries it is the strict-DER screen in the OP_ROLL check: no 20-byte push and no '
         'under-table item parses as DER, so DERSIG fails that spend.',
         'research 4.3', _r3_nfound, needs_spend=True, needs_core=True),
    Rule('R4', "every hard-coded signature's hashtype is plain SIGHASH_ALL",
         'This byte is what pins the sighash mode. All 256 values are accepted at consensus, so a '
         'witness-supplied signature carries 8 free bits; a hard-coded one must carry none.',
         'research 4.4', _r4_hashtype),
    Rule('R5', 'no SIGHASH_SINGLE-family puzzle solution where its sighash is computed',
         'A solved digest becomes a hashtype byte. One in 32 lands in the SINGLE class, which is '
         'demonstrated theft wherever that signature\'s sighash is computed and its check '
         'matters (a VERIFY-form stage, or a real pubkey). An OP_0 DER-only tail never reads the '
         'byte, so the filter is dropped only on a stage whose tail is checked to be one.',
         'research 4.5', _r5_single_filter, needs_spend=True),
    Rule('R10', 'every DER-only puzzle tail is OP_0 OP_CHECKSIG, its result dropped or unread',
         'This is what lets a DER-only stage keep a SIGHASH_SINGLE-family digest: Core fails the '
         'empty pubkey before it reads the hashtype byte, and nothing reads the false. Checked '
         'against the script bytes and the emitter manifest; any other tail keeps the filter.',
         'interpreter.cpp CheckECDSASignature', _r10_der_tails),
    Rule('R6', 'every witness slot does something',
         'The shipped PICK+ROLL selection is clamp-free, so a slot with no role leaks t bits, and '
         'the OP_DEPTH guard only counts items -- it cannot tell spare from used.',
         'research 4.6', _r6_one_role, needs_core=True),
    Rule('R7', 'menu entries are K independent, byte-length-identical secrets',
         'An arithmetic-progression menu is published in full by any two revealed entries (12.00 '
         'SEC bits, measured). Menu commitments must also live in a different hash family from '
         'every HORS rung, or a selection index can aim at one.',
         'research 4.7', _r7_menu),
    Rule('R8', 'the co-signature is OP_DUP OP_HASH160 <20> OP_EQUALVERIFY OP_CHECKSIGVERIFY',
         'The ECDSA half of the hybrid signature scheme. Without the OP_DUP, the hash and the '
         'signature are checked on two different copies of a key, and a forger supplies the '
         "owner's key for one and his own for the other. Without the VERIFY form a failed "
         'signature only pushes false.',
         'pqb', _r8_cosig_script),
    Rule('R9', 'the co-signature signs SIGHASH_ALL, low-S, with the committed key',
         'No opcode is left to pin the co-signature\'s hashtype, so the signer must. A '
         'SIGHASH_SINGLE signature on an input with no matching output signs the constant 1 and '
         'would be a valid co-signature for every output under the same script.',
         'pqb', _r9_cosig_witness, needs_spend=True),
    Rule('P1', 'every recovered key is one a miner will take',
         'Hybrid-encoded (0x06/0x07) public keys are valid at consensus and Slipstream accepts '
         'them, so this passes. Set grind.HYBRID_KEYS_MINEABLE to False for a route that '
         'enforces STRICTENC and it fails.',
         'relay policy', _p1_strictenc, needs_spend=True),
    Rule('C0', 'inside the consensus caps',
         '201 opcodes, 10,000 script bytes, 1,000 stack items. PQB sits at 199 opcodes, so there '
         'is almost no headroom to spend.',
         'consensus', _caps),
    Rule('K0', 'the key material is secret',
         'The research generators derive every HORS preimage, ladder preimage, menu scalar and the '
         'co-signing key from a hard-coded constant, which is right for reproducing a published '
         'hash and fatal for a funded script.',
         'pqb', _secret_material),
]

DEEP = {'R6': _r6_one_role_deep}


class OpRule:
    def __init__(self, oid, headline, body, theorem=False, enforced=None):
        self.id, self.headline, self.body = oid, headline, body
        self.theorem, self.enforced = theorem, enforced


OPERATIONAL = [
    OpRule('O1', 'Broadcast once. Never replace-by-fee.',
           'A second witness under the same script reveals a second set of HORS preimages, '
           'costing 16.0 to 19.6 Grover bits and dropping below NIST Category 1. The ECDSA '
           'co-signature still holds a classical attacker, but against a quantum one the '
           'hash-based half is the whole defence. pqb records the broadcast in an append-only '
           'journal and will not produce or submit a second witness for the same script.',
           theorem=True, enforced='vault journal; no override flag exists'),
    OpRule('O2', 'The fee has to be right the first time.',
           'The usual repair for a too-low fee is RBF, and RBF is fatal here. A '
           'SIGHASH_ALL|ANYONECANPAY variant would let anyone add an input instead, but that is a '
           'different script chosen at funding time, and pqb only emits SIGHASH_ALL. The fee is '
           'fixed when the grind is exported: every puzzle solution hashes that exact '
           'transaction.',
           enforced='`grind export` binds every work packet to the spend\'s fee and warns when '
                    'it is below the live floor, the last point at which it can change'),
    OpRule('O3', 'Never chain anything off the spend before it confirms, and never CPFP.',
           'The txid is third-party malleable at every hashtype. Anything built on the '
           'unconfirmed output can be invalidated by a relayer.',
           theorem=False, enforced='`broadcast` prints the txid with this warning attached'),
    OpRule('O4', 'Miner-direct submission is mandatory, and it is also the mitigation.',
           'The script breaks relay policy, so it cannot be relayed. That is also what makes '
           'pinning, replacement cycling and feerate dilution unreachable: the transaction never '
           'enters a default mempool. If it ever becomes relayable, this analysis must be redone.',
           enforced='`broadcast` submits miner-direct by default: generateblock on regtest, MARA '
                    'Slipstream on mainnet and testnet4'),
    OpRule('O5', 'Budget for exactly one accident.',
           'One HORS preimage published beyond the intended set costs PQB 6.49 SEC bits (3.24 '
           'Grover), taking it from 64.05 Grover bits to 60.81 -- still far beyond reach, but no '
           'longer Category 1. There is no second accident to budget for: a second published '
           'witness costs 19 bits.',
           enforced=None),
    OpRule('O6', 'This protects new deposits only.',
           'There is no in-place protection for an existing UTXO. Protecting bitcoin means moving '
           'it into one of these scripts while an ordinary signature is still safe to make.',
           theorem=True, enforced=None),
]


def run_all(lock, spend=None, deep=False):
    """[(Rule, status, detail)] for every correctness rule."""
    out = []
    for rule in CORRECTNESS:
        if deep and rule.id in DEEP:
            # through Rule.run, so a deep check that raises is a failed check
            out.append((rule, ) + Rule(rule.id, rule.title, rule.why, rule.source, DEEP[rule.id],
                                       rule.needs_spend, rule.needs_core).run(lock, spend))
        else:
            out.append((rule, ) + rule.run(lock, spend))
    return out


def failures(results):
    return [(r, s, d) for r, s, d in results if s == FAIL]
