"""Puzzle search, safe to run on hardware you do not trust.

Each of the R+1 stages needs the recovered public key to hash to a valid DER signature (~1 in
2^46). Pinning searches a 61-bit transaction nonce (`nSequence` x `nLockTime`, see `pin_fields`);
rounds then search table deletions via FindAndDelete (a miss re-pins: the `1/q^R` penalty). The
grind is the price of the missing `OP_CAT`.

Pinning needs the space: one nonce buys only m x K x H tries (72 for PQB), so 2^32 nonces
would hold 0.006 expected solutions. The 2^61 space holds millions.

HORS preimages never enter the search. The vault checks a result with one key recovery and one
hash. Most of the speed is the menu (one EC mul yields K keys sharing `r`); a blind grinder is
98x to 327x slower in GPU work. Packets export points `A_j = (r^-1 s_j) R`, never
scalars -- recovering `s_j` is a discrete log. `--menu-points` is the exposure dial.
"""
import hashlib
import json
import math
import os
import time

from . import rules as _rules
from .errors import GrindError
from .rules import is_spendable_der


def parse_strict_der(digest):
    """Bitcoin's `IsValidSignatureEncoding`, applied to a hash treated as a signature.

    Returns (r, s) if `digest` is a consensus-valid DER signature followed by a hashtype byte,
    else None. For a 32-byte digest this succeeds about once in 2^46.
    """
    n = len(digest)
    if n < 9 or n > 73:
        return None
    if digest[0] != 0x30 or digest[1] != n - 3:
        return None
    len_r = digest[3]
    if 5 + len_r >= n:
        return None
    len_s = digest[5 + len_r]
    if len_r + len_s + 7 != n:
        return None
    if digest[2] != 0x02 or len_r == 0 or (digest[4] & 0x80):
        return None
    if len_r > 1 and digest[4] == 0 and not (digest[5] & 0x80):
        return None
    if digest[len_r + 4] != 0x02 or len_s == 0 or (digest[len_r + 6] & 0x80):
        return None
    if len_s > 1 and digest[len_r + 6] == 0 and not (digest[len_r + 7] & 0x80):
        return None
    return (int.from_bytes(digest[4:4 + len_r], 'big'),
            int.from_bytes(digest[6 + len_r:6 + len_r + len_s], 'big'))


def der_prefix_bytes(digest):
    """How many leading bytes of DER structure a digest gets right. Partial-solve demo."""
    n = len(digest)
    got = 0
    if digest[0] == 0x30:
        got = 1
        if digest[1] == n - 3:
            got = 2
            if digest[2] == 0x02:
                got = 3
                len_r = digest[3]
                if 0 < len_r and 5 + len_r < n and not (digest[4] & 0x80):
                    got = 4
                    if digest[len_r + 4] == 0x02:
                        got = 5
    return got


def ladder_digest(predicate, levels, sha1_chain, key_bytes, option):
    """The digest the script computes, for ladder option `option` in [0, 2**levels).

    Mirrors `l1gen.Emit.ladder`. No selector: one hash. L levels: H^(1+option), so 2**L free
    tries per recovered key at the cost of a hash each.
    """
    n32 = predicate in ('sha256', 'hash256')
    s1 = sha1_chain and not n32
    if levels == 0:
        return _single(predicate, key_bytes)
    if n32:
        d = hashlib.sha256(key_bytes).digest()
        for _ in range(option):
            d = hashlib.sha256(d).digest()
        return d
    if s1:
        d = hashlib.sha1(key_bytes).digest()
        for _ in range(option):
            d = hashlib.sha1(d).digest()
        return d
    d = hashlib.sha256(key_bytes).digest()
    for _ in range(option):
        d = hashlib.sha256(d).digest()
    return hashlib.new('ripemd160', d).digest()


def _single(predicate, b):
    base = predicate.replace('_der', '')
    if base == 'sha256':
        return hashlib.sha256(b).digest()
    if base == 'hash256':
        return hashlib.sha256(hashlib.sha256(b).digest()).digest()
    if base == 'sha1':
        return hashlib.sha1(b).digest()
    if base == 'ripemd160':
        return hashlib.new('ripemd160', b).digest()
    if base == 'hash160':
        return hashlib.new('ripemd160', hashlib.sha256(b).digest()).digest()
    raise GrindError('unknown predicate %r' % predicate)


#: Index of the hybrid-encoded public key in `encodings()`.
HYBRID_ENCODING = 2

# Whether the grinder may keep a solution with a hybrid-encoded (0x06/0x07) public key.
#
# They are consensus-valid, but the STRICTENC relay policy flag refuses them. MARA builds its
# blocks without STRICTENC and accepts them, so this is True and rule P1 only warns. Refusing
# them would cost about half as much work again (11.6 RTX 4090-hours per spend instead of 8.0).
# Setting it False makes the grinder, the cost model and P1 all refuse them together.
#
# A cost switch only: the security model already credits a forger with all three encodings.
HYBRID_KEYS_MINEABLE = True


def encodings(point, only_33):
    """Every serialisation of a public key that Bitcoin Core's parser accepts.

    Compressed (33 B), uncompressed (65 B, 0x04), and the parity-matching hybrid-encoded
    public key (65 B, 0x06/0x07). All three hash differently, so each is another free try --
    which is why `OP_SIZE <33> OP_EQUALVERIFY` is worth two opcodes: it cuts a forger's
    multiplicity from 6 to 2.
    """
    comp = point.format(True)
    if only_33:
        return [comp]
    full = point.format(False)
    hybrid = bytes([0x06 | (full[64] & 1)]) + full[1:]
    return [comp, full, hybrid]


def recovery_points(r, want):
    """The R points a signature with this `r` admits: lift_x(r) and lift_x(r+n), each parity.

    `want` is 2 or 4. Four needs an `r` for which both x = r and x = r + n are on the curve,
    which is why the menus use a tiny `r`: unforgeability lives in `s`, so a 1-byte `r` costs
    nothing and buys two more recovery points.
    """
    import l1gen
    out = []
    for add_n in (False, True):
        x = r + (l1gen.N_ORD if add_n else 0)
        if x >= l1gen.P_F:
            continue
        for odd in (False, True):
            p = l1gen.lift_x(x, odd=odd)
            if p is not None:
                out.append({'add_n': add_n, 'odd': odd, 'point': p})
        if len(out) >= want:
            break
    return out[:want]


def unrank_subset(rank, n, t):
    """The `rank`-th t-subset of range(n), lexicographic order.

    A canonical numbering makes a round-stage search range meaningful: a packet can say
    "subsets 10^9 through 2x10^9" and two grinders never collide.
    """
    out, x, remaining = [], 0, t
    while remaining:
        c = math.comb(n - x - 1, remaining - 1)
        if rank < c:
            out.append(x)
            remaining -= 1
        else:
            rank -= c
        x += 1
        if x > n:
            raise GrindError('subset rank out of range')
    return out


def rank_subset(subset, n):
    """The inverse of `unrank_subset`: the lexicographic rank of a sorted subset of range(n)."""
    rank, prev, t = 0, -1, len(subset)
    for k, x in enumerate(subset):
        if not prev < x < n:
            raise GrindError('not a sorted subset of range(%d): %r' % (n, subset))
        for y in range(prev + 1, x):
            rank += math.comb(n - y - 1, t - k - 1)
        prev = x
    return rank


def subset_count(n, t):
    return math.comb(n, t)


class Stage:
    """One puzzle stage, described entirely from public data plus the menu points."""

    def __init__(self, index, predicate, m, ladder_levels, sha1_chain, verify_form,
                 menu_r=None, menu_points=None, fixed_sig=None, t=None, table_n=None):
        self.index = index
        self.predicate = predicate
        self.m = m
        self.ladder_levels = ladder_levels
        self.sha1_chain = sha1_chain
        #: True when the stage ends in OP_CHECKSIGVERIFY, so the digest's (r, s) must yield a
        #: recoverable key. False is DER-only: OP_CHECKSIG + OP_DROP, which leans on NULLFAIL.
        self.verify_form = verify_form
        self.menu_r = menu_r
        self.menu_points = menu_points or []
        self.fixed_sig = fixed_sig
        self.t = t
        self.table_n = table_n

    @property
    def only_33(self):
        return self.m in (2, 4)

    @property
    def n_points(self):
        return 4 if self.m in (4, 12) else 2

    @property
    def ladder_options(self):
        return 1 << self.ladder_levels

    @property
    def encodings(self):
        return 1 if self.only_33 else 3

    @property
    def menu_width(self):
        """K: menu points the grinder can use per recovery point (all of them unless budgeted)."""
        if not self.menu_points:
            return 1
        return len(self.menu_points[0]['points'])

    @property
    def tries_per_z(self):
        """m x K x H: how many puzzle attempts one elliptic-curve multiplication buys.

        m = recovery points x encodings, K the menu width, H the ladder options.
        """
        return self.n_points * self.encodings * self.menu_width * self.ladder_options

    def is_pinning(self):
        return self.index == 0


def stages_from_lock(lock, menu_point_budget=None):
    """Describe every puzzle stage of a built lock, ready to export.

    `menu_point_budget` caps how many menu points may be exported per stage. None means all
    (fastest); 1 is the minimum that lets a grinder recover a key at all.
    """
    import coincurve
    import l1gen
    res = lock._res
    p = res['params']
    R = p['R']
    preds = res['preds']
    out = []
    for i in range(R + 1):
        pred = preds[i]
        der_only = _as_list(p['der_only'], R + 1)[i]
        variant, levels = res['hs'][i]
        menu = res['menu'] if i == 0 else res['rmenu'][i - 1]
        m = res['ml'][i]
        want = 4 if m in (4, 12) else 2
        menu_pts, menu_r, fixed = [], None, None
        if menu is not None:
            menu_r = menu['r']
            rinv = pow(menu_r, l1gen.N_ORD - 2, l1gen.N_ORD)
            budget = len(menu['s']) if menu_point_budget is None \
                else max(1, min(menu_point_budget, len(menu['s'])))
            for pt in recovery_points(menu_r, want):
                base = coincurve.PublicKey(pt['point'].format(False))
                pts = [base.multiply((((rinv * s) % l1gen.N_ORD)).to_bytes(32, 'big')).format(False)
                       for s in menu['s'][:budget]]
                menu_pts.append({'add_n': pt['add_n'], 'odd': pt['odd'],
                                 'points': [x.hex() for x in pts]})
            menu_r = {'r': menu_r, 'r_inv': rinv, 'variants': menu_pts, 'disclosed': budget,
                      'total': len(menu['s'])}
        else:
            sig = res['pin_sig'] if i == 0 else res['sig_nonce'][i - 1]
            fixed = {'r': sig[1], 's': sig[2]}
        out.append(Stage(i, pred, m, levels, bool(p['sha1_chain']),
                         verify_form=not der_only, menu_r=menu_r, menu_points=menu_pts,
                         fixed_sig=fixed,
                         t=(res['tl'][i - 1] if i else None), table_n=p['n']))
    return out


def _as_list(v, k):
    return list(v) if isinstance(v, (list, tuple)) else [bool(v)] * k


# v2: the 61-bit pinning nonce (v1 searched nLockTime only, too few nonces to solve).
# v3: `single_class_filter` is per stage (rules.filter_needed) and `puzzle_tail` names the
#     OP_0 OP_CHECKSIG that makes it False; a v2 consumer would filter where v3 does not, or
#     read a SINGLE-class solution as a failure, so it must refuse v3 rather than guess.
#     v2 packets still load and are read as filter-on (they carry no `puzzle_tail`).
PACKET_VERSION = 3
RESULT_VERSION = 3
#: older formats this version still reads, both fail-closed (filter on)
PACKET_READS = (2, 3)
RESULT_READS = (2, 3)

# The pinning nonce. Both fields sit AFTER the multi-kilobyte scriptCode in the legacy sighash
# preimage (nSequence straight after it, nLockTime at the end), so a SHA-256 midstate over the
# script is reused for every nonce: only the last one or two blocks are rehashed.
#
#   nLockTime = 500,000,000 + (nonce mod 1,200,000,000)    a UNIX time, 1985-11-05 .. 2023-11-14
#   nSequence = 0x80000000 + (nonce div 1,200,000,000)      0x80000000 .. 0xfffffffd
#
# nSequence is never final, so nLockTime is always enforced and every value must already be
# final: values >= LOCKTIME_THRESHOLD are compared with median-time-past, and the largest is years
# in the past on every network with real block times. Bit 31 keeps BIP68 from reading nSequence
# as a relative lock under nVersion 2. No extra bytes, no fee change, no new output.
#
# These ranges are exactly the "usable pin z-blocks" the GPU grinder (grinder/) enumerates and
# its judge accepts (pin_ok), so any GPU hit maps to a nonce here and back.
PIN_LT_MIN, PIN_LT_END = 500000000, 1700000000          # [min, end); 5e8 = LOCKTIME_THRESHOLD
PIN_SEQ_MIN, PIN_SEQ_MAX = 0x80000000, 0xFFFFFFFD       # inclusive; bit 31 = BIP68 disable flag
PIN_LT_N = PIN_LT_END - PIN_LT_MIN
PIN_SEQ_N = PIN_SEQ_MAX - PIN_SEQ_MIN + 1
PIN_NONCE_SPACE = PIN_SEQ_N * PIN_LT_N                  # ~2^61.16
PIN_LOCKTIME_MAX = PIN_LT_END - 1
PIN_NONCE_ENCODING = {
    'space': PIN_NONCE_SPACE,
    'nLockTime': '%d + (nonce %% %d)' % (PIN_LT_MIN, PIN_LT_N),
    'nSequence': '0x%08x + (nonce // %d), on input n_in' % (PIN_SEQ_MIN, PIN_LT_N),
    'ranges': {'nLockTime': [PIN_LT_MIN, PIN_LT_END - 1], 'nSequence': [PIN_SEQ_MIN, PIN_SEQ_MAX]},
    'why': 'nLockTime values are past UNIX times, so final under median-time-past; nSequence is '
           'never final (nLockTime is enforced) and has bit 31 set (BIP68 off). Iterate '
           'nLockTime innermost: it touches only the last SHA-256 block of the preimage.',
}


def pin_fields(nonce):
    """(nLockTime, nSequence) for pinning nonce `nonce` in [0, PIN_NONCE_SPACE)."""
    if not 0 <= nonce < PIN_NONCE_SPACE:
        raise GrindError('pinning nonce %r outside [0, %d)' % (nonce, PIN_NONCE_SPACE))
    return PIN_LT_MIN + nonce % PIN_LT_N, PIN_SEQ_MIN + nonce // PIN_LT_N


def pin_nonce_of(nlocktime, nsequence):
    """The inverse of `pin_fields`, or None when the pair is outside the usable ranges."""
    if not (PIN_LT_MIN <= nlocktime < PIN_LT_END and PIN_SEQ_MIN <= nsequence <= PIN_SEQ_MAX):
        return None
    return (nsequence - PIN_SEQ_MIN) * PIN_LT_N + (nlocktime - PIN_LT_MIN)


def apply_pin_nonce(tx, nonce, n_in=0):
    """Write a pinning nonce into `tx` in place, and return it."""
    tx.nLockTime, tx.vin[n_in].nSequence = pin_fields(nonce)
    return tx


def template_tx(tx_hex, nonce=0, n_in=0):
    """The transaction a packet's template becomes at pinning nonce `nonce`."""
    from test_framework.messages import tx_from_hex
    return apply_pin_nonce(tx_from_hex(tx_hex), nonce, n_in)


def _unsigned_bytes(tx):
    """A transaction with every scriptSig blanked, serialised: what a solution is bound to."""
    from test_framework.messages import tx_from_hex
    t = tx_from_hex(tx.serialize().hex())
    for i in t.vin:
        i.scriptSig = b''
    t.wit.vtxinwit = []
    return t.serialize_without_witness()


def assert_bound(packet, tx, nonce):
    """Refuse `tx` unless it is the packet's template at `nonce`: same outpoint, outputs, fee.

    This is what makes "change --to or --fee-sats and every solution is void" enforced rather
    than merely true.
    """
    want = template_tx(packet['tx_template'], nonce, packet['n_in'])
    if _unsigned_bytes(tx) != _unsigned_bytes(want):
        raise GrindError('this transaction is not the one the pinning stage was ground against: '
                         'the inputs, outputs, fee or nonce differ. A solution is a signature '
                         'hash of the exact spend, so it is void for any other one.')


class Packet:
    """A unit of public work. Contains no secret.

    What comes back is a nonce and four small integers; the vault checks it with one key
    recovery and one hash.
    """

    def __init__(self, raw):
        self.raw = raw

    @classmethod
    def for_stage(cls, lock, stage, tx_hex, n_in=0, nonce_start=0, nonce_count=None,
                  deletions_before=None, round_table=None, live_slots=None, used_slots=None,
                  pin_nonce=None):
        live_n = len(live_slots) if live_slots is not None else None
        n_total = PIN_NONCE_SPACE if stage.is_pinning() \
            else subset_count(live_n or stage.table_n, stage.t)
        # The template is the bare transaction, so contains_no_secret stays true even when a
        # caller hands in an assembled spend. Blanking does not move the sighash.
        tx_hex = _unsigned_bytes(template_tx(tx_hex, 0 if stage.is_pinning() else pin_nonce,
                                             n_in)).hex()
        raw = {
            'pqb_packet': PACKET_VERSION,
            'config': lock.config.tag,
            'version': lock.config.version,
            'script_sha256': lock.sha256,
            'scriptpubkey': lock.scriptpubkey_hex,
            'stage': stage.index,
            'kind': 'pinning' if stage.is_pinning() else 'round',
            'tx_template': tx_hex,
            'n_in': n_in,
            'hashtype': 1,
            'nonce_field': 'nSequence+nLockTime' if stage.is_pinning() else 'subset_rank',
            'nonce_encoding': PIN_NONCE_ENCODING if stage.is_pinning() else None,
            'nonce_start': nonce_start,
            'nonce_count': nonce_count if nonce_count is not None else n_total - nonce_start,
            'nonce_space': n_total,
            'predicate': stage.predicate.replace('_der', ''),
            'verify_form': stage.verify_form,
            'ladder_levels': stage.ladder_levels,
            'sha1_chain': stage.sha1_chain,
            'only_33_byte_keys': stage.only_33,
            'recovery_points_wanted': stage.n_points,
            'tries_per_nonce': stage.tries_per_z,
            # rules.filter_needed, from the script: False only for an OP_0 DER-only tail whose
            # result is dropped or never read; `puzzle_tail` lets a consumer re-check the bytes
            'single_class_filter': _rules.filter_needed(lock, stage.index),
            'puzzle_tail': _rules.packet_tail(lock, stage.index),
            'menu': stage.menu_r,
            'fixed_sig': stage.fixed_sig,
            'table_n': live_n or stage.table_n,
            't': stage.t,
            'deletions_before': deletions_before or [],
            'round_table': round_table,
            'live_slots': live_slots,
            'used_slots': used_slots,
            'pin_nonce': None if stage.is_pinning() else pin_nonce,
            'contains_no_secret': True,
            'note': 'Every field here is public. The HORS preimages that authorise the spend '
                    'are not in this file and are not needed to search. Menu entries appear as '
                    'curve points, never menu scalars.',
        }
        pk = cls(raw)
        if _rules.packet_filter_needed(raw) != raw['single_class_filter']:
            # the packet-side predicate must reach the lock's verdict from the bytes alone
            raise GrindError('stage %d: the packet and the lock disagree about the '
                             'SIGHASH_SINGLE filter' % stage.index)
        return pk

    @property
    def digest(self):
        return hashlib.sha256(json.dumps(self.raw, sort_keys=True).encode()).hexdigest()

    def save(self, path):
        with open(path, 'w') as f:
            json.dump(self.raw, f, indent=1, sort_keys=True)
            f.write('\n')
        return path

    @classmethod
    def load(cls, path):
        with open(path) as f:
            raw = json.load(f)
        got = raw.get('pqb_packet')
        if got == 1:
            raise GrindError(
                '%s is a layout-1 work packet, which searched nLockTime only: 2^32 nonces, '
                'about 0.006 expected pinning solutions, so it almost never solves. Re-export '
                'with `pqb grind export`; its results cannot be reused.' % path)
        if got not in PACKET_READS:
            raise GrindError('%s is not a pqb work packet of layout %d (it says %r): re-export '
                             'it with `pqb grind export`' % (path, PACKET_VERSION, got))
        return cls(raw)

    @property
    def single_class_filter(self):
        """rules.packet_filter_needed: True unless the packet and its script bytes agree the
        stage's CHECKSIG result is unobservable."""
        return _rules.packet_filter_needed(self.raw)

    def __getitem__(self, k):
        return self.raw[k]

    def get(self, k, d=None):
        return self.raw.get(k, d)


def _raw(packet):
    return packet.raw if isinstance(packet, Packet) else packet


def shared_table(lock):
    """True when the rounds pick from one table, so a round cannot reuse an earlier round's picks.

    Every recommended row is `shared_chained`: round 0 consumes its entries' dummy signatures
    with OP_ROLL, so round 1 chooses from the rest. Their bytes stay in round 1's scriptCode.
    """
    return lock._res['params'].get('sharing', 'disjoint') != 'disjoint'


def packets_for_lock(lock, tx_hex, n_in=0, menu_point_budget=None, nonce_start=0,
                     nonce_count=None, pin_nonce=None, prior_selections=()):
    """Work packets for every stage that can be searched now.

    The pinning packet searches transaction nonces and is always returned. A round packet
    searches subsets of the table: once pinning lands the transaction is fixed and FindAndDelete
    is the only remaining way to move the sighash. So round packets need `pin_nonce`, the solved
    stage-0 nonce, and on a shared table round r also needs `prior_selections[:r]`, the table
    indices earlier rounds picked. A round whose inputs are not known yet is left out.
    """
    res = lock._res
    out = []
    shared = shared_table(lock)
    for st in stages_from_lock(lock, menu_point_budget=menu_point_budget):
        if st.is_pinning():
            out.append(Packet.for_stage(lock, st, tx_hex, n_in=n_in, nonce_start=nonce_start,
                                        nonce_count=nonce_count))
            continue
        r = st.index - 1
        if pin_nonce is None or (shared and len(prior_selections) < r):
            continue
        before = [] if res['rmenu'][r] is not None else [res['sig_nonce'][r][0].hex()]
        table = [d.hex() for d in res['dsig'][r]]
        used = sorted({j for sel in prior_selections[:r] for j in sel}) if shared else []
        live = [j for j in range(len(table)) if j not in used]
        out.append(Packet.for_stage(lock, st, tx_hex, n_in=n_in, nonce_start=nonce_start,
                                    nonce_count=nonce_count, deletions_before=before,
                                    round_table=table, live_slots=live, used_slots=used,
                                    pin_nonce=pin_nonce))
    return out


def round_selection(packet, nonce):
    """Table indices a round nonce deletes: the `nonce`-th t-subset of the packet's live slots."""
    live = packet.get('live_slots')
    if live is None:
        live = list(range(packet['table_n']))
    return [live[k] for k in unrank_subset(nonce, len(live), packet['t'])]


def round_nonce(packet, selection):
    """The inverse of `round_selection`."""
    live = packet.get('live_slots')
    if live is None:
        live = list(range(packet['table_n']))
    pos = {j: k for k, j in enumerate(live)}
    try:
        return rank_subset(sorted(pos[j] for j in selection), len(live))
    except KeyError:
        raise GrindError('selection %r uses a slot an earlier round consumed' % (selection,))


class Candidate:
    __slots__ = ('nonce', 'variant', 'menu_index', 'encoding', 'ladder', 'digest', 'der_bytes')

    def __init__(self, nonce, variant, menu_index, encoding, ladder, digest, der_bytes):
        self.nonce, self.variant, self.menu_index = nonce, variant, menu_index
        self.encoding, self.ladder = encoding, ladder
        self.digest, self.der_bytes = digest, der_bytes

    def as_dict(self):
        return {'nonce': self.nonce, 'variant': self.variant, 'menu_index': self.menu_index,
                'encoding': self.encoding, 'ladder': self.ladder, 'digest': self.digest.hex(),
                'der_prefix_bytes': self.der_bytes}


def _points_from_packet(packet):
    import coincurve
    import l1gen
    menu = packet.get('menu')
    if menu:
        out = []
        for v in menu['variants']:
            out.append({'add_n': v['add_n'], 'odd': v['odd'],
                        'points': [coincurve.PublicKey(bytes.fromhex(h)) for h in v['points']]})
        return menu['r_inv'], out, True
    sig = packet['fixed_sig']
    r, s = sig['r'], sig['s']
    rinv = pow(r, l1gen.N_ORD - 2, l1gen.N_ORD)
    out = []
    for pt in recovery_points(r, packet['recovery_points_wanted']):
        base = coincurve.PublicKey(pt['point'].format(False))
        out.append({'add_n': pt['add_n'], 'odd': pt['odd'],
                    'points': [base.multiply(((rinv * s) % l1gen.N_ORD).to_bytes(32, 'big'))]})
    return rinv, out, False


def search(packet, start=None, count=None, target_der_bytes=None, progress=None,
           progress_every=2000, deadline=None, state=None):
    """Run the search. Pure Python: correct, resumable, and slow.

    Returns (best_candidate, searched, elapsed). `target_der_bytes=None` is a full solve
    (consensus-valid DER, ~2^-46 per try); 2 or 3 is a partial solve, 2 bytes in about 2^16
    tries. The GPU grinder (grinder/) ports this; full-scale searches run on `pqb cloud`.

    `state`, a dict, gets `nonce_next`: the first nonce not searched, where a resumed search
    starts (the best candidate is usually well before it).
    """
    import coincurve
    import l1gen
    from test_framework.messages import tx_from_hex
    from test_framework.script import CScript, LegacySignatureHash

    N = l1gen.N_ORD
    script = bytes.fromhex(packet['scriptpubkey'])
    tx = tx_from_hex(packet['tx_template'])
    n_in, ht = packet['n_in'], packet['hashtype']
    pinning = packet['kind'] == 'pinning'
    rinv, variants, is_menu = _points_from_packet(packet)
    only33 = packet['only_33_byte_keys']
    levels = packet['ladder_levels']
    pred, s1 = packet['predicate'], packet['sha1_chain']
    need_recoverable = packet['verify_form']
    filt = _rules.packet_filter_needed(_raw(packet))

    start = packet['nonce_start'] if start is None else start
    count = packet['nonce_count'] if count is None else count
    dele_before = [bytes.fromhex(x) for x in packet.get('deletions_before') or []]
    dsig_hex = packet.get('round_table') or None

    best, searched, t0 = None, 0, time.time()
    if state is not None:
        state['nonce_next'] = start
    for step in range(count):
        nonce = start + step
        if pinning:
            apply_pin_nonce(tx, nonce, n_in)
            code = script
        else:
            idx = round_selection(packet, nonce)
            pats = list(dele_before) + [bytes.fromhex(dsig_hex[j]) for j in idx]
            code, _n = l1gen.apply_deletions(script, pats)
        z = int.from_bytes(LegacySignatureHash(CScript(code), tx, n_in, ht)[0], 'big') % N
        neg = (N - (rinv * z) % N) % N
        B = coincurve.PublicKey.from_secret(neg.to_bytes(32, 'big')) if neg else None
        for vi, v in enumerate(variants):
            for j, A in enumerate(v['points']):
                key = A if B is None else coincurve.PublicKey.combine_keys([A, B])
                for ei, enc in enumerate(encodings(key, only33)):
                    if not only33 and not HYBRID_KEYS_MINEABLE and ei == HYBRID_ENCODING:
                        continue                  # STRICTENC: not minable where it is enforced
                    for opt in range(1 << levels):
                        d = ladder_digest(pred, levels, s1, enc, opt)
                        searched += 1
                        got = der_prefix_bytes(d)
                        if target_der_bytes is None:
                            rs = parse_strict_der(d)
                            if rs is None or not (not filt or is_spendable_der(d)):
                                continue
                            if need_recoverable and _recover(rs[0], rs[1], z) is None:
                                continue
                            return (Candidate(nonce, vi, j, ei, opt, d, got), searched,
                                    time.time() - t0)
                        if got >= target_der_bytes and (not filt or is_spendable_der(d)):
                            return (Candidate(nonce, vi, j, ei, opt, d, got), searched,
                                    time.time() - t0)
                        if best is None or got > best.der_bytes:
                            best = Candidate(nonce, vi, j, ei, opt, d, got)
        if state is not None:
            state['nonce_next'] = nonce + 1
        if progress and (step % progress_every == 0):
            progress(step, searched, time.time() - t0, best)
        if deadline is not None and time.time() > deadline:
            break
    return best, searched, time.time() - t0


def _recover(r, s, z):
    import l1gen
    return l1gen.recover_pubkey(r, s, z, 0) or l1gen.recover_pubkey(r, s, z, 1)


def verify(lock, packet, result, tx_hex=None):
    """Check returned work on the secure device.

    One key recovery and one hash. That asymmetry -- 2^46 tries to find, one hash to check --
    is why the search can leave the building. HORS preimages are not touched here.
    """
    import coincurve
    import l1gen
    from test_framework.messages import tx_from_hex
    from test_framework.script import CScript, LegacySignatureHash

    if result.get('pqb_result', RESULT_VERSION) not in RESULT_READS:
        raise GrindError('result format v%s, expected v%d: re-run the search on a freshly '
                         'exported packet' % (result.get('pqb_result'), RESULT_VERSION))
    if result.get('packet_sha256') not in (None, packet.digest):
        raise GrindError('this result was produced for a different work packet')
    if packet['script_sha256'] != lock.sha256:
        raise GrindError('this packet is for script %s, the vault holds %s'
                         % (packet['script_sha256'][:16], lock.sha256[:16]))
    sol = result['solution']
    N = l1gen.N_ORD
    script = bytes.fromhex(packet['scriptpubkey'])
    tx = tx_from_hex(tx_hex or packet['tx_template'])
    pinning = packet['kind'] == 'pinning'
    if pinning:
        apply_pin_nonce(tx, sol['nonce'], packet['n_in'])
        if 'nlocktime' in sol and (sol['nlocktime'], sol['nsequence']) != (
                tx.nLockTime, tx.vin[packet['n_in']].nSequence):
            raise GrindError('the result\'s nLockTime/nSequence do not match its nonce')
        code = script
    else:
        idx = round_selection(packet, sol['nonce'])
        pats = [bytes.fromhex(x) for x in packet.get('deletions_before') or []] + \
               [bytes.fromhex(packet['round_table'][j]) for j in idx]
        code, _ = l1gen.apply_deletions(script, pats)
    z = int.from_bytes(LegacySignatureHash(CScript(code), tx, packet['n_in'],
                                           packet['hashtype'])[0], 'big') % N

    # ONE key recovery, from the SCALAR the vault holds (not from the exported point)
    res = lock._res
    stage = packet['stage']
    menu = res['menu'] if stage == 0 else res['rmenu'][stage - 1]
    if menu is not None:
        r, s = menu['r'], menu['s'][sol['menu_index']]
    else:
        sig = res['pin_sig'] if stage == 0 else res['sig_nonce'][stage - 1]
        r, s = sig[1], sig[2]
    variants = recovery_points(r, packet['recovery_points_wanted'])
    v = variants[sol['variant']]
    x = r + (N if v['add_n'] else 0)
    R = l1gen.lift_x(x, odd=v['odd'])
    rinv = pow(r, N - 2, N)
    A = coincurve.PublicKey(R.format(False)).multiply(((rinv * s) % N).to_bytes(32, 'big'))
    neg = (N - (rinv * z) % N) % N
    key = A if not neg else coincurve.PublicKey.combine_keys(
        [A, coincurve.PublicKey.from_secret(neg.to_bytes(32, 'big'))])

    # ONE hash
    enc = encodings(key, packet['only_33_byte_keys'])[sol['encoding']]
    digest = ladder_digest(packet['predicate'], packet['ladder_levels'], packet['sha1_chain'],
                           enc, sol['ladder'])
    if digest.hex() != sol['digest']:
        raise GrindError('the returned digest does not reproduce: the solution is wrong or the '
                         'packet and the vault disagree about the script')
    # the vault decides from its own lock, never from the packet's word alone: either one
    # asking for the filter keeps it on
    filt = _rules.filter_needed(lock, stage) or _rules.packet_filter_needed(_raw(packet))
    out = {'stage': stage, 'nonce': sol['nonce'], 'digest': digest.hex(),
           'pin_fields': pin_fields(sol['nonce']) if pinning else None,
           'selection': None if pinning else idx,
           'menu_index': sol['menu_index'], 'ladder': sol['ladder'],
           'key_bytes': enc.hex(),
           'der_prefix_bytes': der_prefix_bytes(digest),
           'valid_der': parse_strict_der(digest) is not None,
           'outside_single_class': is_spendable_der(digest),
           'single_class_filter': filt,
           'hashtype_ok': _rules.hashtype_ok(digest, filt),
           'recovered_key': key.format(True).hex(), 'z': '%064x' % z}
    if out['valid_der'] and packet['verify_form']:
        rs = parse_strict_der(digest)
        q = _recover(rs[0], rs[1], z)
        out['puzzle_key_recoverable'] = q is not None
        out['puzzle_signing_key'] = q.format(True).hex() if q is not None else None
    return out


def evaluate(packet, nonce, variant, menu_index, encoding, ladder, with_z=False):
    """One trial from public data only (the packet's points): the digest, or None.

    What an imported GPU hit is checked against before the vault ever sees it.
    """
    import coincurve
    import l1gen
    from test_framework.messages import tx_from_hex
    from test_framework.script import CScript, LegacySignatureHash
    N = l1gen.N_ORD
    script = bytes.fromhex(packet['scriptpubkey'])
    tx = tx_from_hex(packet['tx_template'])
    if packet['kind'] == 'pinning':
        apply_pin_nonce(tx, nonce, packet['n_in'])
        code = script
    else:
        pats = [bytes.fromhex(x) for x in packet.get('deletions_before') or []] + \
               [bytes.fromhex(packet['round_table'][j]) for j in round_selection(packet, nonce)]
        code, _ = l1gen.apply_deletions(script, pats)
    z = int.from_bytes(LegacySignatureHash(CScript(code), tx, packet['n_in'],
                                           packet['hashtype'])[0], 'big') % N
    rinv, variants, _menu = _points_from_packet(packet)
    A = variants[variant]['points'][menu_index]
    neg = (N - (rinv * z) % N) % N
    key = A if not neg else coincurve.PublicKey.combine_keys(
        [A, coincurve.PublicKey.from_secret(neg.to_bytes(32, 'big'))])
    encs = encodings(key, packet['only_33_byte_keys'])
    if encoding >= len(encs) or not 0 <= ladder < (1 << packet['ladder_levels']):
        return (None, z) if with_z else None
    d = ladder_digest(packet['predicate'], packet['ladder_levels'], packet['sha1_chain'],
                      encs[encoding], ladder)
    return (d, z) if with_z else d


def solves(packet, digest, z):
    """True when `digest` solves the stage: StrictDER, outside the SINGLE class where
    `rules.packet_filter_needed` says the stage needs it, and for a verify-form stage a key
    that recovers from it at `z`."""
    rs = parse_strict_der(digest)
    if rs is None or not _rules.hashtype_ok(digest, _rules.packet_filter_needed(_raw(packet))):
        return False
    return not packet['verify_form'] or _recover(rs[0], rs[1], z) is not None


def stage_files(directory, stage):
    return (os.path.join(directory, 'stage%d.packet.json' % stage),
            os.path.join(directory, 'stage%d.result.json' % stage))


def witness_plan(lock, directory, require_full=True):
    """Everything the stage results fix about the witness, re-verified from the vault's scalars.

    Returns None when stage 0 has no result, else {'pin_nonce', 'stages', 'selection',
    'menu_pick', 'hash_pick', 'puzzle_keys', 'complete'}. `puzzle_keys` holds each puzzle key in
    the exact encoding and recovery variant the grinder solved (any other hashes differently),
    plus, for a verify-form stage with real puzzles, the key the solved digest recovers to.

    `require_full=False` accepts partial solves: useful for an elided-puzzle rehearsal, never
    for a spend.
    """
    R = lock._res['params']['R']
    plan = {'pin_nonce': None, 'stages': [], 'selection': [], 'menu_pick': {}, 'hash_pick': {},
            'puzzle_keys': {}, 'complete': False}
    for stage in range(R + 1):
        ppath, rpath = stage_files(directory, stage)
        if not (os.path.isfile(ppath) and os.path.isfile(rpath)):
            break
        packet, result = Packet.load(ppath), load_result(rpath)
        if not result.get('solution'):
            break
        out = verify(lock, packet, result)
        full = out['valid_der'] and out['hashtype_ok'] and \
            out.get('puzzle_key_recoverable', True)
        if require_full and not full:
            break
        if stage == 0:
            plan['pin_nonce'] = out['nonce']
        else:
            if packet.get('pin_nonce') != plan['pin_nonce']:
                raise GrindError('stage %d was ground against pinning nonce %s, stage 0 solved at '
                                 '%s: re-export it' % (stage, packet.get('pin_nonce'),
                                                       plan['pin_nonce']))
            plan['selection'].append(out['selection'])
        tag = 'pin' if stage == 0 else 'r%d' % (stage - 1)
        plan['menu_pick']['pin' if stage == 0 else stage - 1] = out['menu_index']
        plan['hash_pick'][tag] = out['ladder']
        slot = 'knpin' if stage == 0 else 'kn%d' % (stage - 1)
        plan['puzzle_keys'][slot] = bytes.fromhex(out['key_bytes'])
        if packet['verify_form'] and not lock.puzzles_elided and out.get('puzzle_signing_key'):
            plan['puzzle_keys']['Xpin' if stage == 0 else 'X%d' % (stage - 1)] = \
                bytes.fromhex(out['puzzle_signing_key'])
        plan['stages'].append(out)
    if not plan['stages']:
        return None
    plan['complete'] = len(plan['stages']) == R + 1
    return plan


def estimate(config, rate_per_second, stage=None):
    """Turn a measured candidate rate into wall-clock, next to the published GPU figure."""
    sec = config.security or {}
    cost = config.cost or {}
    trials = 2.0 ** sec['der_trials_log2'] if 'der_trials_log2' in sec else None
    out = {'published_gpu_hours': cost.get('gpu_hours'),
           'published_grind_usd': cost.get('grind_usd'),
           'menu_blind_gpu_hours': cost.get('menu_blind_gpu_hours'),
           'der_trials': trials, 'rate_per_second': rate_per_second}
    if trials and rate_per_second:
        out['seconds_at_this_rate'] = trials / rate_per_second
        out['days_at_this_rate'] = trials / rate_per_second / 86400.0
    return out


def write_result(path, packet, candidate, searched, elapsed, note=''):
    sol = candidate.as_dict() if candidate else None
    if sol is not None and packet['stage'] == 0:
        sol['nlocktime'], sol['nsequence'] = pin_fields(sol['nonce'])
    elif sol is not None:
        sol['selection'] = round_selection(packet, sol['nonce'])
    obj = {'pqb_result': RESULT_VERSION, 'packet_sha256': packet.digest,
           'stage': packet['stage'],
           'config': packet['config'], 'version': packet.get('version'),
           'script_sha256': packet['script_sha256'],
           'solution': sol,
           'searched': searched, 'elapsed_seconds': round(elapsed, 3),
           'rate_per_second': round(searched / elapsed, 1) if elapsed > 0 else None,
           'note': note}
    with open(path, 'w') as f:
        json.dump(obj, f, indent=1, sort_keys=True)
        f.write('\n')
    return obj


def load_result(path):
    with open(path) as f:
        return json.load(f)


def resume_state_path(directory, stage):
    return os.path.join(directory, 'stage%d.progress.json' % stage)


def save_progress(directory, stage, nonce_next, searched, elapsed, best=None, packet_sha256=None):
    p = resume_state_path(directory, stage)
    with open(p, 'w') as f:
        json.dump({'stage': stage, 'nonce_next': nonce_next, 'searched': searched,
                   'packet_sha256': packet_sha256,
                   'elapsed_seconds': round(elapsed, 3),
                   'best': best.as_dict() if best else None}, f, indent=1, sort_keys=True)
        f.write('\n')
    return p


def load_progress(directory, stage, packet_sha256=None):
    """Saved progress for this stage, or None. Refuses progress saved for a different packet."""
    p = resume_state_path(directory, stage)
    if not os.path.isfile(p):
        return None
    with open(p) as f:
        prog = json.load(f)
    if packet_sha256 is not None and prog.get('packet_sha256') != packet_sha256:
        raise GrindError('%s was saved for a different work packet (older packets searched a '
                         'different nonce space); delete it and search from the start' % p)
    return prog
