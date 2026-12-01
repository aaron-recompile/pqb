"""Hand a work packet to the GPU grinder, and bring its hits back.

The GPU grinder is the CUDA program in the repository's `grinder/`. It reads a *problem* -- a
legacy-sighash preimage, the menu as points `C[j][recid]`, `B = -r^-1 G`, a digest prefix to
report -- and writes one line per hit. Every hit is re-derived here, so nothing the GPU says is
taken on trust.

The gate is the leading bytes of a 32-byte StrictDER signature, `30 1D 02`. Every full solution
passes it; about one gate hit in 2^21 is a full solution, and the CPU checks each one. Menu
scalars never appear in a problem, only points.
"""
import json
import os

import coincurve

from .errors import GrindError
from . import grind as _grind
from . import rules as _rules

GATE_TAG = 0x301D0200
#: 24 bits is the whole fixed prefix; the fourth byte is len(r), which varies.
DEFAULT_GATE_BITS = 24
_TXT_KEYS = ('track', 'kind', 'gate_bits', 'gate_tag', 'K', 'npts', 'nenc', 'H', 'preimage_len',
             'seq_off', 'lt_off', 't', 'n_slots', 'slot_len')


def _varint(n):
    if n < 0xfd:
        return bytes([n])
    if n <= 0xffff:
        return b'\xfd' + n.to_bytes(2, 'little')
    return b'\xfe' + n.to_bytes(4, 'little')


def _preimage(packet, tx, code):
    """Bitcoin's legacy SIGHASH_ALL preimage of `tx` at input n_in with scriptCode `code`."""
    from test_framework.messages import tx_from_hex
    t = tx_from_hex(tx.serialize().hex())
    for i, vin in enumerate(t.vin):
        vin.scriptSig = code if i == packet['n_in'] else b''
    return t.serialize_without_witness() + packet['hashtype'].to_bytes(4, 'little')


def _sighash(packet, tx, code):
    import l1gen
    from test_framework.script import CScript, LegacySignatureHash
    return int.from_bytes(LegacySignatureHash(CScript(code), tx, packet['n_in'],
                                              packet['hashtype'])[0], 'big') % l1gen.N_ORD


def _sha256d_int(b):
    import hashlib
    return int.from_bytes(hashlib.sha256(hashlib.sha256(b).digest()).digest(), 'big')


def _xy(pub):
    raw = pub.format(False)
    return int.from_bytes(raw[1:33], 'big'), int.from_bytes(raw[33:], 'big')


def problem_from_packet(packet, gate_bits=DEFAULT_GATE_BITS):
    """The GPU problem for one packet, as a dict in the grinder's `P.json` shape."""
    import l1gen
    from test_framework.messages import tx_from_hex
    if packet['predicate'] != 'sha256' or packet['sha1_chain']:
        raise GrindError('the GPU grinder implements the SHA-256 ladder only; this stage uses %s'
                         % packet['predicate'])
    if not 1 <= gate_bits <= 24:
        raise GrindError('gate_bits must be 1..24: the fourth DER byte, len(r), is not fixed')
    if packet.get('deletions_before'):
        raise GrindError('this round deletes a fixed signature as well; the GPU problem format '
                         'has no slot for it')
    N = l1gen.N_ORD
    rinv, variants, _menu = _grind._points_from_packet(packet)
    for rid, v in enumerate(variants):              # libsecp recid = 2 * add_n + odd
        if (v['add_n'], v['odd']) != (bool(rid >> 1), bool(rid & 1)):
            raise GrindError('recovery variants are not in recid order')
    K = len(variants[0]['points'])
    B = _xy(coincurve.PublicKey.from_secret(((N - rinv) % N).to_bytes(32, 'big')))
    C = [[_xy(v['points'][j]) for v in variants] for j in range(K)]
    script = bytes.fromhex(packet['scriptpubkey'])
    pinning = packet['kind'] == 'pinning'
    prob = dict(track='pin' if pinning else 'round%d' % (packet['stage'] - 1),
                kind='pin' if pinning else 'round', gate_bits=gate_bits, gate_tag=GATE_TAG,
                K=K, npts=len(variants), nenc=1 if packet['only_33_byte_keys'] else 3,
                H=1 << packet['ladder_levels'], B=B, C=C,
                pqb_packet_sha256=packet.digest, pqb_stage=packet['stage'])
    if pinning:
        a = _grind.template_tx(packet['tx_template'], 0, packet['n_in'])
        b = _grind.template_tx(packet['tx_template'], _grind.PIN_NONCE_SPACE - 1, packet['n_in'])
        pa, pb = _preimage(packet, a, script), _preimage(packet, b, script)
        diff = [i for i in range(len(pa)) if pa[i] != pb[i]]
        lt_off = len(pa) - 8
        seq_off = min(diff)
        in_fields = all(seq_off <= i < seq_off + 4 or lt_off <= i < lt_off + 4 for i in diff)
        if not (seq_off + 4 <= lt_off and in_fields):
            raise GrindError('cannot locate nSequence/nLockTime in the preimage')
        pre = bytearray(pa)
        pre[seq_off:seq_off + 4] = bytes(4)
        pre[lt_off:lt_off + 4] = bytes(4)
        prob.update(seq_off=seq_off, lt_off=lt_off, preimage=bytes(pre))
    else:
        tx = tx_from_hex(packet['tx_template'])
        t, table = packet['t'], [bytes.fromhex(h) for h in packet['round_table']]
        located = [_unique_push_offset(script, d) for d in table]
        offs = [o for o, _n in located]
        slen = located[0][1]
        if any(n != slen for _o, n in located):
            raise GrindError('table entries differ in length')
        full = _preimage(packet, tx, script)
        at = full.find(script)
        vl = _varint(len(script))
        short = _varint(len(script) - t * slen)
        if at < len(vl) or full[at - len(vl):at] != vl or len(short) != len(vl):
            raise GrindError('cannot rewrite the scriptCode length')
        pre = full[:at - len(vl)] + short + full[at:]
        live = packet['live_slots']
        live_offs = [at + offs[j] for j in live]
        if live_offs != sorted(live_offs):
            raise GrindError('live slots are not in script order')
        prob.update(t=t, n_table=len(table), used_slots=packet.get('used_slots') or [],
                    n_slots=len(live), slot_len=slen, slot_offs=live_offs, preimage=pre)
    prob['preimage_len'] = len(prob['preimage'])
    return prob


def _unique_push_offset(script, pat):
    """(offset, length) of the one place FindAndDelete removes `pat` from `script`."""
    import l1gen
    enc = l1gen.minimal_encoding_of(pat)
    new, k = l1gen.core_find_and_delete(script, enc)
    if k != 1:
        raise GrindError('a table entry is found %d times in the script; the GPU format needs '
                         'exactly one' % k)
    i = next(i for i in range(len(new)) if new[i] != script[i]) if new != script[:len(new)] \
        else len(new)
    # the deleted run may start earlier than the first differing byte if bytes repeat
    while i > 0 and script[i - 1:i - 1 + len(enc)] == enc and \
            script[:i - 1] + script[i - 1 + len(enc):] == new:
        i -= 1
    if script[:i] + script[i + len(enc):] != new:
        raise GrindError('cannot locate a table entry in the script')
    return i, len(enc)


def check_problem(packet, prob, samples=3, seed=1):
    """Recompute a few z-blocks from the problem the way the grinder does, against pqb's own
    sighash. A problem that fails this would send the GPU after the wrong transaction."""
    import random
    import l1gen
    from test_framework.messages import tx_from_hex
    rng = random.Random(seed)
    script = bytes.fromhex(packet['scriptpubkey'])
    for _ in range(samples):
        if prob['kind'] == 'pin':
            n = rng.randrange(_grind.PIN_NONCE_SPACE)
            lt, seq = _grind.pin_fields(n)
            b = bytearray(prob['preimage'])
            b[prob['seq_off']:prob['seq_off'] + 4] = seq.to_bytes(4, 'little')
            b[prob['lt_off']:prob['lt_off'] + 4] = lt.to_bytes(4, 'little')
            want = _sighash(packet, _grind.template_tx(packet['tx_template'], n, packet['n_in']),
                            script)
        else:
            n = rng.randrange(packet['nonce_space'])
            pos = _grind.unrank_subset(n, prob['n_slots'], prob['t'])
            b, last = bytearray(), 0
            for i in pos:
                o = prob['slot_offs'][i]
                b += prob['preimage'][last:o]
                last = o + prob['slot_len']
            b += prob['preimage'][last:]
            pats = [bytes.fromhex(packet['round_table'][j])
                    for j in _grind.round_selection(packet, n)]
            code, _ = l1gen.apply_deletions(script, pats)
            want = _sighash(packet, tx_from_hex(packet['tx_template']), code)
        if _sha256d_int(bytes(b)) % l1gen.N_ORD != want:
            raise GrindError('the GPU problem does not reproduce pqb\'s sighash')
    return True


def _hx(v):
    return format(v, '064x')


def problem_txt(prob):
    """The line format the CUDA grinder reads (`P.txt`)."""
    lines = ['%s %s' % (k, prob[k]) for k in _TXT_KEYS if k in prob]
    lines += ['slot %d %d' % (i, o) for i, o in enumerate(prob.get('slot_offs', ()))]
    lines.append('B %s %s' % (_hx(prob['B'][0]), _hx(prob['B'][1])))
    lines += ['C %d %d %s %s' % (j, rid, _hx(pt[0]), _hx(pt[1]))
              for j, row in enumerate(prob['C']) for rid, pt in enumerate(row)]
    lines.append('preimage %s' % prob['preimage'].hex())
    return '\n'.join(lines) + '\n'


def write_problem(prob, path):
    """`P.json` and the line-format `P.txt` beside it (for the CUDA host)."""
    out = {k: v for k, v in prob.items() if k not in ('B', 'C', 'preimage')}
    out.update(B=[_hx(prob['B'][0]), _hx(prob['B'][1])],
               C=[[[_hx(pt[0]), _hx(pt[1])] for pt in row] for row in prob['C']],
               preimage=prob['preimage'].hex())
    with open(path, 'w') as f:
        json.dump(out, f, indent=1)
    with open(os.path.splitext(path)[0] + '.txt', 'w') as f:
        f.write(problem_txt(prob))
    return path


def parse_hit(packet, line):
    """(nonce, variant, menu_index, encoding, ladder) for one grinder hit line."""
    parts = line.split()
    if packet['kind'] == 'pinning':
        seq, lt, j, rid, enc, lvl = (int(x) for x in parts)
        nonce = _grind.pin_nonce_of(lt, seq)
        if nonce is None:
            raise GrindError('hit (nSequence %d, nLockTime %d) is outside the usable ranges'
                             % (seq, lt))
    else:
        pos = [int(x) for x in parts[0].split(',')]
        j, rid, enc, lvl = (int(x) for x in parts[1:])
        n_live = len(packet.get('live_slots') or range(packet['table_n']))
        nonce = _grind.rank_subset(pos, n_live)
    return nonce, rid, j, enc, lvl - 1


def import_hits(packet, hits_path, gate_bits=DEFAULT_GATE_BITS, limit=None):
    """Re-derive every hit from the packet. Returns (best Candidate, stats).

    A hit that does not reproduce, or does not pass the gate, means the GPU and pqb disagree
    about the problem; that is an error, not a statistic.
    """
    best, best_full, n, full = None, False, 0, 0
    sh = 32 - gate_bits
    with open(hits_path) as f:
        lines = [ln.strip() for ln in f if ln.strip()]
    for ln in lines[:limit]:
        nonce, var, j, enc, lad = parse_hit(packet, ln)
        d, z = _grind.evaluate(packet, nonce, var, j, enc, lad, with_z=True)
        if d is None or (int.from_bytes(d[:4], 'big') >> sh) != (GATE_TAG >> sh):
            raise GrindError('GPU hit %r does not reproduce: the grinder and pqb disagree '
                             'about this problem' % ln)
        n += 1
        c = _grind.Candidate(nonce, var, j, enc, lad, d, _grind.der_prefix_bytes(d))
        if not packet['only_33_byte_keys'] and not _grind.HYBRID_KEYS_MINEABLE and \
                enc == _grind.HYBRID_ENCODING:
            continue                      # not minable where STRICTENC is enforced (HitChecker)
        if _grind.solves(packet, d, z):
            full += 1
            if not best_full:
                best, best_full = c, True
        elif not best_full and (best is None or c.der_bytes > best.der_bytes):
            best = c
    return best, {'hits': len(lines), 'checked': n, 'full_solutions': full,
                  'best_is_full': best_full}


class HitMismatch(GrindError):
    """A GPU hit that does not reproduce from the packet: the box is wrong, or lying."""


class HitChecker:
    """Re-derive GPU hits fast enough for a fleet of cards.

    `grind.evaluate` costs ~2 ms a round hit and one RTX 4090 reports ~350 gate hits a second, so
    this recomputes each digest from the (already checked) problem preimage instead, ~0.1 ms.
    The first `canonical_first` hits, one in every `canonical_every`, and every hit that parses
    as DER also go through `grind.evaluate`, and any disagreement raises.
    """

    def __init__(self, packet, prob, gate_bits=DEFAULT_GATE_BITS, canonical_first=20,
                 canonical_every=2000):
        import l1gen
        self.packet, self.prob = packet, prob
        self.N = l1gen.N_ORD
        self.shift = 32 - gate_bits
        self.want = GATE_TAG >> self.shift
        rinv, variants, _menu = _grind._points_from_packet(packet)
        self.rinv, self.variants = rinv, variants
        self.only33 = packet['only_33_byte_keys']
        # rules.packet_filter_needed, via grind.solves: off only for an OP_0 DER-only tail
        self.single_class_filter = _rules.packet_filter_needed(_grind._raw(packet))
        self.canonical_first, self.canonical_every = canonical_first, canonical_every
        self.checked = self.full = self.canonical = self.hybrid_refused = 0
        self.best = None
        self.best_full = False
        self.solutions = []
        self._z = {}

    def _z_of(self, nonce):
        z = self._z.get(nonce)
        if z is not None:
            return z
        p = self.prob
        if p['kind'] == 'pin':
            lt, seq = _grind.pin_fields(nonce)
            b = bytearray(p['preimage'])
            b[p['seq_off']:p['seq_off'] + 4] = seq.to_bytes(4, 'little')
            b[p['lt_off']:p['lt_off'] + 4] = lt.to_bytes(4, 'little')
        else:
            pos = _grind.unrank_subset(nonce, p['n_slots'], p['t'])
            b, last = bytearray(), 0
            for i in pos:
                o = p['slot_offs'][i]
                b += p['preimage'][last:o]
                last = o + p['slot_len']
            b += p['preimage'][last:]
        z = _sha256d_int(bytes(b)) % self.N
        if len(self._z) > 4096:
            self._z.clear()
        self._z[nonce] = z
        return z

    def _digest(self, nonce, var, j, enc, lad, z):
        A = self.variants[var]['points'][j]
        neg = (self.N - (self.rinv * z) % self.N) % self.N
        key = A if not neg else coincurve.PublicKey.combine_keys(
            [A, coincurve.PublicKey.from_secret(neg.to_bytes(32, 'big'))])
        encs = _grind.encodings(key, self.only33)
        pk = self.packet
        if enc >= len(encs) or not 0 <= lad < (1 << pk['ladder_levels']):
            return None
        return _grind.ladder_digest(pk['predicate'], pk['ladder_levels'], pk['sha1_chain'],
                                    encs[enc], lad)

    def check(self, line):
        """Check one hit line. Returns the Candidate; raises GrindError if it does not
        reproduce."""
        try:
            nonce, var, j, enc, lad = parse_hit(self.packet, line)
        except (GrindError, ValueError) as e:
            raise HitMismatch('GPU hit %r does not parse: %s' % (line[:120], e)) from None
        if not (0 <= var < len(self.variants) and 0 <= j < len(self.variants[var]['points'])):
            raise HitMismatch('GPU hit %r names a menu entry the packet does not have' % line)
        z = self._z_of(nonce)
        d = self._digest(nonce, var, j, enc, lad, z)
        if d is None or (int.from_bytes(d[:4], 'big') >> self.shift) != self.want:
            raise HitMismatch('GPU hit %r does not reproduce: the grinder and pqb disagree '
                              'about this problem' % line)
        self.checked += 1
        der = _grind.der_prefix_bytes(d)
        if self.checked <= self.canonical_first or self.checked % self.canonical_every == 0 or \
                _grind.parse_strict_der(d) is not None:
            d2, z2 = _grind.evaluate(self.packet, nonce, var, j, enc, lad, with_z=True)
            self.canonical += 1
            if d2 != d or z2 != z:
                raise GrindError('the fast hit check and grind.evaluate disagree on %r: this is a '
                                 'pqb bug, not the grinder' % line)
        c = _grind.Candidate(nonce, var, j, enc, lad, d, der)
        if not self.only33 and not _grind.HYBRID_KEYS_MINEABLE and enc == _grind.HYBRID_ENCODING:
            # consensus-valid, but refused wherever STRICTENC is enforced, so a solution through
            # one could not be mined. See grind.HYBRID_KEYS_MINEABLE.
            if _grind.parse_strict_der(d) is not None and _grind.solves(self.packet, d, z):
                self.hybrid_refused += 1
            return c
        if _grind.parse_strict_der(d) is not None and _grind.solves(self.packet, d, z):
            self.full += 1
            self.solutions.append(c)
            if not self.best_full:
                self.best, self.best_full = c, True
        elif not self.best_full and (self.best is None or der > self.best.der_bytes):
            self.best = c
        return c

    def stats(self):
        return {'checked': self.checked, 'full_solutions': self.full,
                'single_class_filter': self.single_class_filter,
                'hybrid_solutions_refused': self.hybrid_refused,
                'canonical_rechecks': self.canonical, 'best_is_full': self.best_full,
                'best_der_bytes': self.best.der_bytes if self.best else 0}
