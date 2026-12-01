"""R4 CLOSE-OUT -- one model, combining the four Round-4 tracks that produced usable numbers.

Sources, and what each contributes:
  L1  exp/r4l1/l1cost.py, l1model.py   the DER-only predicate dial (OP_0 OP_CHECKSIG OP_DROP,
                                       p 2^-46.011 -> 2^-45.426 at 32 B) and the hash identity of
                                       a 20-byte predicate.  Opcode model Core-exact.
  L2  exp/r4l2/l2model.py              the corrected hashing law (SHA-256 COMPRESSIONS per DER
                                       trial = 1 + 2/(3H) for m in {6,12}, 1 for m in {2,4}) and
                                       the measured L2 grinder kernel (3317, 97.9).
  L3  exp/r4l3/l3.py                   the de-biased byte model (-65 B) and the exact scriptSig
                                       model, both validated against real assembled scriptSigs.
  L4  exp/r4l4/l4model.py              the three-channel exposure law, with the INDEPENDENT-scalar
                                       menu as the default (free, so it is not a dial).

Deliberate restrictions, all of them conservative:
  * un-gated MENUS are excluded.  exp/r3k6/k6gen.py cannot emit one, nobody has built one at
    production scale, and the price (11 B/entry, G2's) is disputed.  L3 measured that one never
    enters the optimum below 50 sat/vB, so nothing is lost.
  * the OP_SHA1 PREDICATE lever is OFF by default (SHA1_RATIO = 1.0).  It rests on a GPU
    SHA-1 : SHA-256 compression ratio that no GPU has been run to confirm, and on this project's
    reference CPU the ratio runs the other way by 5.4x.  Set SHA1_RATIO = 0.4245 to price it.
  * every reported row is rebuilt at full scale by exp/r4l1/l1gen.py and handed to Bitcoin Core.
"""
# --- pqb vendoring shim (tools/vendor.py) -----------------------------------------------------
# The line below is the ONLY edit to this file.  Upstream pinned its imports and its consensus
# harness to absolute paths on one machine; these names re-derive them from this file's location.
import os as _os
_PQ_DIR = _os.path.dirname(_os.path.abspath(__file__))
_PQ_VENDOR = _os.path.join(_PQ_DIR, '_vendor')
_PQ_SXLAB = _os.environ.get('PQB_SXLAB') or _os.path.join(_PQ_DIR, 'lab', 'sxlab')
_PQ_T03LAB = _os.environ.get('PQB_T03LAB') or _os.path.join(_PQ_DIR, 'lab', 't03lab')
# ----------------------------------------------------------------------------------------------
import sys, math
from functools import lru_cache
sys.path.insert(0, _PQ_DIR)
sys.path.insert(0, _PQ_DIR)
import l1cost

# ---------------------------------------------------------------- predicate
# closed form, exp/r4l1/l1der.cpp, Core-validated to 0.004 bits and reproducing both anchors
BITS = {'sha256': 46.0108, 'sha256_der': 45.4259,
        'sha1':   46.8404, 'sha1_der':   46.4254,
        'ripemd160': 46.8404, 'ripemd160_der': 46.4254}
IS20 = {'sha1','sha1_der','ripemd160','ripemd160_der'}

# per-COMPRESSION software cost relative to SHA-256, exp/r4l1/l1rate.cpp s2 (Core's own portable
# primitives).  SHA1_RATIO is the one cross-primitive claim in Round 4 and no GPU confirmed it.
SHA1_RATIO_MEASURED = 0.4245
SHA1_RATIO = 1.0                       # conservative default: no cross-primitive credit
RMD_RATIO  = 1.0                       # k6gen emits RIPEMD160(SHA256^k) = 1.68; 1.0 is generous
def hratio(pred):
    if pred.startswith('sha1'): return SHA1_RATIO
    if pred.startswith('ripemd'): return RMD_RATIO
    return 1.0

# ---------------------------------------------------------------- grind (L2)
GH, GE = 322.0, 302.0                  # H5's CPU->GPU factors, +-3x band, unchanged
H_PIN, H_RND = 72.0, 400.0             # sighash ns
USD_H = 0.30
BTC = 85000.0
KERNEL = {'l2': (3317.0, 97.9), 'k5': (7194.0, 122.5), 'h5': (6252.0, 269.8),
          'frozen_aff': (5307.0, 105.0), 'frozen_jac': (5307.0, 273.0)}
NS_DERPARSE = 0.98                     # IsValidSignatureEncoding, mean 1.0043 bytes examined
# measured ns per DER trial for the 32-byte OP_SHA256 predicate (exp/r4l2/l2grind s3)
_NS32_FULL = {1: 53.93, 2: 45.36, 4: 42.10, 8: 40.97, 16: 39.98}
_NS32_COMP = {1: 40.36, 2: 37.44, 4: 37.44, 8: 37.44, 16: 37.44}
FLOOR_NS = 37.44                       # one SHA-256 compression + one CheckSignatureEncoding

def comps(m, H):
    """SHA-256-block count per DER trial: (npts*b_enc + m(H-1)) / (m*H)."""
    return 1.0 + 2.0/(3.0*H) if m in (6, 12) else 1.0

def nspc(m, H):
    """measured ns per SHA-256 compression at this (m, H), backed out of the l2grind table"""
    d = _NS32_FULL if m in (6, 12) else _NS32_COMP
    return (d.get(H, d[16]) - NS_DERPARSE) / comps(m, H)

def unit_cost(pred, m, H):
    """compression-equivalents per DER trial, in SHA-256 units, for the chain exp/r4l1/l1gen.py
    ACTUALLY EMITS (l1gen.Emitter.ladder, read this close-out):
      32-byte OP_SHA256 : base SHA256, ladder SHA256/HASH256, no tap  -> comps(m,H) SHA-256
      20-byte, sha1_chain=True (OP_SHA1 throughout, L1's fix)         -> comps(m,H) SHA-1
      20-byte, no selector (H=1): one OP_RIPEMD160 on the key         -> comps(m,1) RIPEMD-160
      20-byte WITH a selector: base SHA256, SHA256/HASH256 ladder AND a final OP_RIPEMD160 per
        option  -> comps(m,H) SHA-256 PLUS one RIPEMD-160 per trial.  This is L1 s6.3's finding
        that k6gen prices a 20-byte selector row at a SHA-256 trial when it costs 1.65.
    """
    c = comps(m, H)
    if pred.startswith('sha1'):   return c * SHA1_RATIO
    if pred.startswith('ripemd'):
        return (c + RMD_RATIO) if H > 1 else (c * RMD_RATIO)
    return c

def ns_trial(pred, m, H):
    return unit_cost(pred, m, H) * nspc(m, H) + NS_DERPARSE

def zb_ns(K, npts, m, H, h, pred, kernel='l2'):
    C, A = KERNEL[kernel]
    return h/GH + C/GE + K*(npts*A/GE + m*H*ns_trial(pred, m, H)/GH)

def floor_h(preds):
    """One hash compression + one CheckSignatureEncoding per DER trial; a stage needs 1/p of them
    however wide K, H and m are.  This is the REAL floor (L2 s4): the scoreboard's 9.73 GPU-h is
    the m=6,H=1 hashing cost, i.e. 1.667 compressions per trial."""
    return sum(2.0**BITS[p] * ((FLOOR_NS-NS_DERPARSE)*hratio(p)+NS_DERPARSE) / GH / 1e9
               for p in preds) / 3600.0   # single-primitive, one compression: a BOUND, not a build

def grind(preds, ms, Ks, Hs, ts, n, kernel='l2', shared=True):
    R = len(ts); S = R+1
    live = [n]
    for r in range(R-1): live.append(live[-1] - (ts[r] if shared else 0))
    if live[-1] < ts[-1]: return None
    q = []
    for r in range(R):
        c = math.comb(live[r], ts[r])
        Sr = c * ms[r+1] * Ks[r+1] * Hs[r+1]
        q.append(max(1.0 - math.exp(-Sr * 2.0**-BITS[preds[r+1]]), 1e-300))
    hs = [H_PIN] + [H_RND]*R
    def st(i):
        npts = 4 if ms[i] in (4, 12) else 2
        zb = 2.0**BITS[preds[i]] / (ms[i]*Ks[i]*Hs[i])
        return zb * zb_ns(Ks[i], npts, ms[i], Hs[i], hs[i], preds[i], kernel) / 1e9
    tot = st(0); der = 2.0**BITS[preds[0]]; pref = 1.0
    for r in range(R):
        tot += pref*q[r]*st(r+1); der += pref*q[r]*2.0**BITS[preds[r+1]]; pref *= q[r]
    pq = 1.0
    for x in q: pq *= x
    return tot/pq/3600.0, q, der/pq, live

# ---------------------------------------------------------------- chain (L3)
BYTE_BIAS = 65                         # l1cost - generator, measured over 45 configs: +65.2 +-4
STRIDE = {'stride3': 3, 'chain9': 2}
def pn(v):
    if v == 0: return 1
    a = abs(v); nb = (a.bit_length()+7)//8
    if a.bit_length() % 8 == 0: nb += 1
    if 1 <= v <= 16: return 1
    return 1+nb

def sig_bytes(R, tl, n, gadget, ms, Ks, Hs, DO):
    """L3's exact scriptSig model, plus L1's DER-only correction: a DER-only stage does not carry
    its 33-byte puzzle key X_i (one fewer witness item, -34 B)."""
    st = STRIDE[gadget]; tot = 34 + 34
    for r in range(R):
        tot += 68 + tl[r]*(34 + 33 + pn(st*n))
    for i in range(R+1):
        if Ks[i] > 1: tot += (41 if ms[i] in (4, 12) else 73) + pn(Ks[i])
    for v, L in Hs:
        if v in ('sound9','sound10'): tot += 33*L
        if v in ('ungated','sound9'): tot += 1*L
    tot -= 34*sum(1 for i in range(R+1) if DO[i])
    return tot

@lru_cache(maxsize=1 << 21)
def _kc(R, tl, n, gadget, dg, preds, ms, Ks, gated, Hs, DO, s1, pk33=False):
    # R6/N1: pk33 comes from cfg.get('pk33', False) -- pre-R6 callers are untouched.
    return l1cost.evaluate(R, list(tl), n, gadget, dg, list(preds), list(ms), list(Ks),
                           list(gated), list(Hs), 'shared_chained',
                           der_only=list(DO), sha1_chain=s1, der_pk33=pk33)

MAXOPS, MAXB, MAXSTK = 201, 10000, 1000
BYTE_SLACK = 5                          # the model's own +-4 residual after de-biasing

def evaluate(cfg, grover_min=64.0, fee=5.0, kernel='l2', exposure=None, byte_cap=None):
    """cfg = dict(R, t, n, gadget, dg, P=[(pred, m, K, (ladvar, L)) x (R+1)])"""
    R = cfg['R']; tl = tuple(cfg['t']); n = cfg['n']; S = R+1
    P = cfg['P']
    preds = tuple(p[0] for p in P); ms = tuple(p[1] for p in P)
    Ks = tuple(p[2] for p in P); Hs = tuple(p[3] for p in P)
    DO = tuple(p[0].endswith('_der') for p in P)
    s1 = any('sha1' in p for p in preds)
    # gating must be a prefix over the rounds (a generator constraint)
    seen1 = False
    for r in range(R):
        if Ks[r+1] == 1: seen1 = True
        elif seen1: return None
    ops, by, stk, _ = _kc(R, tl, n, cfg['gadget'], cfg['dg'], preds, ms, Ks,
                          tuple(k > 1 for k in Ks), Hs, DO, s1, bool(cfg.get('pk33', False)))
    by -= BYTE_BIAS
    cap = MAXB - BYTE_SLACK if byte_cap is None else byte_cap
    if ops > MAXOPS or by > cap or by < 1 or stk > MAXSTK: return None
    sec = 0.0
    for (pred, m, K, lad) in P:
        b = BITS[pred] - math.log2(m)
        if lad[0] == 'ungated': b -= lad[1]
        sec += b
    Hv = tuple(1 if l[0] == 'none' else 2**l[1] for l in Hs)
    g = grind(preds, ms, Ks, Hv, tl, n, kernel)
    if g is None: return None
    gpu_h, q, der, live = g
    sig = sig_bytes(R, tl, n, cfg['gadget'], ms, Ks, Hs, DO)
    vb = by + sig + 180
    uvb = fee*BTC/1e8
    out = dict(gpu_h=gpu_h, q=q, der=der, log2der=math.log2(der), sec=sec, grover=sec/2,
               ops=ops, bytes=by, stack=stk, scriptsig=sig, vb=vb, chain=vb*uvb,
               grind_usd=gpu_h*USD_H, total=gpu_h*USD_H + vb*uvb, n=n, t=list(tl), P=list(P),
               gadget=cfg['gadget'], dg=cfg['dg'], R=R, fee=fee, live=live,
               floor=floor_h(preds), kernel=kernel)
    if exposure is not None:
        out['grover_after'] = grover_after(out, **exposure)
        if out['grover_after'] < grover_min - 1e-9: return None
    if out['grover'] < grover_min - 1e-9: return None
    return out

# ---------------------------------------------------------------- exposure (L4)
def _logC(a, b):
    return math.log2(math.comb(a, b)) if 0 <= b <= a else -1e9

def grover_after(v, k=1, e=0, ap_menu=False, sel_pub=1):
    """L4 s1.6.  k = number of witnesses that published each round's preimages, e = extra deep
    preimages beyond that.  Default menu layout is the INDEPENDENT-scalar one (L4 s4.1, free)."""
    R = v['R']; tl = v['t']; P = v['P']
    dS = 0.0
    for r in range(R):
        avail = k*sum(tl[j] for j in range(r+1)) + e - sum(tl[j] for j in range(r))
        dS += _logC(avail, tl[r])
    for (pred, m, K, lad) in P:
        if K > 1:
            dS += math.log2(K if ap_menu else max(1, k))
        if lad[0] != 'none' and k >= 2:
            dS += min(lad[1], math.log2(max(1, sel_pub))) if sel_pub > 1 else lad[1]
    # apportion: the law is per stage; per-stage bits cannot go below 0
    per = []
    for (pred, m, K, lad) in P:
        b = BITS[pred] - math.log2(m)
        if lad[0] == 'ungated': b -= lad[1]
        per.append(b)
    return max(0.0, (v['sec'] - dS)) / 2

def exposure_bits(v, k=1, e=0, ap_menu=False):
    R = v['R']; tl = v['t']; P = v['P']; dS = 0.0
    for r in range(R):
        avail = k*sum(tl[j] for j in range(r+1)) + e - sum(tl[j] for j in range(r))
        dS += _logC(avail, tl[r])
    hors = dS
    menu = sum(math.log2(K if ap_menu else max(1, k)) for (_, _, K, _) in P if K > 1)
    sel = sum(l[1] for (_, _, _, l) in P if l[0] != 'none') if k >= 2 else 0.0
    return dict(hors=hors, menu=menu, sel=sel, total=hors+menu+sel)

def fmt(x):
    Hv = lambda l: 1 if l[0]=='none' else 2**l[1]
    return ('%-7s dg=%s t=%-5s n=%-4d | %-46s | ops %3d B %5d sig %4d stk %4d | Grv %6.3f | '
            '2^%.3f %7.2f GPU-h $%5.2f (x%.2f flr) | %6d vB $%6.2f | TOT $%7.2f'%(
      x['gadget'], 'Y' if x['dg'] else 'n', ','.join(map(str,x['t'])), x['n'],
      ' '.join('%s/m%d/K%d/%s%d'%(p[0].replace('sha256','s2').replace('sha1','s1').replace('ripemd160','rm'),
                                  p[1], p[2], p[3][0][:3], Hv(p[3])) for p in x['P']),
      x['ops'], x['bytes'], x['scriptsig'], x['stack'], x['grover'], x['log2der'], x['gpu_h'],
      x['grind_usd'], x['gpu_h']/x['floor'], x['vb'], x['chain'], x['total']))
