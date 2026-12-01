"""r2g4 / runner -- turn a generated script into a real transaction and hand it to Bitcoin Core.

Real: legacy FindAndDelete, legacy SignatureHash, key recovery at the POST-DELETION sighash for
every hardcoded signature, HORS preimages, OP_MIN clamps, OP_ROLL depths, CHECKMULTISIGVERIFY.
Elided: only the R+1 hash-to-signature puzzles (see manifest['elided']).

Core is reached three ways:
  lab/sxlab   {"cmd":"verify"}   -- VerifyScript under consensus-mandatory flags
  lab/sxlab   {"cmd":"sighash"}  -- SignatureHash(..., SigVersion::BASE)
  lab/t03lab  {"cmd":"opcount"}  -- Core's own GetOp walk: non-push ops + nKeysCount surcharge
  lab/t03lab  {"cmd":"fad"}      -- Core's own FindAndDelete, returning nFound
  lab/t03lab  {"cmd":"run"}      -- EvalScript, final stack size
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
import sys, json, subprocess, hashlib
sys.path.insert(0, _PQ_DIR)
sys.path.insert(0, _PQ_DIR)
sys.path.insert(0, _PQ_DIR)
sys.path.insert(0, _PQ_VENDOR)
from test_framework.messages import CTransaction, CTxIn, CTxOut, COutPoint, CTxInWitness
from test_framework.script import CScript

from m1gen import (build, apply_deletions, parse_der, recover_pubkey, push_data, push_num, scriptnum_bytes,
                   parse_script, CONSENSUS, minimal_encoding_of, MAX_OPS, MAX_SCRIPT, MAX_STACK)
import m1sim as simmod

SXLAB = _PQ_SXLAB
T03LAB = _PQ_T03LAB
AMT = 100000


def _lab(binary, job):
    r = subprocess.run([binary], input=json.dumps(job), capture_output=True, text=True)
    try:
        return json.loads(r.stdout)
    except Exception:
        return {'raw': r.stdout, 'stderr': r.stderr}


def sxlab(job):
    return _lab(SXLAB, job)


def t03lab(job):
    return _lab(T03LAB, job)


def z_from_core_hex(h):
    """uint256::GetHex() prints reversed; libsecp256k1 sees the raw bytes big-endian."""
    return int.from_bytes(bytes.fromhex(h)[::-1], 'big')


def make_tx(nout=1, nIn=0, nin=1):
    tx = CTransaction()
    tx.version = 2
    tx.nLockTime = 0
    for i in range(nin):
        tx.vin.append(CTxIn(COutPoint(int(('%02x' % (0x11 + i)) * 32, 16), i), b'', 0xFFFFFFFF))
    for k in range(nout):
        tx.vout.append(CTxOut(99000 // nout, CScript([0x00, bytes(20)])))
    tx.wit.vtxinwit = [CTxInWitness() for _ in tx.vin]
    return tx


def default_subsets(p):
    """t distinct indices per round; pairwise disjoint when a table is shared (OP_ROLL consumes)."""
    R, n = p['R'], p['n']
    tl = list(p['t_list']) if p.get('t_list') else [p['t']] * R
    shared = p['sharing'] != 'disjoint'
    if shared and sum(tl) > n:
        raise ValueError('a shared table needs n >= sum(t)')
    sel, used = [], set()
    for r in range(R):
        t = tl[r]
        row, j, guard = [], (7 * r + 3) % n, 0
        while len(row) < t:
            guard += 1
            if guard > 20 * n:
                raise ValueError('subset generator stuck (n=%d t=%d R=%d)' % (n, t, R))
            if (not shared or j % n not in used) and j % n not in row:
                row.append(j % n)
                used.add(j % n)
            j = (j + 11) % n
        sel.append(sorted(row))
    return sel


def assemble(res, sel=None, nout=1, nIn=0, nin=1, tx=None, pad_stack=0, extra_nops=0,
             force_indices=None, flags=None, corrupt=None, menu_pick=None, override=None,
             wit_extra=0, hash_pick=None, truncate=None, fixed_idx=None,
             permissive=False):
    """Compute the sighashes, recover the keys, resolve the selection indices by executing the
    emitted script, build the scriptSig, and hand the whole thing to Core."""
    p = res['params']
    R, n = p['R'], p['n']
    tl = res['tl']
    script = res['script']
    # `truncate` hands Core a real PREFIX of the emitted bytes terminated by OP_1.  It is applied
    # BEFORE the sighashes are taken, so the pinning signature is computed over what Core runs.
    if truncate is not None:
        script = script[:truncate] + b'\x51'
    if extra_nops:
        script = script + b'\x61' * extra_nops
    sel = sel or default_subsets(p)
    tx = tx or make_tx(nout=nout, nin=nin)

    # ---- FindAndDelete + legacy sighash, per stage ---------------------------
    dele = []
    if p['gates']:
        dele.append([])                                   # the menu entry lives in the scriptSig
    else:
        dele.append([res['pin_sig'][0]])
    for r in range(R):
        base = [] if res['rmenu'][r] is not None else [res['sig_nonce'][r][0]]
        dele.append(base + [res['dsig'][r][j] for j in sel[r]])

    # R5/M1: a MERGED entry carries its own hashtype byte (IsDefinedHashtypeSignature is STRICTENC,
    # i.e. POLICY), and CheckECDSASignature takes nHashType from vchSig.back(), so every entry is
    # checked at ITS OWN sighash.  Compute one sighash per (stage, hashtype) actually needed.
    merged = res.get('merged', False)
    hts = [{1} for _ in dele]
    if merged and res['arm'] == 'der':
        for r in range(R):
            for j in sel[r]:
                hts[r + 1].add(res['dsig'][r][j][-1])
    z, nfound, codes, zht = [], [], [], []
    for si, pats in enumerate(dele):
        code, k = apply_deletions(script, pats)
        codes.append(code); nfound.append(k)
        d = {}
        for ht in sorted(hts[si]):
            h = sxlab({'cmd': 'sighash', 'tx': tx.serialize().hex(), 'nIn': nIn,
                       'scriptCode': code.hex(), 'hashtype': ht, 'amount': AMT,
                       'sigversion': 'base'})['sighash']
            d[ht] = z_from_core_hex(h)
        zht.append(d)
        z.append(d[1])

    # ---- key recovery at the POST-DELETION sighash ---------------------------
    def rec(r_, s_, zz):
        q = recover_pubkey(r_, s_, zz, 0) or recover_pubkey(r_, s_, zz, 1)
        assert q is not None, 'no recoverable key'
        return q.format(True)

    menu_pick = menu_pick if menu_pick is not None else {}
    vals = {}
    if p['gates']:
        mi = menu_pick.get('pin', 0)
        vals['menu_sig'] = res['menu']['sigs'][mi]
        vals['menu_idx'] = None                            # resolved below
        vals['knpin'] = rec(res['menu']['r'], res['menu']['s'][mi], z[0])
    else:
        vals['knpin'] = rec(res['pin_sig'][1], res['pin_sig'][2], z[0])
    vals['Xpin'] = rec(2, 3, z[0])                        # consumed by the elided puzzle
    for r in range(R):
        mm = res['rmenu'][r]
        if mm is not None:
            mi = menu_pick.get(r, 0)
            vals['msig%d' % r] = mm['sigs'][mi]
            vals['midx%d' % r] = None
            vals['kn%d' % r] = rec(mm['r'], mm['s'][mi], z[r + 1])
        else:
            snr, sns = res['sig_nonce'][r][1], res['sig_nonce'][r][2]
            vals['kn%d' % r] = rec(snr, sns, z[r + 1])
        vals['X%d' % r] = rec(2, 5 + r, z[r + 1])
        for a, j in enumerate(sel[r]):
            d = res['dsig'][r][j]
            if merged:
                if res['arm'] == 'der':
                    rr, ss, ht = parse_der(d)
                    vals['k%d_%d' % (r, a)] = rec(rr, ss, zht[r + 1][ht])
                else:
                    # the entry is a real rung image, not DER: Core hard-fails at
                    # CheckSignatureEncoding before it ever looks at the key.  Any valid encoding.
                    vals['k%d_%d' % (r, a)] = rec(2, 7 + a, z[r + 1])
            else:
                vals['k%d_%d' % (r, a)] = rec(d[4], d[7], z[r + 1])
            vals['pre%d_%d' % (r, a)] = res['wit'][r][j]

    # ---- K6: the puzzle-hash selector's witness ------------------------------
    hash_pick = hash_pick if hash_pick is not None else {}
    for st_i, (variant, L) in enumerate(res['hs']):
        tag = 'pin' if st_i == 0 else 'r%d' % (st_i - 1)
        k = hash_pick.get(tag, 0) % (2 ** L) if L else 0
        for i in range(L):
            b = (k >> i) & 1
            if variant in ('sound9', 'sound10'):
                vals['%s_u%d' % (tag, i)] = res['lad_u'][st_i][i][b]
            if variant in ('ungated', 'sound9'):
                vals['%s_b%d' % (tag, i)] = b'\x01' if b else b''

    # ---- resolve the selection indices by EXECUTING the emitted script -------
    targets = {}
    for r in range(R):
        for a, j in enumerate(sel[r]):
            first = res['dsig'][r][j] if p['gadget'] == 'chain9' else res['comm'][r][j]
            targets['i%d_%d' % (r, a)] = first
    if p['gates']:
        targets['menu_idx'] = res['menu']['comm'][menu_pick.get('pin', 0)]
    for r in range(R):
        if res['rmenu'][r] is not None:
            targets['midx%d' % r] = res['rmenu'][r]['comm'][menu_pick.get(r, 0)]

    # fixed_idx pins a selection index BEFORE the simulator runs, so every OTHER index is resolved
    # consistently around the deviation.  force_indices patches after the fact and therefore only
    # models a lone deviation in the last selection of a round.
    fixed_idx = fixed_idx or {}
    for k in fixed_idx:
        targets.pop(k, None)
        vals[k] = scriptnum_bytes(fixed_idx[k])
    tokens = parse_script(script)
    init = []
    for k in range(pad_stack):
        init.append(simmod.Item(b'\x01', 'pad:%d' % k))
    for s in res['slots']:
        if ((s.startswith('i') and '_' in s) or s == 'menu_idx' or s.startswith('midx')) \
                and s not in fixed_idx:
            init.append(simmod.Item(b'\x00', 'sigslot:' + s))
        else:
            init.append(simmod.Item(vals[s], 'sigslot:' + s))
    m = simmod.Sim(tokens, init, resolver=simmod.make_resolver(targets),
                   roll_resolver=simmod.make_roll_resolver(targets), permissive=permissive)
    err = None
    try:
        m.run()
    except simmod.ScriptError as ex:
        err = str(ex)
    idxs = dict(m.resolved)
    if force_indices:
        idxs.update(force_indices)
    for k, v in idxs.items():
        vals[k] = scriptnum_bytes(v)
    for sl in res['slots']:                      # slots past a truncation point are never resolved
        if vals.get(sl) is None:
            vals[sl] = b'\x00'

    if corrupt:                                   # fault injection: a valid but WRONG pubkey
        vals[corrupt] = rec(2, 0x1234567, z[0])
        assert len(vals[corrupt]) == 33
    if override:
        for k, v in override.items():
            vals[k] = v(z) if callable(v) else v

    # ---- scriptSig ------------------------------------------------------------
    ss = bytearray()
    for k in range(pad_stack):
        ss += push_data(b'\x01')
    for s in res['slots']:
        ss += push_data(vals[s])
    for k in range(wit_extra):                    # extra items at the BOTTOM cost the attacker
        ss = push_data(b'\x01') + bytes(ss)      # nothing: every depth-from-top is unchanged
    ss = bytes(ss)

    # ---- Core -----------------------------------------------------------------
    spk = script
    tx.vin[nIn].scriptSig = ss
    spent = [(AMT, CScript([0x51])) for _ in range(len(tx.vin))]
    spent[nIn] = (AMT, CScript(spk))
    job = {'cmd': 'verify', 'tx': tx.serialize().hex(), 'nIn': nIn,
           'spent': [{'amount': a, 'spk': bytes(s).hex()} for a, s in spent],
           'flags': flags or CONSENSUS}
    v = sxlab(job)
    oc = t03lab({'cmd': 'opcount', 'script': spk.hex()})
    return dict(ok=v.get('ok'), error=v.get('error'), sim_error=err,
                script=spk, scriptsig=ss, z=z, nfound=nfound, sel=sel, indices=idxs,
                script_bytes=len(spk), scriptsig_bytes=len(ss),
                core_ops=oc.get('total_opcount'), core_bytes=oc.get('size'),
                core_hist=oc.get('hist'), core_nonpush=oc.get('nonpush_static'),
                core_surcharge=oc.get('checkmultisig_key_surcharge'),
                sim_ops=m.nops, sim_peak=m.peak, sim=m, tx=tx, spent=spent, vals=vals,
                codes=codes, zht=zht)


# ---------------------------------------------------------------- Core-side measurement
def measure_core_limits(res, **kw):
    """Bisect the three hard limits to read Core's OWN numbers back out.

      ops   : append k OP_NOPs -> Core's nOpCount = MAX_OPS - k_max
      stack : prepend k 1-byte items at the BOTTOM of the scriptSig (this changes no depth
              constant and no clamp cap) -> peak = MAX_STACK - k_max
    """
    def works(**extra):
        pad = extra.get('pad_stack', 0)
        rr = res
        if pad and res['params'].get('depth_guard'):
            # the depth guard counts the scriptSig items, so bottom padding has to be declared:
            # rebuild with wpad = pad, exactly as r2-close did when it bisected the stack.
            rr = build(**dict(res['params'], wpad=pad))
        r = assemble(rr, **dict(kw, **extra))
        return r['ok'], r

    base_ok, base = works()
    out = dict(base=base)
    if not base_ok:
        out['ops_core'] = out['stack_core'] = None
        return out

    def bisect(key, hi):
        lo, best = 0, 0
        while lo <= hi:
            mid = (lo + hi) // 2
            ok, _ = works(**{key: mid})
            if ok:
                best = mid; lo = mid + 1
            else:
                hi = mid - 1
        return best

    k_ops = bisect('extra_nops', MAX_OPS)
    k_stk = bisect('pad_stack', MAX_STACK - 1)
    out['ops_core'] = MAX_OPS - k_ops
    out['stack_core'] = MAX_STACK - k_stk
    out['bytes_core'] = base['core_bytes']
    return out
