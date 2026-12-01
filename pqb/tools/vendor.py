#!/usr/bin/env python3
"""Re-derive src/pqb/_research/ from the frozen research tree.

The research code is copied byte-for-byte, then two mechanical transformations:

  1. PATH SHIM. Absolute `sys.path` / harness-binary literals pinned to one machine are
     replaced by paths derived from `__file__`.
  2. DECLARED PATCHES (`PATCHES` below). Exact string replacements, each with a rationale.
     They thread a caller-supplied `seed` through the key material. Upstream derives every
     HORS preimage, ladder preimage, menu scalar and the co-signing key from a hard-coded
     constant, which is correct for a research artefact and fatal for a script anyone funds.
     `seed=None` reproduces the frozen constants; `pqb regress` then proves it.

Nothing else changes: no reformatting, no renames, no logic.

    python3 tools/vendor.py --from /path/to/bitcoin-pq          # copy + rewrite
    python3 tools/vendor.py --from /path/to/bitcoin-pq --check  # verify the tree is up to date

`--check` reproduces both transformations in memory and diffs against disk.
"""
import argparse
import ast
import difflib
import hashlib
import os
import sys

# (source path relative to the research tree, destination name inside _research/)
RESEARCH_FILES = [
    ('exp/r4l1/l1gen.py', 'l1gen.py'),
    ('exp/r4l1/l1run.py', 'l1run.py'),
    ('exp/r4l1/l1sim.py', 'l1sim.py'),
    ('exp/r4l1/l1cost.py', 'l1cost.py'),
    ('exp/r5m3/m3gen.py', 'm3gen.py'),
    ('exp/r5m3/m3run.py', 'm3run.py'),
    ('exp/r5m3/m3sim.py', 'm3sim.py'),
    ('exp/r5m1/m1gen.py', 'm1gen.py'),
    ('exp/r5m1/m1run.py', 'm1run.py'),
    ('exp/r5m1/m1sim.py', 'm1sim.py'),
    ('exp/r2f/pqgen.py', 'pqgen.py'),
    ('exp/r3k6/ladder.py', 'ladder.py'),
    ('exp/pqlib.py', 'pqlib.py'),
    ('exp/r6n1/n1_rows.py', 'n1_rows.py'),
    ('exp/r6n1/n1_elide.py', 'n1_elide.py'),
    ('exp/r6n1/n1_regress.py', 'n1_regress.py'),
    ('exp/r6n1/n1_golden.json', 'n1_golden.json'),
    ('exp/r4close/rc_model.py', 'rc_model.py'),
    ('exp/r7o6/f2_oneole.py', 'f2_oneole.py'),
]

# Bitcoin Core's Python test framework (MIT). Only the import closure needed to serialise a
# transaction and compute a legacy sighash.
CORE_FILES = [
    ('core/test/functional/test_framework/__init__.py', '_vendor/test_framework/__init__.py'),
    ('core/test/functional/test_framework/script.py', '_vendor/test_framework/script.py'),
    ('core/test/functional/test_framework/messages.py', '_vendor/test_framework/messages.py'),
    ('core/test/functional/test_framework/key.py', '_vendor/test_framework/key.py'),
    ('core/test/functional/test_framework/util.py', '_vendor/test_framework/util.py'),
    ('core/test/functional/test_framework/descriptors.py', '_vendor/test_framework/descriptors.py'),
    ('core/test/functional/test_framework/crypto/ripemd160.py',
     '_vendor/test_framework/crypto/ripemd160.py'),
    ('core/test/functional/test_framework/crypto/secp256k1.py',
     '_vendor/test_framework/crypto/secp256k1.py'),
    ('core/test/functional/test_framework/crypto/siphash.py',
     '_vendor/test_framework/crypto/siphash.py'),
]

# Consensus oracle: Core's VerifyScript / SignatureHash / FindAndDelete / GetOp behind
# JSON-on-stdin. Source only -- it links against a Core build.
LAB_FILES = [
    ('lab/sxlab.cpp', 'lab/sxlab.cpp'),
    ('lab/t03lab.cpp', 'lab/t03lab.cpp'),
]

DATA_FILES = [
    ('exp/r7o5/corrections.json', '../data/grind_corrections.json'),
    ('exp/r7o5/corrected_rows.json', '../data/corrected_rows.json'),
]

# Not copied from anywhere: Core relies on implicit namespace packages, and setuptools will not
# ship a subdirectory without one. Empty on purpose.
GENERATED = {'_vendor/test_framework/crypto/__init__.py': b''}

# The absolute root the frozen research files pinned their imports to (they were written on one
# machine). By default it is the `--from` directory itself; set $PQB_RESEARCH_PINNED_ROOT
# if the tree has moved since. Set in main().
OLD_ROOT = None

# The shim and patch text below is written into every vendored file, so changing it means
# re-vendoring (`--check` compares the two). Treat the 'pqb/v1|' domain tag of _secret() as
# frozen: every HORS preimage, ladder preimage, menu scalar and co-signing key of every vault
# derives from it, so changing it makes every existing vault underivable from its own seed and
# moves every published script hash.
PREAMBLE = """\
# --- pqb vendoring shim (tools/vendor.py) -----------------------------------------------------
# The line below is the ONLY edit to this file.  Upstream pinned its imports and its consensus
# harness to absolute paths on one machine; these names re-derive them from this file's location.
import os as _os
_PQ_DIR = _os.path.dirname(_os.path.abspath(__file__))
_PQ_VENDOR = _os.path.join(_PQ_DIR, '_vendor')
_PQ_SXLAB = _os.environ.get('PQB_SXLAB') or _os.path.join(_PQ_DIR, 'lab', 'sxlab')
_PQ_T03LAB = _os.environ.get('PQB_T03LAB') or _os.path.join(_PQ_DIR, 'lab', 't03lab')
# ----------------------------------------------------------------------------------------------
"""


_SECRET_HELPER = '''
# --- pqb declared patch: caller-supplied key material -----------------------------------------
def _secret(seed, label):
    """One 32-byte secret.

    `seed=None` returns the frozen research constant, so every published row keeps its sha256 and
    the regression golden still holds.  `seed=<>= 32 random bytes>` returns a secret only the
    holder of that seed can compute, which is what a script anybody funds requires: the HORS
    preimages, the ladder preimages and the menu scalars are the ENTIRE spending authority.
    """
    if seed is None:
        return hashlib.sha256(label).digest()
    if not isinstance(seed, (bytes, bytearray)) or len(seed) < 32:
        raise ValueError('seed must be None or at least 32 bytes of entropy')
    return hashlib.sha256(b'pqb/v1|' + bytes(seed) + b'|' + label).digest()
# ----------------------------------------------------------------------------------------------


'''

# dst_name -> [(rationale, old, new, expected_count), ...]. Every `old` must occur exactly
# `expected_count` times; vendor.py refuses to write otherwise.
_SEED_PATCH = [
    ('the seed derivation helper',
     'def dummy_pool(n, block=0):',
     _SECRET_HELPER.lstrip('\n') + 'def dummy_pool(n, block=0):', 1),
    ('a build-time seed parameter; None = the frozen research constants',
     "    R=2,                        # rounds (stages = 1 pinning + R rounds)",
     "    seed=None,                  # pqb: 32+ bytes of entropy for ALL secret key material.\n"  # noqa: E501
     "                                #   None reproduces the frozen research constants, whose\n"
     "                                #   preimages are public -- reproduction only, never funding.\n"  # noqa: E501
     "    R=2,                        # rounds (stages = 1 pinning + R rounds)", 1),
    ('menu scalars are secret: they are the pinning/round unforgeability',
     "def make_menu(tag, K, hashname='sha1', small_r=False):",
     "def make_menu(tag, K, hashname='sha1', small_r=False, master_seed=None):", 1),
    ('menu r/s0/delta from the caller seed',
     "    seed = hashlib.sha256(b'r2f-menu-' + tag.encode()).digest()",
     "    seed = _secret(master_seed, b'r2f-menu-' + tag.encode())", 1),
    ('independent menu scalars from the caller seed',
     "        iseed = hashlib.sha256(b'r5close-indep-menu-' + tag.encode()).digest()",
     "        iseed = _secret(master_seed, b'r5close-indep-menu-' + tag.encode())", 1),
    ('thread the seed into the pinning menu',
     "make_menu('pin', Kl[0], p['menu_hash'], ml[0] in (4, 12))",
     "make_menu('pin', Kl[0], p['menu_hash'], ml[0] in (4, 12), p['seed'])", 1),
    ('thread the seed into the per-round menus',
     "    rmenu = [make_menu('round%d' % r, Kl[r + 1], p['menu_hash'], ml[r + 1] in (4, 12))",
     "    rmenu = [make_menu('round%d' % r, Kl[r + 1], p['menu_hash'], ml[r + 1] in (4, 12),\n"
     "                       p['seed'])", 1),
    ('HORS preimages (shared chained table) from the caller seed',
     "        sec = [hashlib.sha256(b'r2g4-hors-%d' % j).digest() for j in range(n)]",
     "        sec = [_secret(p['seed'], b'r2g4-hors-%d' % j) for j in range(n)]", 1),
    ('HORS preimages (disjoint tables) from the caller seed',
     "        wit = [[hashlib.sha256(b'r2g4-hors-%d-%d' % (r, j)).digest() for j in range(n)]",
     "        wit = [[_secret(p['seed'], b'r2g4-hors-%d-%d' % (r, j)) for j in range(n)]", 1),
]

# l1gen's pinning-menu call carries the R14 `pin_r1` switch, so its seed-threading patch differs
# from m3gen's (whose call is the original one-liner).
_PIN_CALL_OLD = "make_menu('pin', Kl[0], p['menu_hash'], ml[0] in (4, 12))"
_L1_PIN_CALL = ('thread the seed into the pinning menu (l1gen: with the R14 pin_r1 switch)',
                "                     'r1' if p['pin_r1'] else ml[0] in (4, 12)) "
                "if p['gates'] else None",
                "                     'r1' if p['pin_r1'] else ml[0] in (4, 12),\n"
                "                     p['seed']) if p['gates'] else None", 1)
_L1_SEED_PATCH = [_L1_PIN_CALL if old == _PIN_CALL_OLD else (why, old, new, n)
                  for why, old, new, n in _SEED_PATCH]
assert sum(old == _PIN_CALL_OLD for _w, old, _n, _c in _SEED_PATCH) == 1

PATCHES = {
    'l1gen.py': _L1_SEED_PATCH + [
        ('Lamport ladder preimages from the caller seed',
         "        u = [[hashlib.sha256(b'k6-lad-%d-%d-%d' % (st_i, i, b)).digest() "
         "for b in (0, 1)]",
         "        u = [[_secret(p['seed'], b'k6-lad-%d-%d-%d' % (st_i, i, b)) for b in (0, 1)]", 1),

        ('co-signature private key from the caller seed',
         "        cd, cpk = cosig_key(hashlib.sha256(b'cosig-key').digest())",
         "        cd, cpk = cosig_key(_secret(p['seed'], b'cosig-key'))", 1),
    ],
    'm3gen.py': _SEED_PATCH + [
        ('Lamport ladder preimages from the caller seed (m3 truncates to _plen)',
         "        u = [[hashlib.sha256(b'k6-lad-%d-%d-%d' % (st_i, i, b)).digest()[:_plen] "
         "for b in (0, 1)]",
         "        u = [[_secret(p['seed'], b'k6-lad-%d-%d-%d' % (st_i, i, b))[:_plen] "
         "for b in (0, 1)]", 1),
    ],
    # m1gen is deliberately NOT patched. Its `merged` rows need a ground table (trusted setup of
    # 20+ owned-GPU-days) and none is recommended, so pqb exposes them for reproduction only.
}


def apply_patches(text, dst_name):
    for rationale, old, new, want in PATCHES.get(dst_name, []):
        got = text.count(old)
        if got != want:
            raise SystemExit('patch %r on %s: expected %d occurrence(s) of\n  %r\nfound %d'
                             % (rationale, dst_name, want, old, got))
        text = text.replace(old, new)
    return text


def rewrite(text):
    """Replace the machine-pinned absolute literals, then inject the preamble that defines them."""
    subs = [
        ("'%s/core/test/functional'" % OLD_ROOT, '_PQ_VENDOR'),
        ("'%s/lab/sxlab'" % OLD_ROOT, '_PQ_SXLAB'),
        ("'%s/lab/t03lab'" % OLD_ROOT, '_PQ_T03LAB'),
    ]
    out = text
    for old, new in subs:
        out = out.replace(old, new)
    # every research sub-directory collapses to the one flat vendored directory
    for suffix in ('/exp/r7o6', '/exp/r6n1', '/exp/r4close', '/exp/r4l1', '/exp/r5m3',
                   '/exp/r5m1', '/exp/r3k6', '/exp/r2f', '/exp'):
        out = out.replace("'%s%s'" % (OLD_ROOT, suffix), '_PQ_DIR')
    if OLD_ROOT in out:
        bad = [ln for ln in out.splitlines() if OLD_ROOT in ln]
        raise SystemExit('unhandled absolute path:\n  ' + '\n  '.join(bad))
    if out == text:
        return out                                   # nothing pinned; copy verbatim
    return _inject(out)


def _inject(src):
    """Put the preamble immediately after the module docstring (or at the top if there is none)."""
    tree = ast.parse(src)
    lines = src.splitlines(keepends=True)
    at = 0
    first = tree.body[0] if tree.body else None
    is_docstring = (isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant)
                    and isinstance(first.value.value, str))
    if is_docstring:
        at = first.end_lineno
    return ''.join(lines[:at]) + PREAMBLE + ''.join(lines[at:])


def transform(src_path, dst_name):
    raw = open(src_path, 'rb').read()
    if not dst_name.endswith('.py') or dst_name.startswith('_vendor/'):
        return raw                                   # Core's framework and data files: byte-exact
    return apply_patches(rewrite(raw.decode()), dst_name).encode()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--from', dest='src', required=True, help='the research tree root')
    ap.add_argument('--check', action='store_true', help='diff instead of writing')
    a = ap.parse_args()
    global OLD_ROOT
    OLD_ROOT = os.environ.get('PQB_RESEARCH_PINNED_ROOT') or os.path.abspath(a.src).rstrip('/')

    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    dst_root = os.path.join(here, 'src', 'pqb', '_research')
    all_files = RESEARCH_FILES + CORE_FILES + LAB_FILES + DATA_FILES
    drift, manifest = [], []

    for name, content in GENERATED.items():
        dst = os.path.normpath(os.path.join(dst_root, name))
        if a.check:
            got = open(dst, 'rb').read() if os.path.exists(dst) else None
            if got != content:
                drift.append(name)
                print('%s: on-disk %r, expected %r' % (name, got, content))
        else:
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            with open(dst, 'wb') as f:
                f.write(content)

    for rel, name in all_files:
        src = os.path.join(a.src, rel)
        if not os.path.exists(src):
            raise SystemExit('missing in research tree: ' + src)
        want = transform(src, name)
        dst = os.path.normpath(os.path.join(dst_root, name))
        manifest.append((rel, os.path.relpath(dst, here),
                         hashlib.sha256(open(src, 'rb').read()).hexdigest()))
        if a.check:
            got = open(dst, 'rb').read() if os.path.exists(dst) else b''
            if got != want:
                drift.append(name)
                for ln in list(difflib.unified_diff(
                        got.decode(errors='replace').splitlines(),
                        want.decode(errors='replace').splitlines(),
                        'on-disk/' + name, 'derived/' + name, lineterm=''))[:24]:
                    print(ln)
        else:
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            with open(dst, 'wb') as f:
                f.write(want)

    if not a.check:
        with open(os.path.join(dst_root, 'MANIFEST.tsv'), 'w') as f:
            f.write('# research-tree path\tvendored path\tsha256 of the ORIGINAL\n')
            for rel, dst, h in manifest:
                f.write('%s\t%s\t%s\n' % (rel, dst, h))
        print('vendored %d files (+%d generated) -> %s'
              % (len(all_files), len(GENERATED), dst_root))
        return 0

    if drift:
        print('\n%d vendored file(s) differ from the derived copy: %s'
              % (len(drift), ', '.join(drift)))
        return 1
    print('%d vendored files match the mechanical transform exactly (+%d generated)'
          % (len(all_files), len(GENERATED)))
    return 0


if __name__ == '__main__':
    sys.exit(main())
