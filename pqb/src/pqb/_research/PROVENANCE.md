# Provenance of `_research/`

Everything in this directory is **vendored**, not authored here. `MANIFEST.tsv` lists every file
with the sha256 of the original it came from. `python3 tools/vendor.py --from <research-tree>
--check` re-derives the whole directory and diffs it, so an undeclared hand edit shows up
immediately.

Two transformations on the way in, and only two.

## 1. Path shim

The research code pinned its imports and its consensus harness to absolute paths on one machine:

```python
sys.path.insert(0, '/Users/.../bitcoin-pq/exp')
SXLAB = '/Users/.../bitcoin-pq/lab/sxlab'
```

Those literals become `_PQ_DIR`, `_PQ_VENDOR`, `_PQ_SXLAB` and `_PQ_T03LAB`, defined by a labelled
preamble at the top of each affected file and derived from `__file__` (and, for the harness
binaries, from `$PQB_SXLAB` / `$PQB_T03LAB`).

## 2. One declared patch: caller-supplied key material

`l1gen.py` and `m3gen.py` derived **every secret** (HORS preimages, Lamport ladder preimages, menu
scalars, and in `l1gen.py` the co-signature's ECDSA private key) from hard-coded constants:

```python
sec = [hashlib.sha256(b'r2g4-hors-%d' % j).digest() for j in range(n)]
```

Right for a research artefact whose job is to reproduce a published `sha256`. Fatal for a script
anybody funds: those preimages *are* the spending authority, and they are printed in the source. The
patch threads a `seed` argument through every derivation site and `make_menu`. `seed=None`
returns the original constants bit-for-bit; `seed=<32+ random bytes>` returns secrets only the seed
holder can compute.

`tools/vendor.py` states the replacement, the rationale and the expected occurrence count for each
site, and refuses to write if a site does not match exactly once. The 24-row regression
(`pqb regress`) then proves the patch is inert in frozen mode: every published `sha256`, opcode
count, byte count, peak stack, scriptSig length and `FindAndDelete` `nFound` is unchanged.

A seeded build changes only the commitments, so it has **identical** opcode count, script length
and peak stack to its frozen twin. That is why every published cost and security number carries
over. `tests/test_reproduction.py` asserts that.

`m1gen.py` is **not** patched. Its `merged` rows need a ground table costing 20+ owned-GPU-days,
none of them is recommended, and pqb exposes them for reproduction only.

## What each file is trusted for

| file | role | trusted for |
|---|---|---|
| `l1gen.py`, `m3gen.py`, `m1gen.py` | the generators | emitting the exact published script bytes |
| `l1run.py`, `m3run.py`, `m1run.py` | witness assembly | sighash per stage, key recovery, index resolution, handing the result to Core |
| `l1sim.py`, `m3sim.py`, `m1sim.py`, `pqgen.py` | a Script interpreter model | resolving `OP_ROLL` indices at build time. **Not** a consensus check |
| `l1cost.py`, `ladder.py`, `rc_model.py` | the cost model | GPU-hours, chain bytes, dollars, SEC/Grover bits, the exposure law |
| `n1_rows.py` | the published rows | build kwargs and published measurements for every row |
| `n1_golden.json` | the frozen golden | Core's own opcode/byte/stack/nFound numbers per row |
| `n1_regress.py`, `n1_elide.py`, `f2_oneole.py` | the regression | reproducing all of the above, and the elision and one-role audits |
| `pqlib.py` | helpers | tx building, ECDSA recovery via libsecp256k1 |
| `_vendor/test_framework/` | Bitcoin Core's Python test framework (MIT) | transaction serialisation and the legacy sighash |
| `lab/*.cpp` | the consensus oracle | Core's own `VerifyScript` / `SignatureHash` / `FindAndDelete` / `GetOp`, behind JSON on stdin |

`_vendor/test_framework/` is copied byte-for-byte from `test/functional/test_framework/` in a
Bitcoin Core tree and is MIT-licensed; see `_vendor/test_framework/LICENSE-NOTE.md`.

`lab/*.cpp` is the source of the checker. Prebuilt binaries for macOS and Linux live in
`lab/prebuilt/` (see `lab/prebuilt/SOURCE` for the Core commit). `lab/build.sh` rebuilds them
against a Core tree you supply; `PQB_SXLAB` and `PQB_T03LAB` select that build. Without any
checker, pqb falls back to a real `bitcoind` (better) or to a pure-Python sighash with no
consensus check at all (clearly labelled).
