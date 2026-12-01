# Bitcoin Core Python test framework (vendored)

The files in this directory are copied **byte-for-byte** from `test/functional/test_framework/` in
a Bitcoin Core source tree (HEAD `4519933391`, 2026-09-03). They are distributed by the Bitcoin
Core project under the MIT licence; see <https://github.com/bitcoin/bitcoin/blob/master/COPYING>.

Only the import closure needed to serialise a transaction and compute a legacy (pre-segwit)
signature hash is included:

    __init__.py  script.py  messages.py  key.py  util.py  descriptors.py
    crypto/ripemd160.py  crypto/secp256k1.py  crypto/siphash.py

Nothing here is modified. `python3 tools/vendor.py --from <bitcoin-core-tree> --check` will diff
these against a checkout.

The reason this is vendored rather than reimplemented: the legacy sighash is the single most
security-critical serialiser in the construction, and Bitcoin Core's own test framework is the
closest thing to a reference implementation that is importable from Python. pqb cross-checks
it against Core's actual C++ `SignatureHash` whenever a consensus oracle is available
(`pqb doctor`).
