"""pqb in WebAssembly (Pyodide): the same Python, for browser wallets.

`boot()` puts the coincurve stand-in on sys.path when the real binding is missing. Nothing else
changes: the research generator, the witness assembler and the checks run unmodified, and
tests/test_wasm_shim.py checks the stand-in against the real coincurve, byte for byte.
"""
import os
import sys


def boot():
    """Returns what provides secp256k1 ('coincurve' or 'shim')."""
    _ripemd160()
    try:
        import coincurve  # noqa: F401
        return 'coincurve'
    except ImportError:
        shim = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'shim')
        if shim not in sys.path:
            sys.path.insert(0, shim)
        return 'shim'


def _ripemd160():
    """Pyodide's hashlib (OpenSSL 3) has no RIPEMD-160; route hashlib.new('ripemd160') to the
    vendored pure-Python one, which Bitcoin Core's own test framework uses."""
    import hashlib
    try:
        hashlib.new('ripemd160', b'')
        return
    except ValueError:
        pass
    from .. import _research  # noqa: F401
    from test_framework.crypto.ripemd160 import ripemd160
    orig = hashlib.new

    class _R:
        name, digest_size = 'ripemd160', 20

        def __init__(self, data=b''):
            self._d = bytes(data)

        def update(self, data):
            self._d += bytes(data)

        def digest(self):
            return ripemd160(self._d)

        def hexdigest(self):
            return self.digest().hex()

    def new(name, data=b'', **kw):
        if str(name).lower() == 'ripemd160':
            return _R(data)
        return orig(name, data, **kw)
    hashlib.new = new
