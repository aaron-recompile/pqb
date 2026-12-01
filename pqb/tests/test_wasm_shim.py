"""The WebAssembly build's coincurve stand-in (src/pqb/wasm/shim) against the real coincurve:
every operation the research code uses must give byte-identical results, and verify must follow
libsecp256k1's rules (strict DER, low-S only)."""
import importlib.util
import os
import random
import sys
import unittest

import coincurve

from pqb import _research  # noqa: F401  (the vendored test_framework the shim builds on)

HERE = os.path.dirname(os.path.abspath(__file__))
SHIM = os.path.join(HERE, '..', 'src', 'pqb', 'wasm', 'shim', 'coincurve', '__init__.py')
N = coincurve.utils.GROUP_ORDER_INT if hasattr(coincurve, 'utils') else \
    0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


def _load_shim():
    spec = importlib.util.spec_from_file_location('coincurve_shim', SHIM)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


shim = _load_shim()


class TestShimMatchesCoincurve(unittest.TestCase):
    def setUp(self):
        self.rng = random.Random(1)

    def scalar(self):
        return self.rng.randrange(1, N).to_bytes(32, 'big')

    def test_signing_is_byte_identical(self):
        """The co-signature the browser build makes is the one CPython makes."""
        for _ in range(50):
            d, z = self.scalar(), self.scalar()
            self.assertEqual(shim.PrivateKey(d).sign(z, hasher=None),
                             coincurve.PrivateKey(d).sign(z, hasher=None))
        with self.assertRaises(ValueError):
            shim.PrivateKey(self.scalar()).sign(b'x' * 32)          # a hasher is never implied

    def test_points(self):
        for _ in range(25):
            a, b, m = self.scalar(), self.scalar(), self.scalar()
            A, sA = coincurve.PublicKey.from_secret(a), shim.PublicKey.from_secret(a)
            for c in (True, False):
                self.assertEqual(A.format(c), sA.format(c))
            B, sB = coincurve.PublicKey.from_secret(b), shim.PublicKey.from_secret(b)
            self.assertEqual(coincurve.PublicKey.combine_keys([A, B]).format(),
                             shim.PublicKey.combine_keys([sA, sB]).format())
            self.assertEqual(A.multiply(m).format(False), sA.multiply(m).format(False))
            for enc in (A.format(True), A.format(False)):
                self.assertEqual(shim.PublicKey(enc).format(), A.format())

    def test_errors_match(self):
        A = coincurve.PublicKey.from_secret(b'\x05'.rjust(32, b'\0'))
        neg = coincurve.PublicKey.from_secret((N - 5).to_bytes(32, 'big'))
        with self.assertRaises(ValueError):
            coincurve.PublicKey.combine_keys([A, neg])
        with self.assertRaises(ValueError):
            shim.PublicKey.combine_keys([shim.PublicKey(A.format()), shim.PublicKey(neg.format())])
        for bad in (b'\x02' + b'\xff' * 32, b'\x05' + b'\x01' * 32, b'\x04' + b'\x01' * 64):
            with self.assertRaises(ValueError):
                shim.PublicKey(bad)
        with self.assertRaises(ValueError):
            shim.PublicKey.from_secret(bytes(32))

    def test_verify(self):
        for _ in range(20):
            k = coincurve.PrivateKey(self.scalar())
            msg = self.scalar()
            der = k.sign(msg, hasher=None)                    # libsecp256k1: low-S
            pub = k.public_key.format()
            self.assertTrue(shim.PublicKey(pub).verify(der, msg, hasher=None))
            self.assertEqual(coincurve.PublicKey(pub).verify(der, msg, hasher=None), True)
            other = self.scalar()
            self.assertFalse(shim.PublicKey(pub).verify(der, other, hasher=None))
            # the same signature with high S: libsecp256k1 rejects it, so must the shim
            r, s = shim._der_decode(der)
            hs = N - s

            def enc(v):
                b = v.to_bytes((v.bit_length() + 7) // 8, 'big')
                return b'\x00' + b if b[0] & 0x80 else b
            rb, sb = enc(r), enc(hs)
            high = bytes([0x30, 4 + len(rb) + len(sb), 2, len(rb)]) + rb + bytes([2, len(sb)]) + sb
            self.assertFalse(coincurve.PublicKey(pub).verify(high, msg, hasher=None))
            self.assertFalse(shim.PublicKey(pub).verify(high, msg, hasher=None))


if __name__ == '__main__':
    sys.exit(unittest.main())
