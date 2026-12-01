"""A stand-in for the part of `coincurve` pqb's research code uses, for Pyodide (Python in
WebAssembly), where the libsecp256k1 binding does not exist.

Loaded ONLY in the browser build (this directory is put on sys.path by pqb.wasm.boot());
under CPython the real coincurve is used. Same semantics for everything the research code
calls: SEC point parsing and formatting, from_secret, combine_keys, multiply, and ECDSA verify
with libsecp256k1's rules (DER, low-S only), and the one signature pqb makes: the ECDSA
co-signature, RFC 6979 and low-S like libsecp256k1's default signer. Checked against the real
coincurve, byte for byte, in tests/test_wasm_shim.py.
"""
__version__ = 'pqb-wasm-shim'


def sha256(data):
    """coincurve's default hasher, named here only so `sign` can tell it was not overridden."""
    import hashlib
    return hashlib.sha256(data).digest()


N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


def _curve():
    from test_framework.crypto import secp256k1
    return secp256k1


class PublicKey:
    __slots__ = ('_p',)

    def __init__(self, data):
        sec = _curve()
        data = bytes(data)
        if len(data) == 33 and data[0] in (2, 3) or len(data) == 65 and data[0] == 4:
            p = sec.GE.from_bytes(data)
        else:
            p = None
        if p is None or p.infinity:
            raise ValueError('The public key could not be parsed or is invalid.')
        self._p = p

    @classmethod
    def _of(cls, p):
        if p.infinity:
            raise ValueError('The resulting public key is the point at infinity.')
        k = cls.__new__(cls)
        k._p = p
        return k

    @classmethod
    def from_secret(cls, secret):
        s = int.from_bytes(bytes(secret), 'big')
        if not 0 < s < N:
            raise ValueError('Secret scalar must be greater than 0 and less than the order.')
        return cls._of(s * _curve().G)

    @classmethod
    def combine_keys(cls, keys):
        acc = None
        for k in keys:
            acc = k._p if acc is None else acc + k._p
        if acc is None:
            raise ValueError('nothing to combine')
        return cls._of(acc)

    def multiply(self, scalar):
        s = int.from_bytes(bytes(scalar), 'big')
        if not 0 < s < N:
            raise ValueError('Scalar must be greater than 0 and less than the order.')
        return type(self)._of(s * self._p)

    def add(self, scalar):
        return type(self).combine_keys([self, type(self).from_secret(scalar)])

    def format(self, compressed=True):
        return self._p.to_bytes_compressed() if compressed else self._p.to_bytes_uncompressed()

    def point(self):
        return int(self._p.x), int(self._p.y)

    def verify(self, signature, message, hasher=None):
        """libsecp256k1's secp256k1_ecdsa_verify on a strict-DER signature: False for a high-S
        signature, exactly like the real thing (callers normalise first if they mean to)."""
        if hasher is not None:
            message = hasher(message)
        if len(message) != 32:
            raise ValueError('Message hash must be 32 bytes long.')
        r, s = _der_decode(bytes(signature))
        if not (0 < r < N and 0 < s < N) or s > N // 2:
            return False
        z = int.from_bytes(message, 'big')
        w = pow(s, N - 2, N)
        sec = _curve()
        p = (z * w % N) * sec.G + (r * w % N) * self._p
        return (not p.infinity) and int(p.x) % N == r

    def __eq__(self, other):
        return isinstance(other, PublicKey) and self.format() == other.format()

    def __hash__(self):
        return hash(self.format())


class PrivateKey:
    """Only what the co-signature needs: sign a 32-byte digest, deterministically."""
    __slots__ = ('_d',)

    def __init__(self, secret):
        d = int.from_bytes(bytes(secret), 'big')
        if len(bytes(secret)) != 32 or not 0 < d < N:
            raise ValueError('Secret scalar must be greater than 0 and less than the order.')
        self._d = d

    def sign(self, message, hasher=sha256):
        """DER ECDSA signature over `message` (32 bytes, already a digest: pass hasher=None),
        RFC 6979 nonce, low S: the same bytes libsecp256k1 produces. coincurve hashes by default;
        the shim refuses to rather than sign something else."""
        if hasher is not None or len(bytes(message)) != 32:
            raise ValueError('the shim signs a 32-byte digest only (hasher=None)')
        from test_framework.key import ECKey
        k = ECKey()
        k.set(self._d.to_bytes(32, 'big'), True)
        return k.sign_ecdsa(bytes(message), low_s=True, rfc6979=True)


def _der_decode(sig):
    """Strict DER (r, s) as libsecp256k1's parser takes it; ValueError otherwise."""
    if len(sig) < 8 or sig[0] != 0x30 or sig[1] != len(sig) - 2:
        raise ValueError('The DER-encoded signature could not be parsed.')

    def integer(b, i):
        if b[i] != 0x02:
            raise ValueError('The DER-encoded signature could not be parsed.')
        n = b[i + 1]
        v = b[i + 2:i + 2 + n]
        if n == 0 or len(v) != n or (v[0] & 0x80) or (n > 1 and v[0] == 0 and not v[1] & 0x80):
            raise ValueError('The DER-encoded signature could not be parsed.')
        return int.from_bytes(v, 'big'), i + 2 + n
    r, i = integer(sig, 2)
    s, i = integer(sig, i)
    if i != len(sig):
        raise ValueError('The DER-encoded signature could not be parsed.')
    return r, s
