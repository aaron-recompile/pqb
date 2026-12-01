"""Vault seeds derived from the wallet you already back up (BIP32 + BIP85).

A vault is a deterministic function of (construction version, 32-byte seed), so deriving the
seed from your wallet's root makes the wallet's mnemonic the vault's backup too. pqb uses BIP85's
BIP39 application, English, 24 words (what Coldcard and Jade implement):

    child #i    =  the 256-bit entropy of BIP85 child mnemonic  m/83696968'/39'/0'/24'/{i}'
    vault seed  =  HMAC-SHA256(child #i,
                     "pqb/vault-seed|hybrid|<config>|<version>|<real|elided>|<network>")

The HMAC binds the seed to one script on one network, so one index never backs two vaults. The
version ('v1', ...: pqb.versions) is in it so the same index yields unrelated secrets under every
construction version: a v2 vault never reuses a v1 vault's one-time preimages. The puzzle field
is always `real` now, but the message is frozen: changing it would change every seed.

Every step of the path is hardened, so no address, xpub or account key reveals anything about
it, even to a quantum computer. The wallet's ROOT key (its mnemonic, or its root xpub) must stay
private. Secrets come in on a file or stdin, never argv, and are never written or logged.
"""
import hashlib
import hmac
import os
import sys
import unicodedata

from .errors import PqbError

PURPOSE = 83696968
APP_BIP39, LANG_ENGLISH, WORDS = 39, 0, 24
HARDENED = 0x80000000
WORDLIST_SHA256 = '2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda'
#: BIP-32 extended-key version bytes ('test' is the encoding all non-mainnet chains share).
XPRV_VERSIONS = {bytes.fromhex('0488ade4'): 'main', bytes.fromhex('04358394'): 'test'}
PASSPHRASE_ENV = 'PQB_BIP39_PASSPHRASE'


class Bip85Error(PqbError):
    pass


def vault_path(index):
    return "m/%d'/%d'/%d'/%d'/%d'" % (PURPOSE, APP_BIP39, LANG_ENGLISH, WORDS, int(index))


# ---------------------------------------------------------------------------------- BIP39
_WORDS = None


def pbkdf2_sha512(password, salt, iterations=2048):
    """PBKDF2-HMAC-SHA512, one 64-byte block (all BIP39 and Electrum need). hashlib's when it
    has one; pure Python otherwise (Pyodide's hashlib has no pbkdf2_hmac)."""
    if hasattr(hashlib, 'pbkdf2_hmac'):
        return hashlib.pbkdf2_hmac('sha512', password, salt, iterations)
    mac = hmac.new(password, digestmod=hashlib.sha512)

    def prf(data):
        m = mac.copy()
        m.update(data)
        return m.digest()
    u = prf(salt + b'\x00\x00\x00\x01')
    acc = int.from_bytes(u, 'big')
    for _ in range(iterations - 1):
        u = prf(u)
        acc ^= int.from_bytes(u, 'big')
    return acc.to_bytes(64, 'big')


def hash160(data):
    """RIPEMD-160(SHA-256(data)), with the vendored RIPEMD-160 where OpenSSL has none."""
    h = hashlib.sha256(data).digest()
    try:
        return hashlib.new('ripemd160', h).digest()
    except ValueError:
        from . import _research  # noqa: F401
        from test_framework.crypto.ripemd160 import ripemd160
        return ripemd160(h)


def wordlist():
    global _WORDS
    if _WORDS is None:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'data', 'bip39-english.txt')
        with open(path, 'rb') as f:
            raw = f.read()
        if hashlib.sha256(raw).hexdigest() != WORDLIST_SHA256:
            raise Bip85Error('the bundled BIP39 wordlist is not the canonical English list')
        _WORDS = raw.decode().split()
    return _WORDS


def entropy_to_mnemonic(entropy):
    if len(entropy) not in (16, 20, 24, 28, 32):
        raise Bip85Error('BIP39 entropy is 16 to 32 bytes')
    bits = len(entropy) * 8
    cs = bits // 32
    n = (int.from_bytes(entropy, 'big') << cs) | (hashlib.sha256(entropy).digest()[0] >> (8 - cs))
    words = wordlist()
    return ' '.join(words[(n >> (11 * i)) & 0x7ff] for i in reversed(range((bits + cs) // 11)))


def mnemonic_to_entropy(mnemonic):
    """Checks the words and the checksum; returns the entropy. A typo is caught here."""
    words = unicodedata.normalize('NFKD', mnemonic).lower().split()
    if len(words) not in (12, 15, 18, 21, 24):
        raise Bip85Error('a BIP39 mnemonic has 12, 15, 18, 21 or 24 words, not %d' % len(words))
    index = {w: i for i, w in enumerate(wordlist())}
    n = 0
    for w in words:
        if w not in index:
            raise Bip85Error('"%s" is not a BIP39 English word' % w)
        n = (n << 11) | index[w]
    total = len(words) * 11
    cs = total // 33
    entropy = (n >> cs).to_bytes((total - cs) // 8, 'big')
    if (n & ((1 << cs) - 1)) != hashlib.sha256(entropy).digest()[0] >> (8 - cs):
        raise Bip85Error('the mnemonic\'s checksum does not match: a word is wrong or out of '
                         'order')
    return entropy


def mnemonic_to_seed(mnemonic, passphrase=''):
    mnemonic_to_entropy(mnemonic)                      # refuse a mistyped mnemonic outright
    m = unicodedata.normalize('NFKD', ' '.join(mnemonic.lower().split()))
    salt = unicodedata.normalize('NFKD', 'mnemonic' + (passphrase or ''))
    return pbkdf2_sha512(m.encode(), salt.encode(), 2048)


# ---------------------------------------------------------------------------------- Electrum
ELECTRUM_SEED_PREFIX = {'standard': '01', 'segwit': '100'}


def _electrum_normalize(text):
    text = unicodedata.normalize('NFKD', text).lower()
    text = ''.join(c for c in text if not unicodedata.combining(c))
    return ' '.join(text.split())


def electrum_seed_type(words):
    """'standard' / 'segwit' for an Electrum-format seed (version prefix in HMAC-SHA512 with
    key "Seed version"), else None. 2FA and pre-2.0 seeds are not supported."""
    h = hmac.new(b'Seed version', _electrum_normalize(words).encode(), hashlib.sha512).hexdigest()
    return next((t for t, p in ELECTRUM_SEED_PREFIX.items() if h.startswith(p)), None)


def root_from_electrum_seed(words, passphrase='', network='main'):
    """The BIP32 root of an Electrum-format seed: the node Electrum derives its keystore from
    (m/ for 'standard', m/0' below it for 'segwit'). BIP85 children hang off this root."""
    if electrum_seed_type(words) is None:
        raise Bip85Error('not an Electrum seed (its version does not match standard or segwit)')
    seed = pbkdf2_sha512(_electrum_normalize(words).encode(),
                         b'electrum' + _electrum_normalize(passphrase or '').encode(), 2048)
    return Root.from_seed(seed, network)


# ---------------------------------------------------------------------------------- BIP32
def _curve():
    from . import _research  # noqa: F401  (puts the vendored test_framework on sys.path)
    from test_framework.crypto import secp256k1
    return secp256k1


def _order():
    return _curve().GE.ORDER


class Root:
    """A BIP32 root private key. Keeps only what derivation needs; never printed."""

    def __init__(self, key, chain, network='main'):
        if not 0 < key < _order():
            raise Bip85Error('invalid BIP32 root key')
        self.key, self.chain, self.network = key, chain, network

    def __repr__(self):
        return '<BIP32 root %s>' % self.fingerprint()

    @classmethod
    def from_seed(cls, seed, network='main'):
        i = hmac.new(b'Bitcoin seed', seed, hashlib.sha512).digest()
        return cls(int.from_bytes(i[:32], 'big'), i[32:], network)

    @classmethod
    def from_mnemonic(cls, mnemonic, passphrase='', network='main'):
        return cls.from_seed(mnemonic_to_seed(mnemonic, passphrase), network)

    @classmethod
    def from_xprv(cls, text):
        from .address import _b58decode_check, AddressError
        try:
            raw = _b58decode_check(text.strip())
        except AddressError:
            raise Bip85Error('not an xprv/tprv: its base58 checksum does not match') from None
        if len(raw) != 78 or raw[:4] not in XPRV_VERSIONS:
            raise Bip85Error('not an extended PRIVATE key (xprv or tprv)')
        depth, parent, child = raw[4], raw[5:9], raw[9:13]
        if depth != 0 or parent != b'\0' * 4 or child != b'\0' * 4:
            # an account-level key (m/84'/0'/0') is often exported as an xpub; a quantum computer
            # turns that xpub back into this key, and with it every vault derived below it
            raise Bip85Error('this xprv is at depth %d, not the wallet ROOT (depth 0). Vault seeds '
                             'derive from the root only: an account key\'s xpub is often shared, '
                             'and a quantum computer turns an xpub back into its private key. '
                             'Give the mnemonic instead.' % depth)
        if raw[45] != 0:
            raise Bip85Error('malformed xprv')
        return cls(int.from_bytes(raw[46:78], 'big'), raw[13:45], XPRV_VERSIONS[raw[:4]])

    def xprv(self):
        from .address import _b58encode_check
        ver = next(v for v, n in XPRV_VERSIONS.items() if n == self.network)
        return _b58encode_check(ver + b'\0' + b'\0' * 8 + self.chain + b'\0' +
                                self.key.to_bytes(32, 'big'))

    def fingerprint(self):
        """The standard 4-byte root fingerprint (hash160 of the root public key). Public, and
        only 32 bits of a hash: it identifies the wallet without revealing its key."""
        sec = _curve()
        p = self.key * sec.G
        pub = bytes([2 + (int(p.y) & 1)]) + int(p.x).to_bytes(32, 'big')
        return hash160(pub)[:4].hex()

    def derive_hardened(self, path):
        """The private key at a fully hardened path, e.g. m/83696968'/39'/0'/24'/0'."""
        parts = path.split('/')
        if parts[0] != 'm':
            raise Bip85Error('a path starts with m/')
        k, c, n = self.key, self.chain, _order()
        for p in parts[1:]:
            if not p.endswith("'"):
                raise Bip85Error('BIP85 paths are hardened at every step: %s' % path)
            i = int(p[:-1]) + HARDENED
            d = hmac.new(c, b'\0' + k.to_bytes(32, 'big') + i.to_bytes(4, 'big'),
                         hashlib.sha512).digest()
            il = int.from_bytes(d[:32], 'big')
            if il >= n:
                raise Bip85Error('invalid child at %s (probability 2^-127)' % p)
            k, c = (il + k) % n, d[32:]
            if k == 0:
                raise Bip85Error('invalid child at %s' % p)
        return k


def bip85_entropy(root, path):
    """BIP85: HMAC-SHA512(key="bip-entropy-from-k", msg=private key at `path`)."""
    k = root.derive_hardened(path)
    return hmac.new(b'bip-entropy-from-k', k.to_bytes(32, 'big'), hashlib.sha512).digest()


def child(root, index):
    """BIP85 child #index: (32 bytes of entropy, its 24 words, path). The words are what a BIP85
    device shows for this index, and they are the vault's backup."""
    if not 0 <= int(index) < HARDENED:
        raise Bip85Error('index must be 0 to 2^31-1')
    path = vault_path(index)
    entropy = bip85_entropy(root, path)[:32]
    return entropy, entropy_to_mnemonic(entropy), path


#: Domain tag naming the script family (with its ECDSA co-signature) a BIP85 vault seed is for.
SEED_BINDING = 'pqb/vault-seed|hybrid'


def vault_seed(child_entropy, config, real_puzzles, network, *, version):
    """The seed of the one vault this child may back, bound to its configuration, construction
    version, puzzle kind and network. Without the binding, rehearsing "vault #0" on regtest would
    publish the secrets of mainnet "vault #0", and a v2 "vault #0" those of v1's. `version` is
    required (no default): a seed must be re-derived under the version its vault records."""
    if not version or '|' in version or '|' in config:
        raise Bip85Error('a seed binding needs a configuration and a version without "|"')
    msg = ('%s|%s|%s|%s|%s' % (SEED_BINDING, config, version,
                               'real' if real_puzzles else 'elided', network)).encode()
    return hmac.new(child_entropy, msg, hashlib.sha256).digest()


def origin(root_fp, index, path, config, real_puzzles, network, *, version):
    """Where the vault's seed came from (public: nothing here helps derive it)."""
    return {'source': 'bip85', 'bip85_path': path, 'index': int(index),
            'root_fingerprint': root_fp, 'config': config, 'version': version,
            'real_puzzles': bool(real_puzzles), 'network': network, 'binding': SEED_BINDING}


def seed_from_child_mnemonic(words):
    """A vault seed typed as the 24 words a device showed for BIP85 child #i (for hardware
    wallets that derive BIP85 but cannot hand pqb their root)."""
    entropy = mnemonic_to_entropy(words)
    if len(entropy) != 32:
        raise Bip85Error('a vault seed is a 24-word BIP85 child mnemonic, not %d words'
                         % len(words.split()))
    return entropy


# ---------------------------------------------------------------------------------- input
def read_secret(path):
    """The text of a secret file, or of stdin for '-'. Never from argv."""
    if path == '-':
        return sys.stdin.read()
    try:
        st = os.stat(path)
    except OSError:
        # never echo the argument: if it is not a file it may be the mnemonic itself
        raise Bip85Error('that is not a readable file. The wallet root is read from a FILE or '
                         'from stdin ("-"), never from the command line, where it would land in '
                         'your shell history and the process list.') from None
    if st.st_mode & 0o077:
        sys.stderr.write('warning: %s is readable by other users of this computer; it holds a '
                         'wallet root (chmod 600 it, or pipe it on stdin with "-")\n' % path)
    with open(path) as f:
        return f.read()


def root_from_text(text, passphrase=None, seed_type='bip39'):
    """A root from an xprv/tprv, or from a mnemonic (+ passphrase): BIP39 by default,
    `seed_type='electrum'` for an Electrum-format seed. Which one must be said, not guessed: a
    phrase can pass both checks, and the two give different roots. Comment lines (#) and blank
    lines are ignored."""
    lines = [ln.strip() for ln in text.splitlines()
             if ln.strip() and not ln.strip().startswith('#')]
    if not lines:
        raise Bip85Error('no mnemonic or xprv found')
    body = ' '.join(lines)
    if body.startswith(('xprv', 'tprv')):
        return Root.from_xprv(body)
    if body.startswith(('xpub', 'tpub', 'zpub', 'ypub', 'vpub')):
        raise Bip85Error('that is a PUBLIC key: a vault seed needs the root private key or the '
                         'mnemonic')
    if passphrase is None:
        passphrase = os.environ.get(PASSPHRASE_ENV, '')
    if seed_type == 'electrum':
        return root_from_electrum_seed(body, passphrase)
    try:
        return Root.from_mnemonic(body, passphrase)
    except Bip85Error:
        if electrum_seed_type(body):
            raise Bip85Error('these words are not a valid BIP39 mnemonic, but they are an '
                             'Electrum seed: add --seed-type electrum') from None
        raise
