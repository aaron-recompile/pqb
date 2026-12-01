"""The locking script: what you fund.

A `Lock` is a construction version (pqb.versions) plus a seed. The seed is the entire spending
authority (every HORS preimage, ladder preimage, menu scalar and the ECDSA co-signature key
derive from it), so the two are stored separately.

There is no address. The script is a bare legacy scriptPubKey of about 4.7 kB: too big for P2SH's
520-byte push, and FindAndDelete does not exist in segwit. A bare output that size breaks relay
policy, so the funding transaction goes in miner-direct too.
"""
import hashlib
import json
import os
import re
import secrets
import stat

from .configs import get as get_config
from .errors import PublicSeed, VaultError

SEED_BYTES = 32

#: lock.json's format. 2 records the construction version; 1 (before versions) is refused.
LOCK_FORMAT = 2

#: The one chain on which pqb will fund an elided script (Core's spelling, util/chaintype.cpp).
REGTEST = 'regtest'


class Lock:
    """A built locking script.  Immutable once built."""

    def __init__(self, config, seed, res, public_seed_ok=False):
        self.config = config
        self.seed = seed
        self._res = res
        self._public_seed_ok = public_seed_ok

    @classmethod
    def new(cls, config=None, seed=None, _elide=False, version=None):
        """Build a lock with fresh key material, at `version` (default: the latest).

        `seed=None` means "generate one" here, unlike the research generator, whose default is
        the frozen public constant. `_elide` is for the test suite only (see `build`).
        """
        if config is None or isinstance(config, str):
            config = get_config(config, version)
        seed = seed if seed is not None else secrets.token_bytes(SEED_BYTES)
        if len(seed) < SEED_BYTES:
            raise ValueError('a seed needs at least %d bytes of entropy' % SEED_BYTES)
        return cls.build(config, seed, _elide=_elide)

    @classmethod
    def build(cls, config, seed, _allow_public_seed=False, _elide=False, version=None):
        """Build a lock at a given seed. `seed=None` reproduces the frozen research artefact.

        `_elide` stubs the puzzle stages out, as the research artefacts did. Only reproduction
        and the test suite use it; `assert_fundable` refuses such a script outside regtest."""
        from . import _research  # noqa: F401
        import l1gen
        if config is None or isinstance(config, str):
            config = get_config(config, version)
        elif version is not None and config.version != version:
            raise VaultError('config is %s but version=%r' % (config.label, version))
        if seed is None and not _allow_public_seed:
            raise PublicSeed(
                'seed=None builds the frozen research artefact, whose HORS preimages are printed '
                'in _research/l1gen.py. Use Lock.new(config) for a real lock, or pass '
                '_allow_public_seed=True if you are reproducing a published script.')
        gen = {'l1': l1gen}[config.generator]
        kw = config.build_kwargs(seed)
        if not _elide:
            kw['real_puzzles'] = True
        res = gen.build(**kw)
        return cls(config, seed, res, public_seed_ok=(seed is None))

    @classmethod
    def reproduce(cls, config=None, version=None):
        """The published artefact: frozen seed, public preimages. Never fund it."""
        return cls.build(config, None, _allow_public_seed=True, _elide=True, version=version)

    @property
    def version(self):
        """The construction version this lock was built with ('v1', ...)."""
        return self.config.version

    @property
    def script(self):
        return self._res['script']

    @property
    def scriptpubkey_hex(self):
        return self._res['script'].hex()

    @property
    def sha256(self):
        return hashlib.sha256(self._res['script']).hexdigest()

    @property
    def manifest(self):
        return self._res['manifest']

    @property
    def cosig_pubkey(self):
        """The owner's 33-byte compressed ECDSA public key. Public, but only from spend time:
        the script itself carries just its HASH160."""
        return self._res['cosig']['pk']

    @property
    def cosig_hash160(self):
        return self._res['cosig']['h160']

    def assert_cosig_matches(self):
        """The co-signature key this seed derives is the one the script commits to.

        Checked against the script bytes, not the generator's bookkeeping: a mismatch means the
        vault can never be spent, and finding that out after a paid grind wastes the rental."""
        import l1gen
        h = hashlib.new('ripemd160', hashlib.sha256(self.cosig_pubkey).digest()).digest()
        toks = l1gen.parse_script(self.script)
        want = [0x76, 0xa9, None, 0x88, 0xad]
        got = toks[3:8]
        if (len(got) != 5 or any(w is not None and t[1] != w for w, t in zip(want, got))
                or got[2][2] != h):
            raise VaultError('the co-signature key derived from this seed does not match the '
                             'HASH160 in the script. Do not grind or sign: this vault cannot be '
                             'spent with this seed.')
        return True

    opcodes = property(lambda self: self._res['manifest']['model_ops'])
    peak_stack = property(lambda self: self._res['manifest']['model_peak_stack'])

    @property
    def puzzles_elided(self):
        """True when the hash-to-DER puzzles are stubbed out (a research artefact or a test
        rehearsal). Anti-replay is absent, so it is never funded outside regtest."""
        return bool(self._res['manifest']['elided'])

    @property
    def elided_sites(self):
        return list(self._res['manifest']['elided'])

    @property
    def seed_fingerprint(self):
        if self.seed is None:
            return 'PUBLIC-RESEARCH-SEED'
        return hashlib.sha256(b'pqb/seed-fingerprint|' + self.seed).hexdigest()[:16]

    def assert_fundable(self, network):
        """Refuse a funding target that cannot safely hold money.

        Fails closed: an elided script is allowed on exactly one network name, never a denylist
        (Core spells mainnet `main`, which a denylist of 'mainnet' would let through).
        """
        if self.seed is None:
            raise PublicSeed(
                'this lock uses the frozen research seed: its preimages are public and anyone can '
                'spend it. Never fund it. Build with `Lock.new(config)`.')
        if self.puzzles_elided and network != REGTEST:
            raise VaultError(
                'refusing to fund an ELIDED script on %r. The %d hash-to-DER puzzle stages are '
                'stubbed with OP_2DROP / OP_DROP, so anti-replay is absent and a published spend '
                'can be replayed with different table entries. Elided scripts are allowed on '
                '%r and nowhere else, and pqb itself never builds one: `pqb new` makes the real '
                'script.'
                % (network, len(self.elided_sites), REGTEST))

    def public_record(self):
        """Everything about this lock that is safe to publish."""
        return {
            'pqb_format': LOCK_FORMAT,
            'config': self.config.tag,
            'version': self.config.version,
            'generator': self.config.generator,
            'seed_fingerprint': self.seed_fingerprint,
            'scriptpubkey': self.scriptpubkey_hex,
            'script_sha256': self.sha256,
            'script_bytes': len(self.script),
            'opcodes': self.opcodes,
            'peak_stack': self.peak_stack,
            'puzzles_elided': self.puzzles_elided,
            'real_puzzles': not self.puzzles_elided,
            'elided_sites': self.elided_sites,
            'scriptsig_items': len(self._res['slots']),
            'cosig_pubkey_hash160': self.cosig_hash160.hex(),
            'reproduces_published_artefact': self.seed is None,
        }

    def save(self, directory):
        """Write the seed, then the public record, both fsynced, seed at 0600. The public record
        names a scriptPubKey someone might fund, so it must not exist before its seed.
        """
        os.makedirs(directory, exist_ok=True)
        if self.seed is not None:
            path = os.path.join(directory, 'seed.key')
            # O_EXCL: never truncate an existing seed; it may be the only copy for a funded vault
            try:
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                             stat.S_IRUSR | stat.S_IWUSR)
            except FileExistsError:
                raise VaultError('%s already exists. Refusing to overwrite a seed: it may be the '
                                 'only copy of the key to a funded vault. Move it away, or '
                                 'restore it with `pqb init --seed-file %s` into an empty '
                                 'directory.' % (path, path))
            with os.fdopen(fd, 'w') as f:
                f.write('# pqb seed -- THIS IS THE ENTIRE SPENDING AUTHORITY FOR %s.\n'
                        '# Every HORS preimage, ladder preimage, menu scalar and the ECDSA\n'
                        '# co-signature key derive from it.\n'
                        '# Lose it and the bitcoin is unspendable. Leak it and it is stolen.\n'
                        '# There is no passphrase and no recovery. Keep it offline.\n'
                        '%s\n' % (self.sha256[:16], self.seed.hex()))
                f.flush()
                os.fsync(f.fileno())
        with open(os.path.join(directory, 'lock.json'), 'w') as f:
            json.dump(self.public_record(), f, indent=1)
            f.write('\n')
            f.flush()
            os.fsync(f.fileno())
        _fsync_dir(directory)
        return directory

    @classmethod
    def load(cls, directory):
        lp = os.path.join(directory, 'lock.json')
        if not os.path.isfile(lp):
            raise VaultError('no lock.json in %s -- run `pqb new` first' % directory)
        with open(lp) as f:
            rec = json.load(f)
        seed = _read_seed(directory)
        if seed is None and not rec.get('reproduces_published_artefact'):
            # otherwise the research artefact is rebuilt instead and the check below misleads
            raise VaultError(
                'no seed for the lock in %s: no seed.key there, and neither $PQB_SEED nor '
                '$PQB_SEED_FILE names one. Put the seed back (or point $PQB_SEED_FILE at it).'
                % directory)
        if is_legacy_record(rec):
            raise VaultError(
                'the lock in %s was made by an earlier pqb release (lock.json format %s), and '
                'this pqb cannot rebuild that script. Use the pqb release that created the '
                'vault to spend it.' % (directory, rec.get('pqb_format', 1)))
        cfg = get_config(rec['config'], rec['version'])
        lock = cls.build(cfg, seed, _allow_public_seed=(seed is None),
                         _elide=not rec.get('real_puzzles'))
        if lock.scriptpubkey_hex != rec['scriptpubkey']:
            raise VaultError(
                'the seed in %s does not rebuild the recorded scriptPubKey (%s... expected, %s... '
                'rebuilt). The vault is inconsistent; do not fund or spend it.'
                % (directory, rec['script_sha256'][:16], lock.sha256[:16]))
        return lock


def is_legacy_record(rec):
    """True for a lock.json written before construction versions: this pqb cannot rebuild its
    script (only `deposit address | status | refund` still work on such a vault)."""
    return rec.get('pqb_format', 1) < 2 or not rec.get('version')


def read_seed(directory):
    """The vault's seed through the same path `Lock.load` uses ($PQB_SEED, $PQB_SEED_FILE or
    seed.key), or None."""
    return _read_seed(directory)


def _fsync_dir(directory):
    """Make the directory entries durable, not just the file contents."""
    fd = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(fd)
    except OSError:
        pass                                    # not supported everywhere; the files are synced
    finally:
        os.close(fd)


def read_seed_file(path):
    """(seed, owner) from a seed file. `owner` is the 16-hex script prefix a pqb seed.key
    names in its header ("... SPENDING AUTHORITY FOR <owner>."), or None for a bare hex file."""
    owner = None
    body = []
    with open(path) as f:
        for ln in f:
            ln = ln.strip()
            if not ln:
                continue
            if ln.startswith('#'):
                m = re.search(r'SPENDING AUTHORITY FOR ([0-9a-f]{16})\b', ln)
                if m:
                    owner = m.group(1)
                continue
            body.append(ln)
    if not body:
        raise VaultError('%s contains no seed' % path)
    return bytes.fromhex(body[0]), owner


def _read_seed(directory):
    env = os.environ.get('PQB_SEED')
    if env:
        return bytes.fromhex(env.strip())
    env_path = os.environ.get('PQB_SEED_FILE')
    path = env_path or os.path.join(directory, 'seed.key')
    if not os.path.isfile(path):
        if env_path:
            raise VaultError('$PQB_SEED_FILE names %s, which is not a file' % env_path)
        return None
    with open(path) as f:
        body = [ln.strip() for ln in f if ln.strip() and not ln.strip().startswith('#')]
    if not body:
        return None
    mode = stat.S_IMODE(os.stat(path).st_mode)
    if mode & (stat.S_IRGRP | stat.S_IROTH):
        raise VaultError('%s is group/world readable (mode %o). chmod 600 it.' % (path, mode))
    return bytes.fromhex(body[0])
