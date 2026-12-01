"""pqb's home directory: $PQB_HOME, default ~/.pqb (0700).

    ~/.pqb/seed              the master seed: one line of 64 hex characters (32 random bytes), 0600
    ~/.pqb/vaults/<name>/    one vault each, in the usual vault format
    ~/.pqb/current           the name of the vault `pqb new` made last (the default)

The master seed is a BIP32 root seed. Vault #i's seed is BIP85 child #i of that root, bound to
its script and network (`bip85.vault_seed`), exactly as `init --bip85` derives one from a wallet.
So `pqb restore` and `pqb vaults scan` rebuild every vault from the one file.

`--vault X` names a vault in ~/.pqb/vaults, or, when X contains a path separator or is an
existing directory, the vault folder at that path. Nothing here prints the seed.
"""
import json
import os
import re
import secrets
import stat
import sys

from .errors import PqbError

HOME_ENV = 'PQB_HOME'
VAULT_ENV = 'PQB_VAULT'
SEED = 'seed'
VAULTS = 'vaults'
#: The name of the vault `pqb new` made last: the one used when no --vault is given.
CURRENT = 'current'
#: The vault a pre-home pqb used when no --vault was given (in the working directory).
LEGACY_DEFAULT = 'pqvault'
#: Marks a vault derived from the home seed in its origin.json (the derivation itself is BIP85).
HOME_ROOT = 'pqb-home'
_NAME = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$')
_HEX64 = re.compile(r'^[0-9a-f]{64}$')


def home():
    return os.path.abspath(os.path.expanduser(os.environ.get(HOME_ENV) or '~/.pqb'))


def vaults_dir():
    return os.path.join(home(), VAULTS)


def seed_path():
    return os.path.join(home(), SEED)


def shown(path):
    """`path` with the home directory spelled ~, for messages."""
    h = os.path.expanduser('~')
    return '~' + path[len(h):] if path == h or path.startswith(h + os.sep) else path


def ensure_dirs():
    for d in (home(), vaults_dir()):
        os.makedirs(d, mode=0o700, exist_ok=True)
        try:
            os.chmod(d, 0o700)
        except OSError:
            pass


def ensure_seed():
    """Create the master seed if there is none. True if it was created now."""
    ensure_dirs()
    p = seed_path()
    if os.path.exists(p):
        read_seed()                       # refuse a malformed one now, not at the next restore
        return False
    data = secrets.token_bytes(32).hex() + '\n'
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, stat.S_IRUSR | stat.S_IWUSR)
    with os.fdopen(fd, 'w') as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    return True


def has_seed():
    return os.path.isfile(seed_path())


def read_seed():
    """The 32-byte master seed. Never echoes the file's content in an error."""
    p = seed_path()
    if not os.path.isfile(p):
        raise PqbError('no master seed at %s. `pqb new` creates one; to recover vaults, put your '
                       'backup of that file back there (one line of hex, chmod 600).' % shown(p))
    st = os.stat(p)
    if st.st_mode & 0o077:
        sys.stderr.write('warning: %s is readable by other users of this computer (chmod 600 it)\n'
                         % shown(p))
    with open(p) as f:
        text = f.read().strip().lower()
    if not _HEX64.match(text):
        raise PqbError('%s is not one line of 64 hex characters' % shown(p))
    return bytes.fromhex(text)


def root():
    """The BIP32 root the master seed makes."""
    from .bip85 import Root
    return Root.from_seed(read_seed())


# ---------------------------------------------------------------------------------- vaults
def check_name(name):
    if not _NAME.match(name or ''):
        raise PqbError('a vault name is letters, digits, ".", "_" and "-" (got %r)' % name)
    return name


def is_path(arg):
    seps = [os.sep] + ([os.altsep] if os.altsep else [])
    return any(s in arg for s in seps) or arg.startswith(('~', '.')) or os.path.isdir(arg)


def vault_path(arg):
    """A --vault argument as a directory: a path as given, or a name in ~/.pqb/vaults."""
    if is_path(arg):
        return os.path.abspath(os.path.expanduser(arg))
    return os.path.join(vaults_dir(), check_name(arg))


def names():
    """The vaults in ~/.pqb/vaults, by name."""
    d = vaults_dir()
    if not os.path.isdir(d):
        return []
    return sorted(n for n in os.listdir(d) if os.path.isfile(os.path.join(d, n, 'lock.json')))


def _read(path, name):
    try:
        with open(os.path.join(path, name)) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def network_of(path):
    """The network a vault folder records (its seed's origin, its funding or its deposit
    address), or None. Reads no secret."""
    for name in ('origin.json', 'funding.json', 'deposit.json'):
        net = (_read(path, name) or {}).get('network')
        if net:
            return net
    return None


def origin_of(path):
    return _read(path, 'origin.json')


def summary(path):
    """A vault folder at a glance, from its files alone (offline; no seed read)."""
    from .vault import FUNDING, GRIND, MARKER, RESTORED, SPEND
    has = lambda name: os.path.exists(os.path.join(path, name))     # noqa: E731
    journal = os.path.join(path, 'journal.jsonl')
    events = []
    if os.path.isfile(journal):
        with open(journal) as f:
            events = [json.loads(ln).get('event') for ln in f if ln.strip()]
    funding = _read(path, FUNDING) or {}
    if has(MARKER) or 'broadcast' in events:
        state = 'spent (withdrawal sent)'
    elif has(RESTORED):
        state = 'restored: run `pqb restore-unlock`'
    elif has(SPEND):
        state = 'signed, not broadcast'
    elif funding:
        state = ('grinding' if has(os.path.join(GRIND, 'stage0.packet.json')) else 'funded') + \
            ('' if funding.get('confirmed', True) else ' (unconfirmed)')
    elif has('deposit.json'):
        state = 'waiting for a deposit'
    else:
        state = 'new'
    o = origin_of(path) or {}
    return {'path': path, 'network': network_of(path), 'state': state,
            'amount': funding.get('amount'), 'index': o.get('index'),
            'home_seed': o.get('root') == HOME_ROOT}


def next_index(fingerprint, network):
    """One past the highest index of this root and network among the local vaults."""
    used = [-1]
    for n in names():
        o = origin_of(os.path.join(vaults_dir(), n)) or {}
        if o.get('root_fingerprint') == fingerprint and o.get('network') == network \
                and isinstance(o.get('index'), int):
            used.append(o['index'])
    return max(used) + 1


def find_index(fingerprint, network, index):
    """The local vault folder holding this root's index on this network, or None."""
    for n in names():
        p = os.path.join(vaults_dir(), n)
        o = origin_of(p) or {}
        if (o.get('root_fingerprint'), o.get('network'), o.get('index')) == \
                (fingerprint, network, index):
            return p
    return None


def current():
    """The name in ~/.pqb/current, if it still names a vault, else None."""
    try:
        with open(os.path.join(home(), CURRENT)) as f:
            name = f.read().strip()
    except OSError:
        return None
    return name if _NAME.match(name) and name in names() else None


def set_current(name):
    ensure_dirs()
    tmp = os.path.join(home(), CURRENT + '.tmp')
    with open(tmp, 'w') as f:
        f.write(check_name(name) + '\n')
    os.replace(tmp, os.path.join(home(), CURRENT))


def default_vault():
    """The vault to use when none is named: the one `pqb new` made last, or the only one in
    ~/.pqb/vaults (else ./pqvault, where an older pqb put it). Raises if there is none, or
    several and no current one."""
    have = names()
    cur = current()
    if cur:
        return os.path.join(vaults_dir(), cur)
    if len(have) == 1:
        return os.path.join(vaults_dir(), have[0])
    if not have:
        if os.path.isfile(os.path.join(LEGACY_DEFAULT, 'lock.json')):
            return os.path.abspath(LEGACY_DEFAULT)
        raise PqbError('no vault yet: `pqb new` makes one (or give --vault DIR)')
    raise PqbError('%d vaults in %s: say which with --vault NAME (%s). `pqb list` shows them.'
                   % (len(have), shown(vaults_dir()), ', '.join(have)))
