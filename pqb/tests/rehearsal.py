"""Test-suite rehearsals: vaults whose puzzle stages are elided.

pqb builds only the real script. Spending it needs the 2^46 grind, about 8 RTX 4090-hours,
which no test can run, so the end-to-end tests rehearse on a script with the puzzle stages
stubbed out at identical size and shape: everything else (FindAndDelete binding, key recovery,
HORS, the menus, the co-signature) is real and checked by Bitcoin Core. `Lock.assert_fundable`
refuses such a script anywhere but regtest. None of this is part of pqb or installed with it.

    python3 tests/rehearsal.py [pqb arguments] [--accept-partial-solves]

is `pqb` with `init` building an elided script; with `--accept-partial-solves`, `grind export`
and `sign` also build on partial solves. The JS integration tests use it the same way.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'src'))

from pqb import cli  # noqa: E402
from pqb.lock import Lock  # noqa: E402
from pqb.vault import Vault  # noqa: E402

PARTIAL = '--accept-partial-solves'


def lock(config='PQB', seed=None):
    """An elided lock: a fresh seed unless one is given."""
    return Lock.new(config, seed=seed, _elide=True)


def build(config, seed):
    """An elided lock at exactly `seed` (no length check, as `Lock.build`)."""
    return Lock.build(config, seed, _elide=True)


def vault(path, config='PQB', seed=None, **kw):
    """An elided vault, fundable on regtest only."""
    return Vault.init(path, config, seed=seed, _elide=True, **kw)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    partial = PARTIAL in argv
    argv = [x for x in argv if x != PARTIAL]
    return cli.main(argv, _test_overrides={'_elide': True, 'accept_partial_solves': partial})


if __name__ == '__main__':
    sys.exit(main())
