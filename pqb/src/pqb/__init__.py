"""Post-quantum Bitcoin spending with no fork.

A spend takes hash preimages and an ECDSA co-signature, under today's mainnet consensus rules.
Unaudited research code: read SECURITY.md before using it with money.
"""
__version__ = '0.1.0'

# Puts vendored research modules on sys.path so `import l1gen` works. See _research/PROVENANCE.md.
from . import _research  # noqa: F401

from . import versions
from .configs import DEFAULT, LATEST, TAG, Config, all_configs, assumptions, get as config
from .errors import (AlreadyBroadcast, ConfigError, GrindError, NodeError, NotVerified,
                     OracleUnavailable, PqbError, PublicSeed, VaultError)
from .lock import Lock
from .node import Node
from .oracle import Oracle
from .spend import Spend
from .vault import Vault

__all__ = [
    '__version__',
    'Config', 'config', 'all_configs', 'assumptions', 'TAG', 'DEFAULT', 'LATEST', 'versions',
    'Lock', 'Spend', 'Vault', 'Node', 'Oracle',
    'PqbError', 'ConfigError', 'VaultError', 'PublicSeed', 'AlreadyBroadcast',
    'NotVerified', 'OracleUnavailable', 'GrindError', 'NodeError',
]
