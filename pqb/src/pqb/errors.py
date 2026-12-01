"""Exceptions. `AlreadyBroadcast` and `PublicSeed` are not advisory and have no override flag.
See docs/OPERATING-RULES.md.
"""


class PqbError(Exception):
    """Base class."""


class ConfigError(PqbError):
    """No such configuration, or a configuration used for something it cannot do."""


class VaultError(PqbError):
    """The vault is missing, malformed, or in the wrong state for this command."""


class PublicSeed(PqbError):
    """This lock was built from the frozen research seed, whose preimages are printed in
    `_research/l1gen.py`. Anyone can spend it. Reproduction only; never fund it."""


class AlreadyBroadcast(PqbError):
    """A witness for this script has already been published.

    A second witness reveals a second set of HORS preimages and costs 16 to 19 Grover bits,
    below NIST Category 1. That is a property of the construction, so no flag turns it off."""


class NotVerified(PqbError):
    """Refusing to submit a transaction that has not been checked by a consensus oracle."""


class OracleUnavailable(PqbError):
    """No consensus oracle is reachable.  Run `pqb doctor`."""


class NodeError(PqbError):
    """The bitcoind RPC failed."""


class GrindError(PqbError):
    """A puzzle solution is missing, or the returned work does not verify."""
