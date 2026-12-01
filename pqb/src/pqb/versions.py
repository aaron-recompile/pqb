"""Construction versions: the single source of truth for which PQB scripts pqb can build.

The construction keeps improving (a byte here, a scriptSig item there). Each improvement that
changes the locking script is a new VERSION. A version is fixed forever once a lock has been
built from it: its script, its seed derivation and its published numbers never change, so a
vault records the version it was built with and is always rebuilt from that.

    VERSIONS   every version pqb can build, oldest first
    LATEST     what `pqb init`, `Lock.new`, the comparison numbers and the whitepaper use

Adding a version:

  1. give the upstream generator (exp/r4l1/l1gen.py) an option for the change, re-vendor it
     (tools/vendor.py), and keep its default at the old behaviour so older versions rebuild;
  2. append a `Version` below, with the new options, and point LATEST at it;
  3. re-freeze: `python3 tools/freeze_published.py` (published.json is keyed by version);
  4. port the option to @pqb/core (js/src/l1gen.ts), then `make js-vectors` and
     `npm run templates` in explorer/ (the explorer then detects and decodes both versions).

The version id is part of the BIP85 seed binding (bip85.vault_seed), so one wallet index never
yields the same one-time secrets under two versions.
"""
from collections import namedtuple

from .errors import ConfigError


class Version(namedtuple('Version', 'id research_row script_options label summary')):
    """One construction.

    id              'v1', 'v2', ...: recorded in lock.json, grind packets, PSBTs and the
                    BIP85 seed binding
    research_row    the row of the vendored research table it is built from (n1_rows.ROWS)
    script_options  generator kwargs layered on that row
    label           how people see it ('PQB': user-facing text never names a version)
    summary         one line: what this construction is
    """
    __slots__ = ()


VERSIONS = (
    Version(
        id='v1',
        research_row='R5c',
        # The ECDSA co-signature; the pinning stage in gate-last order with its unread DER-only
        # result left on the stack; 160-bit round-0 HORS secrets; an empty pubkey (OP_0) in each
        # DER-only puzzle tail instead of a 33-byte one (-99 script bytes: the digest's random
        # hashtype byte already fails STRICTENC before Core looks at the pubkey); and r = 1 in
        # the pinning menu (-32 scriptSig bytes); and a script that ends in the last round's
        # OP_CHECKMULTISIG, whose result is the final stack top VerifyScript reads, instead of
        # OP_CHECKMULTISIGVERIFY OP_1 (-1 script byte, same opcodes, same spends accepted). The
        # last three were suggested by Robin Linus. And the pick2 HORS table: each entry is a
        # dummy signature then its commitment with no stride-3 filler, selected by
        # <i> ROLL DUP PICK <pre> ROLL <rung> EQUALVERIFY ROLL (same 7 charged opcodes; PICK copies
        # the commitment EQUALVERIFY binds, the ROLL consumes the signature under it; sound
        # because no 20-byte push and no item under the table parses as strict DER, which the
        # generator asserts), and no sentinel under the three menu commitment tables (-112
        # script bytes together, peak stack 417 -> 307).
        script_options={'cosig': 'p2pkh', 'pin_gate_last': True, 'pin_keep_false': True,
                        'hors_secret_bytes': 20, 'der_pk33': False, 'pin_r1': True,
                        'tail_cms': True, 'gadget': 'pick2', 'no_msent': True},
        label='PQB',
        summary='the ECDSA co-signature, OP_0 puzzle-tail pubkeys, r = 1 in the pinning menu, '
                'a final OP_CHECKMULTISIG, a PICK+ROLL HORS table and no menu sentinels',
    ),
)

LATEST = VERSIONS[-1].id

_BY_ID = {v.id: v for v in VERSIONS}
assert len(_BY_ID) == len(VERSIONS), 'version ids must be unique'


def ids():
    """Every version id, oldest first."""
    return [v.id for v in VERSIONS]


def get(vid=None):
    """The version named `vid` ('v1', or 'V1'); the latest when None."""
    if vid is None:
        return _BY_ID[LATEST]
    v = _BY_ID.get(str(vid).lower())
    if v is None:
        raise ConfigError('no construction version %r. pqb builds: %s (latest %s).'
                          % (vid, ', '.join(ids()), LATEST))
    return v
