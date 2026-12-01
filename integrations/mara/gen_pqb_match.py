#!/usr/bin/env python3
"""Regenerate (or --check) the VERSIONS table in pqb_match.py from the pqb library.

For each version in pqb.versions it builds locks from fresh random seeds (discarded), checks that
they differ only in their 20-byte pushes, and derives (script length, skeleton, scriptSig items).

    python3 gen_pqb_match.py            # add lines for new versions
    python3 gen_pqb_match.py --check    # exit 1 if pqb_match.py differs from the library

PQB_SRC overrides where the pqb package is (default ../../pqb/src from this file).
"""
import os
import re
import secrets
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
TARGET = os.path.join(HERE, 'pqb_match.py')
sys.path.insert(0, HERE)
sys.path.insert(0, os.environ.get('PQB_SRC') or os.path.join(HERE, '..', '..', 'pqb', 'src'))
import pqb_match  # noqa: E402


def derive(vid, seeds=4):
    from pqb.lock import Lock
    locks = [Lock.new('PQB', seed=secrets.token_bytes(32), version=vid) for _ in range(seeds)]
    entries = {(len(L.script), pqb_match.skeleton(L.script), len(L.manifest['slots']))
               for L in locks}
    for column in zip(*(pqb_match._ops(L.script) for L in locks)):
        if column[0][0] in range(0x4c, 0x4f) or (len(set(column)) > 1) != (column[0][0] == 20):
            raise SystemExit('%s: a lock differs in more than its 20-byte pushes' % vid)
    if len(entries) != 1 or any(L.puzzles_elided for L in locks):
        raise SystemExit('%s: lock shape depends on the seed: %r' % (vid, entries))
    return entries.pop()


def derive_all():
    from pqb import versions
    return {vid: derive(vid) for vid in versions.ids()}


def main():
    derived, current = derive_all(), pqb_match.VERSIONS
    if '--check' in sys.argv:
        bad = {v for v in set(derived) | set(current) if derived.get(v) != current.get(v)}
        print('pqb_match.py %s' % ('is out of date: %s' % sorted(bad) if bad else 'is current'))
        return 1 if bad else 0
    for vid in set(derived) & set(current):
        if derived[vid] != current[vid]:
            raise SystemExit('%s changed, but a shipped version never changes' % vid)
    table = {**current, **derived}
    lines = ''.join("    %r: (%d, %r, %d),\n" % ((v,) + e) for v, e in table.items())
    text = open(TARGET).read()
    text = re.sub(r"(VERSIONS = \{\n)(?:    .*\n)*(\})", lambda m: m[1] + lines + m[2], text, 1)
    open(TARGET, 'w').write(text)
    print('wrote %s' % sorted(derived))
    return 0


if __name__ == '__main__':
    sys.exit(main())
