"""Vendored research code, copied from the seven-round tree.

Importing this package puts this directory and `_vendor/` (Bitcoin Core's Python test framework)
on `sys.path` so the modules can still `import l1gen` by bare name. That makes `l1gen`,
`pqgen`, `n1_rows`, `test_framework` and friends importable as top-level names for the life of
the process; it is also what lets `pqb regress` reproduce the frozen artefacts
byte-for-byte. Re-derive with `python3 tools/vendor.py --from <research-tree> --check`.
See PROVENANCE.md.
"""
import os
import sys

RESEARCH_DIR = os.path.dirname(os.path.abspath(__file__))
CORE_FRAMEWORK_DIR = os.path.join(RESEARCH_DIR, '_vendor')

for _p in (RESEARCH_DIR, CORE_FRAMEWORK_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

__all__ = ['RESEARCH_DIR', 'CORE_FRAMEWORK_DIR']
