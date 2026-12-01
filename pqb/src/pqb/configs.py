"""The published construction. pqb ships one scheme (PQB) in one or more VERSIONS.

Numbers come from data/published.json, written by tools/freeze_published.py, keyed by version.
Which versions exist, and what each one changes, is pqb.versions.
"""
import functools
import json
import os

from . import versions as _versions
from .errors import ConfigError

_DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'data', 'published.json')

#: The scheme's name in lock.json, the PSBT config tag and grind packets.
TAG = 'PQB'

#: The version new locks get unless one is asked for.
LATEST = _versions.LATEST

DEFAULT = TAG


class Config:
    """One version of the published construction.  Immutable; all state lives in the Lock built
    from it."""

    def __init__(self, raw):
        self._raw = raw

    def __repr__(self):
        return '<Config %s %s: %s>' % (self.tag, self.version, self.role)

    tag = property(lambda self: self._raw['tag'])
    #: The construction version ('v1', ...): see pqb.versions.
    version = property(lambda self: self._raw['version'])
    #: How people see it: 'PQB'.
    label = property(lambda self: self._raw['label'])
    #: Canonical name, accepted wherever a configuration is named: 'PQB-v1'.
    id = property(lambda self: '%s-%s' % (self.tag, self.version))
    research_row = property(lambda self: self._raw['research_row'])
    summary = property(lambda self: self._raw['summary'])
    is_latest = property(lambda self: self.version == LATEST)
    role = property(lambda self: self._raw['role'])
    why = property(lambda self: self._raw['why'])
    generator = property(lambda self: self._raw['generator'])

    trusted_setup = property(lambda self: self._raw['trusted_setup'])

    rounds = property(lambda self: self._raw['rounds'])
    t = property(lambda self: list(self._raw['t']))
    n = property(lambda self: self._raw['n'])
    gadget = property(lambda self: self._raw['gadget'])
    stages = property(lambda self: list(self._raw['stages']))
    depth_guard = property(lambda self: self._raw['depth_guard'])

    #: True when puzzle stages end in `OP_CHECKSIG OP_DROP` rather than `OP_CHECKSIGVERIFY`.
    #: Cheaper; leans on NULLFAIL (a relay policy rule, not a consensus rule) to stop a forger
    #: leaving false on the stack.
    nullfail_dependence = property(lambda self: self._raw['nullfail_dependence'])

    script = property(lambda self: dict(self._raw['script']))
    security = property(lambda self: dict(self._raw['security'] or {}))
    cost = property(lambda self: dict(self._raw['cost'] or {}))
    exposure = property(lambda self: dict(self._raw['exposure'] or {}))

    @property
    def menu_widths(self):
        return [s['menu_K'] for s in self.stages]

    @property
    def frozen_sha256(self):
        """sha256 of the scriptPubKey built with the frozen research seed (not a seeded lock's)."""
        return self._raw['script']['sha256']

    def build_kwargs(self, seed=None):
        """Generator kwargs for the shipped row. `seed=None` reproduces the frozen artefact."""
        from . import _research  # noqa: F401
        import n1_rows as NR
        ver = _versions.get(self.version)
        row = {r[0]: r for r in NR.ROWS}[ver.research_row]
        kw = NR.kwargs(row[4], row[5])
        kw.update(ver.script_options)
        if seed is not None:
            kw['seed'] = seed
        return kw

    def as_dict(self):
        return json.loads(json.dumps(self._raw))


@functools.lru_cache(maxsize=1)
def _table():
    with open(_DATA) as f:
        return json.load(f)


def assumptions():
    """Pricing and consensus assumptions behind every cost number pqb prints."""
    return dict(_table()['assumptions'])


def get(tag=None, version=None):
    """The construction `tag` (which must name PQB) at `version` ('v1', ...; default: latest).

    `tag` may carry the version itself, 'PQB-v1' or 'PQB/v1', as the CLI's positional accepts.
    """
    if tag is not None:
        name, _sep, tv = str(tag).replace('/', '-').partition('-')
        if name.lower() != TAG.lower():
            raise ConfigError('no configuration %r. pqb ships one: %s (versions %s).'
                              % (tag, TAG, ', '.join(_versions.ids())))
        if tv:
            if version is not None and _versions.get(tv).id != _versions.get(version).id:
                raise ConfigError('%r and --version %s disagree' % (tag, version))
            version = tv
    vid = _versions.get(version).id
    rows = _table()['versions']
    if vid not in rows:
        raise ConfigError('version %s is in pqb.versions but not in published.json: run '
                          'tools/freeze_published.py' % vid)
    return Config(rows[vid])


def all_configs():
    """Every version pqb ships, oldest first."""
    return [get(None, v) for v in _versions.ids()]


def latest():
    return get()
