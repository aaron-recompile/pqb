"""Where "Bitcoin Core says so" comes from. pqb never says "verified" without naming the oracle.
In descending authority:

  1. A real node accepting the spend into a block (`pqb node up`).
  2. Core, linked: `sxlab` and `t03lab` expose Core's own VerifyScript, SignatureHash,
     FindAndDelete and GetOp behind JSON on stdin. The package includes these for macOS
     (Apple silicon and Intel) and Linux (x86_64 and ARM). `PQB_SXLAB` and `PQB_T03LAB`
     replace them with a binary you built (`lab/build.sh`).
  3. Python: Core's test framework for the sighash plus a re-implementation of GetOp. Enough to
     build a spend, but not a consensus check; pqb will not broadcast on it alone.

`pqb doctor` reports which you have and cross-checks them.
"""
import json
import os
import platform
import subprocess

from .errors import OracleUnavailable

CONSENSUS_FLAGS = ['P2SH', 'DERSIG', 'NULLDUMMY', 'CHECKLOCKTIMEVERIFY',
                   'CHECKSEQUENCEVERIFY', 'WITNESS', 'TAPROOT']

_OP_16 = 0x60
_CMS = (0xae, 0xaf)


def core_opcount(script):
    """Core's static opcode count (interpreter.cpp): every opcode above OP_16, plus
    OP_CHECKMULTISIG(VERIFY)'s key count when it is a small literal."""
    import l1gen
    nonpush, surcharge, dynamic, hist = 0, 0, False, {}
    last = None
    for _off, op, _data, _ln in l1gen.parse_script(script):
        if op > _OP_16:
            nonpush += 1
            hist[l1gen.OPNAME.get(op, hex(op))] = hist.get(l1gen.OPNAME.get(op, hex(op)), 0) + 1
        if op in _CMS:
            if last is not None and 0x51 <= last <= 0x60:
                surcharge += last - 0x50
            else:
                dynamic = True
        last = op
    return {'size': len(script), 'nonpush_static': nonpush,
            'checkmultisig_key_surcharge': surcharge, 'dynamic_keycount_present': dynamic,
            'total_opcount': nonpush + surcharge, 'hist': hist}


def python_legacy_sighash(tx_hex, script_code, n_in, hashtype):
    """The legacy signature hash from Core's Python test framework, in `uint256::GetHex()`
    (byte-reversed) spelling, as the linked oracle returns it."""
    from test_framework.messages import tx_from_hex
    from test_framework.script import CScript, LegacySignatureHash
    tx = tx_from_hex(tx_hex)
    digest, err = LegacySignatureHash(CScript(script_code), tx, n_in, hashtype)
    if err:
        raise OracleUnavailable('legacy sighash failed: %s' % err)
    return digest[::-1].hex()


def platform_tag(system=None, machine=None):
    """The directory name under lab/prebuilt/ for this machine."""
    system = (system if system is not None else platform.system()).lower()
    machine = (machine if machine is not None else platform.machine()).lower()
    if machine in ('amd64', 'x86_64'):
        machine = 'x86_64'
    elif machine in ('arm64', 'aarch64'):
        machine = 'arm64' if system == 'darwin' else 'aarch64'
    return '%s-%s' % (system, machine)


def _usable(path):
    if path and os.path.isfile(path) and os.access(path, os.X_OK):
        return path
    return None


def describe_path(path, origin):
    if origin == 'environment' and not path:
        return 'set, but not an executable'
    if not path:
        return 'not included'
    where = {'included': 'included', 'environment': 'your build', 'local': 'built locally'}
    return '%s (%s)' % (path, where.get(origin, 'found'))


def bundled_core_revision(research_dir):
    path = os.path.join(research_dir, 'lab', 'prebuilt', 'SOURCE')
    if not os.path.isfile(path):
        return None
    with open(path) as f:
        line = f.readline().strip()
    return line or None


def locate_binary(name, env_var, research_dir, tag=None):
    """Where one checker program comes from.

    An explicit environment variable is that file and nothing else: a path that is not an
    executable does not fall through to the included copy. Otherwise the binary shipped for
    this machine wins, then one written next to the sources by `lab/build.sh`.
    """
    override = os.environ.get(env_var)
    if override:
        return _usable(override), 'environment'
    bundled = _usable(os.path.join(research_dir, 'lab', 'prebuilt', tag or platform_tag(), name))
    if bundled:
        return bundled, 'included'
    local = _usable(os.path.join(research_dir, 'lab', name))
    if local:
        return local, 'local'
    return None, None


class Oracle:
    """A consensus oracle.  Use `Oracle.detect()`."""

    def __init__(self, sxlab=None, t03lab=None, sxlab_origin=None, t03lab_origin=None):
        self.sxlab_path = sxlab
        self.t03lab_path = t03lab
        self.sxlab_origin = sxlab_origin
        self.t03lab_origin = t03lab_origin
        self.level = 'core-linked' if (sxlab and t03lab) else 'python'

    @classmethod
    def detect(cls):
        from . import _research
        sx, so = locate_binary('sxlab', 'PQB_SXLAB', _research.RESEARCH_DIR)
        tx, to = locate_binary('t03lab', 'PQB_T03LAB', _research.RESEARCH_DIR)
        return cls(sx, tx, so, to)

    @property
    def can_verify_script(self):
        return self.sxlab_path is not None

    @property
    def describe(self):
        if self.level == 'core-linked':
            return "Bitcoin Core's own VerifyScript/SignatureHash/FindAndDelete/GetOp"
        return ("Bitcoin Core's Python test framework for the sighash, plus a re-implementation of "
                "its opcode walk. NOT a consensus check -- there is no VerifyScript here")

    def _run(self, binary, job):
        r = subprocess.run([binary], input=json.dumps(job), capture_output=True, text=True)
        try:
            return json.loads(r.stdout)
        except Exception:
            raise OracleUnavailable('%s did not return JSON: %r %r'
                                    % (binary, r.stdout[:200], r.stderr[:200]))

    def sighash_job(self, job):
        if self.sxlab_path:
            return self._run(self.sxlab_path, job)
        return {'sighash': python_legacy_sighash(job['tx'], bytes.fromhex(job['scriptCode']),
                                                 job['nIn'], job['hashtype']),
                'oracle': 'python'}

    def verify_job(self, job):
        if self.sxlab_path:
            return self._run(self.sxlab_path, job)
        return {'ok': None, 'error': 'no consensus oracle: VerifyScript needs lab/sxlab or a node',
                'oracle': 'python'}

    def opcount_job(self, job):
        if self.t03lab_path:
            return self._run(self.t03lab_path, job)
        out = core_opcount(bytes.fromhex(job['script']))
        out['oracle'] = 'python'
        return out

    def sxlab(self, job):
        cmd = job.get('cmd')
        if cmd == 'sighash':
            return self.sighash_job(job)
        if cmd == 'verify':
            return self.verify_job(job)
        if self.sxlab_path:
            return self._run(self.sxlab_path, job)
        raise OracleUnavailable('sxlab command %r needs the linked oracle (lab/build.sh)' % cmd)

    def t03lab(self, job):
        if job.get('cmd') == 'opcount':
            return self.opcount_job(job)
        if self.t03lab_path:
            return self._run(self.t03lab_path, job)
        raise OracleUnavailable('t03lab command %r needs the linked oracle (lab/build.sh)'
                                % job.get('cmd'))

    def install(self):
        """Point the vendored research runners at this oracle by rebinding their module-level
        `sxlab` and `t03lab`, so the research code itself stays byte-for-byte unedited."""
        from . import _research  # noqa: F401
        import l1run
        import m3run
        import m1run
        for mod in (l1run, m3run, m1run):
            mod.sxlab = self.sxlab
            mod.t03lab = self.t03lab
        return self


_ACTIVE = None


def active():
    global _ACTIVE
    if _ACTIVE is None:
        _ACTIVE = Oracle.detect().install()
    return _ACTIVE


def use(oracle):
    global _ACTIVE
    _ACTIVE = oracle.install()
    return _ACTIVE


def cross_check():
    """Diff the Python oracle's sighash and opcode count against the linked one (`pqb doctor`)."""
    from . import _research  # noqa: F401
    from .lock import Lock
    from .configs import get
    import l1run

    o = active()
    if not o.can_verify_script:
        return {'available': False,
                'reason': 'no linked oracle; build it with _research/lab/build.sh <core-tree>'}
    lock = Lock.reproduce(get())
    tx = l1run.make_tx()
    code = lock.script
    job = {'cmd': 'sighash', 'tx': tx.serialize().hex(), 'nIn': 0, 'scriptCode': code.hex(),
           'hashtype': 1, 'amount': 100000, 'sigversion': 'base'}
    core_sh = o._run(o.sxlab_path, job)['sighash']
    py_sh = python_legacy_sighash(job['tx'], code, 0, 1)
    core_oc = o._run(o.t03lab_path, {'cmd': 'opcount', 'script': code.hex()})
    py_oc = core_opcount(code)
    return {
        'available': True,
        'script': 'PQB, %d bytes' % len(code),
        'sighash_match': core_sh == py_sh,
        'sighash_core': core_sh, 'sighash_python': py_sh,
        'opcount_match': (core_oc['total_opcount'] == py_oc['total_opcount']
                          and core_oc['nonpush_static'] == py_oc['nonpush_static']
                          and core_oc['checkmultisig_key_surcharge']
                          == py_oc['checkmultisig_key_surcharge']),
        'opcount_core': core_oc['total_opcount'], 'opcount_python': py_oc['total_opcount'],
    }
