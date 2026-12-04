"""The grinder on this Mac's own GPU: the Metal port of the CUDA grinder, for Apple silicon.

`grinder/metal/` in the repository is a drop-in for `grinder/grind.cu`: the same problem files,
flags, stdout records and hits format, so every hit goes through the same re-derivation
(`gpu.HitChecker`) as a rented card's. pqb builds it with the Xcode command-line tools the first
time it is needed and keeps the binary in ~/.cache/pqb/grinder/ (`$PQB_GRINDER_CACHE`), keyed by a
digest of the sources, like the CUDA binary. Before it grinds, the binary passes the same
known-answer self-test a rented box runs (`fleet.grinder_kat`).
"""
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time

from . import fleet as _fleet
from . import gpu as _gpu
from . import grinderbin as _bin
from . import gpus as _gpus
from .errors import PqbError

METAL_ENV = 'PQB_METAL_GRINDER'          # the grinder/metal/ sources, outside a checkout
SOURCE_FILES = ('Makefile', 'grind.mm', 'field.metal', 'inv.metal', 'sha.metal', 'kernels.metal')
BENCH_SECONDS = 8

# Steady-state trials/s of this grinder per Apple GPU, (pin, round0, round1), measured with
# `pqb grind local --bench`. A GPU not listed is measured the first time an estimate needs it,
# and every local run's own rates are kept (`learn`).
MEASURED = {
    'Apple M1 Pro': (2.40e8, 2.93e8, 1.68e8),      # 14-core GPU, 2026-11-17
    'Apple M2 Pro': (2.80e8, 3.26e8, 2.07e8),      # 16-core GPU, 2026-12-04
}


def supported():
    return sys.platform == 'darwin' and platform.machine() == 'arm64'


def require():
    """Raises PqbError unless this machine can run the Metal grinder."""
    if supported():
        return
    raise PqbError('grinding locally needs an Apple-silicon Mac (the grinder runs on its GPU '
                   'through Metal); this is %s %s. Rent NVIDIA GPUs instead: `pqb spend` without '
                   '--local, or `pqb cloud grind`.' % (platform.system() or sys.platform,
                                                       platform.machine() or '?'))


def default_dir():
    """$PQB_METAL_GRINDER, else grinder/metal/ in the repository, else None."""
    if os.environ.get(METAL_ENV):
        return os.environ[METAL_ENV]
    cuda = _fleet.default_grinder_dir()
    cand = os.path.join(cuda, 'metal') if cuda else None
    if cand and os.path.isfile(os.path.join(cand, 'kernels.metal')):
        return cand
    return None


def sources(path):
    """{name: bytes} of the Metal grinder in `path`."""
    if not path or not os.path.isdir(path):
        raise PqbError('no Metal grinder sources: point $%s at the repository\'s grinder/metal/ '
                       'directory' % METAL_ENV)
    out = {}
    for name in SOURCE_FILES:
        p = os.path.join(path, name)
        if not os.path.isfile(p):
            raise PqbError('%s has no %s' % (path, name))
        with open(p, 'rb') as f:
            out[name] = f.read()
    return out


def _cache_dir(digest):
    return os.path.join(_bin.cache_root(), '%s-metal' % digest[:32])


def cached(srcs):
    """The path of a binary an earlier build cached for these sources, if it is intact."""
    d = _cache_dir(_bin.source_digest(srcs))
    try:
        with open(os.path.join(d, 'meta.json')) as f:
            meta = json.load(f)
        with open(os.path.join(d, 'grind'), 'rb') as f:
            data = f.read()
    except (OSError, ValueError):
        return None
    if meta.get('sha256') != hashlib.sha256(data).hexdigest():
        return None
    return os.path.join(d, 'grind')


def build(srcs, log=None):
    """Compile the host program (clang++, Metal framework) into the cache. Returns its path."""
    require()
    if not shutil.which('make') or subprocess.run(['xcrun', '--find', 'clang++'],
                                                  capture_output=True).returncode != 0:
        raise PqbError('building the Metal grinder needs the Xcode command-line tools: run '
                       '`xcode-select --install`, then try again')
    digest = _bin.source_digest(srcs)
    with tempfile.TemporaryDirectory() as d:
        for name, body in srcs.items():
            with open(os.path.join(d, name), 'wb') as f:
                f.write(body)
        if log:
            log('building the Metal grinder (about 10 s, once)')
        p = subprocess.run(['make', '-C', d, 'BUILD=%s' % os.path.join(d, 'build'),
                            'CXX=clang++'], capture_output=True, text=True)
        if p.returncode != 0:
            raise PqbError('the Metal grinder did not build:\n%s' % (p.stderr or p.stdout)[-2000:])
        with open(os.path.join(d, 'build', 'grind'), 'rb') as f:
            data = f.read()
    out = _cache_dir(digest)
    os.makedirs(out, exist_ok=True)
    tmp = os.path.join(out, 'grind.tmp')
    with open(tmp, 'wb') as f:
        f.write(data)
    os.chmod(tmp, 0o755)
    os.replace(tmp, os.path.join(out, 'grind'))
    with open(os.path.join(out, 'meta.json'), 'w') as f:
        json.dump({'sha256': hashlib.sha256(data).hexdigest(), 'sources': digest,
                   'built': time.strftime('%Y-%m-%d %H:%M:%S')}, f)
    return os.path.join(out, 'grind')


def binary(path=None, log=None):
    """A ready Metal grinder binary for the sources in `path` (default: `default_dir()`): the
    cached one, else built now."""
    require()
    srcs = sources(path or default_dir())
    return cached(srcs) or build(srcs, log)


def device(exe):
    """The GPU's name as Metal reports it, e.g. 'Apple M1 Pro'."""
    p = subprocess.run([exe, '--info'], capture_output=True, text=True, timeout=60)
    for ln in p.stdout.splitlines():
        if ln.startswith('@device'):
            return json.loads(ln[len('@device'):])['name']
    raise PqbError('the Metal grinder found no GPU: %s' % (p.stderr.strip() or p.stdout.strip()))


# ---------------------------------------------------------------------------------- self-test
def self_test(exe, timeout=60):
    """The known-answer test a rented box passes before it gets work (`fleet.grinder_kat`): each
    round kernel on a fixed public problem over a fixed prefix range, whose exact set of gate
    hits pqb computes. Raises PqbError unless the binary reports exactly those."""
    kats = _fleet.grinder_kat()
    raw = []
    with tempfile.TemporaryDirectory() as d:
        for name, body in _fleet.kat_files(kats).items():
            os.makedirs(os.path.join(d, os.path.dirname(name)), exist_ok=True)
            with open(os.path.join(d, name), 'wb') as f:
                f.write(body)
        for k, kat in enumerate(kats):
            kd = os.path.join(d, 'kat%d' % k)
            done = os.path.join(kd, 'd.txt')
            with open(os.path.join(kd, 'log.txt'), 'w') as lf:
                p = subprocess.Popen([exe, '--problem', os.path.join(kd, 'P.json'), '--hits',
                                      os.path.join(kd, 'h.txt'), '--seconds', str(timeout),
                                      '--queue', os.path.join(kd, 'q.txt'), '--done', done],
                                     stdout=lf, stderr=subprocess.STDOUT)
                try:
                    end = time.time() + timeout + 10
                    while p.poll() is None and time.time() < end:
                        if os.path.isfile(done):
                            with open(done) as f:
                                if any(ln.split()[1:] == [str(kat['hi'])] for ln in f):
                                    break
                        time.sleep(0.1)
                finally:
                    _stop(p)
            raw.append('== kat %d 0' % k)
            if os.path.isfile(os.path.join(kd, 'h.txt')):
                with open(os.path.join(kd, 'h.txt')) as f:
                    raw += [ln.rstrip('\n') for ln in f]
            raw.append('== log %d 0' % k)
            with open(os.path.join(kd, 'log.txt')) as f:
                raw.append(f.read()[-300:].replace('\n', ' '))
    raw.append('== END')
    _fleet.check_kat(kats, 1, ('\n'.join(raw) + '\n').encode())
    return True


def _stop(p, wait=5.0):
    """Stop a grinder process: SIGTERM, then SIGKILL."""
    if p.poll() is not None:
        return
    p.terminate()
    try:
        p.wait(wait)
    except subprocess.TimeoutExpired:
        p.kill()
        p.wait()


# ---------------------------------------------------------------------------------- rates
def _rates_path():
    return os.path.join(_bin.cache_root(), 'metal-rates.json')


def _load_rates():
    try:
        with open(_rates_path()) as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def learn(device_name, track, rate):
    """Keep a measured rate (trials/s) for this GPU and track: later estimates use it."""
    if not device_name or track not in _gpus.TRACKS or not rate or rate <= 0:
        return
    data = _load_rates()
    data.setdefault(device_name, {})[track] = float(rate)
    try:
        os.makedirs(os.path.dirname(_rates_path()), exist_ok=True)
        tmp = _rates_path() + '.tmp'
        with open(tmp, 'w') as f:
            json.dump(data, f, indent=1)
        os.replace(tmp, _rates_path())
    except OSError:
        pass


def known_rates(device_name):
    """{track: trials/s} for this GPU from earlier measurements and the table, or None."""
    base = MEASURED.get(device_name)
    got = dict(zip(_gpus.TRACKS, base)) if base else {}
    got.update({t: r for t, r in _load_rates().get(device_name, {}).items()
                if t in _gpus.TRACKS and r and r > 0})
    return got if len(got) == len(_gpus.TRACKS) else None


def bench(exe, seconds=BENCH_SECONDS, log=None):
    """Steady-state trials/s per track on this GPU, on a throwaway lock's real packets.
    Returns ({track: rate}, device name). Every rate is also kept (`learn`)."""
    from .cloudcli import _synthetic_packets
    _lock, packets = _synthetic_packets(list(_gpus.TRACKS))
    out = {}
    with tempfile.TemporaryDirectory() as d:
        args = [exe, '--bench', str(seconds)]
        for p in packets:
            prob = _gpu.problem_from_packet(p)
            args += ['--problem', _gpu.write_problem(prob, os.path.join(d, '%s.json'
                                                                        % prob['track']))]
        if log:
            log('measuring this GPU: %d s per track' % seconds)
        p = subprocess.run(args, capture_output=True, text=True,
                           timeout=len(packets) * (seconds + 120))
        if p.returncode != 0:
            raise PqbError('the Metal grinder\'s benchmark failed: %s' % p.stderr.strip()[-500:])
        name = None
        for ln in p.stdout.splitlines():
            if ln.startswith('@bench'):
                rec = json.loads(ln[len('@bench'):])
                out[rec['track']] = float(rec['tries_per_s'])
                name = rec.get('device')
    for t, r in out.items():
        learn(name, t, r)
    return out, name


def rates(exe, log=None):
    """({track: trials/s}, device name, where the figures come from) for this GPU: measured
    before, else measured now."""
    name = device(exe)
    got = known_rates(name)
    if got:
        return got, name, 'measured on this GPU model'
    got, name = bench(exe, log=log)
    return got, name, 'measured just now'
