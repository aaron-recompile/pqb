"""`pqb grind local`: the whole grind on this Mac's GPU, no rented GPUs.

The same stage flow as `pqb cloud grind` (fleet.next_stage, fleet.RoundLedger, fleet.repin,
fleet.write_solution), with one local Metal grinder in place of a fleet of boxes:

- every stage in order, each to a full solution verified from the vault's own scalars;
- the pinning stage searches at random (its ~2^61 space is never exhausted);
- a round searches each subset of its space once, highest prefix ranks first, and is credited
  batch by batch once that batch's hits are checked; when all of it is searched without a
  solution, the pinning is abandoned and the grind starts over from stage 0 (a re-pin);
- every GPU hit is re-derived here (gpu.HitChecker) before it counts: a hit that does not
  reproduce stops the run;
- Ctrl-C stops the grinder; the round's credited ranges are saved in the same file the cloud
  driver keeps (<grind dir>/cloud/ledger-*.json), so the next run, local or cloud, resumes there.
"""
import fcntl
import json
import math
import os
import shutil
import subprocess
import time

from . import fleet as _fleet
from . import gpu as _gpu
from . import grind as _grind
from . import metal as _metal
from .errors import GrindError, PqbError

POLL_S = 0.25
STATUS_S = 60.0
LOCAL_DIR = 'local'
FOREVER_S = 10 ** 7                   # the grinder's own deadline: stopped by pqb long before
RESTART_S = 6 * 3600.0                # a fresh grinder process (and output files) this often


class StageOutcome:
    SOLVED, EXHAUSTED, TIME = 'solved', 'exhausted', 'time'


def _dur(s):
    s = int(s)
    if s >= 86400:
        return '%dd%02dh' % (s // 86400, s // 3600 % 24)
    return '%dh%02dm' % (s // 3600, s // 60 % 60) if s >= 3600 else '%dm%02ds' % (s // 60, s % 60)


def expected_hours(lock, rates, from_stage=0, coverage=0.0):
    """Expected wall-clock hours on a GPU with these per-track rates (trials/s), re-pins
    included: the cloud model in this GPU's own hours."""
    return _fleet.expected_hours(_fleet.stage_models(lock, rates=rates), from_stage, coverage)


def _solved(run_, partial):
    ck = run_.checker
    if partial:
        return ck.best is not None and (ck.best_full or ck.best.der_bytes >= partial)
    return ck.best_full


class _Tail:
    """New complete lines of a file another process appends to."""

    def __init__(self, path):
        self.path, self.off = path, 0

    def lines(self):
        try:
            with open(self.path, 'rb') as f:
                f.seek(self.off)
                data = f.read()
        except OSError:
            return []
        cut = data.rfind(b'\n') + 1
        self.off += cut
        return [ln for ln in data[:cut].decode('utf-8', 'replace').splitlines() if ln.strip()]


def grind_stage(run_, exe, sdir, partial=None, deadline=None, log=print, status_s=STATUS_S,
                cloud_dir=None, restart_s=None):
    """Run the Metal grinder on one stage until it is solved, its round is exhausted, or
    `deadline` (time.time()). Returns (outcome, z-blocks searched, steady trials/s or None).

    The grinder is restarted every `restart_s`, so its output files stay small over a run of
    days (the pin starts again at a fresh random point; a round gets what is not yet credited)."""
    os.makedirs(sdir, exist_ok=True)
    pj = _gpu.write_problem(run_.prob, os.path.join(sdir, 'P.json'))
    led = run_.ledger
    total = 0
    while True:
        if led is not None and led.exhausted():
            return StageOutcome.EXHAUSTED, total, None
        until = time.time() + (restart_s or RESTART_S)
        outcome, z, rate = _launch(run_, exe, sdir, pj, partial,
                                   until if deadline is None else min(until, deadline),
                                   log, status_s, cloud_dir)
        total += z
        if outcome != StageOutcome.TIME or (deadline is not None and time.time() >= deadline):
            return outcome, total, rate
        if led is not None:
            led.release(0)                 # its uncredited chunks: queued again on the restart


def _launch(run_, exe, sdir, pj, partial, until, log, status_s, cloud_dir):
    hits_p, out_p, err_p = (os.path.join(sdir, n) for n in ('hits.txt', 'out.txt', 'err.txt'))
    led = run_.ledger
    cmd = [exe, '--problem', pj, '--hits', hits_p, '--seconds', str(FOREVER_S)]
    if led is not None:
        ranges = led.dispense(0, 0, float('inf'))       # every chunk not yet credited, cheap first
        qp = os.path.join(sdir, 'q.txt')
        with open(qp, 'w') as f:
            f.write(''.join('%d %d\n' % r for r in ranges))
        cmd += ['--queue', qp]
    for p in (hits_p, out_p):
        if os.path.exists(p):
            os.remove(p)
    hits, out = _Tail(hits_p), _Tail(out_p)
    st = {'z': 0, 'z_steady': 0, 't_steady': None}

    def pump():
        """Check every new hit, credit every new batch. Returns SOLVED, EXHAUSTED or None."""
        # stdout before hits: a batch's hits are flushed before its @batch line, so every hit of
        # a batch read here is in the hits file by the time it is read below
        recs = out.lines()
        for ln in hits.lines():
            try:
                run_.checker.check(ln)
            except GrindError as e:
                raise PqbError('the Metal grinder and pqb disagree, so nothing it found can be '
                               'trusted: %s' % e) from None
        if _solved(run_, partial):
            return StageOutcome.SOLVED
        for ln in recs:
            if ln.startswith('@lost'):
                raise PqbError('the Metal grinder lost a batch (%s); run again' % ln)
            if not ln.startswith('@batch'):
                continue
            rec = json.loads(ln[len('@batch'):])
            st['z'] += rec['z']
            if st['t_steady'] is None:
                st['t_steady'] = time.time()           # the first batch warms up
            else:
                st['z_steady'] += rec['z']
            if led is not None:
                led.record(0, 0, rec['lo'], rec['hi'])
                led.credit(rec['lo'], rec['hi'])
        if led is not None and led.exhausted():
            return StageOutcome.EXHAUSTED
        return None

    def rate():
        return _rate(run_, st['z_steady'], st['t_steady'])

    last_status = last_save = time.time()
    with open(out_p, 'w') as fo, open(err_p, 'w') as fe:
        proc = subprocess.Popen(cmd, stdout=fo, stderr=fe)
    try:
        while True:
            exited = proc.poll() is not None              # then one last read of what it wrote
            got = pump()
            if got:
                return got, st['z'], rate()
            now = time.time()
            if cloud_dir and led is not None and now - last_save >= _fleet.LEDGER_SAVE_S:
                _fleet.save_ledger(cloud_dir, run_)
                last_save = now
            if exited:
                with open(err_p) as f:
                    err = f.read().strip()
                raise PqbError('the Metal grinder stopped (exit %s): %s'
                               % (proc.returncode, err[-800:] or 'no message'))
            if now >= until:
                _metal._stop(proc)
                got = pump()                              # what it finished before it stopped
                return got or StageOutcome.TIME, st['z'], rate()
            if now - last_status >= status_s:
                last_status = now
                log(_status(run_, rate(), partial))
            time.sleep(POLL_S)
    finally:
        _metal._stop(proc)
        if cloud_dir and led is not None:
            _fleet.save_ledger(cloud_dir, run_)


def _rate(run_, z, t0):
    if t0 is None or z <= 0 or time.time() - t0 < 1.0:
        return None
    return z * run_.tries_per_z / (time.time() - t0)


def _status(run_, rate, partial):
    ck = run_.checker
    parts = ['stage %d %s' % (run_.stage, run_.prob['track'])]
    if rate:
        parts.append('%.2fG/s' % (rate / 1e9))
    if run_.ledger is not None:
        parts.append('%.2f%% of space searched' % (100 * run_.ledger.coverage()))
    elif rate and run_.model is not None and not partial:
        parts.append('~%s per expected solve' % _dur(1.0 / run_.model.p / rate))
    parts.append('%s hits verified, best %d DER B' % (format(ck.checked, ','),
                                                      ck.best.der_bytes if ck.best else 0))
    parts.append(_dur(time.time() - run_.started))
    return ' | '.join(parts)


def run(lock, directory, exe, rates=None, partial=None, stop_after=None, seconds=None,
        log=print, vault=None, device=None, status_s=STATUS_S):
    """Grind every remaining stage of `lock` in `directory` on this Mac's GPU.

    Returns a report: {'outcome': 'solved' | 'already solved' | 'stopped after stage N' |
    'time', 'stages': [...], 'repins': n}. Ctrl-C propagates (KeyboardInterrupt) after the
    grinder is stopped and a round's progress is saved."""
    report = {'outcome': None, 'stages': [], 'repins': 0}
    models = _fleet.stage_models(lock, rates=rates)
    deadline = time.time() + seconds if seconds else None
    cloud_dir = os.path.join(directory, 'cloud')
    full = not partial
    stage, packet = _fleet.next_stage(lock, directory, require_full=full)
    if stage is None:
        report['outcome'] = 'already solved'
        return report
    os.makedirs(cloud_dir, exist_ok=True)
    lockf = open(os.path.join(cloud_dir, 'fleet.lock'), 'a+')   # the lock `pqb cloud` takes too
    try:
        fcntl.flock(lockf, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        lockf.close()
        raise PqbError('another pqb grind (local or cloud) is using %s: let it finish, or stop '
                       'it first' % directory) from None
    awake = _fleet.keep_awake()
    try:
        with _fleet._Signals():
            while stage is not None:
                run_ = _fleet.StageRun(packet, models[stage])
                log('stage %d (%s): search space %s, %d tries per z-block'
                    % (stage, run_.prob['track'], _fleet._grind_space(packet), run_.tries_per_z))
                if run_.ledger is not None:
                    _fleet.resume_ledger(cloud_dir, run_, log)
                sdir = os.path.join(directory, LOCAL_DIR, 's%d-%s' % (stage, packet.digest[:16]))
                outcome, z, rate = grind_stage(run_, exe, sdir, partial=partial, deadline=deadline,
                                               log=log, status_s=status_s, cloud_dir=cloud_dir)
                # a round's rate changes along its queue (high ranks first are cheaper), so only
                # the pin's is kept from a run; `grind local --bench` measures all three
                if rate and full and run_.ledger is None:
                    _metal.learn(device, run_.prob['track'], rate)
                rec = {'stage': stage, 'track': run_.prob['track'], 'outcome': outcome,
                       'seconds': round(time.time() - run_.started, 1),
                       'searched': z * run_.tries_per_z, 'hits_checked': run_.checker.checked,
                       'best_der_bytes': run_.checker.best.der_bytes if run_.checker.best else 0,
                       'rate': round(rate) if rate else None,
                       'coverage': run_.ledger.coverage() if run_.ledger is not None else None}
                report['stages'].append(rec)
                if outcome == StageOutcome.TIME:
                    report['outcome'] = 'time'
                    return report
                if outcome == StageOutcome.EXHAUSTED:
                    why = ('searched all %s subsets of its space, each once, without a solution: '
                           'this pinning has none here' % format(run_.ledger.space, ','))
                    dest = _fleet.repin(directory, stage, why)
                    _fleet.drop_ledger(cloud_dir, run_)
                    report['repins'] += 1
                    log('stage %d: %s. Its solutions moved to %s' % (stage, why, dest))
                    if vault is not None:
                        vault.record('local-repin', stage=stage)
                else:
                    _write(run_, lock, directory, z, partial, log)
                    _fleet.drop_ledger(cloud_dir, run_)
                    if vault is not None:
                        vault.record('local-solved', stage=stage, partial=partial or None,
                                     gpu_hits=run_.checker.checked,
                                     seconds=round(time.time() - run_.started))
                shutil.rmtree(sdir, ignore_errors=True)
                if outcome == StageOutcome.SOLVED and stop_after is not None and \
                        stage >= stop_after:
                    report['outcome'] = 'stopped after stage %d' % stage
                    return report
                stage, packet = _fleet.next_stage(lock, directory, require_full=full)
    finally:
        if awake is not None:
            awake.terminate()
        fcntl.flock(lockf, fcntl.LOCK_UN)
        lockf.close()
    report['outcome'] = 'solved'
    return report


def _write(run_, lock, directory, z, partial, log):
    searched = z * run_.tries_per_z
    if run_.checker.best_full:
        _path, out = _fleet.write_solution(run_, lock, directory, searched,
                                           by='this Mac\'s GPU (Metal)')
        log('stage %d SOLVED in %s: digest %s..., verified from the vault'
            % (run_.stage, _dur(time.time() - run_.started), out['digest'][:16]))
        return
    best = run_.checker.best
    path = _grind.stage_files(directory, run_.stage)[1]
    _grind.write_result(path, run_.packet, best, int(searched), time.time() - run_.started,
                        note='partial solve, %d DER bytes: %d GPU gate hits from this Mac\'s GPU '
                             '(Metal), every one re-derived locally'
                             % (best.der_bytes, run_.checker.checked))
    log('stage %d: partial solve (%d DER bytes) in %s'
        % (run_.stage, best.der_bytes, _dur(time.time() - run_.started)))


# ---------------------------------------------------------------------------------- the CLI
def cmd_local(a):
    from .cli import head, kv, say, wrap
    from .vault import Vault
    _metal.require()
    if getattr(a, 'bench', None):
        return _cmd_bench(a)
    v = Vault.open(a.vault)
    v.assert_not_broadcast('grind')
    lock, d = v.lock, v.grind_dir
    partial = a.partial
    if partial is not None and not 1 <= partial <= 6:
        raise PqbError('--partial takes 1 to 6 bytes of DER structure')
    stage, packet = _fleet.next_stage(lock, d, require_full=not partial)
    if stage is None:
        from .seedcli import vault_flag
        say('every stage already has a verified solution.')
        say('  pqb %ssign' % vault_flag(v.path))
        return 0
    exe = _metal.binary(log=lambda m: kv('grinder', m))
    rates, name, source = _metal.rates(exe, log=lambda m: kv('', m))
    cov = _fleet.saved_coverage(d, packet)
    head('Grinding %s from stage %d on this Mac\'s GPU' % (lock.sha256[:16], stage))
    kv('GPU', '%s: %s per second pin, %s round 0, %s round 1 (%s)' % (
        name, _g(rates['pin']), _g(rates['round0']), _g(rates['round1']), source))
    if partial:
        kv('target', '%d bytes of DER structure per stage, a pipeline check: a partial solve '
                     'cannot spend this vault' % partial)
    elif not lock.puzzles_elided:
        h = expected_hours(lock, rates, stage, cov)
        kv('expected time', '%s, re-pins included (%.1f RTX 4090-hours of work)'
           % (_dur(h * 3600), _fleet.expected_hours(_fleet.stage_models(lock), stage, cov)))
    if cov:
        kv('resuming', '%.1f%% of stage %d\'s space was searched by an earlier run'
           % (100 * cov, stage))
    wrap('Every hit is re-derived here before it counts. Ctrl-C stops; run the same command '
         'again to continue (solved stages and a round\'s searched part are kept).', '  ')
    kv('self-test', 'running')
    _metal.self_test(exe)
    kv('self-test', 'passed: the known answers of both round kernels')
    head('Running')
    t0 = time.time()
    try:
        rep = run(lock, d, exe, rates=rates, partial=partial, stop_after=a.stop_after,
                  seconds=a.seconds, log=lambda m: say('  ' + m), vault=v, device=name)
    except KeyboardInterrupt:
        say('')
        say('  stopped. Run the same command again to continue from here.')
        return 130
    head('Done' if rep['outcome'] in ('solved', 'already solved') else 'Stopped')
    kv('outcome', rep['outcome'])
    kv('wall time', _dur(time.time() - t0))
    if rep['repins']:
        kv('re-pins', rep['repins'])
    for s in rep['stages']:
        kv('stage %d %s' % (s['stage'], s['track']), '%s in %s, %s hits verified, best %d DER B%s'
           % (s['outcome'], _dur(s['seconds']), format(s['hits_checked'], ','),
              s['best_der_bytes'], ', %s/s' % _g(s['rate']) if s['rate'] else ''))
    if rep['outcome'] == 'solved' and not partial and not getattr(a, '_in_spend', False):
        from .seedcli import vault_flag
        head('Next')
        say('  pqb %sspend        signs and broadcasts (or `pqb %ssign`, then `pqb %sbroadcast`)'
            % ((vault_flag(v.path),) * 3))
    return 0 if rep['outcome'] in ('solved', 'already solved') or \
        rep['outcome'].startswith('stopped after') else 2


def _g(rate):
    return '%.2fG' % (rate / 1e9) if rate >= 1e9 else '%.0fM' % (rate / 1e6)


def _cmd_bench(a):
    from .cli import head, kv
    from .lock import Lock
    from .configs import DEFAULT
    exe = _metal.binary(log=lambda m: kv('grinder', m))
    got, name = _metal.bench(exe, seconds=a.bench)
    head('This GPU: %s' % name)
    ref = _fleet.REFERENCE_RATE
    for t in ('pin', 'round0', 'round1'):
        kv(t, '%s trials/s (an RTX 4090 does %s: %.1fx)' % (_g(got[t]), _g(ref[t]),
                                                            ref[t] / got[t]))
    lock = Lock.new(DEFAULT)
    h = expected_hours(lock, got)
    kv('a whole spend', '%s on this GPU, re-pins included (%.1f RTX 4090-hours of work)'
       % (_dur(h * 3600), _fleet.expected_hours(_fleet.stage_models(lock))))
    return 0


def spend_estimate(lock, from_stage=0, coverage=0.0, log=None):
    """(hours on this Mac's GPU, GPU name) for the rest of the grind, or None if this machine
    cannot grind locally. Builds and measures what it must."""
    exe = _metal.binary(log=log)
    rates, name, _source = _metal.rates(exe, log=log)
    if lock.puzzles_elided:
        return None, name
    h = expected_hours(lock, rates, from_stage, coverage)
    return (h if math.isfinite(h) else None), name
