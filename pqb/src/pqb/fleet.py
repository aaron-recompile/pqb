"""Grind a vault's puzzle stages on rented GPUs.

One process on your machine runs the whole thing. It rents instances on vast.ai, builds the
CUDA grinder (grinder/) on each, and gives every GPU the current stage's *problem*: the
legacy-sighash preimage, the menu as curve points, a digest prefix to report. No seed, no
preimage, no menu scalar and no vault file ever leaves this machine. Each box streams back gate
hits; every one is re-derived here (`gpu.HitChecker`), and a box whose hits do not reproduce,
whose hit count does not match the work it claims, or whose card runs slow is destroyed.

The pinning stage is memoryless: its space (~2^61) is far larger than any search, so every
card draws its own random points and needs no coordination. A round's space is finite and is
searched once, end to end: this process splits it into chunks of lexicographic subset ranks
(`RoundLedger`), hands each GPU a few at a time through a queue file on its box, and credits a
chunk only once the box has reported it done and its hits are in. When a stage has a full
solution the fleet stops, the solution is verified from the vault's own scalars, the next round
is exported, and the same boxes start on it. A round whose whole space has been searched without
a solution holds none, and the spend re-pins.

Nothing waits on the slowest box: stage starts, polls and destroys run on worker threads, and a
tick only collects what has finished. Every instance is destroyed on success, on failure, on Ctrl-C
and at the spend cap. Each run's instances carry a label unique to that run (`pqb-`...), so the
teardown can also find one whose create call failed after vast.ai had rented it; a later run from
the same workdir destroys anything an earlier, killed one recorded and left running, and resumes
the rounds it had searched. `pqb cloud cleanup` finds the rest.
"""
import bisect
import concurrent.futures
import fcntl
import http.client
import io
import itertools
import json
import math
import os
import random
import re
import secrets
import shutil
import signal
import subprocess
import tarfile
import tempfile
import threading
import time

from . import gpu as _gpu
from . import grinderbin as _bin
from . import gpus as _gpus
from . import grind as _grind
from . import rules as _rules
from .errors import GrindError, PqbError
from .vast import LABEL_PREFIX, VastError, ssh_endpoint

# Trials/s of the CUDA grinder on one RTX 4090: the unit every plan and price is quoted in.
REFERENCE_RATE = dict(zip(_gpus.TRACKS, _gpus.MEASURED[_gpus.REFERENCE_MODEL][0]))
REFERENCE_SOURCE = 'grinder/ on one RTX 4090, steady state'
# Per-try solve probability: 24 fixed bits of StrictDER prefix plus the length structure, times
# the SIGHASH_SINGLE filter where rules.filter_needed says the stage needs it (docs/OUTSOURCING.md;
# an OP_0 DER-only tail does not). Verify-form stages also need a recoverable key.
LOG2_P = {False: 45.4259, True: 46.011}
SINGLE_FILTER = 31.0 / 32.0

DEFAULT_IMAGE = _bin.DEFAULT_IMAGE  # -base: the grinder arrives as a binary (grinderbin)
DEFAULT_DISK_GB = 16
REMOTE = 'pq'
GRINDER_ENV = 'PQB_CUDA_GRINDER'
SSH_KEY_ENV = 'PQB_SSH_KEY'
# What renting a box costs before it works, per box of the planned fleet, in hours of its price:
# pull the ~90 MB -base image, SSH, upload the binary, self-test (~1-1.5 min on a healthy box),
# plus the share of boxes that never come up (~20 %, billed until BOOT_TIMEOUT_S) and are
# replaced. Was 0.05 (2-3 min) with a per-box nvcc build; the mainnet run of 2026-11-14 actually
# paid 0.22 h a box ($0.48 of builds and $2.69 of boxes that never came up on a $14.3/h fleet).
BOOT_OVERHEAD_H = 0.04
BOOT_POLL_S = 5.0              # how often a booting box is looked at (one shared listing)
BOOT_TIMEOUT_S = 300           # rent -> SSH answers, with the -base image
BOOT_TIMEOUT_DEVEL_S = 480     # ...with the 4 GB -devel image a box needs to build the grinder
BUILD_TIMEOUT_S = 900
# A box that has not answered SSH this long after renting is likely one of the ~20 % that never
# do: it stops counting toward the fleet's size, so `top_up` rents its replacement now, in
# parallel, rather than after BOOT_TIMEOUT_S. If it does come up the fleet is a box larger.
HEDGE_S = 150.0
# Replacements may cost at most this much more per 4090-hour than the dearest box the plan chose:
# on 2026-11-14 the 47 replacements, taken from a stale list, cost $0.48/4090-h against the plan's
# $0.37, and half the steady-state fleet was replacements.
REPLACE_PREMIUM = 0.10
# ...or this much over the plan's average, whichever is higher: a one-box plan's dearest box is
# its cheapest, and a cap at +10 % on it left a failed test box with no replacement at all.
REPLACE_SLACK = 0.25
REFRESH_S = 120.0              # how often a short fleet asks vast.ai for fresh offers
POLL_S = 15.0
# Once a round's free pool is empty, the last chunks are in flight on a few GPUs: polling faster
# credits them (and spots the round exhausted) sooner, ~4 % of an empty round 0.
TAIL_POLL_S = 5.0
PULL_TIMEOUT_S = 25            # one pull; POLL_S + this stays well under QUEUE_AHEAD_S
PULL_WAIT_S = 10.0             # how long a tick waits for pulls in flight before moving on
START_TIMEOUT_S = 60
REDISPENSE_AFTER = 3           # failed polls in a row before a round box's chunks go to others
EVICT_AFTER = 8                # failed polls in a row before the box is retired
OUTAGE_MIN_BOXES = 3           # most of this many failing at once: our network, not theirs
# ...but not for longer than this while vast.ai's API answers: then it is the boxes, not us
OUTAGE_GRACE_S = 300.0
# A GPU that holds work and has logged no batch for this long (or 3 chunk-times, if longer) has
# lost its grinder (off the bus, the container restarted): the box is retired, its work freed.
STALL_S = 90.0
DESTROY_RETRY_S = 60.0         # a retired box whose destroy failed is tried again this often
TEARDOWN_WAIT_S = 120.0        # how long the teardown waits for vast.ai before giving up
ALIVE_S = 30.0                 # how often a run stamps cloud/alive.json
ALIVE_RECENT_S = 900.0         # a run stamped within this is presumed still running
PROBATION_S = 45.0
MIN_RATE_FRACTION = 0.6        # a card below 60 % of its model's measured rate is a broken host
YIELD_SIGMAS = 6.0
# Rounds: the space is split into this many chunks of ~equal z-blocks (~2.7 s of one RTX 4090 in
# round 0, ~6 s in round 1), and each GPU is kept QUEUE_AHEAD_S of work ahead of what it has done.
# Small chunks keep the tail of an exhausted round short: the last ones finish close together.
CHUNKS = 4096
QUEUE_AHEAD_S = 75.0
LEDGER_SAVE_S = 30.0           # how often a round's credited ranges are written to the workdir

# The grinder is built once, for every architecture pqb rents (grinderbin.nvcc_command), and
# uploaded to each box. Blackwell (sm_120, e.g. RTX 5090) needs CUDA >= 12.8 to build for, so it is
# rented only with such an image (`buildable`).
GENCODE_ARCHS = _bin.GENCODE_ARCHS
BLACKWELL = re.compile(r'RTX 50[0-9]{2}|RTX PRO [0-9]{4}|\bG?B[12]00\b')
BLACKWELL_CUDA = _bin.BLACKWELL_CUDA
image_cuda = _bin.image_cuda
nvcc_command = _bin.nvcc_command


def buildable(gpu_name, image=DEFAULT_IMAGE):
    """Whether the grinder can be built for this vast.ai model with `image` (see GENCODE_ARCHS)."""
    if not BLACKWELL.search(gpu_name or ''):
        return True
    cuda = image_cuda(image)
    return cuda is not None and cuda >= BLACKWELL_CUDA


def p_solve(verify_form=False, single_filter=True):
    """Per-try solve probability. `single_filter` is rules.filter_needed for the stage; it
    defaults to True (fail closed: the slower, filtered figure)."""
    return 2.0 ** -LOG2_P[bool(verify_form)] * (SINGLE_FILTER if single_filter else 1.0)


# ---------------------------------------------------------------------------------- the plan
class StageModel:
    """What one stage costs in RTX 4090-hours, from the lock's geometry and a rate."""

    def __init__(self, stage, track, tries_per_z, space, verify_form, rate, usable=1.0,
                 single_filter=True):
        self.stage, self.track = stage, track
        self.tries_per_z, self.space = tries_per_z, space        # space: None for pinning
        self.single_filter = single_filter
        # usable: share of tries a solution may use
        self.p = p_solve(verify_form, single_filter) * usable
        self.rate = rate                                         # trials/s on one 4090
        self.unit_h = 1.0 / self.p / rate / 3600.0               # hours per expected solve
        self.lam = space * tries_per_z * self.p if space else None  # expected solutions in space

    @property
    def is_round(self):
        return self.space is not None

    @property
    def p_empty(self):
        """Chance that a round's space holds no solution, so searching all of it ends in a
        re-pin (rounds only)."""
        return math.exp(-self.lam)


def stage_models(lock, rates=None):
    rates = dict(REFERENCE_RATE, **(rates or {}))
    out, used = [], 0
    for st in _grind.stages_from_lock(lock):
        if st.is_pinning():
            track, space = 'pin', None
        else:
            track = 'round%d' % (st.index - 1)
            space = math.comb(st.table_n - used, st.t)
            used += st.t
        # every encoding counts unless hybrid-encoded keys are refused, when only 2 of the 3 do
        usable = 1.0 if (st.only_33 or _grind.HYBRID_KEYS_MINEABLE) else 2.0 / 3.0
        out.append(StageModel(st.index, track, st.tries_per_z, space, st.verify_form,
                              rates.get(track, REFERENCE_RATE['round1']), usable=usable,
                              single_filter=_rules.filter_needed(lock, st.index)))
    return out


def _round_terms(lam, covered=0.0):
    """(expected time, P(exhausted)) for the rest of a round searched without replacement.

    Time is in units of 1/p trials, so the whole space is `lam` units. The fleet visits every
    subset exactly once (RoundLedger), and `covered` of the space is already searched without a
    solution. The rest holds K ~ Poisson(mu) solutions, mu = lam (1 - covered), placed at random,
    so the first is found after mu / (K + 1) on average, and an empty space is known to be empty
    after all mu: E = sum_k P(K = k) mu / (k + 1) = 1 - exp(-mu), and P(re-pin) = exp(-mu)."""
    mu = lam * max(0.0, 1.0 - covered)
    f = math.exp(-mu)
    return 1.0 - f, f


def _total_hours(models):
    """Expected 4090-hours for a whole spend from pinning, re-pins included."""
    pin = models[0].unit_h
    num, alive = pin, 1.0
    for m in models[1:]:
        e, f = _round_terms(m.lam)
        num += alive * e * m.unit_h
        alive *= 1 - f
    return num / alive


def expected_hours(models, from_stage=0, coverage=0.0):
    """Expected remaining 4090-hours from `from_stage`, re-pins included.

    `coverage` is the share of `from_stage`'s space already searched without a solution (rounds
    only); each subset is searched once, so that part is sunk and the rest is what is left."""
    total = _total_hours(models)
    if from_stage == 0:
        return total
    x = 0.0
    for m in reversed(models[from_stage:]):
        e, f = _round_terms(m.lam, coverage if m is models[from_stage] else 0.0)
        x = e * m.unit_h + (1 - f) * x + f * total
    return x


def simulate(models, from_stage=0, n=20000, seed=1):
    """Monte Carlo of remaining 4090-hours: sorted samples, for percentiles."""
    rng = random.Random(seed)
    out = []
    for _ in range(n):
        h, s = 0.0, from_stage
        while s < len(models):
            m = models[s]
            if not m.is_round:
                h += rng.expovariate(1.0) * m.unit_h
                s += 1
                continue
            k = _poisson(rng, m.lam)
            if k:            # the first of k uniform points in a space searched once, in order
                h += m.lam * (1.0 - rng.random() ** (1.0 / k)) * m.unit_h
                s += 1
            else:            # searched end to end: nothing there, re-pin
                h += m.lam * m.unit_h
                s = 0
        out.append(h)
    out.sort()
    return out


def _poisson(rng, lam):
    k, p, L = 0, 1.0, math.exp(-lam)
    while True:
        p *= rng.random()
        if p <= L:
            return k
        k += 1


def equiv(o):
    """4090-equivalents of an offer or box (gpus.value_offers sets it; else one per GPU)."""
    return o.get('equiv', o['num_gpus'])


def pick_offers(offers, gpus, max_gpus_per_box=8, slack=0.25):
    """Offers in the order given (cheapest work first) until `gpus` 4090-equivalents, one offer
    per machine. A box that would overshoot by more than `slack` of a 4090 is skipped."""
    chosen, n, machines = [], 0.0, set()
    for o in offers:
        if n >= gpus - 1e-9:
            break
        if o['num_gpus'] > max_gpus_per_box or equiv(o) > gpus - n + slack:
            continue
        if o.get('machine_id') is not None and o['machine_id'] in machines:
            continue
        machines.add(o.get('machine_id'))
        chosen.append(o)
        n += equiv(o)
    # Short, and every box left would overshoot: the cheapest $/h box that closes the gap.
    while n < gpus - slack:
        rest = [o for o in offers if o['num_gpus'] <= max_gpus_per_box and o not in chosen
                and (o.get('machine_id') is None or o['machine_id'] not in machines)]
        if not rest:
            break
        cover = [o for o in rest if equiv(o) >= gpus - n]
        o = min(cover, key=lambda x: x['dph']) if cover else max(rest, key=equiv)
        machines.add(o.get('machine_id'))
        chosen.append(o)
        n += equiv(o)
    return chosen


def fleet_cost(work_h, dph, eq):
    """Expected $ for `work_h` 4090-hours on a fleet billing `dph` with `eq` 4090-equivalents:
    the work at the fleet's price per 4090-hour, plus every box billing through boot and build."""
    return work_h * dph / eq + BOOT_OVERHEAD_H * dph


def fleet_wall_h(work_h, eq):
    return work_h / eq + BOOT_OVERHEAD_H


def cheapest_single(offers, work_h, max_gpus_per_box=8):
    """The one box that would do all the work for the least money, however long it takes."""
    ok = [o for o in offers if o['num_gpus'] <= max_gpus_per_box]
    return min(ok, key=lambda o: fleet_cost(work_h, o['dph'], equiv(o))) if ok else None


def fastest_within(offers, work_h, budget_usd, max_gpus_per_box=8):
    """The most 4090-equivalents whose expected cost stays within `budget_usd`.

    The constraint is sum(dph) * (work_h / sum(eq) + boot) <= budget. In the cheapest-work order
    (`offers` as gpus.value_offers sorts them) the fleet's price per 4090-hour only rises, so
    taking offers in that order and skipping any that would break the budget is the fractional-
    knapsack optimum up to the last box or two."""
    chosen, dph, eq, machines = [], 0.0, 0.0, set()
    for o in offers:
        if o['num_gpus'] > max_gpus_per_box:
            continue
        if o.get('machine_id') is not None and o['machine_id'] in machines:
            continue
        d, e = dph + o['dph'], eq + equiv(o)
        if fleet_cost(work_h, d, e) > budget_usd:
            continue
        machines.add(o.get('machine_id'))
        chosen.append(o)
        dph, eq = d, e
    return chosen


# ---------------------------------------------------------------------------------- transport
# What one box may send back in one command. A box need not run our pull.sh, and an OOM here
# would skip the teardown and leave every box billing until its dead-man switch fires.
MAX_SSH_OUT = 32 * 1024 * 1024


def _read_capped(stream, cap, into):
    """Read `stream` into `into` until it ends or `cap` bytes arrive, then hang up on it."""
    try:
        while len(into) < cap:
            chunk = stream.read(65536)
            if not chunk:
                break
            into += chunk
    except (OSError, ValueError):
        pass
    finally:
        try:
            stream.close()
        except (OSError, ValueError):
            pass


def ssh_control_dir():
    """A directory only this user can enter, for ssh's connection-sharing sockets, or None.

    Short on purpose: a unix socket path is limited to ~104 bytes, and %C alone is 40."""
    d = '/tmp/pqb-ssh-%d' % os.getuid()
    try:
        os.makedirs(d, mode=0o700, exist_ok=True)
        st = os.lstat(d)
        if st.st_uid != os.getuid() or (st.st_mode & 0o077) or not os.path.isdir(d) or \
                os.path.islink(d):
            return None                      # someone else's, or loosened: do without sharing
    except OSError:
        return None
    return d


class SSH:
    """Commands and file uploads over the system `ssh`. Boxes are untrusted: host keys are
    accepted on first use into a per-vault known_hosts file, and only public data is sent.

    Commands to one box share one TCP + SSH session (ControlMaster): a poll costs one round trip,
    not a handshake, which matters with a hundred boxes on three continents."""

    CONTROL_PERSIST_S = 60

    def __init__(self, host, port, key, known_hosts, user='root', control_dir=False):
        self.host, self.port, self.key, self.user = host, port, key, user
        self.known_hosts = known_hosts
        self.control_dir = ssh_control_dir() if control_dir is False else control_dir

    def _base(self, timeout):
        mux = [] if not self.control_dir else [
            '-o', 'ControlMaster=auto', '-o', 'ControlPath=%s/%%C' % self.control_dir,
            '-o', 'ControlPersist=%d' % self.CONTROL_PERSIST_S]
        return ['ssh', '-i', self.key, '-p', str(self.port), '-o', 'BatchMode=yes',
                '-o', 'StrictHostKeyChecking=accept-new',
                '-o', 'UserKnownHostsFile=%s' % self.known_hosts,
                '-o', 'ConnectTimeout=%d' % min(20, timeout), '-o', 'ServerAliveInterval=15',
                '-o', 'ServerAliveCountMax=3'] + mux + [
                '-o', 'LogLevel=ERROR', '%s@%s' % (self.user, self.host)]

    def run(self, cmd, timeout=120, data=None):
        # stdin is a file rather than a pipe, so reading both output pipes under a cap cannot
        # deadlock against a large upload
        with tempfile.TemporaryFile() as stdin:
            if data:
                stdin.write(data)
                stdin.seek(0)
            p = subprocess.Popen(self._base(timeout) + [cmd], stdin=stdin,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            out, err = bytearray(), bytearray()
            pumps = [threading.Thread(target=_read_capped, args=(s, MAX_SSH_OUT, buf), daemon=True)
                     for s, buf in ((p.stdout, out), (p.stderr, err))]
            for t in pumps:
                t.start()
            try:
                code = p.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
                raise PqbError('ssh %s:%d timed out after %ds' % (self.host, self.port, timeout))
            finally:
                for t in pumps:
                    t.join(10)
        if len(out) >= MAX_SSH_OUT or len(err) >= MAX_SSH_OUT:
            raise PqbError('ssh %s:%d sent more than %d bytes for one command: that is not what '
                           'pull.sh produces' % (self.host, self.port, MAX_SSH_OUT))
        if code != 0:
            raise PqbError('ssh %s:%d exit %d: %s' % (
                self.host, self.port, code,
                err.decode('utf-8', 'replace').strip()[-300:]))
        return bytes(out)

    def put(self, files, remote_dir, timeout=120):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode='w:gz') as tar:
            for name, body in sorted(files.items()):
                info = tarfile.TarInfo(name)
                info.size = len(body)
                info.mode = 0o755 if name.endswith('.sh') or name == 'grind' else 0o644
                info.mtime = int(time.time())
                tar.addfile(info, io.BytesIO(body))
        self.run('mkdir -p %s && tar xzf - -C %s' % (remote_dir, remote_dir), timeout=timeout,
                 data=buf.getvalue())


# One grinder per GPU, restarted until the stage directory holds STOP. The grinder truncates its
# hits file on start, so every restart writes a new one, numbered after any already there (a stage
# started twice on one box must not truncate the first start's hits). stdbuf: its @batch lines go
# to a file, which stdio would buffer by the 4 KB, and the yield check compares them with the hits.
# Round stages search exactly the prefix-rank ranges pull.sh and start.sh append to q.GPU.txt, and
# a restart skips what done.GPU.txt records; the pinning stage ignores both.
RUN_SH = b'''#!/bin/sh
# run.sh STAGE_DIR GPU
cd "$1" || exit 1
i=$(ls hits.$2.*.txt 2>/dev/null | wc -l)
while [ ! -f STOP ]; do
  CUDA_VISIBLE_DEVICES=$2 stdbuf -oL ../grind --problem P.json --hits hits.$2.$i.txt \\
      --seconds 3600 --candidate-dir .. --queue q.$2.txt --done done.$2.txt \\
      >> log.$2.txt 2>> err.$2.txt
  i=$((i + 1))
  [ -f STOP ] || sleep 2
done
'''

# Starts a stage in one command: stops whatever else the box was grinding, writes the problem
# (stdin), queues the first round ranges and launches one run.sh per GPU. A script rather than an
# inline command so that `pkill -f run.sh` cannot match the shell running it.
START_SH = b'''#!/bin/sh
# start.sh STAGE_DIR NGPU [GPU LO HI]...   stdin: the stage's P.txt
D=$1; N=$2; shift 2
touch "$HOME/pq/heartbeat"
for d in "$(dirname "$D")"/s*; do [ -d "$d" ] && [ "$d" != "$D" ] && touch "$d/STOP"; done
pkill -f '[r]un[.]sh '; pkill -f '[g]rind --problem'
mkdir -p "$D" && cd "$D" || exit 1
cat > P.txt.part && mv P.txt.part P.txt || exit 1
rm -f STOP
while [ $# -ge 3 ]; do echo "$2 $3" >> "q.$1.txt"; shift 3; done
g=0
while [ "$g" -lt "$N" ]; do
  nohup setsid sh ../run.sh "$PWD" $g > /dev/null 2>&1 < /dev/null &
  g=$((g + 1))
done
echo started
'''

# Reads "name offset" lines on stdin; prints every log/err/queue/hits file's bytes past its offset.
# "Q GPU LO HI" lines on stdin are first appended to that GPU's queue (q.GPU.txt), so the queue
# files it prints show the controller what actually reached the box.
#
# The logs are read before the hits, in a loop of their own whose glob is expanded only after the
# logs are read: the grinder writes and flushes a batch's hits before its @batch line, so every
# batch a pull reports has all its hits in that same pull (a hits file a restarted grinder has just
# opened included). Read the other way round, a pull could carry a batch without its hits, and a
# box looked short of hits it had in fact found.
#
# One pull sends at most PULL_BUDGET bytes (half of it for the logs, the rest, and whatever the
# logs left, for the hits), whatever the backlog: an 8-GPU box unpolled for minutes holds far more
# than one SSH command may carry (MAX_SSH_OUT) in 25 s. A file it cannot send in full gets a
# header with its size, so the controller knows it is behind and catches up over the next polls.
PULL_BUDGET = 4000000
PULL_SH = b'''#!/bin/sh
# pull.sh STAGE_DIR
touch "$HOME/pq/heartbeat"            # the controller is alive: see deadman.sh
cd "$1" || exit 1
offs=$(cat)
printf '%s\\n' "$offs" | awk '$1 == "Q" && $2 ~ /^[0-9]+$/ && $3 ~ /^[0-9]+$/ && $4 ~ /^[0-9]+$/ {
  print $3, $4 >> ("q." $2 ".txt") }'
B=4000000
left=$((B / 2))
emit() {
  [ -f "$1" ] || return 0
  sz=$(stat -c %s "$1")
  o=$(printf '%s\\n' "$offs" | awk -v f="$1" '$1 == f { print $2 }')
  o=${o:-0}
  n=$((sz - o))
  [ "$n" -gt 8000000 ] && n=8000000
  [ "$n" -gt "$left" ] && n=$left
  [ "$sz" -le "$o" ] && return 0
  echo "== $1 $o $n $sz"
  [ "$n" -gt 0 ] && tail -c +$((o + 1)) "$1" | head -c "$n"
  echo
  left=$((left - n))
}
for f in log.*.txt err.*.txt q.*.txt; do emit "$f"; done
left=$((left + B / 2))
for f in hits.*.txt; do emit "$f"; done
echo "== END"
'''


#: Replacements allowed when `--spares` is not given and the fleet is tiny. Above this the
#: count follows the fleet, so every box can be replaced once.
DEFAULT_MIN_SPARES = 4

# How a box destroys itself, shared by deadman.sh and the onstart guard: with the per-instance API
# key vast.ai installs, which can only act on that box. pqb's own key never leaves this machine.
# vast.ai sets CONTAINER_API_KEY / CONTAINER_ID for the container's main process, not for SSH
# sessions (checked on a real 4090 box, 2026-09-27): read them from PID 1 when not inherited.
_SELF_DESTROY_SH = b'''env1() {
  tr '\\000' '\\n' < /proc/1/environ 2>/dev/null | sed -n "s/^$1=//p" | head -n 1
}
key() {
  if [ -n "${CONTAINER_API_KEY:-}" ]; then echo "$CONTAINER_API_KEY"; return; fi
  k=$(env1 CONTAINER_API_KEY); if [ -n "$k" ]; then echo "$k"; return; fi
  for f in "$HOME/.config/vastai/vast_api_key" /root/.config/vastai/vast_api_key; do
    [ -s "$f" ] && { cat "$f"; return; }
  done
}
iid() {
  if [ -n "${CONTAINER_ID:-}" ]; then echo "$CONTAINER_ID"; return; fi
  i=$(env1 CONTAINER_ID); if [ -n "$i" ]; then echo "$i"; return; fi
  l=${VAST_CONTAINERLABEL:-$(env1 VAST_CONTAINERLABEL)}
  echo "$l" | sed 's/^C[.]//'
}
http() {   # METHOD URL BODY -> prints the HTTP status
  if command -v curl >/dev/null 2>&1; then
    curl -s -o /dev/null -w '%{http_code}' -m 30 -X "$1" -H "Authorization: Bearer $(key)" \\
         -H 'Content-Type: application/json' -d "$3" "$2"
  elif command -v wget >/dev/null 2>&1; then
    wget -q -O /dev/null --timeout=30 --method="$1" --header="Authorization: Bearer $(key)" \\
         --header='Content-Type: application/json' --body-data="$3" "$2" && echo ok
  else
    echo 'no-http-client'
  fi
}
have() { command -v "$1" >/dev/null 2>&1 && echo yes || echo no; }
selfdestroy() {   # LOG
  for d in "$HOME"/pq/s*; do [ -d "$d" ] && touch "$d/STOP"; done   # run.sh must not restart
  pkill -f '[r]un[.]sh '; pkill -f '[g]rind --problem'
  U="${PQ_VAST_API:-https://console.vast.ai/api/v0}/instances/$(iid)/"
  echo "  destroy -> $(http DELETE "$U" '{}')" >> "$1"
  sleep 20
  echo "  stop -> $(http PUT "$U" '{"state": "stopped"}')" >> "$1"
}
'''

# The box's own dead-man switch. If this machine stops polling for DEADMAN seconds, or the hard
# deadline derived from the spend cap passes, the box stops its grinders and destroys itself. It
# saves its arguments, so the onstart guard re-arms it if the container restarts.
DEADMAN_SH = b'''#!/bin/sh
# deadman.sh DEADMAN_SECONDS HARD_DEADLINE_EPOCH
DEADMAN=$1; HARD=$2; HB="$HOME/pq/heartbeat"; LOG="$HOME/pq/deadman.log"
echo "$DEADMAN $HARD" > "$HOME/pq/deadman.args"
touch "$HB"
''' + _SELF_DESTROY_SH + b'''K=found; [ -n "$(key)" ] || K=MISSING
echo "$(date -u +%FT%TZ) armed: deadman ${DEADMAN}s, deadline $HARD, instance $(iid)," \\
     "key $K, curl $(have curl), wget $(have wget)" >> "$LOG"
while true; do
  now=$(date +%s)
  hb=$(stat -c %Y "$HB" 2>/dev/null || echo "$now")
  if [ $((now - hb)) -gt "$DEADMAN" ] || [ "$now" -gt "$HARD" ]; then
    echo "$(date -u +%FT%TZ) firing: heartbeat $((now - hb))s old, deadline $HARD" >> "$LOG"
    selfdestroy "$LOG"
    sleep 120
  fi
  sleep 20
done
'''
DEADMAN_S = 1800

# Runs from the instance's onstart, on every container start, before pqb has reached the box. A box
# whose create call failed on our side (a timeout, a 5xx, Ctrl-C) may be rented with nobody to
# destroy it: with no controller heartbeat within GUARD_S of starting, it destroys itself. Once
# deadman.sh has been armed the guard hands over to it, and after a container restart (which
# kills every process) it re-arms deadman.sh from its saved arguments.
GUARD_S = 1200
GUARD_SH = b'''#!/bin/sh
# guard.sh GUARD_SECONDS
P=/root/pq; HB=$P/heartbeat; LOG=$P/guard.log; boot=$(date +%s)
''' + _SELF_DESTROY_SH + b'''while true; do
  if [ -s $P/deadman.args ] && [ -f $P/deadman.sh ]; then
    pgrep -f '[d]eadman[.]sh' > /dev/null && exit 0
    echo "$(date -u +%FT%TZ) re-arming deadman.sh $(cat $P/deadman.args)" >> "$LOG"
    exec sh $P/deadman.sh $(cat $P/deadman.args)
  fi
  now=$(date +%s); hb=$(stat -c %Y "$HB" 2>/dev/null || echo 0)
  [ "$hb" -lt "$boot" ] && hb=$boot
  if [ $((now - hb)) -gt "$1" ]; then
    echo "$(date -u +%FT%TZ) no controller for $((now - hb))s: destroying" >> "$LOG"
    selfdestroy "$LOG"
    sleep 120
  fi
  sleep 30
done
'''


def onstart_script(guard_s=GUARD_S):
    """The instance's onstart: write guard.sh and start it, detached."""
    return ('touch /root/.no_auto_tmux; mkdir -p /root/pq; cat > /root/pq/guard.sh <<\'PQ_EOF\'\n'
            + GUARD_SH.decode() + 'PQ_EOF\n'
            'nohup setsid sh /root/pq/guard.sh %d > /dev/null 2>&1 < /dev/null &\n' % guard_s)


# The only file names pull.sh reports (hits.GPU.RESTART.txt, log.GPU.txt, err.GPU.txt, q.GPU.txt).
# The box chooses the name, so it is checked: absorb() reads the GPU index out of it.
PULL_NAME = re.compile(r'(hits|log|err|q)\.\d{1,9}(\.\d{1,9})?\.txt\Z')


def parse_pull(raw):
    """{name: (offset, bytes)} from pull.sh's output."""
    out, i = {}, 0
    while True:
        j = raw.find(b'\n', i)
        if j < 0:
            break
        head = raw[i:j].decode('utf-8', 'replace').split()
        if len(head) >= 2 and head[0] == '==' and head[1] == 'END':
            break
        if len(head) not in (4, 5) or head[0] != '==':
            raise PqbError('unexpected output from a box: %r' % raw[i:j][:80])
        name, off, n = head[1], int(head[2]), int(head[3])
        if not PULL_NAME.match(name):
            raise PqbError('a box named a file pull.sh cannot produce: %r' % name[:80])
        size = int(head[4]) if len(head) == 5 else off + n
        body = raw[j + 1:j + 1 + n]
        out[name] = (off, body) if size == off + n else (off, body, size)
        i = j + 1 + n + 1
    return out


def grinder_sources(path):
    """{filename: bytes} of the CUDA grinder in `path` (the repository's grinder/)."""
    if not path or not os.path.isdir(path):
        raise PqbError('no CUDA grinder: point $%s (or --grinder) at the repository\'s '
                       'grinder/ directory' % GRINDER_ENV)
    files = {}
    for name in sorted(os.listdir(path)):
        if name.endswith(('.cu', '.cuh')):
            with open(os.path.join(path, name), 'rb') as f:
                files[name] = f.read()
    if 'grind.cu' not in files:
        raise PqbError('%s has no grind.cu' % path)
    return files


def default_grinder_dir():
    """$PQB_CUDA_GRINDER, else the monorepo's grinder/ (beside pqb/), else None."""
    if os.environ.get(GRINDER_ENV):
        return os.environ[GRINDER_ENV]
    # src/pqb/fleet.py -> pqb/ -> the repository root, which holds grinder/
    repo = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..', '..'))
    cand = os.path.join(repo, 'grinder')
    if os.path.isfile(os.path.join(cand, 'grind.cu')):
        return cand
    return None


def default_ssh_key():
    if os.environ.get(SSH_KEY_ENV):
        return os.environ[SSH_KEY_ENV]
    for name in ('id_ed25519', 'id_rsa', 'id_ecdsa'):
        p = os.path.expanduser(os.path.join('~', '.ssh', name))
        if os.path.isfile(p):
            return p
    return None


# ---------------------------------------------------------------------------------- the fleet
class Box:
    def __init__(self, offer, iid, created):
        self.offer, self.iid, self.created = offer, iid, created
        self.gpus = offer['num_gpus']
        self.equiv = equiv(offer)
        self.model = offer.get('gpu_name') or _gpus.REFERENCE_MODEL
        self.dph = offer['dph']
        # booting -> building -> ready -> starting -> grinding (-> ready on a new stage);
        # retired: evicted, its destroy not yet confirmed; destroyed
        self.state = 'booting'
        self.why = ''
        self.ssh = None
        self.destroyed = None
        self.stage = None
        self.run = None               # the StageRun it was last started on
        self.epoch = 0                # bumped on every start: a late pull of the last is dropped
        self.gpu_names = []
        self.poll_failures = 0
        self.released = False         # its round chunks went back to the pool while unreachable
        self.last_poll_ok = None      # whether its latest pull answered (None: none yet)
        self.destroying = False       # a destroy is in flight on the reaper
        self.destroy_at = None        # when the last destroy attempt ended
        self.boot_seconds = None
        self.up_at = None             # when SSH first answered
        self.grinder_sha = None       # the binary installed on it
        self.kat_ok = False
        self.last_rates = {}
        self.reset_stage()

    def reset_stage(self):
        self.offsets = {}
        self.ledger = None            # the round's RoundLedger while this box works on it
        self.qsent = {}               # per GPU: queue lines sent, not yet seen in q.GPU.txt
        self.qconf = {}               # per GPU: queue lines seen in q.GPU.txt
        self.given_at = {}            # per GPU: when it was first handed round work
        self.unconfirmed = []         # (lo, hi) reported done; credited once their hits are in
        self.last_batch = {}          # per GPU: when an @batch line from it last came in
        self.fed_at = {}              # per GPU: when it was last handed round work
        self.z = {}                   # per GPU: z-blocks grinder reported this stage
        self.recent = {}              # per GPU: last batches (z, wall_ms)
        self.hits = 0
        self.hits_g = {}
        self.stage_started = None
        self.errors = ''
        self.behind = False

    def rate(self, tries_per_z):
        """Trials/s per GPU over the recent batches."""
        out = {}
        for g, rows in self.recent.items():
            z = sum(r[0] for r in rows)
            w = sum(r[1] for r in rows) / 1e3
            if w > 0:
                out[g] = z * tries_per_z / w
        return out

    def spent(self, now):
        return max(0.0, ((self.destroyed or now) - self.created)) / 3600.0 * self.dph

    def label(self):
        return 'box %d (%d x %s, $%.3f/h, %s)' % (
            self.iid, self.gpus, self.model, self.dph, self.offer.get('where', '?'))


# A run's own label: the time it started and 24 random bits, so no other run on a shared account
# carries it. Teardown and `cloud cleanup` act on an exact match only.
UNIQUE_LABEL = re.compile(re.escape(LABEL_PREFIX) + r'\d{8}-\d{6}-[0-9a-f]{6}\Z')

# Stage directories on a box are named after this, so a later controller process starting a stage
# on a box it adopted can never reuse (and misread) a directory an earlier process left there.
_RUN_IDS = itertools.count(secrets.randbelow(1 << 30) + 1)


class BadWork(_gpu.HitMismatch):
    """A box reports round work it was not given, or that does not add up."""


def _gaps(ivs, lo, hi):
    """The parts of [lo, hi) not covered by the sorted, disjoint intervals `ivs`."""
    out, at = [], lo
    for a, b in ivs[max(0, bisect.bisect_right(ivs, (lo, lo)) - 1):]:
        if a >= hi:
            break
        if b <= at:
            continue
        if a > at:
            out.append((at, a))
        at = max(at, b)
        if at >= hi:
            break
    if at < hi:
        out.append((at, hi))
    return out


def _merge(ivs, lo, hi):
    """Add [lo, hi) to the sorted, disjoint intervals `ivs` in place."""
    i = bisect.bisect_left(ivs, (lo, lo))
    if i and ivs[i - 1][1] >= lo:
        i -= 1
    j = i
    while j < len(ivs) and ivs[j][0] <= hi:
        lo, hi = min(lo, ivs[j][0]), max(hi, ivs[j][1])
        j += 1
    ivs[i:j] = [(lo, hi)]


class RoundLedger:
    """Who searches which part of a round's space, so every subset is searched exactly once.

    A round searches the t-subsets of its n live slots. The grinder's work unit is a *prefix*:
    a (t-1)-subset of range(n - 1), numbered by its lexicographic rank (`grind.unrank_subset`
    with n - 1 and t - 1), which stands for its completions by every later slot. In
    lexicographic order the subsets of one prefix are consecutive, so prefix ranks [lo, hi) are
    exactly the subset ranks [z_at(lo), z_at(hi)) -- the nonces a hit names -- and the prefixes
    partition the space. The ledger splits the prefix ranks into ~equal-work chunks and gives
    them out highest rank first: a prefix's first deleted slot comes late, so less of the sighash
    preimage is hashed again for each of its subsets. A chunk is assigned to one GPU of one box,
    goes back to the front of the pool if that box goes away before it is done, and is credited
    range by range from the grinder's @batch lines once the hits of those batches are in."""

    def __init__(self, n_slots, t, chunks=CHUNKS, window=None):
        self.n, self.t = n_slots, t
        self.N, self.k = n_slots - 1, t - 1
        self.prefixes = math.comb(self.N, self.k)
        lo, hi = window or (0, self.prefixes)
        if not 0 <= lo < hi <= self.prefixes:
            raise PqbError('bad prefix window %r' % (window,))
        z0 = self.z_at(lo)
        self.space = self.z_at(hi) - z0                     # z-blocks (subsets) to search
        bounds = [lo]
        for j in range(1, chunks):
            r = self._rank_at_z(z0 + self.space * j // chunks)
            if bounds[-1] < r < hi:
                bounds.append(r)
        bounds.append(hi)
        self.bounds = bounds
        self.zb = [self.z_at(r) for r in bounds]
        nc = len(bounds) - 1
        self.free = list(range(nc - 1, -1, -1))             # cheap first: high ranks
        self.owner = {}                                     # chunk -> (box iid, GPU)
        self.held = {}                                      # (iid, GPU) -> {chunk}
        self.ever = {}                                      # (iid, GPU) -> {chunk} ever given
        self.seen = [[] for _ in range(nc)]                 # reported done (credited or not)
        self.seen_z = [0] * nc
        self.done = [[] for _ in range(nc)]                 # credited
        self.done_cz = [0] * nc
        self.done_z = 0
        self.full = 0
        self.lock = threading.RLock()

    # -- numbering --------------------------------------------------------------------------
    def z_at(self, r):
        """Subsets whose prefix ranks below `r`: the subset rank where prefix `r` starts."""
        if r >= self.prefixes:
            return math.comb(self.n, self.t)
        pre = _grind.unrank_subset(r, self.N, self.k)
        return _grind.rank_subset(pre + [pre[-1] + 1], self.n)

    def _rank_at_z(self, z):
        """The first prefix rank r with z_at(r) >= z."""
        if z >= math.comb(self.n, self.t):
            return self.prefixes
        s = _grind.unrank_subset(z, self.n, self.t)
        r = _grind.rank_subset(s[:-1], self.N)
        return r if self.z_at(r) == z else r + 1

    def _chunk(self, r):
        c = bisect.bisect_right(self.bounds, r) - 1
        return c if 0 <= c < len(self.bounds) - 1 else None

    def chunk_z(self, c):
        return self.zb[c + 1] - self.zb[c]

    # -- state ------------------------------------------------------------------------------
    @property
    def chunks(self):
        return len(self.bounds) - 1

    def exhausted(self):
        with self.lock:
            return self.full == self.chunks

    def coverage(self):
        """Share of the space searched and credited, each subset once: 0 .. 1."""
        with self.lock:
            return self.done_z / float(self.space)

    def free_z(self):
        with self.lock:
            return sum(self.chunk_z(c) - self.seen_z[c] for c in self.free)

    def outstanding_z(self, iid, g):
        with self.lock:
            return sum(self.chunk_z(c) - self.seen_z[c] for c in self.held.get((iid, g), ()))

    # -- handing out and taking back --------------------------------------------------------
    def dispense(self, iid, g, target_z):
        """Chunks for GPU `g` of box `iid` until it has `target_z` z-blocks not yet done (at
        least one chunk if it has nothing). Returns the (lo, hi) ranges to queue."""
        out = []
        with self.lock:
            have = self.outstanding_z(iid, g)
            while self.free and (have < target_z or have == 0):
                c = self.free.pop(0)
                self.owner[c] = (iid, g)
                self.held.setdefault((iid, g), set()).add(c)
                self.ever.setdefault((iid, g), set()).add(c)
                out += _gaps(self.seen[c], self.bounds[c], self.bounds[c + 1])
                have += self.chunk_z(c) - self.seen_z[c]
        return out

    def _put_back(self, chunks):
        back = []
        for c in chunks:
            if self.done_cz[c] == self.chunk_z(c):
                continue
            iid_g = self.owner.pop(c, None)
            if iid_g is not None:
                self.held.get(iid_g, set()).discard(c)
            self.seen[c] = list(self.done[c])      # what it reported but was not credited: again
            self.seen_z[c] = self.done_cz[c]
            back.append(c)
        self.free[:0] = sorted(back, reverse=True)
        return back

    def release(self, iid):
        """Box `iid` is gone: every chunk it held and did not finish goes back to the front."""
        with self.lock:
            mine = [c for (i, _g), cs in self.held.items() if i == iid for c in cs]
            return self._put_back(mine)

    def unassign(self, iid, g, ranges):
        """Queue lines for GPU `g` that never reached the box: their chunks go back."""
        with self.lock:
            cs = {self._chunk(lo) for lo, _hi in ranges}
            return self._put_back([c for c in cs if c is not None
                                   and self.owner.get(c) == (iid, g)])

    # -- what boxes report ------------------------------------------------------------------
    def record(self, iid, g, lo, hi):
        """A batch reported done by GPU `g` of box `iid`: returns its z-blocks. Raises BadWork
        for a range inside no chunk this GPU was ever given."""
        with self.lock:
            c = self._chunk(lo)
            if c is None or not lo < hi <= self.bounds[c + 1] or \
                    c not in self.ever.get((iid, g), ()):
                raise BadWork('reports prefix ranks %d..%d, which it was never given' % (lo, hi))
            for a, b in _gaps(self.seen[c], lo, hi):
                self.seen_z[c] += self.z_at(b) - self.z_at(a)
                _merge(self.seen[c], a, b)
            return self.z_at(hi) - self.z_at(lo)

    def credit(self, lo, hi):
        """The batch [lo, hi) is searched and its hits are checked."""
        with self.lock:
            c = self._chunk(lo)
            if c is None:
                return
            for a, b in _gaps(self.done[c], lo, min(hi, self.bounds[c + 1])):
                z = self.z_at(b) - self.z_at(a)
                self.done_cz[c] += z
                self.done_z += z
                _merge(self.done[c], a, b)
            if self.done_cz[c] == self.chunk_z(c) and c in self.owner:
                self.full += 1
                self.held.get(self.owner.pop(c), set()).discard(c)
            elif self.done_cz[c] == self.chunk_z(c) and c in self.free:
                self.full += 1                     # a late credit for a chunk already put back
                self.free.remove(c)

    def credited(self):
        """Every prefix-rank range credited so far, merged: what a later run can resume from."""
        with self.lock:
            out = []
            for ivs in self.done:
                for a, b in ivs:
                    _merge(out, a, b)
            return out

    def restore(self, ivs):
        """Credit ranges an earlier run of this same packet searched (`credited()`), before any
        chunk is handed out. Returns the z-blocks restored."""
        with self.lock:
            before = self.done_z
            for lo, hi in ivs:
                lo, hi = max(int(lo), self.bounds[0]), min(int(hi), self.bounds[-1])
                while lo < hi:
                    c = self._chunk(lo)
                    end = min(hi, self.bounds[c + 1])
                    self.credit(lo, end)
                    lo = end
            for c in range(self.chunks):
                if c not in self.owner:
                    self.seen[c] = list(self.done[c])
                    self.seen_z[c] = self.done_cz[c]
            return self.done_z - before

    def was_given(self, iid, g, nonce):
        """Whether subset rank `nonce` lies in a chunk GPU `g` of box `iid` was ever given."""
        with self.lock:
            c = bisect.bisect_right(self.zb, nonce) - 1
            return 0 <= c < self.chunks and c in self.ever.get((iid, g), ())


class StageRun:
    """One stage in progress: the packet, its GPU problem, and the local hit checker."""

    def __init__(self, packet, model, gate_bits=_gpu.DEFAULT_GATE_BITS, persist=True):
        self.packet = packet
        self.model = model
        self.persist = persist        # a round's progress is saved for a later run (not in bench)
        self.written = False          # its full solution is written
        self.prob = _gpu.problem_from_packet(packet, gate_bits=gate_bits)
        _gpu.check_problem(packet, self.prob)
        self.checker = _gpu.HitChecker(packet, self.prob, gate_bits=gate_bits)
        self.gate_bits = gate_bits
        self.tries_per_z = self.prob['K'] * self.prob['npts'] * self.prob['nenc'] * self.prob['H']
        self.started = time.time()
        self.z_done = 0               # z-blocks on boxes that have since gone
        # rounds: every subset once (see RoundLedger); pinning stays random
        self.ledger = RoundLedger(self.prob['n_slots'], self.prob['t']) \
            if packet['kind'] == 'round' else None
        self.ahead_s = QUEUE_AHEAD_S  # how far ahead each GPU's queue is kept (see Fleet.tick)
        self.txt = self._txt()
        # A directory of its own on each box: a re-pin runs stage 0 again, and a reused directory
        # would count the earlier run's logged work against this run's hits.
        self.run_id = next(_RUN_IDS)

    def _txt(self):
        return _problem_txt(self.prob)

    @property
    def stage(self):
        return self.packet['stage']

    @property
    def dir(self):
        return '%s/s%d-%d' % (REMOTE, self.stage, self.run_id)

    def searched(self, boxes):
        z = self.z_done + sum(sum(b.z.values()) for b in boxes if b.destroyed is None)
        return z * self.tries_per_z

    def coverage(self, boxes=None):
        """Share of a round's space searched and credited (each subset once), or None."""
        return None if self.ledger is None else self.ledger.coverage()


class BoxFault(_gpu.HitMismatch):
    """A box's grinder says it lost work: the box is broken, not lying, but it goes all the same."""


def _problem_txt(prob):
    with tempfile.TemporaryDirectory() as d:
        _gpu.write_problem(prob, os.path.join(d, 'P.json'))
        with open(os.path.join(d, 'P.txt'), 'rb') as f:
            return f.read()


# ---------------------------------------------------------------------------------- self-test
# Before a box is given any work, each of its GPUs runs the grinder on known answers: one public
# problem per round kernel, from a fixed test lock at a low gate, over a fixed prefix range whose
# every gate hit is computed here by the code that checks real hits. A wrong build (an architecture
# it was not compiled for, a JIT that miscompiles, a broken driver) fails it in seconds, before it
# is handed a chunk.
KAT_GATE = 8
KAT_SECONDS = 8
KAT_SUBSETS = 240
_KAT_SEED = bytes(range(100, 132))
_KAT_TX = ('02000000012222222222222222222222222222222222222222222222222222222222222222000000000000'
           '00008001905f01000000000016001422222222222222222222222222222222222222220065cd1d')
_KAT_PIN = 123456789012345
_KAT_PRIOR = [[1, 5, 9, 20, 33, 47, 60, 99]]
_KAT = []
_KAT_LOCK = threading.Lock()


def grinder_kat():
    """[{packet, txt, lo, hi, want}]: the self-test's problems and the exact set of hits
    (`gpu.parse_hit` tuples) the grinder must report for prefix ranks [lo, hi). Built once."""
    with _KAT_LOCK:
        if _KAT:
            return _KAT
        from .lock import Lock
        lock = Lock.new('PQB', seed=_KAT_SEED)
        packets = _grind.packets_for_lock(lock, _KAT_TX, pin_nonce=_KAT_PIN,
                                          prior_selections=_KAT_PRIOR)
        out = []
        for p in packets:
            if p['kind'] != 'round':
                continue
            prob = _gpu.problem_from_packet(p, gate_bits=KAT_GATE)
            ck = _gpu.HitChecker(p, prob, gate_bits=KAT_GATE)
            led = RoundLedger(prob['n_slots'], prob['t'], chunks=1)
            hi = lo = led.prefixes
            while lo > 0 and led.z_at(hi) - led.z_at(lo) < KAT_SUBSETS:
                lo -= 1
            want = set()
            for nonce in range(led.z_at(lo), led.z_at(hi)):
                z = ck._z_of(nonce)
                for var, v in enumerate(ck.variants):
                    for j in range(len(v['points'])):
                        for enc in range(3):
                            for lad in range(1 << p['ladder_levels']):
                                d = ck._digest(nonce, var, j, enc, lad, z)
                                if d is not None and \
                                        (int.from_bytes(d[:4], 'big') >> ck.shift) == ck.want:
                                    want.add((nonce, var, j, enc, lad))
            out.append({'packet': p, 'prob': prob, 'txt': _problem_txt(prob), 'lo': lo, 'hi': hi,
                        'want': frozenset(want)})
        _KAT[:] = out
        return _KAT


def kat_files(kats):
    files = {}
    for k, kat in enumerate(kats):
        files['kat%d/P.txt' % k] = kat['txt']
        files['kat%d/q.txt' % k] = b'%d %d\n' % (kat['lo'], kat['hi'])
    return files


def kat_command(ngpu, nkat):
    """Every GPU runs every self-test problem. The grinder waits for more queue until --seconds
    runs out, so each run is stopped as soon as its done file records the range's last prefix
    (the grinder writes and flushes a batch's hits before it records the batch): a box is tested
    in a second or two a problem rather than KAT_SECONDS."""
    gs, ks = ' '.join(map(str, range(ngpu))), ' '.join(map(str, range(nkat)))
    return ('cd %s && for g in %s; do (for k in %s; do rm -f kat$k/h.$g.txt kat$k/d.$g.txt; '
            'hi=$(awk \'{print $2}\' kat$k/q.txt); '
            'CUDA_VISIBLE_DEVICES=$g timeout %d ./grind --problem kat$k/P.json '
            '--hits kat$k/h.$g.txt --seconds %d --queue kat$k/q.txt --done kat$k/d.$g.txt '
            '> kat$k/log.$g.txt 2>&1 & p=$!; '
            'while kill -0 $p 2>/dev/null; do '
            'if grep -q " $hi\\$" kat$k/d.$g.txt 2>/dev/null; then kill $p; break; fi; '
            'sleep 0.2; done; wait $p; '
            'done) & done; wait; '
            'for k in %s; do for g in %s; do echo "== kat $k $g"; cat kat$k/h.$g.txt 2>/dev/null; '
            'echo "== log $k $g"; tail -c 300 kat$k/log.$g.txt 2>/dev/null; echo; done; done; '
            'echo "== END"' % (REMOTE, gs, ks, KAT_SECONDS + 30, KAT_SECONDS, ks, gs))


def check_kat(kats, ngpu, raw):
    """Raises PqbError unless every GPU reported exactly the known hits of every problem."""
    got, logs, cur = {}, {}, None
    for ln in raw.decode('utf-8', 'replace').splitlines():
        w = ln.split()
        if len(w) == 4 and w[0] == '==' and w[1] in ('kat', 'log'):
            cur = (w[1], int(w[2]), int(w[3]))
            continue
        if w[:2] == ['==', 'END']:
            break
        if cur is not None and ln.strip():
            (got if cur[0] == 'kat' else logs).setdefault(cur[1:], []).append(ln.strip())
    for k, kat in enumerate(kats):
        for g in range(ngpu):
            seen = set()
            for ln in got.get((k, g), []):
                try:
                    seen.add(_gpu.parse_hit(kat['packet'], ln))
                except (PqbError, ValueError):
                    seen.add(('unparsable', ln[:80]))
            if seen != kat['want']:
                raise PqbError('grinder self-test failed on GPU %d (%s): %d of the %d known hits, '
                               '%d others%s' % (
                                   g, kat['prob']['track'], len(seen & kat['want']),
                                   len(kat['want']), len(seen - kat['want']),
                                   (': ' + ' '.join(logs[(k, g)])[-200:]) if logs.get((k, g))
                                   else ''))


class _DaemonPool:
    """The part of ThreadPoolExecutor the fleet uses, on daemon threads: ThreadPoolExecutor joins
    its workers when the interpreter exits, so one SSH command stuck in a 15-minute build would
    hold this process (and the user's terminal) after the teardown has finished."""

    def __init__(self, max_workers):
        self._sem = threading.BoundedSemaphore(max_workers)
        self._closed = False

    def submit(self, fn, *args, **kw):
        if self._closed:
            raise RuntimeError('cannot schedule new futures after shutdown')
        fut = concurrent.futures.Future()

        def go():
            with self._sem:
                if not fut.set_running_or_notify_cancel():
                    return
                try:
                    fut.set_result(fn(*args, **kw))
                except BaseException as e:     # handed to whoever reads the future
                    fut.set_exception(e)
        threading.Thread(target=go, daemon=True).start()
        return fut

    def shutdown(self, wait=False, cancel_futures=False):
        self._closed = True


def _bounded(fn, timeout):
    """fn() on a daemon thread, waiting at most `timeout` s: raises TimeoutError past that."""
    return _DaemonPool(1).submit(fn).result(timeout)


class Fleet:
    def __init__(self, api, workdir, sources, ssh_key, ui, max_usd, image=DEFAULT_IMAGE,
                 disk_gb=DEFAULT_DISK_GB, transport=SSH, clock=time.time, sleep=time.sleep,
                 boot_timeout=None, min_rate_fraction=MIN_RATE_FRACTION, spares=None,
                 gate_bits=_gpu.DEFAULT_GATE_BITS, stay_awake=True, deadman_s=DEADMAN_S,
                 rates=None, self_test=True, guard_s=GUARD_S, pull_wait=PULL_WAIT_S,
                 binary=None, hosts=None):
        self.api, self.ui = api, ui
        self.dir = os.path.join(workdir, 'cloud')
        os.makedirs(self.dir, exist_ok=True)
        self.sources = sources
        self.ssh_key = ssh_key
        self.max_usd = max_usd
        # The grinder binary every box gets (grinderbin.find), or None: then the fleet builds it
        # once, on its first box (`_shared_build`), and so has to rent the -devel image.
        self.binary = binary
        # machines that failed to come up or to work are remembered and skipped by later offers
        self.hosts = hosts if hosts is not None else _gpus.HostBook()
        self.image = image if binary is not None or _bin.can_build(image) else \
            _bin.devel_image(image)
        self.disk_gb = disk_gb
        self.transport = transport
        self.clock, self.sleep = clock, sleep
        if boot_timeout is None:
            boot_timeout = BOOT_TIMEOUT_DEVEL_S if _bin.can_build(self.image) else BOOT_TIMEOUT_S
        self.boot_timeout = boot_timeout
        self._build_cv = threading.Condition()
        self._builder = None          # iid of the box building the binary for everyone
        self._build_failed = False
        self.min_rate_fraction = min_rate_fraction
        # None means "work it out from the fleet actually rented" (see `_rent_initial`). A
        # small fixed count is what made attrition terminal: boxes retire for transient reasons,
        # and once the handful of spares was gone `top_up` could not replace any of them, so the
        # fleet bled out and the run died with "no box left to grind on". The spend cap, not a
        # count, is what should stop replacement -- `can_afford` already enforces it per box.
        self.spares = spares
        self.gate_bits = gate_bits
        self.stay_awake = stay_awake
        self.deadman_s = int(deadman_s)
        self.guard_s = int(guard_s)
        self.self_test = self_test
        self.pull_wait = pull_wait
        # what each model should do; a RateBook with a path also learns from this run
        self.rates = rates if rates is not None else _gpus.RateBook()
        self.planned_dph = 0.0
        self.t0 = clock()
        self.boxes = []
        self.lock = threading.RLock()
        self.pool = _DaemonPool(32)            # starts, polls
        self.boot_pool = _DaemonPool(64)       # provisioning
        self.reaper = _DaemonPool(8)           # destroys of retired boxes
        self.provisioning = {}        # iid -> future
        self.starting = {}            # iid -> (future, box epoch)
        self.pulling = {}             # iid -> (future, box epoch)
        # Unique to this run: the teardown destroys anything carrying it, and nothing else
        # without a recorded id. The account may be shared with other fleets.
        self.run_label = '%s%s-%s' % (LABEL_PREFIX, time.strftime('%Y%m%d-%H%M%S', time.gmtime()),
                                      secrets.token_hex(3))
        assert UNIQUE_LABEL.match(self.run_label)
        self._orphans_until = None    # after a failed create: look for what it rented anyway
        self._last_sweep = None
        self._ledger_saved_at = None
        self._lockf = None
        self._outage_since = None
        self._outage_api_at = None
        self._api_ok_at = None        # when vast.ai last answered during an outage
        self._outage_overruled = False
        self._alive_at = None
        # asked before destroying what a run that stamped alive.json recently had recorded; None
        # refuses (see reap_prior). The CLI asks the user.
        self.confirm_reap = None
        self._state_path = os.path.join(self.dir, 'fleet.json')
        self._prior = self._load_state()

    # -- bookkeeping -----------------------------------------------------------------------
    def _load_state(self):
        if os.path.isfile(self._state_path):
            with open(self._state_path) as f:
                return json.load(f).get('boxes', [])
        return []

    def save(self):
        with self.lock:
            self._save()

    def _save(self):
        rows = [r for r in self._prior if r['iid'] not in {b.iid for b in self.boxes}]
        now = self.clock()
        rows += [{'iid': b.iid, 'offer': b.offer['id'], 'gpus': b.gpus, 'model': b.model,
                  'equiv': round(b.equiv, 3), 'dph': b.dph,
                  'created': b.created, 'destroyed': b.destroyed, 'state': b.state,
                  'why': b.why, 'label': self.run_label, 'seen': now} for b in self.boxes]
        tmp = self._state_path + '.tmp'
        with open(tmp, 'w') as f:
            json.dump({'version': 1, 'boxes': rows}, f, indent=1)
        os.replace(tmp, self._state_path)

    def log(self, msg):
        line = '%s  %s' % (time.strftime('%H:%M:%S'), msg)
        with self.lock:
            with open(os.path.join(self.dir, 'log.txt'), 'a') as f:
                f.write(time.strftime('%Y-%m-%d ') + line + '\n')
        self.ui.event(line)

    def _box(self, iid):
        return next(x for x in self.boxes if x.iid == iid)

    def live(self):
        """Every box still billing, retired ones whose destroy is not confirmed included."""
        return [b for b in self.boxes if b.destroyed is None]

    def working(self):
        """Live boxes that are, or will be, grinding."""
        return [b for b in self.live() if b.state != 'retired']

    def grinding(self):
        return [b for b in self.boxes if b.state == 'grinding' and b.destroyed is None]

    def spent(self):
        now = self.clock()
        return sum(b.spent(now) for b in self.boxes)

    def burn_rate(self):
        return sum(b.dph for b in self.live())

    # -- one controller per workdir, and what an earlier one left ---------------------------
    def acquire(self):
        """Only one controller may run from a workdir: `reap_prior` destroys what fleet.json
        recorded, which would be another live controller's fleet."""
        f = open(os.path.join(self.dir, 'fleet.lock'), 'a+')
        try:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            f.close()
            raise PqbError('another pqb cloud run is using %s: let it finish, or stop it first'
                           % self.dir) from None
        self._lockf = f

    def release(self):
        if self._lockf is not None:
            try:
                fcntl.flock(self._lockf, fcntl.LOCK_UN)
            finally:
                self._lockf.close()
                self._lockf = None

    def reap_prior(self):
        """Destroy instances an earlier, killed run from this workdir recorded and left running.

        Only an instance whose current vast.ai label is the run-unique label its fleet.json row
        recorded is touched, and not at all if that run stamped alive.json recently: a workdir
        copied to another machine would otherwise destroy a live run's fleet. Returns the ids
        destroyed."""
        rec = {int(r['iid']): r for r in self._prior if r.get('destroyed') is None}
        if not rec:
            return []
        try:
            listed = {int(i['id']): i for i in self.api.instances() if i.get('id') is not None}
        except VastError as e:
            self.log('could not check for instances an earlier run left: %s' % e)
            return []
        now, gone = self.clock(), []
        targets = []
        for iid in sorted(set(listed) & set(rec)):
            want = str(rec[iid].get('label') or '')
            if not UNIQUE_LABEL.match(want) or listed[iid].get('label') != want:
                self.log('instance %d is recorded here, but it carries label %r, not a run label '
                         'recorded with it: not touched (`pqb cloud cleanup` lists it)'
                         % (iid, listed[iid].get('label')))
                continue
            targets.append(iid)
        alive = self._read_alive()
        if targets and alive and alive.get('label') != self.run_label and \
                now - float(alive.get('t') or 0) < ALIVE_RECENT_S:
            ago = _dur(now - float(alive['t']))
            msg = ('run %s, from this workdir, was alive %s ago and still has %d instance(s) '
                   'running. If it is running elsewhere (a copy of this vault), stop it there; '
                   'if it is dead, they can be destroyed.'
                   % (alive.get('label'), ago, len(targets)))
            if self.confirm_reap is None or not self.confirm_reap(msg):
                raise PqbError(msg + ' Nothing was destroyed or rented.')
        for iid in targets:
            self.log('instance %d, rented by an earlier run from this workdir, is still running: '
                     'destroying it' % iid)
            try:
                self.api.destroy(iid)
                gone.append(iid)
            except VastError as e:
                self.log('destroy %d failed (%s): `pqb cloud cleanup` destroys it' % (iid, e))
        for iid, r in rec.items():
            if r.get('destroyed') is not None:
                continue
            if iid in gone:
                r['destroyed'], r['why'] = now, r.get('why') or 'left running by a killed run'
            elif iid in listed:
                continue
            else:
                # gone before we looked: its dead-man switch fired within deadman_s of the last
                # time that run saved, so bill it to then rather than to now
                r['destroyed'] = min(now, (r.get('seen') or r['created']) + self.deadman_s)
                r['why'] = r.get('why') or 'gone before a later run started (time estimated)'
            r['state'] = 'destroyed' if r.get('destroyed') is not None else r.get('state')
        self.save()
        return gone

    def _read_alive(self):
        try:
            with open(os.path.join(self.dir, 'alive.json')) as f:
                return json.load(f)
        except (OSError, ValueError):
            return None

    # -- a round's progress survives the process --------------------------------------------
    def _ledger_path(self, run_):
        return ledger_path(self.dir, run_)

    def save_ledger(self, run_, force=False):
        """Write the round's credited ranges, keyed by its packet's digest, at most every
        LEDGER_SAVE_S unless `force`."""
        if self._ledger_path(run_) is None or run_.checker.best_full:
            return
        now = self.clock()
        if not force and self._ledger_saved_at is not None and \
                now - self._ledger_saved_at < LEDGER_SAVE_S:
            return
        self._ledger_saved_at = now
        save_ledger(self.dir, run_)

    def resume_ledger(self, run_):
        """Credit what an earlier run searched of this same round. Returns z-blocks restored."""
        return resume_ledger(self.dir, run_, self.log)

    def drop_ledger(self, run_):
        drop_ledger(self.dir, run_)

    # -- renting ---------------------------------------------------------------------------
    def rent(self, offer):
        """Rent one offer. The instance is recorded before anything else can fail."""
        try:
            iid = self.api.create(offer['id'], self.image, self.run_label, disk_gb=self.disk_gb,
                                  onstart=onstart_script(self.guard_s))
        except VastError as e:
            if e.code == 429:              # never processed: nothing was rented
                raise
            err = e
        except (OSError, http.client.HTTPException, ValueError) as e:   # TLS, a cut-off reply
            err = VastError('renting offer %s failed: %s: %s' % (offer['id'], type(e).__name__, e))
        else:
            return self._track(offer, iid)
        # A timeout, a 5xx or a broken reply can come after vast.ai rented it. Look now, and
        # for a while.
        self._orphans_until = self.clock() + 600
        b = self.sweep_orphans(offer)
        if b is not None:
            return b
        raise err

    def _track(self, offer, iid):
        b = Box(offer, iid, self.clock())
        with self.lock:
            self.boxes.append(b)
        self.save()
        self.log('rented %s' % b.label())
        self.provisioning[b.iid] = self.boot_pool.submit(self._provision, b)
        return b

    def sweep_orphans(self, offer=None):
        """Instances with this run's exact label that no box records: rented by a create call
        that failed on our side. One on `offer`'s machine becomes that offer's box; any other is
        recorded and destroyed. Returns the box for `offer`, or None."""
        self._last_sweep = self.clock()
        try:
            rows = self.api.instances()
        except VastError as e:
            self.log('could not look for instances a failed create rented: %s' % e)
            return None
        known, found = {b.iid for b in self.boxes}, None
        for inst in rows:
            if inst.get('label') != self.run_label or inst.get('id') is None or \
                    int(inst['id']) in known:
                continue
            iid = int(inst['id'])
            if offer is not None and found is None and offer.get('machine_id') is not None and \
                    inst.get('machine_id') == offer['machine_id']:
                self.log('offer %d: the create call failed, but vast.ai rented it as instance %d'
                         % (offer['id'], iid))
                found = self._track(offer, iid)
                continue
            o = {'id': -1, 'num_gpus': int(inst.get('num_gpus') or 1),
                 'dph': float(inst.get('dph_total') or 0), 'gpu_name': str(inst.get('gpu_name')
                                                                           or '?'),
                 'where': str(inst.get('geolocation') or '?')}
            b = Box(o, iid, self.clock())
            with self.lock:
                self.boxes.append(b)
            self.evict(b, 'rented by a create call that failed on our side: not used')
        return found

    def _provision(self, b):
        """Boot, SSH, check the card, install the grinder, self-test. Runs in a worker thread."""
        t0 = self.clock()
        # one file per instance: vast.ai reuses IP:port, and a new box behind a reused one has a
        # new host key, which a shared file would refuse
        kdir = os.path.join(self.dir, 'known_hosts.d')
        os.makedirs(kdir, exist_ok=True)
        known = os.path.join(kdir, str(b.iid))
        while True:
            if b.destroyed is not None or b.state == 'retired':
                raise PqbError('destroyed while booting')
            if self.clock() - t0 > self.boot_timeout:
                raise PqbError('not up after %d s' % self.boot_timeout)
            inst = self.api.instance(b.iid)
            status = (inst or {}).get('actual_status')
            if inst and status == 'running' and ssh_endpoint(inst):
                break
            # while loading, status_msg is the image build log (apt prints "liberror-perl")
            msg = '' if status == 'loading' else str((inst or {}).get('status_msg') or '')
            if status in ('exited', 'offline') or 'error' in msg.lower():
                raise PqbError('instance %s: %s' % (status, msg[:160]))
            self.sleep(BOOT_POLL_S)
        host, port = ssh_endpoint(inst)
        b.ssh = self.transport(host, port, self.ssh_key, known)
        while True:
            try:
                b.ssh.run('true', timeout=30)
                break
            except PqbError:
                if self.clock() - t0 > self.boot_timeout:
                    raise
                self.sleep(BOOT_POLL_S)
        b.state = 'building'
        b.up_at = self.clock()
        smi = b.ssh.run('nvidia-smi --query-gpu=name,clocks.max.sm,power.limit '
                        '--format=csv,noheader', timeout=60).decode('utf-8', 'replace')
        b.gpu_names = [ln.split(',')[0].strip() for ln in smi.strip().splitlines() if ln.strip()]
        want = self.api_gpu_name(b)
        if len(b.gpu_names) != b.gpus or not all(want in n for n in b.gpu_names):
            raise PqbError('rented %d x %s, but nvidia-smi shows %d GPU%s: %s'
                           % (b.gpus, want, len(b.gpu_names),
                              '' if len(b.gpu_names) == 1 else 's', ', '.join(b.gpu_names)))
        kats = grinder_kat() if self.self_test else []
        files = {'run.sh': RUN_SH, 'pull.sh': PULL_SH, 'start.sh': START_SH,
                 'deadman.sh': DEADMAN_SH}
        files.update(kat_files(kats))
        b.ssh.put(files, REMOTE)
        # armed before any work: from here on the box ends itself if this machine goes quiet
        b.ssh.run('nohup setsid sh %s/deadman.sh %d %d > /dev/null 2>&1 < /dev/null & true'
                  % (REMOTE, self.deadman_s, self.hard_deadline(b)), timeout=30)
        binary = self.binary or self._shared_build(b, kats)
        if binary is not None:
            if b.grinder_sha != binary.sha256:
                self._install(b, binary)
        else:                                  # the shared build failed: this box builds its own
            self._build_here(b)
        if kats and not b.kat_ok:
            b.state = 'testing'
            self._self_test(b, kats)
        b.state = 'ready'
        return self.clock() - t0

    def _install(self, b, binary):
        """Upload `binary` and check its sha256 on the box before anything runs it."""
        b.ssh.put({'grind': binary.data}, REMOTE, timeout=300)
        b.ssh.run('cd %s && echo "%s  grind" | sha256sum -c --quiet - && chmod 755 grind'
                  % (REMOTE, binary.sha256), timeout=60)
        b.grinder_sha = binary.sha256

    def _build_here(self, b):
        if not _bin.can_build(self.image):
            raise PqbError('no grinder binary, and %s cannot build one' % self.image)
        b.ssh.put(self.sources, REMOTE)
        b.ssh.run('cd %s && %s > build.log 2>&1 || { tail -c 2000 build.log >&2; exit 1; }'
                  % (REMOTE, nvcc_command(self.image)), timeout=BUILD_TIMEOUT_S)
        b.grinder_sha = 'built here'

    def _self_test(self, b, kats):
        check_kat(kats, b.gpus, b.ssh.run(kat_command(b.gpus, len(kats)),
                                          timeout=len(kats) * (KAT_SECONDS + 30) + 60))
        b.kat_ok = True

    def _shared_build(self, b, kats):
        """The grinder binary, built once for the whole fleet: the first box to get here builds
        it and self-tests it, its binary comes back to this machine (and its cache) and goes to
        every other box. Boxes that get here meanwhile wait, which never takes longer than
        building themselves would. Returns a grinderbin.Binary, or None if the build failed:
        then each box builds its own, as before."""
        with self._build_cv:
            while True:
                if self.binary is not None:
                    return self.binary
                if self._build_failed:
                    return None
                if self._builder is None:
                    self._builder = b.iid
                    break
                if b.destroyed is not None or b.state == 'retired':
                    raise PqbError('destroyed while waiting for the grinder build')
                self._build_cv.wait(5.0)
        binary = None
        try:
            self._build_here(b)
            if kats:
                b.state = 'testing'
                self._self_test(b, kats)
            blob = b.ssh.run('gzip -c %s/grind' % REMOTE, timeout=300)
            binary = _bin.Binary(_bin.gunzip_capped(blob), _bin.cuda_text(self.image),
                                 'built on box %d' % b.iid)
            b.grinder_sha = binary.sha256
            where = _bin.cache_put(self.sources, binary)
            self.log('grinder built once on %s (sha256 %s...), every other box gets that binary%s'
                     % (b.label(), binary.sha256[:16], '; cached in %s' % where if where else ''))
            return binary
        finally:
            with self._build_cv:
                if binary is not None:
                    self.binary = binary
                else:
                    self._build_failed = True   # the rest build their own; this box is retired
                self._build_cv.notify_all()

    @staticmethod
    def api_gpu_name(b):
        return _gpus.smi_name(b.model)

    def expected_rate(self, b, track):
        """Trials/s per GPU this box's model should do on `track`."""
        return self.rates.rate(b.model, track) or REFERENCE_RATE.get(track)

    def live_equiv(self):
        return sum(b.equiv for b in self.working())

    def reap_provisioning(self):
        """Boxes whose provisioning finished: ready, or retired with the reason."""
        for iid, fut in list(self.provisioning.items()):
            if not fut.done():
                continue
            del self.provisioning[iid]
            b = self._box(iid)
            try:
                took = fut.result()
                b.boot_seconds = round(took, 1)
                self.log('%s is up: %s, grinder installed and self-tested in %.0f s after '
                         'renting' % (b.label(), ', '.join(b.gpu_names), took))
            except Exception as e:     # any failure retires the box, never the run
                if b.state != 'retired' and b.destroyed is None:
                    self.evict(b, 'failed to come up: %s' % e)
                    self._blame_host(b)

    def _retire_bad(self, b, why):
        """Retire a box whose card or grinder misbehaves, and skip its machine next time."""
        self.evict(b, why)
        self._blame_host(b)

    def _blame_host(self, b):
        """Remember `b`'s machine as one to skip (`gpus.HostBook`). Never raises."""
        hosts = getattr(self, 'hosts', None)   # a Fleet a test assembled by hand has none
        if hosts is None:
            return
        try:
            hosts.mark(b.offer.get('machine_id'), self.clock(), b.why)
            hosts.save(self.clock())
        except Exception as e:         # bookkeeping never breaks a run
            self.log('could not record a bad host: %s' % e)

    def hard_deadline(self, b):
        """Epoch seconds after which box `b` ends itself whatever happens: when the whole
        planned fleet, billing from the start, would have spent the cap. No box outlives the
        budget even if this machine never comes back."""
        burn = max(self.planned_dph, self.burn_rate(), b.dph, 1e-6)   # b is already live
        return int(self.t0 + self.max_usd / burn * 3600 + 300)

    def can_afford(self, dph, minutes=15):
        """True if adding a box at `dph` leaves `minutes` of the whole fleet under the cap."""
        return self.spent() + (self.burn_rate() + dph) * minutes / 60.0 <= self.max_usd

    def at_cap(self, poll_s):
        return self.spent() + self.burn_rate() * (2 * poll_s + 60) / 3600.0 >= self.max_usd

    def poll_interval(self, run_, poll_s):
        """Seconds until the next tick: shorter once a round's last chunks are all handed out."""
        if run_ is not None and run_.ledger is not None and not run_.ledger.free:
            return min(poll_s, TAIL_POLL_S)
        return poll_s

    def tick(self, run_):
        """One round of work, never blocked by one slow box: boxes that came up start the stage
        (in parallel, on the pool), grinding boxes are polled (likewise), and whatever polls have
        come back are checked, hit by hit; boxes that misbehave are retired."""
        now = self.clock()
        gap = now - getattr(self, '_last_tick', now)
        self._last_tick = now
        if gap > 5 * max(POLL_S, 60):
            self.log('no tick for %s: this machine was asleep or this process was stopped. The '
                     'boxes kept grinding and billing; catching up on their hits now. Keep it '
                     'awake during a run.' % _dur(gap))
        self.reap_provisioning()
        self.reap_starts()
        self.stamp_alive()
        for b in self.live():
            if b.state == 'retired' and not b.destroying and \
                    now - (b.destroy_at or now) >= DESTROY_RETRY_S:
                self._destroy_later(b)
        if self._orphans_until is not None and now < self._orphans_until and \
                (self._last_sweep is None or now - self._last_sweep >= 60):
            self.sweep_orphans()
        for b in self.grinding():
            if b.run is not run_:
                self.stop(b, b.run)            # its start was in flight when that stage ended
        if run_.ledger is not None:
            # each GPU's queue reaches QUEUE_AHEAD_S ahead, but no further than its share of
            # what is left, so the last chunks are spread over the fleet rather than queued
            # behind one box
            zps = sum(self.expected_rate(b, run_.prob['track']) / run_.tries_per_z * b.gpus
                      for b in self.working() if b.state in ('ready', 'starting', 'grinding'))
            run_.ahead_s = min(QUEUE_AHEAD_S, run_.ledger.free_z() / zps) if zps else 0.0
        for b in self.working():
            if b.state == 'ready':
                self.start(b, run_)
        self.poll(run_)
        self.save_ledger(run_)

    def counted_equiv(self):
        """4090-equivalents the fleet counts on for its size: every working box but those still
        not reachable HEDGE_S after renting (see HEDGE_S), whose replacements rent meanwhile."""
        now = self.clock()
        return sum(b.equiv for b in self.working()
                   if not (b.state == 'booting' and now - b.created > HEDGE_S))

    def top_up(self, run_, offers, state):
        """Replace retired (or hopelessly slow-booting) boxes from fresh offers no dearer than the
        plan allows, while the cap and the spares allow."""
        want = state.get('want_gpus', 0)
        self._refresh_backlog(state)
        backlog = state.setdefault('backlog', [])
        # with no box left at all, any replacement beats none
        cap = state.get('max_replace_price') if self.working() else None
        while backlog and self.spares > 0 and self.counted_equiv() < want - 1e-9:
            short = want - self.counted_equiv()
            o = next((x for x in backlog if equiv(x) <= short + 0.25 and
                      (cap is None or x['dph'] / equiv(x) <= cap + 1e-12)), None)
            if o is None or not self.can_afford(o['dph']):
                break
            backlog.remove(o)
            state.setdefault('tried', set()).add(o['id'])
            try:
                self.rent(o)
                self.spares -= 1               # a failed rent costs nothing, and no spare
            except VastError as e:
                self.log('offer %d is gone (%s)' % (o['id'], str(e)[:120]))
        if not self.working():
            raise PqbError('no box left to grind on: %s' % ('; '.join(
                '%d: %s' % (b.iid, b.why) for b in self.boxes if b.why) or 'none could be rented'))

    def _refresh_backlog(self, state):
        """While the fleet is short, ask vast.ai (on a worker, at most every REFRESH_S) for what
        is for rent now: the list the plan was made from goes stale within minutes (26 offers
        were gone when tried on 2026-11-14), and cheaper ones appear."""
        fn = state.get('refresh')
        fut = state.get('refreshing')
        if fut is not None and fut.done():
            state['refreshing'] = None
            try:
                fresh = fut.result()
            except Exception as e:             # a failed refresh keeps the old list
                self.log('could not refresh the offers: %s' % str(e)[:120])
            else:
                used = {b.offer.get('machine_id') for b in self.boxes} - {None}
                tried = state.setdefault('tried', set())
                state['backlog'] = [o for o in fresh if o['id'] not in tried and
                                    o.get('machine_id') not in used and
                                    not self.hosts.bad(o.get('machine_id'), self.clock()) and
                                    buildable(o.get('gpu_name'), self.image)]
        if fn is None or state.get('refreshing') is not None or \
                self.counted_equiv() >= state.get('want_gpus', 0) - 1e-9:
            return
        now = self.clock()
        if now - state.get('refreshed_at', now - REFRESH_S) < REFRESH_S:
            return
        state['refreshed_at'] = now
        state['refreshing'] = self.pool.submit(fn)

    # -- stages ----------------------------------------------------------------------------
    def start(self, b, run):
        """Start `run` on box `b` with one SSH command, on the pool: it stops whatever the box
        was grinding, uploads the problem, queues the first round ranges and launches the
        grinders. `reap_starts` collects it."""
        b.reset_stage()
        b.last_rates = {}
        b.stage, b.run, b.ledger = run.stage, run, run.ledger
        b.epoch += 1
        b.poll_failures, b.released, b.last_poll_ok = 0, False, None
        q = ''
        if run.ledger is not None:
            q = ''.join(' %d %d %d' % x for x in self._dispense(b, run))
        cmd = 'sh %s/start.sh %s %d%s' % (REMOTE, run.dir, b.gpus, q)
        b.state = 'starting'
        self.starting[b.iid] = (self.pool.submit(b.ssh.run, cmd, START_TIMEOUT_S, run.txt),
                                b.epoch)

    def reap_starts(self):
        for iid, (fut, epoch) in list(self.starting.items()):
            if not fut.done():
                continue
            del self.starting[iid]
            b = self._box(iid)
            if b.destroyed is not None or b.state != 'starting' or b.epoch != epoch:
                continue
            try:
                fut.result()
            except Exception as e:
                self.evict(b, 'could not start: %s' % e)
                continue
            b.stage_started = self.clock()
            b.state = 'grinding'

    def stop(self, b, run):
        """Take `b` off `run`, here only: the next start on the box stops its grinders."""
        b.last_rates = b.rate(run.tries_per_z)
        self._fold(b)
        if b.ledger is not None:
            b.ledger.release(b.iid)
        self.pulling.pop(b.iid, None)
        b.reset_stage()
        b.state = 'ready'

    @staticmethod
    def _fold(b):
        """Move the work `b` reported into its run's tally, before the box stops counting."""
        if b.run is not None:
            b.run.z_done += sum(b.z.values())
        b.z = {}

    def poll(self, run_):
        """Send a pull to every grinding box that has none in flight, wait up to `pull_wait`
        for answers, and absorb what came back. A straggler's pull stays in flight and is
        absorbed by a later tick."""
        for b in self.grinding():
            if b.iid not in self.pulling and b.run is run_:
                req = self._pull_request(b, run_)
                self.pulling[b.iid] = (self.pool.submit(self._pull, b, run_, req), b.epoch,
                                       time.monotonic())
        futs = [f for f, _e, _t in self.pulling.values()]
        if futs:
            concurrent.futures.wait(futs, timeout=self.pull_wait)
        back = []
        for iid, (fut, epoch, _t) in list(self.pulling.items()):
            if not fut.done():
                continue
            del self.pulling[iid]
            b = self._box(iid)
            if b.state == 'grinding' and b.destroyed is None and b.epoch == epoch and \
                    b.run is run_:
                back.append((b, _try(fut.result)))
        for b, res in back:
            b.last_poll_ok = not isinstance(res, Exception)
        outage = self._outage()
        for b, res in back:
            if isinstance(res, Exception):
                self.log('%s: poll failed (%s)' % (b.label(), res))
                if not outage:
                    self._poll_failed(b, run_)
                continue
            b.poll_failures, b.released = 0, False
            try:
                self.absorb(b, run_, res)
            except _gpu.HitMismatch as e:
                self.evict(b, str(e))
                continue
            self.judge(b, run_)

    def _outage(self):
        """Whether most of the fleet failing to answer is this machine's network. Decided from
        every box's latest pull, not from the pulls that happened to finish in this tick: a
        refused connection fails at once, a timeout 25 s later, in another tick."""
        def failing():
            # a pull still out after a whole wait counts with the failed ones: it is a timeout
            # that has not happened yet
            t = time.monotonic()
            slow = {iid for iid, (f, _e, t0) in self.pulling.items()
                    if not f.done() and t - t0 >= self.pull_wait}
            g = self.grinding()
            return g, [b for b in g if b.last_poll_ok is False or b.iid in slow]
        g, bad = failing()
        now = self.clock()
        if len(g) < OUTAGE_MIN_BOXES or len(bad) <= len(g) / 2.0:
            if self._outage_since is not None:
                self.log('boxes answer again')
            self._outage_since, self._outage_overruled = None, False
            return False
        if self._outage_since is None:
            self._outage_since = now
            self.log('%d of %d boxes do not answer: that looks like this machine\'s network, '
                     'not theirs, so it is not held against them' % (len(bad), len(g)))
        # Ask vast.ai what is left, at most once a minute: after a long sleep every box's
        # dead-man switch has fired, and the boxes will never answer again.
        if self._outage_api_at is None or now - self._outage_api_at >= 60:
            self._outage_api_at = now
            if self.check_vanished():
                self._api_ok_at = now
            g, bad = failing()
            if len(g) < OUTAGE_MIN_BOXES or len(bad) <= len(g) / 2.0:
                self._outage_since = None
                return False
        api = self._api_ok_at is not None and now - self._api_ok_at <= 120
        if api and now - self._outage_since > OUTAGE_GRACE_S:
            if not self._outage_overruled:
                self._outage_overruled = True
                self.log('vast.ai answers but most boxes have not for %s: no longer treated as '
                         'this machine\'s network' % _dur(now - self._outage_since))
            return False
        return True

    def _poll_failed(self, b, run_):
        b.poll_failures += 1
        if b.poll_failures >= EVICT_AFTER:
            self.evict(b, 'unreachable for %d polls' % b.poll_failures)
        elif run_.ledger is not None and b.ledger is run_.ledger and not b.released and \
                b.poll_failures >= REDISPENSE_AFTER:
            # Its chunks go to boxes that answer. Should it come back and finish them too,
            # crediting a range twice changes nothing.
            back = run_.ledger.release(b.iid)
            b.released = True
            if back:
                self.log('%s: %d chunk(s) go to other boxes while it does not answer'
                         % (b.label(), len(back)))

    def _pull_request(self, b, run):
        req = ''.join('%s %d\n' % (k, v) for k, v in sorted(b.offsets.items()))
        # no new work for a box whose last pull failed: it would sit in its queue, out of reach
        if run.ledger is not None and b.ledger is run.ledger and not b.poll_failures:
            req += ''.join('Q %d %d %d\n' % x for x in self._dispense(b, run))
        return req

    def _pull(self, b, run, req):
        return parse_pull(b.ssh.run('sh %s/pull.sh %s' % (REMOTE, run.dir),
                                    timeout=PULL_TIMEOUT_S, data=req.encode()))

    def _dispense(self, b, run):
        """Round chunks for each of the box's GPUs, as (GPU, lo, hi). Recorded as sent before
        the command carrying them runs: absorb() checks them against the box's queue files."""
        zps = self.expected_rate(b, run.prob['track']) / run.tries_per_z
        out = []
        for g in range(b.gpus):
            for lo, hi in run.ledger.dispense(b.iid, g, zps * run.ahead_s):
                b.qsent.setdefault(g, set()).add('%d %d' % (lo, hi))
                b.given_at.setdefault(g, self.clock())
                b.fed_at[g] = self.clock()
                out.append((g, lo, hi))
        return out

    def absorb(self, b, run, got):
        """Feed one pull's bytes through the checker; returns the hit lines consumed."""
        n = 0
        b.behind = False
        led = run.ledger if b.ledger is run.ledger else None
        reported = []
        for name, row in sorted(got.items()):
            off, body = row[0], row[1]
            if len(row) == 3 and name.startswith('hits.'):
                b.behind = True               # more on the box than one pull carries
            if off != b.offsets.get(name, 0):
                continue
            cut = body.rfind(b'\n') + 1
            if not cut:
                continue
            b.offsets[name] = off + cut
            lines = body[:cut].decode('utf-8', 'replace').splitlines()
            kind, g = name.split('.')[0], int(name.split('.')[1])
            if kind == 'hits':
                for ln in lines:
                    if ln.strip():
                        c = run.checker.check(ln)
                        if led is not None and not led.was_given(b.iid, g, c.nonce):
                            raise BadWork('GPU hit %r is from a subset GPU %d was never given'
                                          % (ln[:120], g))
                        b.hits += 1
                        b.hits_g[g] = b.hits_g.get(g, 0) + 1
                        n += 1
            elif kind == 'log':
                for ln in lines:
                    if ln.startswith('@lost'):
                        raise BoxFault('GPU %d lost the hits of a batch (%s): it cannot be '
                                       'trusted with work' % (g, ln[len('@lost'):].strip()[:120]))
                    if ln.startswith('@batch'):
                        try:
                            rec = json.loads(ln[len('@batch'):])
                        except ValueError:
                            continue
                        b.last_batch[g] = self.clock()
                        if led is not None:
                            if 'lo' not in rec or 'hi' not in rec:
                                raise BadWork('its grinder reports round work without the range '
                                              'searched: it does not take --queue')
                            lo, hi = int(rec['lo']), int(rec['hi'])
                            z = led.record(b.iid, g, lo, hi)
                            if z != int(rec['z']):
                                raise BadWork('reports %s z-blocks for prefix ranks %d..%d, '
                                              'which hold %d' % (rec['z'], lo, hi, z))
                            reported.append((lo, hi))
                        b.z[g] = b.z.get(g, 0) + int(rec['z'])
                        rows = b.recent.setdefault(g, [])
                        rows.append((int(rec['z']), float(rec['wall_ms'])))
                        del rows[:-40]
            elif kind == 'q':
                b.qconf.setdefault(g, set()).update(ln.strip() for ln in lines)
            else:
                b.errors = (b.errors + '\n'.join(lines))[-2000:]
        if led is not None:
            # pull.sh reads the hits files after the logs, and the grinder writes a batch's hits
            # before its @batch line, so a batch logged in this pull has every hit in this pull,
            # unless a hits file had more than one pull carries: then crediting waits for a pull
            # that has caught up.
            b.unconfirmed += reported
            if not b.behind:
                for lo, hi in b.unconfirmed:
                    led.credit(lo, hi)
                b.unconfirmed = []
            # Queue lines from a command that failed and never reached the box: back to the pool.
            for g, sent in b.qsent.items():
                lost = sent - b.qconf.get(g, set())
                if lost:
                    led.unassign(b.iid, g, [tuple(map(int, x.split())) for x in lost])
                    sent -= lost
        return n

    def judge(self, b, run):
        """Evict a box that runs slow or whose hit count does not match its claimed work."""
        if b.stage_started is None or self.clock() - b.stage_started < PROBATION_S:
            if b.errors and not b.z and self.clock() - (b.stage_started or 0) > 30:
                self._retire_bad(b, 'grinder fails: %s' % b.errors.strip()[-200:])
            return
        ref = self.expected_rate(b, run.prob['track'])
        rates = b.rate(run.tries_per_z)
        now = self.clock()
        stalled = self.stalled(b, run, ref, now)
        if stalled:
            self._retire_bad(b, 'GPU %s logged no work for over %d s while holding some: its '
                                'grinder is gone'
                             % (','.join(map(str, stalled)), self.stall_limit(run, ref)))
            return
        # a round GPU is judged from its own first queued chunk on: near the end of a round
        # there may be nothing left to give it, and that is not the card's fault
        waiting = set() if run.ledger is None else {
            g for g in range(b.gpus)
            if g not in rates and now - b.given_at.get(g, now) < PROBATION_S}
        slow = [g for g in range(b.gpus)
                if g not in waiting and rates.get(g, 0) < self.min_rate_fraction * ref]
        if slow:
            self._retire_bad(b, 'GPU %s at %s trials/s, below %d%% of a measured %s (%s)' % (
                ','.join(map(str, slow)), ', '.join('%.2fG' % (rates.get(g, 0) / 1e9)
                                                    for g in slow),
                100 * self.min_rate_fraction, b.model, _g(ref)))
            return
        # One-sided: a box cannot make up hits (each is re-derived here), so only a shortfall
        # means work claimed and not done. Skipped while a backlog is still coming in. No batch
        # is in flight: pull.sh reads the hits after the logs (see PULL_SH).
        if b.behind:
            return
        scale = run.tries_per_z / 2.0 ** run.gate_bits
        want = sum(b.z.values()) * scale
        tol = YIELD_SIGMAS * math.sqrt(want) + 50
        if b.hits < want - tol:
            per = ', '.join('GPU %d %d/%.0f' % (g, b.hits_g.get(g, 0), b.z.get(g, 0) * scale)
                            for g in range(b.gpus))
            self._retire_bad(b, '%d hits for work that should give %.0f (%s): it is not doing '
                                'the search it reports' % (b.hits, want, per))

    def stall_limit(self, run, ref):
        if run.ledger is None or not ref:
            return STALL_S
        chunk_s = run.ledger.space / float(run.ledger.chunks) / (ref / run.tries_per_z)
        return max(STALL_S, 3 * chunk_s)

    def stalled(self, b, run, ref, now):
        """GPUs of `b` that hold work and have logged no batch for `stall_limit`. A round GPU
        with nothing queued is waiting, not stalled."""
        limit = self.stall_limit(run, ref)
        out = []
        for g in range(b.gpus):
            if run.ledger is not None and b.ledger is run.ledger and \
                    not run.ledger.outstanding_z(b.iid, g):
                continue
            since = max(b.last_batch.get(g, 0), b.fed_at.get(g, 0), b.stage_started or 0)
            if now - since > limit:
                out.append(g)
        return out

    def stamp_alive(self, force=False):
        """cloud/alive.json: this run's label and the time. A later run from a copy of this
        workdir (on another machine, where the lock cannot see us) reads it before destroying
        anything (`reap_prior`)."""
        now = self.clock()
        if not force and self._alive_at is not None and now - self._alive_at < ALIVE_S:
            return
        self._alive_at = now
        path = os.path.join(self.dir, 'alive.json')
        with open(path + '.tmp', 'w') as f:
            json.dump({'label': self.run_label, 't': now, 'pid': os.getpid()}, f)
        os.replace(path + '.tmp', path)

    def check_vanished(self):
        """Ask vast.ai which live boxes still exist: the ones it no longer lists (a dead-man
        switch fired while this machine slept) are destroyed, and their work goes back. Returns
        False if vast.ai did not answer."""
        try:                                  # on the main thread, during an outage: bounded
            listed = {int(i['id']) for i in _bounded(self.api.instances, 30)
                      if i.get('id') is not None}
        except (VastError, concurrent.futures.TimeoutError):
            return False
        now = self.clock()
        for b in self.live():
            if b.iid not in listed:
                self.log('%s is gone from vast.ai (its dead-man switch fired?)' % b.label())
                b.why = b.why or 'gone from vast.ai'
                b.destroyed, b.state = now, 'destroyed'
                self._fold(b)
                if b.ledger is not None:
                    b.ledger.release(b.iid)
                self.pulling.pop(b.iid, None)
        self.save()
        return True

    def evict(self, b, why):
        """Retire `b` now: off every count, its unfinished chunks to the others. The destroy is
        retried in the background (and again at teardown), so a slow API never stalls a tick."""
        b.why = why
        self.log('retiring %s: %s' % (b.label(), why))
        self._fold(b)
        if b.destroyed is None:
            b.state = 'retired'
        if b.ledger is not None:
            back = b.ledger.release(b.iid)
            if back:
                self.log('%d chunk(s) of %s go back to the pool' % (len(back), b.label()))
        self.pulling.pop(b.iid, None)
        self.starting.pop(b.iid, None)
        self.save()
        self._destroy_later(b)

    def _destroy_later(self, b):
        b.destroying = True
        try:
            self.reaper.submit(self.destroy, b)
        except RuntimeError:                  # shut down: the teardown is destroying it
            b.destroying = False

    def destroy(self, b):
        if b.destroyed is not None:
            b.destroying = False
            return True
        ok = False
        for attempt in range(4):
            try:
                self.api.destroy(b.iid)
                ok = True
                break
            except (VastError, OSError) as e:
                self.log('destroy %d failed (%s), retrying' % (b.iid, e))
                self.sleep(2 ** attempt)
        if ok and b.destroyed is None:
            b.destroyed = self.clock()
            b.state = 'destroyed'
            self._fold(b)
            if b.ledger is not None:          # what it had not finished goes to the others
                back = b.ledger.release(b.iid)
                if back:
                    self.log('%d chunk(s) of %s go back to the pool' % (len(back), b.label()))
        b.destroying, b.destroy_at = False, self.clock()
        self.save()
        return ok

    def destroy_all(self):
        """Destroy every live box, then ask vast.ai what is still ours: a recorded id, or this
        run's own label (a create that failed on our side). Returns what is still listed."""
        self.reaper.shutdown(wait=False, cancel_futures=True)
        self.pool.shutdown(wait=False, cancel_futures=True)
        self.boot_pool.shutdown(wait=False, cancel_futures=True)
        live = self.live()
        if live:
            self.log('destroying %d instance(s)' % len(live))
        ex = _DaemonPool(16)
        futs = [ex.submit(self.destroy, b) for b in live]
        # bounded: with vast.ai down, retries could otherwise hold the terminal for many minutes
        concurrent.futures.wait(futs, timeout=TEARDOWN_WAIT_S)
        mine = {b.iid for b in self.boxes}

        def ours(i):
            return i.get('id') is not None and (int(i['id']) in mine or
                                                i.get('label') == self.run_label)

        def undestroyed():
            return sorted(b.iid for b in self.boxes if b.destroyed is None)
        try:
            left = [i for i in _bounded(self.api.instances, TEARDOWN_WAIT_S / 2) if ours(i)]
        except (VastError, concurrent.futures.TimeoutError) as e:
            still = undestroyed()
            if still:
                self.log('could not confirm teardown with vast.ai (%s): %s may still be running'
                         % (e or 'no answer', ', '.join(map(str, still))))
            else:
                self.log('every box was destroyed; vast.ai could not list the account to '
                         'double-check (%s). `pqb cloud cleanup` checks again' % (e or 'no answer'))
            self.save()
            return undestroyed()
        for inst in left:                     # one more go at anything vast.ai still lists
            if int(inst['id']) not in mine:
                self.log('destroying instance %s: it carries this run\'s label, but its create '
                         'call failed here, so it was never used' % inst['id'])
                o = {'id': -1, 'num_gpus': int(inst.get('num_gpus') or 1),
                     'dph': float(inst.get('dph_total') or 0),
                     'gpu_name': str(inst.get('gpu_name') or '?')}
                b = Box(o, int(inst['id']), self.clock())
                b.why = 'rented by a create call that failed on our side'
                with self.lock:
                    self.boxes.append(b)
            try:
                _bounded(lambda: self.api.destroy(int(inst['id'])), 30)
            except (VastError, concurrent.futures.TimeoutError):
                pass
        mine = {b.iid for b in self.boxes}
        try:
            left = [int(i['id']) for i in _bounded(self.api.instances, 30) if ours(i)]
        except (VastError, concurrent.futures.TimeoutError):
            left = [int(i['id']) for i in left]
        now = self.clock()
        for b in self.boxes:
            if b.destroyed is None and b.iid not in left:
                b.destroyed, b.state = now, 'destroyed'
        self.save()
        return left


# ---------------------------------------------------------------------------------- saved rounds
# A round's credited ranges are saved in <workdir>/cloud/ledger-<packet digest>.json, by the
# vast.ai fleet and by the local Metal driver alike: either can resume a round the other began.
def ledger_path(cloud_dir, run_):
    dg = getattr(run_.packet, 'digest', None)
    if run_.ledger is None or not dg or not getattr(run_, 'persist', True):
        return None
    return os.path.join(cloud_dir, 'ledger-%s.json' % dg[:32])


def save_ledger(cloud_dir, run_):
    """Write `run_`'s credited ranges now. Once a full solution is in, the batch that found it is
    credited but the solution is not written yet: saving then could make a later run resume past
    it, never to see it, so nothing is saved."""
    path = ledger_path(cloud_dir, run_)
    if path is None or run_.checker.best_full:
        return
    led = run_.ledger
    data = {'version': 1, 'digest': run_.packet.digest, 'stage': run_.stage,
            'n_slots': led.n, 't': led.t, 'coverage': led.coverage(),
            'credited': led.credited()}
    os.makedirs(cloud_dir, exist_ok=True)
    tmp = path + '.tmp'
    with open(tmp, 'w') as f:
        json.dump(data, f)
    os.replace(tmp, path)


def resume_ledger(cloud_dir, run_, log):
    """Credit what an earlier run searched of this same round. Returns z-blocks restored."""
    path = ledger_path(cloud_dir, run_)
    if path is None or not os.path.isfile(path):
        return 0
    try:
        with open(path) as f:
            data = json.load(f)
        if data.get('digest') != run_.packet.digest or \
                (data.get('n_slots'), data.get('t')) != (run_.ledger.n, run_.ledger.t):
            return 0
        z = run_.ledger.restore([tuple(x) for x in data.get('credited', [])])
    except (OSError, ValueError, TypeError, KeyError, IndexError) as e:
        log('stage %d: ignoring a saved search that does not read (%s)' % (run_.stage, e))
        return 0
    if z:
        log('stage %d: resuming the search an earlier run from here began: %.2f%% of '
            'the space is already searched, each subset once'
            % (run_.stage, 100 * run_.ledger.coverage()))
    return z


def drop_ledger(cloud_dir, run_):
    path = ledger_path(cloud_dir, run_)
    if path is not None and os.path.isfile(path):
        os.remove(path)


def saved_coverage(workdir, packet):
    """Share of `packet`'s round that an earlier run from `workdir` searched and saved (see
    Fleet.save_ledger): 0.0 for none, and for the pinning stage."""
    dg = getattr(packet, 'digest', None)
    if not dg:
        return 0.0
    try:
        with open(os.path.join(workdir, 'cloud', 'ledger-%s.json' % dg[:32])) as f:
            data = json.load(f)
        return float(data.get('coverage') or 0.0) if data.get('digest') == dg else 0.0
    except (OSError, ValueError, TypeError, AttributeError):
        return 0.0


def _g(rate):
    return '%.2fG' % (rate / 1e9)


# ---------------------------------------------------------------------------------- stage flow
def next_stage(lock, directory, require_full=True):
    """(stage index, packet) of the first stage without a verified full solution, or
    (None, None) when every stage has one. `require_full=False` counts partial solves as solved
    (a pipeline rehearsal: `pqb grind local --partial N`)."""
    plan = _grind.witness_plan(lock, directory, require_full=require_full)
    done = len(plan['stages']) if plan else 0
    R = lock._res['params']['R']
    if done > R:
        return None, None
    ppath, _r = _grind.stage_files(directory, done)
    if done == 0 and not os.path.isfile(ppath):
        raise PqbError('no stage-0 packet in %s: run `pqb grind export --to ADDRESS` '
                       'first. It binds the grind to the transaction you will broadcast.'
                       % directory)
    if done > 0:
        want = export_round(lock, directory, done, plan)
        if not os.path.isfile(ppath) or _grind.Packet.load(ppath).digest != want.digest:
            want.save(ppath)
    return done, _grind.Packet.load(ppath)


def export_round(lock, directory, stage, plan):
    """The round packet `pqb grind export` would write, from the stage-0 packet's own
    transaction template: the destination and fee were fixed when stage 0 was exported."""
    p0 = _grind.Packet.load(_grind.stage_files(directory, 0)[0])
    menu = p0.get('menu') or {}
    budget = menu['disclosed'] if menu and menu.get('disclosed') != menu.get('total') else None
    packets = _grind.packets_for_lock(lock, p0['tx_template'], menu_point_budget=budget,
                                      pin_nonce=plan['pin_nonce'],
                                      prior_selections=plan['selection'])
    got = [p for p in packets if p['stage'] == stage]
    if not got:
        raise PqbError('could not export stage %d' % stage)
    return got[0]


def repin(directory, stage, why):
    """Abandon the pinning solution and every round after it: they move to repinned-N/."""
    k = 1
    while os.path.exists(os.path.join(directory, 'repinned-%d' % k)):
        k += 1
    dest = os.path.join(directory, 'repinned-%d' % k)
    os.makedirs(dest)
    for s in range(0, 64):
        ppath, rpath = _grind.stage_files(directory, s)
        if s > 0 and os.path.isfile(ppath):
            shutil.move(ppath, dest)
        if os.path.isfile(rpath):
            shutil.move(rpath, dest)
    with open(os.path.join(dest, 'WHY.txt'), 'w') as f:
        f.write('stage %d abandoned: %s\n' % (stage, why))
    return dest


def write_solution(run, lock, directory, searched, by='the vast.ai fleet'):
    best = run.checker.best
    path = _grind.stage_files(directory, run.stage)[1]
    result = _grind.write_result(
        path, run.packet, best, int(searched), time.time() - run.started,
        note='found by %s: %d GPU gate hits at %d bits, every one re-derived '
             'locally' % (by, run.checker.checked, run.gate_bits))
    out = _grind.verify(lock, run.packet, result)
    if not (out['valid_der'] and out['hashtype_ok']
            and out.get('puzzle_key_recoverable', True)):
        os.replace(path, path + '.rejected')
        raise GrindError('stage %d: the fleet\'s solution did not verify from the vault' %
                         run.stage)
    return path, out


class _Signals:
    """SIGTERM and SIGHUP raise KeyboardInterrupt, so the teardown in `finally` runs."""

    def __enter__(self):
        self.old = {}
        for s in (signal.SIGTERM, getattr(signal, 'SIGHUP', None)):
            if s is not None:
                try:
                    self.old[s] = signal.signal(s, self._raise)
                except ValueError:          # not the main thread (tests)
                    pass
        return self

    @staticmethod
    def _raise(signum, frame):
        raise KeyboardInterrupt

    def __exit__(self, *exc):
        for s, h in self.old.items():
            signal.signal(s, h)
        return False


def keep_awake():
    """macOS: keep this machine awake while boxes bill (-s holds off system sleep on AC power;
    a closed lid on battery still sleeps). Returns the process or None."""
    if shutil.which('caffeinate'):
        try:
            return subprocess.Popen(['caffeinate', '-i', '-s', '-w', str(os.getpid())],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except OSError:
            return None
    return None


def run(fleet, lock, directory, offers, models, vault=None, stop_after=None, spare_offers=(),
        poll_s=POLL_S, refresh=None):
    """Rent `offers`, grind until every stage is solved (or the cap), destroy everything.

    Returns a report dict. Teardown happens before any exception propagates."""
    report = {'mode': 'spend', 'stages': [], 'outcome': None, 'boxes': [], 'repins': 0}
    state = {'run': None}

    def save_solution(run_):
        """Write and verify `run_`'s full solution, record it, forget the round's saved search.
        Also called by the teardown, so a solution found in the tick that the run then dies in
        (no box left, Ctrl-C, an error) is never lost."""
        searched = run_.searched(fleet.boxes)
        path, out = write_solution(run_, lock, directory, searched)
        run_.written = True
        fleet.drop_ledger(run_)
        rec = _stage_record(run_, fleet, searched, True)
        report['stages'].append(rec)
        fleet.log('stage %d SOLVED in %s: digest %s..., verified from the vault'
                  % (run_.stage, _dur(rec['seconds']), out['digest'][:16]))
        if vault is not None:
            vault.record('cloud-solved', stage=run_.stage, digest=out['digest'],
                         nonce=out['nonce'], gpu_hits=run_.checker.checked,
                         seconds=round(rec['seconds']))
        return out
    state['save_solution'] = save_solution

    def body():
        _rent_initial(fleet, offers, state, spare_offers, refresh=refresh)
        stage, packet = next_stage(lock, directory)
        if stage is None:
            report['outcome'] = 'already solved'
            return
        state['run'] = run_ = _new_run(fleet, packet, models[stage])
        last = 0
        while True:
            fleet.tick(run_)
            ck = run_.checker
            if ck.best_full:                   # before anything else can fail or be interrupted
                for b in fleet.grinding():
                    fleet.stop(b, run_)
                save_solution(run_)
                state['run'] = None
                _progress(fleet, 'solved', run_, None)
                if stop_after is not None and stage >= stop_after:
                    report['outcome'] = 'stopped after stage %d' % stage
                    return
                stage, packet = next_stage(lock, directory)
                if stage is None:
                    report['outcome'] = 'solved'
                    return
                state['run'] = run_ = _new_run(fleet, packet, models[stage])
                continue
            fleet.top_up(run_, offers, state)
            cov = run_.coverage(fleet.grinding())
            if run_.ledger is not None and run_.ledger.exhausted():
                for b in fleet.grinding():
                    fleet.stop(b, run_)
                report['stages'].append(_stage_record(run_, fleet, run_.searched(fleet.boxes),
                                                      False))
                state['run'] = None
                why = ('searched all %s subsets of its space, each once, without a solution: '
                       'this pinning has none here' % format(run_.ledger.space, ','))
                dest = repin(directory, stage, why)
                fleet.drop_ledger(run_)
                report['repins'] += 1
                fleet.log('stage %d: %s. Its solutions moved to %s' % (stage, why, dest))
                if vault is not None:
                    vault.record('cloud-repin', stage=stage, coverage=round(cov, 3))
                stage, packet = next_stage(lock, directory)
                state['run'] = run_ = _new_run(fleet, packet, models[stage])
                continue
            if fleet.at_cap(poll_s):
                report['outcome'] = 'spend cap'
                fleet.log('spend cap: $%.2f of $%.2f; stopping' % (fleet.spent(), fleet.max_usd))
                return
            if fleet.clock() - last >= poll_s:
                last = fleet.clock()
                fleet.ui.status(_status_line(fleet, run_, cov, fleet.t0))
                _progress(fleet, 'status', run_, cov)
            fleet.sleep(fleet.poll_interval(run_, poll_s))

    return _with_teardown(fleet, report, state, body)


def bench(fleet, packets, offers, grind_seconds, spare_offers=(), poll_s=POLL_S, refresh=None):
    """Rent `offers`, grind each packet for `grind_seconds` once the boxes are up, verify every
    hit, destroy everything. The measured rates are real-run rates on real packets."""
    report = {'mode': 'bench', 'stages': [], 'outcome': None, 'boxes': [], 'repins': 0}
    state = {'run': None}

    def body():
        _rent_initial(fleet, offers, state, spare_offers, refresh=refresh)
        for packet in packets:
            state['run'] = run_ = _new_run(fleet, packet, None, persist=False)
            began = None
            last = 0
            while True:
                fleet.tick(run_)
                fleet.top_up(run_, offers, state)
                g = fleet.grinding()
                if g and began is None:
                    began = min(b.stage_started for b in g)
                if not fleet.provisioning and not fleet.starting and g and \
                        all(fleet.clock() - b.stage_started >= grind_seconds for b in g):
                    fleet.tick(run_)                    # one last pull
                    break
                if fleet.at_cap(poll_s):
                    report['outcome'] = 'spend cap'
                    return
                if fleet.clock() - last >= poll_s:
                    last = fleet.clock()
                    fleet.ui.status(_status_line(fleet, run_, None, fleet.t0))
                fleet.sleep(min(poll_s, max(1.0, grind_seconds / 4.0)))
            for b in fleet.grinding():
                fleet.stop(b, run_)
            report['stages'].append(_stage_record(run_, fleet, run_.searched(fleet.boxes),
                                                  run_.checker.best_full))
            state['run'] = None
        report['outcome'] = 'done'

    return _with_teardown(fleet, report, state, body)


def _rent_initial(fleet, offers, state, spare_offers=(), attempts=12, refresh=None):
    """Rent the chosen offers. An offer somebody else took in the meantime (it happens within
    seconds) is replaced from `spare_offers` straight away: a failed rent costs nothing, so it
    does not use up a spare. Whatever is left over replaces boxes that fail validation."""
    unbuildable = [o for o in offers if not buildable(o.get('gpu_name'), fleet.image)]
    if unbuildable:
        fleet.log('not renting %d offer(s) of cards %s cannot build the grinder for (Blackwell '
                  'needs CUDA %d.%d+)' % (len(unbuildable), fleet.image, *BLACKWELL_CUDA))
    offers = [o for o in offers if o not in unbuildable]
    taken = {o['id'] for o in offers}
    backlog = [o for o in spare_offers if o['id'] not in taken and
               buildable(o.get('gpu_name'), fleet.image)]
    fleet.planned_dph = sum(o['dph'] for o in offers)
    state['want_gpus'] = sum(equiv(o) for o in offers)
    if offers:
        state['max_replace_price'] = max(
            max(o['dph'] / equiv(o) for o in offers) * (1 + REPLACE_PREMIUM),
            sum(o['dph'] for o in offers) / sum(equiv(o) for o in offers) * (1 + REPLACE_SLACK))
    state['tried'] = {o['id'] for o in offers}
    if refresh is not None:
        state['refresh'], state['refreshed_at'] = refresh, fleet.clock()
    if fleet.spares is None:
        # every box may be replaced once, and the cap decides when that stops
        fleet.spares = max(DEFAULT_MIN_SPARES, len(offers))
    todo = list(offers)
    while todo:
        o = todo.pop(0)
        if not fleet.can_afford(o['dph']):
            fleet.log('not renting offer %d: the spend cap leaves no room for it' % o['id'])
            continue
        try:
            fleet.rent(o)
            continue
        except VastError as e:
            fleet.log('offer %d is gone (%s)' % (o['id'], str(e)[:120]))
        attempts -= 1
        short = state['want_gpus'] - fleet.live_equiv() - sum(equiv(x) for x in todo)
        alt = next((x for x in backlog if equiv(x) <= short + 0.25), None)
        if alt is not None and attempts > 0:
            backlog.remove(alt)
            state['tried'].add(alt['id'])
            todo.insert(0, alt)
    state['backlog'] = backlog
    if not fleet.working():
        raise PqbError('could not rent anything')


def _new_run(fleet, packet, model, persist=True):
    run_ = StageRun(packet, model, gate_bits=fleet.gate_bits, persist=persist)
    fleet.log('stage %d (%s): search space %s, %d tries per z-block; the GPU problem reproduces '
              'pqb\'s own sighash'
              % (run_.stage, run_.prob['track'], _grind_space(packet), run_.tries_per_z))
    fleet.resume_ledger(run_)
    return run_


class _Shielded:
    """While the fleet is destroyed, SIGTERM and SIGHUP are ignored, and Ctrl-C only warns, with
    the instances still to destroy; a third one abandons the teardown (KeyboardInterrupt)."""

    ABANDON_AT = 3

    def __init__(self, fleet):
        self.fleet = fleet
        self.presses = 1                      # the Ctrl-C that started the teardown, if any

    def _int(self, signum, frame):
        self.presses += 1
        left = sorted(b.iid for b in self.fleet.live())
        if self.presses >= self.ABANDON_AT:
            raise KeyboardInterrupt
        self.fleet.log('still destroying %s. Ctrl-C again to abandon them: they would bill until '
                       '`pqb cloud cleanup` or their dead-man switch' % (left or 'nothing'))

    def __enter__(self):
        self.old = {}
        if threading.current_thread() is not threading.main_thread():
            return self
        for s, h in ((signal.SIGINT, self._int), (signal.SIGTERM, signal.SIG_IGN),
                     (getattr(signal, 'SIGHUP', None), signal.SIG_IGN)):
            if s is not None:
                try:
                    self.old[s] = signal.signal(s, h)
                except (ValueError, OSError):
                    pass
        return self

    def __exit__(self, *exc):
        for s, h in self.old.items():
            signal.signal(s, h)
        return False


def _with_teardown(fleet, report, state, body):
    fleet.t0 = fleet.clock()
    fleet.acquire()
    awake = keep_awake() if fleet.stay_awake else None
    try:
        with _Signals():
            if fleet.self_test:
                grinder_kat()                # built before renting: a failure here costs nothing
            fleet.reap_prior()
            body()
    except KeyboardInterrupt:
        report['outcome'] = 'interrupted'
        fleet.log('interrupted: tearing down')
    except Exception as e:
        report['outcome'] = 'error'
        report['error'] = '%s: %s' % (type(e).__name__, e)
        fleet.log('error: %s: tearing down' % report['error'])
        raise
    finally:
        # Destroying comes first: nothing below may stop it, and Ctrl-C only after warnings.
        try:
            with _Shielded(fleet):
                report['leftover'] = fleet.destroy_all()
        except KeyboardInterrupt:
            report['leftover'] = sorted(b.iid for b in fleet.live())
            fleet.log('teardown abandoned: STILL RUNNING %s. Run `pqb cloud cleanup` now'
                      % (report['leftover'] or 'nothing'))
        try:
            run_ = state.get('run')
            if run_ is not None and run_.checker.best_full and not run_.written and \
                    state.get('save_solution'):
                try:                          # found in the tick the run died in: keep it
                    state['save_solution'](run_)
                except Exception as e:
                    fleet.log('stage %d had a full solution, but writing it failed (%s); the '
                              'round\'s saved search excludes it, so a rerun finds it again'
                              % (run_.stage, e))
            if run_ is not None and not run_.written:
                fleet.save_ledger(run_, force=True)
                report['stages'].append(_stage_record(run_, fleet, run_.searched(fleet.boxes),
                                                      False))
            report['boxes'] = [{'iid': b.iid, 'gpus': b.gpus, 'model': b.model,
                                'equiv': round(b.equiv, 3), 'dph': b.dph,
                                'where': b.offer.get('where'), 'names': b.gpu_names,
                                'usd': round(b.spent(fleet.clock()), 4), 'why': b.why,
                                'boot_seconds': b.boot_seconds} for b in fleet.boxes]
            _learn_rates(fleet, report)
            report['spent_usd'] = round(fleet.spent(), 4)
            report['seconds'] = round(fleet.clock() - fleet.t0, 1)
            with open(os.path.join(fleet.dir, 'report-%s.json' % fleet.run_label), 'w') as f:
                json.dump(report, f, indent=1, default=str)
        finally:
            fleet.release()
            if awake is not None:
                awake.terminate()
    return report


def _learn_rates(fleet, report):
    """Feed every GPU's measured rate into the rate book, so later fleets use real numbers."""
    try:
        model = {b.iid: b.model for b in fleet.boxes}
        for st in report.get('stages', []):
            for key, r in st.get('rate_per_gpu', {}).items():
                fleet.rates.learn(model.get(int(key.split('/')[0])), st['track'], r)
        fleet.rates.save()
    except Exception as e:           # never let bookkeeping break a teardown
        fleet.log('could not save measured GPU rates: %s' % e)


def _try(fn):
    try:
        return fn()
    except Exception as e:          # surfaced per box by the caller
        return e


def _grind_space(packet):
    return '2^%.1f' % math.log2(packet['nonce_space'])


def _dur(s):
    s = int(s)
    return '%dh%02dm' % (s // 3600, s // 60 % 60) if s >= 3600 else '%dm%02ds' % (s // 60, s % 60)


def _stage_record(run_, fleet, searched, solved):
    rates = {}
    for b in fleet.boxes:
        if b.stage != run_.stage:     # retired before this stage, or never started it
            continue
        got = b.rate(run_.tries_per_z) or b.last_rates
        for g, r in got.items():
            rates['%d/%d' % (b.iid, g)] = round(r)
    return {'stage': run_.stage, 'track': run_.prob['track'], 'solved': solved,
            'seconds': round(time.time() - run_.started, 1),
            'searched': searched, 'hits_checked': run_.checker.checked,
            'canonical_rechecks': run_.checker.canonical, 'full_solutions': run_.checker.full,
            'best_der_bytes': run_.checker.best.der_bytes if run_.checker.best else 0,
            'rate_per_gpu': rates}


def _progress(fleet, kind, run_, cov):
    """A structured progress record for a UI, if the UI takes one."""
    fn = getattr(fleet.ui, 'progress', None)
    if fn is None:
        return
    g = fleet.grinding()
    rate = sum(sum(b.rate(run_.tries_per_z).values()) for b in g)
    fn({'kind': kind, 'stage': run_.stage, 'track': run_.prob['track'],
        'gpus': sum(b.gpus for b in g),
        'booting': _not_grinding(fleet)[0], 'starting': _not_grinding(fleet)[1],
        'rate': rate, 'coverage': cov, 'hits': run_.checker.checked,
        'expected_solve_s': (1.0 / run_.model.p / rate) if (rate and run_.model) else None,
        'spent_usd': round(fleet.spent(), 4), 'cap_usd': fleet.max_usd,
        'elapsed_s': round(fleet.clock() - fleet.t0, 1)})


def _not_grinding(fleet):
    """(GPUs still booting, GPUs up and starting the stage)."""
    up = ('ready', 'starting')
    w = [b for b in fleet.working() if b.state != 'grinding']
    return (sum(b.gpus for b in w if b.state not in up), sum(b.gpus for b in w if b.state in up))


def _status_line(fleet, run_, cov, t0):
    g = fleet.grinding()
    gpus = sum(b.gpus for b in g)
    rate = sum(sum(b.rate(run_.tries_per_z).values()) for b in g)
    booting, starting = _not_grinding(fleet)
    ck = run_.checker
    parts = ['stage %d %s' % (run_.stage, run_.prob['track']),
             '%d GPU%s %s/s' % (gpus, '' if gpus == 1 else 's', _g(rate))]
    if starting:
        # up and self-tested, the stage's start command in flight: seconds, not a boot
        parts.append('%d starting' % starting)
    if booting:
        parts.append('%d booting' % booting)
    if cov is not None:
        parts.append('%.1f%% of space searched' % (100 * cov))
    elif rate and run_.model is not None:
        left = 1.0 / run_.model.p / rate
        parts.append('~%s per expected solve' % _dur(left))
    parts.append('%s hits verified, best %d DER B' % (format(ck.checked, ','),
                                                      ck.best.der_bytes if ck.best else 0))
    parts.append('$%.2f/$%.2f' % (fleet.spent(), fleet.max_usd))
    parts.append(_dur(fleet.clock() - t0))
    return ' | '.join(parts)
