"""`pqb cloud`: grind on rented GPUs.

Every offer is priced per RTX 4090-hour of work, and the cheapest work is rented first,
whatever the card. Fleet size: X is what the remaining work would cost on the single cheapest
box, and the fleet is the fastest one expected to cost at most X + --over percent (default 50).
--gpus N asks for N 4090-equivalents instead, whatever they cost.

    pqb cloud offers              what vast.ai has right now, cheapest work first
    pqb cloud plan                speed for money, and what the rest should cost; rents nothing
    pqb cloud test  --gpus 1      rent, validate, grind each stage briefly, report, destroy
    pqb cloud grind --max-usd 10  (--over 25 for a faster, dearer fleet; --gpus 64 for a size)
                                      grind every remaining stage to a verified solution
    pqb cloud status              what this vault's fleet has spent; what is still running
    pqb cloud check               is GPU rental set up (key, SSH key, grinder)? rents nothing
    pqb cloud cleanup             destroy what this vault's fleets left running

Every command that rents shows the price and the instance count and waits for "yes" first.
"""
import os
import sys
import time

from . import fleet as _fleet
from . import gpus as _gpus
from . import grind as _grind
from . import vast as _vast
from .cli import W, dump, head, kv, say, wrap
from .configs import DEFAULT
from .errors import PqbError
from .lock import Lock
from .vault import Vault


def main(a):
    return {'offers': offers, 'plan': plan, 'test': test, 'grind': grind, 'status': status,
            'cleanup': cleanup, 'check': check}[a.action](a)


# ---------------------------------------------------------------------------------- helpers
def _api_quiet():
    key, source = _vast.load_api_key()
    return _vast.Vast(key), source


def _api():
    key, source = _vast.load_api_key()
    warn = _vast.key_file_warning(source)
    if warn:
        say('warning: ' + warn)
    return _vast.Vast(key), source


def _book():
    return _gpus.RateBook(_gpus.default_path())


def _models_wanted(a, book):
    return [g.strip() for g in a.gpu.split(',') if g.strip()] if a.gpu else book.models()


def _weights(models, from_stage=0):
    """4090-hours per track still to do: how a card's speed on each track is weighted."""
    w = dict.fromkeys(_gpus.TRACKS, 0.0)
    for m in models[from_stage:]:
        w[m.track] = w.get(m.track, 0.0) + m.unit_h
    return w


def _offers(api, a, weights=None, book=None):
    """Every offer of the wanted models, valued: cheapest 4090-hour of work first."""
    book = book or _book()
    image = getattr(a, 'image', None) or _fleet.DEFAULT_IMAGE
    # The host's driver must support the image's CUDA: an older one makes the container fall back
    # to CUDA forward compatibility, which GeForce cards do not have ("forward compatibility was
    # attempted on non supported HW", "unsupported display driver / cuda driver combination":
    # 2 of 98 boxes on 2026-11-14, rented under the old 12.4 floor with a 12.6 image).
    cuda = _fleet.image_cuda(image) or (12, 4)
    rows = api.offers(gpu=_models_wanted(a, book), max_gpus=a.max_gpus_per_box,
                      min_reliability=a.min_reliability, min_cuda=float('%d.%d' % cuda))
    # cards the grinder cannot be built for with this image (Blackwell before CUDA 12.8)
    rows = [o for o in rows if _fleet.buildable(o.get('gpu_name'), image)]
    rows = [o for o in rows if _country(o) not in _excluded(a)]
    # machines that failed a fleet lately (gpus.HostBook)
    hosts, now = _gpus.HostBook(_gpus.default_hosts_path()), time.time()
    rows = [o for o in rows if not hosts.bad(o.get('machine_id'), now)]
    return _gpus.value_offers(rows, book, weights or {}, a.max_price)


def _country(o):
    return str(o.get('where') or '').rsplit(',', 1)[-1].strip().upper()


def _excluded(a):
    raw = getattr(a, 'exclude_countries', None)
    raw = DEFAULT_EXCLUDED if raw is None else raw
    return {c.strip().upper() for c in raw.split(',') if c.strip()}


# Hosts in these countries are not rented by default: 8 of the 12 rented in China on 2026-11-14
# never came up within 8 minutes (the image pull from Docker Hub), against 12 of 86 elsewhere.
DEFAULT_EXCLUDED = 'CN'


def _usd(x):
    return '$%.2f' % x


def _hours(h):
    return '%.1f' % h if h < 100 else format(int(round(h)), ',')


def _wall(h):
    s = int(h * 3600)
    if s < 3600:
        return '%dm' % max(1, s // 60)
    return '%dh%02dm' % (s // 3600, s // 60 % 60)


def _choose(api, a, weights=None, work_h=None):
    """(chosen, spare, market): the fleet, the rest of the market in the same order for
    replacing a box that fails validation, and the whole valued market.

    With --gpus: the cheapest work up to that many 4090-equivalents. Without it: the fastest
    fleet whose expected cost for `work_h` is within --over percent of the cheapest single box."""
    allo = _offers(api, a, weights)
    if a.gpus or not work_h:
        chosen = _fleet.pick_offers(allo, a.gpus or 1, a.max_gpus_per_box)
    else:
        base = _fleet.cheapest_single(allo, work_h, a.max_gpus_per_box)
        chosen = [] if base is None else _fleet.fastest_within(
            allo, work_h, _base_cost(base, work_h) * (1 + a.over / 100.0), a.max_gpus_per_box)
    if not chosen:
        raise PqbError('no offers match (%s); see `pqb cloud offers`'
                       % (a.gpu or 'any benchmarked GPU'))
    used = {o.get('machine_id') for o in chosen}
    return chosen, [o for o in allo if o.get('machine_id') not in used], allo


def _base_cost(o, work_h):
    return _fleet.fleet_cost(work_h, o['dph'], _fleet.equiv(o))


TIERS = (5, 10, 25, 50, 100)


def _tiers(allo, work_h, a, extra=()):
    """Rows for the speed-for-money table: the cheapest single box, then the fastest fleet
    within each budget over it, then any fleet in `extra` ((label, offers)) for comparison."""
    base = _fleet.cheapest_single(allo, work_h, a.max_gpus_per_box)
    if base is None:
        return []
    x = _base_cost(base, work_h)

    def row(label, fl):
        eq, dph, _per = _fleet_line(fl)
        cost = _fleet.fleet_cost(work_h, dph, eq)
        return {'label': label, 'equiv': eq, 'cards': sum(o['num_gpus'] for o in fl),
                'instances': len(fl), 'dph': dph, 'usd': cost, 'over_pct': 100 * (cost / x - 1),
                'wall_h': _fleet.fleet_wall_h(work_h, eq), 'mix': _mix_text(fl)}
    rows = [row('cheapest box', [base])]
    for pct in sorted(set(TIERS) | {a.over}):
        rows.append(row('+%g%%' % pct, _fleet.fastest_within(allo, work_h, x * (1 + pct / 100.0),
                                                             a.max_gpus_per_box)))
    rows += [row(label, fl) for label, fl in extra]
    for r in rows:
        r['speedup'] = rows[0]['wall_h'] / r['wall_h']
    return rows


def _print_tiers(rows, work_h, over=None):
    head('Speed for money: %s 4090-hours of expected work, on today\'s vast.ai market'
         % _hours(work_h))
    say('  %-13s %9s %7s %5s %9s %9s %9s %9s' % ('budget', 'expected', 'over X', '4090s',
                                                 'cards', '$/hour', 'wall', 'speedup'))
    for r in rows:
        say('  %-13s %9s %6.1f%% %5.1f %4d/%-4d %9s %9s %9s%s'
            % (r['label'], _usd(r['usd']), r['over_pct'], r['equiv'], r['cards'], r['instances'],
               _usd(r['dph']), _wall(r['wall_h']),
               ('%.1fx' if r['speedup'] < 10 else '%.0fx') % r['speedup'],
               '  <- this run' if over is not None and r['label'] == '+%g%%' % over else ''))
    say('')
    wrap('X is the expected cost on the single cheapest box (%s); each row is the fastest fleet '
         'whose expected cost stays within that budget. "4090s" is the fleet in RTX '
         '4090-equivalents; cards/instances is how many GPUs on how many machines. Wall time '
         'and cost include ~%.1f min of boot per box (image pull, upload, self-test, and the '
         'boxes that never come up); each stage is a lottery, so a run can take less or more.'
         % (rows[0]['mix'], _fleet.BOOT_OVERHEAD_H * 60), '  ')


def _fleet_line(chosen):
    """(4090-equivalents, $/h, $ per 4090-hour of work)."""
    eq = sum(_fleet.equiv(o) for o in chosen)
    dph = sum(o['dph'] for o in chosen)
    return eq, dph, dph / eq if eq else 0.0


def _mix(chosen):
    """[(model, cards, 4090-equivalents, $/h)], biggest share of the work first."""
    by = {}
    for o in chosen:
        m = o.get('gpu_name') or _gpus.REFERENCE_MODEL
        c, e, d = by.get(m, (0, 0.0, 0.0))
        by[m] = (c + o['num_gpus'], e + _fleet.equiv(o), d + o['dph'])
    return sorted(((m,) + v for m, v in by.items()), key=lambda r: -r[2])


def _mix_text(chosen):
    return ' + '.join('%d x %s' % (r[1], r[0]) for r in _mix(chosen))


def _print_fleet(chosen, brief=False):
    head('The fleet: the cheapest work on vast.ai, priced per RTX 4090-hour')
    for o in ([] if brief else chosen):
        say('  offer %-10d %d x %-13s %5.2f x 4090  $%.3f/h  $%.3f/4090-h  %-20s %.1f%%'
            % (o['id'], o['num_gpus'], o.get('gpu_name', '?')[:13], _fleet.equiv(o), o['dph'],
               o['dph'] / _fleet.equiv(o), o['where'][:20], 100 * o['reliability']))
    if not brief:
        say('')
    for m, cards, eq, dph in _mix(chosen):
        kv('  %s' % m, '%d card%s = %.1f x 4090, $%.2f/h ($%.3f per 4090-hour)'
           % (cards, '' if cards == 1 else 's', eq, dph, dph / eq))
    eq, dph, per = _fleet_line(chosen)
    kv('total', '%s on %d instance%s = %.1f RTX 4090-equivalents, $%.2f/h ($%.3f per '
       '4090-hour, storage included)' % (_mix_text(chosen), len(chosen),
                                         '' if len(chosen) == 1 else 's', eq, dph, per))


def _confirm(a, what):
    if a.yes:
        say('')
        say('%s: %s' % ('confirmed above' if getattr(a, '_in_spend', False) else '--yes given',
                        what))
        return True
    say('')
    say('Type "yes" to %s. Anything else stops here; nothing has been rented.' % what)
    try:
        typed = input('> ').strip().lower()
    except EOFError:
        typed = ''
    if typed != 'yes':
        say('stopped; nothing rented')
        return False
    return True


def _grinder_binary(src_dir, sources, a):
    """The grinder binary for these sources and image (shipped or cached), or None: then the
    fleet builds it once, on its first box."""
    from . import grinderbin
    return grinderbin.find(sources, src_dir, getattr(a, 'image', None) or _fleet.DEFAULT_IMAGE)


def _grinder_text(binary):
    if binary is None:
        return ('no prebuilt binary for these sources: built once on the first box, then sent '
                'to the others (they rent the -devel image)')
    return 'binary %s..., %s' % (binary.sha256[:16], binary.origin)


def _preflight(api, a):
    """The grinder sources and an SSH key vast.ai will install. Returns (sources, key path)."""
    src_dir = a.grinder or _fleet.default_grinder_dir()
    sources = _fleet.grinder_sources(src_dir)
    key = a.ssh_key or _fleet.default_ssh_key()
    if not key or not os.path.isfile(key):
        raise PqbError('no SSH key: pass --ssh-key or set $%s. Its public half has to be '
                       'on your vast.ai account (https://cloud.vast.ai/manage-keys/)'
                       % _fleet.SSH_KEY_ENV)
    pub = key + '.pub'
    if os.path.isfile(pub):
        with open(pub) as f:
            mine = f.read().split()
        try:
            theirs = [k.split()[1] for k in api.ssh_keys() if len(k.split()) > 1]
        except _vast.VastError:
            theirs = None
        if theirs is not None and len(mine) > 1 and mine[1] not in theirs:
            raise PqbError('%s is not one of the SSH keys on your vast.ai account, so the '
                           'boxes would not let pqb in. Add it at '
                           'https://cloud.vast.ai/manage-keys/ or pass --ssh-key' % pub)
    return src_dir, sources, key


def _workdir(a):
    if Vault.exists(a.vault):
        v = Vault.open(a.vault)
        os.makedirs(v.grind_dir, exist_ok=True)
        return v, v.grind_dir
    d = os.path.abspath(a.workdir or 'pqcloud')
    os.makedirs(d, exist_ok=True)
    return None, d


def _no_vault(a, more=''):
    if a.vault is None:
        from . import home
        home.default_vault()                  # raises: none yet, or which of several
    raise PqbError('no vault at %s.%s' % (a.vault, more))


def _plan_numbers(models, from_stage, chosen, a, coverage=0.0):
    gpus, dph, per = _fleet_line(chosen)
    exp_h = _fleet.expected_hours(models, from_stage, coverage)
    sims = _fleet.simulate(models, from_stage)
    boot = sum(o['dph'] for o in chosen) * _fleet.BOOT_OVERHEAD_H
    out = {'gpus': round(gpus, 1), 'cards': sum(o['num_gpus'] for o in chosen),
           'mix': {m: c for m, c, _e, _d in _mix(chosen)},
           'dph': dph, 'per_gpu_h': per, 'hours': exp_h, 'boot_usd': boot,
           'usd': exp_h * per + boot, 'wall_h': exp_h / gpus + _fleet.BOOT_OVERHEAD_H if gpus
           else None,
           'pct': {q: sims[min(len(sims) - 1, int(q / 100.0 * len(sims)))] for q in (50, 90, 99)}}
    if a.max_usd:
        cap_h = (a.max_usd - boot) / per if per else 0
        out['p_under_cap'] = sum(1 for x in sims if x <= cap_h) / float(len(sims))
    return out


def _print_plan(models, from_stage, chosen, a, lock=None, credit=None, coverage=0.0):
    n = _plan_numbers(models, from_stage, chosen, a, coverage)
    names = ['pin' if m.stage == 0 else 'round %d' % (m.stage - 1) for m in models[from_stage:]]
    head('Expected cost')
    wrap('In RTX 4090-hours at the CUDA grinder\'s measured steady-state rates (%s), priced at '
         'this fleet\'s $%.3f per 4090-hour of work.' % (_fleet.REFERENCE_SOURCE, n['per_gpu_h']),
         '  ')
    say('')
    kv('remaining stages', ', '.join(names))
    if coverage:
        kv('resuming', '%.1f%% of stage %d\'s space was searched by an earlier run from here'
           % (100 * coverage, from_stage))
    for m in models[from_stage:]:
        kv('  %s' % m.track, '%.2f 4090-hours per solve%s' % (
            m.unit_h, '' if not m.is_round else
            '; p = %.3f its space holds one; searched once, re-pins if empty'
            % (1 - m.p_empty)))
    kv('expected work', '%s 4090-hours, re-pins included' % _hours(n['hours']))
    kv('expected cost', '%s  (+ %s boot, ~%.1f min a box)'
       % (_usd(n['hours'] * n['per_gpu_h']), _usd(n['boot_usd']), _fleet.BOOT_OVERHEAD_H * 60))
    if n['wall_h']:
        kv('expected wall time', '%s on %.1f RTX 4090-equivalents (%d cards)'
           % (_wall(n['wall_h']), n['gpus'], n['cards']))
    p = n['pct']
    kv('50% / 90% / 99%', '%s / %s / %s   (luck: each stage is a lottery)'
       % tuple(_usd(p[q] * n['per_gpu_h'] + n['boot_usd']) for q in (50, 90, 99)))
    if a.max_usd:
        kv('your cap', '%s: %.0f%% chance to finish under it'
           % (_usd(a.max_usd), 100 * n['p_under_cap']))
        wrap('At the cap every instance is destroyed. Solved stages stay solved; run the same '
             'command again to continue from there.', ' ' * 25)
    if credit is not None:
        kv('vast.ai credit', _usd(credit) + ('' if not a.max_usd or credit >= a.max_usd else
                                             '  -- LESS than your cap; vast.ai stops instances '
                                             'when it runs out'))
    if lock is not None and lock.puzzles_elided:
        say('')
        wrap('Note: this vault\'s puzzles are elided, so grinding it is a full-cost rehearsal: '
             'the script does not need the solutions. `pqb new` makes a vault that does.', '  ')
    return n


def _synthetic_packets(tracks):
    """Real PQB packets for a throwaway lock and transaction: public data, nothing to steal."""
    from test_framework.messages import CTransaction, CTxIn, CTxOut, COutPoint, CTxInWitness
    lock = Lock.new(DEFAULT)
    tx = CTransaction()
    tx.version = 2
    tx.vin.append(CTxIn(COutPoint(int.from_bytes(os.urandom(32), 'big'), 0), b'', 0xFFFFFFFF))
    tx.vout.append(CTxOut(90000, bytes.fromhex('0014') + os.urandom(20)))
    tx.wit.vtxinwit = [CTxInWitness()]
    pin = int.from_bytes(os.urandom(8), 'big') % _grind.PIN_NONCE_SPACE
    sel = sorted(__import__('random').sample(range(109), 8))
    packets = _grind.packets_for_lock(lock, tx.serialize().hex(), pin_nonce=pin,
                                      prior_selections=[sel])
    want = {'pin': 0, 'round0': 1, 'round1': 2}
    return lock, [p for p in packets if p['stage'] in {want[t] for t in tracks}]


class _UI:
    """Terminal output; with PQB_PROGRESS_JSON=1 also one `@pq {json}` line per progress
    record, for a UI to parse."""

    def __init__(self):
        self.tty = sys.stderr.isatty()
        self._status = False
        self.json = os.environ.get('PQB_PROGRESS_JSON') == '1'

    def progress(self, rec):
        if self.json:
            import json
            say('@pq ' + json.dumps(rec, sort_keys=True))
            sys.stdout.flush()

    def event(self, line):
        if self._status:
            sys.stderr.write('\r' + ' ' * (W + 30) + '\r')
            self._status = False
        say('  ' + line)
        sys.stdout.flush()

    def status(self, line):
        if self.tty:
            sys.stderr.write('\r' + ' ' * (W + 30) + '\r  ' + line[:W + 28])
            sys.stderr.flush()
            self._status = True
        else:
            say('  ' + line)


def _new_fleet(api, workdir, sources, key, a, binary=None):
    fl = _fleet.Fleet(api, workdir, sources, key, _UI(), max_usd=a.max_usd, image=a.image,
                      spares=a.spares, deadman_s=int(a.deadman_minutes * 60), rates=_book(),
                      binary=binary, hosts=_gpus.HostBook(_gpus.default_hosts_path()))
    fl.confirm_reap = _confirm_reap
    return fl


def _confirm_reap(msg):
    """Asked (never assumed, not even with --yes) before destroying what a run that was alive
    recently left: it may be live on another machine."""
    say('')
    wrap(msg, '  ')
    say('Type "destroy" to destroy them and go on. Anything else stops here.')
    try:
        return input('> ').strip().lower() == 'destroy'
    except EOFError:
        return False


def _print_report(rep, brief=False):
    head('Result: %s' % rep['outcome'])
    model = {b['iid']: b.get('model') or '?' for b in rep.get('boxes', [])}
    for st in rep['stages']:
        rates = list(st['rate_per_gpu'].values())
        kv('stage %d %s' % (st['stage'], st['track']),
           '%s in %s, %s hits re-derived here (%d through grind.evaluate), best %d DER bytes%s'
           % ('SOLVED' if st['solved'] else 'unsolved', _fleet._dur(st['seconds']),
              format(st['hits_checked'], ','), st['canonical_rechecks'], st['best_der_bytes'],
              ', %d full solution(s)' % st['full_solutions'] if st.get('full_solutions') else ''))
        by = {}
        for key, r in st['rate_per_gpu'].items():
            by.setdefault(model.get(int(key.split('/')[0]), '?'), []).append(r)
        for m, rs in ([] if brief else sorted(by.items(), key=lambda x: -len(x[1]))):
            exp = _gpus.RateBook().rate(m, st['track'])
            kv('', '%s: %.2f G tries/s per GPU over %d GPU%s (benchmark %s)'
               % (m, sum(rs) / len(rs) / 1e9, len(rs), '' if len(rs) == 1 else 's',
                  '%.2f G' % (exp / 1e9) if exp else 'none'))
        if rates:
            kv('', 'fleet total %.1f G tries/s = %.1f RTX 4090s on this track'
               % (sum(rates) / 1e9, sum(rates) / _fleet.REFERENCE_RATE[st['track']]))
    for b in (b for b in rep['boxes'] if not brief or b['why']):  # brief: only the retired
        kv('box %d' % b['iid'], '%s x%d, %s, %s%s' % (
            (b['names'] or [b.get('model') or '?'])[0], b['gpus'], b.get('where') or '?',
            _usd(b['usd']),
            (', retired: ' + b['why']) if b['why'] else ''))
    kv('spent', '%s over %s (pqb\'s tally at the offer prices; vast.ai bills per second)'
       % (_usd(rep['spent_usd']), _fleet._dur(rep['seconds'])))
    if rep['leftover']:
        kv('STILL RUNNING', ', '.join(map(str, rep['leftover'])))
        say('  run `pqb cloud cleanup` now: these bill until destroyed')
    else:
        kv('instances', 'all destroyed (checked with vast.ai)')
    if rep.get('error'):
        kv('error', rep['error'])


# ---------------------------------------------------------------------------------- commands
def offers(a):
    api, _src = _api()
    rows = _offers(api, a)
    if a.json:
        return dump(rows)
    head('%s on vast.ai: on-demand, verified, reliability >= %.0f%%%s, cheapest work first'
         % (a.gpu or 'Every benchmarked GPU', 100 * a.min_reliability,
            ', <= $%.2f per 4090-hour of work' % a.max_price if a.max_price else ''))
    if not rows:
        say('  none right now; raise --max-price or lower --min-reliability')
        return 1
    for o in rows[:a.limit]:
        say('  offer %-10d %d x %-13s %5.2f x 4090  $%.3f/h  $%.3f/4090-h  %-20s %.1f%%'
            % (o['id'], o['num_gpus'], o['gpu_name'][:13], o['equiv'], o['dph'],
               o['usd_per_equiv_h'], o['where'][:20], 100 * o['reliability']))
    say('')
    for m, cards, eq, dph in _mix(rows):
        kv('  %s' % m, '%d cards = %.1f x 4090, from $%.3f per 4090-hour' % (
            cards, eq, min(o['usd_per_equiv_h'] for o in rows if o['gpu_name'] == m)))
    kv('available', '%d cards on %d machines = %.0f RTX 4090-equivalents'
       % (sum(o['num_gpus'] for o in rows), len(rows), sum(o['equiv'] for o in rows)))
    return 0


def plan(a):
    api, _src = _api()
    v, d = _workdir(a)
    if v is None:
        _no_vault(a, ' `pqb cloud test` needs none.')
    stage, packet = _fleet.next_stage(v.lock, d)
    if stage is None:
        if a.json:
            return dump({'stage': None, 'solved': True})
        from .seedcli import vault_flag
        say('every stage is solved: `pqb %ssign`' % vault_flag(v.path))
        return 0
    models = _fleet.stage_models(v.lock)
    cov = _fleet.saved_coverage(d, packet)
    work_h = _fleet.expected_hours(models, stage, cov)
    chosen, _spare, allo = _choose(api, a, _weights(models, stage), work_h)
    tiers = _tiers(allo, work_h, a, [('--gpus %g' % a.gpus, chosen)] if a.gpus else [])
    if a.json:
        n = _plan_numbers(models, stage, chosen, a, cov)
        return dump(dict(n, stage=stage, stages=len(models), credit_usd=api.credit(),
                         gpu=_mix_text(chosen), instances=len(chosen), tiers=tiers,
                         pct_usd={q: round(h * n['per_gpu_h'] + n['boot_usd'], 2)
                                  for q, h in n['pct'].items()},
                         offers=[{k: o.get(k) for k in ('id', 'num_gpus', 'gpu_name', 'equiv',
                                                        'dph', 'where')} for o in chosen]))
    _print_tiers(tiers, work_h, None if a.gpus else a.over)
    _print_fleet(chosen)
    _print_plan(models, stage, chosen, a, lock=v.lock, credit=api.credit(), coverage=cov)
    return 0


def check(a):
    """Is GPU rental set up? Rents nothing. For people, and for a UI (--json)."""
    out = {'problems': []}
    try:
        api, src = _api_quiet()
        out['vast_key'] = src
        out['key_file_warning'] = _vast.key_file_warning(src)
        try:
            out['credit_usd'] = round(api.credit(), 2)
        except _vast.VastError as e:
            out['problems'].append('vast.ai refused the key or is unreachable: %s' % e)
        else:
            # a fleet watches its boxes through this listing: without it none can come up
            try:
                out['instances_listed'] = len(api.instances())
            except _vast.VastError as e:
                out['problems'].append('vast.ai would not list this account\'s instances, which '
                                       'a fleet needs to see its boxes boot: %s' % e)
    except _vast.VastError as e:
        api = None
        out['problems'].append(str(e))
    src_dir = a.grinder or _fleet.default_grinder_dir()
    out['grinder'] = src_dir
    if not src_dir:
        out['problems'].append('no CUDA grinder sources: set $%s to the repository\'s '
                               'grinder/ directory' % _fleet.GRINDER_ENV)
    else:
        try:
            b = _grinder_binary(src_dir, _fleet.grinder_sources(src_dir), a)
            out['grinder_binary'] = _grinder_text(b)
        except PqbError as e:
            out['problems'].append(str(e))
    key = a.ssh_key or _fleet.default_ssh_key()
    out['ssh_key'] = key
    if not key:
        out['problems'].append('no SSH key (~/.ssh/id_ed25519 or id_rsa); add one to your '
                               'vast.ai account')
    elif api is not None and os.path.isfile(key + '.pub'):
        with open(key + '.pub') as f:
            mine = f.read().split()
        try:
            theirs = [k.split()[1] for k in api.ssh_keys() if len(k.split()) > 1]
            out['ssh_key_on_account'] = len(mine) > 1 and mine[1] in theirs
            if not out['ssh_key_on_account']:
                out['problems'].append('%s.pub is not on your vast.ai account: add it at '
                                       'https://cloud.vast.ai/manage-keys/' % key)
        except _vast.VastError:
            out['ssh_key_on_account'] = None
    out['ok'] = not out['problems']
    if a.json:
        dump(out)
        return 0 if out['ok'] else 1
    head('GPU rental setup')
    for k in ('vast_key', 'credit_usd', 'instances_listed', 'grinder', 'grinder_binary',
              'ssh_key', 'ssh_key_on_account'):
        if k in out:
            val = out[k]
            kv(k.replace('_', ' '), {True: 'yes', False: 'no', None: 'unknown'}.get(val, val)
               if isinstance(val, bool) or val is None else val)
    for p in out['problems']:
        say('  problem: ' + p)
    if out.get('key_file_warning'):
        say('  warning: ' + out['key_file_warning'])
    say('')
    say('  ready' if out['ok'] else '  not ready')
    return 0 if out['ok'] else 1


def test(a):
    """Rent, validate, grind each track for --seconds on real packets, report, destroy."""
    api, _src = _api()
    src_dir, sources, key = _preflight(api, a)
    tracks = ['pin', 'round0', 'round1'] if a.tracks == 'all' else a.tracks.split(',')
    _v, d = _workdir(a)
    lock, packets = _synthetic_packets(tracks)
    binary = _grinder_binary(src_dir, sources, a)
    weights = dict.fromkeys(tracks, 1.0)
    chosen, spare, _all = _choose(api, a, weights)
    head('Test: rent, validate, grind %s for %d s each, destroy' % (', '.join(tracks), a.seconds))
    wrap('Real PQB packets for a throwaway lock and transaction: every hit is re-derived here, '
         'the same way a spend checks them. Nothing about any vault leaves this machine.', '  ')
    kv('grinder', '%s (%d files)' % (src_dir, len(sources)))
    kv('', _grinder_text(binary))
    _print_fleet(chosen)
    gpus, dph, _per = _fleet_line(chosen)
    est = dph * (_fleet.BOOT_OVERHEAD_H + len(tracks) * (a.seconds + 60) / 3600.0)
    kv('expected cost', '~%s (about %.1f min of boot, then %d s a track)'
       % (_usd(est), _fleet.BOOT_OVERHEAD_H * 60, a.seconds))
    kv('spend cap', '%s: everything is destroyed there, whatever the state' % _usd(a.max_usd))
    if not _confirm(a, 'rent %s on %d instance(s) at $%.2f/h, capped at %s'
                    % (_mix_text(chosen), len(chosen), dph, _usd(a.max_usd))):
        return 1
    fl = _new_fleet(api, d, sources, key, a, binary)
    head('Running (Ctrl-C tears everything down)')
    rep = _fleet.bench(fl, packets, chosen, a.seconds, spare_offers=spare,
                       poll_s=min(_fleet.POLL_S, a.seconds / 3),
                       refresh=lambda: _offers(api, a, weights))
    _print_report(rep)
    return 0 if rep['outcome'] == 'done' and not rep['leftover'] else 1


def grind(a):
    api, _src = _api()
    v, d = _workdir(a)
    if v is None:
        _no_vault(a)
    v.assert_not_broadcast('grind')
    src_dir, sources, key = _preflight(api, a)
    lock = v.lock
    stage, packet = _fleet.next_stage(lock, d)
    if stage is None:
        from .seedcli import vault_flag
        say('every stage already has a verified solution.')
        say('  pqb %ssign' % vault_flag(v.path))
        return 0
    models = _fleet.stage_models(lock)
    cov = _fleet.saved_coverage(d, packet)
    work_h = _fleet.expected_hours(models, stage, cov)
    binary = _grinder_binary(src_dir, sources, a)
    weights = _weights(models, stage)
    chosen, spare, allo = _choose(api, a, weights, work_h)
    head('Grinding %s from stage %d on vast.ai' % (lock.sha256[:16], stage))
    wrap('What leaves this machine: each stage\'s GPU problem (a sighash preimage, the menu as '
         'curve points, a digest prefix). No seed, no preimage, no menu scalar. Every hit is '
         're-derived here before it counts.', '  ')
    kv('grinder', src_dir)
    kv('', _grinder_text(binary))
    _print_tiers(_tiers(allo, work_h, a, [('--gpus %g' % a.gpus, chosen)] if a.gpus else []),
                 work_h, None if a.gpus else a.over)
    brief = getattr(a, '_in_spend', False)
    _print_fleet(chosen, brief)
    credit = api.credit()
    _print_plan(models, stage, chosen, a, lock=lock, credit=credit, coverage=cov)
    gpus, dph, _per = _fleet_line(chosen)
    if not _confirm(a, 'rent %s on %d instance(s) at $%.2f/h, spending at most %s'
                    % (_mix_text(chosen), len(chosen), dph, _usd(a.max_usd))):
        return 1
    fl = _new_fleet(api, d, sources, key, a, binary)
    v.record('cloud-start', stage=stage, gpus=round(gpus, 2), usd_per_hour=round(dph, 4),
             cards={m: c for m, c, _e, _d in _mix(chosen)},
             max_usd=a.max_usd)
    head('Running (Ctrl-C tears everything down; solved stages are kept)')
    rep = _fleet.run(fl, lock, d, chosen, models, vault=v, stop_after=a.stop_after,
                     spare_offers=spare, refresh=lambda: _offers(api, a, weights))
    v.record('cloud-end', outcome=rep['outcome'], spent_usd=rep['spent_usd'],
             leftover=rep['leftover'])
    _print_report(rep, brief)
    if rep['outcome'] == 'solved' or rep['outcome'] == 'already solved':
        if brief:
            return 0 if not rep['leftover'] else 1
        head('Next')
        from .seedcli import vault_flag
        say('  pqb %sspend        signs and broadcasts (or `pqb %ssign`, then `pqb %sbroadcast`)'
            % ((vault_flag(v.path),) * 3))
        return 0 if not rep['leftover'] else 1
    if not brief:                   # `spend` says how to continue
        head('Next')
        nxt, _p = _fleet.next_stage(lock, d)
        wrap('Stage %s is next. Run the same command again to continue; solved stages are kept.'
             % nxt, '  ')
    return 2


def status(a):
    api, _src = _api()
    v, d = _workdir(a)
    path = os.path.join(d, 'cloud', 'fleet.json')
    head('Cloud grinding for %s' % d)
    if os.path.isfile(path):
        import json
        with open(path) as f:
            rows = json.load(f).get('boxes', [])
        now = time.time()
        total = sum(max(0, (r['destroyed'] or now) - r['created']) / 3600.0 * r['dph']
                    for r in rows)
        kv('instances ever', len(rows))
        kv('spent, all runs', '%s (pqb\'s tally at the offer prices)' % _usd(total))
    else:
        say('  no fleet has run from here')
    if v is not None:
        plan = _grind.witness_plan(v.lock, d, require_full=True)
        n = len(plan['stages']) if plan else 0
        kv('stages solved', '%d of %d' % (n, v.lock._res['params']['R'] + 1))
    live = [i for i in api.instances() if _vast.is_ours(i)]
    head('Running on your vast.ai account with a pqb label')
    if not live:
        say('  nothing')
    for i in live:
        kv('instance %s' % i.get('id'), '%s x%s, %s, $%.3f/h, label %s' % (
            i.get('gpu_name'), i.get('num_gpus'), i.get('actual_status'),
            float(i.get('dph_total') or 0), i.get('label')))
    if live:
        say('')
        say('  pqb cloud cleanup     destroys them')
    return 0


def _owned_ids(a):
    """Instance ids this vault / workdir's fleets recorded (cloud/fleet.json)."""
    return _owned(a)[0]


def _owned(a):
    """(ids, labels): what this vault / workdir's fleets recorded in cloud/fleet.json. Only
    run-unique labels count (`fleet.UNIQUE_LABEL`): an instance carrying one was rented by one of
    those runs even if its create call failed before the id was recorded."""
    import json
    _v, d = _workdir(a)
    path = os.path.join(d, 'cloud', 'fleet.json')
    if not os.path.isfile(path):
        return set(), set()
    with open(path) as f:
        rows = json.load(f).get('boxes', [])
    return ({int(r['iid']) for r in rows},
            {r['label'] for r in rows if _fleet.UNIQUE_LABEL.match(str(r.get('label') or ''))})


def _hold_workdir(a):
    """The workdir's fleet lock, or PqbError if a `pqb cloud` run holds it right now: cleanup
    must not destroy a live run's fleet. Returns the open lock file (held until exit)."""
    import fcntl
    _v, d = _workdir(a)
    path = os.path.join(d, 'cloud', 'fleet.lock')
    if not os.path.isdir(os.path.dirname(path)):
        return None
    f = open(path, 'a+')
    try:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        f.close()
        raise PqbError('a pqb cloud run is using %s right now: its own teardown destroys its '
                       'fleet. Stop it (Ctrl-C) rather than cleaning up under it'
                       % os.path.dirname(path)) from None
    return f


def cleanup(a):
    """Destroy what this vault or workdir rented and left running. Other pqb-labelled instances
    may be another session's live fleet on the same account, so they are only listed unless
    --all-pqb (or --all) is given."""
    api, _src = _api()
    _held = _hold_workdir(a)          # noqa: F841 (kept open: held until cleanup returns)
    rows = api.instances()
    owned, labels = _owned(a)
    if a.all:
        mine, scope = rows, 'every instance on the account'
    elif a.all_pqb:
        mine, scope = [i for i in rows if _vast.is_ours(i)], 'every pqb-labelled instance'
    else:
        mine = [i for i in rows if int(i.get('id', -1)) in owned or i.get('label') in labels]
        scope = 'instances rented from %s' % _workdir(a)[1]
    others = [i for i in rows if _vast.is_ours(i) and i not in mine]
    head('Instances to destroy (%s)' % scope)
    for i in mine:
        kv('instance %s' % i.get('id'), '%s x%s, %s, $%.3f/h, label %s' % (
            i.get('gpu_name'), i.get('num_gpus'), i.get('actual_status'),
            float(i.get('dph_total') or 0), i.get('label')))
    if not mine:
        say('  none.')
    if others:
        head('Other pqb instances on this account (not touched)')
        for i in others:
            kv('instance %s' % i.get('id'), '%s x%s, %s, label %s' % (
                i.get('gpu_name'), i.get('num_gpus'), i.get('actual_status'), i.get('label')))
        wrap('These were not rented from here and may be another session\'s fleet. If you are '
             'sure they are leftovers, run cleanup with --all-pqb.', '  ')
    if not mine:
        return 0
    if not a.yes:
        say('')
        say('Type "yes" to destroy %d instance(s). Their disks go with them.' % len(mine))
        try:
            typed = input('> ').strip().lower()
        except EOFError:
            typed = ''
        if typed != 'yes':
            say('stopped; nothing destroyed')
            return 1
    for i in mine:
        try:
            api.destroy(int(i['id']))
            kv('destroyed', i['id'])
        except _vast.VastError as e:
            kv('FAILED', '%s: %s' % (i['id'], e))
    left = [i['id'] for i in api.instances() if int(i['id']) in {int(x['id']) for x in mine}]
    say('')
    if left:
        say('still listed: %s -- vast.ai can take a moment; run cleanup again' % left)
        return 1
    say('all gone (checked with vast.ai)')
    return 0


def add_parser(sub):
    s = sub.add_parser('cloud', help='grind on rented GPUs, the cheapest work first (vast.ai)',
                       description=__doc__, formatter_class=__import__('argparse')
                       .RawDescriptionHelpFormatter)
    s.add_argument('action', choices=['offers', 'plan', 'test', 'grind', 'status', 'cleanup',
                                      'check'])
    s.add_argument('--gpus', type=float,
                   help='fleet size in RTX 4090-equivalents of work, whatever it costs (default: '
                        'the fastest fleet within --over of the cheapest single box; for test, 1)')
    s.add_argument('--over', type=float, default=50.0, metavar='PCT',
                   help='how much more than the cheapest single box the run may be expected to '
                        'cost, for speed (default %(default)g%%)')
    s.add_argument('--max-usd', type=float, metavar='USD',
                   help='spend cap for this run: everything is destroyed there (required to rent)')
    s.add_argument('--yes', action='store_true', help='skip the typed confirmation')
    s.add_argument('--gpu', metavar='NAMES',
                   help='only these vast.ai GPU models, comma-separated (default: every model '
                        'with a benchmark, chosen by price per unit of work)')
    s.add_argument('--max-price', type=float, metavar='USD',
                   help='skip offers above this per RTX 4090-hour of work, storage included '
                        '(default: no limit; the budget decides)')
    s.add_argument('--min-reliability', type=float, default=0.98)
    s.add_argument('--max-gpus-per-box', type=int, default=8)
    s.add_argument('--spares', type=int, default=None,
                   help='replacement boxes allowed when one fails validation or never comes up. '
                        'The default follows the fleet, so every box can be replaced once; the '
                        'spend cap is what stops replacement.')
    s.add_argument('--grinder', metavar='DIR', help='the CUDA grinder sources (default: the '
                   'repository\'s grinder/, or $%s)' % _fleet.GRINDER_ENV)
    s.add_argument('--ssh-key', metavar='PATH', help='private key whose public half is on your '
                   'vast.ai account (default ~/.ssh/id_ed25519 or id_rsa; or $%s)'
                   % _fleet.SSH_KEY_ENV)
    s.add_argument('--image', default=_fleet.DEFAULT_IMAGE,
                   help='what boxes run (default %(default)s: the grinder arrives as a binary; '
                        'without a prebuilt one for these sources the -devel image of the same '
                        'CUDA version is rented and the first box builds it). Hosts whose driver '
                        'is older than its CUDA version are not rented')
    s.add_argument('--exclude-countries', default=DEFAULT_EXCLUDED, metavar='CC,...',
                   help='do not rent hosts in these countries (default %(default)s: most hosts '
                        'there never finished pulling the image; "" rents anywhere)')
    s.add_argument('--deadman-minutes', type=float, default=_fleet.DEADMAN_S / 60.0,
                   help='a box destroys itself if this machine stops polling it this long '
                        '(asleep, crashed, offline); default %(default)s')
    s.add_argument('--stop-after', type=int, metavar='STAGE',
                   help='for grind: stop once this stage is solved')
    s.add_argument('--seconds', type=int, default=90,
                   help='for test: grind each track this long once a box is up (default 90)')
    s.add_argument('--tracks', default='all', help='for test: pin,round0,round1 or all')
    s.add_argument('--workdir', help='for test without a vault: where state goes (./pqcloud)')
    s.add_argument('--limit', type=int, default=25, help='for offers: rows to show')
    s.add_argument('--all-pqb', action='store_true',
                   help='for cleanup: every pqb-labelled instance on the account, including '
                        'ones another session may be using')
    s.add_argument('--all', action='store_true',
                   help='for cleanup: every instance on the account, not only pqb-labelled')

    def run(a):
        if a.action in ('test', 'grind') and not a.max_usd:
            raise PqbError('--max-usd is required: it is the most this run may spend')
        return main(a)
    s.set_defaults(func=run)
    return s
