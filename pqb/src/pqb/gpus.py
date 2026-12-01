"""Grind speed per vast.ai GPU model, and the price of a 4090-hour of work on an offer.

The fleet buys work, not GPUs: a $0.06/h RTX 3060 at 1/6 of a 4090 costs $0.37 per 4090-hour,
a $0.40/h 4090 costs $0.40, and the fleet takes the cheapest work first, whatever the card.

The table is one card of each model, measured with `pqb cloud test`. One host per model is a thin
sample, so each run's measurements are learned into ~/.pqb/gpu_rates.json and the median of
everything seen is used.
"""
import json
import os
import statistics

TRACKS = ('pin', 'round0', 'round1')
REFERENCE_MODEL = 'RTX 4090'
RATES_ENV = 'PQB_GPU_RATES'
KEEP = 40                      # learned samples kept per model and track

# vast.ai gpu_name: ((pin, round0, round1) trials/s per card, the name nvidia-smi shows).
MEASURED = {
    'RTX 4090':     ((5.93e9, 6.37e9, 4.70e9), 'GeForce RTX 4090'),
    'RTX 5090':     ((7.39e9, 8.25e9, 5.62e9), 'GeForce RTX 5090'),
    'L40S':         ((5.15e9, 5.76e9, 3.83e9), 'L40S'),
    'RTX 4080S':    ((3.78e9, 4.12e9, 3.12e9), 'GeForce RTX 4080 SUPER'),
    'H100 SXM':     ((3.33e9, 3.85e9, 2.53e9), 'H100'),
    'RTX 4070S Ti': ((2.79e9, 3.00e9, 2.24e9), 'GeForce RTX 4070 Ti SUPER'),
    'RTX 3090 Ti':  ((2.72e9, 3.05e9, 2.16e9), 'GeForce RTX 3090 Ti'),
    # 8 cards on 6 hosts in the mainnet run of 2026-11-14; the sweep's one host did 2.60/2.75/2.09,
    # which put the 4080 below the 4070 Ti SUPER and kept it out of fleets it should lead
    'RTX 4080':     ((3.62e9, 3.92e9, 2.85e9), 'GeForce RTX 4080'),
    'A100 SXM4':    ((2.27e9, 2.59e9, 1.97e9), 'A100-SXM4'),
    'RTX 4070':     ((2.22e9, 2.40e9, 1.83e9), 'GeForce RTX 4070'),
    'RTX 3090':     ((1.93e9, 2.25e9, 1.50e9), 'GeForce RTX 3090'),
    'RTX 2080 Ti':  ((1.67e9, 1.89e9, 1.15e9), 'GeForce RTX 2080 Ti'),
    'RTX 3070':     ((1.59e9, 1.69e9, 1.25e9), 'GeForce RTX 3070'),
    'RTX 4060 Ti':  ((1.56e9, 1.63e9, 1.22e9), 'GeForce RTX 4060 Ti'),
    'RTX 3060 Ti':  ((1.34e9, 1.45e9, 1.05e9), 'GeForce RTX 3060 Ti'),
    'RTX 3080':     ((1.22e9, 1.35e9, 0.85e9), 'GeForce RTX 3080'),
    'RTX 3080 Ti':  ((1.11e9, 1.18e9, 0.99e9), 'GeForce RTX 3080 Ti'),
    'RTX 3060':     ((1.00e9, 1.07e9, 0.80e9), 'GeForce RTX 3060'),
    'RTX 4070S':    ((0.75e9, 0.82e9, 0.59e9), 'GeForce RTX 4070 SUPER'),
}


def smi_name(model):
    """What nvidia-smi calls a card of this vast.ai model (a substring check)."""
    row = MEASURED.get(model)
    return row[1] if row else model.replace('RTX ', '')


def default_path():
    return os.environ.get(RATES_ENV) or os.path.expanduser('~/.pqb/gpu_rates.json')


class RateBook:
    """The measured table, plus what runs have measured since (when `path` is given)."""

    def __init__(self, path=None):
        self.path = path
        self.learned = {}
        if path and os.path.isfile(path):
            try:
                with open(path) as f:
                    self.learned = json.load(f).get('models', {})
            except (OSError, ValueError):
                self.learned = {}

    def models(self):
        return sorted(set(MEASURED) | set(self.learned))

    def rate(self, model, track):
        """Trials/s per card, or None for a model never measured."""
        base = MEASURED.get(model)
        seen = list(self.learned.get(model, {}).get(track, []))
        if base:
            seen.append(base[0][TRACKS.index(track)])
        return statistics.median(seen) if seen else None

    def samples(self, model):
        return sum(len(v) for v in self.learned.get(model, {}).values())

    def speed(self, model, weights):
        """4090-equivalents of one card: the reference's time over this card's time for the
        same work, the work split across tracks as `weights` (4090-hours per track)."""
        ref = MEASURED[REFERENCE_MODEL][0]
        own = [self.rate(model, t) for t in TRACKS]
        if any(r is None or r <= 0 for r in own):
            return None
        w = {t: max(0.0, weights.get(t, 0.0)) for t in TRACKS}
        if not sum(w.values()):
            w = dict.fromkeys(TRACKS, 1.0)
        mine = sum(w[t] * ref[i] / own[i] for i, t in enumerate(TRACKS))
        return sum(w.values()) / mine

    def learn(self, model, track, rate):
        if not model or track not in TRACKS or not rate or rate <= 0:
            return
        rows = self.learned.setdefault(model, {}).setdefault(track, [])
        rows.append(float(rate))
        del rows[:-KEEP]

    def save(self):
        if not self.path:
            return
        os.makedirs(os.path.dirname(self.path) or '.', exist_ok=True)
        tmp = self.path + '.tmp'
        with open(tmp, 'w') as f:
            json.dump({'version': 1, 'models': self.learned}, f, indent=1, sort_keys=True)
        os.replace(tmp, self.path)


def value_offers(offers, book, weights, max_usd_per_equiv_h=None):
    """Offers of measured models, each with `equiv` (4090-equivalents of the whole box) and
    `usd_per_equiv_h` (its price for a 4090-hour of work), cheapest work first."""
    out = []
    for o in offers:
        s = book.speed(o.get('gpu_name', REFERENCE_MODEL), weights)
        if not s:
            continue
        o = dict(o, equiv=o['num_gpus'] * s)
        o['usd_per_equiv_h'] = o['dph'] / o['equiv']
        if max_usd_per_equiv_h is not None and o['usd_per_equiv_h'] > max_usd_per_equiv_h:
            continue
        out.append(o)
    out.sort(key=lambda r: (r['usd_per_equiv_h'], -r['equiv'], -r.get('reliability', 0)))
    return out


HOSTS_ENV = 'PQB_BAD_HOSTS'
BAD_HOST_S = 3 * 86400          # how long a host that failed us is skipped


def default_hosts_path():
    return os.environ.get(HOSTS_ENV) or os.path.expanduser('~/.pqb/bad_hosts.json')


class HostBook:
    """vast.ai machines that failed to come up or to work for a fleet, skipped for BAD_HOST_S.
    Hosts fail by machine, not by chance: on 2026-11-14 one Delaware host's offers failed to boot
    six times out of six across three runs, each failure billed for the whole boot timeout."""

    def __init__(self, path=None):
        self.path = path
        self.rows = {}
        if path and os.path.isfile(path):
            try:
                with open(path) as f:
                    self.rows = json.load(f).get('machines', {})
            except (OSError, ValueError):
                self.rows = {}

    def bad(self, machine_id, now):
        r = self.rows.get(str(machine_id))
        return bool(r) and now - float(r.get('t', 0)) < BAD_HOST_S

    def mark(self, machine_id, now, why):
        if machine_id is None:
            return
        self.rows[str(machine_id)] = {'t': now, 'why': str(why)[:160]}

    def save(self, now=None):
        if not self.path:
            return
        if now is not None:             # forget what has expired
            self.rows = {k: v for k, v in self.rows.items()
                         if now - float(v.get('t', 0)) < BAD_HOST_S}
        os.makedirs(os.path.dirname(self.path) or '.', exist_ok=True)
        tmp = self.path + '.tmp'
        with open(tmp, 'w') as f:
            json.dump({'version': 1, 'machines': self.rows}, f, indent=1, sort_keys=True)
        os.replace(tmp, self.path)
