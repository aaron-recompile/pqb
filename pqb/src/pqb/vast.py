"""A small vast.ai client: search offers, rent, list, destroy. Standard library only.

The API key is read from `$VAST_API_KEY`, else from the file named by `$PQB_VAST_API_KEY_FILE`,
else from the vast.ai CLI's own `~/.config/vastai/vast_api_key`. It is never printed, never
logged, never written anywhere, and never sent to a rented box: boxes are reached over SSH with
the SSH key your vast.ai account already holds, and they cannot rent, list or destroy anything.

Every instance pqb creates carries a label starting `pqb-`, so `pqb cloud cleanup`
can find the ones a crashed run left behind.
"""
import json
import os
import random
import stat
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from .errors import PqbError

API = 'https://console.vast.ai/api/v0'
KEY_ENV = 'VAST_API_KEY'
KEY_FILE_ENV = 'PQB_VAST_API_KEY_FILE'
CLI_KEY_FILE = os.path.join('~', '.config', 'vastai', 'vast_api_key')
LABEL_PREFIX = 'pqb-'
RETRY_STATUS = (429, 500, 502, 503, 504)

#: vast.ai retired `GET /api/v0/instances/` account by account in November 2026 (HTTP 410,
#: "deprecated_endpoint"); the account listing now lives at `/api/v1/instances/`, paginated with
#: `next_token`. The single-instance and every other call stay on v0, as vast.ai's own CLI has them.
LIST_PAGE = 25          # the most vast.ai's CLI asks for per page
LIST_PAGES_MAX = 400    # 10,000 instances: a guard against a token that never runs out

# Requests a second across every thread sharing one `Vast`. vast.ai answers 429 past about 10 a
# second per account, and a fleet provisions on 64 threads, so the pacing has to be central: a
# per-call retry cannot see the other callers. 6 leaves room for anything else on the account.
RATE_PER_S = 6.0

# vast.ai counts a window, not an average, so the busiest second can reach rate + burst. A burst
# of 1 makes the bucket pure pacing.
BURST = 1

# Overrides RATE_PER_S. The limit is per account, so parallel runs should split it between them.
RATE_ENV = 'PQB_VAST_RATE'

# Waiting exactly one token's worth can refill to 0.9999999999999999; see `_Bucket.take`.
_TOKEN_EPS = 1e-9

#: How long one account-wide instance listing serves every caller. Long enough that a fleet of any
#: size costs one request per interval, short enough that a boot loop polling every 10 s still
#: sees a box come up promptly.
SNAPSHOT_TTL = 5.0

#: A 429 says nothing about the box being asked after, only that we asked too often, so it gets a
#: more patient budget than a real error. Spending the ordinary `retries` on it is what turned a
#: rate limit into "failed to come up" and retired healthy boxes.
RATE_LIMIT_RETRIES = 12

#: Ceiling on the server's own `retry_after`, so an odd value cannot stall a boot.
RETRY_AFTER_MAX = 15.0


class VastError(PqbError):
    def __init__(self, msg, code=None):
        super().__init__(msg)
        self.code = code


def load_api_key(environ=None):
    """(key, where it came from). The second item names a source, never the key."""
    env = os.environ if environ is None else environ
    if env.get(KEY_ENV, '').strip():
        return env[KEY_ENV].strip(), '$' + KEY_ENV
    path = env.get(KEY_FILE_ENV) or os.path.expanduser(CLI_KEY_FILE)
    if not os.path.isfile(path):
        raise VastError('no vast.ai API key: set $%s, or put it in a file and point $%s at it '
                        '(see .env.example). Get one at https://cloud.vast.ai/manage-keys/'
                        % (KEY_ENV, KEY_FILE_ENV))
    with open(path) as f:
        key = f.read().strip()
    if not key:
        raise VastError('%s is empty' % path)
    return key, path


def key_file_warning(source):
    """A warning if the key file can be read by other users, else None."""
    if source.startswith('$') or not os.path.isfile(source):
        return None
    mode = stat.S_IMODE(os.stat(source).st_mode)
    if mode & 0o077:
        return ('%s is readable by other users (mode %o). It can rent GPUs on your card: '
                'chmod 600 %s' % (source, mode, source))
    return None


# "read the rate from the environment", as opposed to `rate=None`, which means no pacing.
_FROM_ENV = object()


def _rate_from_env(env):
    """Requests a second for one client: $PQB_VAST_RATE, else RATE_PER_S."""
    raw = env.get(RATE_ENV)
    if raw is None or raw == '':
        return RATE_PER_S
    try:
        rate = float(raw)
    except ValueError:
        raise VastError('%s must be a number of requests a second, not %r' % (RATE_ENV, raw))
    if rate <= 0:
        raise VastError('%s must be above zero, not %r' % (RATE_ENV, raw))
    return rate


def _retry_after(err):
    """The server's own Retry-After, in seconds, capped; None if it did not say."""
    raw = None
    try:
        raw = err.headers.get('Retry-After')
    except Exception:                           # some error objects carry no headers
        pass
    if raw is None:
        return None
    try:
        return max(0.0, min(float(raw), RETRY_AFTER_MAX))
    except (TypeError, ValueError):
        return None


class _Bucket:
    """A token bucket shared by every thread of one `Vast`. `take` blocks rather than failing:
    a thread that waits 150 ms still rents its box, one that gets a 429 loses it."""

    def __init__(self, rate, clock, sleep, burst=BURST):
        self._rate, self._clock, self._sleep = rate, clock, sleep
        self._burst = float(burst)
        self._tokens, self._at = self._burst, clock()
        self._lock = threading.Lock()

    def take(self):
        while True:
            with self._lock:
                now = self._clock()
                self._tokens = min(self._burst, self._tokens + (now - self._at) * self._rate)
                self._at = now
                # Without the tolerance the leftover wait is ~1e-17 s, too small to move the
                # clock, and this would spin forever.
                if self._tokens >= 1 - _TOKEN_EPS:
                    self._tokens = max(0.0, self._tokens - 1)
                    return
                wait = (1 - self._tokens) / self._rate
            self._sleep(wait)


class Vast:
    """The handful of vast.ai REST calls pqb needs."""

    def __init__(self, key, base=API, sleep=time.sleep, urlopen=urllib.request.urlopen,
                 retries=5, timeout=30, rate=_FROM_ENV, clock=time.monotonic, env=None,
                 snapshot_ttl=SNAPSHOT_TTL):
        self._key = key
        self.base = base
        self._sleep, self._urlopen = sleep, urlopen
        self.retries, self.timeout = retries, timeout
        self._clock = clock
        if rate is _FROM_ENV:
            rate = _rate_from_env(os.environ if env is None else env)
        self._bucket = _Bucket(rate, clock, sleep) if rate else None
        self._ttl = snapshot_ttl
        self._snap = None                       # (taken_at, {iid: instance})
        self._list_failing = False              # the last listing attempt failed
        self._snap_lock = threading.Lock()

    def __repr__(self):
        return 'Vast(%s, key=<hidden>)' % self.base

    def _call(self, method, path, body=None, shape=dict, idempotent=True, base=None):
        """`idempotent=False` (renting) retries only a 429: after a timeout or a 5xx the instance
        may exist already, and a blind retry would rent a second one nobody tracks. `base`
        overrides the API root for this call (the v1 listing)."""
        data = json.dumps(body).encode() if body is not None else None
        root = self.base if base is None else base
        delay = 0.5
        attempt = 0
        rate_limited = 0
        while True:
            req = urllib.request.Request(root + path, data=data, method=method, headers={
                'Authorization': 'Bearer ' + self._key, 'Content-Type': 'application/json',
                'Accept': 'application/json', 'User-Agent': 'pqb'})
            try:
                if self._bucket:
                    self._bucket.take()
                with self._urlopen(req, timeout=self.timeout) as r:
                    raw = r.read()
                break
            except urllib.error.HTTPError as e:
                # A 429 is about our request rate, never about what we asked for, so it keeps its
                # own budget and waits as long as the server asks. Letting it eat `retries` is
                # what made a rate limit read as a box that failed to come up.
                if e.code == 429 and rate_limited < RATE_LIMIT_RETRIES - 1:
                    rate_limited += 1
                    wait = _retry_after(e) or delay
                    self._sleep(wait * (0.5 + random.random()))
                    delay = min(delay * 2, RETRY_AFTER_MAX)
                    continue
                if (e.code in RETRY_STATUS if idempotent else e.code == 429) and \
                        attempt < self.retries - 1:
                    attempt += 1
                    # jittered, or the threads that collided retry together and collide again
                    self._sleep(delay * (0.5 + random.random()))
                    delay *= 2
                    continue
                detail = ''
                try:
                    detail = e.read().decode('utf-8', 'replace').replace(self._key, '<key>')[:300]
                except Exception:           # the body is only a courtesy
                    pass
                if e.code in (401, 403):
                    raise VastError('vast.ai refused the API key (HTTP %d) on %s %s'
                                    % (e.code, method, path), code=e.code) from None
                raise VastError('vast.ai %s %s: HTTP %d %s' % (method, path, e.code, detail),
                                code=e.code) from None
            except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
                if idempotent and attempt < self.retries - 1:
                    attempt += 1
                    self._sleep(delay * (0.5 + random.random()))
                    delay *= 2
                    continue
                raise VastError('cannot reach vast.ai (%s %s): %s' % (method, path, e)) from None
        try:
            out = json.loads(raw.decode() or '{}')
        except ValueError:
            raise VastError('vast.ai %s %s returned something that is not JSON' % (method, path)) \
                from None
        if not isinstance(out, shape):
            raise VastError('vast.ai %s %s returned an unexpected shape' % (method, path))
        return out

    # -- account ---------------------------------------------------------------------------
    def credit(self):
        u = self._call('GET', '/users/current/')
        return float(u.get('credit') or 0) + float(u.get('balance') or 0)

    def ssh_keys(self):
        """The public halves of the SSH keys vast.ai installs on new instances."""
        got = self._call('GET', '/ssh/', shape=(dict, list))
        rows = got if isinstance(got, list) else got.get('keys') or got.get('ssh_keys') or []
        return [str(r.get('public_key') or r.get('ssh_key') or '') for r in rows
                if isinstance(r, dict)]

    # -- offers ----------------------------------------------------------------------------
    def offers(self, gpu='RTX 4090', min_gpus=1, max_gpus=8, max_dph_per_gpu=None,
               min_reliability=0.98, min_cuda=12.4, disk_gb=16, limit=2000):
        """On-demand, verified, rentable offers, cheapest per GPU first. `gpu` is one vast.ai
        GPU name or a list of them."""
        names = [gpu] if isinstance(gpu, str) else list(gpu)
        q = {'verified': {'eq': True}, 'external': {'eq': False}, 'rentable': {'eq': True},
             'rented': {'eq': False},
             'gpu_name': {'eq': names[0]} if len(names) == 1 else {'in': names},
             'num_gpus': {'gte': min_gpus, 'lte': max_gpus},
             'reliability2': {'gte': min_reliability}, 'cuda_max_good': {'gte': min_cuda},
             'direct_port_count': {'gte': 1}, 'order': [['dph_total', 'asc']],
             'type': 'on-demand', 'limit': limit, 'allocated_storage': disk_gb}
        rows = self._call('POST', '/bundles/', q).get('offers') or []
        out = []
        for o in rows:
            try:
                n = int(o['num_gpus'])
                row = {'id': int(o['id']), 'num_gpus': n, 'dph': float(o['dph_total']),
                       'gpu_name': str(o.get('gpu_name', '')),
                       'reliability': float(o.get('reliability2') or 0),
                       'where': str(o.get('geolocation') or '?'),
                       'machine_id': o.get('machine_id'),
                       'inet_down': float(o.get('inet_down') or 0)}
            except (KeyError, TypeError, ValueError):
                continue
            if row['gpu_name'] not in names or n < 1 or row['dph'] <= 0:
                continue
            row['dph_per_gpu'] = row['dph'] / n
            if max_dph_per_gpu is not None and row['dph_per_gpu'] > max_dph_per_gpu:
                continue
            out.append(row)
        out.sort(key=lambda r: (r['dph_per_gpu'], -r['reliability']))
        return out

    # -- instances -------------------------------------------------------------------------
    def create(self, offer_id, image, label, disk_gb=16, onstart=''):
        """Rent `offer_id`; returns the instance id. Not retried after a timeout or 5xx (see
        `_call`): the caller finds an instance such a call rented by its `label`, which
        fleet.Fleet makes unique to the run (`Fleet.sweep_orphans`)."""
        body = {'client_id': 'me', 'image': image, 'disk': disk_gb, 'label': label,
                'onstart': onstart, 'runtype': 'ssh_direc ssh_proxy', 'env': {},
                'cancel_unavail': True}
        out = self._call('PUT', '/asks/%d/' % int(offer_id), body, idempotent=False)
        iid = out.get('new_contract')
        if not out.get('success') or not iid:
            raise VastError('vast.ai did not rent offer %s: %s'
                            % (offer_id, out.get('msg') or out.get('error') or 'no reason given'))
        return int(iid)

    @property
    def base_v1(self):
        """The v1 API root next to `base` (`.../api/v0` -> `.../api/v1`)."""
        b = self.base.rstrip('/')
        return b[:-len('/v0')] + '/v1' if b.endswith('/v0') else b

    def _instances_v1(self):
        rows, token = [], None
        for _ in range(LIST_PAGES_MAX):
            q = {'select_filters': '{}', 'order_by': json.dumps([{'col': 'id', 'dir': 'asc'}]),
                 'limit': str(LIST_PAGE)}
            if token:
                q['after_token'] = token
            got = self._call('GET', '/instances/?' + urllib.parse.urlencode(q),
                             base=self.base_v1)
            page = got.get('instances')
            if page is None:
                raise VastError('vast.ai GET /api/v1/instances/ returned no "instances" key, so '
                                'an empty account cannot be told from a bad answer')
            rows.extend(page)
            token = got.get('next_token')
            if not token:
                return rows
        raise VastError('vast.ai GET /api/v1/instances/ kept paging past %d instances'
                        % (LIST_PAGE * LIST_PAGES_MAX))

    def _instances_v0(self):
        got = self._call('GET', '/instances/?owner=me')
        ins = got.get('instances')
        if ins is None:
            raise VastError('vast.ai GET /instances/ returned no "instances" key, so an empty '
                            'account cannot be told from a bad answer')
        return list(ins)

    def instances(self):
        """Every instance on the account.

        v1 first, v0 if v1 is not there; whichever answered is tried first next time. A response
        with no `instances` key is an error, not an empty account: reading it as "none" is how a
        malformed answer came to mean "nothing is billing".
        """
        order = [self._instances_v1, self._instances_v0]
        if getattr(self, '_list_v0_first', False):
            order.reverse()
        first_err = None
        for fn in order:
            try:
                rows = list(fn())
            except VastError as e:
                if e.code in (401, 403):
                    raise
                first_err = first_err or e
                continue
            self._list_v0_first = fn == self._instances_v0
            return rows
        raise first_err

    def snapshot(self, force=False):
        """{iid: instance} for the whole account, at most `snapshot_ttl` old.

        ONE list call answers for every box. Asking per instance instead put a request per box per
        poll against an account limit of about 10 a second: with thirty booting at once vast.ai
        answered 429, and the fleet read that as boxes failing to come up and retired them until
        it had none left. The fetch happens under the lock, so sixty provisioning threads arriving
        together make one request and share its result rather than sixty.
        """
        with self._snap_lock:
            now = self._clock()
            if force or self._snap is None or now - self._snap[0] >= self._ttl:
                try:
                    ins = self.instances()
                except VastError:
                    self._list_failing = True
                    if self._snap is None:
                        raise
                    return self._snap[1]        # a stale read beats declaring live boxes dead
                self._list_failing = False
                self._snap = (now, {int(i['id']): i for i in ins if i.get('id') is not None})
            return self._snap[1]

    def instance_direct(self, iid):
        """One instance by id (`GET /instances/<id>/`), or None if vast.ai has none."""
        got = self._call('GET', '/instances/%d/?owner=me' % int(iid))
        inst = got.get('instances')
        return inst if isinstance(inst, dict) else None

    def instance(self, iid):
        """One instance, from the shared account listing; asked for by id only when no listing
        can be had at all, so a broken list endpoint costs speed, not the boxes."""
        try:
            snap = self.snapshot()
        except VastError as e:
            if e.code in (401, 403):
                raise
            return self.instance_direct(iid)
        got = snap.get(int(iid))
        if self._list_failing and (got is None or got.get('actual_status') != 'running'):
            # the listing broke mid-run: a stale row would keep a booting box "loading" forever
            return self.instance_direct(iid)
        return got

    def destroy(self, iid):
        try:
            self._call('DELETE', '/instances/%d/' % int(iid), {})
        except VastError as e:
            if e.code != 404:           # already gone: it bills nothing, so it is destroyed
                raise
        return True


def ssh_endpoint(inst):
    """(host, port) to SSH to, preferring a direct port over vast.ai's proxy, or None."""
    ports = (inst.get('ports') or {}).get('22/tcp') or []
    ip = inst.get('public_ipaddr')
    if ip and ports and ports[0].get('HostPort'):
        return str(ip).strip(), int(ports[0]['HostPort'])
    if inst.get('ssh_host') and inst.get('ssh_port'):
        return str(inst['ssh_host']), int(inst['ssh_port'])
    return None


def is_ours(inst):
    return str(inst.get('label') or '').startswith(LABEL_PREFIX)
