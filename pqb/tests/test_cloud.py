"""`pqb cloud` against a mocked vast.ai and mocked boxes. Nothing here rents anything.

The fake box runs a fake grinder: on the pinning stage it draws random nonces from the real
packet; on a round it searches, in order, exactly the prefix-rank ranges queued for it (as the
CUDA grinder does with --queue). It computes every trial from public data and reports the ones
that pass a low gate, exactly as the CUDA grinder does at 24 bits. So the hit checking, the yield
check, the round ledger and the stage flow run on real packets.
"""
import collections
import contextlib
import gzip
import hashlib
import io
import json
import math
import os
import random
import shutil
import tarfile
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
from unittest import mock

from pqb import cloudcli, fleet, gpu, gpus, grind, grinderbin, vast
from pqb.errors import PqbError
from pqb.lock import Lock

# never learn into the user's real rate book
os.environ[gpus.RATES_ENV] = os.path.join(tempfile.mkdtemp(), 'gpu_rates.json')
# ...nor cache a fake grinder binary in the user's real cache, nor mark the user's hosts bad
os.environ[gpus.HOSTS_ENV] = os.path.join(tempfile.mkdtemp(), 'bad_hosts.json')
os.environ[grinderbin.CACHE_ENV] = tempfile.mkdtemp()

GATE = 6
# what the fake nvcc "builds": an x86-64 ELF header and padding
FAKE_ELF = b'\x7fELF\x02\x01\x01' + b'\0' * 11 + b'\x3e\x00' + b'\0' * 4000
SECRET = 'VASTKEY-must-never-appear-0123456789'

# A box that answers `ssh` however it likes: $FAKE_SSH_MB megabytes of stdout, an echo of stdin,
# or a failure with stderr. Used to drive the real SSH.run, which the FakeBox below replaces.
FAKE_SSH = """#!/usr/bin/env python3
import os, sys
if os.environ.get('FAKE_SSH_ECHO'):
    sys.stdout.buffer.write(sys.stdin.buffer.read())
    sys.exit(0)
if os.environ.get('FAKE_SSH_FAIL'):
    sys.stderr.write('nvcc fatal\\n')
    sys.exit(3)
try:
    for _ in range(int(os.environ.get('FAKE_SSH_MB', '1'))):
        sys.stdout.buffer.write(b'A' * (1 << 20))
    sys.stdout.buffer.flush()
except BrokenPipeError:
    pass
"""


def _tx_hex():
    from test_framework.messages import CTransaction, CTxIn, CTxOut, COutPoint, CTxInWitness
    tx = CTransaction()
    tx.version = 2
    lt, seq = grind.pin_fields(0)
    tx.nLockTime = lt
    tx.vin.append(CTxIn(COutPoint(int('22' * 32, 16), 0), b'', seq))
    tx.vout.append(CTxOut(90000, bytes.fromhex('0014' + '22' * 20)))
    tx.wit.vtxinwit = [CTxInWitness()]
    return tx.serialize().hex()


LOCK = None
PACKETS = None


def setUpModule():
    global LOCK, PACKETS
    # a fixed seed: the hit checker's tests count chance passes at a 6-bit gate, so a random
    # lock would make their outcome vary from run to run
    LOCK = Lock.new('PQB', seed=bytes(range(100, 132)))
    PACKETS = grind.packets_for_lock(LOCK, _tx_hex(), pin_nonce=123456789012345,
                                     prior_selections=[[1, 5, 9, 20, 33, 47, 60, 99]])
    fleet.grinder_kat()            # once, here: the fake clock does not wait for it


# ---------------------------------------------------------------------------------- fakes
class FakeVast:
    def __init__(self, fail_create=0, sticky=(), phantom=0):
        self.live = {}
        self.created, self.destroyed = [], []
        self.images = []
        self.next = 1000
        self.fail_create = fail_create
        self.sticky = set(sticky)          # destroy() "succeeds" but these stay listed
        self.phantom = phantom             # creates that rent the box, then answer HTTP 502
        self.lock = threading.Lock()

    def credit(self):
        return 14.0

    def ssh_keys(self):
        return []

    def offers(self, **kw):
        self.offer_query = kw
        return [offer(i, 1, 0.40 + i / 100.0) for i in range(10)]

    def create(self, offer_id, image, label, disk_gb=16, onstart=''):
        with self.lock:
            if self.fail_create:
                self.fail_create -= 1
                raise vast.VastError('no longer available')
            self.next += 1
            iid = self.next
            self.live[iid] = {'id': iid, 'label': label, 'actual_status': 'running',
                              'public_ipaddr': '203.0.113.%d' % (iid % 250),
                              'ports': {'22/tcp': [{'HostPort': str(40000 + iid)}]},
                              'gpu_name': 'RTX 4090', 'num_gpus': 1, 'dph_total': 0.4,
                              'machine_id': 7000 + offer_id - 500}
            self.created.append((offer_id, label))
            self.images.append(image)
            if self.phantom:
                self.phantom -= 1
                raise vast.VastError('vast.ai PUT /asks/: HTTP 502 bad gateway', code=502)
            return iid

    def instance(self, iid):
        return self.live.get(iid)

    def instances(self):
        return list(self.live.values())

    def destroy(self, iid):
        with self.lock:
            self.destroyed.append(iid)
            if iid not in self.sticky:
                self.live.pop(iid, None)
        return True


def offer(i, gpus=1, dph=0.4):
    return {'id': 500 + i, 'num_gpus': gpus, 'dph': dph * gpus, 'dph_per_gpu': dph,
            'gpu_name': 'RTX 4090', 'reliability': 0.99, 'where': 'Testland',
            'machine_id': 7000 + i, 'inet_down': 500.0}


RUNS = {}          # problem txt -> StageRun, so a fake box can grind what it was given


class FakeBox:
    """One box's filesystem and grinder. `mode` makes it misbehave."""

    def __init__(self, host, port, mode='good', gpus=1, zper=12):
        self.host, self.port = host, port
        self.mode, self.gpus, self.zper = mode, gpus, zper
        self.files = {}
        self.grinding = {}
        self.rng = random.Random(port)
        self.commands = []
        self.cap = 8000000 if mode != 'backlog' else 300
        self.qoff = {}                 # (dir, GPU) -> bytes of q.GPU.txt read
        self.todo = {}                 # (dir, GPU) -> deque of [lo, hi) prefix ranges
        self.searched = []             # (dir, GPU, lo, hi) of every round batch it ran
        self.pulls = 0
        self.started = []              # stage directories, in the order started

    def run(self, cmd, timeout=120, data=None):
        self.commands.append(cmd)
        if cmd == 'true':
            return b''
        if cmd.startswith('nvidia-smi'):
            name = 'NVIDIA GeForce RTX 3060' if self.mode == 'wrong-card' else \
                'NVIDIA GeForce RTX 4090'
            return ('%s, 3120 MHz, 450.00 W\n' % name * self.gpus).encode()
        if 'tar xzf' in cmd:
            d = cmd.split()[2]
            with tarfile.open(fileobj=io.BytesIO(data), mode='r:gz') as tar:
                for m in tar.getmembers():
                    self.files['%s/%s' % (d, m.name)] = bytearray(tar.extractfile(m).read())
            return b''
        if 'nvcc' in cmd:
            if self.mode == 'no-build':
                raise PqbError('ssh exit 1: nvcc fatal')
            self.files['pq/grind'] = bytearray(FAKE_ELF)
            self.built = True
            return b''
        if cmd.startswith('gzip -c pq/grind'):
            return gzip.compress(bytes(self.files['pq/grind']))
        if 'sha256sum -c' in cmd:
            want = cmd.split('echo "')[1].split()[0]
            got = hashlib.sha256(bytes(self.files.get('pq/grind', b''))).hexdigest()
            if self.mode == 'bad-upload' or got != want:
                raise PqbError('ssh exit 1: grind: FAILED')
            return b''
        if 'deadman.sh' in cmd and 'nohup' in cmd:
            w = cmd.split()
            self.deadman = w[w.index('pq/deadman.sh') + 1:w.index('pq/deadman.sh') + 3]
            return b''
        if cmd.startswith('sh pq/start.sh '):
            w = cmd.split()
            d, args = w[2], w[4:]
            if self.mode == 'no-start':
                raise PqbError('ssh timed out')
            self.grinding = {}                         # start.sh stops every other stage
            self.files[d + '/P.txt'] = bytearray(data)
            for i in range(0, len(args), 3):
                self._append('%s/q.%s.txt' % (d, args[i]), '%s %s\n' % (args[i + 1], args[i + 2]))
            self.grinding[d] = RUNS[bytes(data)]
            self.started.append(d)
            return b'started\n'
        if './grind' in cmd and 'kat$k' in cmd:
            return self._kat()
        if cmd.startswith('touch '):
            self.grinding.pop(cmd.split()[1].rsplit('/', 1)[0], None)
            return b''
        if 'pull.sh' in cmd:
            self.pulls += 1
            if self.mode == 'dead' or (self.mode == 'dies' and self.pulls > 4):
                raise PqbError('ssh timed out')
            d = cmd.split()[2]
            for ln in data.decode().splitlines():        # pull.sh appends "Q GPU LO HI" lines
                w = ln.split()
                if len(w) == 4 and w[0] == 'Q':
                    self._append('%s/q.%s.txt' % (d, w[1]), '%s %s\n' % (w[2], w[3]))
            if d in self.grinding:
                self._grind(d, self.grinding[d])
            return self._pull(d, data.decode())
        raise AssertionError('unexpected command %r' % cmd)

    def _kat(self):
        """What the CUDA grinder reports on the self-test: every known hit (or, 'bad-kat', one
        fewer on GPU 0)."""
        out = []
        for k, kat in enumerate(fleet.grinder_kat()):
            prob = kat['prob']
            for g in range(self.gpus):
                out.append('== kat %d %d' % (k, g))
                hits = sorted(kat['want'])
                if self.mode == 'bad-kat' and g == 0:
                    hits = hits[1:]
                for nonce, var, j, enc, lad in hits:
                    pos = grind.unrank_subset(nonce, prob['n_slots'], prob['t'])
                    out.append('%s %d %d %d %d' % (','.join(map(str, pos)), j, var, enc, lad + 1))
                out.append('== log %d %d' % (k, g))
                out.append('')
        out.append('== END')
        return ('\n'.join(out) + '\n').encode()

    def put(self, files, remote_dir, timeout=120):
        for k, v in files.items():
            self.files['%s/%s' % (remote_dir, k)] = bytearray(v)

    def _round_batch(self, d, g, prob):
        """The next batch from this GPU's queue: whole prefixes from the front range until
        `zper` subsets, as grind.cu's take(). (lo, hi, nonces) or None when there is no work."""
        key = (d, g)
        q = bytes(self.files.get('%s/q.%d.txt' % (d, g), b''))
        o = self.qoff.get(key, 0)
        cut = q.rfind(b'\n') + 1
        todo = self.todo.setdefault(key, collections.deque())
        if cut > o:
            todo.extend(list(map(int, ln.split())) for ln in q[o:cut].decode().splitlines())
            self.qoff[key] = cut
        while todo and todo[0][0] >= todo[0][1]:
            todo.popleft()
        if not todo:
            return None
        n, t = prob['n_slots'], prob['t']
        r = todo[0]
        lo, nonces = r[0], []
        while r[0] < r[1] and len(nonces) < self.zper:
            pre = grind.unrank_subset(r[0], n - 1, t - 1)
            nonces += [grind.rank_subset(pre + [x], n) for x in range(pre[-1] + 1, n)]
            r[0] += 1
        self.searched.append((d, g, lo, r[0]))
        return lo, r[0], nonces

    def _grind(self, d, run):
        if self.mode == 'stall' and self.pulls > 3:
            return                                    # its grinders are gone; it still answers
        p, prob, ck = run.packet, run.prob, run.checker
        tpz = run.tries_per_z
        for g in range(self.gpus):
            lines = []
            rng = None
            if p['kind'] == 'round':
                rng = self._round_batch(d, g, prob)
                if rng is None:
                    continue                          # an empty queue: the grinder waits
                nonces = rng[2]
            else:
                nonces = [self.rng.randrange(p['nonce_space']) for _ in range(self.zper)]
            for nonce in nonces:
                z = ck._z_of(nonce)
                for var in range(len(ck.variants)):
                    for j in range(len(ck.variants[var]['points'])):
                        for enc in range(1 if ck.only33 else 3):
                            dg = ck._digest(nonce, var, j, enc, 0, z)
                            if (int.from_bytes(dg[:4], 'big') >> ck.shift) == ck.want:
                                lines.append(self._line(p, prob, nonce, j, var, enc))
            if self.mode == 'liar' and lines:
                lines[0] = lines[0].rsplit(' ', 4)[0] + ' 0 0 0 1' if p['kind'] == 'pinning' \
                    else lines[0].split(' ')[0] + ' 0 0 0 1'
                lines.append('1,2,3 0 0 0 1' if p['kind'] == 'pinning' else '9 9 9 9 9 9')
            if self.mode == 'dropper':
                lines = []
            z = len(nonces) if self.mode != 'surplus' else len(nonces) // 2   # log lags the hits
            rate = 6e9 if self.mode != 'slow' else 0.8e9
            wall = z * tpz / rate * 1e3
            self._append('%s/hits.%d.0.txt' % (d, g), ''.join(ln + '\n' for ln in lines))
            where = '' if rng is None else ', "lo": %d, "hi": %d' % (rng[0], rng[1])
            if self.mode == 'lost' and self.pulls > 2:
                self._append('%s/log.%d.txt' % (d, g), '@lost {"why": "write", "z": %d%s}\n'
                             % (z, where))
                continue
            self._append('%s/log.%d.txt' % (d, g),
                         '@batch {"z": %d, "gpu_ms": %.9f, "wall_ms": %.9f, "hits": %d%s}\n'
                         % (z, wall, wall, len(lines), where))

    @staticmethod
    def _line(p, prob, nonce, j, var, enc):
        if p['kind'] == 'pinning':
            lt, seq = grind.pin_fields(nonce)
            return '%d %d %d %d %d 1' % (seq, lt, j, var, enc)
        pos = grind.unrank_subset(nonce, prob['n_slots'], prob['t'])
        return '%s %d %d %d 1' % (','.join(map(str, pos)), j, var, enc)

    def _append(self, path, text):
        self.files.setdefault(path, bytearray()).extend(text.encode())

    def _pull(self, d, req):
        offs = dict((ln.split()[0], int(ln.split()[1])) for ln in req.splitlines() if ln.strip())
        out = bytearray()
        for path in sorted(self.files, key=lambda p: (p.rsplit('/', 1)[-1].startswith('hits.'), p)):
            if not path.startswith(d + '/'):
                continue
            name = path[len(d) + 1:]
            if not (name.startswith(('hits.', 'log.', 'err.', 'q.')) and name.endswith('.txt')):
                continue
            body = self.files[path]
            o = offs.get(name, 0)
            n = min(len(body) - o, self.cap)
            if n <= 0:
                continue
            out += b'== %s %d %d %d\n' % (name.encode(), o, n, len(body))
            out += body[o:o + n] + b'\n'
        out += b'== END\n'
        return bytes(out)


class Transports:
    """A transport factory: box i gets modes[i] (default 'good')."""

    def __init__(self, modes=()):
        self.modes = list(modes)
        self.boxes = []

    def __call__(self, host, port, key, known_hosts):
        mode = self.modes[len(self.boxes)] if len(self.boxes) < len(self.modes) else 'good'
        b = FakeBox(host, port, mode)
        self.boxes.append(b)
        return b


class UI:
    def __init__(self):
        self.events, self.statuses = [], []

    def event(self, line):
        self.events.append(line)

    def status(self, line):
        self.statuses.append(line)


class Clock:
    def __init__(self, interrupt_at=None):
        self.t = 1_000_000.0
        self.sleeps = 0
        self.interrupt_at = interrupt_at
        self.lock = threading.Lock()

    def __call__(self):
        return self.t

    def sleep(self, s):
        with self.lock:
            self.sleeps += 1
            self.t += s
            if self.interrupt_at and self.sleeps >= self.interrupt_at:
                raise KeyboardInterrupt


def make_fleet(d, api, transports, clock, max_usd=5.0, spares=1):
    return fleet.Fleet(api, d, {'grind.cu': b'// grinder'}, '/dev/null', UI(), max_usd=max_usd,
                       transport=transports, clock=clock, sleep=clock.sleep, spares=spares,
                       gate_bits=GATE, stay_awake=False)


def register(packet):
    run_ = fleet.StageRun(packet, None, gate_bits=GATE)
    RUNS[run_.txt] = run_
    return run_


# ---------------------------------------------------------------------------------- vast client
class TestVastClient(unittest.TestCase):
    def test_key_from_env_then_file(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, 'k')
            with open(path, 'w') as f:
                f.write(SECRET + '\n')
            os.chmod(path, 0o600)
            self.assertEqual(vast.load_api_key({'VAST_API_KEY': 'x'}), ('x', '$VAST_API_KEY'))
            key, src = vast.load_api_key({'PQB_VAST_API_KEY_FILE': path})
            self.assertEqual((key, src), (SECRET, path))
            self.assertIsNone(vast.key_file_warning(path))
            os.chmod(path, 0o644)
            self.assertIn('chmod 600', vast.key_file_warning(path))
            with self.assertRaises(vast.VastError) as e:
                vast.load_api_key({'PQB_VAST_API_KEY_FILE': os.path.join(d, 'nope')})
            self.assertIn('.env.example', str(e.exception))

    def _client(self, responses):
        calls = []

        def urlopen(req, timeout=30):
            calls.append(req)
            r = responses.pop(0)
            if isinstance(r, Exception):
                raise r
            return io.BytesIO(json.dumps(r).encode())
        return vast.Vast(SECRET, sleep=lambda s: None, urlopen=urlopen, rate=None), calls

    def test_key_is_sent_but_never_shown(self):
        body = io.BytesIO(b'echo ' + SECRET.encode())
        err = urllib.error.HTTPError('https://x', 500, 'boom', {}, body)
        api, calls = self._client([err] * 5)
        self.assertNotIn(SECRET, repr(api))
        with self.assertRaises(vast.VastError) as e:
            api.credit()
        self.assertEqual(len(calls), 5)                      # retried with backoff
        self.assertEqual(calls[0].get_header('Authorization'), 'Bearer ' + SECRET)
        # the server echoed it back; pqb's message still must not carry it
        msg = str(e.exception)
        self.assertIn('HTTP 500', msg)
        self.assertNotIn(SECRET, msg)
        api2, _ = self._client([urllib.error.HTTPError('https://x', 401, 'no', {}, None)])
        with self.assertRaises(vast.VastError) as e2:
            api2.credit()
        self.assertNotIn(SECRET, str(e2.exception))
        self.assertIn('refused the API key', str(e2.exception))

    def test_offers_are_normalised_and_sorted_per_gpu(self):
        rows = [{'id': 1, 'num_gpus': 4, 'dph_total': 1.6, 'gpu_name': 'RTX 4090'},
                {'id': 2, 'num_gpus': 1, 'dph_total': 0.45, 'gpu_name': 'RTX 4090'},
                {'id': 3, 'num_gpus': 1, 'dph_total': 0.2, 'gpu_name': 'RTX 3060'},
                {'id': 4, 'num_gpus': 1, 'gpu_name': 'RTX 4090'},
                {'id': 5, 'num_gpus': 1, 'dph_total': 0.9, 'gpu_name': 'RTX 4090'}]
        api, calls = self._client([{'offers': rows}])
        got = api.offers(max_dph_per_gpu=0.6)
        self.assertEqual([o['id'] for o in got], [1, 2])
        body = json.loads(calls[0].data)
        self.assertEqual(body['gpu_name'], {'eq': 'RTX 4090'})
        self.assertTrue(body['verified']['eq'])

    def test_create_refusal_is_an_error(self):
        api, _ = self._client([{'success': False, 'msg': 'offer gone'}])
        with self.assertRaises(vast.VastError):
            api.create(1, 'img', 'pqb-x')

    def test_renting_is_not_retried_blind(self):
        """A 5xx or a timeout on a rent may have rented: retrying could rent a second box."""
        err = urllib.error.HTTPError('https://x', 502, 'bad gateway', {}, None)
        api, calls = self._client([err, {'success': True, 'new_contract': 7}])
        with self.assertRaises(vast.VastError):
            api.create(1, 'img', 'pqb-x')
        self.assertEqual(len(calls), 1)
        busy = urllib.error.HTTPError('https://x', 429, 'slow down', {}, None)
        api, calls = self._client([busy, {'success': True, 'new_contract': 7}])
        self.assertEqual(api.create(1, 'img', 'pqb-x'), 7)
        self.assertEqual(len(calls), 2)

    def test_destroying_a_vanished_instance_succeeds(self):
        """vast.ai answers 404 for an instance that is already gone: it bills nothing, so the
        fleet must count it destroyed rather than retry and keep charging it to the cap."""
        gone = urllib.error.HTTPError('https://x', 404, 'gone', {}, io.BytesIO(
            b'{"success": false, "error": "no_such_instance"}'))
        api, calls = self._client([gone])
        self.assertTrue(api.destroy(7))
        self.assertEqual(len(calls), 1)
        api, _ = self._client([urllib.error.HTTPError('https://x', 400, 'bad', {}, None)])
        with self.assertRaises(vast.VastError):
            api.destroy(7)

    def _window(self, rate, burst, n=40):
        """The most requests `_Bucket` lets into any one second, which is what vast.ai counts."""
        now = [0.0]
        b = vast._Bucket(rate, lambda: now[0], lambda s: now.__setitem__(0, now[0] + s),
                         burst=burst)
        sent = []
        for _ in range(n):
            b.take()
            sent.append(now[0])
        return max(sum(1 for t in sent if s <= t < s + 1.0) for s in sent)

    def test_the_rate_limit_holds_across_threads(self):
        """A fleet provisions on 64 threads at once. vast.ai allows about 10 requests a second
        and answers 429 past that, so the ceiling has to be enforced before the call goes out,
        not retried after it comes back 429."""
        now, slept = [0.0], []

        def sleep(s):
            slept.append(s)
            now[0] += s
        b = vast._Bucket(6.0, lambda: now[0], sleep, burst=1)
        b.take()                                            # the one token it starts with
        self.assertEqual(slept, [])
        b.take()                                            # the next one paces
        self.assertEqual(len(slept), 1)
        self.assertAlmostEqual(slept[0], 1 / 6.0)
        now[0] += 10.0                                      # idling cannot bank more than `burst`
        slept.clear()
        b.take()
        b.take()
        self.assertEqual(len(slept), 1)

    def test_the_burst_cannot_blow_the_window(self):
        """vast.ai limits a window, not an average. A bucket as deep as its rate empties into
        the same second that refills it, so upstream sees rate + burst: at rate 8 burst 8 the
        busiest second was 15 though the average was 8.2. Leave room for other users of the
        account."""
        self.assertGreater(self._window(8.0, 8), 10)        # the bug, pinned
        self.assertLessEqual(self._window(vast.RATE_PER_S, vast.BURST), 10)
        self.assertLessEqual(self._window(vast.RATE_PER_S, vast.BURST), vast.RATE_PER_S + 1)

    def test_a_retry_is_jittered(self):
        """Unjittered backoff makes the threads that collided retry in step and collide again,
        which is how one 429 burst takes a whole fleet down."""
        waits = []
        # a 5xx, not a 429: a rate limit now has its own, more patient budget, so it is the wrong
        # thing to measure the ordinary backoff with
        err = urllib.error.HTTPError('https://x', 503, 'later', {}, None)

        def urlopen(req, timeout=30):
            raise err
        api = vast.Vast(SECRET, sleep=waits.append, urlopen=urlopen, rate=None)
        with self.assertRaises(vast.VastError):
            api.credit()
        self.assertEqual(len(waits), 4)                     # 5 attempts, 4 gaps
        for k, w in enumerate(waits):                       # inside [0.5, 1.5) x the base delay
            self.assertGreaterEqual(w, 0.5 * 0.5 * 2 ** k)
            self.assertLess(w, 1.5 * 0.5 * 2 ** k)
        self.assertNotEqual(len(set(waits)), 0)

    def test_ssh_endpoint_prefers_direct(self):
        self.assertEqual(vast.ssh_endpoint({'public_ipaddr': '1.2.3.4 ', 'ports': {
            '22/tcp': [{'HostPort': '4000'}]}, 'ssh_host': 'ssh5.vast.ai', 'ssh_port': 1}),
            ('1.2.3.4', 4000))
        self.assertEqual(vast.ssh_endpoint({'ssh_host': 'ssh5.vast.ai', 'ssh_port': 12}),
                         ('ssh5.vast.ai', 12))
        self.assertIsNone(vast.ssh_endpoint({}))


# ---------------------------------------------------------------------------------- the plan
class TestPlan(unittest.TestCase):
    def test_stage_models(self):
        models = fleet.stage_models(LOCK)
        self.assertEqual([m.track for m in models], ['pin', 'round0', 'round1'])
        self.assertEqual(models[1].space, math.comb(109, 8))
        self.assertEqual(models[2].space, math.comb(101, 9))
        # A round holds a solution with p = 1 - exp(-lam). Both figures depend on whether a
        # solution with a hybrid-encoded public key counts: with all three encodings round 0 is
        # at 0.79 and a spend costs 7.98 4090-hours; refusing them drops it to 0.64 and costs
        # 1.45x that. Every PQB v1 stage is an OP_0 DER-only tail, so no stage pays the 31/32
        # SIGHASH_SINGLE filter (rules.filter_needed); with it on everywhere, as before
        # 2026-11-13, this was 8.31 and 12.11. (Searched at random with replacement, as before
        # 2026-11, the filtered spend cost 12.11 and 17.85.)
        self.assertTrue(grind.HYBRID_KEYS_MINEABLE, 'this test pins both settings; see below')
        self.assertEqual([m.single_filter for m in models], [False, False, False])
        # only round 0 moves: round 1's stage has m = 4, already pinned to 33-byte keys by
        # OP_SIZE <33> OP_EQUALVERIFY, so a hybrid encoding never arises there
        self.assertAlmostEqual(1 - math.exp(-models[1].lam), 0.786, places=2)
        self.assertAlmostEqual(1 - math.exp(-models[2].lam), 0.941, places=2)
        self.assertAlmostEqual(models[1].p_empty, math.exp(-models[1].lam))
        h = fleet.expected_hours(models)
        self.assertAlmostEqual(h, 7.98, delta=0.1)
        # the filter, forced on at every stage, is the old figure: worth 4.0 %
        with mock.patch.object(fleet._rules, 'filter_needed', lambda lock, stage: True):
            self.assertAlmostEqual(fleet.expected_hours(fleet.stage_models(LOCK)), 8.31,
                                   delta=0.1)
        # every subset once: a round costs 1 - exp(-lam) units of 1/p trials, never more than
        # its space, and re-pins exactly when the space is empty
        e, f = fleet._round_terms(models[1].lam)
        self.assertAlmostEqual(f, models[1].p_empty)
        self.assertLess(e, models[1].lam)
        with mock.patch.object(grind, 'HYBRID_KEYS_MINEABLE', False):
            refused = fleet.stage_models(LOCK)
            self.assertAlmostEqual(1 - math.exp(-refused[1].lam), 0.643, places=2)
            self.assertAlmostEqual(1 - math.exp(-refused[2].lam), 0.941, places=2)
            self.assertAlmostEqual(fleet.expected_hours(refused), 11.57, delta=0.15)
        sims = fleet.simulate(models, n=20000)
        self.assertAlmostEqual(sum(sims) / len(sims), h, delta=0.4)
        self.assertLess(fleet.expected_hours(models, 2), fleet.expected_hours(models, 1))
        # half of round 0 searched without a solution makes an empty space likelier
        self.assertGreater(fleet.expected_hours(models, 1, 0.5), fleet.expected_hours(models, 1))
        # all of it searched without one: what is left is a whole spend from re-pinning
        self.assertAlmostEqual(fleet.expected_hours(models, 1, 1.0), h, delta=1e-9)

    def test_round_ledger(self):
        """Prefix ranks map to contiguous subset ranks; chunks are handed out high ranks first,
        credited once, and taken back when their box goes."""
        n, t = 14, 4
        led = fleet.RoundLedger(n, t, chunks=6)
        self.assertEqual(led.space, math.comb(n, t))
        z = 0                                   # z_at(r): where prefix r's subsets start
        for r in range(led.prefixes):
            self.assertEqual(led.z_at(r), z)
            pre = grind.unrank_subset(r, n - 1, t - 1)
            self.assertEqual(grind.rank_subset(pre + [pre[-1] + 1], n), z)
            z += n - 1 - pre[-1]
        self.assertEqual(led.z_at(led.prefixes), z)
        self.assertEqual(sum(led.chunk_z(c) for c in range(led.chunks)), led.space)
        top = led.chunks - 1
        got = led.dispense(1, 0, 1)             # one chunk: the highest
        self.assertEqual(got, [(led.bounds[top], led.bounds[top + 1])])
        lo, hi = got[0]
        with self.assertRaises(fleet.BadWork):  # GPU 1 was never given it
            led.record(1, 1, lo, hi)
        mid = (lo + hi) // 2
        self.assertEqual(led.record(1, 0, lo, mid), led.z_at(mid) - led.z_at(lo))
        led.credit(lo, mid)
        self.assertTrue(led.was_given(1, 0, led.z_at(lo)))
        self.assertFalse(led.was_given(2, 0, led.z_at(lo)))
        self.assertFalse(led.was_given(1, 0, 0))
        # box 1 goes: the rest of its chunk comes back first, and only the part not credited
        self.assertEqual(led.release(1), [top])
        self.assertEqual(led.dispense(2, 0, 1), [(mid, hi)])
        led.record(2, 0, mid, hi)
        led.credit(mid, hi)
        led.credit(mid, hi)                     # credited twice still counts once
        self.assertEqual(led.done_z, led.chunk_z(top))
        # queue lines that never reached a box go back too
        got = led.dispense(3, 0, 1)
        self.assertEqual(led.unassign(3, 0, got), [top - 1])
        self.assertEqual(led.free[0], top - 1)
        for i, c in enumerate(list(led.free)):
            for lo, hi in led.dispense(10 + i, 0, 1):
                led.record(10 + i, 0, lo, hi)
                led.credit(lo, hi)
        self.assertTrue(led.exhausted())
        self.assertEqual(led.coverage(), 1.0)

    def test_pick_offers_fills_without_overshooting(self):
        offers = [offer(0, 8, 0.41), offer(1, 1, 0.40), offer(2, 4, 0.42), offer(3, 2, 0.43)]
        offers.sort(key=lambda o: o['dph_per_gpu'])
        got = fleet.pick_offers(offers, 7)
        self.assertEqual(sum(o['num_gpus'] for o in got), 7)
        self.assertNotIn(500, [o['id'] for o in got])       # the 8-GPU box would overshoot

    def test_value_offers_rank_work_not_cards(self):
        book = gpus.RateBook()
        w = dict.fromkeys(gpus.TRACKS, 1.0)
        cheap = dict(offer(1, 1, 0.061), gpu_name='RTX 3060')    # ~1/6 of a 4090
        dear = dict(offer(2, 1, 0.20), gpu_name='RTX 3060')
        mid = offer(3, 1, 0.40)
        odd = dict(offer(4, 1, 0.01), gpu_name='GTX 9999')        # never benchmarked: skipped
        got = gpus.value_offers([dear, mid, cheap, odd], book, w)
        self.assertEqual([o['id'] for o in got], [501, 503, 502])
        self.assertAlmostEqual(got[1]['equiv'], 1.0)
        self.assertLess(got[0]['equiv'], 0.2)
        self.assertAlmostEqual(got[0]['usd_per_equiv_h'], 0.061 / got[0]['equiv'])
        # the price cap is per 4090-hour of work, not per card
        self.assertEqual([o['id'] for o in gpus.value_offers([dear, mid], book, w, 0.5)], [503])

    def test_pick_offers_fills_in_4090_equivalents_and_mixes(self):
        book = gpus.RateBook()
        w = dict.fromkeys(gpus.TRACKS, 1.0)
        market = [dict(offer(i, 1, 0.061), gpu_name='RTX 3060') for i in range(6)] + \
            [offer(10 + i, 1, 0.40) for i in range(5)]
        got = fleet.pick_offers(gpus.value_offers(market, book, w), 4)
        self.assertAlmostEqual(sum(fleet.equiv(o) for o in got), 4, delta=0.25)
        self.assertEqual({o['gpu_name'] for o in got}, {'RTX 3060', 'RTX 4090'})
        # only 2-GPU boxes left once the 3060s are in: one more box rather than a short fleet
        market = market[:6] + [offer(20 + i, 2, 0.40) for i in range(3)]
        got = fleet.pick_offers(gpus.value_offers(market, book, w), 4)
        self.assertGreaterEqual(sum(fleet.equiv(o) for o in got), 4)

    def test_fastest_fleet_within_a_budget_over_the_cheapest_box(self):
        w = dict.fromkeys(gpus.TRACKS, 1.0)
        market = gpus.value_offers([offer(0, 1, 0.30)] + [offer(i, 1, 0.33) for i in range(1, 9)]
                                   + [offer(i, 8, 0.60) for i in range(9, 12)], gpus.RateBook(), w)
        work = 12.0
        base = fleet.cheapest_single(market, work)
        self.assertEqual(base['id'], 500)
        x = fleet.fleet_cost(work, base['dph'], 1)

        def cost(fl):
            return fleet.fleet_cost(work, sum(o['dph'] for o in fl), sum(map(fleet.equiv, fl)))
        last = 0
        for over in (0.05, 0.10, 0.25, 1.0):
            fl = fleet.fastest_within(market, work, x * (1 + over))
            self.assertLessEqual(cost(fl), x * (1 + over) + 1e-9)
            self.assertGreaterEqual(len(fl), last)              # more money, never slower
            last = len(fl)
        self.assertEqual(len(fleet.fastest_within(market, work, x)), 1)
        # +10% buys four of the 10%-dearer boxes, not all eight: each box also bills its boot
        self.assertEqual(len(fleet.fastest_within(market, work, x * 1.10)), 5)

    def test_strictenc_pubkey_rule(self):
        from pqb import rules
        comp, full = b'\x02' + b'\x11' * 32, b'\x04' + b'\x11' * 64
        for k in (comp, full, comp.hex(), full.hex()):
            self.assertTrue(rules.strictenc_pubkey(k))
        for k in (b'\x06' + b'\x11' * 64, b'\x07' + b'\x11' * 64, b'\x04' + b'\x11' * 32,
                  ('07' + '11' * 64)):
            self.assertFalse(rules.strictenc_pubkey(k))
        sp = mock.Mock(puzzle_keys={'knpin': b'\x07' + b'\x11' * 64, 'kn0': comp})
        # Slipstream accepts hybrid-encoded keys, so this passes while they are mineable and
        # is a refusal only for a route that enforces STRICTENC.
        status, detail = rules._p1_strictenc(None, sp)
        self.assertEqual(status, rules.PASS if grind.HYBRID_KEYS_MINEABLE else rules.FAIL)
        self.assertIn('knpin', detail)                  # it still says which keys they are
        with mock.patch.object(grind, 'HYBRID_KEYS_MINEABLE', False):
            self.assertEqual(rules._p1_strictenc(None, sp)[0], rules.FAIL)
        with mock.patch.object(grind, 'HYBRID_KEYS_MINEABLE', True):
            self.assertEqual(rules._p1_strictenc(None, sp)[0], rules.PASS)
        sp.puzzle_keys = {'knpin': full, 'kn0': comp.hex()}
        self.assertEqual(rules._p1_strictenc(None, sp)[0], rules.PASS)

    def test_rate_book_learns_the_median(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, 'r.json')
            book = gpus.RateBook(path)
            for r in (2e9, 2.1e9, 1.9e9, 2.2e9):
                book.learn('RTX 3060', 'pin', r)
            book.save()
            again = gpus.RateBook(path)
            self.assertAlmostEqual(again.rate('RTX 3060', 'pin'), 2e9)
            self.assertAlmostEqual(again.rate('RTX 4090', 'pin'), fleet.REFERENCE_RATE['pin'])
            self.assertIsNone(again.rate('GTX 9999', 'pin'))

    def test_slow_box_is_judged_against_its_own_model(self):
        b = fleet.Box(dict(offer(1, 1, 0.06), gpu_name='RTX 3060'), 1, 0)
        f = fleet.Fleet.__new__(fleet.Fleet)
        f.rates = gpus.RateBook()
        self.assertAlmostEqual(f.expected_rate(b, 'pin'), 1.0e9)
        self.assertEqual(f.api_gpu_name(b), 'GeForce RTX 3060')

    def test_parse_pull(self):
        raw = b'== hits.0.0.txt 0 5 5\na\nbb\n\n== log.0.txt 10 3 99\nxyz\n== END\n'
        want = {'hits.0.0.txt': (0, b'a\nbb\n'), 'log.0.txt': (10, b'xyz', 99)}
        self.assertEqual(fleet.parse_pull(raw), want)
        with self.assertRaises(PqbError):
            fleet.parse_pull(b'garbage\n')

    def test_parse_pull_refuses_a_name_pull_sh_cannot_produce(self):
        """The name is the box's, and absorb() reads a GPU index out of it: check it here, where
        every other field is checked, so a bad one is a poll failure and not a dead run."""
        for bad in (b'== hits.X.0.txt 0 4 4\nabcd\n\n== END\n',
                    b'== hits 0 4 4\nabcd\n\n== END\n',
                    b'== ../../../../etc/passwd 0 4 4\nabcd\n\n== END\n',
                    b'== hits.0.0.txt.sh 0 4 4\nabcd\n\n== END\n'):
            with self.assertRaises(PqbError):
                fleet.parse_pull(bad)
        ok = (b'== hits.0.1.txt 0 2 2\na\n\n== log.2.txt 0 2 2\nb\n\n'
              b'== err.2.txt 0 2 2\nc\n\n== END\n')
        self.assertEqual(sorted(fleet.parse_pull(ok)), ['err.2.txt', 'hits.0.1.txt', 'log.2.txt'])
        # and Fleet.tick wraps pull() so that it costs the box a poll, not the run
        self.assertIsInstance(fleet._try(lambda: fleet.parse_pull(b'== hits.X.0.txt 0 4 4\nab\n')),
                              PqbError)

    def test_ssh_run_caps_what_a_box_sends(self):
        """A box is untrusted: its output is read under a cap, so it cannot exhaust this machine."""
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, 'ssh')
            with open(path, 'w') as f:
                f.write(FAKE_SSH)
            os.chmod(path, 0o755)
            ssh = fleet.SSH('1.2.3.4', 22, '/dev/null', os.path.join(d, 'known_hosts'))
            with mock.patch.dict(os.environ, {'PATH': d + os.pathsep + os.environ['PATH']}):
                os.environ['FAKE_SSH_MB'] = '1'
                self.assertEqual(len(ssh.run('sh pull.sh', timeout=60)), 1 << 20)
                os.environ['FAKE_SSH_MB'] = str(fleet.MAX_SSH_OUT // (1 << 20) + 8)
                with self.assertRaises(PqbError) as e:
                    ssh.run('sh pull.sh', timeout=60)
                self.assertIn('sent more than', str(e.exception))
                del os.environ['FAKE_SSH_MB']
                # stdin still reaches the box, and a failure still carries its stderr
                os.environ['FAKE_SSH_ECHO'] = '1'
                self.assertEqual(ssh.run('tar xzf -', timeout=60, data=b'payload'), b'payload')
                del os.environ['FAKE_SSH_ECHO']
                os.environ['FAKE_SSH_FAIL'] = '1'
                with self.assertRaises(PqbError) as e:
                    ssh.run('nvcc', timeout=60)
                self.assertIn('nvcc fatal', str(e.exception))

    def test_deadman_switch(self):
        s = fleet.DEADMAN_SH.decode()
        # vast.ai exposes the box's own key to PID 1, not to SSH sessions (seen on a real box)
        self.assertIn('/proc/1/environ', s)
        self.assertIn('CONTAINER_API_KEY', s)
        self.assertIn('touch "$d/STOP"', s)                  # or run.sh restarts the grinder
        self.assertIn('DELETE', s)
        self.assertIn('touch "$HOME/pq/heartbeat"', fleet.PULL_SH.decode())
        self.assertNotIn(b'Bearer ' + SECRET.encode(), fleet.DEADMAN_SH)

    def test_scripts_are_posix_and_need_no_secret(self):
        for body in (fleet.RUN_SH, fleet.PULL_SH, fleet.START_SH):   # deadman: below
            self.assertTrue(body.startswith(b'#!/bin/sh'))
            self.assertNotIn(b'VAST', body.upper().replace(b'VASTAI', b''))


# ---------------------------------------------------------------------------------- hit checker
class TestHitChecker(unittest.TestCase):
    def test_fast_path_matches_the_packet_and_rejects_lies(self):
        for p in PACKETS:
            run_ = register(p)
            box = FakeBox('h', 1, zper=12)
            box.files['pq/s/P.txt'] = bytearray(run_.txt)
            if run_.ledger is not None:                      # a round searches its queue
                box.files['pq/s/q.0.txt'] = bytearray(b'%d %d\n' % tuple(run_.ledger.bounds[-2:]))
            box._grind('pq/s', run_)
            lines = bytes(box.files['pq/s/hits.0.0.txt']).decode().splitlines()
            self.assertTrue(lines)
            ck = gpu.HitChecker(p, run_.prob, gate_bits=GATE, canonical_first=len(lines))
            for ln in lines:
                ck.check(ln)
            self.assertEqual(ck.canonical, len(lines))       # every one also via evaluate()
            bad = lines[0].split(' ')
            bad[-4] = str(len(ck.variants[0]['points']))     # a menu entry that does not exist
            with self.assertRaises(gpu.HitMismatch):
                ck.check(' '.join(bad))
            # another recovery point: at a 6-bit gate one in 64 still passes by chance
            caught = 0
            for ln in lines:
                parts = ln.split(' ')
                parts[-3] = str(int(parts[-3]) ^ 1)
                try:
                    ck.check(' '.join(parts))
                except gpu.HitMismatch:
                    caught += 1
            self.assertGreaterEqual(caught, len(lines) - max(2, len(lines) // 8))
            with self.assertRaises(gpu.HitMismatch):
                ck.check('not a hit')


# ---------------------------------------------------------------------------------- the fleet
class TestFleet(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = self.tmp.name
        for p in PACKETS:
            register(p)

    def tearDown(self):
        self.tmp.cleanup()

    def test_bench_verifies_hits_reports_rates_and_destroys_everything(self):
        api, tr, clock = FakeVast(), Transports(), Clock()
        fl = make_fleet(self.d, api, tr, clock)
        rep = fleet.bench(fl, PACKETS, [offer(0), offer(1)], grind_seconds=60, poll_s=15)
        self.assertEqual(rep['outcome'], 'done')
        self.assertEqual(len(rep['stages']), 3)
        for st in rep['stages']:
            self.assertGreater(st['hits_checked'], 0)
            self.assertEqual(len(st['rate_per_gpu']), 2)
            for r in st['rate_per_gpu'].values():
                self.assertAlmostEqual(r / 6e9, 1.0, places=2)
        self.assertEqual(api.live, {})
        self.assertEqual(sorted(api.destroyed), sorted(i for i in range(1001, 1003)))
        self.assertEqual(rep['leftover'], [])
        self.assertTrue(all(lbl.startswith('pqb-') for _o, lbl in api.created))
        state = json.load(open(os.path.join(self.d, 'cloud', 'fleet.json')))
        self.assertTrue(all(b['destroyed'] for b in state['boxes']))
        # what went to the boxes: grinder sources or binary, scripts, and problems. Nothing else.
        for b in tr.boxes:
            for path in b.files:
                name = path.rsplit('/', 1)[1]
                self.assertTrue(name in ('grind.cu', 'grind', 'run.sh', 'pull.sh', 'start.sh',
                                         'deadman.sh', 'P.txt') or path.startswith('pq/kat') or
                                name.startswith(('hits.', 'log.', 'q.')), path)
            sent = b''.join(bytes(v) for k, v in b.files.items() if k.endswith('P.txt'))
            self.assertNotIn(LOCK._res['params']['seed'].hex().encode(), sent)

    def test_every_box_arms_its_deadman_within_the_cap(self):
        api, tr, clock = FakeVast(), Transports(), Clock()
        fl = make_fleet(self.d, api, tr, clock, max_usd=2.0)
        fleet.bench(fl, PACKETS[:1], [offer(0), offer(1)], grind_seconds=30, poll_s=15)
        for b in tr.boxes:
            secs, deadline = map(int, b.deadman)
            self.assertEqual(secs, fleet.DEADMAN_S)
            # the whole planned fleet ($0.81/h) cannot outlive the $2 cap: ~2.5 h after start
            self.assertLess(deadline - clock.t, 2.0 / 0.81 * 3600 + 400)
            self.assertGreater(deadline - 1_000_000.0, 2.0 / 0.81 * 3600)

    def test_liar_dropper_slow_and_wrong_card_are_retired_and_replaced(self):
        for mode, why in (('liar', 'does not'), ('dropper', 'should give'),
                          ('slow', 'below 60%'), ('wrong-card', 'but nvidia-smi shows'),
                          ('no-build', 'nvcc'), ('dead', 'unreachable'),
                          ('bad-kat', 'self-test failed'), ('lost', 'lost the hits'),
                          ('no-start', 'could not start')):
            with self.subTest(mode=mode):
                api, tr, clock = FakeVast(), Transports([mode]), Clock()
                fl = make_fleet(self.d, api, tr, clock, spares=1)
                rep = fleet.bench(fl, PACKETS[:1], [offer(0)], grind_seconds=400, poll_s=15,
                                  spare_offers=[offer(0), offer(1), offer(2)])
                self.assertEqual(rep['outcome'], 'done', rep)
                self.assertEqual(len(api.created), 2)          # the spare took over
                self.assertIn(why, rep['boxes'][0]['why'])
                self.assertEqual(rep['boxes'][1]['why'], '')
                self.assertEqual(api.live, {})

    def test_a_build_log_mentioning_error_is_not_a_boot_failure(self):
        class Booting(FakeVast):
            """The first instance reports `status`/`msg` for its first two polls."""

            def __init__(self, status, msg):
                super().__init__()
                self.status, self.msg, self.polls = status, msg, 0

            def instance(self, iid):
                inst = self.live.get(iid)
                if inst and iid == 1001 and self.polls < 2:
                    self.polls += 1
                    return dict(inst, actual_status=self.status, status_msg=self.msg)
                return inst

        apt = '#7 90.48 Get:67 http://archive.ubuntu.com/ubuntu jammy/main amd64 liberror-perl'
        api, tr, clock = Booting('loading', apt), Transports(), Clock()
        rep = fleet.bench(make_fleet(self.d, api, tr, clock, spares=1), PACKETS[:1], [offer(0)],
                          grind_seconds=60, poll_s=15, spare_offers=[offer(1)])
        self.assertEqual(rep['outcome'], 'done', rep)
        self.assertEqual(len(api.created), 1)
        self.assertEqual(rep['boxes'][0]['why'], '')

        daemon = 'Error response from daemon: failed to create task for container'
        api, tr, clock = Booting('created', daemon), Transports(), Clock()
        rep = fleet.bench(make_fleet(self.d, api, tr, clock, spares=1), PACKETS[:1], [offer(0)],
                          grind_seconds=60, poll_s=15, spare_offers=[offer(1)])
        self.assertIn('Error response from daemon', rep['boxes'][0]['why'])
        self.assertEqual(len(api.created), 2)

    def test_a_box_retired_in_one_stage_is_not_in_the_next_stages_rates(self):
        api, tr, clock = FakeVast(), Transports(['good', 'slow']), Clock()
        fl = make_fleet(self.d, api, tr, clock, spares=1)
        rep = fleet.bench(fl, PACKETS[:2], [offer(0), offer(1)], grind_seconds=120, poll_s=15,
                          spare_offers=[offer(5)])
        slow = rep['boxes'][1]['iid']
        self.assertIn('below 60%', rep['boxes'][1]['why'])
        self.assertIn('%d/0' % slow, rep['stages'][0]['rate_per_gpu'])   # it did grind stage 0
        for st in rep['stages'][1:]:
            self.assertFalse(any(k.startswith('%d/' % slow) for k in st['rate_per_gpu']), st)
        self.assertEqual(len(rep['stages'][1]['rate_per_gpu']), 2)

    def test_no_spares_left_is_an_error_after_teardown(self):
        api, tr, clock = FakeVast(), Transports(['liar']), Clock()
        fl = make_fleet(self.d, api, tr, clock, spares=0)
        with self.assertRaises(PqbError):
            fleet.bench(fl, PACKETS[:1], [offer(0)], grind_seconds=150, poll_s=15,
                        spare_offers=[offer(1)])
        self.assertEqual(api.live, {})

    def test_ctrl_c_tears_down(self):
        api, tr, clock = FakeVast(), Transports(), Clock(interrupt_at=3)
        fl = make_fleet(self.d, api, tr, clock)
        rep = fleet.bench(fl, PACKETS, [offer(0), offer(1), offer(2)], grind_seconds=600)
        self.assertEqual(rep['outcome'], 'interrupted')
        self.assertEqual(api.live, {})
        self.assertEqual(len(api.destroyed), 3)

    def test_spend_cap_stops_and_tears_down(self):
        api, tr, clock = FakeVast(), Transports(), Clock()
        fl = make_fleet(self.d, api, tr, clock, max_usd=0.5)
        rep = fleet.bench(fl, PACKETS, [offer(0)], grind_seconds=36000, poll_s=15)
        self.assertEqual(rep['outcome'], 'spend cap')
        self.assertLessEqual(rep['spent_usd'], 0.5)
        self.assertEqual(api.live, {})

    def test_cap_limits_how_many_boxes_are_rented(self):
        api, tr, clock = FakeVast(), Transports(), Clock()
        fl = make_fleet(self.d, api, tr, clock, max_usd=0.25)
        fleet.bench(fl, PACKETS[:1], [offer(i) for i in range(8)], grind_seconds=30, poll_s=15)
        self.assertLess(len(api.created), 8)
        self.assertEqual(api.live, {})

    def test_an_offer_taken_meanwhile_is_replaced_without_using_a_spare(self):
        api, tr, clock = FakeVast(fail_create=2), Transports(), Clock()
        fl = make_fleet(self.d, api, tr, clock, spares=0)
        rep = fleet.bench(fl, PACKETS[:1], [offer(0)], grind_seconds=30, poll_s=15,
                          spare_offers=[offer(1), offer(2), offer(3)])
        self.assertEqual(rep['outcome'], 'done')
        self.assertEqual([o for o, _l in api.created], [502])
        self.assertEqual(api.live, {})

    def test_surplus_hits_are_not_a_reason_to_retire_a_box(self):
        api, tr, clock = FakeVast(), Transports(['surplus']), Clock()
        fl = make_fleet(self.d, api, tr, clock, spares=0)
        rep = fleet.bench(fl, PACKETS[:1], [offer(0)], grind_seconds=400, poll_s=15)
        self.assertEqual(rep['outcome'], 'done')
        self.assertEqual(rep['boxes'][0]['why'], '')

    def test_a_hits_backlog_is_not_a_shortfall(self):
        api, tr, clock = FakeVast(), Transports(['backlog']), Clock()
        fl = make_fleet(self.d, api, tr, clock, spares=0)
        rep = fleet.bench(fl, PACKETS[:1], [offer(0)], grind_seconds=400, poll_s=15)
        self.assertEqual(rep['outcome'], 'done')
        self.assertEqual(rep['boxes'][0]['why'], '')

    def test_a_stage_run_again_does_not_retire_its_boxes(self):
        # a re-pin runs stage 0 again in the same remote directory: the earlier run's log must not
        # count against the later run's (truncated) hits, or every box is retired
        api, tr, clock = FakeVast(), Transports(), Clock()
        fl = make_fleet(self.d, api, tr, clock, spares=0)
        rep = fleet.bench(fl, [PACKETS[0], PACKETS[0]], [offer(0)], grind_seconds=400,
                          poll_s=15)
        self.assertEqual(rep['outcome'], 'done')
        self.assertEqual(rep['boxes'][0]['why'], '')
        dirs = [d for b in tr.boxes for d in b.started]
        self.assertEqual(len(dirs), 2)
        self.assertEqual(len(set(dirs)), 2)

    def test_no_batch_of_hits_is_in_flight(self):
        # pull.sh reads the hits after the logs, so every batch it reports comes with its hits:
        # there is no in-flight slack, and a missing batch per GPU is a shortfall
        f = fleet.Fleet.__new__(fleet.Fleet)
        f.clock, f.min_rate_fraction, f.rates = (lambda: 1e6), 0.0, gpus.RateBook()
        retired = []
        f.evict = lambda b, why: retired.append(why)
        run_ = mock.Mock(tries_per_z=1, gate_bits=0, prob={'track': 'pin'}, ledger=None)
        b = fleet.Box(offer(0, 8), 1, 0)
        f.clock = lambda: 1e6
        b.last_batch = dict.fromkeys(range(8), 1e6)       # every GPU logged just now
        b.stage_started = 0
        for g in range(8):                       # 20 batches of 1,000 hits each per GPU
            b.recent[g] = [(1000, 1000.0)] * 20
            b.z[g] = 20000
            b.hits_g[g] = 20000 - 300            # within 6 sigma + 50 of 160,000
        b.hits = sum(b.hits_g.values())
        f.judge(b, run_)
        self.assertEqual(retired, [])
        b.hits -= 8 * 700                        # one batch's worth per GPU short
        f.judge(b, run_)
        self.assertEqual(len(retired), 1)

    def test_leftovers_are_reported(self):
        api, tr, clock = FakeVast(sticky=[1001]), Transports(), Clock()
        fl = make_fleet(self.d, api, tr, clock)
        rep = fleet.bench(fl, PACKETS[:1], [offer(0)], grind_seconds=30, poll_s=15)
        self.assertEqual(rep['leftover'], [1001])

    def test_errors_propagate_after_teardown(self):
        api, tr, clock = FakeVast(), Transports(), Clock()
        fl = make_fleet(self.d, api, tr, clock)
        with mock.patch.object(fleet.Fleet, 'tick', side_effect=RuntimeError('boom')):
            with self.assertRaises(RuntimeError):
                fleet.bench(fl, PACKETS[:1], [offer(0)], grind_seconds=30)
        self.assertEqual(api.live, {})

    def test_spend_mode_solves_every_stage_on_the_same_boxes(self):
        """Stage flow with a stand-in solve criterion (a real one needs 2^46 tries)."""
        api, tr, clock = FakeVast(), Transports(), Clock()
        fl = make_fleet(self.d, api, tr, clock, max_usd=5.0)
        order = list(PACKETS) + [None]
        written = []

        def fake_next(lock, d):
            p = order.pop(0)
            return (None, None) if p is None else (p['stage'], p)

        def fake_write(run_, lock, d, searched):
            written.append((run_.stage, run_.checker.best.digest.hex()))
            return 'x', {'digest': run_.checker.best.digest.hex(), 'nonce': 1}

        def solves(packet, digest, z):
            return digest[0] == 0x30 and digest[1] < 0x10

        models = fleet.stage_models(LOCK)
        with mock.patch.object(fleet, 'next_stage', fake_next), \
                mock.patch.object(fleet, 'write_solution', fake_write), \
                mock.patch.object(grind, 'solves', solves), \
                mock.patch.object(grind, 'parse_strict_der',
                                  lambda d: (1, 1) if solves(None, d, 0) else None):
            rep = fleet.run(fl, LOCK, self.d, [offer(0), offer(1)], models, poll_s=15)
        self.assertEqual(rep['outcome'], 'solved')
        self.assertEqual([s for s, _d in written], [0, 1, 2])
        self.assertEqual(len(api.created), 2)                  # no re-rent between stages
        self.assertEqual(api.live, {})
        started = [d for b in tr.boxes for d in b.started]
        self.assertEqual(sorted({d.rsplit('-', 1)[0] for d in started}),
                         ['pq/s0', 'pq/s1', 'pq/s2'])

    def _round_with_small_window(self, modes, prefixes, n_chunks):
        """fleet.run on round 0 then pinning (no solution can turn up in a window this small),
        with the ledger cut down to the last `prefixes` prefix ranks. Returns (report, the
        transports, the round's ledger, what the ledger said when the run re-pinned)."""
        api, tr, clock = FakeVast(), Transports(modes), Clock()
        fl = make_fleet(self.d, api, tr, clock, max_usd=5.0)
        models = fleet.stage_models(LOCK)
        seq = [PACKETS[1], PACKETS[0]]
        made, at_repin = [], []
        real = fleet.RoundLedger

        def small(n, t, chunks=fleet.CHUNKS, window=None):
            top = math.comb(n - 1, t - 1)
            led = real(n, t, chunks=n_chunks, window=(top - prefixes, top))
            made.append(led)
            return led

        def fake_next(lock, d):
            return (seq[0]['stage'], seq.pop(0)) if seq else (None, None)

        def fake_repin(d, s, why):
            led = made[0]
            at_repin.append((s, led.exhausted(), led.done_z, led.coverage(), why))
            return d

        with mock.patch.object(fleet, 'RoundLedger', small), \
                mock.patch.object(fleet, 'next_stage', fake_next), \
                mock.patch.object(fleet, 'repin', fake_repin), \
                mock.patch.object(fleet.Fleet, 'at_cap', lambda self, p: bool(at_repin) and
                                  self.clock() - self.t0 > 200):
            rep = fleet.run(fl, LOCK, self.d, [offer(i) for i in range(len(modes))], models,
                            poll_s=15)
        self.assertEqual(api.live, {})
        return rep, tr, made[0], at_repin

    def _searched(self, box, stage=1):
        """[lo, hi) prefix ranges a fake box ran in the round's directory."""
        return [(lo, hi) for d, _g, lo, hi in box.searched if d.startswith('pq/s%d-' % stage)]

    def test_an_exhausted_round_repins_exactly_at_full_coverage(self):
        rep, tr, led, at_repin = self._round_with_small_window(['good', 'good'], 60, 8)
        self.assertEqual(rep['repins'], 1)
        self.assertEqual(rep['outcome'], 'spend cap')
        # the re-pin came when every subset was credited, once, and not before
        self.assertEqual(len(at_repin), 1)
        stage, exhausted, done_z, cov, why = at_repin[0]
        self.assertEqual((stage, exhausted, done_z, cov), (1, True, led.space, 1.0))
        self.assertIn('each once', why)
        ran = sorted(r for b in tr.boxes for r in self._searched(b))
        self.assertTrue(all(len(self._searched(b)) for b in tr.boxes), 'both boxes got work')
        for (a, b), (c, _d) in zip(ran, ran[1:]):          # no range searched twice
            self.assertLessEqual(b, c)
        self.assertEqual(sum(led.z_at(b) - led.z_at(a) for a, b in ran), led.space)
        self.assertEqual((ran[0][0], ran[-1][1]), (led.bounds[0], led.bounds[-1]))
        # cheap first: the highest ranks are handed out first
        self.assertEqual(max(b.searched[0][3] for b in tr.boxes), led.bounds[-1])

    def test_a_dead_boxs_chunks_go_to_the_others(self):
        rep, tr, led, at_repin = self._round_with_small_window(['dies', 'good'], 200, 12)
        self.assertIn('unreachable', rep['boxes'][0]['why'])
        self.assertEqual(rep['boxes'][1]['why'], '')
        self.assertEqual(len(at_repin), 1)
        self.assertEqual(at_repin[0][1:4], (True, led.space, 1.0))
        dead, live = self._searched(tr.boxes[0]), sorted(self._searched(tr.boxes[1]))
        self.assertTrue(dead, 'the box that died had searched part of the round')
        for (a, b), (c, _d) in zip(live, live[1:]):        # the live box never repeats itself
            self.assertLessEqual(b, c)
        # everything the dead box did not get credited for, the live box searched
        cover = []
        for a, b in live + dead:
            fleet._merge(cover, a, b)
        self.assertEqual(cover, [(led.bounds[0], led.bounds[-1])])
        lz = sum(led.z_at(b) - led.z_at(a) for a, b in live)
        self.assertGreaterEqual(lz, led.space - sum(led.z_at(b) - led.z_at(a) for a, b in dead))
        self.assertLess(lz, led.space)


class TestStageFiles(unittest.TestCase):
    def test_next_stage_needs_an_export_and_rounds_match_grind_export(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(PqbError) as e:
                fleet.next_stage(LOCK, d)
            self.assertIn('grind export', str(e.exception))
            PACKETS[0].save(os.path.join(d, 'stage0.packet.json'))
            s, p = fleet.next_stage(LOCK, d)
            self.assertEqual((s, p.digest), (0, PACKETS[0].digest))
            plan = {'pin_nonce': 123456789012345, 'selection': [[1, 5, 9, 20, 33, 47, 60, 99]]}
            self.assertEqual(fleet.export_round(LOCK, d, 2, plan).digest, PACKETS[2].digest)

    def test_repin_moves_everything_but_the_stage0_packet(self):
        with tempfile.TemporaryDirectory() as d:
            for name in ('stage0.packet.json', 'stage0.result.json', 'stage1.packet.json',
                         'stage1.result.json', 'stage2.packet.json'):
                open(os.path.join(d, name), 'w').close()
            dest = fleet.repin(d, 2, 'no solution')
            self.assertEqual(sorted(os.listdir(d)), ['repinned-1', 'stage0.packet.json'])
            self.assertIn('WHY.txt', os.listdir(dest))


# ---------------------------------------------------------------------------------- the CLI
class TestCloudCli(unittest.TestCase):
    def _run(self, argv, typed='', api=None):
        from pqb import cli
        api = api or FakeVast()
        out = io.StringIO()
        with mock.patch.object(cloudcli, '_api', lambda: (api, 'test')), \
                mock.patch.object(cloudcli, '_preflight',
                                  lambda api, a: ('/x', {'grind.cu': b''}, '/dev/null')), \
                mock.patch('builtins.input', lambda prompt='': typed), \
                mock.patch('sys.stdout', out):
            rc = cli.main(argv)
        return rc, out.getvalue(), api

    def test_nothing_is_rented_without_yes(self):
        with tempfile.TemporaryDirectory() as d:
            rc, out, api = self._run(['--vault', os.path.join(d, 'none'), 'cloud', 'test',
                                      '--gpus', '2', '--max-usd', '1', '--workdir', d],
                                     typed='no')
        self.assertEqual(rc, 1)
        self.assertEqual(api.created, [])
        self.assertIn('2 x RTX 4090', out)
        self.assertIn('$/h', out.replace('$0.81/h', '$/h'))
        self.assertIn('stopped; nothing rented', out)

    def test_renting_requires_a_cap(self):
        rc, out, api = self._run(['cloud', 'grind', '--gpus', '2'], typed='yes')
        self.assertEqual(rc, 1)
        self.assertIn('--max-usd is required', out)
        self.assertEqual(api.created, [])

    def test_cleanup_destroys_only_what_this_workdir_rented(self):
        api = FakeVast()
        api.live = {1: {'id': 1, 'label': 'pqb-mine'}, 2: {'id': 2, 'label': 'mine-other'},
                    3: {'id': 3, 'label': 'pqb-another-session'}}
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, 'cloud'))
            with open(os.path.join(d, 'cloud', 'fleet.json'), 'w') as f:
                json.dump({'boxes': [{'iid': 1}]}, f)
            args = ['--vault', os.path.join(d, 'nov'), 'cloud', 'cleanup', '--workdir', d]
            rc, out, _ = self._run(args, typed='yes', api=api)
            self.assertEqual(rc, 0)
            self.assertEqual(api.destroyed, [1])              # not 3: it may be someone's fleet
            self.assertIn('not touched', out)
            self.assertIn(3, api.live)
            rc, out, _ = self._run(args + ['--all-pqb'], typed='yes', api=api)
            self.assertEqual(api.destroyed, [1, 3])
            self.assertIn(2, api.live)                        # never without --all


if __name__ == '__main__':
    unittest.main()


class TestVastRateEnv(unittest.TestCase):
    """$PQB_VAST_RATE divides the account's budget between fleets running at once."""

    def test_env_overrides_the_default(self):
        self.assertEqual(vast._rate_from_env({}), vast.RATE_PER_S)
        self.assertEqual(vast._rate_from_env({vast.RATE_ENV: ''}), vast.RATE_PER_S)
        self.assertEqual(vast._rate_from_env({vast.RATE_ENV: '2'}), 2.0)
        self.assertEqual(vast._rate_from_env({vast.RATE_ENV: '1.5'}), 1.5)
        for bad in ('nope', '0', '-3'):
            with self.assertRaises(vast.VastError):
                vast._rate_from_env({vast.RATE_ENV: bad})

    def test_three_parallel_fleets_stay_under_the_account_limit(self):
        """Each client paces itself, so the account sees the sum. At 2 each, three fleets put at
        most 3 x (2 + 1) through in a second, which is under vast.ai's 10."""
        api = vast.Vast('k', env={vast.RATE_ENV: '2'}, urlopen=lambda *a, **k: None)
        self.assertEqual(api._bucket._rate, 2.0)
        per = TestVastClient._window(self, 2.0, vast.BURST)
        self.assertLessEqual(per * 3, 10)


class TestVastListingVersions(unittest.TestCase):
    """vast.ai retired GET /api/v0/instances/ (HTTP 410) account by account in November 2026.
    Every box then "failed to come up", because the boot loop watches boxes through that list."""

    GONE = b'{"success":false,"error":"deprecated_endpoint","msg":"/api/v0/instances/ is ' \
           b'deprecated. Use /api/v1/instances/ instead."}'

    def _client(self, handler):
        calls = []

        def urlopen(req, timeout=30):
            calls.append(req.full_url)
            r = handler(req.full_url)
            if isinstance(r, Exception):
                raise r
            return io.BytesIO(json.dumps(r).encode())
        return vast.Vast(SECRET, sleep=lambda s: None, urlopen=urlopen, rate=None), calls

    def _gone(self):
        return urllib.error.HTTPError('https://x', 410, 'Gone', {}, io.BytesIO(self.GONE))

    def test_the_listing_uses_v1_and_follows_every_page(self):
        pages = {None: ([{'id': 1}, {'id': 2}], 'tok-a'), 'tok-a': ([{'id': 3}], None)}

        def handler(url):
            self.assertIn('/api/v1/instances/', url)
            q = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
            rows, nxt = pages[q.get('after_token', [None])[0]]
            return {'success': True, 'instances': rows, 'next_token': nxt}
        api, calls = self._client(handler)
        self.assertEqual([i['id'] for i in api.instances()], [1, 2, 3])
        self.assertEqual(len(calls), 2)

    def test_a_retired_v0_listing_no_longer_retires_boxes(self):
        def handler(url):
            if '/api/v0/instances/?owner=me' in url:
                return self._gone()
            return {'success': True, 'instances': [{'id': 5, 'actual_status': 'running'}],
                    'next_token': None}
        api, _ = self._client(handler)
        self.assertEqual(api.instance(5)['actual_status'], 'running')

    def test_v0_is_the_fallback_when_v1_is_not_there(self):
        def handler(url):
            if '/api/v1/' in url:
                return urllib.error.HTTPError('https://x', 404, 'nf', {}, None)
            return {'instances': [{'id': 9}]}
        api, calls = self._client(handler)
        self.assertEqual([i['id'] for i in api.instances()], [9])
        n = len(calls)
        api.instances()                     # the version that answered is asked first next time
        self.assertEqual(len(calls), n + 1)
        self.assertIn('/api/v0/', calls[-1])

    def test_no_listing_at_all_falls_back_to_asking_per_box(self):
        def handler(url):
            if '/instances/7/' in url:
                return {'instances': {'id': 7, 'actual_status': 'running'}}
            return self._gone()
        api, _ = self._client(handler)
        self.assertEqual(api.instance(7)['actual_status'], 'running')

    def test_a_refused_key_is_not_papered_over(self):
        api, _ = self._client(lambda url: urllib.error.HTTPError('https://x', 401, 'no', {},
                                                                 None))
        with self.assertRaises(vast.VastError) as e:
            api.instances()
        self.assertIn('refused the API key', str(e.exception))


class TestVastResilience(unittest.TestCase):
    """What made fleets die: a request per box per poll, and a 429 read as a dead box."""

    def _client(self, handler):
        calls = []

        def urlopen(req, timeout=30):
            calls.append(req.full_url)
            r = handler(req, len(calls))
            if isinstance(r, Exception):
                raise r
            return io.BytesIO(json.dumps(r).encode())
        return vast.Vast(SECRET, sleep=lambda s: None, urlopen=urlopen, rate=None), calls

    def test_one_listing_answers_for_every_box(self):
        """Thirty boxes polled per-instance is thirty requests against a ~10/s account limit.
        The snapshot makes it one, however many boxes and however many threads ask."""
        fleet = [{'id': i, 'actual_status': 'running'} for i in range(1000, 1030)]
        api, calls = self._client(lambda req, n: {'instances': fleet})
        got = [api.instance(i) for i in range(1000, 1030)]
        self.assertEqual(len(calls), 1)                    # not 30
        self.assertTrue(all(g and g['actual_status'] == 'running' for g in got))
        self.assertIsNone(api.instance(99999))             # absent means gone

    def test_sixty_threads_share_one_fetch(self):
        fleet = [{'id': 7, 'actual_status': 'running'}]
        api, calls = self._client(lambda req, n: {'instances': fleet})
        out = []
        ts = [threading.Thread(target=lambda: out.append(api.instance(7))) for _ in range(60)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        self.assertEqual(len(calls), 1)
        self.assertEqual(len(out), 60)

    def test_a_missing_instances_key_is_an_error_not_an_empty_account(self):
        """Reading a bad answer as "nothing is running" is how a live fleet looked destroyed."""
        api, _ = self._client(lambda req, n: {'something_else': []})
        with self.assertRaises(vast.VastError) as e:
            api.instances()
        self.assertIn('empty account', str(e.exception))

    def test_a_stale_snapshot_beats_declaring_live_boxes_dead(self):
        err = urllib.error.HTTPError('https://x', 500, 'boom', {}, None)

        def handler(req, n):
            return {'instances': [{'id': 5, 'actual_status': 'running'}]} if n == 1 else err
        api, _ = self._client(handler)
        self.assertIsNotNone(api.instance(5))
        api._snap = (api._clock() - 999, api._snap[1])     # force it stale
        self.assertIsNotNone(api.instance(5))              # served from the last good read

    def test_a_rate_limit_does_not_spend_the_ordinary_retry_budget(self):
        """A 429 is about our request rate, not the thing asked for, so it waits longer and the
        5-attempt budget stays for real errors."""
        waits = []
        e429 = urllib.error.HTTPError('https://x', 429, 'slow down', {'Retry-After': '2'}, None)

        def handler(req, n):
            return e429 if n < vast.RATE_LIMIT_RETRIES else {'instances': []}
        calls = []

        def urlopen(req, timeout=30):
            calls.append(1)
            r = handler(req, len(calls))
            if isinstance(r, Exception):
                raise r
            return io.BytesIO(json.dumps(r).encode())
        api = vast.Vast(SECRET, sleep=waits.append, urlopen=urlopen, rate=None)
        self.assertEqual(api.instances(), [])              # it got through, not refused
        self.assertEqual(len(calls), vast.RATE_LIMIT_RETRIES)
        self.assertGreater(len(waits), 5)                  # more patience than `retries`
        for w in waits:                                    # the server asked for 2 s
            self.assertLessEqual(w, vast.RETRY_AFTER_MAX * 1.5)


class TestFleetAttrition(unittest.TestCase):
    """Boxes retire for transient reasons. The fleet has to replace them or it bleeds out."""

    def test_spares_follow_the_fleet_not_a_fixed_count(self):
        """With a fixed 2, a 20-box fleet could replace two boxes for the whole run and then die
        with "no box left to grind on". The spend cap is the real limit, so every box gets a
        replacement and `can_afford` decides when that stops."""
        from pqb import fleet as F
        for n in (1, 3, 20, 30):
            fl = mock.Mock(spares=None, planned_dph=0.0, live=lambda: [object()],
                           can_afford=lambda *a, **k: False, log=lambda *a: None)
            offers = [{'id': i, 'dph': 0.2, 'num_gpus': 1, 'gpu_name': 'RTX 4090'}
                      for i in range(n)]
            state = {}
            F._rent_initial(fl, offers, state, spare_offers=())
            self.assertEqual(fl.spares, max(F.DEFAULT_MIN_SPARES, n), 'fleet of %d' % n)

    def test_an_explicit_spares_count_is_respected(self):
        from pqb import fleet as F
        fl = mock.Mock(spares=3, planned_dph=0.0, live=lambda: [object()],
                       can_afford=lambda *a, **k: False, log=lambda *a: None)
        F._rent_initial(fl, [{'id': 1, 'dph': 0.2, 'num_gpus': 1, 'gpu_name': 'RTX 4090'}], {},
                        spare_offers=())
        self.assertEqual(fl.spares, 3)


# ------------------------------------------------------------------------- 2026-11 fleet review
START_GATE = threading.Event()        # a 'slow-start' box's start.sh waits for this


class SlowStartBox(FakeBox):
    def run(self, cmd, timeout=120, data=None):
        if cmd.startswith('sh pq/start.sh '):
            START_GATE.wait(30)
        return super().run(cmd, timeout, data)


class FlakyBox:
    """A box whose pulls fail while `down` is set; otherwise it queues what it is sent (as
    pull.sh does) and grinds nothing."""

    def __init__(self):
        self.down = False
        self.files = {}

    def run(self, cmd, timeout=120, data=None):
        if self.down:
            raise PqbError('ssh 203.0.113.9:22 exit 255: Connection timed out')
        offs = {}
        for ln in data.decode().splitlines():
            w = ln.split()
            if len(w) == 4 and w[0] == 'Q':
                name = 'q.%s.txt' % w[1]
                self.files[name] = self.files.get(name, b'') + ('%s %s\n' % (w[2], w[3])).encode()
            elif len(w) == 2:
                offs[w[0]] = int(w[1])
        out = b''
        for name, body in sorted(self.files.items()):
            o = offs.get(name, 0)
            if len(body) > o:
                out += b'== %s %d %d %d\n%s\n' % (name.encode(), o, len(body) - o, len(body),
                                                  body[o:])
        return out + b'== END\n'


def _portable_pull_sh():
    """PULL_SH as it runs on a box, with GNU `stat -c %s` made portable for this machine."""
    return fleet.PULL_SH.decode().replace('$(stat -c %s "$1")', '$(wc -c < "$1" | tr -d " ")')


class TestFleetReview(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = self.tmp.name
        for p in PACKETS:
            register(p)

    def tearDown(self):
        START_GATE.set()
        self.tmp.cleanup()

    # -- pull.sh: no batch without its hits -------------------------------------------------
    def test_pull_never_reports_a_batch_without_its_hits(self):
        """The real pull.sh against grinders that write a batch's hits, then its @batch line
        (grind.cu's order), restarting into new hits files now and then. Every pull must carry
        every hit of every batch it reports: what makes same-pull crediting and a yield check
        with no in-flight slack safe."""
        import subprocess
        import time as _time
        home = os.path.join(self.d, 'home')
        box = os.path.join(home, 'pq', 's1-1')
        os.makedirs(box)
        script = os.path.join(home, 'pq', 'pull.sh')
        with open(script, 'w') as f:
            f.write(_portable_pull_sh())
        G, stop = 4, threading.Event()

        def grinder(g):
            rng, i, n = random.Random(g), 0, 0
            log = open(os.path.join(box, 'log.%d.txt' % g), 'a', buffering=1)
            hits = open(os.path.join(box, 'hits.%d.%d.txt' % (g, i)), 'w')
            while not stop.is_set():
                n += 1
                if n % 150 == 0:                 # run.sh restarts the grinder: a new hits file
                    hits.close()
                    i += 1
                    hits = open(os.path.join(box, 'hits.%d.%d.txt' % (g, i)), 'w')
                k = rng.randrange(0, 20)
                hits.write(''.join('1,2,3,4,5,6,7,%d 0 0 0 1\n' % rng.randrange(99)
                                   for _ in range(k)))
                hits.flush()
                log.write('@batch {"z": 1, "wall_ms": 1.0, "hits": %d}\n' % k)
                _time.sleep(0.004)
            hits.close()
            log.close()

        ts = [threading.Thread(target=grinder, args=(g,)) for g in range(G)]
        for t in ts:
            t.start()
        offs, claimed, seen, worst, pulls = {}, [0] * G, [0] * G, 0, 0
        try:
            t_end = _time.time() + 5.0
            while _time.time() < t_end:
                req = ''.join('%s %d\n' % kv for kv in sorted(offs.items())).encode()
                raw = subprocess.run(['sh', script, box], input=req, capture_output=True,
                                     env=dict(os.environ, HOME=home), check=True).stdout
                pulls += 1
                _time.sleep(0.01)
                for name, row in sorted(fleet.parse_pull(raw).items()):
                    off, body = row[0], row[1]
                    if off != offs.get(name, 0):
                        continue
                    cut = body.rfind(b'\n') + 1
                    offs[name] = off + cut
                    g = int(name.split('.')[1])
                    for ln in body[:cut].decode().splitlines():
                        if name.startswith('hits.'):
                            seen[g] += 1
                        elif ln.startswith('@batch'):
                            claimed[g] += json.loads(ln[6:])['hits']
                worst = max([worst] + [c - s for c, s in zip(claimed, seen)])
        finally:
            stop.set()
            for t in ts:
                t.join()
        self.assertGreater(pulls, 6)
        self.assertTrue(os.path.exists(os.path.join(box, 'hits.0.1.txt')))   # restarted
        self.assertGreater(sum(claimed), 1000)
        self.assertEqual(worst, 0, 'a pull reported a batch without all its hits')
        body = fleet.PULL_SH.decode()
        self.assertLess(body.index('for f in log.'), body.index('for f in hits.'))

    def test_a_round_batch_is_credited_in_the_pull_that_reports_it(self):
        api, tr, clock = FakeVast(), Transports(), Clock()
        fl = make_fleet(self.d, api, tr, clock)
        run_ = fleet.StageRun(PACKETS[1], None, gate_bits=GATE)
        b = fleet.Box(offer(0), 1, 0)
        b.run, b.ledger, b.state = run_, run_.ledger, 'grinding'
        lo, hi = run_.ledger.dispense(1, 0, 1)[0]
        b.qsent[0] = {'%d %d' % (lo, hi)}
        mid = lo + 1
        z = run_.ledger.z_at(mid) - run_.ledger.z_at(lo)
        got = {'log.0.txt': (0, b'@batch {"z": %d, "wall_ms": 1.0, "lo": %d, "hi": %d}\n'
                             % (z, lo, mid)),
               'q.0.txt': (0, b'%d %d\n' % (lo, hi))}
        fl.absorb(b, run_, got)
        self.assertEqual(run_.ledger.done_z, z)
        self.assertEqual(b.unconfirmed, [])

    # -- stage starts ------------------------------------------------------------------------
    def test_one_command_starts_a_stage_and_a_straggler_blocks_no_one(self):
        START_GATE.clear()
        api, clock = FakeVast(), Clock(interrupt_at=8)

        class Tr(Transports):
            def __call__(self, host, port, key, known_hosts):
                b = (SlowStartBox if not self.boxes else FakeBox)(host, port, 'good')
                self.boxes.append(b)
                return b
        tr = Tr()
        fl = make_fleet(self.d, api, tr, clock)
        rep = fleet.bench(fl, PACKETS[:1], [offer(0), offer(1)], grind_seconds=600, poll_s=15)
        START_GATE.set()
        self.assertEqual(rep['outcome'], 'interrupted')
        slow, good = tr.boxes
        self.assertEqual(slow.pulls, 0)                 # its start never came back...
        self.assertGreater(good.pulls, 3)               # ...and the other box ground meanwhile
        starts = [c for c in good.commands if c.startswith('sh pq/start.sh')]
        self.assertEqual(len(starts), 1)
        self.assertFalse([c for c in good.commands if c.startswith(('touch ', 'cd pq/s'))])
        self.assertEqual(api.live, {})

    def test_a_round_start_queues_the_first_chunks(self):
        api, tr, clock = FakeVast(), Transports(), Clock()
        fl = make_fleet(self.d, api, tr, clock)
        run_ = fleet.StageRun(PACKETS[1], None, gate_bits=GATE)
        b = fleet.Box(offer(0), 1, 0)
        b.ssh = FakeBox('h', 1)
        fl.boxes.append(b)
        fl.start(b, run_)
        fut, _epoch = fl.starting[b.iid]
        fut.result(10)
        fl.reap_starts()
        self.assertEqual(b.state, 'grinding')
        q = bytes(b.ssh.files[run_.dir + '/q.0.txt']).decode().split('\n')
        self.assertTrue(q[0])
        self.assertEqual(b.qsent[0], {ln for ln in q if ln})
        fl.destroy_all()

    # -- resume ------------------------------------------------------------------------------
    def test_a_ledger_round_trips(self):
        top = math.comb(59, 7)
        led = fleet.RoundLedger(60, 8, chunks=16, window=(top - 400, top))
        for lo, hi in led.dispense(1, 0, led.space // 3):
            led.record(1, 0, lo, hi)
            led.credit(lo, hi)
        a, b = led.bounds[5], led.bounds[5] + 3               # and a partial chunk
        led.dispense(1, 1, 1)
        led.ever.setdefault((1, 1), set()).add(5)
        led.credit(a, b)
        again = fleet.RoundLedger(60, 8, chunks=16, window=(led.bounds[0], led.bounds[-1]))
        self.assertEqual(again.restore(led.credited()), led.done_z)
        self.assertEqual(again.coverage(), led.coverage())
        handed = []
        while again.free:
            handed += again.dispense(2, 0, 10 ** 12)
        for lo, hi in handed:                                  # nothing credited is handed out
            self.assertEqual(fleet._gaps(led.credited(), lo, hi), [(lo, hi)])

    def test_an_interrupted_round_resumes_where_it_stopped(self):
        real = fleet.RoundLedger
        made = []

        def small(n, t, chunks=fleet.CHUNKS, window=None):
            top = math.comb(n - 1, t - 1)
            led = real(n, t, chunks=12, window=(top - 200, top))
            made.append(led)
            return led

        def go(seq, clock, at_repin):
            fl = make_fleet(self.d, FakeVast(), Transports(), clock)

            def fake_next(lock, d):
                return (seq[0]['stage'], seq.pop(0)) if seq else (None, None)

            def fake_repin(d, s, why):
                at_repin.append(made[-1].coverage())
                return d
            with mock.patch.object(fleet, 'RoundLedger', small), \
                    mock.patch.object(fleet, 'next_stage', fake_next), \
                    mock.patch.object(fleet, 'repin', fake_repin), \
                    mock.patch.object(fleet.Fleet, 'at_cap', lambda self, p: bool(at_repin)):
                return fl, fleet.run(fl, LOCK, self.d, [offer(0), offer(1)],
                                     fleet.stage_models(LOCK), poll_s=15)
        fl1, rep1 = go([PACKETS[1]], Clock(interrupt_at=4), [])
        self.assertEqual(rep1['outcome'], 'interrupted')
        first = made[-1]
        saved = fleet.saved_coverage(self.d, PACKETS[1])
        self.assertGreater(saved, 0.0)
        self.assertLess(saved, 1.0)
        self.assertAlmostEqual(saved, first.coverage())
        at_repin = []
        fl2, rep2 = go([PACKETS[1], PACKETS[0]], Clock(), at_repin)
        self.assertEqual(rep2['repins'], 1)
        self.assertEqual(at_repin, [1.0])
        self.assertTrue(any('resuming' in e for e in fl2.ui.events))
        done_before = first.credited()
        second = made[-1]
        self.assertIsNot(second, first)
        z_second = sum(second.z_at(b) - second.z_at(a) for a, b in second.credited()) - \
            sum(second.z_at(b) - second.z_at(a) for a, b in done_before)
        self.assertEqual(z_second + first.done_z, second.space)
        # the round is exhausted, so its saved search is gone
        self.assertEqual(fleet.saved_coverage(self.d, PACKETS[1]), 0.0)

    def test_a_later_run_destroys_only_what_this_workdir_recorded(self):
        api = FakeVast()
        foreign, old = 'pqb-20261114-000000-abcdef', 'pqb-20261101-000000-123abc'
        api.live = {2001: {'id': 2001, 'label': old},
                    2003: {'id': 2003, 'label': foreign},    # recorded id, someone else's now
                    2004: {'id': 2004, 'label': 'pqb-20261101-000000'},   # legacy label
                    3001: {'id': 3001, 'label': foreign},
                    3002: {'id': 3002, 'label': 'someone-else'}}
        os.makedirs(os.path.join(self.d, 'cloud'))
        rows = [{'iid': 2001, 'offer': 1, 'gpus': 1, 'model': 'RTX 4090', 'equiv': 1, 'dph': 0.4,
                 'created': 100.0, 'destroyed': None, 'state': 'grinding', 'why': '',
                 'label': old, 'seen': 500.0},
                {'iid': 2002, 'offer': 2, 'gpus': 1, 'model': 'RTX 4090', 'equiv': 1, 'dph': 0.4,
                 'created': 100.0, 'destroyed': None, 'state': 'grinding', 'why': '',
                 'label': old, 'seen': 900.0},
                {'iid': 2003, 'offer': 3, 'gpus': 1, 'model': 'RTX 4090', 'equiv': 1, 'dph': 0.4,
                 'created': 100.0, 'destroyed': None, 'state': 'grinding', 'why': '',
                 'label': old, 'seen': 900.0},
                {'iid': 2004, 'offer': 4, 'gpus': 1, 'model': 'RTX 4090', 'equiv': 1, 'dph': 0.4,
                 'created': 100.0, 'destroyed': None, 'state': 'grinding', 'why': '',
                 'label': 'pqb-20261101-000000', 'seen': 900.0}]
        with open(os.path.join(self.d, 'cloud', 'fleet.json'), 'w') as f:
            json.dump({'version': 1, 'boxes': rows}, f)
        fl = make_fleet(self.d, api, Transports(), Clock())
        self.assertEqual(fl.reap_prior(), [2001])
        self.assertEqual(api.destroyed, [2001])
        self.assertEqual(sorted(api.live), [2003, 2004, 3001, 3002])
        got = {r['iid']: r for r in json.load(open(fl._state_path))['boxes']}
        self.assertEqual(got[2001]['destroyed'], 1_000_000.0)
        self.assertEqual(got[2002]['destroyed'], 900.0 + fleet.DEADMAN_S)   # bounded, not now

    def test_one_controller_per_workdir(self):
        a = make_fleet(self.d, FakeVast(), Transports(), Clock())
        b = make_fleet(self.d, FakeVast(), Transports(), Clock())
        a.acquire()
        with self.assertRaises(PqbError):
            b.acquire()
        a.release()
        b.acquire()
        b.release()

    # -- what a failed create rented -----------------------------------------------------------
    def test_labels_are_unique_per_run(self):
        a = make_fleet(self.d, FakeVast(), Transports(), Clock())
        b = make_fleet(self.d, FakeVast(), Transports(), Clock())
        self.assertNotEqual(a.run_label, b.run_label)
        for lbl in (a.run_label, b.run_label):
            self.assertTrue(fleet.UNIQUE_LABEL.match(lbl))

    def test_a_create_that_failed_but_rented_is_used_and_nothing_foreign_is_touched(self):
        api, tr, clock = FakeVast(phantom=1), Transports(), Clock()
        fl = make_fleet(self.d, api, tr, clock)
        lbl = fl.run_label
        lookalikes = [lbl + 'x', lbl[:-1] + ('0' if lbl[-1] != '0' else '1'), lbl[:-7],
                      'pqb-20261114-000000-abcdef', 'pqb-', '', None]
        for i, l in enumerate(lookalikes):
            api.live[5000 + i] = {'id': 5000 + i, 'label': l, 'machine_id': 7000}
        rep = fleet.bench(fl, PACKETS[:1], [offer(0)], grind_seconds=60, poll_s=15)
        self.assertEqual(rep['outcome'], 'done', rep)
        self.assertEqual(len(api.created), 1)
        self.assertEqual([b['iid'] for b in rep['boxes']], [1001])   # the "failed" rent, used
        self.assertEqual(rep['boxes'][0]['why'], '')
        self.assertEqual(rep['leftover'], [])
        self.assertEqual(sorted(api.live), [5000 + i for i in range(len(lookalikes))])
        self.assertNotIn(5000, api.destroyed)
        self.assertEqual(api.destroyed, [1001])

    def test_the_teardown_sweeps_this_runs_label_only(self):
        api, tr, clock = FakeVast(), Transports(), Clock()
        fl = make_fleet(self.d, api, tr, clock)
        api.live[4001] = {'id': 4001, 'label': fl.run_label, 'num_gpus': 2, 'dph_total': 0.9}
        api.live[4002] = {'id': 4002, 'label': fl.run_label + '0'}
        api.live[4003] = {'id': 4003, 'label': 'pqb-20261114-000000-abcdef'}
        self.assertEqual(fl.destroy_all(), [])
        self.assertEqual(api.destroyed, [4001])
        self.assertEqual(sorted(api.live), [4002, 4003])
        rec = {r['iid']: r for r in json.load(open(fl._state_path))['boxes']}
        self.assertIsNotNone(rec[4001]['destroyed'])           # recorded, so status bills it

    def test_cleanup_also_finds_this_workdirs_unique_labels(self):
        os.makedirs(os.path.join(self.d, 'cloud'))
        mine = 'pqb-20261114-010203-a1b2c3'
        with open(os.path.join(self.d, 'cloud', 'fleet.json'), 'w') as f:
            json.dump({'version': 1, 'boxes': [{'iid': 1, 'label': mine},
                                               {'iid': 2, 'label': 'pqb-20261101-000000'}]}, f)
        a = mock.Mock(vault=os.path.join(self.d, 'nope'), workdir=self.d)
        ids, labels = cloudcli._owned(a)
        self.assertEqual((ids, labels), ({1, 2}, {mine}))       # a legacy label is not unique

    def test_onstart_guard(self):
        import subprocess
        on = fleet.onstart_script()
        self.assertLess(len(on), 4000)
        self.assertIn('guard.sh %d' % fleet.GUARD_S, on)
        self.assertIn('deadman.args', on)
        self.assertIn('/proc/1/environ', on)
        self.assertNotIn(SECRET, on)
        self.assertIn(b'deadman.args', fleet.DEADMAN_SH)
        for body in (fleet.RUN_SH, fleet.PULL_SH, fleet.START_SH, fleet.DEADMAN_SH,
                     fleet.GUARD_SH, on.encode()):
            subprocess.run(['sh', '-n'], input=body, check=True)

    # -- eviction, polls, teardown --------------------------------------------------------------
    def test_an_eviction_whose_destroy_fails_retires_the_box_at_once(self):
        gate = threading.Event()

        class SlowDestroy(FakeVast):
            def destroy(self, iid):
                if not gate.is_set():
                    gate.wait(30)
                    raise vast.VastError('vast.ai DELETE: HTTP 500', code=500)
                return super().destroy(iid)
        api, clock = SlowDestroy(), Clock()
        api.live[1001] = {'id': 1001}
        fl = make_fleet(self.d, api, Transports(), clock)
        run_ = fleet.StageRun(PACKETS[1], None, gate_bits=GATE)
        b = fleet.Box(offer(0), 1001, 0)
        b.run, b.ledger, b.state = run_, run_.ledger, 'grinding'
        fl.boxes.append(b)
        run_.ledger.dispense(1001, 0, 10 ** 9)
        free = len(run_.ledger.free)
        fl.evict(b, 'test')                       # returns while the destroy is still failing
        self.assertEqual(b.state, 'retired')
        self.assertIsNone(b.destroyed)
        self.assertEqual(run_.ledger.held.get((1001, 0)), set())
        self.assertGreater(len(run_.ledger.free), free)
        self.assertNotIn(b, fl.working())
        self.assertIn(b, fl.live())               # still billing, so still in the cap's sums
        gate.set()
        self.assertEqual(fl.destroy_all(), [])
        self.assertIsNotNone(b.destroyed)

    def _flaky_fleet(self, n):
        fl = make_fleet(self.d, FakeVast(), Transports(), Clock())
        run_ = fleet.StageRun(PACKETS[1], None, gate_bits=GATE)
        boxes = []
        for i in range(n):
            b = fleet.Box(offer(i), 1001 + i, 0)
            b.ssh, b.run, b.ledger, b.state = FlakyBox(), run_, run_.ledger, 'grinding'
            fl.api.live[b.iid] = {'id': b.iid, 'label': fl.run_label}
            fl.boxes.append(b)
            boxes.append(b)
        return fl, run_, boxes

    def test_most_of_the_fleet_failing_at_once_is_an_outage_not_strikes(self):
        fl, run_, boxes = self._flaky_fleet(4)
        fl.poll(run_)                             # every box takes chunks
        for b in boxes:
            b.ssh.down = True
        for _ in range(fleet.EVICT_AFTER + 2):
            fl.poll(run_)
        self.assertEqual([b.poll_failures for b in boxes], [0] * 4)
        self.assertEqual([b.state for b in boxes], ['grinding'] * 4)
        self.assertTrue(any('network' in e for e in fl.ui.events))
        fl.destroy_all()

    def test_an_unreachable_round_box_gives_its_chunks_away_before_it_is_retired(self):
        fl, run_, boxes = self._flaky_fleet(4)
        fl.poll(run_)
        bad = boxes[0]
        self.assertTrue(run_.ledger.held.get((bad.iid, 0)))
        bad.ssh.down = True
        for _ in range(fleet.REDISPENSE_AFTER):
            fl.poll(run_)
        self.assertEqual(bad.poll_failures, fleet.REDISPENSE_AFTER)
        self.assertTrue(bad.released)
        self.assertEqual(run_.ledger.held.get((bad.iid, 0)), set())
        self.assertEqual(bad.state, 'grinding')
        for _ in range(fleet.EVICT_AFTER - fleet.REDISPENSE_AFTER):
            fl.poll(run_)
        self.assertIn(bad.state, ('retired', 'destroyed'))
        self.assertEqual([b.poll_failures for b in boxes[1:]], [0] * 3)
        fl.destroy_all()

    def test_the_teardown_destroys_first_even_when_reporting_fails(self):
        api, tr, clock = FakeVast(), Transports(), Clock()
        fl = make_fleet(self.d, api, tr, clock)
        with mock.patch.object(fleet, '_stage_record', side_effect=RuntimeError('report')):
            with self.assertRaises(RuntimeError):
                fleet.bench(fl, PACKETS[:1], [offer(0), offer(1)], grind_seconds=30)
        self.assertEqual(api.live, {})
        make_fleet(self.d, FakeVast(), Transports(), Clock()).acquire()   # lock released

    def test_a_second_ctrl_c_cannot_cut_the_teardown_short(self):
        import signal as _signal
        import time as _time

        class Impatient(FakeVast):
            presses = 1

            def destroy(self, iid):
                if self.presses:
                    self.presses -= 1
                    os.kill(os.getpid(), _signal.SIGINT)  # the user hits Ctrl-C again
                    _time.sleep(0.2)
                return super().destroy(iid)
        api, tr, clock = Impatient(), Transports(), Clock(interrupt_at=3)
        fl = make_fleet(self.d, api, tr, clock)
        rep = fleet.bench(fl, PACKETS[:1], [offer(0), offer(1), offer(2)], grind_seconds=600)
        self.assertEqual(rep['outcome'], 'interrupted')
        self.assertEqual(api.live, {})
        self.assertEqual(rep['leftover'], [])
        self.assertTrue(any('Ctrl-C again to abandon' in e for e in fl.ui.events))

    # -- build ------------------------------------------------------------------------------------
    def test_the_grinder_is_built_for_every_rented_architecture(self):
        cmd = fleet.nvcc_command()
        self.assertNotIn('native', cmd)
        for a in ('75', '80', '86', '89'):
            self.assertIn('arch=compute_%s,code=sm_%s' % (a, a), cmd)
        self.assertIn('code=compute_89', cmd)
        self.assertNotIn('120', cmd)
        self.assertFalse(fleet.buildable('RTX 5090'))
        self.assertTrue(fleet.buildable('RTX 4090'))
        self.assertTrue(fleet.buildable('H100 SXM'))
        img = 'nvidia/cuda:12.8.1-devel-ubuntu22.04'
        self.assertTrue(fleet.buildable('RTX 5090', img))
        self.assertIn('sm_120', fleet.nvcc_command(img))
        api, tr, clock = FakeVast(), Transports(), Clock()
        fl = make_fleet(self.d, api, tr, clock)
        o = dict(offer(0), gpu_name='RTX 5090')
        fleet.bench(fl, PACKETS[:1], [o, offer(1)], grind_seconds=30, poll_s=15)
        self.assertEqual([x for x, _l in api.created], [501])

    def test_the_self_test_knows_every_hit(self):
        kats = fleet.grinder_kat()
        self.assertEqual(len(kats), 2)                         # both round kernels
        for k in kats:
            self.assertGreater(len(k['want']), 20)
        raw = FakeBox('h', 1, gpus=2)._kat()
        fleet.check_kat(kats, 2, raw)
        with self.assertRaises(PqbError):
            fleet.check_kat(kats, 2, FakeBox('h', 1, mode='bad-kat', gpus=2)._kat())
        with self.assertRaises(PqbError):
            fleet.check_kat(kats, 3, raw)                      # a GPU that said nothing


# ------------------------------------------------------------------------- 2026-11 red team
class TestFleetRedTeam(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = self.tmp.name
        for p in PACKETS:
            register(p)

    def tearDown(self):
        self.tmp.cleanup()

    # -- CRITICAL: a solution is never lost, nor resumed past ---------------------------------
    def _spend(self, first, patches):
        """fleet.run from `first` with a stand-in solve criterion; returns (report, written,
        fleet)."""
        api, tr, clock = FakeVast(), Transports(), Clock()
        fl = make_fleet(self.d, api, tr, clock, max_usd=5.0)
        order = [first, None]
        written = []

        def fake_next(lock, d):
            p = order.pop(0) if order else None
            return (None, None) if p is None else (p['stage'], p)

        def fake_write(run_, lock, d, searched):
            written.append(run_.stage)
            return 'x', {'digest': run_.checker.best.digest.hex(), 'nonce': 1}

        def solves(packet, digest, z):
            return digest[0] == 0x30 and digest[1] < 0x10
        with mock.patch.object(fleet, 'next_stage', fake_next), \
                mock.patch.object(fleet, 'write_solution', fake_write), \
                mock.patch.object(grind, 'solves', solves), \
                mock.patch.object(grind, 'parse_strict_der',
                                  lambda d: (1, 1) if solves(None, d, 0) else None):
            with contextlib.ExitStack() as st:
                for p in patches(fl):
                    st.enter_context(p)
                try:
                    rep = fleet.run(fl, LOCK, self.d, [offer(0), offer(1)],
                                    fleet.stage_models(LOCK), poll_s=15)
                except PqbError as e:
                    rep = {'error': str(e)}
        self.assertEqual(api.live, {})
        return rep, written, fl

    def test_a_solution_is_handled_before_top_up_can_fail(self):
        real = fleet.Fleet.top_up

        def top_up(self, run_, offers, state):
            if run_.checker.checked:             # the tick that brought hits brought the solve
                raise PqbError('no box left to grind on')
            return real(self, run_, offers, state)
        rep, written, _fl = self._spend(PACKETS[1], lambda fl: [
            mock.patch.object(fleet.Fleet, 'top_up', top_up)])
        self.assertEqual(written, [1])

    def test_a_solution_found_in_the_last_tick_is_written_by_the_teardown(self):
        real = fleet.Fleet.tick

        def tick(self, run_):
            real(self, run_)
            if run_.checker.best_full:
                raise KeyboardInterrupt          # Ctrl-C right after the solving pull
        rep, written, fl = self._spend(PACKETS[1], lambda fl: [
            mock.patch.object(fleet.Fleet, 'tick', tick)])
        self.assertEqual(rep['outcome'], 'interrupted')
        self.assertEqual(written, [1])
        self.assertTrue(rep['stages'][-1]['solved'])
        # and the round's saved search is gone, not saved with the solving range in it
        self.assertEqual(fleet.saved_coverage(self.d, PACKETS[1]), 0.0)

    def test_a_ledger_is_never_saved_once_a_solution_is_in(self):
        fl = make_fleet(self.d, FakeVast(), Transports(), Clock())
        run_ = fleet.StageRun(PACKETS[1], None, gate_bits=GATE)
        lo, hi = run_.ledger.dispense(1, 0, 1)[0]
        run_.ledger.record(1, 0, lo, hi)
        run_.ledger.credit(lo, hi)
        run_.checker.best_full = True
        fl.save_ledger(run_, force=True)
        self.assertEqual(fleet.saved_coverage(self.d, PACKETS[1]), 0.0)
        run_.checker.best_full = False
        fl.save_ledger(run_, force=True)
        self.assertGreater(fleet.saved_coverage(self.d, PACKETS[1]), 0.0)

    # -- HIGH 1: a backlog is caught up, never a pull too big to carry ------------------------
    def test_a_big_backlog_is_carried_over_several_pulls(self):
        import subprocess
        home = os.path.join(self.d, 'home')
        box = os.path.join(home, 'pq', 's1-1')
        os.makedirs(box)
        script = os.path.join(home, 'pq', 'pull.sh')
        with open(script, 'w') as f:
            f.write(_portable_pull_sh())
        want = {}
        for g in range(3):
            body = b''.join(b'1,2,3,4,5,6,7,%d 0 0 0 1\n' % (i % 99) for i in range(160000))
            want['hits.%d.0.txt' % g] = body                        # ~4 MB each
            log = b'@batch {"z": 1, "wall_ms": 1.0, "hits": 1}\n' * 20000
            want['log.%d.txt' % g] = log
        for name, body in want.items():
            with open(os.path.join(box, name), 'wb') as f:
                f.write(body)
        offs, got, pulls, behind = {}, {k: b'' for k in want}, 0, []
        while pulls < 40:
            req = ''.join('%s %d\n' % kv for kv in sorted(offs.items())).encode()
            raw = subprocess.run(['sh', script, box], input=req, capture_output=True,
                                 env=dict(os.environ, HOME=home), check=True).stdout
            pulls += 1
            self.assertLess(len(raw), fleet.PULL_BUDGET + 4096)
            rows = fleet.parse_pull(raw)
            behind.append(any(len(r) == 3 for n, r in rows.items() if n.startswith('hits.')))
            for name, row in rows.items():
                off, body = row[0], row[1]
                self.assertEqual(off, offs.get(name, 0))
                cut = body.rfind(b'\n') + 1
                got[name] += body[:cut]
                offs[name] = off + cut
            if not behind[-1] and all(got[k] == want[k] for k in want):
                break
        self.assertEqual(got, want)                    # everything arrived, in order
        self.assertTrue(behind[0])                     # and the first pulls said they were behind
        self.assertFalse(behind[-1])
        self.assertGreater(pulls, 3)

    # -- HIGH 2: a GPU whose grinder is gone ----------------------------------------------------
    def test_a_box_whose_grinders_died_is_retired_and_its_chunks_freed(self):
        api, tr, clock = FakeVast(), Transports(['stall', 'good']), Clock()
        fl = make_fleet(self.d, api, tr, clock, max_usd=5.0)
        real = fleet.RoundLedger
        made, at_repin = [], []

        def small(n, t, chunks=fleet.CHUNKS, window=None):
            top = math.comb(n - 1, t - 1)
            led = real(n, t, chunks=12, window=(top - 400, top))
            made.append(led)
            return led
        seq = [PACKETS[1], PACKETS[0]]

        def fake_next(lock, d):
            return (seq[0]['stage'], seq.pop(0)) if seq else (None, None)

        def fake_repin(d, s, why):
            at_repin.append(made[0].coverage())
            return d
        with mock.patch.object(fleet, 'RoundLedger', small), \
                mock.patch.object(fleet, 'next_stage', fake_next), \
                mock.patch.object(fleet, 'repin', fake_repin), \
                mock.patch.object(fleet.Fleet, 'at_cap', lambda self, p: bool(at_repin) or
                                  self.clock() - self.t0 > 20000):
            rep = fleet.run(fl, LOCK, self.d, [offer(0), offer(1)], fleet.stage_models(LOCK),
                            poll_s=15)
        self.assertIn('logged no work', rep['boxes'][0]['why'])
        self.assertEqual(rep['boxes'][1]['why'], '')
        self.assertEqual(at_repin, [1.0])              # the round finished without it
        self.assertEqual(api.live, {})

    # -- MEDIUM: outages ------------------------------------------------------------------------
    def _fleet(self, n, down=True, vanished=False):
        fl = make_fleet(self.d, FakeVast(), Transports(), Clock())
        run_ = fleet.StageRun(PACKETS[1], None, gate_bits=GATE)
        boxes = []
        for i in range(n):
            b = fleet.Box(offer(i), 1001 + i, 0)
            b.ssh, b.run, b.ledger, b.state = FlakyBox(), run_, run_.ledger, 'grinding'
            if not vanished:
                fl.api.live[b.iid] = {'id': b.iid, 'label': fl.run_label}
            fl.boxes.append(b)
            boxes.append(b)
        fl.poll(run_)
        for b in boxes:
            b.ssh.down = down
        return fl, run_, boxes

    def test_after_a_long_sleep_boxes_vast_no_longer_lists_are_written_off(self):
        fl, run_, boxes = self._fleet(4, vanished=True)
        self.assertTrue(run_.ledger.held.get((1001, 0)))
        fl.poll(run_)
        self.assertEqual([b.state for b in boxes], ['destroyed'] * 4)
        self.assertFalse(any(run_.ledger.held.get((b.iid, 0)) for b in boxes))
        self.assertEqual(fl.working(), [])

    def test_failures_landing_in_different_ticks_are_still_one_outage(self):
        class Slow(FlakyBox):
            def run(self, cmd, timeout=120, data=None):
                import time as _time
                _time.sleep(0.3)                      # a timeout, where the others are refused
                return super().run(cmd, timeout, data)
        fl, run_, boxes = self._fleet(5, down=False)
        for b in boxes[2:]:
            b.ssh = Slow()
        fl.pull_wait = 0.05
        for b in boxes:
            b.ssh.down = True
        for _ in range(12):
            fl.poll(run_)
            import time as _time
            _time.sleep(0.05)
        self.assertLessEqual(max(b.poll_failures for b in boxes), 1)
        self.assertEqual([b.state for b in boxes], ['grinding'] * 5)
        # ...but not forever while vast.ai answers: then it is the boxes
        fl.clock.t += fleet.OUTAGE_GRACE_S + 61
        for _ in range(4 * fleet.EVICT_AFTER):
            if all(b.state in ('retired', 'destroyed') for b in boxes):
                break
            fl.poll(run_)
            _time.sleep(0.4)
        self.assertTrue(all(b.state in ('retired', 'destroyed') for b in boxes))
        self.assertEqual(sum('no longer treated' in e for e in fl.ui.events), 1)

    # -- MEDIUM: a copied workdir ------------------------------------------------------------
    def test_a_run_alive_recently_elsewhere_is_not_destroyed_without_asking(self):
        api = FakeVast()
        lbl = 'pqb-20261114-000000-aaaaaa'
        api.live = {2001: {'id': 2001, 'label': lbl}}
        os.makedirs(os.path.join(self.d, 'cloud'))
        with open(os.path.join(self.d, 'cloud', 'fleet.json'), 'w') as f:
            json.dump({'version': 1, 'boxes': [{'iid': 2001, 'created': 0.0, 'destroyed': None,
                                                'label': lbl, 'dph': 0.4}]}, f)
        with open(os.path.join(self.d, 'cloud', 'alive.json'), 'w') as f:
            json.dump({'label': lbl, 't': 1_000_000.0 - 120}, f)
        fl = make_fleet(self.d, api, Transports(), Clock())
        with self.assertRaises(PqbError) as e:
            fl.reap_prior()
        self.assertIn('alive', str(e.exception))
        self.assertEqual(api.destroyed, [])
        asked = []
        fl.confirm_reap = lambda msg: asked.append(msg) or False
        with self.assertRaises(PqbError):
            fl.reap_prior()
        fl.confirm_reap = lambda msg: True
        self.assertEqual(fl.reap_prior(), [2001])
        # and a whole bench refuses before renting anything
        api2 = FakeVast()
        api2.live = {2001: {'id': 2001, 'label': lbl}}
        d2 = os.path.join(self.d, 'copy')
        shutil.copytree(self.d + '/cloud', d2 + '/cloud')
        with open(os.path.join(d2, 'cloud', 'fleet.json'), 'w') as f:
            json.dump({'version': 1, 'boxes': [{'iid': 2001, 'created': 0.0, 'destroyed': None,
                                                'label': lbl, 'dph': 0.4}]}, f)
        with self.assertRaises(PqbError):
            fleet.bench(make_fleet(d2, api2, Transports(), Clock()), PACKETS[:1], [offer(0)],
                        grind_seconds=30)
        self.assertEqual((api2.created, api2.destroyed), ([], []))

    def test_cleanup_refuses_while_a_run_holds_the_workdir(self):
        fl = make_fleet(self.d, FakeVast(), Transports(), Clock())
        fl.acquire()
        a = mock.Mock(vault=os.path.join(self.d, 'nope'), workdir=self.d, all=False,
                      all_pqb=False, yes=True)
        with mock.patch.object(cloudcli, '_api', lambda: (FakeVast(), 'x')):
            with self.assertRaises(PqbError) as e:
                cloudcli.cleanup(a)
            self.assertIn('using', str(e.exception))
            fl.release()
            self.assertEqual(cloudcli.cleanup(a), 0)

    def test_each_instance_gets_its_own_known_hosts(self):
        seen = []

        class Tr(Transports):
            def __call__(self, host, port, key, known_hosts):
                seen.append(known_hosts)
                return super().__call__(host, port, key, known_hosts)
        api, clock = FakeVast(), Clock()
        fl = make_fleet(self.d, api, Tr(), clock)
        fleet.bench(fl, PACKETS[:1], [offer(0), offer(1)], grind_seconds=30, poll_s=15)
        self.assertEqual(sorted(os.path.basename(k) for k in seen), ['1001', '1002'])
        self.assertEqual(len(set(seen)), 2)

    # -- LOW ---------------------------------------------------------------------------------
    def test_h100_gets_its_own_cubin(self):
        self.assertIn('arch=compute_90,code=sm_90', fleet.nvcc_command())

    def test_a_retired_box_whose_destroy_kept_failing_is_tried_again(self):
        class Refuses(FakeVast):
            fails = 4

            def destroy(self, iid):
                if self.fails:
                    self.fails -= 1
                    raise vast.VastError('vast.ai DELETE: HTTP 500', code=500)
                return super().destroy(iid)
        api, clock = Refuses(), Clock()
        fl = make_fleet(self.d, api, Transports(), clock)
        run_ = fleet.StageRun(PACKETS[0], None, gate_bits=GATE)
        b = fleet.Box(offer(0), 1001, clock())
        api.live[1001] = {'id': 1001}
        fl.boxes.append(b)
        fl.evict(b, 'test')
        for _ in range(200):                  # the reaper gives up after 4 tries
            if not b.destroying:
                break
            import time as _time
            _time.sleep(0.01)
        self.assertIsNone(b.destroyed)
        clock.t += fleet.DESTROY_RETRY_S + 1
        fl.tick(run_)                          # a minute on: tried again, during the run
        for _ in range(200):
            if b.destroyed is not None:
                break
            _time.sleep(0.01)
        self.assertIsNotNone(b.destroyed)
        self.assertEqual(api.live, {})
        fl.destroy_all()

    def test_bench_leaves_no_saved_search(self):
        api, tr, clock = FakeVast(), Transports(), Clock()
        fl = make_fleet(self.d, api, tr, clock)
        fleet.bench(fl, PACKETS, [offer(0)], grind_seconds=30, poll_s=15)
        self.assertEqual([f for f in os.listdir(os.path.join(self.d, 'cloud'))
                          if f.startswith('ledger-')], [])

    def test_the_teardown_gives_up_on_a_dead_api_and_says_what_is_left(self):
        gate = threading.Event()

        class Hangs(FakeVast):
            def destroy(self, iid):
                gate.wait(5)
                raise vast.VastError('cannot reach vast.ai')

            def instances(self):
                gate.wait(5)
                raise vast.VastError('cannot reach vast.ai')
        api, clock = Hangs(), Clock()
        fl = make_fleet(self.d, api, Transports(), clock)
        fl.boxes.append(fleet.Box(offer(0), 1001, clock()))
        import time as _time
        t = _time.time()
        with mock.patch.object(fleet, 'TEARDOWN_WAIT_S', 0.3):
            left = fl.destroy_all()
        took = _time.time() - t
        gate.set()
        self.assertLess(took, 3)
        self.assertEqual(left, [1001])
        while fl.boxes[0].destroy_at is None:       # let its abandoned destroy thread finish
            _time.sleep(0.05)
        _time.sleep(0.1)

    def test_a_third_ctrl_c_abandons_the_teardown_with_a_warning(self):
        import signal as _signal
        import time as _time

        class Impatient(FakeVast):
            def destroy(self, iid):
                for _ in range(2):              # the Ctrl-C that started the teardown + 2
                    os.kill(os.getpid(), _signal.SIGINT)
                    _time.sleep(0.1)
                _time.sleep(1)
                return super().destroy(iid)
        api, tr, clock = Impatient(), Transports(), Clock(interrupt_at=3)
        fl = make_fleet(self.d, api, tr, clock)
        rep = fleet.bench(fl, PACKETS[:1], [offer(0)], grind_seconds=600)
        self.assertEqual(rep['outcome'], 'interrupted')
        self.assertEqual(rep['leftover'], [1001])
        self.assertTrue(any('teardown abandoned' in e and '1001' in e for e in fl.ui.events))

    def test_a_create_that_broke_mid_reply_is_found_by_its_label(self):
        import ssl

        class Broken(FakeVast):
            def create(self, *a, **k):
                super().create(*a, **k)
                raise ssl.SSLError('EOF occurred in violation of protocol')
        api, tr, clock = Broken(), Transports(), Clock()
        fl = make_fleet(self.d, api, tr, clock)
        b = fl.rent(offer(0))
        self.assertEqual(b.iid, 1001)
        fl.destroy_all()
        self.assertEqual(api.live, {})

    def test_worker_threads_never_hold_up_exit(self):
        fl = make_fleet(self.d, FakeVast(), Transports(), Clock())
        seen = []
        fut = fl.pool.submit(lambda: seen.append(threading.current_thread().daemon))
        fut.result(5)
        self.assertEqual(seen, [True])
        fl.destroy_all()


# ------------------------------------------------------------------- 2026-11-14 cost overhaul
def _binary():
    return grinderbin.Binary(FAKE_ELF + b'shipped', '12.6', 'test')


class TestGrinderBinary(unittest.TestCase):
    """The grinder is built once and uploaded, never compiled on every rented box."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = self.tmp.name
        self.cache = tempfile.mkdtemp()
        self.env = mock.patch.dict(os.environ, {grinderbin.CACHE_ENV: self.cache})
        self.env.start()
        for p in PACKETS:
            register(p)

    def tearDown(self):
        self.env.stop()
        shutil.rmtree(self.cache, ignore_errors=True)
        self.tmp.cleanup()

    def _fleet(self, api, tr, clock, binary=None, **kw):
        return fleet.Fleet(api, self.d, {'grind.cu': b'// grinder'}, '/dev/null', UI(),
                           max_usd=kw.pop('max_usd', 5.0), transport=tr, clock=clock,
                           sleep=clock.sleep, spares=kw.pop('spares', 1), gate_bits=GATE,
                           stay_awake=False, binary=binary, **kw)

    def test_build_line_is_static_and_never_parallel(self):
        cmd = grinderbin.nvcc_command()
        self.assertNotIn('--threads', cmd)
        self.assertIn('-static-libstdc++', cmd)
        self.assertIn('-static-libgcc', cmd)
        self.assertEqual(fleet.nvcc_command, grinderbin.nvcc_command)
        self.assertEqual(grinderbin.devel_image('nvidia/cuda:12.6.3-base-ubuntu22.04'),
                         'nvidia/cuda:12.6.3-devel-ubuntu22.04')
        self.assertEqual(grinderbin.devel_image('nvidia/cuda:12.8.1-runtime-ubuntu22.04'),
                         'nvidia/cuda:12.8.1-devel-ubuntu22.04')
        self.assertIn('-base-', fleet.DEFAULT_IMAGE)

    def test_source_digest_covers_every_file_and_name(self):
        a = grinderbin.source_digest({'grind.cu': b'x', 'common.cuh': b'y'})
        self.assertEqual(a, grinderbin.source_digest({'common.cuh': b'y', 'grind.cu': b'x'}))
        self.assertNotEqual(a, grinderbin.source_digest({'grind.cu': b'x', 'common.cuh': b'z'}))
        self.assertNotEqual(a, grinderbin.source_digest({'grind.cu': b'xy', 'common.cuh': b''}))

    def test_only_an_x86_64_elf_is_a_binary(self):
        _binary()
        for bad in (b'', b'#!/bin/sh\nrm -rf /\n' * 10, FAKE_ELF.replace(b'\x3e', b'\xb7', 1),
                    b'\x7fELF\x01' + FAKE_ELF[5:]):
            with self.assertRaises(PqbError):
                grinderbin.Binary(bad, '12.6', 'x')

    def test_a_shipped_binary_must_match_its_pinned_sha256(self):
        src = {'grind.cu': b'// v1'}
        digest = grinderbin.source_digest(src)
        gdir = os.path.join(self.d, 'grinder')
        os.makedirs(os.path.join(gdir, 'bin'))
        name = grinderbin.shipped_name(digest, '12.6')
        with open(os.path.join(gdir, 'bin', name), 'wb') as f:
            f.write(gzip.compress(FAKE_ELF))
        pin = {digest: {'cuda': '12.6', 'file': name,
                        'sha256': hashlib.sha256(FAKE_ELF).hexdigest()}}
        with mock.patch.dict(grinderbin.PREBUILT, pin):
            b = grinderbin.find(src, gdir, 'nvidia/cuda:12.6.3-base-ubuntu22.04')
            self.assertEqual(b.data, FAKE_ELF)
            self.assertIn('shipped', b.origin)
            # another CUDA version, or other sources: not this binary
            self.assertIsNone(grinderbin.find(src, gdir, 'nvidia/cuda:12.8.1-base-ubuntu22.04'))
            self.assertIsNone(grinderbin.find({'grind.cu': b'// v2'}, gdir,
                                              'nvidia/cuda:12.6.3-base-ubuntu22.04'))
            with open(os.path.join(gdir, 'bin', name), 'wb') as f:
                f.write(gzip.compress(FAKE_ELF + b'trojan'))
            with self.assertRaises(PqbError):
                grinderbin.find(src, gdir, 'nvidia/cuda:12.6.3-base-ubuntu22.04')

    def test_the_cache_round_trips_and_refuses_a_tampered_file(self):
        src = {'grind.cu': b'// cached'}
        self.assertIsNone(grinderbin.cached(src, '12.6'))
        d = grinderbin.cache_put(src, _binary())
        self.assertTrue(d.startswith(self.cache))
        self.assertEqual(grinderbin.find(src, None, fleet.DEFAULT_IMAGE).data, _binary().data)
        with open(os.path.join(d, 'grind'), 'ab') as f:
            f.write(b'x')
        self.assertIsNone(grinderbin.cached(src, '12.6'))

    def test_the_repository_ships_a_binary_for_its_own_grinder(self):
        gdir = fleet.default_grinder_dir()
        if not gdir:
            self.skipTest('no grinder/ beside this checkout')
        b = grinderbin.shipped(fleet.grinder_sources(gdir), gdir, '12.6')
        self.assertIsNotNone(b, 'grind.cu changed: run `make grinder-bin` and pin the new binary')
        self.assertEqual(b.sha256, grinderbin.PREBUILT[grinderbin.source_digest(
            fleet.grinder_sources(gdir))]['sha256'])

    def test_with_a_binary_no_box_builds_and_every_box_checks_it(self):
        api, tr, clock = FakeVast(), Transports(), Clock()
        b = _binary()
        fl = self._fleet(api, tr, clock, binary=b)
        rep = fleet.bench(fl, PACKETS[:1], [offer(0), offer(1)], grind_seconds=60, poll_s=15)
        self.assertEqual(rep['outcome'], 'done', rep)
        self.assertEqual(api.images, [fleet.DEFAULT_IMAGE] * 2)
        for box in tr.boxes:
            self.assertFalse(any('nvcc' in c for c in box.commands))
            self.assertEqual(bytes(box.files['pq/grind']), b.data)
            check = next(i for i, c in enumerate(box.commands) if 'sha256sum -c' in c)
            kat = next(i for i, c in enumerate(box.commands) if './grind' in c)
            self.assertLess(check, kat, 'the binary is checked before it first runs')
            self.assertIn(b.sha256, box.commands[check])
            self.assertNotIn('pq/grind.cu', box.files)

    def test_a_box_whose_upload_does_not_check_out_is_retired(self):
        api, tr, clock = FakeVast(), Transports(['bad-upload']), Clock()
        fl = self._fleet(api, tr, clock, binary=_binary())
        rep = fleet.bench(fl, PACKETS[:1], [offer(0)], grind_seconds=60, poll_s=15,
                          spare_offers=[offer(1)])
        self.assertEqual(rep['outcome'], 'done', rep)
        self.assertIn('FAILED', rep['boxes'][0]['why'])

    def test_without_one_the_first_box_builds_for_everyone(self):
        api, tr, clock = FakeVast(), Transports(), Clock()
        fl = self._fleet(api, tr, clock)
        self.assertIn('-devel-', fl.image)
        self.assertEqual(fl.boot_timeout, fleet.BOOT_TIMEOUT_DEVEL_S)
        rep = fleet.bench(fl, PACKETS[:1], [offer(0), offer(1), offer(2)], grind_seconds=60,
                          poll_s=15)
        self.assertEqual(rep['outcome'], 'done', rep)
        self.assertTrue(all('-devel-' in i for i in api.images))
        built = [box for box in tr.boxes if any('nvcc' in c for c in box.commands)]
        self.assertEqual(len(built), 1)
        for box in tr.boxes:
            self.assertEqual(bytes(box.files['pq/grind']), FAKE_ELF)
            # every box self-tests, the builder included, once
            self.assertEqual(sum('./grind' in c and 'kat' in c for c in box.commands), 1)
        self.assertTrue(any('built once' in e for e in fl.ui.events))
        # and the next run from these sources finds it in the cache
        got = grinderbin.find({'grind.cu': b'// grinder'}, None, fleet.DEFAULT_IMAGE)
        self.assertEqual(got.data, FAKE_ELF)
        self.assertIn('built on box', got.origin)

    def test_if_the_shared_build_fails_each_box_builds_its_own(self):
        api, tr, clock = FakeVast(), Transports(['no-build']), Clock()
        fl = self._fleet(api, tr, clock, spares=2)
        rep = fleet.bench(fl, PACKETS[:1], [offer(0), offer(1)], grind_seconds=60, poll_s=15,
                          spare_offers=[offer(2)])
        self.assertEqual(rep['outcome'], 'done', rep)
        self.assertIn('nvcc fatal', rep['boxes'][0]['why'])
        ok = [box for box in tr.boxes[1:] if box.mode == 'good']
        self.assertTrue(ok)
        self.assertTrue(all(any('nvcc' in c for c in box.commands) for box in ok))

    def test_the_self_test_stops_as_soon_as_each_range_is_done(self):
        cmd = fleet.kat_command(2, 2)
        self.assertIn('--done kat$k/d.$g.txt', cmd)
        self.assertIn('kill $p', cmd)
        self.assertIn('--seconds %d' % fleet.KAT_SECONDS, cmd)   # still the upper bound


class TestFleetCost(unittest.TestCase):
    """What the 2026-11-14 mainnet run paid for and should not have."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = self.tmp.name
        for p in PACKETS:
            register(p)

    def tearDown(self):
        self.tmp.cleanup()

    def _fleet(self, api=None, clock=None):
        return make_fleet(self.d, api or FakeVast(), Transports(), clock or Clock(), spares=5)

    def _box(self, fl, i, state, age, dph=0.4):
        b = fleet.Box(offer(i, 1, dph), 9000 + i, fl.clock() - age)
        b.state = state
        fl.boxes.append(b)
        return b

    def test_a_box_slow_to_boot_is_replaced_in_parallel(self):
        fl = self._fleet()
        try:
            self._box(fl, 0, 'grinding', 600)
            slow = self._box(fl, 1, 'booting', fleet.HEDGE_S - 10)
            state = {'want_gpus': 2, 'backlog': [offer(5)]}
            fl.top_up(None, [], state)
            self.assertEqual(fl.api.created, [], 'not yet: it may still come up')
            slow.created -= 20
            self.assertAlmostEqual(fl.counted_equiv(), 1.0)
            fl.top_up(None, [], state)
            self.assertEqual([o for o, _l in fl.api.created], [505])
            self.assertEqual(slow.state, 'booting', 'the slow one is not given up on')
        finally:
            fl.destroy_all()

    def test_replacements_are_no_dearer_than_the_plan_allows(self):
        fl = self._fleet()
        try:
            plan = [offer(0, 1, 0.40), offer(1, 1, 0.50)]
            state = {}
            fleet._rent_initial(fl, plan, state, spare_offers=[offer(7, 1, 0.60),
                                                               offer(8, 1, 0.54)])
            self.assertAlmostEqual(state['max_replace_price'], max(
                0.50 * (1 + fleet.REPLACE_PREMIUM), 0.45 * (1 + fleet.REPLACE_SLACK)))
            one = {}
            fleet._rent_initial(mock.Mock(spares=1, planned_dph=0.0, can_afford=lambda *a: False,
                                          log=lambda *a: None, clock=lambda: 0.0),
                                [offer(0, 1, 0.40)], one)
            self.assertAlmostEqual(one['max_replace_price'], 0.40 * (1 + fleet.REPLACE_SLACK),
                                   msg='a one-box plan can still be replaced')
            for b in list(fl.boxes):
                if b.offer['id'] == 501:
                    fl.evict(b, 'test')
            fl.top_up(None, plan, state)
            rented = [o for o, _l in fl.api.created]
            self.assertEqual(rented, [500, 501, 508], 'the $0.60 offer is over the cap')
        finally:
            fl.destroy_all()

    def test_with_no_box_left_any_replacement_beats_none(self):
        fl = self._fleet()
        try:
            state = {'want_gpus': 1, 'backlog': [offer(7, 1, 0.9)], 'max_replace_price': 0.5}
            fl.top_up(None, [], state)
            self.assertEqual([o for o, _l in fl.api.created], [507])
        finally:
            fl.destroy_all()

    def test_a_short_fleet_replaces_from_fresh_offers(self):
        clock = Clock()
        fl = self._fleet(clock=clock)
        calls = []

        def refresh():
            calls.append(1)
            return [offer(3, 1, 0.41), offer(0, 1, 0.30)]      # 0 is on a machine already used
        try:
            state = {}
            fleet._rent_initial(fl, [offer(0), offer(1)], state, refresh=refresh)
            for b in list(fl.boxes):
                fl.evict(b, 'test') if b.offer['id'] == 501 else None
            fl.top_up(None, [], state)
            self.assertEqual(calls, [], 'not before REFRESH_S')
            clock.t += fleet.REFRESH_S
            fl.top_up(None, [], state)
            state['refreshing'].result(5)
            fl.top_up(None, [], state)
            self.assertEqual(calls, [1])
            self.assertEqual([o for o, _l in fl.api.created], [500, 501, 503])
        finally:
            fl.destroy_all()

    def test_offers_need_a_driver_for_the_image_and_skip_excluded_countries(self):
        api = FakeVast()
        rows = [dict(offer(i), where=w) for i, w in enumerate(['Quebec, CA', 'Hebei, CN',
                                                               'Jiangsu, CN', 'Texas, US'])]
        api.offers = lambda **kw: (setattr(api, 'offer_query', kw), rows)[1]
        a = mock.Mock(gpu='RTX 4090', max_gpus_per_box=8, min_reliability=0.98, max_price=None,
                      image=fleet.DEFAULT_IMAGE, exclude_countries=cloudcli.DEFAULT_EXCLUDED)
        got = cloudcli._offers(api, a, {'pin': 1.0})
        self.assertEqual(api.offer_query['min_cuda'], 12.6)
        self.assertEqual(sorted(o['where'] for o in got), ['Quebec, CA', 'Texas, US'])
        a.exclude_countries = ''
        self.assertEqual(len(cloudcli._offers(api, a, {'pin': 1.0})), 4)
        a.image = 'nvidia/cuda:12.8.1-base-ubuntu22.04'
        cloudcli._offers(api, a, {'pin': 1.0})
        self.assertEqual(api.offer_query['min_cuda'], 12.8)

    def test_a_stage_change_reads_as_starting_not_booting(self):
        fl = self._fleet()
        run_ = register(PACKETS[1])
        self._box(fl, 0, 'starting', 900)
        self._box(fl, 1, 'booting', 30)
        line = fleet._status_line(fl, run_, 0.0, fl.clock())
        self.assertIn('1 starting', line)
        self.assertIn('1 booting', line)

    def test_boot_overhead_matches_the_new_boot(self):
        self.assertLess(fleet.BOOT_OVERHEAD_H, 0.05)
        self.assertLess(fleet.BOOT_TIMEOUT_S, fleet.BOOT_TIMEOUT_DEVEL_S)
        self.assertLess(fleet.HEDGE_S, fleet.BOOT_TIMEOUT_S)

    def test_a_host_that_failed_is_skipped_for_a_while(self):
        path = os.path.join(self.d, 'hosts.json')
        book = gpus.HostBook(path)
        api, tr, clock = FakeVast(), Transports(['no-build']), Clock()
        fl = fleet.Fleet(api, self.d, {'grind.cu': b'//'}, '/dev/null', UI(), max_usd=5.0,
                         transport=tr, clock=clock, sleep=clock.sleep, spares=1, gate_bits=GATE,
                         stay_awake=False, hosts=book, binary=None)
        fleet.bench(fl, PACKETS[:1], [offer(0)], grind_seconds=30, poll_s=15,
                    spare_offers=[offer(1)])
        again = gpus.HostBook(path)
        self.assertTrue(again.bad(7000, clock.t))            # offer 0's machine
        self.assertFalse(again.bad(7001, clock.t))
        self.assertFalse(again.bad(7000, clock.t + gpus.BAD_HOST_S + 1))
        # and `pqb cloud offers` no longer lists it
        api2 = FakeVast()
        a = mock.Mock(gpu='RTX 4090', max_gpus_per_box=8, min_reliability=0.98, max_price=None,
                      image=fleet.DEFAULT_IMAGE, exclude_countries='')
        with mock.patch.dict(os.environ, {gpus.HOSTS_ENV: path}), \
                mock.patch.object(cloudcli.time, 'time', lambda: clock.t):
            ids = {o['machine_id'] for o in cloudcli._offers(api2, a, {'pin': 1.0})}
        self.assertNotIn(7000, ids)
        self.assertIn(7001, ids)
