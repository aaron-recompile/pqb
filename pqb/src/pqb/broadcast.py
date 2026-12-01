"""Getting a vault transaction to a miner.

Both of a vault's transactions obey consensus but break relay policy: the funding pays a bare
~4.7 kB script, and the spend uses FindAndDelete, which Core's mempool refuses under
CONST_SCRIPTCODE even with -acceptnonstdtxn. No Core-derived node relays either one, Libre Relay
included. The routes:

  generateblock   regtest: mine it into a block on your own node.
  slipstream      MARA Slipstream's public API (slipstream.mara.com; teststream.mara.com for
                  testnet4), a miner's mempool that accepts consensus-valid transactions at or
                  above /api/rates' `submit_fee_rate`. MARA mines about 5% of blocks: expect hours.
  node            `sendrawtransaction` on a node you run. -acceptnonstdtxn gets the funding
                  through; nothing Core-derived accepts the spend.
  file            write the raw transaction to a file, for any other route.

A spend locks the vault before any of these can expose the bytes (Vault.arm_broadcast).
"""
import json
import os
import stat
import time
import urllib.error
import urllib.request

from .errors import PqbError

METHODS = ('generateblock', 'node', 'slipstream', 'file')
SLIPSTREAM_URL = 'https://slipstream.mara.com'
SLIPSTREAM_API = {'main': 'https://slipstream.mara.com', 'testnet4': 'https://teststream.mara.com'}
#: What to assume for mainnet Slipstream's floor when /api/rates cannot be reached. Each network
#: has its own floor (testnet4's is lower), so the live rate always wins.
SLIPSTREAM_MIN_SAT_VB = 2.0


class BroadcastError(PqbError):
    pass


def default_method(network):
    """regtest mines on your node; elsewhere MARA Slipstream, if it runs there."""
    if network == 'regtest':
        return 'generateblock'
    if network in SLIPSTREAM_API:
        return 'slipstream'
    return None


def check_method(via, network):
    if via is None:
        raise BroadcastError(
            'MARA Slipstream runs on mainnet and testnet4, not on %s. On another chain, say how '
            'the transaction reaches a miner: --via file (then hand it to one), or --via node '
            'for a node you run with -acceptnonstdtxn, which takes the funding but never the '
            'spend. A default node, Libre Relay, or a public explorer refuses both.' % network)
    if via not in METHODS:
        raise BroadcastError('--via must be one of %s' % ', '.join(METHODS))
    if via == 'generateblock' and network != 'regtest':
        raise BroadcastError('--via generateblock mines a block on your node: regtest only')
    return via


def write_tx(directory, name, raw_hex):
    """0600: before it is mined, a spend's bytes are the revealed preimages."""
    os.makedirs(directory, exist_ok=True)
    path = os.path.join(directory, name)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, stat.S_IRUSR | stat.S_IWUSR)
    with os.fdopen(fd, 'w') as f:
        f.write(raw_hex + '\n')
    return path


CLIENT_CODE_ENV = 'PQB_SLIPSTREAM_CLIENT_CODE'
CLIENT_CODE_FILE_ENV = 'PQB_SLIPSTREAM_CLIENT_CODE_FILE'


def load_client_code(env=None):
    """MARA's per-customer client code, if one was issued: $PQB_SLIPSTREAM_CLIENT_CODE, or the
    first line of $PQB_SLIPSTREAM_CLIENT_CODE_FILE. Treated like an API key: sent only in
    Slipstream request bodies, never printed or logged."""
    env = os.environ if env is None else env
    code = (env.get(CLIENT_CODE_ENV) or '').strip()
    path = env.get(CLIENT_CODE_FILE_ENV)
    if not code and path:
        try:
            with open(os.path.expanduser(path)) as f:
                code = f.readline().strip()
        except OSError as e:
            raise BroadcastError('cannot read the Slipstream client code file %s: %s'
                                 % (path, e.strerror)) from None
    return code or None


class Slipstream:
    """MARA Slipstream's public API (OpenAPI at <base>/docs/openapi.json). No authentication;
    a client code MARA issues, if set, goes in the submission body."""

    def __init__(self, network, urlopen=urllib.request.urlopen, sleep=time.sleep,
                 client_code=None):
        if network not in SLIPSTREAM_API:
            raise BroadcastError('Slipstream runs on mainnet and testnet4, not %s' % network)
        self.base, self.network = SLIPSTREAM_API[network], network
        self._urlopen, self._sleep = urlopen, sleep
        self._client_code = client_code if client_code is not None else load_client_code()

    @property
    def has_client_code(self):
        return bool(self._client_code)

    def _call(self, method, path, body=None):
        data = json.dumps(body).encode() if body is not None else None
        delay = 1.0
        for attempt in range(4):
            req = urllib.request.Request(self.base + path, data=data, method=method, headers={
                'Content-Type': 'application/json', 'Accept': 'application/json',
                'User-Agent': 'pqb'})
            try:
                with self._urlopen(req, timeout=30) as r:
                    raw = r.read()
                break
            except urllib.error.HTTPError as e:
                raw = e.read() if hasattr(e, 'read') else b''
                if e.code in (429, 500, 502, 503, 504) and attempt < 3:
                    self._sleep(delay)
                    delay *= 2
                    continue
                if e.code == 400:            # the API reports refusals as 400 + a message
                    break
                raise BroadcastError('Slipstream %s %s: HTTP %d' % (method, path, e.code)) \
                    from None
            except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
                if attempt < 3:
                    self._sleep(delay)
                    delay *= 2
                    continue
                raise BroadcastError('cannot reach Slipstream (%s): %s' % (self.base, e)) \
                    from None
        try:
            return json.loads(raw.decode() or '{}')
        except ValueError:
            raise BroadcastError('Slipstream %s %s did not return JSON' % (method, path)) \
                from None

    def rates(self):
        """The minimum sat/vB Slipstream accepts right now."""
        got = self._call('GET', '/api/rates')
        rate = got.get('submit_fee_rate')
        if not isinstance(rate, (int, float)) or rate <= 0:
            raise BroadcastError('Slipstream /api/rates returned no submit_fee_rate')
        return float(rate)

    def submit(self, raw_hex):
        """(accepted, message): the txid on success, Slipstream's reason on refusal."""
        body = {'tx_hex': raw_hex}
        if self._client_code:
            body['client_code'] = self._client_code
        got = self._call('POST', '/api/transactions', body)
        return got.get('status') == 'success', str(got.get('message', ''))

    def status(self, txid):
        return self._call('GET', '/api/transactions/status?tx_id=%s' % txid)

    def track(self, txid):
        """Where `txid` stands at MARA: `slipstream_state` of its status."""
        return dict(slipstream_state(self.status(txid)), txid=txid)


#: What each Slipstream state means, in order of progress. `held` is MARA's manual review of
#: large transactions that break relay policy (approval "within 1-3 business days").
SLIPSTREAM_STATES = ('not_found', 'unknown', 'held', 'queued', 'mined')


def slipstream_state(resp):
    """Classify a /api/transactions/status reply. Pure; never raises.

      held       {"is_success": true, "submission_type", "support_email"}: no `transaction` yet,
                 MARA holds it for manual review
      queued     a `transaction` that is not confirmed: approved, in MARA's mempool
      mined      a `transaction` with status.confirmed (or a block_height)
      not_found  {"is_success": false, "message": "Transaction not found"}
      unknown    anything else
    """
    if not isinstance(resp, dict):
        return {'state': 'unknown', 'message': str(resp)[:200]}
    out = {'message': resp.get('message')}
    for k in ('support_email', 'submission_type', 'is_next_block', 'market_rate',
              'functional_rate', 'last_24h_odds', 'last_7d_odds'):
        if resp.get(k) is not None:
            out[k] = resp[k]
    tx = resp.get('transaction')
    if isinstance(tx, dict):
        st = tx.get('status') if isinstance(tx.get('status'), dict) else {}
        for k in ('txid', 'fee', 'vsize', 'size', 'weight'):
            if tx.get(k) is not None:
                out[k] = tx[k]
        if st.get('block_height') is not None:
            out['block_height'] = st['block_height']
        if isinstance(tx.get('position'), dict) and 'block' in tx['position']:
            out['position_block'] = tx['position']['block']
        mined = bool(st.get('confirmed')) or st.get('block_height') is not None
        out['state'] = 'mined' if mined else 'queued'
    elif resp.get('is_success') is True:
        out['state'] = 'held'
    elif resp.get('is_success') is False and 'not found' in str(resp.get('message', '')).lower():
        out['state'] = 'not_found'
    else:
        out['state'] = 'unknown'
    return {k: v for k, v in out.items() if v is not None}


def slipstream_summary(st):
    """One line for a `slipstream_state` dict."""
    s = st.get('state')
    if s == 'held':
        return ('held for MARA manual review (usually 1-3 business days); questions to %s'
                % st.get('support_email', 'MARA'))
    if s == 'queued':
        line = 'approved, in MARA\'s mempool'
        if st.get('message'):
            line += ': %s' % st['message']
        if st.get('last_24h_odds') is not None:
            try:                        # MARA's estimate can run past 100
                odds = '%.0f' % min(float(st['last_24h_odds']), 100.0)
            except (TypeError, ValueError):
                odds = st['last_24h_odds']
            line += ' (24h odds %s%%)' % odds
        return line
    if s == 'mined':
        h = st.get('block_height')
        return 'mined' + (' at height %s' % h if h is not None else '')
    if s == 'not_found':
        return 'Slipstream does not know this transaction'
    return str(st.get('message') or 'no recognizable status')[:200]


AUTO_FEE_MARGIN = 1.5            # the fee can never be raised, and a spend may wait hours
AUTO_FEE_MIN_SAT_VB = 2.0


def auto_fee(vsize, chain=None, slipstream=None, margin=AUTO_FEE_MARGIN):
    """(fee sats, sat/vB, explanation): the higher of Slipstream's floor and the chain's
    next-block rate, times `margin`, never under AUTO_FEE_MIN_SAT_VB. On testnet4, whose
    Slipstream floor holds at 1 sat/vB, the bare live rate."""
    test = getattr(slipstream, 'network', 'main') != 'main'
    if test:
        margin, least = 1.0, 1.0
    else:
        least = AUTO_FEE_MIN_SAT_VB
    parts, rates = [], []
    if slipstream is not None:
        try:
            r = slipstream.rates()
            rates.append(r)
            parts.append('Slipstream floor %.2f' % r)
        except PqbError as e:
            parts.append('Slipstream floor unavailable (%s)' % str(e)[:60])
    if chain is not None:
        try:
            r = chain.fee_rate(1)
            if r:
                rates.append(r)
                parts.append('next block %.2f' % r)
        except PqbError:
            pass
    base = max(rates) if rates else least
    rate = max(least, base * margin)
    fee = int(-(-vsize * rate // 1))
    if test:
        return fee, rate, ', '.join(parts) or 'no live rate'
    return fee, rate, '%s; x%.1f headroom, at least %.0f sat/vB' % (
        ', '.join(parts) or 'no live rate', margin, least)


def fee_floor(fee_sats, vsize, chain=None, slipstream=None):
    """(sat/vB this pays, the rate the route wants now or None, warning or None)."""
    rate = fee_sats / float(vsize) if vsize else 0.0
    want = None
    try:
        want = slipstream.rates() if slipstream is not None else \
            (chain.fee_rate(2) if chain is not None else None)
    except PqbError:
        want = None
    # a live rate wins outright: floors differ per network
    floor = want if want else (SLIPSTREAM_MIN_SAT_VB if slipstream is not None else 0.0)
    warn = None
    if rate < floor:
        warn = ('this pays %.2f sat/vB; %s at least %.2f now. The fee cannot be raised later.'
                % (rate, 'Slipstream wants' if slipstream is not None else
                   'the chain\'s fee estimate is', floor))
    return rate, want, warn


def submit(raw_hex, via, chain, directory, name, network=None, slipstream=None):
    """Hand `raw_hex` over by `via`; returns what happened. Routes other than generateblock and
    node first write the exact bytes to `directory` (0600) so a failure can be retried."""
    if via == 'generateblock':
        node = getattr(chain, 'node', None)
        if node is None:
            raise BroadcastError('--via generateblock needs a node (--node), not an Esplora')
        return {'via': via, 'block': node.submit_miner_direct(raw_hex)}
    if via == 'node':
        if getattr(chain, 'kind', None) != 'node':
            raise BroadcastError('--via node needs a node (--node); an Esplora relays standard '
                                 'transactions only')
        return {'via': via, 'txid': chain.broadcast(raw_hex)}
    path = write_tx(directory, name, raw_hex)
    out = {'via': via, 'file': path}
    if via == 'slipstream':
        out['url'] = SLIPSTREAM_URL
        api = slipstream or (Slipstream(network) if network in SLIPSTREAM_API else None)
        if api is None:
            out['api'] = 'unavailable on %s: paste the file at %s' % (network, SLIPSTREAM_URL)
            return out
        out['url'] = api.base
        ok, msg = api.submit(raw_hex)
        out['accepted'], out['message'] = ok, msg
        if not ok:
            raise BroadcastError('Slipstream refused it: %s' % (msg or 'no reason given'))
    return out
