"""Where pqb reads the chain from: your own Bitcoin Core node, or any Esplora server.

A vault has no address, but standard indexers track any script by its hash: Bitcoin Core via
`scantxoutset` with a `raw(<script>)` descriptor, Esplora via /scripthash/<sha256(script)>.
"""
import json
import time
import urllib.error
import urllib.parse
import urllib.request

from . import address as _addr
from .errors import PqbError

ESPLORA = {'main': 'https://mempool.space/api',
           'testnet4': 'https://mempool.space/testnet4/api'}
#: Bitcoin Core's regtest genesis block (kernel/chainparams.cpp, CRegTestParams).
REGTEST_GENESIS = '0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206'
EXPLORER = {'main': 'https://mempool.space', 'testnet4': 'https://mempool.space/testnet4'}


class ChainError(PqbError):
    pass


def descriptor(spk):
    """`raw(<hex>)#checksum`: the vault as an output descriptor any Core wallet can watch."""
    from test_framework.descriptors import descsum_create
    return descsum_create('raw(%s)' % bytes(spk).hex())


def explorer_url(network, what, value):
    base = EXPLORER.get(network)
    return '%s/%s/%s' % (base, what, value) if base else None


class NodeChain:
    """Your own bitcoind, through pqb's Node (docker or RPC URL)."""

    kind = 'node'

    def __init__(self, node):
        self.node = node
        self._info = None

    def describe(self):
        return 'Bitcoin Core node %s' % self.node.spec

    def network(self):
        if self._info is None:
            self._info = self.node.call('getblockchaininfo')
        return self._info['chain']

    def median_time(self):
        return int(self.node.call('getblockchaininfo').get('mediantime', 0))

    def utxos(self, spk):
        res = self.node.call('scantxoutset', 'start', json.dumps([descriptor(spk)]))
        return [{'txid': u['txid'], 'vout': int(u['vout']),
                 'value': int(round(float(u['amount']) * 1e8)),
                 'height': int(u.get('height') or 0)} for u in res.get('unspents', [])]

    def ever_paid(self, spk):
        """Has any transaction ever paid this script? None when the node cannot say (`scanblocks`
        needs -blockfilterindex=1). An empty UTXO set alone cannot tell spent from new."""
        got = self.node.try_call('scanblocks', 'start', json.dumps([descriptor(spk)]))
        if not isinstance(got, dict) or '__err__' in got:
            return None
        return bool(got.get('relevant_blocks'))

    def tx_hex(self, txid):
        got = self.node.try_call('getrawtransaction', txid)
        if isinstance(got, str):
            return got
        raise ChainError('the node cannot find transaction %s (start bitcoind with -txindex, '
                         'or pass the funding transaction yourself)' % txid)

    def outspend(self, txid, vout):
        """{'spent': bool, 'txid': spender or None}. A node without an index cannot name the
        spender, only say the output is gone."""
        got = self.node.try_call('gettxout', txid, vout, 'true')
        if isinstance(got, dict) and '__err__' in got:
            raise ChainError('the node could not look up %s:%d: %s' % (txid, vout, got['__err__']))
        # a live output comes back as an object with a value; a spent one as null / nothing
        unspent = isinstance(got, dict) and got.get('value') is not None
        return {'spent': not unspent, 'txid': None}

    def fee_rate(self, blocks=2):
        got = self.node.try_call('estimatesmartfee', blocks)
        if isinstance(got, dict) and got.get('feerate'):
            return float(got['feerate']) * 1e5          # BTC/kvB -> sat/vB
        return None

    def broadcast(self, raw_hex):
        return self.node.call('sendrawtransaction', raw_hex)


class EsploraChain:
    """An Esplora HTTP API. HTTPS only, except for a server on this machine."""

    kind = 'esplora'

    def __init__(self, base, network, urlopen=urllib.request.urlopen, sleep=time.sleep):
        base = base.rstrip('/')
        u = urllib.parse.urlparse(base)
        local = u.hostname in ('localhost', '127.0.0.1', '::1')
        if u.scheme != 'https' and not (u.scheme == 'http' and local):
            raise ChainError('refusing %s: use an https:// Esplora URL (plain http is accepted '
                             'only for a server on this machine)' % base)
        self.base, self._network = base, _addr.check_network(network)
        self._urlopen, self._sleep = urlopen, sleep

    @classmethod
    def default(cls, network, **kw):
        if network not in ESPLORA:
            raise ChainError('no public Esplora for %s: pass --esplora URL (your own server)'
                             % network)
        return cls(ESPLORA[network], network, **kw)

    def describe(self):
        return 'Esplora %s' % self.base

    def network(self):
        """The network named on the command line. `regtest` unlocks funding an elided script
        (lock.assert_fundable), so it is checked against the server's genesis block."""
        if self._network == 'regtest' and not self._genesis_checked:
            got = self._get('/block-height/0', raw=True)
            if got != REGTEST_GENESIS:
                raise ChainError('%s is not a regtest chain (genesis %s...), whatever --network '
                                 'says' % (self.base, got[:16]))
            self._genesis_checked = True
        return self._network

    _genesis_checked = False

    def _get(self, path, raw=False, data=None):
        delay = 0.5
        for attempt in range(5):
            req = urllib.request.Request(self.base + path, data=data,
                                         method='POST' if data is not None else 'GET',
                                         headers={'User-Agent': 'pqb'})
            try:
                with self._urlopen(req, timeout=30) as r:
                    body = r.read()
                break
            except urllib.error.HTTPError as e:
                if e.code in (429, 500, 502, 503, 504) and attempt < 4:
                    self._sleep(delay)
                    delay *= 2
                    continue
                detail = ''
                try:
                    detail = e.read().decode('utf-8', 'replace')[:300]
                except Exception:          # the body is a courtesy
                    pass
                raise ChainError('%s%s: HTTP %d %s' % (self.base, path, e.code, detail)) from None
            except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
                if attempt < 4:
                    self._sleep(delay)
                    delay *= 2
                    continue
                raise ChainError('cannot reach %s: %s' % (self.base, e)) from None
        if raw:
            return body.decode().strip()
        try:
            return json.loads(body.decode())
        except ValueError:
            raise ChainError('%s%s did not return JSON' % (self.base, path)) from None

    def median_time(self):
        tip = self._get('/blocks/tip/hash', raw=True)
        blk = self._get('/block/%s' % tip)
        return int(blk.get('mediantime') or blk['timestamp'])

    def utxos(self, spk):
        rows = self._get('/scripthash/%s/utxo' % _addr.esplora_scripthash(spk))
        if not isinstance(rows, list):
            raise ChainError('unexpected answer from %s' % self.base)
        return [{'txid': str(u['txid']), 'vout': int(u['vout']), 'value': int(u['value']),
                 'height': int((u.get('status') or {}).get('block_height') or 0)} for u in rows]

    def ever_paid(self, spk):
        """Has any transaction (confirmed or in the mempool) ever paid this script?"""
        got = self._get('/scripthash/%s' % _addr.esplora_scripthash(spk))
        if not isinstance(got, dict):
            return None
        return any(int((got.get(k) or {}).get('funded_txo_count') or 0) > 0
                   for k in ('chain_stats', 'mempool_stats'))

    def tx_hex(self, txid):
        return self._get('/tx/%s/hex' % txid, raw=True)

    def outspend(self, txid, vout):
        got = self._get('/tx/%s/outspend/%d' % (txid, vout))
        return {'spent': bool(got.get('spent')), 'txid': got.get('txid')}

    def fee_rate(self, blocks=2):
        got = self._get('/fee-estimates')
        if isinstance(got, dict) and got:
            keys = sorted(int(k) for k in got)
            k = next((k for k in keys if k >= blocks), keys[-1])
            return float(got[str(k)])
        return None

    def broadcast(self, raw_hex):
        return self._get('/tx', raw=True, data=raw_hex.encode())


def open_chain(a, network=None):
    """The chain backend from --esplora URL, --esplora default, or --node."""
    from .node import Node
    esplora = getattr(a, 'esplora', None)
    if esplora:
        net = network or getattr(a, 'network', None)
        if not net:
            raise ChainError('--esplora needs --network (main, testnet4)')
        return EsploraChain.default(net) if esplora == 'default' else EsploraChain(esplora, net)
    return NodeChain(Node(a.node))
