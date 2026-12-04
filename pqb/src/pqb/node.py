"""Talking to a real bitcoind: `docker exec <container> bitcoin-cli ...` (no published ports) or
HTTP JSON-RPC. Pick with `--node docker:pqnode` or `--node http://user:pass@127.0.0.1:18443`.

Both the funding transaction and the spend break relay policy rules (a bare multi-kilobyte
scriptPubKey is not a standard template), so they go in miner-direct: `generateblock` on regtest,
MARA Slipstream on mainnet and testnet4.
"""
import base64
import json
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request

from .errors import NodeError

DEFAULT_CONTAINER = 'pqnode'
DEFAULT_IMAGE = 'bitcoin/bitcoin:latest'
DEFAULT_WALLET = 'pqw'


class Node:
    """A bitcoind."""

    def __init__(self, spec=None, network='regtest', wallet=DEFAULT_WALLET):
        self.spec = spec or ('docker:' + DEFAULT_CONTAINER)
        self.network = network
        self.wallet = wallet

    def __repr__(self):
        return '<Node %s %s>' % (self.spec, self.network)

    def call(self, *args, wallet=None):
        if self.spec.startswith('docker:'):
            return self._docker(args, wallet)
        return self._http(args, wallet)

    def _docker(self, args, wallet):
        container = self.spec.split(':', 1)[1]
        base = ['docker', 'exec', container, 'bitcoin-cli', '-' + self.network,
                '-rpcuser=u', '-rpcpassword=p']
        if wallet:
            base.append('-rpcwallet=' + wallet)
        r = subprocess.run(base + [str(a) for a in args], capture_output=True, text=True)
        out = (r.stdout or '').strip()
        if r.returncode != 0:
            raise NodeError((r.stderr or out).strip() or 'bitcoin-cli exited %d' % r.returncode)
        try:
            return json.loads(out)
        except Exception:
            return out

    def _http(self, args, wallet):
        url = self.spec.rstrip('/')
        if wallet:
            url += '/wallet/' + wallet
        method, params = args[0], [_coerce(a) for a in args[1:]]
        body = json.dumps({'jsonrpc': '1.0', 'id': 'pqb',
                           'method': method, 'params': params}).encode()
        headers = {'Content-Type': 'application/json'}
        # urllib does not act on the user:pass@ part of a URL (it takes it for part of the host
        # name), so send it the way bitcoind expects it: as HTTP Basic credentials
        parts = urllib.parse.urlsplit(url)
        if parts.username is not None:
            cred = '%s:%s' % (urllib.parse.unquote(parts.username),
                              urllib.parse.unquote(parts.password or ''))
            headers['Authorization'] = 'Basic ' + base64.b64encode(cred.encode()).decode()
            url = urllib.parse.urlunsplit(parts._replace(netloc=parts.netloc.rpartition('@')[2]))
        req = urllib.request.Request(url, data=body, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=120) as resp:
                payload = json.load(resp)
        except urllib.error.HTTPError as e:
            try:
                payload = json.load(e)
            except Exception:
                raise NodeError('HTTP %s from %s' % (e.code, url))
        except Exception as e:
            raise NodeError('%s: %s' % (type(e).__name__, e))
        if payload.get('error'):
            raise NodeError(payload['error'].get('message', str(payload['error'])))
        return payload['result']

    def try_call(self, *args, wallet=None):
        try:
            return self.call(*args, wallet=wallet)
        except NodeError as e:
            return {'__err__': str(e)}

    @staticmethod
    def up(container=DEFAULT_CONTAINER, image=DEFAULT_IMAGE, wallet=DEFAULT_WALLET, wait=60):
        """Start (or restart) a disposable regtest node with a funded wallet."""
        exists = subprocess.run(['docker', 'ps', '-aq', '-f', 'name=^%s$' % container],
                                capture_output=True, text=True).stdout.strip()
        running = subprocess.run(['docker', 'ps', '-q', '-f', 'name=^%s$' % container],
                                 capture_output=True, text=True).stdout.strip()
        if exists and not running:
            subprocess.run(['docker', 'start', container], capture_output=True, text=True)
        elif not exists:
            r = subprocess.run(
                ['docker', 'run', '-d', '--name', container, image,
                 '-regtest', '-server', '-rpcuser=u', '-rpcpassword=p',
                 '-fallbackfee=0.0002', '-txindex=1', '-blockfilterindex=1',
                 '-rpcallowip=0.0.0.0/0',
                 '-rpcbind=0.0.0.0'],
                capture_output=True, text=True)
            if r.returncode != 0:
                raise NodeError('docker run failed: %s' % (r.stderr or r.stdout).strip())
        node = Node('docker:' + container, wallet=wallet)
        deadline = time.time() + wait
        while time.time() < deadline:
            got = node.try_call('getblockchaininfo')
            if isinstance(got, dict) and 'blocks' in got:
                break
            time.sleep(0.4)
        else:
            raise NodeError('bitcoind in %s did not come up within %ds' % (container, wait))
        node.ensure_wallet()
        node.ensure_coins()
        return node

    @staticmethod
    def down(container=DEFAULT_CONTAINER):
        subprocess.run(['docker', 'stop', container], capture_output=True, text=True)
        subprocess.run(['docker', 'rm', container], capture_output=True, text=True)

    def ensure_wallet(self):
        wallets = self.try_call('listwallets')
        if isinstance(wallets, list) and self.wallet in wallets:
            return
        r = self.try_call('loadwallet', self.wallet)
        if isinstance(r, dict) and '__err__' in r:
            self.call('createwallet', self.wallet)

    def ensure_coins(self, want=101):
        """Regtest coinbases need 100 confirmations before they are spendable."""
        height = int(self.call('getblockcount'))
        if height < want:
            addr = self.call('getnewaddress', wallet=self.wallet)
            self.call('generatetoaddress', want - height, addr)

    def info(self):
        chain = self.call('getblockchaininfo')
        net = self.call('getnetworkinfo')
        return {'chain': chain['chain'], 'blocks': chain['blocks'],
                'subversion': net.get('subversion'), 'version': net.get('version')}

    def relay_check(self, rawhex):
        """Offer a transaction to the mempool and report what relay policy says (for PQB,
        a rejection)."""
        res = self.try_call('testmempoolaccept', json.dumps([rawhex]))
        if isinstance(res, dict) and '__err__' in res:
            return {'accepted': None, 'reason': res['__err__']}
        entry = res[0] if isinstance(res, list) and res else {}
        return {'accepted': bool(entry.get('allowed')),
                'reason': entry.get('reject-reason') or entry.get('reject-details') or ''}

    def submit_miner_direct(self, rawhex, address=None):
        """Put a transaction straight into a block, bypassing the mempool. A transaction that
        never enters a mempool cannot be pinned, replacement-cycled or fee-diluted."""
        address = address or self.call('getnewaddress', wallet=self.wallet)
        res = self.call('generateblock', address, json.dumps([rawhex]))
        if not (isinstance(res, dict) and 'hash' in res):
            raise NodeError('generateblock did not produce a block: %r' % (res,))
        return res['hash']

    def txid_of(self, rawhex):
        return self.call('decoderawtransaction', rawhex)['txid']

    def block_contains(self, block_hash, txid):
        blk = self.call('getblock', block_hash, 1)
        return txid in blk['tx']

    def outpoint_is_unspent(self, txid, vout):
        got = self.try_call('gettxout', txid, str(vout))
        return bool(got) and not (isinstance(got, dict) and '__err__' in got)

    def find_output(self, txid, spk_hex):
        tx = self.call('getrawtransaction', txid, 'true')
        for o in tx['vout']:
            if o['scriptPubKey']['hex'] == spk_hex:
                return o['n'], int(round(o['value'] * 1e8))
        raise NodeError('no output paying to that scriptPubKey in %s' % txid)


def _coerce(a):
    if isinstance(a, str):
        s = a.strip()
        if s and (s[0] in '[{' or s in ('true', 'false', 'null') or _isnum(s)):
            try:
                return json.loads(s)
            except Exception:
                return a
    return a


def _isnum(s):
    try:
        float(s)
        return True
    except ValueError:
        return False
