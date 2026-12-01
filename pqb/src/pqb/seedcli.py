"""Vault seeds, restoring vaults, and deposit addresses.

    pqb new [NAME] [--testnet]              a vault from your master seed (~/.pqb/seed)
    pqb list                                the vaults in ~/.pqb/vaults
    pqb restore [--testnet] [--index N]     rebuild them from ~/.pqb/seed
    pqb deposit                             address + QR, wait, sweep into the vault
    pqb deposit address | status | sweep [--wait MIN] | refund --to ADDRESS
    pqb vaults scan [--testnet]             which indices hold bitcoin

The master seed is a BIP32 root seed, and vault #i is BIP85 child #i of it. A wallet's own root
works too: `new --bip85 -`, `restore --bip85 - --index N`, `vaults scan --bip85 -` (the
mnemonic or ROOT xprv on stdin or in a file, never on the command line; a BIP39 passphrase from
$PQB_BIP39_PASSPHRASE or, with --passphrase, a prompt). A derived seed is bound to its network.

A deposit address is an ordinary P2WPKH address derived from the vault's seed. The sweep moves
one confirmed payment into the vault. Until then the bitcoin sits behind a single key that has
not been revealed, as quantum-resistant as any unused address.
"""
import argparse
import hashlib
import hmac
import json
import os
import time

from . import bip85 as _b
from . import home as _home
from . import versions as _versions
from .cli import add_version_arg, config_from_args, dump, head, kv, say, wrap
from .configs import DEFAULT, LATEST, get
from .errors import PqbError, VaultError
from .lock import Lock
from .vault import UNLOCK_PHRASE, SECOND_WITNESS_PHRASE, Vault

DEPOSIT = 'deposit.json'
# The least a vault may hold: Core's dust threshold for its output, (8-byte value + 3-byte length
# + the latest version's script + a 148-byte spending input) x 3 sat/B (14,565 sats today).
MIN_VAULT_SATS = (8 + 3 + get(DEFAULT).script['bytes'] + 148) * 3
DUST_P2WPKH = 294                   # a refund's change output must clear it
# The minimum plus the sweep's ~4.8 kvB fee at the automatic rate (about 14,500 sats on mainnet,
# where Slipstream's floor is 2 sat/vB today, x1.5).
SUGGESTED_PAYMENT_SATS = 40_000


# ---------------------------------------------------------------------------------- seeds
def add_seed_args(s, index_required=False, one_vault=True):
    s.add_argument('--bip85', metavar='FILE',
                   help='derive from your wallet root: a file (or "-" for stdin) holding its '
                        'mnemonic (BIP39, or Electrum with --seed-type electrum) or its ROOT '
                        'xprv. Never on the command line')
    if one_vault:
        s.add_argument('--bip85-words', metavar='FILE',
                       help='the 24 words a BIP85 device showed for child #--index (file or "-"), '
                            'for a hardware wallet that will not export its root')
        s.add_argument('--index', type=int, required=index_required,
                       help='which vault: BIP85 child number (0, 1, 2, ...)')
    s.add_argument('--passphrase', action='store_true',
                   help='prompt for the seed passphrase (or set $%s)' % _b.PASSPHRASE_ENV)
    s.add_argument('--seed-type', choices=['bip39', 'electrum'], default='bip39',
                   help='what kind of mnemonic --bip85 holds (default bip39); an xprv needs none')
    if one_vault:
        s.add_argument('--no-index-check', action='store_true',
                       help='create the vault even when the chain cannot be asked whether '
                            'this index was ever used (only if you are sure it never was)')


def _passphrase(a):
    if getattr(a, 'passphrase', False):
        import getpass
        return getpass.getpass('BIP39 passphrase: ')
    return None


def _need_network(a, doing):
    if not a.network:
        raise PqbError('%s needs --network (main, testnet4 or regtest): a '
                       'derived seed is bound to one network, so a regtest vault can never '
                       'share secrets with a mainnet one' % doing)
    return a.network


def child_from_args(a):
    """(child entropy, root fingerprint or None) from --bip85 / --bip85-words."""
    if a.bip85 and a.bip85_words:
        raise PqbError('give --bip85 or --bip85-words, not both')
    if a.index is None:
        raise PqbError('say which vault: --index N (0 for the first)')
    if a.bip85_words:
        return _b.seed_from_child_mnemonic(_b.read_secret(a.bip85_words)), None
    root = _b.root_from_text(_b.read_secret(a.bip85), _passphrase(a), a.seed_type)
    entropy, _words, _path = _b.child(root, a.index)
    return entropy, root.fingerprint()


def derived_seed(a, cfg, network=None):
    """(seed, origin) for `init` / `restore`, or (None, None) without --bip85*."""
    if not (getattr(a, 'bip85', None) or getattr(a, 'bip85_words', None)):
        return None, None
    network = network or _need_network(a, 'a derived vault')
    entropy, fp = child_from_args(a)
    seed = _b.vault_seed(entropy, cfg.tag, True, network, version=cfg.version)
    return seed, _b.origin(fp, a.index, _b.vault_path(a.index), cfg.tag, True, network,
                           version=cfg.version)


def check_index_unused(a, cfg, seed, network):
    """Refuse `init --bip85` on an index whose script was ever paid: it may be a spent vault whose
    secrets are partly public. `restore` is the way back to an old index."""
    lock = Lock.build(cfg, seed)
    try:
        chain = _chain(a, network)
        utxos = chain.utxos(lock.script)
        paid = chain.ever_paid(lock.script)
    except Exception as e:
        if network != 'regtest' and not getattr(a, 'no_index_check', False):
            raise PqbError(
                'cannot check whether index %d on %s was ever used (%s). A used index may be a '
                'withdrawn vault whose secrets are partly public. Check the connection, or give '
                'another chain backend (--esplora URL, --node URL), or pass --no-index-check if '
                'you are sure it never was.' % (a.index, network, str(e)[:80])) from None
        say('warning: could not check the chain for index %d (%s). If this index was ever '
            'used, do not fund it: `pqb vaults scan` lists the used ones.'
            % (a.index, str(e)[:80]))
        say('')
        return
    if utxos or paid:
        raise PqbError(
            'index %d already has a vault on %s (%s). A derived index is one vault for good: '
            'bring it back with `pqb restore --index %d`, or use a new index (`pqb '
            'vaults scan` shows which are free).'
            % (a.index, network, 'it holds bitcoin' if utxos else 'it was paid before, and holds '
               'nothing now: it may be spent', a.index))
    if paid is None:
        say('note: this node cannot tell whether index %d was ever used (that needs '
            '-blockfilterindex=1); it is empty now. Use a new index if in doubt.' % a.index)
        say('')


def chain_flags(a):
    """The chain options this command was given, to repeat in the next command pqb suggests.
    Only what was typed: the defaults (and a vault's own network) need no repeating."""
    from .node import DEFAULT_CONTAINER
    given = getattr(a, '_given', None) or {k: getattr(a, k, None)
                                           for k in ('esplora', 'node', 'network')}
    out = []
    if given.get('esplora'):
        out += ['--esplora', given['esplora']]
    elif given.get('node') and given['node'] != 'docker:' + DEFAULT_CONTAINER:
        out += ['--node', given['node']]
    if given.get('network'):
        out += ['--network', given['network']]
    return ' '.join(out) + (' ' if out else '')


# ---------------------------------------------------------------------------------- restore
def _chain(a, network):
    from .chain import open_chain
    chain = open_chain(a, network=network)
    got = chain.network()
    if got != network:
        raise PqbError('the chain backend is on %s, not %s' % (got, network))
    return chain


def _found(chain, spk):
    try:
        return chain.utxos(spk), None
    except Exception as e:                         # restoring must work offline too
        return None, str(e)[:120]


def vault_flag(path):
    """`--vault X ` for a suggested next command, or '' when X is the one pqb picks anyway."""
    if not path:
        return ''
    try:
        if os.path.abspath(path) == _home.default_vault() and not os.environ.get(_home.VAULT_ENV):
            return ''
    except PqbError:
        pass
    parent, name = os.path.split(os.path.abspath(path))
    return '--vault %s ' % (name if parent == _home.vaults_dir() else _home.shown(path))


def _home_vault_path(network, index):
    return os.path.join(_home.vaults_dir(), '%s-%d' % (network, index))


def cmd_restore(a):
    cfg = config_from_args(a)
    if getattr(a, 'bip85', None) or getattr(a, 'bip85_words', None):
        network = _need_network(a, 'restore')
        entropy, fp = child_from_args(a)
        out = _restore_index(a, cfg, network, entropy, fp, a.index,
                             a.vault or _home_vault_path(network, a.index), False)
        return dump(out) if a.json else 0
    network = a.network
    root = _home.root()
    fp = root.fingerprint()
    if a.index is not None:
        out = _restore_index(a, cfg, network, _b.child(root, a.index)[0], fp, a.index,
                             a.vault or _home_vault_path(network, a.index), True)
        return dump(out) if a.json else 0
    if a.vault:
        raise PqbError('--vault names one vault: give --index N too')
    return _restore_all(a, cfg, network, root, fp)


#: `pqb restore` stops looking after this many unused indices in a row.
RESTORE_GAP = 5


def _restore_all(a, cfg, network, root, fp):
    """Every index of the master seed the chain shows was used, into ~/.pqb/vaults."""
    try:
        chain = _chain(a, network)
    except PqbError as e:
        raise PqbError('cannot reach the chain to find your vaults (%s). Restore one without '
                       'it: `pqb restore --index N`' % str(e)[:80]) from None
    restored, here, gap, i = [], [], 0, 0
    while gap < RESTORE_GAP:
        entropy = _b.child(root, i)[0]
        seed = _b.vault_seed(entropy, cfg.tag, True, network, version=cfg.version)
        spk = Lock.build(cfg, seed).script
        dspk = bytes.fromhex(_deposit_for_seed(seed, network)['script_pubkey'])
        used = bool(chain.utxos(spk) or chain.ever_paid(spk) or chain.utxos(dspk) or
                    chain.ever_paid(dspk))
        gap = 0 if used else gap + 1
        if used:
            local = _home.find_index(fp, network, i)
            if local:
                here.append({'index': i, 'path': local})
            else:
                restored.append(_restore_index(a, cfg, network, entropy, fp, i,
                                               _home_vault_path(network, i), True))
        i += 1
    if a.json:
        return dump({'network': network, 'root_fingerprint': fp, 'restored': restored,
                     'already_here': here, 'checked': i})
    head('Restore from %s (%s)' % (_home.shown(_home.seed_path()), network))
    kv('checked', 'indices 0-%d (stops after %d unused in a row)' % (i - 1, RESTORE_GAP))
    kv('restored', len(restored))
    for h in here:
        kv('already here', '#%d in %s' % (h['index'], _home.shown(h['path'])))
    if not restored and not here:
        say('')
        say('  nothing on %s was ever paid from this seed' % network)
    return 0


def _restore_index(a, cfg, network, entropy, fp, index, path, from_home):
    """Rebuild vault #index into `path`, check it against the chain, and say what was found.
    Returns the JSON record; prints only without --json."""
    chain, chain_err = None, None
    try:
        chain = _chain(a, network)
    except PqbError as e:
        chain_err = str(e)[:120]
    seed = _b.vault_seed(entropy, cfg.tag, True, network, version=cfg.version)
    origin = _b.origin(fp, index, _b.vault_path(index), cfg.tag, True, network,
                       version=cfg.version)
    if from_home:
        origin['root'] = _home.HOME_ROOT
    if os.path.dirname(os.path.abspath(path)) == _home.vaults_dir():
        _home.ensure_dirs()
    v = Vault.init(path, cfg, seed=seed, origin=origin, restored=True)
    lock = v.lock
    out = {'path': v.path, 'script_sha256': lock.sha256, 'index': index, 'network': network,
           'real_puzzles': True, 'funding': None, 'utxos': None, 'deposit': None,
           'chain_error': chain_err, 'ever_paid': None, 'spent': False}
    utxos = None
    if chain is not None:
        utxos, out['chain_error'] = _found(chain, lock.script)
        out['ever_paid'] = chain.ever_paid(lock.script)
        if not utxos and out['ever_paid']:
            # paid once, holds nothing: it was withdrawn. Lock it for good.
            v.mark_spent_on_restore('the chain shows this script was paid and holds nothing now')
            out['spent'] = True
    out['utxos'] = utxos
    if utxos and len(utxos) == 1:
        u = utxos[0]
        rec = {'txid': u['txid'], 'vout': u['vout'], 'amount': u['value'], 'network': network,
               'confirmed': u['height'] > 0, 'restored': True}
        v.set_funding(rec)
        v.record('funded', txid=u['txid'], vout=u['vout'], amount=u['value'], network=network,
                 restored=True)
        out['funding'] = rec
    dep = deposit_info(v, network)
    # record it so later commands and the Electrum tab show it, and check it for a waiting payment
    if _read_deposit(v) is None:
        v._write(DEPOSIT, {'address': dep['address'], 'network': network,
                           'created': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
                           'restored': True})
    dutxos = None
    if chain is not None:
        dutxos, _e = _found(chain, bytes.fromhex(dep['script_pubkey']))
    out['deposit'] = {'address': dep['address'], 'utxos': dutxos}
    if a.json:
        return out
    head('Restored %s into %s' % (lock.sha256[:16], _home.shown(v.path)))
    kv('from', '%s, %s' % (origin['bip85_path'], 'master seed %s' % _home.shown(
        _home.seed_path()) if from_home else 'root %s' % (origin['root_fingerprint'] or
                                                          '(typed child words)')))
    kv('script', '%s, %s' % (cfg.label, network))
    if utxos is None:
        kv('on chain', 'not checked (%s)' % out['chain_error'])
    elif out['spent']:
        kv('on chain', 'WITHDRAWN: it was paid, and it is empty now. This vault is done; '
                       'pqb will never sign for it again.')
    elif not utxos:
        kv('on chain', 'empty%s' % (
            ', and never paid' if out['ever_paid'] is False else
            ': never funded, or already spent (this node cannot tell which: it needs '
            '-blockfilterindex=1, or use --esplora)'))
    elif len(utxos) == 1:
        kv('on chain', '%s sats at %s:%d' % (format(utxos[0]['value'], ','), utxos[0]['txid'],
                                             utxos[0]['vout']))
    else:
        kv('on chain', '%d outputs pay this script. A vault spends ONE; pqb recorded none '
                       'of them. Ask before you do anything else.' % len(utxos))
    dsats = sum(u['value'] for u in (out['deposit'] or {}).get('utxos') or [])
    kv('deposit address', '%s%s' % (out['deposit']['address'],
       ('   HOLDS %s sats: once unlocked (below), `pqb deposit` sweeps it into the vault'
        % format(dsats, ','))
       if dsats else '   (empty)' if out['deposit']['utxos'] is not None else ''))
    if out['spent']:
        return out
    head('Before anything signs')
    wrap('This copy cannot know whether the original ever sent a withdrawal: one may be waiting '
         'at a miner, invisible on chain. Until you attest that none was sent, pqb refuses '
         'to grind, sign, fund or broadcast from it.', '  ')
    say('')
    say('  pqb %s%srestore-unlock' % (chain_flags(a), vault_flag(v.path)))
    return out


def cmd_authorize_second_witness(a):
    v = Vault.open(a.vault)
    ex = v.lock.config.exposure
    head('Authorize a second witness')
    wrap('The last broadcast was refused, but its secrets reached the miner. A second witness '
         'reveals a second set: %s drops from Grover %s to %s for anyone holding both, below NIST '
         'Category 1. pqb allows this once per vault, and only after an explicit refusal.'
         % (v.lock.config.label, v.lock.config.security.get('grover_bits'),
            ex.get('second_broadcast_grover')), '  ')
    typed = a.attest
    if typed is None:
        say('')
        say('Type the following to continue, or anything else to abort:')
        say('    %s' % SECOND_WITNESS_PHRASE)
        try:
            typed = input('> ').strip().lower()
        except EOFError:
            typed = ''
    v.authorize_second_witness(a.refused_txid, typed)
    say('authorized: export a new grind (`pqb grind export`), grind, sign, verify, broadcast')
    return 0


def cmd_restore_unlock(a):
    v = Vault.open(a.vault)
    if not os.path.isfile(v.restored_path):
        say('%s is not a restored vault waiting for an attestation; nothing to do.' % v.path)
        return 0
    v.assert_not_broadcast('unlock it')
    evidence = {}
    if v.funding:
        try:
            chain = _chain(a, v.funding['network'])
            spent = chain.outspend(v.funding['txid'], v.funding['vout'])
        except PqbError as e:
            raise PqbError('cannot check the vault on chain (%s). pqb will not '
                           'unlock a restored vault without looking.' % e) from None
        if spent['spent']:
            raise PqbError('the vault is already spent on chain%s: a withdrawal WAS '
                           'sent. This vault is done; never sign another one for it.'
                           % (' by %s' % spent['txid'] if spent.get('txid') else ''))
        evidence['funding_unspent'] = True
    else:
        try:
            paid = _chain(a, (v.origin or {}).get('network')).ever_paid(v.lock.script)
        except PqbError:
            paid = None
        if paid:
            raise PqbError('this script was paid before and holds nothing now: it was '
                           'withdrawn. Never fund or sign for it again.')
        evidence['ever_paid'] = paid
        if paid is None:
            say('warning: the chain backend cannot tell whether this script was ever paid.')
    head('Unlock %s' % v.path)
    wrap('You are attesting that no copy of this vault -- on this computer or any other, from any '
         'backup -- ever sent a withdrawal, including one that never confirmed. If one did, a '
         'new withdrawal reveals a second set of secrets and the vault\'s quantum security is '
         'gone. If in doubt, wait: an unconfirmed withdrawal still pays its fee and can be mined '
         'at any time.', '  ')
    say('')
    typed = a.attest
    if typed is None:
        say('Type the following to continue, or anything else to stop:')
        say('    %s' % UNLOCK_PHRASE)
        try:
            typed = input('> ')
        except EOFError:
            typed = ''
    if typed.strip().lower() != UNLOCK_PHRASE:
        say('not unlocked')
        return 1
    v.unlock_restored(evidence)
    say('unlocked: this vault can grind, sign and broadcast again')
    return 0


def cmd_vaults(a):
    """`vaults scan`: which of your wallet's BIP85 vault indices hold bitcoin. Every construction
    version is checked unless --version names one: an index's seed differs per version."""
    if a.action == 'list':
        return cmd_list(a)
    network = _need_network(a, 'vaults scan')
    cfgs = ([config_from_args(a)] if getattr(a, 'version', None)
            else [get(a.config or DEFAULT, vid) for vid in reversed(_versions.ids())])
    if a.bip85_words:
        raise PqbError('scanning needs the root (--bip85): typed child words are one index')
    root = (_b.root_from_text(_b.read_secret(a.bip85), _passphrase(a), a.seed_type) if a.bip85
            else _home.root())
    chain = _chain(a, network)
    rows = []
    for i in range(a.start, a.start + a.count):
        entropy, _w, path = _b.child(root, i)
        for cfg in cfgs:
            seed = _b.vault_seed(entropy, cfg.tag, True, network, version=cfg.version)
            lock = Lock.build(cfg, seed)
            utxos, err = _found(chain, lock.script)
            paid = None if err else chain.ever_paid(lock.script)
            dep = _deposit_for_seed(seed, network)
            dutxos, _e = _found(chain, bytes.fromhex(dep['script_pubkey']))
            state = ('error' if err else 'funded' if utxos else 'spent' if paid else
                     'unused' if paid is False else 'empty')        # empty: unused, or spent
            rows.append({'index': i, 'version': cfg.version, 'path': path,
                         'script_sha256': lock.sha256, 'state': state,
                         'utxos': utxos, 'ever_paid': paid, 'deposit_address': dep['address'],
                         'deposit_utxos': dutxos, 'error': err})
    cfg = cfgs[0]
    if a.json:
        return dump({'root_fingerprint': root.fingerprint(), 'network': network,
                     'config': cfg.tag, 'versions': [c.version for c in cfgs],
                     'real_puzzles': True, 'vaults': rows})
    head('BIP85 vaults of root %s (%s, %s)' % (root.fingerprint(), cfg.tag, network))
    several = len(cfgs) > 1
    for r in rows:
        held = sum(u['value'] for u in r['utxos'] or [])
        dep = sum(u['value'] for u in r['deposit_utxos'] or [])
        name = ('#%d %s' % (r['index'], 'current' if r['version'] == LATEST else 'earlier')
                if several else '#%d' % r['index'])
        kv(name, '%s  %s%s' % (
            r['script_sha256'][:16], ('%s sats' % format(held, ',')) if held else
            ('error: ' + r['error']) if r['error'] else
            {'spent': 'used: withdrawn (never reuse)', 'unused': 'unused',
             'empty': 'empty (unused, or spent: this node cannot tell)'}[r['state']],
            ('   deposit address holds %s sats' % format(dep, ',')) if dep else ''))
    say('')
    say('  pqb %srestore %s--index N' % (chain_flags(a), '--bip85 - ' if a.bip85 else ''))
    return 0


# ---------------------------------------------------------------------------------- new, list
def cmd_new(a):
    """A new vault in ~/.pqb/vaults: the next unused BIP85 index of the master seed (made on the
    first run), or of a wallet root with --bip85."""
    from .cli import grind_estimate
    cfg = config_from_args(a)
    network = a.network
    created, from_home, fp = False, False, None
    if a.bip85_words:
        if a.index is None:
            raise PqbError('typed child words are one index: say which with --index N')
        entropy = _b.seed_from_child_mnemonic(_b.read_secret(a.bip85_words))
        index = a.index
    else:
        if a.bip85:
            root = _b.root_from_text(_b.read_secret(a.bip85), _passphrase(a), a.seed_type)
        else:
            created, from_home = _home.ensure_seed(), True
            root = _home.root()
        fp = root.fingerprint()
        index = a.index if a.index is not None else _home.next_index(fp, network)
        entropy = _b.child(root, index)[0]
        local = _home.find_index(fp, network, index)
        if local:
            raise PqbError('index %d on %s is already the vault in %s' % (index, network,
                                                                          _home.shown(local)))
    a.index = index
    if a.vault and a.name:
        raise PqbError('give a NAME or --vault, not both')
    path = a.vault or os.path.join(_home.vaults_dir(),
                                   _home.check_name(a.name or '%s-%d' % (network, index)))
    if Vault.exists(path):
        raise PqbError('%s already holds a vault: pick another name' % _home.shown(path))
    seed = _b.vault_seed(entropy, cfg.tag, True, network, version=cfg.version)
    origin = _b.origin(fp, index, _b.vault_path(index), cfg.tag, True, network,
                       version=cfg.version)
    if from_home:
        origin['root'] = _home.HOME_ROOT
    check_index_unused(a, cfg, seed, network)
    if os.path.dirname(os.path.abspath(path)) == _home.vaults_dir():
        _home.ensure_dirs()
    v = Vault.init(path, cfg, seed=seed, origin=origin)
    if os.path.dirname(os.path.abspath(v.path)) == _home.vaults_dir():
        _home.set_current(os.path.basename(v.path))     # plain `pqb deposit` / `spend` use it
    if a.json:
        return dump({'path': v.path, 'name': os.path.basename(v.path), 'network': network,
                     'index': index, 'root_fingerprint': fp, 'script_sha256': v.lock.sha256,
                     'seed_file': _home.seed_path() if from_home else None,
                     'seed_file_created': created})
    head('New vault %s' % os.path.basename(v.path))
    kv('folder', _home.shown(v.path))
    kv('network', network)
    whose = ('your master seed' if from_home else 'your wallet (root %s)' % fp if fp else
             'the typed child words')
    kv('seed', 'BIP85 #%d of %s' % (index, whose))
    kv('script', '%s, %s bytes, sha256 %s' % (cfg.label, format(len(v.lock.script), ','),
                                              v.lock.sha256[:16]))
    est = grind_estimate(v.lock)
    if est:
        kv('spending it', 'about $%.0f of rented GPU time, typically 10-30 minutes' % est[0])
    if from_home:
        head('Back up %s%s' % (_home.shown(_home.seed_path()), ' (created now)' if created
                               else ''))
        wrap('One line of hex. It recovers every vault `pqb new` makes (`pqb restore`), and '
             'anyone who has it can spend them. Keep a copy offline.', '  ')
    else:
        head('Backup')
        wrap('Your wallet\'s recovery phrase recovers this vault (`pqb restore --bip85 - '
             '--index %d`).' % index, '  ')
    say('')
    wrap('Once a withdrawal has started, keep the vault folder too: its journal is the record '
         'that one was sent, which a restored copy cannot know.', '  ')
    if network == 'main':
        head('Mainnet')
        wrap('This vault is for real bitcoin. pqb is unaudited research code: deposit only an '
             'amount you can lose. `pqb new --testnet` makes a testnet4 vault to practise on.',
             '  ')
    head('Next')
    say('  pqb %sdeposit' % vault_flag(v.path))
    return 0


def cmd_list(a):
    """The vaults in ~/.pqb/vaults, from their files alone: no seed is read, nothing goes
    online."""
    want = (getattr(a, '_given', None) or {}).get('network')
    rows = [dict(_home.summary(os.path.join(_home.vaults_dir(), n)), name=n)
            for n in _home.names()]
    rows = [r for r in rows if not want or r['network'] == want]
    if a.json:
        return dump({'home': _home.home(), 'vaults': rows})
    head('Vaults in %s' % _home.shown(_home.vaults_dir()))
    if not rows:
        say('  none yet: `pqb new --testnet` (or without --testnet, for mainnet)')
    cur = _home.current()
    for r in rows:
        kv(r['name'], '%-9s %s%s%s' % (r['network'] or '?', r['state'],
                                       ', %s sats' % format(r['amount'], ',') if r['amount']
                                       else '',
                                       '   <- the default' if r['name'] == cur else ''))
    if cur and len(rows) > 1:
        say('')
        say('  Commands use %s unless --vault NAME says otherwise.' % cur)
    return 0


# ---------------------------------------------------------------------------------- deposit
def _curve():
    from . import _research  # noqa: F401
    from test_framework.crypto import secp256k1
    return secp256k1


def _deposit_key(seed):
    n = _curve().GE.ORDER
    d = hmac.new(seed, b'pqb/deposit-key/v1', hashlib.sha512).digest()
    return int.from_bytes(d[:32], 'big') % (n - 1) + 1


def _p2wpkh(pub, network):
    from .address import HRP, _BECH32, _bech32_encode, _convertbits
    h = _b.hash160(pub)
    return _bech32_encode(HRP[network], [0] + _convertbits(h, 8, 5, True), _BECH32), h


def _deposit_for_seed(seed, network):
    sec = _curve()
    k = _deposit_key(seed)
    p = k * sec.G
    pub = bytes([2 + (int(p.y) & 1)]) + int(p.x).to_bytes(32, 'big')
    addr, h = _p2wpkh(pub, network)
    return {'address': addr, 'script_pubkey': '0014' + h.hex(), 'pubkey': pub.hex(),
            'network': network}


def deposit_summary(v):
    """The vault's deposit address and its script hashes, so a wallet can watch it. Derived from
    the seed, not deposit.json, which a restored vault may not have."""
    net = (v.origin or {}).get('network') or (_read_deposit(v) or {}).get('network') \
        or (v.funding or {}).get('network')
    if not net or v.lock.seed is None:
        return None
    from .address import electrum_scripthash
    dep = _deposit_for_seed(v.lock.seed, net)
    spk = bytes.fromhex(dep['script_pubkey'])
    return {'address': dep['address'], 'network': dep['network'],
            'script_pubkey': dep['script_pubkey'], 'electrum_scripthash': electrum_scripthash(spk),
            'min_sats': MIN_VAULT_SATS}


def deposit_info(v, network):
    if v.lock.seed is None:
        raise PqbError('the frozen research artefact has a public seed: no deposit address')
    return _deposit_for_seed(v.lock.seed, network)


def _deposit_network(a, v):
    o = v.origin or {}
    stored = _read_deposit(v)
    net = a.network or o.get('network') or (stored or {}).get('network') or \
        (v.funding or {}).get('network')
    if not net:
        raise PqbError('say which network the deposit address is for: --network')
    if o.get('network') and net != o['network']:
        raise PqbError('this vault is derived for %s, not %s' % (o['network'], net))
    return net


def _read_deposit(v):
    return v._read(DEPOSIT)


class _LegacyLock:
    """What the deposit commands need from a lock: its seed and its name. No script."""
    def __init__(self, seed, sha256):
        self.seed, self.sha256 = seed, sha256


class LegacyDepositVault(Vault):
    """A vault whose lock.json predates construction versions, opened for its deposit address
    only. The deposit key derives from the seed alone, so `deposit address | status | refund`
    work without rebuilding the locking script; nothing here can build, sign or grind for the
    vault script. `funding` is the journal's last `funded` event, or a stand-in when only the
    SPENT-DO-NOT-REUSE marker survives: either means the vault took its one payment."""
    legacy = True

    @classmethod
    def open(cls, path):
        from .lock import read_seed
        path = os.path.abspath(path)
        with open(os.path.join(path, 'lock.json')) as f:
            rec = json.load(f)
        if rec.get('reproduces_published_artefact'):
            raise PqbError('the frozen research artefact has a public seed: no deposit address')
        seed = read_seed(path)
        if seed is None:
            raise VaultError(
                'no seed for the lock in %s: no seed.key there, and neither $PQB_SEED nor '
                '$PQB_SEED_FILE names one. Put the seed back (or point $PQB_SEED_FILE at it).'
                % path)
        return cls(path, _LegacyLock(seed, rec.get('script_sha256') or ''))

    @property
    def funding(self):
        funded = [r for r in self.journal() if r.get('event') == 'funded']
        if funded:
            return funded[-1]
        if os.path.isfile(self.marker_path):
            return {'event': 'funded', 'note': 'inferred from the SPENT-DO-NOT-REUSE marker'}
        return None


def _open_for_deposit(path):
    """The vault, or for a pre-version lock.json the deposit-only view of it."""
    from .lock import is_legacy_record
    lp = os.path.join(path, 'lock.json')
    if os.path.isfile(lp):
        with open(lp) as f:
            rec = json.load(f)
        if is_legacy_record(rec):
            return LegacyDepositVault.open(path)
    return Vault.open(path)


def cmd_deposit(a):
    v = _open_for_deposit(a.vault)
    if getattr(v, 'legacy', False) and a.action == 'sweep':
        raise PqbError('this vault\'s lock.json was made by an earlier pqb release, so this pqb '
                       'cannot rebuild its script to sweep into it. `deposit address | status | '
                       'refund` still work; sweep with the pqb release that created the vault.')
    network = _deposit_network(a, v)
    dep = deposit_info(v, network)
    if a.action is None:
        return _deposit_flow(a, v, dep, network)
    if a.action == 'address':
        return _deposit_address(a, v, dep)
    chain = _chain(a, network)
    spk = bytes.fromhex(dep['script_pubkey'])
    if a.action == 'status':
        utxos = chain.utxos(spk)
        out = dict(dep, confirmed_sats=sum(u['value'] for u in utxos if u['height'] > 0),
                   pending_sats=sum(u['value'] for u in utxos if u['height'] <= 0),
                   utxos=utxos, vault_funded=v.funding is not None)
        out.pop('pubkey', None)
        return dump(out) if a.json else _say_status(out)
    if a.action == 'sweep':
        return _sweep(a, v, dep, chain, network)
    if a.action == 'refund':
        return _refund(a, v, dep, chain, network)
    raise PqbError('deposit address | status | sweep | refund')


def _deposit_flow(a, v, dep, network):
    """`pqb deposit`: the address and its QR code, then wait for the payment to confirm and
    sweep it into the vault. Interrupted, it picks up where it was."""
    if getattr(v, 'legacy', False):
        raise PqbError('this vault\'s lock.json was made by an earlier pqb release: use '
                       '`deposit address | status | refund`')
    if v.funding:
        say('%s is already funded (%s sats): a vault takes one payment.'
            % (_home.shown(v.path), format(int(v.funding.get('amount') or 0), ',')))
        say('  pqb %sspend --to ADDRESS' % vault_flag(v.path))
        return 0
    if a.json:
        raise PqbError('`deposit` waits and prompts; with --json use `deposit address`, '
                       '`status` and `sweep`')
    _deposit_address(a, v, dep, flow=True)
    a.wait = a.wait or 60 * 24 * 365          # until it confirms: Ctrl-C stops, a rerun resumes
    return _sweep(a, v, dep, _chain(a, network), network)      # its last lines say what's next


def _deposit_address(a, v, dep, flow=False):
    if _read_deposit(v) is None:
        v._write(DEPOSIT, {'address': dep['address'], 'network': dep['network'],
                           'created': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())})
        v.record('deposit-address', address=dep['address'], network=dep['network'])
    if a.json:
        return dump({'address': dep['address'], 'network': dep['network'],
                     'bip21': bip21(dep['address'], a.amount),
                     'min_sats': MIN_VAULT_SATS, 'min_sats_after_sweep_fee': MIN_VAULT_SATS,
                     'suggested_min_payment_sats': SUGGESTED_PAYMENT_SATS,
                     'vault_funded': v.funding is not None})
    uri = bip21(dep['address'], a.amount)
    head('Deposit address for %s' % v.lock.sha256[:16])
    say('')
    say('  %s' % dep['address'])
    say('')
    if not getattr(a, 'no_qr', False):
        from . import qr
        say(qr.terminal(uri))
        say('')
        say('  %s' % uri)
        say('')
    wrap('Any wallet can pay this ordinary %s address. Send ONE payment of at least %s sats: '
         'moving it into the vault pays a fee, and the vault must keep at least %s sats. %s '
         'A vault takes one payment; `pqb deposit refund --to ADDRESS` returns any others.'
         % ({'main': 'mainnet'}.get(dep['network'], dep['network']),
            format(SUGGESTED_PAYMENT_SATS, ','), format(MIN_VAULT_SATS, ','),
            'Once it has a confirmation, pqb moves it into the vault. Ctrl-C stops waiting; '
            '`pqb deposit` again picks up from there.' if flow else
            'Once it has a confirmation, `pqb deposit` moves it into the vault.'),
         '  ')
    return 0


def bip21(address, sats=None):
    """A BIP21 payment URI: what a phone wallet reads from the QR code."""
    if not sats:
        return 'bitcoin:' + address
    return 'bitcoin:%s?amount=%s' % (address, ('%d.%08d' % divmod(sats, 100000000)).rstrip('0')
                                     .rstrip('.'))


def _say_status(out):
    head('Deposit address %s' % out['address'])
    kv('confirmed', '%s sats' % format(out['confirmed_sats'], ','))
    kv('unconfirmed', '%s sats' % format(out['pending_sats'], ','))
    kv('vault', 'funded' if out['vault_funded'] else 'not funded yet')
    return 0


def _sign_p2wpkh(tx, i, k, pub, amount):
    from . import _research  # noqa: F401
    from test_framework.key import ECKey
    from test_framework.script import SIGHASH_ALL, SegwitV0SignatureHash
    h = _b.hash160(pub)
    script_code = bytes.fromhex('76a914') + h + bytes.fromhex('88ac')
    key = ECKey()
    key.set(k.to_bytes(32, 'big'), True)
    # RFC 6979: the vendored signer otherwise draws the nonce from Python's `random`
    sig = key.sign_ecdsa(SegwitV0SignatureHash(script_code, tx, i, SIGHASH_ALL, amount),
                         rfc6979=True)
    return [sig + bytes([SIGHASH_ALL]), pub]


def build_spend_of_deposit(seed, utxos, out_spk, fee_for_vsize, amount=None, change_spk=None):
    """A signed transaction spending every deposit output in `utxos` to `out_spk`, or, with
    `amount`, exactly `amount` sats to `out_spk` and the rest to `change_spk`.
    `fee_for_vsize(vsize)` -> fee in sats. Final sequence (no RBF) and segwit inputs, so the
    txid the vault records cannot change."""
    from . import _research  # noqa: F401
    from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut
    k = _deposit_key(seed)
    sec = _curve()
    p = k * sec.G
    pub = bytes([2 + (int(p.y) & 1)]) + int(p.x).to_bytes(32, 'big')
    total = sum(u['value'] for u in utxos)

    def build(fee):
        tx = CTransaction()
        tx.version = 2
        tx.vin = [CTxIn(COutPoint(int(u['txid'], 16), u['vout']), b'', 0xffffffff)
                  for u in utxos]
        tx.vout = ([CTxOut(total - fee, out_spk)] if amount is None else
                   [CTxOut(amount, out_spk), CTxOut(total - amount - fee, change_spk)])
        tx.wit.vtxinwit = []
        for i, u in enumerate(utxos):
            w = CTxInWitness()
            w.scriptWitness.stack = _sign_p2wpkh(tx, i, k, pub, u['value'])
            tx.wit.vtxinwit.append(w)
        return tx
    # signature length varies by a byte, so settle the fee on the size actually signed
    fee = fee_for_vsize(build(0).get_vsize() + len(utxos))
    for _ in range(4):
        if fee + (amount or 0) + (DUST_P2WPKH if amount else 0) > total:
            raise PqbError('the deposit (%s sats) does not cover the fee (%s sats)%s'
                           % (format(total, ','), format(fee, ','),
                              ' plus %s sats and change' % format(amount, ',') if amount else ''))
        tx = build(fee)
        need = fee_for_vsize(tx.get_vsize())
        if fee >= need:
            return tx, fee
        fee = need
    raise PqbError('could not settle the sweep fee')


def _fee_fn(a, chain, network):
    from .broadcast import SLIPSTREAM_API, Slipstream, auto_fee
    if a.fee_sats is not None:
        return lambda vsize: int(a.fee_sats)
    ss = Slipstream(network) if network in SLIPSTREAM_API else None
    return lambda vsize: auto_fee(vsize, chain, ss)[0]


def _sweep(a, v, dep, chain, network):
    spk = bytes.fromhex(dep['script_pubkey'])
    deadline = time.time() + (a.wait * 60 if a.wait else 0)
    said = None
    while True:
        utxos = chain.utxos(spk)
        ready = [u for u in utxos if u['height'] > 0]
        if ready or time.time() >= deadline:
            break
        if said != len(utxos):                     # once per change, not every 30 s
            say('%s waiting for a confirmed payment to %s (%d unconfirmed)...'
                % (time.strftime('%H:%M:%S'), dep['address'], len(utxos)))
            said = len(utxos)
        time.sleep(30)
    if v.funding:
        if ready:
            raise PqbError('this vault is already funded; a vault takes one payment. Return '
                           'the %d payment(s) at the deposit address: `pqb deposit refund '
                           '--to ADDRESS`' % len(ready))
        say('already funded; nothing to sweep')
        return 0
    if not ready:
        pending = [u for u in utxos if u['height'] <= 0]
        if a.json:
            return dump({'swept': False, 'pending_sats': sum(u['value'] for u in pending),
                         'address': dep['address']})
        say('nothing to sweep yet%s. Pay %s, then run this again once it has a confirmation.'
            % (' (%d unconfirmed payment(s))' % len(pending) if pending else '', dep['address']))
        return 3
    # a vault is funded once: the first confirmed payment (the largest, if a block holds several)
    first = sorted(ready, key=lambda u: (u['height'], -u['value'], u['txid'], u['vout']))[0]
    tx, fee = build_spend_of_deposit(v.lock.seed, [first], v.lock.script,
                                     _fee_fn(a, chain, network))
    amount = first['value'] - fee
    if amount < MIN_VAULT_SATS:
        raise PqbError('after the sweep fee (%s sats) the vault would hold %s sats, under the '
                       '%s dust threshold of its output. Refund it: `pqb '
                       'deposit refund --to ADDRESS`' % (format(fee, ','), format(amount, ','),
                                                         format(MIN_VAULT_SATS, ',')))
    from .broadcast import write_tx
    raw = tx.serialize_with_witness().hex()
    path = write_tx(os.path.join(v.path, 'outbox'), 'deposit-sweep-%s.hex' % tx.txid_hex, raw)
    v.record('deposit-sweep-signed', txid=tx.txid_hex, deposit_txid=first['txid'],
             deposit_vout=first['vout'], fee=fee)
    head('Sweeping the deposit into the vault')
    kv('deposit', '%s sats at %s:%d' % (format(first['value'], ','), first['txid'],
                                        first['vout']))
    kv('sweep fee', '%s sats (%.2f sat/vB)' % (format(fee, ','), fee / float(tx.get_vsize())))
    kv('vault receives', '%s sats' % format(amount, ','))
    if len(ready) > 1:
        kv('left behind', '%d later payment(s): `pqb deposit refund --to ADDRESS`'
           % (len(ready) - 1))
    # the rest is `fund --import`
    from .cli import cmd_fund
    b = argparse.Namespace(**vars(a))
    b.request, b.import_tx, b.amount, b.feerate = None, path, None, None
    b._from_sweep = True
    return cmd_fund(b)


def _refund(a, v, dep, chain, network):
    from .address import to_script
    if not a.to:
        raise PqbError('refund needs --to ADDRESS')
    out_spk = to_script(a.to, network)
    utxos = [u for u in chain.utxos(bytes.fromhex(dep['script_pubkey'])) if u['height'] > 0]
    if not utxos:
        say('no confirmed payments at %s' % dep['address'])
        return 0
    if not v.funding and not a.yes:
        raise PqbError('the vault is not funded yet: `pqb deposit` would move the first payment '
                       'into it. Refund anyway with --yes')

    def fee(vsize):
        r = chain.fee_rate(2) or 2.0
        return int(-(-vsize * max(r, 1.0) // 1))
    # --amount sends just that much and returns the change to this deposit address
    tx, fee_paid = build_spend_of_deposit(v.lock.seed, utxos, out_spk,
                                          (lambda vs: int(a.fee_sats)) if a.fee_sats else fee,
                                          a.amount, bytes.fromhex(dep['script_pubkey']))
    sent = a.amount or sum(u['value'] for u in utxos) - fee_paid
    if not a.json and network == 'main':        # what is about to go, before the confirmation
        kv('refund', '%s sats to %s' % (format(sent, ','), a.to))
        kv('fee', '%s sats' % format(fee_paid, ','))
    from .cli import _mainnet_gate
    _mainnet_gate(a, network, 'refund a deposit on mainnet')
    raw = tx.serialize_with_witness().hex()
    txid = chain.broadcast(raw)                 # an ordinary transaction: any node relays it
    v.record('deposit-refunded', txid=tx.txid_hex, to=a.to, amount=sent, fee=fee_paid)
    if a.json:
        return dump({'txid': txid or tx.txid_hex, 'fee': fee_paid})
    kv('refunded', '%s sats to %s, txid %s' % (format(sent, ','), a.to, txid or tx.txid_hex))
    if a.amount:
        kv('change', '%s sats back to %s' % (format(tx.vout[1].nValue, ','), dep['address']))
    return 0


# ---------------------------------------------------------------------------------- parser
def add_start_parsers(sub):
    """new, list and deposit: the commands a first run uses, listed first in --help."""
    s = sub.add_parser('new', help='make a vault: the next one from your master seed '
                                   '(~/.pqb/seed, created on the first run)')
    s.add_argument('name', nargs='?', help='its name in ~/.pqb/vaults (default NETWORK-INDEX, '
                                           'e.g. testnet4-0)')
    add_version_arg(s)
    add_seed_args(s)
    s.set_defaults(func=cmd_new, config=None)

    s = sub.add_parser('list', help='the vaults in ~/.pqb/vaults (offline)')
    s.set_defaults(func=cmd_list)

    s = sub.add_parser('deposit', help='an ordinary address any wallet can pay, swept into the '
                                       'vault. Alone: show it, wait, sweep')
    s.add_argument('action', nargs='?', choices=['address', 'status', 'sweep', 'refund'],
                   help='one step only (default: all of address, wait and sweep)')
    s.add_argument('--wait', type=int, metavar='MIN', default=0,
                   help='sweep: wait up to MIN minutes for a confirmed payment (without a step: '
                        'until it comes)')
    s.add_argument('--fee-sats', type=int, help='the sweep / refund fee (default: automatic)')
    s.add_argument('--via', choices=['generateblock', 'node', 'slipstream', 'file'],
                   help='sweep: how it reaches a miner (default: Slipstream, or generateblock '
                        'on regtest)')
    s.add_argument('--to', metavar='ADDRESS', help='refund: where to send the bitcoin')
    s.add_argument('--yes', action='store_true', help='refund even before the vault is funded')
    s.add_argument('--amount', type=int, metavar='SATS',
                   help='address: put SATS in the QR code\'s payment request. refund: send only '
                        'SATS to --to; the change stays at the deposit address')
    s.add_argument('--no-qr', action='store_true', help='address: do not draw the QR code')
    s.set_defaults(func=cmd_deposit)


def add_parsers(sub):
    s = sub.add_parser('restore', help='rebuild your vaults from ~/.pqb/seed (or one from a '
                                       'wallet mnemonic with --bip85 and --index)')
    s.add_argument('config', nargs='?', help='default %s' % DEFAULT)
    add_version_arg(s)
    add_seed_args(s)
    s.set_defaults(func=cmd_restore)

    s = sub.add_parser('restore-unlock', help='attest that a restored vault never sent a '
                                              'withdrawal, so it may sign again')
    s.add_argument('--attest', metavar='PHRASE', help='the attestation phrase, for scripts: "%s"'
                   % UNLOCK_PHRASE)
    s.set_defaults(func=cmd_restore_unlock)

    s = sub.add_parser('authorize-second-witness',
                       help='after a miner REFUSED the broadcast witness, allow one more (costs '
                            'security: a second set of secrets is revealed)')
    s.add_argument('--refused-txid', required=True, metavar='TXID')
    s.add_argument('--attest', metavar='PHRASE', help='for scripts: "%s"'
                   % SECOND_WITNESS_PHRASE)
    s.set_defaults(func=cmd_authorize_second_witness)

    s = sub.add_parser('vaults', help='list the local vaults, or `scan` the chain for the ones '
                                      'your seed made')
    s.add_argument('action', nargs='?', choices=['list', 'scan'], default='list')
    s.add_argument('config', nargs='?', help='default %s' % DEFAULT)
    add_version_arg(s)
    s.add_argument('--start', type=int, default=0, help='first vault number (default 0)')
    s.add_argument('--count', type=int, default=10, help='how many to check (default 10)')
    add_seed_args(s, one_vault=False)
    s.set_defaults(bip85_words=None, index=None)
    s.set_defaults(func=cmd_vaults)
