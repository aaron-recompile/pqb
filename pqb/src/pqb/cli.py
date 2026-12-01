"""The pqb command line.

The short path: `new` -> `deposit` -> `spend`. Underneath, verbs follow the life of a vault:
init -> address -> fund -> grind -> sign -> check -> verify -> broadcast, plus inspect, cost,
configs, rules, regress, doctor and node. `cloud` runs the grind on rented GPUs.
"""
import argparse
import json
import os
import shutil
import sys
import textwrap
import time

from . import cost as _cost
from . import explain as _explain
from . import grind as _grind
from . import oracle as _oracle
from . import rules as _rules
from . import versions as _versions
from .configs import DEFAULT, LATEST, all_configs, assumptions, get
from .errors import PqbError
from .lock import Lock, read_seed_file
from .node import DEFAULT_CONTAINER, Node
from .spend import Spend, default_outputs
from .vault import Vault

DEFAULT_FEE_SATS = 8000
CHAIN_FEE_SAT_VB = 1.0         # `pqb cost` prices the chain footprint at this rate
W = 96


def say(*a):
    print(*a, flush=True)       # flushed: watch --follow is often piped or logged


def head(text):
    say('')
    say(text)
    say('-' * min(W, max(8, len(text))))


def wrap(text, indent=''):
    for line in textwrap.wrap(text, W - len(indent)):
        say(indent + line)


def kv(k, v, indent='  '):
    say('%s%-22s %s' % (indent, k, v))


def bullet(text, mark='*'):
    for i, line in enumerate(textwrap.wrap(text, W - 4)):
        say('  %s %s' % (mark if i == 0 else ' ', line))


def dump(obj):
    say(json.dumps(obj, indent=1, sort_keys=True, default=str))


def add_version_arg(s):
    """`--version`: which construction version to build (default: the latest). Kept for
    rebuilding older scripts, and hidden from --help: user-facing text presents one PQB."""
    s.add_argument('--version', metavar='VER', choices=_versions.ids(), help=argparse.SUPPRESS)


def config_from_args(a):
    """The Config the positional `config` and `--version` name: latest PQB by default."""
    return get(getattr(a, 'config', None) or DEFAULT, getattr(a, 'version', None))


def _reject_reason(e):
    """The interesting part of a bitcoind rejection: which opcode said no."""
    msg = ' '.join(str(e).split())
    i = msg.find('Script failed an ')
    if i < 0:
        return msg[:88]
    op = msg[i + len('Script failed an '):]
    return op.split(' operation')[0] + ' failed'


#: What the default fleet has cost, measured over five mainnet-fleet runs (Nov 2026): $0.33-0.35
#: per RTX 4090-hour of work, plus about $0.37 of start-up per run (boot and build, ~2.5 min a
#: box). Only for the rough figure `init` prints; `pqb cloud plan` prices the live market.
TYPICAL_USD_PER_4090_H = 0.35
TYPICAL_STARTUP_USD = 0.37


def grind_estimate(lock, from_stage=0, coverage=0.0):
    """(typical USD, RTX 4090-hours) of the grind from `from_stage` on, or None for a script
    the cloud model does not describe."""
    if lock.puzzles_elided:
        return None
    try:
        from . import fleet as _fleet
        h = _fleet.expected_hours(_fleet.stage_models(lock), from_stage, coverage)
    except Exception:
        return None
    return h * TYPICAL_USD_PER_4090_H + TYPICAL_STARTUP_USD, h


def note_real_puzzles(lock):
    if lock.puzzles_elided:
        return
    head('Spending needs the grind')
    wrap('Each of the %d stages needs a hash-to-DER solution at p = 2^-46 (`pqb cloud grind` finds '
         'them on rented GPUs). Until you have one for every stage, Bitcoin Core rejects the '
         'spend with "Non-canonical DER signature" -- which is the puzzle doing its job.'
         % len(lock.config.stages))
    say('')
    est = grind_estimate(lock)
    if est:
        kv('grind', 'about $%.0f (%.0f RTX 4090-hours); five measured runs cost $1.06-$3.79, '
           'mean $1.98' % est)
        kv('', 'Typically 10-30 minutes on the default fleet. `pqb cloud plan` prices it live.')
    else:                             # a row the cloud model does not describe
        kv('grind', '%.1f GPU-hours, about $%.2f (published: RTX 4070 SUPER hours at 4090 '
           'rates)' % (lock.config.cost['gpu_hours'], lock.config.cost['grind_usd']))
    say('  pqb spend --to ADDRESS        rents GPUs, signs, broadcasts')


def warn_elided(lock):
    if not lock.puzzles_elided:
        return
    head('THE PUZZLE STAGES IN THIS SCRIPT ARE ELIDED')
    wrap('The %d hash-to-DER puzzle stages are stubbed out with opcodes of identical count, byte '
         'count and net stack effect. The script is therefore the right size and shape, and '
         'Bitcoin Core accepts it, but the anti-replay puzzle is absent: a published spend could '
         'be replayed with different table entries. Everything else in the script is real. '
         'pqb never builds such a script for a vault (it is a research artefact or a test-suite '
         'rehearsal), and will only fund one on regtest.' % len(lock.elided_sites))


def cmd_configs(a):
    shown = all_configs()
    if a.json:
        return dump([c.as_dict() for c in shown])
    shown = [c for c in shown if c.is_latest]       # the text presents the one current PQB
    head('The published construction')
    say(_cost.render_table(_cost.rows_for(shown, CHAIN_FEE_SAT_VB)))
    wrap('grind $ and total $ are the research cost model\'s, with chain fees at %g sat/vB. On '
         'rented GPUs the grind costs about $3 (8 RTX 4090-hours).' % CHAIN_FEE_SAT_VB)
    for c in shown:
        say('')
        say('%s  %s' % (c.label, c.role))
        wrap(c.why, '    ')
        kv('NULLFAIL dependence', 'yes -- cheaper' if c.nullfail_dependence else 'no -- safer',
           '    ')
        kv('after a 2nd witness', 'Grover %.2f (from %.2f) -- broadcast once'
           % (c.exposure['second_broadcast_grover'], c.security['grover_bits']), '    ')
    say('')
    wrap('Core-accepted at full scale, at NIST Category 1 (Grover >= 64), with no trusted setup. '
         'pqb ships this one construction and nothing else: there is no row to pick and no '
         'parameter to turn. `pqb cost` prints every number and where it came from.')
    return 0


def cmd_cost(a):
    tags = [config_from_args(a).id]
    if a.json:
        return dump({t: {'published': _cost.published(t),
                         'live': _cost.live(t) if a.live else None} for t in tags})
    head('Assumptions behind every number below')
    asm = assumptions()
    fee = CHAIN_FEE_SAT_VB if a.feerate is None else a.feerate
    price = asm['btc_usd'] if a.btc_usd is None else a.btc_usd
    kv('fee rate', '%g sat/vB' % fee)
    kv('bitcoin price', '$%s' % format(int(price), ','))
    kv('GPU rental', '$%.2f per GPU-hour' % asm['usd_per_gpu_hour'])
    kv('GPU unit', 'RTX 4070 SUPER hours')
    wrap(asm['gpu'], '  ')
    for t in tags:
        c = get(t)
        head('%s -- %s' % (c.label, c.role))
        s, k, e = c.security, c.cost, c.exposure
        if s:
            kv('security', '2^%.3f classical / Grover %.3f bits (%s)'
               % (s['sec_bits'], s['grover_bits'],
                  'NIST Category 1' if s['nist_category_1'] else 'BELOW Category 1'))
            kv('DER trials', '2^%.3f' % s['der_trials_log2'])
        if k:
            kv('grind, rented GPUs', 'about $3 (8 RTX 4090-hours); five runs cost $1.06-$3.79, '
               'mean $1.98')
            kv('grind, research model',
               '%.2f GPU-hours = $%.2f' % (k['gpu_hours'], k['grind_usd']))
            r = _cost.repriced(t, fee, price)
            if r is not None:
                kv('chain footprint', '%s vB = $%.2f  (funding tx + spend tx)'
                   % (format(r['chain_vb'], ','), r['chain_usd']))
                kv('TOTAL', '$%.2f  (research-model grind + chain)' % r['total_usd'])
            kv('source', _cost.source_text(k['source']))
            if k.get('live_vs_published_pct') is not None:
                kv('live model agrees to', '%.3f%%' % k['live_vs_published_pct'])
            if k.get('menu_blind_gpu_hours'):
                kv('if the grinder gets', '%.0f GPU-hours = $%.2f  (%.0fx)'
                   % (k['menu_blind_gpu_hours'],
                      k['menu_blind_gpu_hours'] * asm['usd_per_gpu_hour'],
                      k['menu_blind_factor']))
                say('  %-22s one menu point instead of all of them' % 'no menu:')
        if e:
            head('  exposure -- what each accident costs')
            kv('a second witness', 'Grover %.2f  (-%.2f)  <- theorem: never do this'
               % (e['second_broadcast_grover'], s['grover_bits'] - e['second_broadcast_grover']))
            kv('one extra preimage', 'Grover %.2f  (-%.2f)'
               % (e['one_extra_preimage_grover'],
                  s['grover_bits'] - e['one_extra_preimage_grover']))
            kv('menu points disclosed', 'Grover %.2f  (-%.2f)  if the grinder both breaks the '
               'discrete log and sees your spend'
               % (e['menu_disclosed_grover'], s['grover_bits'] - e['menu_disclosed_grover']))
        if a.live:
            head('  live model, re-run now')
            lv = _cost.live(t)
            if not lv.get('available'):
                say('  ' + lv['reason'])
            else:
                kv('grind', '%.3f GPU-h (x%.4f sighash-position correction applied)'
                   % (lv['gpu_hours'], lv['sighash_position_correction']))
                kv('re-pin probabilities', ['%.4f' % q for q in lv['re_pin_probabilities']])
                kv('grind floor', '%.2f GPU-h (a bound, not a build)' % lv['grind_floor_gpu_hours'])
    head('For comparison')
    sw = _cost.STARKWARE
    kv(sw['name'], '%.0f GPU-h / $%.0f grind / $%.0f total / Grover %.0f / %d B'
       % (sw['gpu_hours'], sw['grind_usd'], sw['total_usd'], sw['grover_bits'],
          sw['script_bytes']))
    wrap(sw['reference'], '  ')
    wrap(sw['note'], '  ')
    return 0


def cmd_inspect(a):
    lock = _lock_for_inspect(a)
    if a.json:
        return dump({'summary': _explain.summary(lock),
                     'witness': _explain.witness_layout(lock),
                     'disassembly': _explain.disassembly(lock) if a.disasm else None})
    if a.disasm or a.section:
        say(_explain.render_disasm(lock, context=a.section, limit=a.limit))
        return 0
    if a.witness:
        say(_explain.render_witness(lock))
        return 0
    say(_explain.render_summary(lock))
    say('')
    wrap('`pqb inspect --witness` shows the scriptSig layout; `--disasm` shows every byte with '
         'the role the generator gave it; `--section "round 0"` narrows it down.')
    return 0


def _lock_for_inspect(a):
    if a.config or getattr(a, 'version', None):
        return Lock.reproduce(config_from_args(a))
    if Vault.exists(a.vault):
        return Vault.open(a.vault).lock
    return Lock.reproduce(get(DEFAULT))


def _vflag(path):
    """`--vault NAME ` for a suggested command, or '' when pqb picks that vault anyway."""
    from .seedcli import vault_flag
    return vault_flag(path)


def _cap(s):
    return s[:1].upper() + s[1:]


def cmd_rules(a):
    if a.json:
        return dump({
            'correctness': [{'id': r.id, 'title': r.title, 'why': r.why, 'source': r.source}
                            for r in _rules.CORRECTNESS],
            'operational': [{'id': o.id, 'headline': o.headline, 'body': o.body,
                             'theorem': o.theorem, 'enforced': o.enforced}
                            for o in _rules.OPERATIONAL]})
    head('Correctness rules -- properties of the script, checked by `pqb check`')
    for r in _rules.CORRECTNESS:
        say('')
        say(_cap(r.title))
        wrap(r.why, '  ')
        say('  (%s)' % r.source)
    head('Operational rules -- properties of how you use it')
    for o in _rules.OPERATIONAL:
        say('')
        say('%s%s' % (o.headline, '   [THEOREM]' if o.theorem else ''))
        wrap(o.body, '  ')
        if o.enforced:
            say('  enforced by: %s' % o.enforced)
    return 0


def cmd_doctor(a):
    head('Consensus oracles')
    o = _oracle.active()
    kv('level', o.level)
    wrap(o.describe, '  ')
    kv('sxlab', _oracle.describe_path(o.sxlab_path, o.sxlab_origin))
    kv('t03lab', _oracle.describe_path(o.t03lab_path, o.t03lab_origin))
    if o.sxlab_origin == 'included' or o.t03lab_origin == 'included':
        from . import _research
        rev = _oracle.bundled_core_revision(_research.RESEARCH_DIR)
        if rev:
            kv('built from', rev)
    if not o.can_verify_script:
        wrap('No script checker is available, so nothing runs VerifyScript. The package includes '
             'one for macOS (Apple silicon and Intel) and Linux (x86_64 and ARM). To compile '
             'your own: `src/pqb/_research/lab/build.sh /path/to/bitcoin`, then export '
             'PQB_SXLAB and PQB_T03LAB. On regtest, `pqb node up` can be the judge instead.', '  ')
    else:
        head('Cross-check: the Python oracle against the linked one')
        cc = _oracle.cross_check()
        kv('script', cc['script'])
        kv('legacy sighash', 'MATCH' if cc['sighash_match'] else 'MISMATCH')
        say('    core   %s' % cc['sighash_core'])
        say('    python %s' % cc['sighash_python'])
        kv('opcode walk', '%s (%s vs %s)' % ('MATCH' if cc['opcount_match'] else 'MISMATCH',
                                             cc['opcount_core'], cc['opcount_python']))
        if not (cc['sighash_match'] and cc['opcount_match']):
            say('')
            wrap('That is a real problem: the pure-Python path is what pqb uses when the '
                 'linked oracle is absent. Do not trust an unverified build.')
            return 1
    head('Node')
    docker = shutil.which('docker')
    kv('docker', docker or 'not found')
    node = Node(a.node)
    try:
        info = node.info()
        kv('reachable', '%s, %s, height %d' % (info['subversion'], info['chain'], info['blocks']))
    except PqbError as e:
        kv('reachable', 'no (%s)' % str(e)[:60])
        if docker:
            wrap('`pqb node up` starts a disposable regtest bitcoind in a container.', '  ')
    head('Python')
    kv('python', sys.version.split()[0])
    try:
        import coincurve
        kv('coincurve', getattr(coincurve, '__version__', 'present'))
    except Exception as e:
        kv('coincurve', 'MISSING (%s)' % e)
        return 1
    head('Reproduction')
    wrap('`pqb regress` re-derives all 24 frozen research artefacts. With the linked oracle it '
         'also runs each one through Core (about 10 minutes); `--fast` does generator plus '
         'hashes plus the elision audit in about 6 seconds.')
    return 0


def cmd_node(a):
    if a.action == 'up':
        say('starting a disposable regtest bitcoind in container %r...' % a.container)
        node = Node.up(container=a.container)
        info = node.info()
        kv('node', '%s, %s, height %d' % (info['subversion'], info['chain'], info['blocks']))
        kv('wallet', node.wallet)
        kv('talk to it', 'docker exec %s bitcoin-cli -regtest -rpcuser=u -rpcpassword=p ...'
           % a.container)
        wrap('This node is disposable. `pqb node down` removes it and everything in it.', '  ')
        return 0
    if a.action == 'down':
        Node.down(container=a.container)
        say('removed container %r' % a.container)
        return 0
    node = Node(a.node)
    try:
        info = node.info()
    except PqbError as e:
        say('no node at %s: %s' % (a.node, e))
        return 1
    kv('node', '%s, %s, height %d' % (info['subversion'], info['chain'], info['blocks']))
    return 0


def cmd_regress(a):
    from . import _research  # noqa: F401
    import n1_regress
    argv = sys.argv
    o = _oracle.active()
    fast = a.fast or not o.can_verify_script
    if a.fast is False and not o.can_verify_script:
        say('no linked consensus oracle, so falling back to --fast (generator + hashes + elision')
        say('audit). A linked checker (included, or your own via PQB_SXLAB) runs the 24 rows')
        say('through Core.')
        say('')
    try:
        sys.argv = ['n1_regress'] + (['--fast'] if fast else [])
        return n1_regress.main()
    finally:
        sys.argv = argv


def cmd_init(a):
    cfg = config_from_args(a)
    seed = owner = None
    if a.seed_file:
        seed, owner = read_seed_file(a.seed_file)
        if owner is None:
            say('warning: %s has no pqb header, so pqb cannot tell whether this seed '
                'already backs another vault. A seed must back exactly one script: never reuse '
                'it for another configuration.'
                % a.seed_file)
            say('')
    from . import seedcli
    dseed, origin = seedcli.derived_seed(a, cfg)
    if dseed is not None:
        if seed is not None:
            raise PqbError('give --seed-file or --bip85, not both')
        seed = dseed
        seedcli.check_index_unused(a, cfg, seed, origin['network'])
    from . import home
    if os.path.dirname(os.path.abspath(a.vault)) == home.vaults_dir():
        home.ensure_dirs()
    # `_elide` is never set by the parser: only the test suite's rehearsal helper sets it
    v = Vault.init(a.vault, cfg, seed=seed, seed_owner=owner, origin=origin,
                   _elide=getattr(a, '_elide', False))
    lock = v.lock
    head('New lock in %s' % v.path)
    if origin:
        kv('seed', 'derived: BIP85 %s of root %s, bound to %s on %s' % (
            origin['bip85_path'], origin['root_fingerprint'] or '(typed child words)', cfg.label,
            origin['network']))
    kv('configuration', '%s -- %s' % (cfg.label, cfg.role))
    kv('scriptPubKey', '%d bytes, %d opcodes' % (len(lock.script), lock.opcodes))
    kv('sha256', lock.sha256)
    kv('seed fingerprint', lock.seed_fingerprint)
    head('The seed is the entire spending authority')
    if origin:
        wrap('%s holds 32 bytes from which every HORS preimage, Lamport ladder preimage, menu '
             'scalar and the ECDSA co-signing key are derived. It comes from your wallet: its '
             'mnemonic recovers this vault (`pqb restore --index %d`), and anyone with the '
             'mnemonic (or, with a quantum computer, your wallet\'s ROOT xpub) can spend it. Keep '
             'the folder too: its journal proves a restored copy never sent a withdrawal.'
             % (os.path.join(v.path, 'seed.key'), origin['index']))
    else:
        wrap('%s holds 32 bytes from which every HORS preimage, Lamport ladder preimage, menu '
             'scalar and the ECDSA co-signing key are derived. There is no passphrase and no '
             'recovery. Lose it and the bitcoin in this vault is unspendable; leak it and it can '
             'be stolen. It is written 0600 and belongs offline.'
             % os.path.join(v.path, 'seed.key'))
    say('')
    wrap('You can keep it somewhere else instead: pqb reads $PQB_SEED (hex) or '
         '$PQB_SEED_FILE in preference to the vault copy.')
    warn_elided(lock)
    note_real_puzzles(lock)
    from .seedcli import chain_flags, vault_flag
    flag = vault_flag(v.path)
    net = chain_flags(a) if a.network else '--network NETWORK '
    head('Next')
    say('  pqb %sinspect              what this script does, section by section' % flag)
    say('  pqb %s%sdeposit            an address any wallet can pay, swept into the vault'
        % (net, flag))
    return 0


def cmd_status(a):
    v = Vault.open(a.vault)
    st = v.state()
    if a.json:
        return dump({'state': st, 'journal': v.journal()})
    parent, name = os.path.split(os.path.abspath(st['path']))
    from . import home as _home
    head('Vault %s' % (name if parent == _home.vaults_dir() else _home.shown(st['path'])))
    kv('configuration', st['config'] if st['version'] == LATEST else
       '%s (an earlier script; new vaults get the current one)' % st['config'])
    kv('script sha256', st['script_sha256'])
    kv('seed fingerprint', st['seed_fingerprint'])
    if st['puzzles_elided']:
        kv('puzzles', 'ELIDED: a test rehearsal, fundable on regtest only')
    kv('funded', 'yes' if st['funded'] else 'no')
    kv('witness assembled', 'yes' if st['witness_assembled'] else 'no')
    kv('broadcast', ('YES -- %s' % st['broadcast_txid']) if st['broadcast'] else 'no')
    if st['broadcast']:
        say('')
        wrap('This script is spent. Do not produce another witness under it. pqb will refuse.')
    head('Journal (append-only, %d events)' % st['events'])
    for rec in v.journal():
        say('  %s  %-20s %s' % (rec['at'], rec['event'],
                                rec.get('txid') or rec.get('script_sha256', '')[:16]))
    head('Next')
    for line in next_steps(v, st):
        say('  ' + line)
    return 0


def next_steps(v, st):
    """What to type next, from the vault's state. The whole flow, one step at a time."""
    from . import home as _home
    p = _vflag(v.path)
    if st['broadcast']:
        return ['nothing: this vault is spent. Wait for confirmations before building on it.']
    if not st['funded']:
        net = _home.network_of(v.path)
        out = ['pqb %s%sdeposit       an address any wallet can pay, swept into the vault'
               % ('' if net else '--network NETWORK ', p)]
        if net == 'regtest':
            out.append('pqb %sfund --amount 0.001     ...or from the regtest node\'s wallet' % p)
        out.append('pqb %sfund --request DIR      ...or in one transaction (docs/INTEGRATIONS.md)'
                   % p)
        return out
    if not st['puzzles_elided']:
        d = v.grind_dir
        if not os.path.isfile(os.path.join(d, 'stage0.packet.json')):
            return ['pqb %sspend --to ADDRESS     rents GPUs, signs, broadcasts' % p]
        plan = _grind.witness_plan(v.lock, d, require_full=True)
        solved = len(plan['stages']) if plan else 0
        total = v.lock._res['params']['R'] + 1
        if solved < total:
            return ['pqb %sspend                  continues the grind on rented GPUs, then signs '
                    'and broadcasts' % p,
                    '    %d of %d stages solved' % (solved, total)]
        if not st['witness_assembled']:
            return ['pqb %sspend                  signs and broadcasts' % p]
    if not st['witness_assembled']:
        return ['pqb %ssign --to ADDRESS' % p]
    return ['pqb %sverify' % p, 'pqb %sbroadcast        -- ONCE' % p]


def cmd_address(a):
    from . import seedcli
    v = Vault.open(a.vault)
    lock = v.lock
    if a.json:
        from .address import electrum_scripthash, esplora_scripthash
        from .chain import descriptor
        st = v.state()
        return dump({'script_pubkey': lock.scriptpubkey_hex, 'script_sha256': lock.sha256,
                     'script_bytes': len(lock.script), 'config': lock.config.tag,
                     'version': lock.config.version,
                     'puzzles_elided': lock.puzzles_elided, 'descriptor': descriptor(lock.script),
                     'electrum_scripthash': electrum_scripthash(lock.script),
                     'esplora_scripthash': esplora_scripthash(lock.script),
                     'funded': st['funded'], 'funding': v.funding and {
                         k: v.funding.get(k) for k in ('txid', 'vout', 'amount', 'network',
                                                       'confirmed')},
                     'witness_assembled': st['witness_assembled'], 'broadcast': st['broadcast'],
                     'broadcast_txid': st['broadcast_txid'], 'grind': _grind_summary(v),
                     'spend': _spend_summary(v), 'origin': st['origin'],
                     'restored_unverified': st['restored_unverified'],
                     'deposit': seedcli.deposit_summary(v)})
    head('There is no address')
    wrap('The locking script is a bare legacy scriptPubKey of %d bytes: too big for P2SH\'s '
         '520-byte push, and FindAndDelete, which the construction rests on, does not exist in '
         'segwit. You fund it by paying to the raw scriptPubKey.' % len(lock.script))
    say('')
    kv('sha256(scriptPubKey)', lock.sha256)
    say('')
    say('scriptPubKey (hex):')
    h = lock.scriptpubkey_hex
    for i in range(0, len(h), 96):
        say('  ' + h[i:i + 96])
    head('The funding transaction breaks relay policy too')
    wrap('A bare output this size breaks relay policy, so the funding goes in miner-direct, like '
         'the spend.')
    warn_elided(lock)
    note_real_puzzles(lock)
    return 0


def _outputs_summary(tx, network):
    from .address import from_script
    return [{'value': o.nValue, 'script_pubkey': o.scriptPubKey.hex(),
             'address': from_script(o.scriptPubKey, network) if network else None}
            for o in tx.vout]


def _grind_summary(v):
    """What an exported grind is bound to (destination and fee) and which stages are solved, so a
    UI never offers to change a destination solved work depends on. None before export."""
    packet0 = _grind.stage_files(v.grind_dir, 0)[0]
    if not os.path.isfile(packet0) or not v.funding:
        return None
    tmpl = _grind.template_tx(_grind.Packet.load(packet0)['tx_template'], 0)
    outs = _outputs_summary(tmpl, v.funding.get('network'))
    plan = _grind.witness_plan(v.lock, v.grind_dir, require_full=not v.lock.puzzles_elided)
    return {'outputs': outs, 'fee_sats': int(v.funding['amount']) - sum(o['value'] for o in outs),
            'stages': v.lock._res['params']['R'] + 1,
            'solved': [s['stage'] for s in plan['stages']] if plan else [],
            'complete': bool(plan and plan['complete'])}


def _spend_summary(v):
    """The assembled spend: txid, outputs, fee, size. None before `pqb sign`."""
    if not v.spend or not v.funding:
        return None
    from test_framework.messages import tx_from_hex
    raw = v.spend['raw']
    tx = tx_from_hex(raw)
    outs = _outputs_summary(tx, v.funding.get('network'))
    return {'txid': tx.txid_hex,
            'outputs': outs, 'fee_sats': int(v.funding['amount']) - sum(o['value'] for o in outs),
            'vsize': len(raw) // 2}


MAINNET_CONFIRM = 'i accept this is unaudited research code'


def _mainnet_gate(a, network, doing):
    """A typed confirmation before anything touches mainnet."""
    if network != 'main' or getattr(a, '_mainnet_confirmed', False):   # `spend` asked already
        return True
    head('MAINNET')
    wrap('PQB has been locked and spent on mainnet (blocks 975,813 and 975,838). This is '
         'unaudited research code. A vault spends exactly once, with a fee that can never be '
         'raised. Use an amount you can lose.')
    if getattr(a, 'accept_mainnet_risk', False):
        say('')
        say('--accept-mainnet-risk given: %s' % doing)
        return True
    say('')
    say('Type the following to %s, or anything else to stop:' % doing)
    say('    %s' % MAINNET_CONFIRM)
    try:
        typed = input('> ').strip().lower()
    except EOFError:
        typed = ''
    if typed != MAINNET_CONFIRM:
        raise PqbError('stopped before mainnet; nothing was sent')
    return True


def _vault_outputs(tx, lock):
    return [(i, o.nValue) for i, o in enumerate(tx.vout) if bytes(o.scriptPubKey) == lock.script]


def _network(a, chain=None):
    if getattr(a, 'network', None):
        from .address import check_network
        return check_network(a.network)
    if chain is not None:
        return chain.network()
    raise PqbError('say which network: --network main|testnet4|regtest')


def cmd_fund(a):
    from . import broadcast as _bc
    from .chain import open_chain
    v = Vault.open(a.vault)
    lock = v.lock
    if a.request:
        return _fund_request(a, v)
    v.assert_spend_state_known('fund it (a restored index may be one that was spent before)')
    chain = open_chain(a)
    network = chain.network()
    lock.assert_fundable(network)
    if v.funding and not a.import_tx:
        say('already funded: %s:%s' % (v.funding['txid'], v.funding['vout']))
        wrap('A vault is one script and one spend: a second output would need a second witness, '
             'which this construction does not survive. Make a new vault: `pqb new`.')
        return 1
    via = _bc.check_method(a.via or _bc.default_method(network), network)

    if a.import_tx:
        from .psbt import read_tx_or_psbt
        with open(a.import_tx, 'rb') as f:
            tx, form = read_tx_or_psbt(f.read())
        raw = tx.serialize().hex()
        if not getattr(a, '_from_sweep', False):     # `deposit` already said what this is
            head('Funding %s on %s from a transaction your wallet signed' % (lock.sha256[:16],
                                                                             network))
            kv('read', '%s (%s)' % (a.import_tx, 'finalized PSBT' if form == 'psbt' else
                                    'raw hex'))
    else:
        if getattr(chain, 'kind', None) != 'node':
            raise PqbError('funding from a node wallet needs --node. From any other wallet: '
                           '`pqb deposit`, or `pqb fund --request DIR`, sign it there, then '
                           '`pqb fund --import FILE`')
        amount = int(round(a.amount * 1e8))
        head('Funding %s on %s from the node wallet' % (lock.sha256[:16], network))
        raw = _build_funding_tx(chain.node, lock, amount, a.feerate)
        from test_framework.messages import tx_from_hex
        tx = tx_from_hex(raw)
    outs = _vault_outputs(tx, lock)
    if len(outs) != 1:
        raise PqbError('that transaction pays this vault %d times; it must be exactly once '
                       '(a second output would need a second witness)' % len(outs))
    vout, got = outs[0]
    from .seedcli import MIN_VAULT_SATS
    if got < MIN_VAULT_SATS:
        raise PqbError('that pays the vault %s sats. A standard node calls anything under %s '
                       'sats dust on an output this size. Nothing was sent.'
                       % (format(got, ','), format(MIN_VAULT_SATS, ',')))
    txid = tx.txid_hex
    if v.funding and (v.funding['txid'], v.funding['vout']) != (txid, vout):
        raise PqbError('this vault is already funded by %s:%s; a second funding would need a '
                       'second witness. Make a new vault.' % (v.funding['txid'],
                                                              v.funding['vout']))
    kv('funding tx', txid)
    kv('raw size', '%s bytes' % format(len(raw) // 2, ','))
    kv('pays the vault', '%s sats at output %d' % (format(got, ','), vout))
    kv('scriptPubKey', '%s bytes' % format(len(lock.script), ','))
    if via == 'slipstream':
        _check_funding_fee(tx, chain, network,      # the fee belongs before the confirmation
                           quiet=getattr(a, '_from_sweep', False))   # `deposit` showed it
    _mainnet_gate(a, network, 'fund this vault on mainnet')

    if getattr(chain, 'kind', None) == 'node':
        head('Step 1: offer it to the mempool, and watch it bounce')
        rc = chain.node.relay_check(raw)
        if rc['accepted']:
            wrap('ACCEPTED, which a default node should not do: this output breaks relay policy.',
                 '  ')
        else:
            kv('accepted', 'no')
            kv('reason', rc['reason'] or '(none given)')
            wrap('That is a relay policy rule, not a consensus rule: the transaction is valid, '
                 'but no default node will relay it.', '  ')

    head(('Step 2: to a miner, --via %s' if getattr(chain, 'kind', None) == 'node' else
          'To a miner, --via %s') % via)
    res = _bc.submit(raw, via, chain, os.path.join(v.path, 'outbox'), 'funding-%s.hex' % txid,
                     network=network)
    rec = {'txid': txid, 'vout': vout, 'amount': got, 'network': network,
           'funding_tx_bytes': len(raw) // 2, 'raw': raw, 'via': via}
    if res.get('block'):
        found = chain.node.find_output(txid, lock.scriptpubkey_hex)
        rec['block'] = res['block']
        kv('mined in block', res['block'])
        kv('outpoint', '%s:%d' % (txid, found[0]))
    elif res.get('file'):
        rec['confirmed'] = False
        kv('written', res['file'])
    else:
        rec['confirmed'] = False
        kv('node accepted', res.get('txid'))
    v.set_funding(rec)
    v.record('funded', txid=txid, vout=vout, amount=got, block=rec.get('block'),
             network=network, funding_tx_bytes=rec['funding_tx_bytes'], via=via)
    if res.get('file'):
        _say_slipstream(res, v, network, txid, 'funding', next_line=False)   # Next follows

    from .seedcli import vault_flag
    head('Next')
    if not rec.get('block'):
        say('  pqb %swatch --follow         until the funding confirms' % vault_flag(v.path))
    for line in next_steps(v, v.state()):           # a vault ground ahead of time just resumes
        say('  ' + line)
    return 0


def _check_funding_fee(tx, chain, network, quiet=False):
    """Refuse a funding transaction whose fee Slipstream would refuse, before anything leaves. If
    the inputs' previous outputs are not available, skip and let Slipstream decide."""
    from test_framework.messages import tx_from_hex
    from .broadcast import SLIPSTREAM_API, Slipstream
    if network not in SLIPSTREAM_API:
        return
    try:
        fee = -sum(o.nValue for o in tx.vout)
        for vin in tx.vin:
            prev = tx_from_hex(chain.tx_hex('%064x' % vin.prevout.hash))
            fee += prev.vout[vin.prevout.n].nValue
        rate = fee / float(tx.get_vsize())
        floor = Slipstream(network).rates()
    except Exception as e:           # an early check only; Slipstream is the judge
        kv('fee check', 'skipped (%s)' % str(e)[:80])
        return
    if not quiet:
        kv('funding fee', '%s sats, %.2f sat/vB (Slipstream wants at least %.2f)'
           % (format(fee, ','), rate, floor))
    if rate < floor:
        raise PqbError('the funding transaction pays %.2f sat/vB and Slipstream\'s floor is '
                       '%.2f right now: re-sign it with a higher fee. Nothing was sent.'
                       % (rate, floor))


def _fund_request(a, v):
    """Everything another wallet needs to fund the vault, written to a directory."""
    from .address import electrum_scripthash, esplora_scripthash
    from .chain import descriptor, explorer_url
    lock = v.lock
    network = _network(a)
    if lock.puzzles_elided:
        # --network alone is a claim: an elided script needs the chain itself to say regtest
        from .chain import open_chain
        actual = open_chain(a, network=network).network()
        if actual != network:
            raise PqbError('--network says %s but the chain backend is %s' % (network, actual))
    lock.assert_fundable(network)
    amount = int(round(a.amount * 1e8))
    from test_framework.messages import CTransaction, CTxOut
    tx = CTransaction()
    tx.version = 2
    tx.vout.append(CTxOut(amount, lock.script))
    unfunded = tx.serialize_without_witness().hex()
    d = a.request
    os.makedirs(d, exist_ok=True)
    spk = lock.scriptpubkey_hex
    req = {'pqb_funding_request': 1, 'network': network, 'amount_sats': amount,
           'script_pubkey': spk, 'script_sha256': lock.sha256,
           'descriptor': descriptor(lock.script),
           'electrum_scripthash': electrum_scripthash(lock.script),
           'esplora_scripthash': esplora_scripthash(lock.script),
           'unfunded_tx': unfunded,
           'rules': ['pay this script exactly once, in exactly one output',
                     'the funding transaction breaks relay policy rules: broadcast it with '
                     '`pqb fund --import FILE --via ...`, not your wallet']}
    with open(os.path.join(d, 'funding-request.json'), 'w') as f:
        json.dump(req, f, indent=1)
    with open(os.path.join(d, 'unfunded.hex'), 'w') as f:
        f.write(unfunded + '\n')
    from . import psbt as _psbt
    with open(os.path.join(d, 'funding.psbt'), 'w') as f:
        f.write(_psbt.b64(_psbt.funding_template(lock.script, amount)) + '\n')
    from .electrum_script import to_electrum
    with open(os.path.join(d, 'electrum-payto.txt'), 'w') as f:
        f.write('script(%s)\n' % to_electrum(lock.script))
    head('Funding request for %s (%s sats on %s)' % (lock.sha256[:16], format(amount, ','),
                                                     network))
    kv('written', d)
    kv('descriptor', req['descriptor'][:60] + '...')
    link = explorer_url(network, 'scripthash', req['esplora_scripthash'])
    if link:
        kv('explorer', link)
    head('Sign it in the wallet you already use')
    say('  Bitcoin Core:')
    say('    bitcoin-cli -rpcwallet=W fundrawtransaction $(cat %s/unfunded.hex) '
        '\'{"fee_rate": 5}\' false' % d)
    say('    bitcoin-cli -rpcwallet=W signrawtransactionwithwallet <hex from above>')
    say('  Electrum GUI (4.8): Send tab, paste the contents of %s/electrum-payto.txt into "Pay to",'
        % d)
    say('    put %s BTC in the Amount field (not on the Pay-to line: there it is read in the'
        % format(a.amount, '.8f'))
    say('    wallet\'s display unit), Pay... > sign, then Share/Export the SIGNED transaction to')
    say('    signed.hex -- do not Broadcast it. (`electrum payto` on the command line does not')
    say('    accept script(...); use the GUI.)')
    say('  A PSBT wallet that fills inputs: load or paste %s/funding.psbt (base64). It pays'
        % d)
    say('    the vault and has one placeholder input; the wallet picks its own inputs, adds')
    say('    change, signs, and returns the PSBT. Save it as signed.psbt -- do not broadcast it.')
    say('  Hardware wallets: Trezor and Coldcard refuse arbitrary output scripts; pay the')
    say('  deposit address instead (`pqb deposit address`, with a QR code).')
    head('Then')
    say('  pqb %sfund --import signed.hex (or signed.psbt)' % _vflag(v.path))
    wrap('Do NOT broadcast it from the wallet: every default node refuses a bare '
         'output this size (relay policy), and pqb needs to record the funding either way.', '  ')
    return 0


def _build_funding_tx(node, lock, amount, feerate):
    """A wallet-funded transaction with one custom bare output plus change."""
    from test_framework.messages import CTransaction, CTxIn, CTxOut, COutPoint, CTxInWitness
    utxos = [u for u in node.call('listunspent', 1, 9999999, wallet=node.wallet)
             if float(u['amount']) * 1e8 > amount + 100000]
    if not utxos:
        raise PqbError('no wallet UTXO big enough to fund %s sats' % format(amount, ','))
    u = utxos[0]
    tx = CTransaction()
    tx.version = 2
    tx.vin.append(CTxIn(COutPoint(int(u['txid'], 16), u['vout']), b'', 0xFFFFFFFF))
    tx.vout.append(CTxOut(amount, lock.script))
    change_addr = node.call('getrawchangeaddress', wallet=node.wallet)
    change_spk = node.call('getaddressinfo', change_addr, wallet=node.wallet)['scriptPubKey']
    # size before change is known, plus the change output and a signed input
    approx = len(tx.serialize()) + 34 + 110
    fee = max(int(approx * feerate), 1000)
    change = int(round(float(u['amount']) * 1e8)) - amount - fee
    if change < 546:
        raise PqbError('input too small: %s sats left for change after a %s sat fee'
                       % (change, format(fee, ',')))
    tx.vout.append(CTxOut(change, bytes.fromhex(change_spk)))
    tx.wit.vtxinwit = [CTxInWitness() for _ in tx.vin]
    signed = node.call('signrawtransactionwithwallet', tx.serialize().hex(), wallet=node.wallet)
    if not signed.get('complete'):
        raise PqbError('the wallet could not sign the funding transaction: %r' % signed)
    return signed['hex']


def cmd_watch(a):
    """The vault through standard tools: descriptor, script hashes, explorer, and the chain."""
    from .chain import open_chain
    v = Vault.open(a.vault)
    f = v.funding
    network = f['network'] if f else None
    chain = open_chain(a, network=network)
    network = network or chain.network()
    if getattr(a, 'follow', False):
        return _watch_follow(a, v, chain, network)
    info = _watch_pass(a, v, chain, network)
    alert = any(e.startswith('ALERT') for e in info['events'])
    if a.json:
        dump(info)
    else:
        _watch_print(a, v, chain, network, info)
    return 2 if alert else 0


def _watch_pass(a, v, chain, network):
    """One look at the chain and at Slipstream. Records what changed in the journal."""
    from test_framework.messages import tx_from_hex
    from .address import electrum_scripthash, esplora_scripthash
    from .chain import descriptor, explorer_url
    lock, f = v.lock, v.funding
    desc = descriptor(lock.script)
    info = {'network': network, 'script_sha256': lock.sha256, 'descriptor': desc,
            'electrum_scripthash': electrum_scripthash(lock.script),
            'esplora_scripthash': esplora_scripthash(lock.script),
            'explorer': explorer_url(network, 'scripthash', esplora_scripthash(lock.script))}
    utxos = chain.utxos(lock.script)
    info['utxos'] = utxos
    events = []

    if f is None:
        if len(utxos) == 1 and getattr(a, 'record', False):
            u = utxos[0]
            raw = chain.tx_hex(u['txid'])
            tx = tx_from_hex(raw)
            if bytes(tx.vout[u['vout']].scriptPubKey) != lock.script:
                raise PqbError('the backend reported an output that does not pay this vault')
            rec = {'txid': u['txid'], 'vout': u['vout'], 'amount': u['value'],
                   'network': network, 'funding_tx_bytes': len(raw) // 2, 'raw': raw,
                   'via': 'observed', 'confirmed': u['height'] > 0, 'height': u['height']}
            v.set_funding(rec)
            v.record('funded', txid=u['txid'], vout=u['vout'], amount=u['value'],
                     network=network, via='observed on chain (%s)' % chain.describe())
            events.append('recorded the funding %s:%d' % (u['txid'], u['vout']))
            f = rec
    else:
        mine = [u for u in utxos if (u['txid'], u['vout']) == (f['txid'], f['vout'])]
        if mine and mine[0]['height'] > 0 and not f.get('confirmed', True):
            f = dict(f, confirmed=True, height=mine[0]['height'])
            v.set_funding(f)
            v.record('funding-confirmed', txid=f['txid'], height=mine[0]['height'])
            events.append('the funding confirmed at height %d' % mine[0]['height'])
        if not mine:
            spent = chain.outspend(f['txid'], f['vout'])
            info['spent_by'] = spent.get('txid')
            b = v.broadcast_record()
            if spent['spent'] and b and not _broadcast_confirmed(v):
                same = spent.get('txid') == b['txid']
                if spent.get('txid') and not same and v.spend:
                    # the txid is third-party malleable: compare what it pays instead
                    other = tx_from_hex(chain.tx_hex(spent['txid']))
                    ours = tx_from_hex(v.spend['raw'])
                    same = [(o.nValue, bytes(o.scriptPubKey)) for o in other.vout] == \
                        [(o.nValue, bytes(o.scriptPubKey)) for o in ours.vout]
                    if same:
                        events.append('mined with a malleated txid %s (same outputs)'
                                      % spent['txid'])
                if same or not spent.get('txid'):
                    v.confirm_broadcast(spent.get('txid') or b['txid'], None, True)
                    events.append('the spend is on chain')
                else:
                    events.append('ALERT: spent by %s, which is NOT the transaction this vault '
                                  'armed' % spent['txid'])
            elif spent['spent'] and not b:
                events.append('ALERT: the funding output is spent, and this vault never '
                              'broadcast anything')
    ss = _slipstream_status(v, f, network)
    if ss:
        info['slipstream'] = ss
        events.extend('Slipstream, %s: %s' % (k, st['summary']) for k, st in ss.items())
    info['events'] = events
    return info


def _watch_print(a, v, chain, network, info):
    lock, f, utxos, desc = v.lock, v.funding, info['utxos'], info['descriptor']
    head('Vault %s on %s (%s)' % (lock.sha256[:16], network, chain.describe()))
    kv('descriptor', desc if len(desc) < 70 else desc[:34] + '...' + desc[-30:])
    kv('Electrum scripthash', info['electrum_scripthash'])
    kv('Esplora scripthash', info['esplora_scripthash'])
    if info['explorer']:
        kv('explorer', info['explorer'])
    head('On chain')
    if not utxos:
        say('  no unspent output pays this vault')
    for u in utxos:
        kv('unspent output', '%s:%d' % (u['txid'], u['vout']))
        kv('', '%s sats, %s' % (
            format(u['value'], ','), 'height %d' % u['height'] if u['height'] else 'unconfirmed'))
    if len(utxos) > 1:
        say('')
        wrap('WARNING: this vault has been paid %d times. Each output needs its own witness, and '
             'a second witness costs the security outright. Spend only the recorded one and '
             'treat the others as lost.' % len(utxos), '  ')
    if f is None and utxos and not a.record:
        say('')
        say('  pqb %swatch --record     records it as this vault\'s funding'
            % _vflag(v.path))
    for e in info['events']:
        kv('event', e)
    if any(st.get('state') == 'held' for st in info.get('slipstream', {}).values()):
        say('')
        wrap('MARA holds large transactions that break relay policy for manual review before '
             'they enter its mempool. Nothing to do but wait (or write to the support address '
             'with the txid); `pqb %swatch --follow` reports the approval.' % _vflag(v.path),
             '  ')
    head('Watch it with any Bitcoin Core wallet (no keys, no pqb)')
    say('  bitcoin-cli createwallet pqwatch true true "" false true')
    say('  bitcoin-cli -rpcwallet=pqwatch importdescriptors '
        '\'[{"desc": "%s", "timestamp": "now"}]\'' % (desc[:24] + '...'))
    say('  (the full descriptor: pqb %swatch --json)' % _vflag(v.path))


#: Indirection for the follow loops, so tests can drive them without waiting.
_sleep = time.sleep
_clock = time.time


def _stamp():
    return time.strftime('%Y-%m-%d %H:%M:%SZ', time.gmtime(_clock()))


def _follow_line(a, text, **fields):
    """One timestamped line of a follow loop: text, or a JSON object per line with --json."""
    if getattr(a, 'json', False):
        say(json.dumps(dict(fields, at=_stamp(), event=text), sort_keys=True, default=str))
    else:
        say('%s  %s' % (_stamp(), text))


def _watch_done(v):
    """Nothing left to wait for: the spend is on chain, or the funding is and nothing was
    broadcast."""
    if _broadcast_confirmed(v):
        return True
    f = v.funding
    return f is not None and f.get('confirmed', True) and v.broadcast_record() is None


def _watch_follow(a, v, chain, network):
    """`watch --follow`: poll until the funding and any spend are confirmed, printing only what
    changed. 0 when done, 2 on an ALERT, 130 on Ctrl-C."""
    interval = max(1.0, float(getattr(a, 'interval', None) or 120))
    seen, last_err = {}, None
    _follow_line(a, 'watching vault %s on %s every %ds (Ctrl-C stops)'
                 % (v.lock.sha256[:16], network, interval))
    try:
        while True:
            try:
                info = _watch_pass(a, v, chain, network)
                last_err = None
            except PqbError as e:
                if str(e) != last_err:
                    _follow_line(a, 'chain or Slipstream unavailable: %s' % str(e)[:160])
                last_err = str(e)
                _sleep(interval)
                continue
            for e in info['events']:
                if not e.startswith('Slipstream, '):
                    _follow_line(a, e)
            for role, st in info.get('slipstream', {}).items():
                key = (st.get('txid'), st.get('state'))
                if seen.get(role) != key:
                    was = (seen.get(role) or (None, None))[1]
                    seen[role] = key
                    if st.get('state') == 'not_found' and was in ('held', 'queued'):
                        _follow_line(a, 'WARNING: Slipstream dropped the %s %s (it was %s and is '
                                     'not on chain). Ask MARA (foundation@mara.com) to include it, '
                                     'or `pqb broadcast --resubmit` the same bytes'
                                     % (role, st.get('txid'), was), role=role, slipstream=st)
                        if v is not None and role:
                            v.record('slipstream-dropped', txid=st.get('txid'), role=role,
                                     was=was)
                    _follow_line(a, 'Slipstream, %s %s: %s'
                                 % (role, (st.get('txid') or '')[:16], st['summary']),
                                 role=role, slipstream=st)
            if any(e.startswith('ALERT') for e in info['events']):
                return 2
            if _watch_done(v):
                _follow_line(a, 'done: %s' % ('the spend is on chain' if _broadcast_confirmed(v)
                                              else 'the funding is confirmed'))
                return 0
            if v.funding is None and not seen.get('_unfunded'):
                seen['_unfunded'] = True
                _follow_line(a, 'no funding recorded yet%s' % (
                    '' if getattr(a, 'record', False) else
                    ' (add --record to record one found on chain)'))
            _sleep(interval)
    except KeyboardInterrupt:
        _follow_line(a, 'stopped')
        return 130


SLIPSTREAM_JOURNAL = {'held': 'slipstream-held', 'queued': 'slipstream-approved',
                      'mined': 'slipstream-mined'}


def _note_slipstream(v, role, txid, st):
    """Journal the first time a transaction is seen held, approved or mined at MARA."""
    event = SLIPSTREAM_JOURNAL.get(st.get('state'))
    if v is None or event is None:
        return
    if any(r['event'] == event and r.get('txid') == txid for r in v.journal()):
        return
    fields = {k: st[k] for k in ('block_height', 'support_email', 'fee', 'vsize') if k in st}
    v.record(event, txid=txid, role=role, **fields)


def _track(network, txid, v=None, role=None, api=None):
    """Slipstream's state for `txid` with a one-line summary; journaled on a vault. Never
    raises: an unreachable API reads as state `unavailable`."""
    from .broadcast import Slipstream, slipstream_summary
    try:
        st = (api or Slipstream(network)).track(txid)
    except PqbError as e:
        return {'state': 'unavailable', 'txid': txid,
                'summary': 'status unavailable (%s)' % str(e)[:80]}
    st['summary'] = slipstream_summary(st)
    _note_slipstream(v, role, txid, st)
    return st


def _slipstream_status(v, f, network):
    """What Slipstream says about anything this vault handed it that is not confirmed yet."""
    from .broadcast import SLIPSTREAM_API
    if network not in SLIPSTREAM_API or f is None:
        return {}
    ask = []
    if f.get('via') == 'slipstream' and not f.get('confirmed', True):
        ask.append(('funding', f['txid']))
    b = v.broadcast_record()
    if b and b.get('method') == 'slipstream' and not _broadcast_confirmed(v):
        ask.append(('spend', b['txid']))
    return {what: _track(network, txid, v, what) for what, txid in ask}


def cmd_slipstream(a):
    """`pqb slipstream status TXID`: where any transaction stands at MARA. Read-only."""
    import re
    from .broadcast import SLIPSTREAM_API
    network = getattr(a, 'network', None) or 'main'
    if network not in SLIPSTREAM_API:
        raise PqbError('Slipstream runs on mainnet and testnet4, not %s' % network)
    txid = (a.txid or '').strip().lower()
    if not re.fullmatch(r'[0-9a-f]{64}', txid):
        raise PqbError('not a txid: %r' % a.txid)
    if not a.follow:
        st = _track(network, txid)
        if a.json:
            dump(st)
        else:
            _say_track(st, network)
        return 0
    interval = max(1.0, float(a.interval or 120))
    last = None
    try:
        while True:
            st = _track(network, txid)
            if st['state'] != last:
                last = st['state']
                _follow_line(a, '%s: %s' % (txid[:16], st['summary']), slipstream=st)
            if st['state'] == 'mined':
                return 0
            _sleep(interval)
    except KeyboardInterrupt:
        _follow_line(a, 'stopped')
        return 130


def _say_track(st, network):
    from .broadcast import SLIPSTREAM_API
    head('Slipstream (%s): %s' % (network, st.get('txid', '')))
    kv('state', st['state'])
    kv('', st['summary'])
    kv('status page', '%s/status?txid=%s' % (SLIPSTREAM_API[network], st.get('txid', '')))
    for k in ('submission_type', 'support_email', 'is_next_block', 'last_24h_odds',
              'last_7d_odds', 'fee', 'vsize', 'block_height'):
        if k in st:
            kv(k.replace('_', ' '), st[k])
    if st['state'] == 'held':
        wrap('MARA holds large transactions that break relay policy for manual review before '
             'they enter its mempool, usually within 1-3 business days. Write to %s with the '
             'txid if it takes longer. `--follow` waits and reports each change.'
             % st.get('support_email', 'MARA'), '  ')


def _broadcast_confirmed(v):
    return any(r['event'] == 'broadcast-confirmed' for r in v.journal())


def cmd_grind(a):
    if a.action == 'export':
        return _grind_export(a)
    if a.action == 'run':
        return _grind_run(a)
    if a.action == 'verify':
        return _grind_verify(a)
    if a.action == 'gpu-problem':
        return _grind_gpu_problem(a)
    if a.action == 'gpu-import':
        return _grind_gpu_import(a)
    if a.action == 'local':
        from .localgrind import cmd_local
        return cmd_local(a)
    return _grind_status(a)


def _grind_gpu_problem(a):
    from . import gpu as _gpu
    if not a.packet:
        raise PqbError('usage: pqb grind gpu-problem <stageN.packet.json> [--out P.json]')
    packet = _grind.Packet.load(a.packet)
    prob = _gpu.problem_from_packet(packet, gate_bits=a.gate_bits)
    _gpu.check_problem(packet, prob)
    path = a.out or os.path.join(os.path.dirname(os.path.abspath(a.packet)),
                                 'stage%d.gpu.json' % packet['stage'])
    _gpu.write_problem(prob, path)
    head('GPU problem for stage %d (%s)' % (packet['stage'], prob['track']))
    kv('written', '%s and %s' % (path, os.path.splitext(path)[0] + '.txt'))
    kv('geometry', 'preimage %d B, K %d x %d recids x %d encodings x H %d = %d tries per z-block'
       % (prob['preimage_len'], prob['K'], prob['npts'], prob['nenc'], prob['H'],
          prob['K'] * prob['npts'] * prob['nenc'] * prob['H']))
    kv('gate', 'top %d bits of 30 1D 02: about %s gate hits per full solution'
       % (a.gate_bits, _human(2 ** (45.4259 - a.gate_bits))))
    kv('checked', 'sampled z-blocks reproduce pqb\'s legacy sighash')
    wrap('Only curve points are in it: no menu scalar, no preimage. Run the CUDA grinder '
         '(grinder/ in the repository, see grinder/README.md) on it:', '  ')
    say('  grind --problem %s --hits hits.txt --seconds 3600 --candidate-dir <candidate>' % path)
    say('  pqb grind gpu-import %s hits.txt' % a.packet)
    return 0


def _grind_gpu_import(a):
    from . import gpu as _gpu
    if not (a.packet and a.result):
        raise PqbError('usage: pqb grind gpu-import <stageN.packet.json> <hits.txt>')
    packet = _grind.Packet.load(a.packet)
    best, stats = _gpu.import_hits(packet, a.result, gate_bits=a.gate_bits)
    head('GPU hits for stage %d' % packet['stage'])
    kv('hits', '%s, every one re-derived from the packet' % format(stats['checked'], ','))
    kv('full solutions', stats['full_solutions'])
    if best is None:
        say('  (no hits)')
        return 2
    kv('best digest', best.digest.hex())
    kv('DER prefix', '%d bytes%s' % (best.der_bytes, ', a FULL solve' if stats['best_is_full']
                                     else ''))
    if not stats['best_is_full'] and not (a.partial and best.der_bytes >= a.partial):
        wrap('No full solution in these hits. Keep the grinder running (it restarts from a random '
             'point, so nothing is repeated), or pass --partial N to record a partial solve.', '  ')
        return 2
    outdir = a.out or os.path.dirname(os.path.abspath(a.packet))
    path = os.path.join(outdir, 'stage%d.result.json' % packet['stage'])
    tries = stats['checked'] * 2 ** a.gate_bits
    _grind.write_result(path, packet, best, tries, 0.0,
                        note='imported from %d GPU gate hits at %d bits (tries estimated as '
                             'hits x 2^%d)' % (stats['checked'], a.gate_bits, a.gate_bits)
                        + ('' if stats['best_is_full'] else '; PARTIAL solve'))
    kv('written', path)
    say('  pqb %sgrind verify %s' % (_vflag(a.vault), path))
    return 0


def _grind_tx_hex(v, chain, to, fee_sats):
    """The exact transaction the packets search over: the one you will broadcast. The puzzle
    hashes the destinations and the fee, so changing either voids every solution."""
    from test_framework.messages import CTransaction, CTxIn, CTxOut, COutPoint, CTxInWitness
    from .address import to_script
    f = v.funding
    if not f:
        raise PqbError('not funded yet: `pqb deposit` first. Grinding needs the real '
                       'outpoint, because the puzzle is a hash of this exact transaction.')
    if to:
        spk = to_script(to, f['network'])
        value = int(f['amount']) - int(fee_sats)
        if value <= 0:
            raise PqbError('fee %d >= funded amount %d' % (fee_sats, f['amount']))
        outputs, dest = [(value, spk)], to
    elif getattr(chain, 'kind', None) == 'node':
        outputs, dest = default_outputs(chain.node, f['amount'], fee_sats, None)
    else:
        raise PqbError('--to ADDRESS is required: the grind is bound to the destination')
    lt, seq = _grind.pin_fields(0)                  # the pinning nonce's fields, at nonce 0
    tx = CTransaction()
    tx.version = 2
    tx.nLockTime = lt
    tx.vin.append(CTxIn(COutPoint(int(f['txid'], 16), f['vout']), b'', seq))
    for amount, spk in outputs:
        tx.vout.append(CTxOut(int(amount), bytes(spk)))
    tx.wit.vtxinwit = [CTxInWitness()]
    return tx.serialize().hex(), dest


def _assert_pin_locktimes_final(chain):
    """Every pinning nonce's nLockTime is a past UNIX time -- if the chain's clock agrees."""
    mtp = chain.median_time()
    if mtp <= _grind.PIN_LOCKTIME_MAX:
        raise PqbError(
            'the chain reports median-time-past %d, but the pinning nonce uses nLockTime values '
            'up to %d (2023-11-14). Some solutions would not be final on this chain. Mine a few '
            'blocks with current timestamps first.' % (mtp, _grind.PIN_LOCKTIME_MAX))


def _spend_vsize(v, tx_hex):
    """An upper bound on the vsize of the spend `tx_hex` will carry, whatever witness the grind
    ends up with (`Spend.vsize_bound`): a stand-in witness with the same outputs, plus each
    variable scriptSig slot's worst case derived from the lock (65-byte stage keys where a stage
    allows them, a 72-byte co-signature, the longest menu entry, the deepest stack index).
    None if the spend cannot be sized."""
    try:
        from test_framework.messages import tx_from_hex
        tx = tx_from_hex(tx_hex)
        sp = Spend.assemble(v.lock, v.funding, [(o.nValue, o.scriptPubKey) for o in tx.vout])
        return Spend.vsize_bound(v.lock, sp)
    except Exception:                        # an estimate only; never block an export on it
        return None


def _stage0_solution(outdir):
    """A stage-0 result that is a real DER solve, or None. A partial solve does not count."""
    path = os.path.join(outdir, 'stage0.result.json')
    if not os.path.isfile(path):
        return None
    sol = (_grind.load_result(path) or {}).get('solution') or {}
    digest = sol.get('digest')
    if not digest or _grind.parse_strict_der(bytes.fromhex(digest)) is None:
        return None
    return sol


def auto_spend_fee(v, chain, to):
    """(fee sats, explanation) for `--fee-sats auto`: the higher of Slipstream's live floor and
    the next-block rate, with headroom, times the spend's largest possible size."""
    # the spend's size does not depend on the fee amount: size a provisional one, price it
    from .broadcast import SLIPSTREAM_API, Slipstream, auto_fee
    probe, _d = _grind_tx_hex(v, chain, to, DEFAULT_FEE_SATS)
    vsize = _spend_vsize(v, probe)
    if not vsize:
        raise PqbError('could not size the spend for --fee-sats auto; give a number')
    net = v.funding['network']
    fee, rate, why = auto_fee(vsize, chain, Slipstream(net) if net in SLIPSTREAM_API else None)
    return fee, '%s sats = %.2f sat/vB x %s vB (%s)' % (format(fee, ','), rate,
                                                        format(vsize, ','), why)


def _grind_export(a):
    from .chain import open_chain
    v = Vault.open(a.vault)
    v.assert_spend_state_known('export a grind (it leads to a new witness)')
    lock = v.lock
    lock.assert_cosig_matches()
    chain = open_chain(a, network=(v.funding or {}).get('network'))
    fee_note = None
    if a.fee_sats == 'auto':
        a.fee_sats, fee_note = auto_spend_fee(v, chain, a.to)
    tx_hex, dest = _grind_tx_hex(v, chain, a.to, a.fee_sats)
    _assert_pin_locktimes_final(chain)
    out = a.out or v.grind_dir
    os.makedirs(out, exist_ok=True)
    partial = getattr(a, 'accept_partial_solves', False)   # test-suite rehearsals only
    if partial and not lock.puzzles_elided:
        raise PqbError('partial solves are for test rehearsals on an elided-puzzle script')
    plan = _grind.witness_plan(lock, out, require_full=not partial)
    old0 = os.path.join(out, 'stage0.packet.json')
    if plan and _grind.Packet.load(old0)['tx_template'] != \
            _grind.template_tx(tx_hex, 0).serialize().hex():
        raise PqbError('%s already holds a stage-0 solution for a different destination or '
                       'fee. Exporting over it would void that work. Export to another '
                       '--out, or delete the directory to start again.' % out)
    packets = _grind.packets_for_lock(
        lock, tx_hex, menu_point_budget=a.menu_points,
        pin_nonce=plan['pin_nonce'] if plan else None,
        prior_selections=plan['selection'] if plan else ())
    solved = {st['stage'] for st in plan['stages']} if plan else set()
    head('Work packets for %s' % lock.sha256[:16])
    kv('spending to', '%s, fee %s sats' % (dest, format(a.fee_sats, ',')))
    if fee_note:
        kv('automatic fee', fee_note)
    wrap('Every packet is bound to that transaction. Change the destination or the fee and every '
         'solution below is void, because the puzzle is a hash of this exact spend.', '  ')
    vsize = _spend_vsize(v, tx_hex)
    if vsize and v.funding.get('network') != 'regtest':
        from .broadcast import SLIPSTREAM_API, Slipstream, fee_floor
        net = v.funding.get('network')
        ss = Slipstream(net) if net in SLIPSTREAM_API else None
        rate, want, warn = fee_floor(a.fee_sats, vsize, chain, slipstream=ss)
        # vsize is an upper bound, so this rate is the least the spend can pay: the floor check
        # holds for whatever witness the grind produces
        kv('fee rate', 'at least %.2f sat/vB (the spend is at most %s vB)%s' % (
            rate, format(vsize, ','), '' if want is None else
            ' (%s wants at least %.2f now)' % ('Slipstream' if ss else 'the chain', want)))
        if warn:
            say('')
            say('WARNING: ' + warn)
            wrap('This is the last moment the fee can change: re-run with a larger --fee-sats.',
                 '  ')
    solved0 = 0 in solved
    have = {p['stage'] for p in packets}
    for k in range(1, lock._res['params']['R'] + 1):
        if k not in have and (a.stage is None or a.stage == k):
            kv('stage %d (round)' % k, 'NOT EXPORTED -- needs %s' % (
                'a stage-0 solution' if not solved0 else
                'a solution for stage %d first (the rounds share one table)' % (k - 1)))
    for p in packets:
        if a.stage is not None and p['stage'] != a.stage:
            continue
        if p['stage'] in solved:
            kv('stage %d (%s)' % (p['stage'], p['kind']), 'solved; packet left as it is')
            continue
        path = os.path.join(out, 'stage%d.packet.json' % p['stage'])
        p.save(path)
        menu = p.get('menu') or {}
        kv('stage %d (%s)' % (p['stage'], p['kind']),
           '%s, search space %s, %s' % (
               os.path.basename(path), _human(p['nonce_space']),
               'menu points %d/%d' % (menu.get('disclosed', 0), menu.get('total', 0))
               if menu else 'no menu (one fixed signature)'))
    if getattr(a, '_in_spend', False):
        return 0
    head('What is in these files')
    wrap('The script, the transaction template, the nonce range, and the menu as CURVE POINTS. No '
         'HORS preimage, no Lamport preimage, no menu scalar: nothing in a packet can spend your '
         'bitcoin. Give these to anybody with a GPU.')
    say('')
    k = lock.config.cost
    kv('research-model grind', '%.2f GPU-hours = $%.2f' % (k['gpu_hours'], k['grind_usd']))
    if k.get('menu_blind_gpu_hours'):
        kv('with one menu point', '%.0f GPU-hours = $%.2f  (%.0fx slower)'
           % (k['menu_blind_gpu_hours'],
              k['menu_blind_gpu_hours'] * assumptions()['usd_per_gpu_hour'],
              k['menu_blind_factor']))
    head('What disclosing the menu points costs, exactly')
    e, s = lock.config.exposure, lock.config.security
    wrap('Recovering a menu scalar from its exported point is a discrete log, so a classical '
         'grinder gains nothing from these files. A grinder who later solves that discrete log '
         'AND sees your published spend would gain the full menu width: Grover %.2f instead of '
         '%.2f, a loss of %.2f bits. Nothing else in the packet moves the number, and the '
         'preimages a forgery needs are not in it.'
         % (e['menu_disclosed_grover'], s['grover_bits'],
            s['grover_bits'] - e['menu_disclosed_grover']))
    say('')
    wrap('`--menu-points N` exports fewer. One point is the minimum that lets a grinder recover a '
         'key at all, and it costs the %.0fx above.' % (k.get('menu_blind_factor') or 0))
    if not solved0 and (a.stage is None or a.stage == 0):
        say('')
        wrap('Round packets are held back until stage 0 has a full DER solution (a `--partial` '
             'solve does not count): until then the round sighashes are not fixed. Solve stage 0, '
             '`pqb grind verify` it, then export again.')
    head('Next')
    from .seedcli import vault_flag
    say('  pqb %scloud grind --max-usd 20   the real search, on rented GPUs (or `pqb %sspend`)'
        % (vault_flag(v.path), vault_flag(v.path)))
    say('')
    wrap('To watch the pipeline work first, `pqb grind run PACKET --partial 2` asks for two bytes '
         'of DER structure instead of a full solve: about 2^16 tries rather than 2^46, a couple '
         'of minutes. A partial solve cannot spend this script.')
    return 0


def _fee_arg(x):
    """An integer number of sats, or 'auto'."""
    if str(x).strip().lower() == 'auto':
        return 'auto'
    try:
        v = int(x)
    except ValueError:
        raise argparse.ArgumentTypeError('a number of sats, or auto') from None
    if v <= 0:
        raise argparse.ArgumentTypeError('the fee must be positive')
    return v


def _human(n):
    if n <= 0:
        return '0'
    import math
    return '2^%.1f' % math.log2(n)


def _grind_run(a):
    packet = _grind.Packet.load(a.packet)
    outdir = a.out or os.path.dirname(os.path.abspath(a.packet))
    prog = _grind.load_progress(outdir, packet['stage'], packet.digest) if a.resume else None
    if prog:
        start = prog['nonce_next']
    elif a.start is not None:
        if not (packet['nonce_start'] <= a.start < packet['nonce_start'] + packet['nonce_count']):
            raise PqbError('--start %d is outside this packet\'s range' % a.start)
        start = a.start
    else:
        start = packet['nonce_start']
    count = a.count if a.count else packet['nonce_count'] - (start - packet['nonce_start'])
    head('Grinding stage %d (%s) of %s %s' % (packet['stage'], packet['kind'], packet['config'],
                                              packet.get('version', '')))
    kv('search space', _human(packet['nonce_space']))
    kv('starting at', '%s%s' % (format(start, ','), '  (resumed)' if prog else ''))
    kv('tries per nonce', _tries_per_nonce(packet))
    kv('target', 'a full DER solve (p ~ 2^-46 per try)' if not a.partial
       else '%d bytes of DER structure (p ~ 2^-%d per try)' % (a.partial, 8 * a.partial))
    say('')

    t_last = [time.time()]

    def progress(step, searched, elapsed, best):
        if time.time() - t_last[0] < 1.0:
            return
        t_last[0] = time.time()
        rate = searched / elapsed if elapsed else 0
        sys.stderr.write('\r  %s nonces, %s tries, %s tries/s, best DER prefix %d bytes   '
                         % (format(step, ','), format(searched, ','), format(int(rate), ','),
                            best.der_bytes if best else 0))
        sys.stderr.flush()

    deadline = time.time() + a.seconds if a.seconds else None
    where = {}
    cand, searched, elapsed = _grind.search(
        packet, start=start, count=count, target_der_bytes=a.partial, progress=progress,
        deadline=deadline, state=where)
    sys.stderr.write('\r' + ' ' * 90 + '\r')
    rate = searched / elapsed if elapsed else 0
    kv('searched', '%s tries in %.1f s = %s tries/s'
       % (format(searched, ','), elapsed, format(int(rate), ',')))
    solved = cand is not None and (
        (cand.der_bytes >= a.partial) if a.partial
        else (_grind.parse_strict_der(cand.digest) is not None))
    if cand:
        kv('best digest', cand.digest.hex())
        kv('DER prefix', '%d bytes' % cand.der_bytes)
        kv('at nonce', format(cand.nonce, ','))
        if packet['kind'] == 'pinning':
            lt, seq = _grind.pin_fields(cand.nonce)
            kv('which is', 'nLockTime %d, nSequence 0x%08x' % (lt, seq))
    if solved:
        path = os.path.join(outdir, 'stage%d.result.json' % packet['stage'])
        _grind.write_result(path, packet, cand, searched, elapsed,
                            note='partial solve, %d DER bytes' % cand.der_bytes if a.partial
                            else 'full DER solve')
        head('SOLVED' if not a.partial else 'PARTIAL SOLVE')
        kv('written', path)
        if a.partial:
            wrap('This is not a spendable solution: it matched %d bytes of DER structure, roughly '
                 '1 part in 2^%d of the real search. It shows the pipeline (sighash, key '
                 'recovery, hash ladder, DER test) is wired up correctly.'
                 % (cand.der_bytes, 46 - 8 * a.partial))
        say('')
        say('  pqb %sgrind verify %s' % (_vflag(a.vault), path))
    else:
        # the first nonce not yet searched: the search runs past its best candidate
        _grind.save_progress(outdir, packet['stage'], where.get('nonce_next', start + count),
                             searched, elapsed, cand, packet_sha256=packet.digest)
        head('No solution in this range')
        say('  progress saved; re-run with --resume to continue')
    head('What a real solve costs')
    est = _grind.estimate(get(packet['config'], packet.get('version')), rate)
    kv('this machine', '%s tries/s (one Python process)' % format(int(rate), ','))
    if est.get('days_at_this_rate'):
        kv('a full solve here', '%.0f days' % est['days_at_this_rate'])
    kv('research model', '%.2f GPU-hours = $%.2f  (RTX 4070 SUPER hours)'
       % (est['published_gpu_hours'], est['published_grind_usd']))
    wrap('This is the slow pure-Python reference grinder. The CUDA grinder (grinder/ in the '
         'repository) runs the same search on NVIDIA GPUs, and `pqb cloud grind` runs it on '
         'rented cards.', '  ')
    return 0 if solved else 2


def _tries_per_nonce(packet):
    menu = packet.get('menu') or {}
    k = menu.get('disclosed', 1) or 1
    pts = packet['recovery_points_wanted']
    enc = 1 if packet['only_33_byte_keys'] else 3
    lad = 1 << packet['ladder_levels']
    return '%d = %d recovery points x %d encodings x %d menu x %d ladder' % (
        pts * enc * k * lad, pts, enc, k, lad)


def _grind_verify(a):
    v = Vault.open(a.vault)
    result = _grind.load_result(a.result)
    pdir = os.path.dirname(os.path.abspath(a.result))
    packet = _grind.Packet.load(os.path.join(pdir, 'stage%d.packet.json' % result['stage']))
    head('Verifying returned work on the secure device')
    kv('packet', packet.digest[:16])
    kv('stage', '%d (%s)' % (packet['stage'], packet['kind']))
    kv('claimed by grinder', '%s tries at %s/s'
       % (format(result['searched'], ','), format(int(result['rate_per_second'] or 0), ',')))
    out = _grind.verify(v.lock, packet, result)
    say('')
    if out['pin_fields']:
        kv('pinning nonce', '%s = nLockTime %d, nSequence 0x%08x'
           % (format(out['nonce'], ','), out['pin_fields'][0], out['pin_fields'][1]))
    kv('recomputed digest', out['digest'])
    kv('matches the claim', 'yes')
    kv('DER prefix bytes', out['der_prefix_bytes'])
    kv('consensus-valid DER', 'YES' if out['valid_der'] else 'no -- not a spendable solution')
    if out['single_class_filter']:
        kv('outside SINGLE class',
           'yes' if out['outside_single_class'] else 'NO -- reject this and re-grind')
    else:
        kv('SINGLE-class filter', 'not needed: OP_0 DER-only tail, the hashtype byte is never '
                                  'read')
    if 'puzzle_key_recoverable' in out:
        kv('puzzle key recoverable', out['puzzle_key_recoverable'])
    say('')
    wrap('That check was one key recovery and one hash; the grinder did %s tries. That is why '
         'the search can run on hardware you do not trust.' % format(result['searched'], ','))
    v.record('grind-verified', stage=packet['stage'], digest=out['digest'],
             valid_der=out['valid_der'], nonce=result['solution']['nonce'])
    if not out['valid_der']:
        return 2
    if not out['hashtype_ok']:
        say('')
        say('REJECTED: the digest is in the SIGHASH_SINGLE family (last byte & 0x1f == 3),')
        say('and this stage computes its sighash and needs its check: that allows theft.')
        say('Re-grind it.')
        return 2
    return 0


def _grind_status(a):
    v = Vault.open(a.vault)
    d = v.grind_dir
    head('Grind state in %s' % d)
    found = False
    for name in sorted(os.listdir(d)):
        say('  ' + name)
        found = True
    if not found:
        say('  (nothing yet -- run `pqb grind export`)')
    return 0


def cmd_sign(a):
    v = Vault.open(a.vault)
    v.assert_not_broadcast('assemble another witness')
    v.assert_spend_state_known('assemble a witness')
    lock = v.lock
    lock.assert_cosig_matches()
    f = v.funding
    if not f:
        raise PqbError('not funded yet: `pqb deposit` first')
    from .address import from_script, to_script
    packet0 = os.path.join(v.grind_dir, 'stage0.packet.json')
    plan, pin_nonce, pin_from = _grind_plan_for_sign(v, a)
    if not lock.puzzles_elided and not (plan and plan['complete']):
        # a default selection no puzzle accepts would then block the grind's real one
        raise PqbError(
            'the grind has not solved every stage yet. A real-puzzle script only verifies with '
            'the ground selection, so there is nothing to sign. Finish the grind first: `pqb '
            '%sspend` continues it.' % _vflag(v.path))
    if pin_nonce is not None and os.path.isfile(packet0) and a.to is None:
        # the packet already names the outputs and the fee; nothing to re-choose
        tmpl = _grind.template_tx(_grind.Packet.load(packet0)['tx_template'], pin_nonce)
        outputs = [(o.nValue, o.scriptPubKey) for o in tmpl.vout]
        fee = f['amount'] - sum(o.nValue for o in tmpl.vout)
        if a.fee_sats is not None and a.fee_sats != fee:
            raise PqbError('the work packets were ground for a %s sat fee, not %s: a different '
                           'fee is a different transaction and voids every solution'
                           % (format(fee, ','), format(a.fee_sats, ',')))
        dest = (from_script(outputs[0][1], f['network']) or bytes(outputs[0][1]).hex()) \
            if len(outputs) == 1 else '(packet outputs)'
    else:
        fee = a.fee_sats if a.fee_sats is not None else DEFAULT_FEE_SATS
        if a.to:
            value = f['amount'] - fee
            if value <= 0:
                raise PqbError('fee %d >= funded amount %d' % (fee, f['amount']))
            outputs, dest = [(value, to_script(a.to, f['network']))], a.to
        else:
            outputs, dest = default_outputs(Node(a.node), f['amount'], fee, None)
    head('Assembling the witness')
    kv('input', '%s:%d' % (f['txid'], f['vout']))
    kv('', '%s sats' % format(f['amount'], ','))
    kv('output', '%s sats to %s' % (format(outputs[0][0], ','), dest))
    kv('fee', '%s sats' % format(fee, ','))
    if pin_nonce is not None:
        lt, seq = _grind.pin_fields(pin_nonce)
        kv('pinning nonce', '%s (%s): nLockTime %d, nSequence 0x%08x'
           % (format(pin_nonce, ','), pin_from, lt, seq))
    kw = {}
    if plan and plan['complete']:
        kw = dict(selection=plan['selection'], menu_pick=plan['menu_pick'],
                  hash_pick=plan['hash_pick'], puzzle_keys=plan['puzzle_keys'])
        kv('from the grind', 'every stage: selection %s, menu entries %s'
           % (plan['selection'], [st['menu_index'] for st in plan['stages']]))
    elif plan:
        kv('from the grind', 'stage 0 only; stages %d..%d have no solution yet'
           % (len(plan['stages']), lock._res['params']['R']))
    sp = Spend.assemble(lock, f, outputs, pin_nonce=pin_nonce, **kw)
    if pin_nonce is not None and os.path.isfile(packet0):
        _grind.assert_bound(_grind.Packet.load(packet0), sp.tx, pin_nonce)
    if plan and plan['complete']:
        for st, z in zip(plan['stages'], sp.sighashes):
            if st['z'] != z:
                raise PqbError('stage %d: the assembled spend has sighash %s, the grind solved '
                               '%s' % (st['stage'], z[:16], st['z'][:16]))
    say('')
    kv('scriptSig', '%s bytes, %d items' % (format(sp.scriptsig_bytes, ','),
                                            len(lock._res['slots'])))
    kv('spend tx', '%s vB' % format(sp.vsize, ','))
    kv('txid', sp.txid)
    kv('FindAndDelete nFound', '%s per stage (pinning, then each round)' % sp.nfound)
    for i, z in enumerate(sp.sighashes):
        kv('sighash stage %d' % i, z)
    head('What this witness publishes')
    ex = sp.exposure_summary()
    kv('secrets revealed', '%d (%d HORS preimages, %d menu entries, %d ladder preimages)'
       % (ex['revealed_secret_count'], ex['hors_preimages'], ex['menu_entries'],
          ex['ladder_preimages']))
    kv('security now', 'Grover %.2f' % ex['grover_now'])
    kv('if a 2nd is published', 'Grover %.2f -- below NIST Category 1'
       % ex['grover_after_a_second_witness'])
    now = sp.record()['revealed_preimage_fingerprints']
    if v.assert_witness_replaceable(now):
        say('')
        wrap('Replacing the witness already in this vault. It publishes the same %d secrets, so '
             'the exposure is unchanged and only the transaction differs. Still only one of them '
             'may ever be broadcast.' % len(now))
    v.set_spend(dict(sp.record(), destination=dest, fee_sats=fee))
    v.record('witness-assembled', txid=sp.txid, scriptsig_bytes=sp.scriptsig_bytes,
             destination=dest, revealed_count=ex['revealed_secret_count'])
    if getattr(a, 'psbt', None):
        path = _write_spend_psbt(a, v, sp)
        head('PSBT')
        kv('written', '%s (BIP174 v0, vault input finalized)' % path)
        wrap('Any PSBT tool can inspect or extract it. It carries the whole witness: publish it '
             'only through `pqb broadcast`, which locks the vault first.', '  ')
    if getattr(a, '_in_spend', False):
        return 0
    head('Next')
    say('  pqb %sverify' % _vflag(v.path))
    say('  pqb %sbroadcast   -- ONCE. There is no second attempt.' % _vflag(v.path))
    return 0


def _write_spend_psbt(a, v, sp):
    from test_framework.messages import tx_from_hex
    from . import psbt as _psbt
    f = v.funding
    raw = f.get('raw')
    if not raw:
        try:
            from .chain import open_chain
            raw = open_chain(a, network=f['network']).tx_hex(f['txid'])
        except PqbError:
            raw = None                    # a finalized input does not strictly need it
    tx = tx_from_hex(sp.raw_hex)
    inp = {'final_scriptsig': bytes(tx.vin[0].scriptSig),
           'non_witness_utxo': bytes.fromhex(raw) if raw else None,
           'proprietary': {_psbt.PQ_SCRIPT_SHA256: bytes.fromhex(v.lock.sha256),
                           _psbt.PQ_CONFIG: v.lock.config.tag.encode(),
                           _psbt.PQ_VERSION: v.lock.config.version.encode(),
                           _psbt.PQ_NOTE: b'pqb vault spend: one broadcast only, via '
                                          b'`pqb broadcast`'}}
    data = _psbt.build(tx, [inp])
    path = a.psbt
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as fh:
        fh.write(_psbt.b64(data) + '\n')
    return path


def _grind_plan_for_sign(v, a):
    """(plan, pin nonce, where it came from). `--pin-nonce` wins; else the grind directory."""
    if a.pin_nonce is not None:
        return None, a.pin_nonce, '--pin-nonce'
    partial = getattr(a, 'accept_partial_solves', False)   # test-suite rehearsals only
    if partial and not v.lock.puzzles_elided:
        raise PqbError('partial solves are for test rehearsals on an elided-puzzle script; '
                       'this script has real puzzles, and a partial solve cannot spend it')
    plan = _grind.witness_plan(v.lock, v.grind_dir, require_full=not partial)
    if plan is None:
        return None, None, None
    return plan, plan['pin_nonce'], ('verified stage-0 solution' if not partial
                                     else 'verified stage-0 PARTIAL solve (rehearsal)')


def cmd_check(a):
    v = Vault.open(a.vault) if Vault.exists(a.vault) else None
    lock = v.lock if v else Lock.reproduce(config_from_args(a))
    sp = _rebuild_spend(v) if v and v.spend else None
    if v is None:
        # a throwaway spend of a made-up outpoint, so the spend-level rules run too
        sp = Spend.assemble(lock, {'txid': '11' * 32, 'vout': 0, 'amount': 100000},
                            [(90000, bytes([0x51]))])
    results = _rules.run_all(lock, sp, deep=a.deep)
    if a.json:
        return dump([{'id': r.id, 'title': r.title, 'status': s, 'detail': d, 'why': r.why,
                      'source': r.source} for r, s, d in results])
    head('Correctness rules for %s (%s)' % (lock.config.label, lock.sha256[:16]))
    for r, s, d in results:
        say('%-5s %s' % (s.upper(), _cap(r.title)))
        wrap(d, '      ')
    bad = _rules.failures(results)
    say('')
    if bad:
        say('FAIL -- %d failing: %s' % (len(bad), '; '.join(r.title for r, _s, _d in bad)))
        return 1
    skipped = [r for r, s, _d in results if s == _rules.SKIP]
    tail = (', %d skipped: %s' % (len(skipped), '; '.join(r.title for r in skipped))
            if skipped else '')
    say('PASS -- %d checked%s' % (len(results) - len(skipped), tail))
    if not a.deep and any(r.id == 'R6' for r in skipped):
        say('       `--deep` runs the one-role prover: one Core verification per witness slot.')
    return 0


def _rebuild_spend(v):
    """Re-assemble the stored spend from its serialised transaction, so nothing is re-chosen."""
    rec = v.spend
    from test_framework.messages import tx_from_hex
    tx = tx_from_hex(rec['raw'])
    outs = [(o.nValue, o.scriptPubKey) for o in tx.vout]
    menu_pick = {('pin' if k == 'pin' else int(k)): j
                 for k, j in (rec.get('menu_pick') or {}).items()}
    sp = Spend.assemble(v.lock, v.funding, outs, locktime=tx.nLockTime,
                        sequence=tx.vin[0].nSequence,
                        selection=[list(s) for s in rec['selection']],
                        menu_pick=menu_pick or None, hash_pick=rec.get('hash_pick') or None,
                        puzzle_keys={k: bytes.fromhex(h)
                                     for k, h in (rec.get('puzzle_keys') or {}).items()})
    if sp.raw_hex != rec['raw']:
        raise PqbError('the stored spend does not rebuild to the same transaction, so pqb '
                       'will not use it. Re-run `pqb sign`.')
    return sp


def cmd_verify(a):
    v = Vault.open(a.vault)
    if not v.spend:
        raise PqbError('no witness assembled yet -- run `pqb sign`')
    sp = _rebuild_spend(v)
    rep = sp.verify(deep=a.deep)
    if a.json:
        return dump(rep)
    head('Verifying %s' % rep['txid'])
    kv('oracle', rep['oracle'])
    wrap(rep['oracle_describe'], '  ')
    say('')
    kv('consensus flags', ' '.join(rep['consensus_flags']))
    kv('VerifyScript', {True: 'ACCEPTED', False: 'REJECTED', None: 'not run'}[rep['verify_script']])
    if rep['verify_script'] is False:
        kv('error', rep['verify_script_error'])
    kv('FindAndDelete nFound', rep['find_and_delete_nfound'])
    kv('opcodes', '%d / 201' % rep['opcodes'])
    kv('script bytes', '%s / 10,000' % format(rep['script_bytes'], ','))
    kv('scriptSig bytes', format(rep['scriptsig_bytes'], ','))
    kv('spend vsize', format(rep['spend_vsize'], ','))
    head('Rules')
    for r in rep['rules']:
        say('  %-5s %s' % (r['status'].upper(), _cap(r['title'])))
    if rep['rules_failed']:
        say('')
        say('FAILING: %s. See `pqb check`.'
            % '; '.join(r['title'] for r in rep['rules'] if r['status'] == _rules.FAIL))
        return 1
    if rep['verify_script'] is None:
        warn_elided(v.lock)
        head('Nothing here ran VerifyScript')
        wrap('The rules above checked the script bytes, but no consensus engine has looked at '
             'this transaction. `pqb doctor` shows whether the included checker is in use. '
             'On regtest, `pqb broadcast` either mines it or does not.')
        say('')
        say('exit 2: rules checked, consensus not.')
        return 2
    warn_elided(v.lock)
    return 0


CONFIRM = 'i understand this can only happen once'


def _assert_funding_live(v, sp, chain):
    """The spend must spend the recorded funding output, confirmed and unspent. Publishing
    against anything else discloses the secrets and leaves the real output needing a second
    witness."""
    f = v.funding
    prev = sp.tx.vin[0].prevout
    if ('%064x' % prev.hash, prev.n) != (f['txid'], f['vout']):
        raise PqbError('the witness spends %064x:%d, not the recorded funding output %s:%d'
                       % (prev.hash, prev.n, f['txid'], f['vout']))
    live = [u for u in chain.utxos(v.lock.script)
            if (u['txid'], u['vout']) == (f['txid'], f['vout'])]
    if not live:
        raise PqbError(
            'the funding output %s:%d is not an unspent output of this script on %s. Either the '
            'funding transaction is not mined (or was replaced by one with another txid: check '
            '`pqb watch`), or it is already spent. Nothing was published.'
            % (f['txid'], f['vout'], chain.describe()))
    if not live[0]['height']:
        raise PqbError('the funding output %s:%d has no confirmation yet. Wait for it to be '
                       'mined before publishing the witness; nothing was published.'
                       % (f['txid'], f['vout']))


def _preflight(a, v, sp, chain, via, network, rep):
    """Everything that can be checked before the vault is locked, since a failed submission
    after locking strands the vault."""
    from . import broadcast as _bc
    _assert_funding_live(v, sp, chain)
    if network == 'main' and via in ('slipstream', 'file') and rep['verify_script'] is not True:
        raise PqbError(
            'refusing to publish on mainnet without a local VerifyScript: via %s no node of yours '
            'judges the witness before a third party sees it, and a rejected witness cannot be '
            'replaced. Build the linked Core oracle (see `pqb doctor`) and retry; nothing was '
            'published.'
            % via)
    if via == 'slipstream' and network in _bc.SLIPSTREAM_API:
        fee = v.spend.get('fee_sats')
        if fee is not None:
            rate, want, warn = _bc.fee_floor(fee, sp.vsize, slipstream=_bc.Slipstream(network))
            if warn:
                raise PqbError(
                    '%s Slipstream would refuse it after the vault is locked. The fee is part of '
                    'the ground transaction, so it cannot change: wait for the floor to fall and '
                    'retry, or hand the file to another miner (`--via file`). Nothing was '
                    'published.' % warn)


def _resubmit(a, v):
    """Send the already-published bytes again; the same witness reveals nothing new."""
    from . import broadcast as _bc
    from .chain import open_chain
    rec = v.broadcast_record()
    if rec is None:
        raise PqbError('nothing was published yet: use `pqb broadcast` without --resubmit')
    sp = _rebuild_spend(v)
    if not rec.get('txid') or rec['txid'] != sp.txid:
        raise PqbError('the stored witness (%s) is not the one that was published (%s); '
                       'refusing' % (sp.txid[:16], (rec.get('txid') or 'unknown')[:16]))
    network = v.funding['network']
    chain = open_chain(a, network=network)
    if chain.network() != network:
        raise PqbError('the vault is funded on %s but the chain backend is %s'
                       % (network, chain.network()))
    via = _bc.check_method(a.via or _bc.default_method(network), network)
    head('Resubmitting the published transaction')
    kv('txid', sp.txid)
    kv('via', via)
    try:
        res = _bc.submit(sp.raw_hex, via, chain, os.path.join(v.path, 'outbox'),
                         'spend-%s.hex' % sp.txid, network=network)
    except PqbError as e:
        v.record('broadcast-failed', txid=sp.txid, via=via, resubmit=True, error=str(e)[:400])
        say('SUBMISSION FAILED: %s' % _reject_reason(e))
        return 1
    v.record('broadcast-handed-off', txid=sp.txid, via=via, resubmit=True, file=res.get('file'))
    if res.get('file'):
        kv('written', res['file'])
    if via == 'slipstream':
        _say_slipstream(res, v, network, sp.txid, 'spend')
    elif via == 'node':
        kv('node accepted', res.get('txid'))
    elif via == 'generateblock':
        kv('block', res.get('block'))
    return 0


def cmd_broadcast(a):
    v = Vault.open(a.vault)
    if getattr(a, 'resubmit', False):
        return _resubmit(a, v)
    v.assert_not_broadcast('broadcast')
    v.assert_spend_state_known('broadcast')
    if not v.spend:
        raise PqbError('no witness assembled yet -- run `pqb sign`')
    from . import broadcast as _bc
    from .chain import open_chain
    lock, sp = v.lock, _rebuild_spend(v)
    network = v.funding['network']
    chain = open_chain(a, network=network)
    if chain.network() != network:
        raise PqbError('the vault is funded on %s but the chain backend is %s'
                       % (network, chain.network()))
    lock.assert_fundable(network)
    via = _bc.check_method(a.via or _bc.default_method(network), network)
    rep = sp.assert_ready_to_broadcast(allow_unverified=a.accept_node_as_oracle)
    _preflight(a, v, sp, chain, via, network, rep)

    head('Broadcasting once')
    kv('network', '%s (%s)' % (network, chain.describe()))
    kv('via', via)
    kv('txid', sp.txid)
    kv('VerifyScript', {True: 'ACCEPTED', False: 'REJECTED', None: 'not run'}[rep['verify_script']])
    ex = sp.exposure_summary()
    kv('secrets published', ex['revealed_secret_count'])
    say('')
    wrap('After this, %d preimages are public and this script must never carry another witness. A '
         'second one takes %s from Grover %.2f to %.2f, below NIST Category 1. pqb records '
         'this in an append-only journal and drops a marker file, and there is no flag that '
         'overrides either.' % (ex['revealed_secret_count'], lock.config.label, ex['grover_now'],
                                ex['grover_after_a_second_witness']))
    if not a.confirm_single_broadcast:
        say('')
        say('Type the following to continue, or anything else to abort:')
        say('    %s' % CONFIRM)
        try:
            typed = input('> ').strip().lower()
        except EOFError:
            typed = ''
        if typed != CONFIRM:
            say('aborted; nothing was published')
            return 1
    _mainnet_gate(a, network, 'publish this spend on mainnet')
    if via != 'generateblock':
        return _broadcast_handoff(v, sp, chain, via, network)
    node = chain.node

    head('Step 1: offer it to the mempool, and watch it bounce')
    rc = node.relay_check(sp.raw_hex)
    kv('accepted', {True: 'yes', False: 'no', None: 'unknown'}[rc['accepted']])
    kv('reason', rc['reason'] or '(none given)')

    head('Step 2: miner-direct')
    wrap('A transaction that never enters a default mempool cannot be pinned, '
         'replacement-cycled or fee-diluted.', '  ')
    # lock the vault BEFORE the bytes leave: the only order that cannot produce a second witness
    v.arm_broadcast(sp.txid, 'generateblock', network, sp.revealed_secrets.values())
    kv('vault', 'locked (marker written before submission)')
    try:
        block = node.submit_miner_direct(sp.raw_hex)
    except PqbError as e:
        v.note_submit_failed(sp.txid, e)
        say('')
        say('SUBMISSION FAILED: %s' % _reject_reason(e))
        wrap('The vault stays locked: pqb cannot tell whether the transaction reached a miner, '
             'so it treats it as published. Retry the same bytes with `pqb broadcast '
             '--resubmit`; a second witness would cost the security outright.', '  ')
        return 1
    included = node.block_contains(block, sp.txid)
    still = node.outpoint_is_unspent(v.funding['txid'], v.funding['vout'])
    kv('block', block)
    kv('included', included)
    kv('funding output still unspent', still)
    v.confirm_broadcast(sp.txid, block, included)
    if not included or still:
        say('')
        say('The node did not do what it should have. Treat this vault as compromised and')
        say('investigate before anything else.')
        return 1
    head('Done -- and now the rules that outlive the spend')
    bullet('Do not chain anything off this transaction until it has confirmations: the txid is '
           'third-party malleable, so anything built on the unconfirmed output can be '
           'invalidated by a relayer. Never CPFP.')
    bullet('Do not produce another witness under this script, for any reason, including a fee that '
           'turned out too low.')
    bullet('%d secrets are now public, %d of them HORS preimages. One more preimage, by '
           'accident, costs another %.2f Grover bits.'
           % (ex['revealed_secret_count'], ex['hors_preimages'],
              lock.config.security['grover_bits']
              - lock.config.exposure['one_extra_preimage_grover']))
    return 0


def _say_slipstream(res, v, network=None, txid=None, role=None, next_line=True):
    """After a Slipstream submission: what MARA did with it, asked once."""
    if res.get('accepted'):
        kv('Slipstream accepted', res.get('message'))
        kv('status', '%s/status?txid=%s' % (res['url'], res.get('message')))
        if txid and network:
            st = _track(network, txid, v, role)
            kv('Slipstream state', st['state'] if st['state'] == 'held' else
               '%s: %s' % (st['state'], st['summary']))
            if st['state'] == 'held':
                wrap('MARA holds this %s for manual review: large transactions that break relay '
                     'policy wait for approval, usually within 1-3 business days. Questions to %s, '
                     'quoting txid %s. Do not resubmit or replace it.'
                     % (role or 'transaction', st.get('support_email', 'MARA'), txid), '  ')
    elif res.get('api'):
        wrap('Slipstream\'s API is %s. Open %s, paste the contents of that file, and submit.'
             % (res['api'], res['url']), '  ')
    if next_line:
        say('  pqb %swatch --follow   reports the approval and the confirmation' % _vflag(v.path))


def _broadcast_handoff(v, sp, chain, via, network):
    """Every route but regtest's generateblock: the vault is locked, then the bytes leave."""
    from . import broadcast as _bc
    say('')
    v.arm_broadcast(sp.txid, via, network, sp.revealed_secrets.values())
    kv('vault', 'locked (marker written before the transaction leaves this machine)')
    kv('to a miner', 'via %s' % via)
    try:
        res = _bc.submit(sp.raw_hex, via, chain, os.path.join(v.path, 'outbox'),
                         'spend-%s.hex' % sp.txid, network=network)
    except PqbError as e:
        v.note_submit_failed(sp.txid, e)
        say('')
        say('SUBMISSION FAILED: %s' % _reject_reason(e))
        wrap('The vault stays locked: pqb cannot tell whether the transaction reached anyone. '
             'Retry the same bytes: `pqb broadcast --resubmit` (any --via), or the file in '
             '%s/outbox, which is exactly them. Never a new witness.' % v.path, '  ')
        _bc.write_tx(os.path.join(v.path, 'outbox'), 'spend-%s.hex' % sp.txid, sp.raw_hex)
        return 1
    v.record('broadcast-handed-off', txid=sp.txid, via=via, file=res.get('file'),
             node_txid=res.get('txid'))
    if res.get('file'):
        kv('written', res['file'])
    if via == 'slipstream':
        _say_slipstream(res, v, network, sp.txid, 'spend', next_line=False)
        wrap('Confirmation can take hours. Do not submit a different '
             'transaction, and do not bump the fee.', '  ')
    elif via == 'node':
        kv('node accepted', res.get('txid'))
    head('Next')
    say('  pqb %swatch --follow   reports the approval and the confirmation' % _vflag(v.path))
    return 0


#: Commands that never touch a vault, or pick their own (new, restore).
_NO_VAULT = {'configs', 'cost', 'rules', 'doctor', 'node', 'regress', 'slipstream', 'new', 'list',
             'vaults', 'restore'}
#: Commands that use a vault when there is one, and work without.
_OPTIONAL_VAULT = {'inspect', 'check', 'cloud'}


def resolve_context(a):
    """Settle the vault, the network and the chain backend before a command runs.

    The vault: --vault (a name in ~/.pqb/vaults, or a path), else $PQB_VAULT, else the one `pqb new`
    made last. The network: what the vault records (a different --network is an error),
    else --network / --testnet. The backend: --esplora or --node if given, else mempool.space on
    main and testnet4 and the docker node on regtest. What the user actually typed is kept in
    `a._given`, so suggested next commands repeat only that."""
    from . import home
    if getattr(a, 'testnet', False):
        if a.network not in (None, 'testnet4'):
            raise PqbError('--testnet and --network %s disagree' % a.network)
        a.network = 'testnet4'
    a._given = {'esplora': a.esplora, 'node': a.node, 'network': a.network}
    cmd = getattr(a, 'cmd', None)
    arg = a.vault or (None if cmd in ('new', 'restore') else os.environ.get(home.VAULT_ENV))
    if arg:
        a.vault = home.vault_path(arg)
    elif cmd == 'init':
        a.vault = os.path.abspath(home.LEGACY_DEFAULT)
    elif cmd in _NO_VAULT:
        a.vault = None
    else:
        try:
            a.vault = home.default_vault()
        except PqbError:
            if cmd not in _OPTIONAL_VAULT and not getattr(a, 'bench', None):
                raise
            a.vault = None
    if a.vault and cmd not in ('init', 'new', 'restore') and Vault.exists(a.vault):
        net = home.network_of(a.vault)
        if net and a.network and a.network != net:
            raise PqbError('%s is a %s vault, not %s' % (home.shown(a.vault), net, a.network))
        a.network = a.network or net
    if not a.network and (cmd == 'new' or (cmd in ('restore', 'vaults') and not (
            getattr(a, 'bip85', None) or getattr(a, 'bip85_words', None)))):
        a.network = 'main'
    if not a.esplora and not a.node and a.network in ('main', 'testnet4'):
        a.esplora = 'default'
    a.node = a.node or 'docker:' + DEFAULT_CONTAINER


def build_parser():
    p = argparse.ArgumentParser(
        prog='pqb',
        description='PQB (Post-Quantum Bitcoin) outputs: quantum-resistant Bitcoin spending '
                    'with no fork. Unaudited research code.',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='Start with:\n'
               '  pqb new --testnet         a vault on testnet4 (no --testnet: mainnet)\n'
               '  pqb deposit               an address to pay; moves the payment into the vault\n'
               '  pqb watch --follow        until the vault is mined\n'
               '  pqb spend --to ADDRESS    rents GPUs, signs, broadcasts\n')
    p.add_argument('--vault', metavar='NAME|DIR',
                   help='a vault in ~/.pqb/vaults, or a vault folder (a path). Default: '
                        '$PQB_VAULT, else the one `pqb new` made last')
    p.add_argument('--node', metavar='SPEC',
                   help='docker:CONTAINER or http://user:pass@host:port (default on regtest: '
                        'docker:%s)' % DEFAULT_CONTAINER)
    p.add_argument('--json', action='store_true', help='machine-readable output where available')
    p.add_argument('--esplora', metavar='URL', help='read the chain from an Esplora server '
                   'instead of --node: a URL, or "default" for mempool.space (the default on '
                   'main and testnet4)')
    p.add_argument('--network', choices=['main', 'testnet4', 'regtest'],
                   help='the network. A vault knows its own; `new` defaults to main')
    p.add_argument('--testnet', action='store_true', help='same as --network testnet4')
    p.add_argument('--accept-mainnet-risk', action='store_true',
                   help='skip the typed confirmation before touching mainnet')
    sub = p.add_subparsers(dest='cmd')
    from . import cloudcli, seedcli, spendcli
    seedcli.add_start_parsers(sub)
    spendcli.add_parser(sub)

    s = sub.add_parser('configs', help='the published construction')
    s.set_defaults(func=cmd_configs)

    s = sub.add_parser('cost', help='what a spend costs, and where each number came from')
    s.add_argument('config', nargs='?')
    add_version_arg(s)
    s.add_argument('--live', action='store_true', help='also re-run the cost model now')
    s.add_argument('--feerate', type=float, metavar='SAT_VB',
                   help='price the chain footprint at this fee rate (default 1)')
    s.add_argument('--btc-usd', type=float, metavar='USD',
                   help='price at this bitcoin price (default 85000)')
    s.set_defaults(func=cmd_cost)

    s = sub.add_parser('inspect', help='explain a locking script in human terms')
    s.add_argument('config', nargs='?', help='a configuration tag; default is the vault, else %s'
                   % DEFAULT)
    add_version_arg(s)
    s.add_argument('--witness', action='store_true', help='the scriptSig layout')
    s.add_argument('--disasm', action='store_true', help='annotated disassembly')
    s.add_argument('--section', help='only this section, e.g. "round 0"')
    s.add_argument('--limit', type=int, help='stop after N tokens')
    s.set_defaults(func=cmd_inspect)

    s = sub.add_parser('rules', help='the correctness and operational rules')
    s.set_defaults(func=cmd_rules)

    s = sub.add_parser('doctor', help='what is available in this environment')
    s.set_defaults(func=cmd_doctor)

    s = sub.add_parser('node', help='manage a disposable regtest node')
    s.add_argument('action', choices=['up', 'down', 'status'])
    s.add_argument('--container', default=DEFAULT_CONTAINER)
    s.set_defaults(func=cmd_node)

    s = sub.add_parser('regress', help='re-derive all 24 frozen research artefacts')
    s.add_argument('--fast', action='store_true', help='skip Core (about 6 seconds)')
    s.set_defaults(func=cmd_regress)

    s = sub.add_parser('init', help='create a vault: a new seed and a new locking script')
    s.add_argument('config', nargs='?', help='default %s' % DEFAULT)
    add_version_arg(s)
    s.add_argument('--seed-file', metavar='PATH',
                   help='read the seed as hex from PATH instead of generating one. There is no '
                        '--seed: a seed on the command line lands in ps and your shell history')
    seedcli.add_seed_args(s)
    s.set_defaults(func=cmd_init)

    s = sub.add_parser('status', help='vault state and journal')
    s.set_defaults(func=cmd_status)

    s = sub.add_parser('address', help='the funding target (there is no address)')
    s.set_defaults(func=cmd_address)

    s = sub.add_parser('fund', help='fund the lock: from the node wallet, or from any wallet')
    s.add_argument('--amount', type=float, default=0.001, help='BTC (default %(default)s)')
    s.add_argument('--feerate', type=float, default=5.0, help='sat/vB (default %(default)s)')
    s.add_argument('--request', metavar='DIR', help='write what another wallet needs to fund '
                   'the vault (Bitcoin Core, Electrum)')
    s.add_argument('--import', dest='import_tx', metavar='FILE',
                   help='a funding transaction your wallet signed: raw hex or a finalized PSBT')
    s.add_argument('--via', choices=['generateblock', 'node', 'slipstream', 'file'],
                   help='how it reaches a miner: generateblock (regtest), slipstream (MARA\'s '
                        'API: mainnet, testnet4), node (sendrawtransaction on --node: funding '
                        'only, on test networks), file')
    s.set_defaults(func=cmd_fund)

    s = sub.add_parser('watch', help='the vault on chain, through standard indexers')
    s.add_argument('--record', action='store_true',
                   help='record a funding output found on chain as this vault\'s funding')
    s.add_argument('--follow', action='store_true',
                   help='keep watching until the funding and any spend are confirmed, printing '
                        'each change (Slipstream: held for review -> approved -> mined)')
    s.add_argument('--interval', type=float, default=120, metavar='SECS',
                   help='with --follow: seconds between looks (default %(default)s)')
    s.set_defaults(func=cmd_watch)

    s = sub.add_parser('slipstream', help='where any transaction stands at MARA Slipstream '
                       '(read-only; --network main or testnet4, default main)')
    s.add_argument('action', choices=['status'])
    s.add_argument('txid')
    s.add_argument('--follow', action='store_true',
                   help='keep asking until it is mined, printing each change')
    s.add_argument('--interval', type=float, default=120, metavar='SECS',
                   help='with --follow: seconds between looks (default %(default)s)')
    s.set_defaults(func=cmd_slipstream)

    s = sub.add_parser('grind', help='the puzzle search: export, run, verify; `local` grinds on '
                                     'this Mac\'s GPU')
    s.add_argument('action', choices=['export', 'run', 'verify', 'status', 'gpu-problem',
                                      'gpu-import', 'local'])
    s.add_argument('packet', nargs='?', help='for `run`: a packet file')
    s.add_argument('result', nargs='?', help='for `verify`: a result file')
    s.add_argument('--stage', type=int, help='only this stage')
    s.add_argument('--menu-points', type=int, metavar='N',
                   help='export only N menu points per stage (default: all)')
    s.add_argument('--to', help='for `export`: the destination the spend will pay. The packets '
                                'are bound to it')
    s.add_argument('--fee-sats', type=_fee_arg, default=DEFAULT_FEE_SATS,
                   help='for `export`: the fee the spend will pay, in sats, or "auto": the '
                        'higher of Slipstream\'s live floor and the next-block rate (x1.5 on '
                        'mainnet) (default %(default)s). It can never be raised afterwards')
    s.add_argument('--out', metavar='DIR')
    s.add_argument('--partial', type=int, metavar='BYTES',
                   help='stop at BYTES of DER structure instead of a full solve (try 2)')
    s.add_argument('--start', type=int, metavar='N', help='for `run`: first nonce to try')
    s.add_argument('--count', type=int, help='nonces to try')
    s.add_argument('--seconds', type=float, help='stop after N seconds')
    s.add_argument('--resume', action='store_true')
    s.add_argument('--gate-bits', type=int, default=24, metavar='B',
                   help='for gpu-problem/gpu-import: digest prefix the GPU reports (default 24)')
    s.add_argument('--stop-after', type=int, metavar='STAGE',
                   help='for local: stop once this stage is solved')
    s.add_argument('--bench', type=float, nargs='?', const=8.0, metavar='SECS',
                   help='for local: measure this GPU on each stage kind (default 8 s each) and '
                        'print the expected time of a whole spend; grinds nothing')
    s.set_defaults(func=cmd_grind)

    s = sub.add_parser('sign',
                       help='assemble the witness: hash secrets plus the ECDSA co-signature')
    s.add_argument('--psbt', metavar='FILE', help='also write the spend as a PSBT (BIP174) with '
                   'the vault input finalized')
    s.add_argument('--to', help='destination address (default: a fresh one from the node)')
    s.add_argument('--fee-sats', type=int, default=None,
                   help='default %d, or the fee the work packets were ground for'
                        % DEFAULT_FEE_SATS)
    s.add_argument('--pin-nonce', type=int, metavar='N',
                   help='the pinning stage\'s solved nonce (sets nLockTime and nSequence). '
                        'Default: the verified solutions in the vault\'s grind directory')
    s.set_defaults(func=cmd_sign)

    s = sub.add_parser('check', help='run the correctness rules')
    s.add_argument('config', nargs='?')
    add_version_arg(s)
    s.add_argument('--deep', action='store_true', help='include the Core one-role prover')
    s.set_defaults(func=cmd_check)

    s = sub.add_parser('verify', help='full verification report for the assembled spend')
    s.add_argument('--deep', action='store_true')
    s.set_defaults(func=cmd_verify)

    s = sub.add_parser('broadcast', help='publish the spend, miner-direct, once')
    s.add_argument('--confirm-single-broadcast', action='store_true',
                   help='skip the typed confirmation (for scripts)')
    s.add_argument('--accept-node-as-oracle', action='store_true',
                   help='proceed with no linked oracle and let the node be the judge')
    s.add_argument('--resubmit', action='store_true',
                   help='send the already-published transaction again, byte for byte (after a '
                        'failed or dropped submission). Reveals nothing new')
    s.add_argument('--via', choices=['generateblock', 'node', 'slipstream', 'file'],
                   help='how it reaches a miner: generateblock (regtest), slipstream (MARA\'s '
                        'API: mainnet, testnet4), node (sendrawtransaction on --node: funding '
                        'only, on test networks), file')
    s.set_defaults(func=cmd_broadcast)

    cloudcli.add_parser(sub)
    seedcli.add_parsers(sub)
    _accept_globals_after_subcommand(sub)
    return p


def _accept_globals_after_subcommand(sub):
    """Accept the global options after the subcommand too (`pqb watch --vault v0`).
    default=SUPPRESS, so a subcommand only overrides what was actually given."""
    def add(sp):
        sp.add_argument('--vault', metavar='NAME|DIR', default=argparse.SUPPRESS,
                        help=argparse.SUPPRESS)
        sp.add_argument('--node', metavar='SPEC', default=argparse.SUPPRESS, help=argparse.SUPPRESS)
        sp.add_argument('--esplora', metavar='URL', default=argparse.SUPPRESS,
                        help=argparse.SUPPRESS)
        sp.add_argument('--network', choices=['main', 'testnet4', 'regtest'],
                        default=argparse.SUPPRESS, help=argparse.SUPPRESS)
        sp.add_argument('--testnet', action='store_true', default=argparse.SUPPRESS,
                        help=argparse.SUPPRESS)
        sp.add_argument('--accept-mainnet-risk', action='store_true', default=argparse.SUPPRESS,
                        help=argparse.SUPPRESS)
        sp.add_argument('--json', action='store_true', default=argparse.SUPPRESS,
                        help=argparse.SUPPRESS)
        for action in sp._actions:
            if isinstance(action, argparse._SubParsersAction):
                for child in action.choices.values():
                    add(child)
    for sp in sub.choices.values():
        add(sp)


def main(argv=None, _test_overrides=None):
    """`_test_overrides` sets attributes the parser never defines (`_elide`,
    `accept_partial_solves`). Only the test suite's rehearsal helper passes it."""
    p = build_parser()
    a = p.parse_args(argv)
    for k, v in (_test_overrides or {}).items():
        setattr(a, k, v)
    if not getattr(a, 'func', None):
        p.print_help()
        return 0
    if getattr(a, 'cmd', None) == 'grind' and a.action == 'verify' and a.result is None:
        a.result, a.packet = a.packet, None
    try:
        resolve_context(a)
        return a.func(a) or 0
    except PqbError as e:
        say('')
        say('error: %s' % e)
        return 1
    except KeyboardInterrupt:
        say('')
        return 130


if __name__ == '__main__':
    sys.exit(main())
