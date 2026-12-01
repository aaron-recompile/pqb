"""`pqb spend --to ADDRESS`: the whole withdrawal in one command.

It runs the steps a vault goes through anyway, each one only if the vault has not done it yet:

    pqb grind export --to ADDRESS --fee-sats auto      bind the grind to this exact spend
    pqb cloud check                                    is GPU rental set up?
    pqb cloud grind --max-usd 20                       solve the puzzles on rented GPUs
    pqb sign                                           assemble the witness
    pqb broadcast                                      once, miner-direct (Slipstream)

With --local the grind runs on this Mac's own GPU instead (Apple silicon, Metal): nothing is
rented, and step 3 is `pqb grind local`.

So it resumes: run it again after an interruption and it continues from the vault's state. Once
the grind is exported, the destination and the fee are fixed, and a different --to is refused.
One confirmation up front covers renting the GPUs and the broadcast.
"""
import argparse
import os

from .cli import (_fee_arg, _grind_summary, _mainnet_gate, auto_spend_fee, build_parser,
                  grind_estimate, head, kv, say, wrap)
from .errors import PqbError
from .vault import Vault

DEFAULT_MAX_USD = 20.0


def _step(a, v, title, argv, **extra):
    """Run one pqb command on this vault with this command's chain settings."""
    head(title)
    b = build_parser().parse_args(['--vault', v.path] + argv)
    for k in ('esplora', 'node', 'network', 'json', '_given', 'accept_mainnet_risk',
              '_mainnet_confirmed'):
        if hasattr(a, k):
            setattr(b, k, getattr(a, k))
    b._in_spend = True              # the steps leave the narration and the next step to `spend`
    for k, val in extra.items():
        setattr(b, k, val)
    return b.func(b) or 0


def _funding_confirmed(v, chain):
    """True if the recorded funding output is unspent and confirmed; raises if it is gone."""
    f = v.funding
    live = [u for u in chain.utxos(v.lock.script) if (u['txid'], u['vout']) == (f['txid'],
                                                                                f['vout'])]
    if not live:
        raise PqbError('the funding output %s:%d is not an unspent output of this vault on %s: '
                       'not mined yet (`pqb watch --follow`), or already spent. Nothing was '
                       'started.' % (f['txid'], f['vout'], chain.describe()))
    return live[0]['height'] > 0


def _bound(v, network):
    """(destination, fee, output script hex) the exported grind is bound to, or None."""
    g = _grind_summary(v)
    if not g:
        return None
    outs = g['outputs']
    if len(outs) != 1:
        return ('(%d outputs)' % len(outs), g['fee_sats'], None)
    return (outs[0]['address'] or outs[0]['script_pubkey'], g['fee_sats'],
            outs[0]['script_pubkey'])


def _ask(a, network, what):
    """The one confirmation: the mainnet phrase on mainnet, "yes" elsewhere (--yes skips it)."""
    if network == 'main':
        _mainnet_gate(a, network, what)
        a._mainnet_confirmed = True
        return True
    if a.yes:
        return True
    say('')
    say('Type "yes" to %s. Anything else stops here; nothing has been rented or sent.' % what)
    try:
        typed = input('> ').strip().lower()
    except EOFError:
        typed = ''
    return typed == 'yes'


def cmd_spend(a):
    from . import grind as _grind
    from . import oracle as _oracle
    from .address import to_script
    from .chain import open_chain
    from .seedcli import vault_flag
    v = Vault.open(a.vault)
    flag = vault_flag(v.path)
    rec = v.broadcast_record()
    if rec is not None:
        say('This vault\'s withdrawal was already sent (txid %s).' % (rec.get('txid') or '?'))
        say('  pqb %swatch --follow     until it confirms' % flag)
        return 0
    if a.json:
        raise PqbError('`spend` prompts and runs for a while; with --json run its steps one by one')
    v.assert_spend_state_known('spend it')
    if a.local:
        from . import metal as _metal
        _metal.require()
    f = v.funding
    if not f:
        raise PqbError('not funded yet: `pqb %sdeposit` first' % flag)
    network = f['network']
    lock = v.lock
    bound = _bound(v, network)
    if bound:
        dest, fee, spk = bound
        if a.to and (spk is None or to_script(a.to, network).hex() != spk):
            raise PqbError(
                'this vault\'s grind is already bound to %s, not %s: the puzzle is a hash of that '
                'exact spend, so a new destination voids the work. Run `pqb %sspend` without --to '
                'to finish it. If no GPU has solved anything yet, `pqb %sgrind export --to '
                'ADDRESS --fee-sats auto` rebinds it first.' % (dest, a.to, flag, flag))
        if a.fee_sats not in (None, 'auto') and a.fee_sats != fee:
            raise PqbError('the grind is bound to a %s sat fee, not %s'
                           % (format(fee, ','), format(a.fee_sats, ',')))
        fee_note = 'fixed when the grind was exported'
    else:
        if not a.to:
            raise PqbError('say where the bitcoin goes: --to ADDRESS')
        to_script(a.to, network)                           # a wrong-network address stops here
        dest = a.to
    if network == 'main' and not _oracle.active().can_verify_script:
        raise PqbError(
            'a mainnet withdrawal is only broadcast after Bitcoin Core\'s own VerifyScript accepts '
            'it, and this machine has no linked Core oracle. The package includes one for macOS '
            'and Linux; `pqb doctor` says core-linked when it is in use. To compile your own: '
            '`src/pqb/_research/lab/build.sh /path/to/built/bitcoin`, then export PQB_SXLAB and '
            'PQB_T03LAB. Nothing was started.')
    chain = open_chain(a, network=network)
    if not _funding_confirmed(v, chain):
        raise PqbError('the vault\'s funding has no confirmation yet. Wait for it (`pqb %swatch '
                       '--follow`), then run this again. Nothing was started.' % flag)
    if not bound:
        if a.fee_sats in (None, 'auto'):
            fee, fee_note = auto_spend_fee(v, chain, a.to)
        else:
            fee, fee_note = a.fee_sats, 'given'
    plan = _grind.witness_plan(lock, v.grind_dir, require_full=True)
    solved = len(plan['stages']) if plan else 0
    total = lock._res['params']['R'] + 1
    grind_done = bool(plan and plan['complete'])

    head('Withdraw %s' % os.path.basename(v.path))
    kv('network', network)
    kv('vault holds', '%s sats' % format(int(f['amount']), ','))
    kv('sends', '%s sats to %s' % (format(int(f['amount']) - fee, ','), dest))
    kv('fee', '%s sats (%s)' % (format(fee, ','), fee_note))
    if grind_done:
        kv('GPU grind', 'done: every stage is solved')
    elif a.local:
        from .localgrind import _dur, spend_estimate
        hours, gpu_name = spend_estimate(lock, solved, log=lambda m: kv('this GPU', m))
        kv('GPU grind', '%son this Mac\'s GPU (%s)%s' % (
            '%d of %d stages solved; ' % (solved, total) if solved else '', gpu_name,
            ': about %s expected' % _dur(hours * 3600) if hours else ''))
    else:
        est = grind_estimate(lock, solved)
        kv('GPU grind', '%s%s, spending at most $%g on vast.ai' % (
            '%d of %d stages solved; ' % (solved, total) if solved else '',
            'about $%.0f, typically 10-30 minutes' % est[0] if est else 'rented GPUs',
            a.max_usd))
    kv('broadcast', 'once, via %s' % ('MARA Slipstream' if network != 'regtest' else
                                      'your regtest node'))
    say('')
    wrap('A vault is spent once and the fee can never be raised, so check the address. '
         'Interrupted, `pqb spend` picks up where it stopped.', '  ')
    if not _ask(a, network, 'send this withdrawal' if grind_done
                else 'grind on this Mac and send this withdrawal' if a.local
                else 'rent the GPUs and send this withdrawal'):
        say('stopped; nothing was rented or sent')
        return 1

    if not bound:
        rc = _step(a, v, 'Step 1: bind the grind to this spend',
                   ['grind', 'export', '--to', a.to, '--fee-sats', str(fee)])
        if rc:
            return rc
    if not grind_done and a.local:
        rc = _step(a, v, 'Step 2: grind on this Mac\'s GPU', ['grind', 'local'])
        plan = _grind.witness_plan(lock, v.grind_dir, require_full=True)
        if not (plan and plan['complete']):
            say('')
            wrap('The grind did not finish. Solved stages and a round\'s searched part are kept: '
                 '`pqb %sspend --local` continues from here.' % flag, '  ')
            return rc or 2
    elif not grind_done:
        rc = _step(a, v, 'Step 2: GPU rental', ['cloud', 'check'])
        if rc:
            say('')
            say('Fix the problem above, then run `pqb %sspend` again.' % flag)
            return rc
        rc = _step(a, v, 'Step 3: grind', ['cloud', 'grind', '--max-usd', '%g' % a.max_usd,
                                           '--yes'])
        plan = _grind.witness_plan(lock, v.grind_dir, require_full=True)
        if not (plan and plan['complete']):
            say('')
            wrap('The grind did not finish. Solved stages are kept: `pqb %sspend` continues '
                 'from here (`--max-usd N` for a bigger budget).' % flag, '  ')
            return rc or 2
    if not v.spend:
        rc = _step(a, v, 'Step %d: sign' % (3 if a.local else 4), ['sign'])
        if rc:
            return rc
    # On test networks the node or the miner is the judge when no linked Core oracle is built
    # (a rejection there costs test coins). On mainnet `broadcast` insists on the oracle anyway.
    argv = ['broadcast', '--confirm-single-broadcast']
    if network != 'main':
        argv.append('--accept-node-as-oracle')
    return _step(a, v, 'Step %d: broadcast' % (4 if a.local else 5), argv)


def add_parser(sub):
    s = sub.add_parser('spend', help='withdraw: rent GPUs, sign and broadcast, in one resumable '
                                     'command', description=__doc__,
                       formatter_class=argparse.RawDescriptionHelpFormatter)
    s.add_argument('--to', metavar='ADDRESS', help='where everything goes (fixed once the grind '
                                                   'starts)')
    s.add_argument('--max-usd', type=float, default=DEFAULT_MAX_USD, metavar='USD',
                   help='the most the GPU rental may spend (default %(default)g)')
    s.add_argument('--fee-sats', type=_fee_arg, default='auto',
                   help='the spend fee in sats, or "auto" (default): Slipstream\'s live floor or '
                        'the next-block rate, whichever is higher (x1.5 on mainnet)')
    s.add_argument('--yes', action='store_true',
                   help='skip the confirmation (not on mainnet: there --accept-mainnet-risk)')
    s.add_argument('--local', action='store_true',
                   help='grind on this Mac\'s GPU (Apple silicon) instead of renting GPUs')
    s.set_defaults(func=cmd_spend)
    return s
