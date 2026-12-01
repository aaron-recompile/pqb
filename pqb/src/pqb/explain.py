"""`pqb inspect`: the generator's per-byte role list, in human terms.

summary -- section by section, with this row's numbers.
witness -- scriptSig layout, bottom to top.
disasm -- every opcode and push, with the role it plays.
"""
import textwrap

CONTEXT_NOTES = {
    'init': 'setup',
    'depth guard': (
        'OP_DEPTH <W> OP_EQUALVERIFY. Pins the number of scriptSig items to exactly W. Two '
        'opcodes that remove the forger\'s one free move -- padding the bottom of his scriptSig, '
        'which costs him nothing because every depth-from-top stays the same. It replaces R*t '
        'per-selection clamps, and it fails loudly: get W wrong and the honest spending '
        'transaction stops verifying, where a wrong clamp cap fails silently.'),
    'co-signature': (
        'OP_DUP OP_HASH160 <h160> OP_EQUALVERIFY OP_CHECKSIGVERIFY: an ordinary ECDSA signature '
        'check, ANDed with everything after it. This is what makes PQB a hybrid signature scheme. '
        'A forger needs this signature AND the hash-based witness, so an attacker without a '
        'quantum computer stays at the full ECDSA bound however many hash-based witnesses are '
        'public. The script carries only the key\'s HASH160; the key and the signature appear in '
        'the scriptSig of the spending transaction. The signature commits to the whole '
        'transaction with SIGHASH_ALL, the only hashtype pqb signs.'),
    'pinning': (
        'The pinning stage. A hard-coded signature (or a menu entry unlocked by a secret) is '
        'checked against a public key the SPENDER supplies -- which forces that key to be the one '
        'recovered from this transaction\'s own signature hash. Nobody chooses it; the transaction '
        'does. Everything downstream hangs off that fingerprint. The DER-only puzzle\'s result is '
        'left on the stack where nothing reads it: OP_CHECKSIG enforces "the digest is valid DER" '
        'by failing hard otherwise, and the boolean it pushes carries no meaning.'),
    'shared chained table': (
        'The HORS table: n entries, each a tiny dummy signature immediately followed by its '
        'commitment, over a one-byte floor marker for the depths to be counted from. A selection '
        'copies the commitment with OP_PICK, binds it to the revealed preimage at once with '
        'OP_EQUALVERIFY, and then consumes the dummy signature directly under it with OP_ROLL at '
        'the same index, so every depth in the script is independent of which entries you end up '
        'choosing. That is sound because no 20-byte push and nothing under the table parses as a '
        'strict-DER signature, which the generator and `pqb check` both verify. A re-selected '
        'commitment would hand its neighbour to OP_CHECKMULTISIG, and DERSIG fails it. One table '
        'serves every '
        'round, because HASH160 is RIPEMD160(SHA256(x)) and each round opens the same '
        'commitment at a different rung of the SHA-256 chain.'),
    # research rows only: PQB v1 ends in the last round's OP_CHECKMULTISIG and has no tail
    'tail': (
        'An explicit OP_TRUE. The script ends by pushing its own true rather than leaving '
        'whatever happens to be on the stack to stand for success.'),
}
ROUND_NOTE = (
    'Round %d. Reveals t=%d preimages, and -- this is the mechanism -- checks the matching dummy '
    'signatures, which makes FindAndDelete remove them from the copy of the script that gets '
    'hashed. The choice of entries therefore changes the signature hash, so the choice and the '
    'transaction are welded together. %s')
ROUND_END_VERIFY = 'Ends in OP_CHECKMULTISIGVERIFY, so a failed check aborts the script.'
ROUND_END_FINAL = (
    'Ends the script in OP_CHECKMULTISIG: its result is the final stack top, which VerifyScript '
    'itself requires to be true, so it is enforced exactly as OP_CHECKMULTISIGVERIFY OP_1 would '
    'be, one byte shorter. Anywhere but last, a non-VERIFY multisig is the QSB defect: its result '
    'is buried and nothing reads it.')

SLOT_NOTES = [
    ('cosig_pk', 'the owner\'s ECDSA public key (its HASH160 is in the script)'),
    ('cosig_sig', 'the owner\'s ECDSA signature over the whole transaction (SIGHASH_ALL)'),
    ('menu_sig', 'the pinning menu entry this spending transaction used (a secret, now public)'),
    ('menu_idx', 'which menu entry that was'),
    ('knpin', 'the pinning key, recovered from the transaction\'s own sighash'),
    ('Xpin', 'the pinning puzzle key: recovered from the solved digest read as a signature'),
    ('msig', 'this round\'s menu entry (a secret, now public)'),
    ('midx', 'which menu entry that was'),
    ('kn', 'this round\'s key, recovered from the post-deletion sighash'),
    ('pre', 'a HORS preimage -- one of the secrets that authorises this spending transaction'),
    ('i', 'a selection index: which table entry to fetch'),
    ('k', 'a public key recovered from one selected dummy signature'),
    ('X', 'this round\'s puzzle key, recovered from the solved digest'),
]


def _slot_note(name):
    if '_u' in name and name.rsplit('_u', 1)[-1].isdigit():
        return 'a Lamport preimage opening one level of the hash ladder (a secret, now public)'
    if '_b' in name and name.rsplit('_b', 1)[-1].isdigit():
        return 'one bit of the hash-ladder choice'
    for prefix, note in SLOT_NOTES:
        if name == prefix or name.startswith(prefix):
            return note
    return ''


def sections(lock):
    """The script grouped into the sections the generator emitted."""
    man = lock.manifest
    out, cur = [], None
    for rec in man['emissions']:
        ctx = rec['ctx']
        if cur is None or cur['context'] != ctx:
            cur = {'context': ctx, 'start': rec['off'], 'end': rec['off'],
                   'opcodes': 0, 'pushes': 0, 'note': _context_note(ctx)}
            out.append(cur)
        cur['end'] = rec['off']
        if rec['kind'] == 'op':
            cur['opcodes'] += 1 + rec.get('surcharge', 0)
        else:
            cur['pushes'] += 1
    total = len(lock.script)
    for i, s in enumerate(out):
        s['bytes'] = (out[i + 1]['start'] if i + 1 < len(out) else total) - s['start']
    return out


def _context_note(ctx):
    if ctx.startswith('round '):
        return ctx
    return CONTEXT_NOTES.get(ctx, ctx)


def summary(lock):
    """Structured explanation of one locking script."""
    cfg = lock.config
    man = lock.manifest
    res = lock._res
    secs = sections(lock)
    for s in secs:
        if s['context'].startswith('round '):
            r = int(s['context'].split()[1])
            final = man.get('params', {}).get('tail_cms') and r == cfg.rounds - 1
            s['note'] = ROUND_NOTE % (r, res['tl'][r],
                                      ROUND_END_FINAL if final else ROUND_END_VERIFY)
    return {
        'config': cfg.tag,
        'version': cfg.version,
        'label': cfg.label,
        'role': cfg.role,
        'why': cfg.why,
        'script_sha256': lock.sha256,
        'seed_fingerprint': lock.seed_fingerprint,
        'reproduces_published_artefact': lock.seed is None,
        'published_sha256': cfg.frozen_sha256,
        'script_bytes': len(lock.script),
        'opcodes': lock.opcodes,
        'opcode_cap': 201,
        'peak_stack': lock.peak_stack,
        'rounds': cfg.rounds,
        'table_entries': cfg.n,
        'reveals_per_round': cfg.t,
        'menu_widths': cfg.menu_widths,
        'stages': [dict(s, index=i) for i, s in enumerate(cfg.stages)],
        'sections': secs,
        'scriptsig_items': len(res['slots']),
        'puzzles_elided': lock.puzzles_elided,
        'elided_sites': lock.elided_sites,
        'depth_guard': man.get('depth_guard'),
        'clamps': man.get('caps'),
        'ladders': man.get('ladders'),
        'security': cfg.security,
        'cost': cfg.cost,
        'exposure': cfg.exposure,
        'nullfail_dependence': cfg.nullfail_dependence,
    }


def witness_layout(lock):
    """scriptSig, bottom to top, with what each item is for."""
    return [{'position': i, 'slot': s, 'note': _slot_note(s)}
            for i, s in enumerate(lock._res['slots'])]


def disassembly(lock, context=None, limit=None):
    """One line per emitted token, with the role the generator gave it."""
    out = []
    for rec in lock.manifest['emissions']:
        if context and rec['ctx'] != context:
            continue
        if rec['kind'] == 'op':
            out.append({'offset': rec['off'], 'kind': 'op', 'text': 'OP_' + rec['op'],
                        'role': rec['role'], 'context': rec['ctx'],
                        'surcharge': rec.get('surcharge', 0)})
        else:
            data = rec.get('data') or ''
            shown = data if len(data) <= 24 else data[:20] + '...'
            label = 'PUSH%-3d %s' % (len(data) // 2, shown)
            out.append({'offset': rec['off'], 'kind': 'push', 'text': label,
                        'role': rec['role'], 'context': rec['ctx'],
                        'slot': rec.get('slot'), 'minimal': rec.get('minimal', True)})
        if limit and len(out) >= limit:
            break
    return out


def render_summary(lock, width=96):
    s = summary(lock)
    L = []
    add = L.append
    add('%s -- %s' % (s['label'], s['role']))
    add('=' * min(width, len(s['label']) + len(s['role']) + 6))
    for line in textwrap.wrap(s['why'], width):
        add(line)
    add('')
    add('scriptPubKey   %d bytes, %d/%d opcodes, peak stack %d/1000' % (
        s['script_bytes'], s['opcodes'], s['opcode_cap'], s['peak_stack']))
    add('sha256         %s' % s['script_sha256'])
    if s['reproduces_published_artefact']:
        add('               ^ this is the PUBLISHED artefact: seed is the frozen research')
        add('                 constant, its preimages are public, and it must never be funded.')
    else:
        add('               (the published artefact is %s...; yours differs because your key'
            % s['published_sha256'][:16])
        add('                material is yours. Every cost and security number carries over,')
        add('                because only the commitments and the co-signature key hash changed.)')
    add('seed           %s' % s['seed_fingerprint'])
    add('')
    add('shape          %d rounds over one shared table of %d entries, revealing %s per round'
        % (s['rounds'], s['table_entries'], '/'.join(map(str, s['reveals_per_round']))))
    add('               menus of %s signatures, each unlocked by its own secret'
        % '/'.join(map(str, s['menu_widths'])))
    add('scriptSig      %d items' % s['scriptsig_items'])
    if s['security']:
        add('security       2^%.2f classical, Grover %.2f bits%s' % (
            s['security']['sec_bits'], s['security']['grover_bits'],
            '  (NIST Category 1 is 64)' if s['security'].get('nist_category_1') else '  -- BELOW '
            'NIST Category 1'))
    if s['cost']:
        from .cost import repriced
        r = repriced(lock.config, 1.0)
        add('grind          about $3 on rented GPUs (8 RTX 4090-hours); research model %.1f '
            'GPU-hours, $%.2f' % (s['cost']['gpu_hours'], s['cost']['grind_usd']))
        if r:
            add('chain          %s vB, locking and spending transactions: %s sats at 1 sat/vB'
                % (format(r['chain_vb'], ','), format(r['chain_vb'], ',')))
    add('')
    if s['puzzles_elided']:
        add('!! THE %d PUZZLE STAGES IN THIS SCRIPT ARE ELIDED.' % len(s['elided_sites']))
        for e in s['elided_sites']:
            add('     %-9s %-26s replaced by %s' % (e['stage'], e['real'], e['sub']))
        add('   The substitution keeps the opcode count, the byte count and the net stack effect,')
        add('   so the script is the right size and shape and Bitcoin Core accepts it -- but the')
        add('   anti-replay puzzle is absent. Everything else is real and enforced: FindAndDelete')
        add('   binding, key recovery at the post-deletion sighash, HORS, the menus, the depth')
        add('   guard, each round\'s multisig check, the ECDSA co-signature. pqb never builds')
        add('   such a script for a vault (it is a research artefact or a test rehearsal), and')
        add('   funds one on regtest only.')
        add('')
    add('sections')
    for sec in s['sections']:
        add('  %5d..%-5d %-22s %4d B %3d ops' % (
            sec['start'], sec['start'] + sec['bytes'] - 1, sec['context'], sec['bytes'],
            sec['opcodes']))
    add('')
    seen = set()
    for sec in s['sections']:
        if sec['context'] in seen:
            continue
        seen.add(sec['context'])
        if sec['note'] == sec['context']:
            continue
        add('  %s' % sec['context'])
        for line in textwrap.wrap(sec['note'], width - 4):
            add('    ' + line)
        add('')
    return '\n'.join(L)


def render_witness(lock):
    L = ['scriptSig layout, bottom of the stack first (%d items)' % len(lock._res['slots']), '']
    for item in witness_layout(lock):
        L.append('  %3d  %-12s %s' % (item['position'], item['slot'], item['note']))
    L.append('')
    L.append('Every one of these slots does something: mutate any of them and Bitcoin Core')
    L.append('rejects the spending transaction. That is not decoration -- the shipped selection')
    L.append('gadget is clamp-free, so a slot with no role would leak t bits, and the OP_DEPTH')
    L.append('guard only counts items, it cannot tell a spare one from a used one.')
    return '\n'.join(L)


def render_disasm(lock, context=None, limit=None):
    L = []
    last = None
    for row in disassembly(lock, context=context, limit=limit):
        if row['context'] != last:
            last = row['context']
            L.append('')
            L.append('--- %s ---' % last)
        L.append('%6d  %-28s %s' % (row['offset'], row['text'], row['role']))
    return '\n'.join(L).lstrip('\n')
