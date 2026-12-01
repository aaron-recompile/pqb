#!/usr/bin/env python3
"""Export pqb's per-byte role map as compact templates the explorer can match on-chain.

One set of templates per construction version (pqb.versions): the explorer detects and decodes
every version, while comparison and stats pages read `latest`'s numbers.

The explorer never sees a manifest for a script it finds on chain; it only sees bytes. But every
lock of a given version has the same *skeleton* (the opcode sequence and push lengths) no
matter what seed built it, because only the commitments change. So we build each configuration
here with throwaway random seeds, check that the skeleton really is seed-independent, and ship
the generator's role for every token. Matching a skeleton on chain then lets the explorer label
every byte of a stranger's script the way `pqb inspect --disasm` would.

Nothing secret is exported: seeds are fresh random bytes, discarded, and stripped from params.

    python3 tools/export_templates.py [--pqb ../pqb] [--out src/pq/templates.gen.ts]
"""
import argparse
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def tokens(script):
    """Parse a script into (opcode, data_len_or_None, offset). Same algorithm as src/btc/script.ts."""
    out, i = [], 0
    while i < len(script):
        op, off = script[i], i
        i += 1
        if 0x01 <= op <= 0x4b:
            n = op
        elif op == 0x4c:
            n = script[i]; i += 1
        elif op == 0x4d:
            n = int.from_bytes(script[i:i + 2], 'little'); i += 2
        elif op == 0x4e:
            n = int.from_bytes(script[i:i + 4], 'little'); i += 4
        else:
            out.append((op, None, off))
            continue
        out.append((op, n, off))
        i += n
    return out


def skeleton(script):
    """Opcodes exactly; data pushes as P<len>. Mirrors skeletonOf() in src/pq/classify.ts."""
    parts = []
    for op, n, _ in tokens(script):
        parts.append('P%d' % n if n is not None else '%02x' % op)
    return ' '.join(parts)


def loose(script):
    """Opcodes exactly; every data push as P. Used when push lengths depend on the seed."""
    return ' '.join('P' if n is not None else '%02x' % op for op, n, _ in tokens(script))


def build_variant(Lock, cfg, real_puzzles, seeds):
    return [Lock.build(cfg, s, _elide=not real_puzzles) for s in seeds]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--pqb', default=os.path.join(HERE, '..', '..', 'pqb'))
    ap.add_argument('--out', default=os.path.join(HERE, '..', 'src', 'pq', 'templates.gen.ts'))
    ap.add_argument('--seeds', type=int, default=3)
    a = ap.parse_args()
    sys.path.insert(0, os.path.join(os.path.abspath(a.pqb), 'src'))
    from pqb.configs import LATEST, all_configs, assumptions
    from pqb.lock import Lock
    from pqb import explain

    strings, sidx = [], {}

    def s(x):
        x = x or ''
        if x not in sidx:
            sidx[x] = len(strings)
            strings.append(x)
        return sidx[x]

    templates, versions = [], {}
    for cfg in all_configs():
        versions[cfg.version] = cfg.as_dict()
        for real in (False, True):
            seeds = [os.urandom(32) for _ in range(a.seeds)]
            try:
                locks = build_variant(Lock, cfg, real, seeds)
            except Exception as e:  # a row whose generator cannot emit real puzzles
                print('skip %s real=%s: %s' % (cfg.label, real, e), file=sys.stderr)
                continue
            sk = {skeleton(L.script) for L in locks}
            lo = {loose(L.script) for L in locks}
            if len(lo) != 1:
                raise SystemExit('%s real=%s: opcode skeleton depends on the seed' % (cfg.label, real))
            L = locks[0]
            man = L.manifest
            ems = man['emissions']
            toks = tokens(L.script)
            if len(toks) != len(ems):
                raise SystemExit('%s: %d tokens but %d emissions' % (cfg.label, len(toks), len(ems)))
            for (op, n, off), e in zip(toks, ems):
                assert off == e['off'], (cfg.label, off, e['off'])
            params = {k: v for k, v in man['params'].items() if k != 'seed'}
            secs = explain.sections(L)
            templates.append({
                'config': cfg.tag,
                'version': cfg.version,
                'real_puzzles': not L.puzzles_elided,
                'public_seed': L.seed is None,
                'frozen_sha256': cfg.frozen_sha256 if not real else None,
                'script_bytes': len(L.script),
                # sha256 of the skeleton string; the explorer hashes a candidate's skeleton the
                # same way. Exact when push lengths are seed-independent (checked above).
                'skeleton_sha256': hashlib.sha256(sk.pop().encode()).hexdigest() if len(sk) == 1 else None,
                'loose_sha256': hashlib.sha256(lo.pop().encode()).hexdigest(),
                'role': [s(e['role'].strip()) for e in ems],
                'slot': [s(e.get('slot') or '') for e in ems],
                'slots': man['slots'],
                'slot_notes': [explain._slot_note(x) for x in man['slots']],
                'sections': [{'context': x['context'], 'start': x['start'], 'bytes': x['bytes'],
                              'opcodes': x['opcodes'], 'note': x['note']} for x in secs],
                'params': params,
                'rounds': man['rounds'],
                'depth_guard': man.get('depth_guard'),
                'elided': man['elided'],
                'rungs': man.get('rungs'),
                'table': {k: man['tables'][k] for k in ('n', 'layout', 'sharing', 'bytes_per_entry')
                          if k in man['tables']},
                'model_ops': man['model_ops'],
                'peak_stack': man['model_peak_stack'],
            })
            print('%-7s real=%-5s %5d B  %4d tokens  skeleton=%s' % (
                cfg.label, real, len(L.script), len(toks), 'exact' if templates[-1]['skeleton_sha256'] else 'loose'),
                file=sys.stderr)

    doc = {
        'generated_by': 'explorer/tools/export_templates.py',
        'assumptions': assumptions(),
        'context_notes': explain.CONTEXT_NOTES,
        'round_note': explain.ROUND_NOTE,
        'strings': strings,
        'latest': LATEST,
        'versions': versions,
        'templates': templates,
    }
    body = json.dumps(doc, separators=(',', ':'), sort_keys=True)
    with open(a.out, 'w') as f:
        f.write('// GENERATED by tools/export_templates.py from pqb. Do not edit.\n')
        f.write('// sha256(json) = %s\n' % hashlib.sha256(body.encode()).hexdigest())
        f.write('export const PQB = %s;\n' % body)
    print('wrote %s (%d templates, %d bytes)' % (a.out, len(templates), len(body)), file=sys.stderr)


if __name__ == '__main__':
    main()
