#!/usr/bin/env python3
"""Recognise PQB ("Post-Quantum Bitcoin") locks and spends, for a miner's allow-list.

Standard library only, offline, never executes a script. Input is untrusted: anything malformed
gives False / None, never an exception.

- Lock: an output whose scriptPubKey has the version's exact length and, with the data of every
  20-byte push zeroed (the only per-vault bytes), hashes (sha256) to the version's skeleton.
- Spend: an input whose prevout scriptPubKey is a lock and whose scriptSig is push-only.

The lock is a bare (NONSTANDARD) output. Its post-quantum spend fails four relay policy flags,
SCRIPT_VERIFY_STRICTENC, NULLFAIL, CLEANSTACK and CONST_SCRIPTCODE: relax only those. Consensus
is unchanged, so always verify the spend under consensus flags.

    python3 pqb_match.py <raw tx hex> [<prevout scriptPubKey hex, one per input> ...]
"""
import hashlib
import sys

RELAXED_POLICY_FLAGS = ('SCRIPT_VERIFY_STRICTENC', 'SCRIPT_VERIFY_NULLFAIL',
                        'SCRIPT_VERIFY_CLEANSTACK', 'SCRIPT_VERIFY_CONST_SCRIPTCODE')

# version: (script length, sha256 of the script with 20-byte push data zeroed, scriptSig items).
# A new version adds a line (python3 gen_pqb_match.py); a shipped line never changes.
VERSIONS = {
    'v1': (4696, 'f298beb86ad45a0c210e52a93bd1cf45d145899af88d8909f06840a60024d99b', 62),
}


def _bytes(x):
    try:
        return bytes.fromhex(x) if isinstance(x, str) else bytes(x) if isinstance(
            x, (bytes, bytearray)) else None
    except ValueError:
        return None


def _ops(script):
    """[(opcode, data of a direct push)] of a script, or None if a push runs past its end."""
    out, i = [], 0
    while i < len(script):
        op = script[i]
        n = op if op <= 0x4b else 0
        if i + 1 + n > len(script):
            return None
        out.append((op, script[i + 1:i + 1 + n]))
        i += 1 + n
    return out


def skeleton(spk):
    """sha256 hex of a script with the data of every 20-byte push zeroed (None if truncated)."""
    ops = _ops(spk)
    return ops and hashlib.sha256(b''.join(
        bytes([op]) + (bytes(20) if op == 20 else d) for op, d in ops)).hexdigest()


def lock_version(spk):
    """scriptPubKey (bytes or hex) -> PQB version id if it is a PQB lock, else None."""
    spk = _bytes(spk)
    return next((vid for vid, (length, skel, _) in VERSIONS.items()
                 if spk is not None and len(spk) == length and skeleton(spk) == skel), None)


def spend_version(script_sig, prevout_spk):
    """PQB version id if this input spends a PQB lock with a push-only scriptSig, else None."""
    vid, ops = lock_version(prevout_spk), _ops(_bytes(script_sig) or b'')
    # Exact item count: with CLEANSTACK relaxed, extra pushes could otherwise carry junk data.
    return vid if (vid and ops is not None and len(ops) == VERSIONS[vid][2] and
                   all(op <= 0x4b or 0x51 <= op <= 0x60 for op, _ in ops)) else None


def parse_tx(tx):
    """Raw tx (bytes or hex) -> ([scriptSig per input], [scriptPubKey per output]) or None."""
    b, pos = _bytes(tx), 0

    def take(n):
        nonlocal pos
        if pos + n > len(b):
            raise ValueError
        pos += n
        return b[pos - n:pos]

    def varint():
        x = take(1)[0]
        return int.from_bytes(take({0xfd: 2, 0xfe: 4, 0xff: 8}[x]), 'little') if x >= 0xfd else x

    def each(f):                              # a varint count, then that many items
        return [f() for _ in range(min(varint(), len(b)))]

    try:
        take(4)
        segwit = b[4:6] == b'\x00\x01' and take(2)
        sigs = each(lambda: (take(36), take(varint()), take(4))[1])
        spks = each(lambda: (take(8), take(varint()))[1])
        for _ in sigs if segwit else ():
            each(lambda: take(varint()))
        take(4)
        return (sigs, spks) if pos == len(b) and sigs else None
    except (TypeError, ValueError, KeyError):
        return None


def match_tx(tx, prevout_spks=()):
    """True if any output is a PQB lock or any input spends one (prevout_spks: one per input)."""
    t = parse_tx(tx)
    prevs = prevout_spks if isinstance(prevout_spks, (list, tuple)) else ()
    return bool(t) and (any(lock_version(s) for s in t[1]) or
                        any(spend_version(sig, p) for sig, p in zip(t[0], prevs)))


if __name__ == '__main__':
    if len(sys.argv) < 2:
        sys.exit(__doc__.rsplit('\n\n', 1)[-1])
    ok = match_tx(sys.argv[1], sys.argv[2:])
    print('PQB (relax: %s)' % ', '.join(RELAXED_POLICY_FLAGS) if ok else 'not PQB')
    sys.exit(0 if ok else 1)
