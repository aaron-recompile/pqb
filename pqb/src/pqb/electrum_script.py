"""A scriptPubKey in Electrum's `script(...)` pay-to syntax: opcode names and hex pushes.

Electrum re-encodes every push minimally when it parses this, so the text only means our script
if our script already uses minimal pushes. `to_electrum` checks that and refuses otherwise.
Opcode names are Bitcoin Core's, which Electrum 4.8 uses unchanged for every legacy opcode.
"""
from .errors import PqbError


def _push(data):
    n = len(data)
    if n == 0:
        return b'\x00'
    if n < 0x4c:
        return bytes([n]) + data
    if n <= 0xff:
        return b'\x4c' + bytes([n]) + data
    if n <= 0xffff:
        return b'\x4d' + n.to_bytes(2, 'little') + data
    return b'\x4e' + n.to_bytes(4, 'little') + data


def _minimal(data):
    """Electrum's `push_script` for a hex word (bitcoin.py, ported from btcd): a one-byte push
    of 0..16 becomes OP_0..OP_16 and 0x81 becomes OP_1NEGATE; anything else a plain push."""
    if len(data) == 0 or len(data) == 1 and data[0] == 0:
        return b'\x00'
    if len(data) == 1 and data[0] <= 16:
        return bytes([0x50 + data[0]])
    if len(data) == 1 and data[0] == 0x81:
        return b'\x4f'
    return _push(data)


def to_electrum(spk):
    from test_framework.script import CScript, OPCODE_NAMES
    spk = bytes(spk)
    words = []
    for op, data, _idx in CScript(spk).raw_iter():
        if data is None:
            name = OPCODE_NAMES.get(op)
            if name is None or name == 'OP_CHECKSIGADD':
                raise PqbError('opcode 0x%02x has no Electrum name' % op)
            words.append(name)
        elif data:
            words.append(data.hex())
        else:
            words.append('OP_0')
    text = ' '.join(words)
    if from_electrum(text) != spk:
        raise PqbError('this script uses a non-minimal push, so Electrum\'s script(...) '
                       'syntax cannot express it byte for byte; fund with Bitcoin Core '
                       'instead')
    return text


def from_electrum(text):
    from test_framework.script import CScriptOp
    names = {str(CScriptOp(v)): v for v in range(256) if str(CScriptOp(v)).startswith('OP_')}
    out = bytearray()
    for w in text.split():
        if w.startswith('OP_'):
            if w not in names:
                raise PqbError('unknown opcode %s' % w)
            out.append(names[w])
        else:
            out += _minimal(bytes.fromhex(w))
    return bytes(out)
