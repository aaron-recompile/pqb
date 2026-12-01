"""Just enough BIP174 (PSBT version 0) to hand transactions to and from ordinary wallets.

pqb is the Finalizer for a vault input: it writes the finished scriptSig into
PSBT_IN_FINAL_SCRIPTSIG, with the funding transaction as PSBT_IN_NON_WITNESS_UTXO, plus
proprietary fields (identifier `pqb`) that conforming tools pass through. It also extracts the
transaction from a PSBT a wallet has finalized. No combining, no signing, no PSBTv2.
"""
import base64
import io

from .errors import PqbError

MAGIC = b'psbt\xff'
GLOBAL_UNSIGNED_TX = 0x00
IN_NON_WITNESS_UTXO = 0x00
IN_FINAL_SCRIPTSIG = 0x07
IN_FINAL_SCRIPTWITNESS = 0x08
PROPRIETARY = 0xFC
PQB_ID = b'pqb'
# proprietary subtypes, per input
PQ_SCRIPT_SHA256 = 0x00       # sha256(scriptPubKey) of the vault this input spends
PQ_CONFIG = 0x01              # configuration tag, b'PQB'
PQ_NOTE = 0x02                # a human-readable warning
PQ_VERSION = 0x03             # construction version, b'v1' (pqb.versions)


class PsbtError(PqbError):
    pass


def _cs(n):
    if n < 0xfd:
        return bytes([n])
    if n <= 0xffff:
        return b'\xfd' + n.to_bytes(2, 'little')
    if n <= 0xffffffff:
        return b'\xfe' + n.to_bytes(4, 'little')
    return b'\xff' + n.to_bytes(8, 'little')


def _read_cs(f):
    b = f.read(1)
    if not b:
        raise PsbtError('truncated PSBT')
    n = b[0]
    if n < 0xfd:
        return n
    width = {0xfd: 2, 0xfe: 4, 0xff: 8}[n]
    raw = f.read(width)
    if len(raw) != width:
        raise PsbtError('truncated PSBT')
    return int.from_bytes(raw, 'little')


def _read_bytes(f, n):
    if n > len(f.getbuffer()) - f.tell():
        raise PsbtError('truncated PSBT')
    b = f.read(n)
    if len(b) != n:
        raise PsbtError('truncated PSBT')
    return b


def _kv(key, value):
    return _cs(len(key)) + key + _cs(len(value)) + value


def proprietary_key(subtype, keydata=b''):
    return bytes([PROPRIETARY]) + _cs(len(PQB_ID)) + PQB_ID + _cs(subtype) + keydata


def _witness_bytes(stack):
    return _cs(len(stack)) + b''.join(_cs(len(x)) + bytes(x) for x in stack)


def _parse_witness(b):
    f = io.BytesIO(b)
    return [_read_bytes(f, _read_cs(f)) for _ in range(_read_cs(f))]


def check_tx_bytes(raw, allow_witness=True):
    """Bounds-check a serialized transaction before the vendored parser sees it: that parser
    trusts every count field, so a corrupted input count sends it looping for minutes."""
    n = len(raw)
    pos = [0]

    def take(k):
        if k < 0 or pos[0] + k > n:
            raise PsbtError('truncated transaction')
        pos[0] += k

    def cs():
        if pos[0] >= n:
            raise PsbtError('truncated transaction')
        b = raw[pos[0]]
        pos[0] += 1
        if b < 0xfd:
            return b
        w = {0xfd: 2, 0xfe: 4, 0xff: 8}[b]
        if pos[0] + w > n:
            raise PsbtError('truncated transaction')
        v = int.from_bytes(raw[pos[0]:pos[0] + w], 'little')
        pos[0] += w
        return v

    take(4)                                             # version
    segwit = allow_witness and n > pos[0] + 1 and raw[pos[0]] == 0 and raw[pos[0] + 1] == 1
    if segwit:
        take(2)
    nin = cs()
    if nin * 41 > n - pos[0]:
        raise PsbtError('transaction claims %d inputs; the data cannot hold them' % nin)
    for _ in range(nin):
        take(36)
        take(cs())
        take(4)
    nout = cs()
    if nout * 9 > n - pos[0]:
        raise PsbtError('transaction claims %d outputs; the data cannot hold them' % nout)
    for _ in range(nout):
        take(8)
        take(cs())
    if segwit:
        for _ in range(nin):
            items = cs()
            if items > n - pos[0]:
                raise PsbtError('witness claims %d items; the data cannot hold them' % items)
            for _ in range(items):
                take(cs())
    take(4)                                             # locktime
    if pos[0] != n:
        raise PsbtError('%d unexpected bytes after the transaction' % (n - pos[0]))
    return pos[0]


def _deserialize(raw, allow_witness=True):
    from test_framework.messages import CTransaction
    check_tx_bytes(raw, allow_witness)
    tx = CTransaction()
    try:
        tx.deserialize(io.BytesIO(raw))
    except Exception:
        raise PsbtError('malformed transaction') from None
    return tx


def build(tx, inputs, outputs=None):
    """Serialise a PSBT. `tx` is a CTransaction; its scriptSigs and witnesses are stripped for
    the unsigned transaction. `inputs[i]` is a dict: non_witness_utxo (bytes), final_scriptsig
    (bytes), final_scriptwitness (list of bytes), proprietary ({subtype: bytes})."""
    from test_framework.messages import tx_from_hex
    unsigned = tx_from_hex(tx.serialize().hex())
    for vin in unsigned.vin:
        vin.scriptSig = b''
    unsigned.wit.vtxinwit = []
    out = bytearray(MAGIC)
    out += _kv(bytes([GLOBAL_UNSIGNED_TX]), unsigned.serialize_without_witness()) + b'\x00'
    for i in range(len(unsigned.vin)):
        d = inputs[i] if i < len(inputs) else {}
        if d.get('non_witness_utxo'):
            out += _kv(bytes([IN_NON_WITNESS_UTXO]), d['non_witness_utxo'])
        if d.get('final_scriptsig') is not None:
            out += _kv(bytes([IN_FINAL_SCRIPTSIG]), d['final_scriptsig'])
        if d.get('final_scriptwitness'):
            out += _kv(bytes([IN_FINAL_SCRIPTWITNESS]), _witness_bytes(d['final_scriptwitness']))
        for sub, val in sorted((d.get('proprietary') or {}).items()):
            out += _kv(proprietary_key(sub), val)
        out += b'\x00'
    for _o in unsigned.vout:
        out += b'\x00'
    return bytes(out)


def funding_template(script, amount):
    """A PSBT paying `amount` sats to the vault's raw `script`, for a wallet to fill in inputs
    and change and sign. Byte-identical to @pqb/core's fundingTemplate.

    The placeholder input (null outpoint) is there because a zero-input transaction collides
    with the segwit marker. The filling wallet replaces it.
    """
    tx = (b'\x02\x00\x00\x00' + _cs(1) + b'\x00' * 32 + b'\xff\xff\xff\xff' + b'\x00'
          + b'\xff\xff\xff\xff' + _cs(1) + int(amount).to_bytes(8, 'little') + _cs(len(script))
          + bytes(script) + b'\x00\x00\x00\x00')
    return MAGIC + _kv(bytes([GLOBAL_UNSIGNED_TX]), tx) + b'\x00' + b'\x00' + b'\x00'


def parse(data):
    """{'tx': CTransaction (unsigned), 'global': {key: value}, 'inputs': [{key: value}],
    'outputs': [{key: value}]}. Accepts raw bytes, base64 text or hex text."""
    data = _decode_text(data)
    if not data.startswith(MAGIC):
        raise PsbtError('not a PSBT (no magic bytes)')
    f = io.BytesIO(data[len(MAGIC):])

    def read_map():
        m = {}
        while True:
            klen = _read_cs(f)
            if klen == 0:
                return m
            key = _read_bytes(f, klen)
            if key in m:
                raise PsbtError('duplicate PSBT key')
            m[key] = _read_bytes(f, _read_cs(f))

    g = read_map()
    raw = g.get(bytes([GLOBAL_UNSIGNED_TX]))
    if raw is None:
        if bytes([0xFB]) in g:
            raise PsbtError('PSBT version 2 is not supported; export a version 0 PSBT')
        raise PsbtError('PSBT has no unsigned transaction')
    tx = _deserialize(raw, allow_witness=False)
    if any(vin.scriptSig for vin in tx.vin):
        raise PsbtError('the PSBT\'s unsigned transaction has scriptSigs')
    ins = [read_map() for _ in tx.vin]
    outs = [read_map() for _ in tx.vout]
    return {'tx': tx, 'global': g, 'inputs': ins, 'outputs': outs}


def _decode_text(data):
    if isinstance(data, str):
        data = data.strip().encode()
    if data.startswith(MAGIC):
        return data
    s = data.strip()
    try:
        s.decode('ascii')
        if s[:10].lower().startswith(b'70736274ff'):
            return bytes.fromhex(s.decode())
        return base64.b64decode(s, validate=True)
    except (ValueError, UnicodeDecodeError, OverflowError):
        raise PsbtError('not a PSBT (neither binary, base64 nor hex)') from None


def extract(p):
    """The network transaction from a PSBT whose every input is finalized, as a CTransaction."""
    from test_framework.messages import CTxInWitness, tx_from_hex
    tx = tx_from_hex(p['tx'].serialize().hex())
    wits = []
    for i, m in enumerate(p['inputs']):
        sig = m.get(bytes([IN_FINAL_SCRIPTSIG]))
        wit = m.get(bytes([IN_FINAL_SCRIPTWITNESS]))
        if sig is None and wit is None:
            raise PsbtError('input %d is not finalized: sign and finalize it in your wallet first'
                            % i)
        tx.vin[i].scriptSig = sig or b''
        w = CTxInWitness()
        w.scriptWitness.stack = _parse_witness(wit) if wit else []
        wits.append(w)
    tx.wit.vtxinwit = wits if any(w.scriptWitness.stack for w in wits) else []
    return tx


def proprietary(p, i):
    """{subtype: value} of the pqb proprietary fields on input `i`."""
    prefix = bytes([PROPRIETARY]) + _cs(len(PQB_ID)) + PQB_ID
    out = {}
    for k, v in p['inputs'][i].items():
        if k.startswith(prefix):
            out[k[len(prefix)]] = v
    return out


def b64(data):
    return base64.b64encode(data).decode()


def read_tx_or_psbt(text):
    """A signed transaction from a file's contents: raw hex, or a finalized PSBT (binary, base64
    or hex). Returns (CTransaction, 'hex'|'psbt')."""
    if isinstance(text, bytes) and text.startswith(MAGIC):
        return extract(parse(text)), 'psbt'
    try:
        s = text.decode('ascii') if isinstance(text, bytes) else text
    except UnicodeDecodeError:
        raise PsbtError('not a transaction: expected raw hex or a PSBT') from None
    s = s.strip()
    if s.lower().startswith('70736274ff') or s.startswith('cHNidP'):
        return extract(parse(s)), 'psbt'
    try:
        raw = bytes.fromhex(s)
    except ValueError:
        raise PsbtError('not a transaction: expected raw hex or a PSBT') from None
    return _deserialize(raw), 'hex'
