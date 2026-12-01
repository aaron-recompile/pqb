"""Bitcoin addresses to scriptPubKeys and back, with no node: base58check (P2PKH, P2SH) and
bech32/bech32m segwit (BIP173, BIP350). Decoding is strict: checksum, network prefix, witness
version and program length are all checked.
"""
import hashlib

from .errors import PqbError

#: The chains a vault can be funded and spent on. No mempool relays a spend, so it has to reach a
#: miner directly, and MARA Slipstream only serves mainnet and testnet4.
NETWORKS = ('main', 'testnet4', 'regtest')
HRP = {'main': 'bc', 'testnet4': 'tb', 'regtest': 'bcrt'}
B58_P2PKH = {'main': 0x00, 'testnet4': 0x6f, 'regtest': 0x6f}
B58_P2SH = {'main': 0x05, 'testnet4': 0xc4, 'regtest': 0xc4}

_CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'
_B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
_BECH32, _BECH32M = 1, 0x2bc830a3


class AddressError(PqbError):
    pass


def check_network(network):
    if network not in NETWORKS:
        raise AddressError('unknown network %r: one of %s' % (network, ', '.join(NETWORKS)))
    return network


# ---------------------------------------------------------------------------------- bech32
def _polymod(values):
    gen = (0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)
    chk = 1
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1ffffff) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if ((top >> i) & 1) else 0
    return chk


def _hrp_expand(hrp):
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def _bech32_decode(s):
    if any(ord(c) < 33 or ord(c) > 126 for c in s) or (s.lower() != s and s.upper() != s):
        raise AddressError('not a bech32 string')
    s = s.lower()
    pos = s.rfind('1')
    if pos < 1 or pos + 7 > len(s) or len(s) > 90:
        raise AddressError('malformed bech32 address')
    hrp, data = s[:pos], s[pos + 1:]
    if any(c not in _CHARSET for c in data):
        raise AddressError('invalid bech32 character')
    vals = [_CHARSET.find(c) for c in data]
    const = _polymod(_hrp_expand(hrp) + vals)
    if const not in (_BECH32, _BECH32M):
        raise AddressError('bech32 checksum does not match: a typo in the address?')
    return hrp, vals[:-6], _BECH32M if const == _BECH32M else _BECH32


def _bech32_encode(hrp, vals, const):
    poly = _polymod(_hrp_expand(hrp) + vals + [0] * 6) ^ const
    chk = [(poly >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + '1' + ''.join(_CHARSET[d] for d in vals + chk)


def _convertbits(data, frm, to, pad):
    acc, bits, out, maxv = 0, 0, [], (1 << to) - 1
    for v in data:
        if v < 0 or v >> frm:
            raise AddressError('bad data in address')
        acc = (acc << frm) | v
        bits += frm
        while bits >= to:
            bits -= to
            out.append((acc >> bits) & maxv)
    if pad:
        if bits:
            out.append((acc << (to - bits)) & maxv)
    elif bits >= frm or ((acc << (to - bits)) & maxv):
        raise AddressError('bad padding in address')
    return out


# ---------------------------------------------------------------------------------- base58
def _b58decode_check(s):
    n = 0
    for c in s:
        if c not in _B58:
            raise AddressError('invalid base58 character')
        n = n * 58 + _B58.index(c)
    raw = n.to_bytes((n.bit_length() + 7) // 8, 'big')
    raw = b'\x00' * (len(s) - len(s.lstrip('1'))) + raw
    if len(raw) < 5:
        raise AddressError('base58 address too short')
    body, chk = raw[:-4], raw[-4:]
    if hashlib.sha256(hashlib.sha256(body).digest()).digest()[:4] != chk:
        raise AddressError('base58 checksum does not match: a typo in the address?')
    return body


def _b58encode_check(body):
    raw = body + hashlib.sha256(hashlib.sha256(body).digest()).digest()[:4]
    n = int.from_bytes(raw, 'big')
    out = ''
    while n:
        n, r = divmod(n, 58)
        out = _B58[r] + out
    return '1' * (len(raw) - len(raw.lstrip(b'\x00'))) + out


# ---------------------------------------------------------------------------------- public
def to_script(address, network):
    """scriptPubKey bytes for `address` on `network`; AddressError if it is not one."""
    check_network(network)
    address = address.strip()
    hrp = HRP[network]
    if address.lower().startswith(hrp + '1'):
        got, vals, const = _bech32_decode(address)
        if got != hrp:
            raise AddressError('address is for another network (%s)' % got)
        if not vals:
            raise AddressError('empty witness program')
        ver, prog = vals[0], bytes(_convertbits(vals[1:], 5, 8, False))
        if ver > 16 or not 2 <= len(prog) <= 40:
            raise AddressError('invalid witness program')
        if ver == 0 and len(prog) not in (20, 32):
            raise AddressError('invalid v0 witness program length')
        if (ver == 0) != (const == _BECH32):
            raise AddressError('wrong checksum variant for witness version %d (BIP350)' % ver)
        return bytes([ver + 0x50 if ver else 0, len(prog)]) + prog
    for other, other_hrp in HRP.items():
        # bech32 for another chain would otherwise fall through to base58 and fail as a typo
        if other != network and address.lower().startswith(other_hrp + '1'):
            raise AddressError('that is a %s address; this vault is on %s'
                               % ('mainnet' if other == 'main' else other, network))
    body = _b58decode_check(address)
    if len(body) != 21:
        raise AddressError('not an address: wrong length')
    ver, h = body[0], body[1:]
    if ver == B58_P2PKH[network]:
        return b'\x76\xa9\x14' + h + b'\x88\xac'
    if ver == B58_P2SH[network]:
        return b'\xa9\x14' + h + b'\x87'
    raise AddressError('address is for another network (version byte %d)' % ver)


def from_script(spk, network):
    """The address of a standard scriptPubKey, or None."""
    check_network(network)
    spk = bytes(spk)
    if len(spk) == 25 and spk[:3] == b'\x76\xa9\x14' and spk[23:] == b'\x88\xac':
        return _b58encode_check(bytes([B58_P2PKH[network]]) + spk[3:23])
    if len(spk) == 23 and spk[:2] == b'\xa9\x14' and spk[22:] == b'\x87':
        return _b58encode_check(bytes([B58_P2SH[network]]) + spk[2:22])
    if len(spk) >= 4 and (spk[0] == 0 or 0x51 <= spk[0] <= 0x60) and spk[1] == len(spk) - 2:
        ver = 0 if spk[0] == 0 else spk[0] - 0x50
        vals = [ver] + _convertbits(spk[2:], 8, 5, True)
        return _bech32_encode(HRP[network], vals, _BECH32 if ver == 0 else _BECH32M)
    return None


def electrum_scripthash(spk):
    """The Electrum-protocol script hash: sha256(scriptPubKey), byte-REVERSED, hex."""
    return hashlib.sha256(bytes(spk)).digest()[::-1].hex()


def esplora_scripthash(spk):
    """Esplora's (and mempool.space's) /scripthash/:hash: sha256(scriptPubKey), NOT reversed.
    The reversed form silently returns an empty history."""
    return hashlib.sha256(bytes(spk)).hexdigest()
