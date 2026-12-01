"""Experiment library: build txs, compute sighashes, run them through the real
Bitcoin Core script interpreter via lab/sxlab."""
# --- pqb vendoring shim (tools/vendor.py) -----------------------------------------------------
# The line below is the ONLY edit to this file.  Upstream pinned its imports and its consensus
# harness to absolute paths on one machine; these names re-derive them from this file's location.
import os as _os
_PQ_DIR = _os.path.dirname(_os.path.abspath(__file__))
_PQ_VENDOR = _os.path.join(_PQ_DIR, '_vendor')
_PQ_SXLAB = _os.environ.get('PQB_SXLAB') or _os.path.join(_PQ_DIR, 'lab', 'sxlab')
_PQ_T03LAB = _os.environ.get('PQB_T03LAB') or _os.path.join(_PQ_DIR, 'lab', 't03lab')
# ----------------------------------------------------------------------------------------------
import hashlib, json, subprocess, os, sys
sys.path.insert(0, _PQ_VENDOR)
from test_framework.messages import (CTransaction, CTxIn, CTxOut, COutPoint, CTxInWitness,
                                     ser_string, ser_uint256, tx_from_hex)
from test_framework.script import (CScript, SegwitV0SignatureHash, LegacySignatureHash,
                                   SIGHASH_ALL, SIGHASH_NONE, SIGHASH_SINGLE, SIGHASH_ANYONECANPAY,
                                   OP_CHECKSIG, OP_DUP, OP_HASH160, OP_EQUALVERIFY, OP_EQUAL,
                                   OP_SWAP, OP_CODESEPARATOR, OP_SHA256, OP_SIZE, OP_DROP,
                                   OP_VERIFY, OP_TRUE, OP_0, hash160, sha256)
import coincurve
from coincurve.ecdsa import cdata_to_der, der_to_cdata, deserialize_recoverable, serialize_recoverable

SXLAB = _PQ_SXLAB
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
P_FIELD = 2**256 - 2**32 - 977
G = coincurve.PublicKey.from_secret((1).to_bytes(32, 'big'))

def sxlab(job):
    r = subprocess.run([SXLAB], input=json.dumps(job), capture_output=True, text=True)
    try:
        return json.loads(r.stdout)
    except Exception:
        return {'raw': r.stdout, 'stderr': r.stderr}

# ---------- EC helpers ----------
def point_from_xy(x, y):
    return coincurve.PublicKey(b'\x04' + x.to_bytes(32, 'big') + y.to_bytes(32, 'big'))

def lift_x(x, odd=False):
    """Return point with given x coordinate, y parity chosen."""
    y2 = (pow(x, 3, P_FIELD) + 7) % P_FIELD
    y = pow(y2, (P_FIELD + 1) // 4, P_FIELD)
    if (y * y) % P_FIELD != y2:
        return None
    if (y % 2 == 1) != odd:
        y = P_FIELD - y
    return point_from_xy(x, y)

def recover_pubkey(r, s, z, recid):
    """P = r^-1 * (s*R - z*G), R = lift_x(r, parity=recid&1)."""
    R = lift_x(r, odd=bool(recid & 1))
    if R is None:
        return None
    rinv = pow(r, N - 2, N)
    # s*R
    sR = coincurve.PublicKey(R.format(False)).multiply((s % N).to_bytes(32, 'big'))
    # -z*G  == (n-z)*G
    negz = (N - (z % N)) % N
    if negz == 0:
        tmp = sR
    else:
        zG = coincurve.PublicKey.from_secret(negz.to_bytes(32, 'big'))
        tmp = coincurve.PublicKey.combine_keys([sR, zG])
    return tmp.multiply(rinv.to_bytes(32, 'big'))

def ecdsa_verify_raw(pubkey_bytes, r, s, z):
    """Verify (r,s) against 32-byte message hash z using libsecp256k1 via coincurve."""
    pk = coincurve.PublicKey(pubkey_bytes)
    der = der_encode(r, s)
    return pk.verify(der, z.to_bytes(32, 'big'), hasher=None)

def der_encode(r, s):
    def enc(v):
        b = v.to_bytes((v.bit_length() + 7) // 8 or 1, 'big')
        if b[0] & 0x80:
            b = b'\x00' + b
        return b'\x02' + bytes([len(b)]) + b
    body = enc(r) + enc(s)
    return b'\x30' + bytes([len(body)]) + body

def der_sig(r, s, hashtype):
    return der_encode(r, s) + bytes([hashtype])

# ---------- tx helpers ----------
def make_spend_tx(prevouts, outputs, version=2, locktime=0, sequences=None):
    tx = CTransaction()
    tx.version = version
    tx.nLockTime = locktime
    for i, (txid_hex, vout) in enumerate(prevouts):
        seq = 0xFFFFFFFF if sequences is None else sequences[i]
        tx.vin.append(CTxIn(COutPoint(int(txid_hex, 16), vout), b"", seq))
    for amt, spk in outputs:
        tx.vout.append(CTxOut(amt, spk))
    tx.wit.vtxinwit = [CTxInWitness() for _ in tx.vin]
    return tx

def verify(tx, spent, nIn=0, flags=None):
    job = {'cmd': 'verify', 'tx': tx.serialize().hex(), 'nIn': nIn,
           'spent': [{'amount': a, 'spk': s.hex()} for a, s in spent]}
    if flags is not None:
        job['flags'] = flags
    return sxlab(job)

def z_from_core_hex(h):
    """uint256::GetHex() prints reversed byte order; secp256k1 sees the raw bytes big-endian."""
    return int.from_bytes(bytes.fromhex(h)[::-1], 'big')

def core_sighash(tx, scriptCode, nIn, hashtype, amount, sigversion='witness_v0', spent=None):
    job = {'cmd': 'sighash', 'tx': tx.serialize().hex(), 'nIn': nIn,
           'scriptCode': bytes(scriptCode).hex(), 'hashtype': hashtype,
           'amount': amount, 'sigversion': sigversion}
    if spent:
        job['spent'] = [{'amount': a, 'spk': s.hex()} for a, s in spent]
    return sxlab(job)

def p2wsh_spk(witness_script):
    return CScript([OP_0, sha256(bytes(witness_script))])
