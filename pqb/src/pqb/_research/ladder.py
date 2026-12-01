"""K6 / ladder -- the puzzle-hash selector primitive, emitted as raw script bytes with a live
stack model (never hand-derived depths).  Shared by the standalone test and the full generator."""
import hashlib
OPS = dict(ROLL=0x7a, SHA1=0xa7, DUP=0x76, EQUAL=0x87, EQUALVERIFY=0x88, IF=0x63, ELSE=0x67,
           ENDIF=0x68, SHA256=0xa8, HASH256=0xaa, RIPEMD160=0xa6, CHECKSIGVERIFY=0xad,
           DROP=0x75, TRUE=0x51, SWAP=0x7c)

def sha1(b): return hashlib.sha1(b).digest()
def rmd(b):
    h = hashlib.new('ripemd160'); h.update(b); return h.digest()

def scriptnum_bytes(v):
    if v == 0: return b''
    neg, a = v < 0, abs(v)
    b = bytearray(a.to_bytes((a.bit_length()+7)//8, 'little'))
    if b[-1] & 0x80: b.append(0x80 if neg else 0x00)
    elif neg: b[-1] |= 0x80
    return bytes(b)

def push_data(b):
    if len(b) == 0: return b'\x00'
    if len(b) == 1 and 1 <= b[0] <= 16: return bytes([0x50+b[0]])
    if len(b) == 1 and b[0] == 0x81: return b'\x4f'
    assert len(b) < 76
    return bytes([len(b)]) + b

def push_num(v): return push_data(scriptnum_bytes(v))

def hashops(i):
    """opcodes applying 2^i SHA256 compressions-chain steps to the top item.
    OP_HASH256 = SHA256 o SHA256, so 2^i SHA256s cost 2^(i-1) opcodes for i>=1."""
    return [OPS['SHA256']] if i == 0 else [OPS['HASH256']]*(2**(i-1))

def digest(kn, k, pred):
    """the stage predicate's digest for hash-option k"""
    x = kn
    for _ in range(k): x = hashlib.sha256(x).digest()
    return hashlib.sha256(x).digest() if pred in ('sha256','hash256') else rmd(x)

LEVEL_OPS = {'ungated': lambda i: 3 + len(hashops(i)),
             'sound9':  lambda i: 8 + len(hashops(i)),
             'sound10': lambda i: 9 + len(hashops(i))}

def ladder_bytes(variant, L, pred, CU, emit):
    """emit.roll(name)->depth ; emit.op(code) ; emit.push(bytes) ; emit.consume(k)
    Stack contract: the value to be hashed is on TOP on entry and the digest is on top on exit."""
    if pred in ('sha256','hash256'):
        emit.op(OPS['SHA256'])                       # base: 33/65-byte kn -> 32 bytes
    for i in range(L):
        if variant == 'ungated':
            emit.roll('b%d' % i); emit.op(OPS['IF']); emit.pop_bit()
            for c in hashops(i): emit.op(c)
            emit.op(OPS['ENDIF'])
        else:
            emit.roll('u%d' % i); emit.op(OPS['SHA1'])
            if variant == 'sound10':
                emit.op(OPS['DUP']); emit.dup(); emit.push(CU[i][1]); emit.op(OPS['EQUAL']); emit.consume(1)
            else:
                emit.roll('b%d' % i)
            emit.op(OPS['IF']); emit.pop_bit()
            emit.push(CU[i][1]); emit.op(OPS['EQUALVERIFY']); emit.consume(2)
            for c in hashops(i): emit.op(c)
            # the ELSE arm has the SAME net stack effect; the model follows the IF arm, so undo
            # the model-side push of the else-branch constant.
            emit.op(OPS['ELSE']); emit.push(CU[i][0]); emit.consume(1)
            emit.op(OPS['EQUALVERIFY'])
            emit.op(OPS['ENDIF'])
    if pred not in ('sha256','hash256'):
        emit.op(OPS['RIPEMD160'])
