"""r2g4 / sim -- a tagged, Core-exact mini-interpreter over the EMITTED script bytes.

Two jobs:
  1. the spender's resolver: work out which index value each selection needs, by executing the
     script and probing the affine map  index -> fetched stack position  (gadget-agnostic: it is
     measured from the emitted bytes, not derived from a formula the generator also used);
  2. the auditor's instrument: every stack item carries its ORIGIN (which script push, or which
     scriptSig slot), so the auditor can ask behavioural questions -- "with this clamp cap at its
     maximum, can any fetch land on an item the spender supplied?" -- instead of re-deriving the
     generator's arithmetic.

Signature opcodes run in permissive mode (correct stack effect, success assumed) and record their
arguments; Core does the real checking.
"""
import hashlib, copy
from pqgen import scriptnum_bytes, scriptnum_val, parse_script, OPNAME


class ScriptError(Exception):
    pass


class Item:
    __slots__ = ('data', 'origin', 'taint', 'uid')
    _next = [0]

    def __init__(self, data, origin='?', taint=False):
        self.data = data
        self.origin = origin
        self.taint = taint
        Item._next[0] += 1
        self.uid = Item._next[0]

    def copy(self, taint=None):
        it = Item(self.data, self.origin, self.taint if taint is None else taint)
        return it

    def __repr__(self):
        return '<%s %s%s>' % (self.origin, self.data[:8].hex(), '..' if len(self.data) > 8 else '')


def h160(b):
    return hashlib.new('ripemd160', hashlib.sha256(b).digest()).digest()


def cast_to_bool(v):
    for i, c in enumerate(v):
        if c != 0:
            return not (i == len(v) - 1 and c == 0x80)
    return False


class Sim:
    """Execution over parsed script tokens with a tagged stack."""

    def __init__(self, tokens, stack, resolver=None, trace=False, permissive=False,
                 clamp_hook=None, roll_resolver=None):
        self.tok = tokens
        self.st = list(stack)
        self.resolver = resolver
        self.trace = trace
        self.permissive = permissive     # EQUALVERIFY does not raise (for adversarial probes)
        self.clamp_hook = clamp_hook     # f(sim, clamp_ordinal, idx_item, cap) -> None|int
        self.roll_resolver = roll_resolver  # f(sim, idx_item) -> None; may rewrite idx_item.data
        self.nclamp = 0
        self.peak = len(self.st)
        self.nops = 0
        self.events = []          # (pc, kind, payload)
        self.fetches = []         # (pc, taint, fetched_pos, fetched_item)
        self.sigchecks = []       # (pc, opname, sigs, keys)
        self.resolved = {}        # slot -> index value
        self.i = 0
        self.cond = []            # K6: OP_IF/OP_ELSE/OP_ENDIF execution stack

    # -- helpers
    def _pop(self):
        if not self.st:
            raise ScriptError('INVALID_STACK_OPERATION')
        return self.st.pop()

    def _num(self, it, maxsize=4):
        try:
            return scriptnum_val(it.data, maxsize)
        except OverflowError:
            raise ScriptError('UNKNOWN_ERROR (CScriptNum overflow)')

    def run(self, stop_at=None):
        while self.i < len(self.tok):
            if stop_at is not None and self.i >= stop_at:
                return
            self.step()

    def step(self):
        pc, op, data, ln = self.tok[self.i]
        self.i += 1
        st = self.st
        # ---- K6: conditionals, exactly as interpreter.cpp orders them (the IF/ELSE/ENDIF family
        # executes even when fExec is false; everything else is skipped).
        if op in (0x63, 0x64, 0x67, 0x68):
            self.nops += 1
            fExec = all(self.cond)
            if op in (0x63, 0x64):                       # OP_IF / OP_NOTIF
                v = False
                if fExec:
                    if not st: raise ScriptError('UNBALANCED_CONDITIONAL')
                    v = cast_to_bool(self._pop().data)
                    if op == 0x64: v = not v
                self.cond.append(v)
            elif op == 0x67:                             # OP_ELSE
                if not self.cond: raise ScriptError('UNBALANCED_CONDITIONAL')
                self.cond[-1] = not self.cond[-1]
            else:                                        # OP_ENDIF
                if not self.cond: raise ScriptError('UNBALANCED_CONDITIONAL')
                self.cond.pop()
            self.peak = max(self.peak, len(self.st))
            return
        if self.cond and not all(self.cond):
            if not (op <= 0x4e and data is not None) and not (0x51 <= op <= 0x60) and op != 0x4f:
                self.nops += 1                           # Core counts skipped non-push opcodes
            return
        if op <= 0x4e and data is not None:
            st.append(Item(data, 'script@%d' % pc))
        elif op == 0x4f:
            st.append(Item(b'\x81', 'script@%d' % pc))
        elif 0x51 <= op <= 0x60:
            st.append(Item(scriptnum_bytes(op - 0x50), 'script@%d' % pc))
        else:
            self.nops += 1
            self._exec(pc, op)
        self.peak = max(self.peak, len(self.st))

    def _exec(self, pc, op):
        st = self.st
        if op == 0x61:                                   # OP_NOP
            return
        if op == 0x69:                                   # OP_VERIFY
            if not cast_to_bool(self._pop().data):
                raise ScriptError('VERIFY')
            return
        if op == 0x75:                                   # OP_DROP
            self._pop(); return
        if op == 0x6d:                                   # OP_2DROP
            self._pop(); self._pop(); return
        if op == 0x76:                                   # OP_DUP
            if not st: raise ScriptError('INVALID_STACK_OPERATION')
            st.append(st[-1].copy()); return
        if op == 0x77:                                   # OP_NIP
            if len(st) < 2: raise ScriptError('INVALID_STACK_OPERATION')
            del st[-2]; return
        if op == 0x78:                                   # OP_OVER
            if len(st) < 2: raise ScriptError('INVALID_STACK_OPERATION')
            st.append(st[-2].copy()); return
        if op == 0x7c:                                   # OP_SWAP
            if len(st) < 2: raise ScriptError('INVALID_STACK_OPERATION')
            st[-1], st[-2] = st[-2], st[-1]; return
        if op == 0x7d:                                   # OP_TUCK
            if len(st) < 2: raise ScriptError('INVALID_STACK_OPERATION')
            st.insert(len(st) - 2, st[-1].copy()); return
        if op == 0x7b:                                   # OP_ROT
            if len(st) < 3: raise ScriptError('INVALID_STACK_OPERATION')
            st[-3], st[-2], st[-1] = st[-2], st[-1], st[-3]; return
        if op in (0x79, 0x7a):                           # OP_PICK / OP_ROLL
            if len(st) < 2: raise ScriptError('INVALID_STACK_OPERATION')
            idx_item = self._pop()
            if self.roll_resolver is not None:
                self.roll_resolver(self, idx_item)
            n = self._num(idx_item)
            if n < 0 or n >= len(st):
                raise ScriptError('INVALID_STACK_OPERATION')
            pos = len(st) - 1 - n
            v = st[pos]
            below = 0
            k = pos - 1
            while k >= 0 and not st[k].origin.startswith(('sigslot:', 'pad:')):
                below += 1; k -= 1
            self.fetches.append(dict(pc=pc, opname=OPNAME[op], taint=idx_item.taint, index=n,
                                     pos=pos, origin=v.origin, size=len(v.data),
                                     idx_origin=idx_item.origin,
                                     script_items_below=below,
                                     below_origin=st[pos - 1].origin if pos else None))
            if op == 0x7a:
                del st[pos]
                st.append(v)
            else:
                st.append(v.copy())
            return
        if op in (0xa3, 0xa4, 0x93, 0x94):               # MIN MAX ADD SUB
            if len(st) < 2: raise ScriptError('INVALID_STACK_OPERATION')
            b_it, a_it = st[-1], st[-2]
            if op == 0xa3:
                if self.resolver is not None and a_it.origin.startswith('sigslot:') and \
                        a_it.origin[8:] not in self.resolved:
                    self.resolver(self, pc, a_it, self._num(b_it))
                if self.clamp_hook is not None:
                    v = self.clamp_hook(self, self.nclamp, a_it, self._num(b_it))
                    if v is not None:
                        a_it.data = scriptnum_bytes(v)
                self.nclamp += 1
            b, a = self._num(st[-1]), self._num(st[-2])
            taint = st[-1].taint or st[-2].taint
            st.pop(); st.pop()
            r = {0xa3: min(a, b), 0xa4: max(a, b), 0x93: a + b, 0x94: a - b}[op]
            it = Item(scriptnum_bytes(r), 'computed@%d' % pc, taint)
            if op == 0xa3:
                it.taint = True                          # a clamped value is witness-derived
            st.append(it)
            self.events.append(dict(pc=pc, kind='clamp' if op == 0xa3 else 'arith',
                                    a=a, b=b, out=r))
            return
        if op == 0x74:                                   # OP_DEPTH
            st.append(Item(scriptnum_bytes(len(st)), 'computed@%d' % pc)); return
        if op == 0x82:                                   # OP_SIZE
            if not st: raise ScriptError('INVALID_STACK_OPERATION')
            st.append(Item(scriptnum_bytes(len(st[-1].data)), 'computed@%d' % pc)); return
        if op == 0x92:                                   # OP_0NOTEQUAL  (R5/M3 ungated5)
            if not st: raise ScriptError('INVALID_STACK_OPERATION')
            a = self._pop()
            v = 0 if self._num(a) == 0 else 1
            it = Item(scriptnum_bytes(v), 'computed@%d' % pc, a.taint)
            st.append(it); return
        if op in (0x87, 0x88):                           # OP_EQUAL / OP_EQUALVERIFY
            a = self._pop(); b = self._pop()
            eq = a.data == b.data
            self.events.append(dict(pc=pc, kind='equal', ok=eq,
                                    a=a.data.hex(), b=b.data.hex(),
                                    a_org=a.origin, b_org=b.origin))
            if op == 0x88:
                if not eq and not self.permissive:
                    raise ScriptError('EQUALVERIFY')
            else:
                st.append(Item(b'\x01' if eq else b'', 'computed@%d' % pc))
            return
        if op in (0xa6, 0xa7, 0xa8, 0xa9, 0xaa):         # hashes
            if not st: raise ScriptError('INVALID_STACK_OPERATION')
            d = st[-1].data
            f = {0xa6: lambda x: hashlib.new('ripemd160', x).digest(),
                 0xa7: lambda x: hashlib.sha1(x).digest(),
                 0xa8: lambda x: hashlib.sha256(x).digest(),
                 0xa9: h160,
                 0xaa: lambda x: hashlib.sha256(hashlib.sha256(x).digest()).digest()}[op]
            st[-1] = Item(f(d), 'computed@%d' % pc, st[-1].taint)
            return
        if op in (0xac, 0xad):                           # CHECKSIG / CHECKSIGVERIFY
            key = self._pop(); sig = self._pop()
            self.sigchecks.append(dict(pc=pc, opname=OPNAME[op], sigs=[sig.data.hex()],
                                       keys=[key.data.hex()],
                                       sig_org=[sig.origin], key_org=[key.origin]))
            if op == 0xac:
                st.append(Item(b'\x01', 'computed@%d' % pc))
            return
        if op in (0xae, 0xaf):                           # CHECKMULTISIG / CHECKMULTISIGVERIFY
            nk = self._num(st[-1])
            keys = [st[-2 - i] for i in range(nk)]
            ns = self._num(st[-(2 + nk)])
            sigs = [st[-(3 + nk) - i] for i in range(ns)]
            dummy = st[-(3 + nk + ns)]
            self.sigchecks.append(dict(pc=pc, opname=OPNAME[op],
                                       sigs=[s.data.hex() for s in reversed(sigs)],
                                       keys=[k.data.hex() for k in reversed(keys)],
                                       sig_org=[s.origin for s in reversed(sigs)],
                                       key_org=[k.origin for k in reversed(keys)],
                                       dummy=dummy.data.hex(), nk=nk, ns=ns))
            del st[-(3 + nk + ns):]
            self.nops += nk                              # Core's nOpCount += nKeysCount
            if op == 0xae:
                st.append(Item(b'\x01', 'computed@%d' % pc))
            return
        raise ScriptError('unimplemented opcode 0x%02x at %d' % (op, pc))


# ---------------------------------------------------------------- resolution
def make_resolver(targets):
    """targets: slot -> the BYTES of the stack item the first tainted fetch must land on.
    Determines the required index by probing the affine map index -> fetched position on a
    sandbox copy of the machine, so it works for any selection gadget."""
    def resolve(sim, pc, idx_item, cap):
        slot = idx_item.origin[8:]
        if slot not in targets:
            return
        want = targets[slot]
        hits = [k for k, it in enumerate(sim.st)
                if it.data == want and it.origin.startswith('script@')]
        if len(hits) != 1:
            raise ScriptError('resolver: %s -> %d candidate targets (want exactly 1)'
                              % (slot, len(hits)))
        pos = hits[0]
        probes = {}
        for trial in (0, 1):
            sb = _sandbox(sim, idx_item, trial)
            probes[trial] = _first_tainted_fetch(sb)
        p0, p1 = probes[0], probes[1]
        if p0 is None or p1 is None:
            raise ScriptError('resolver: probe found no tainted fetch')
        slope = p1 - p0
        if slope != -1:
            raise ScriptError('resolver: unexpected slope %d' % slope)
        v = p0 - pos
        sim.resolved[slot] = v
        idx_item.data = scriptnum_bytes(v)
    return resolve


def _sandbox(sim, idx_item, value):
    """Shallow-copy the machine, replace the pending index with `value`, and disarm the resolver."""
    sb = Sim(sim.tok, [], None)
    sb.st = [it for it in sim.st]
    # replace the item object identical to idx_item with a fresh one carrying `value`
    for k, it in enumerate(sb.st):
        if it is idx_item:
            sb.st[k] = Item(scriptnum_bytes(value), it.origin, it.taint)
    sb.i = sim.i - 1                      # re-execute the MIN itself
    return sb


def _first_tainted_fetch(sb, budget=24):
    for _ in range(budget):
        if sb.i >= len(sb.tok):
            return None
        try:
            sb.step()
        except ScriptError:
            return None
        for f in sb.fetches:
            if f['taint']:
                return f['pos']
    return None


# ---------------------------------------------------------------- direct roll-time resolution
def make_roll_resolver(targets):
    """For the clamp-free (OP_DEPTH-guarded) build there is no OP_MIN to hook, so the index is
    resolved at the OP_ROLL itself: the stack has already popped the index, so the required
    value is exactly  len(st) - 1 - pos(target).  A stride-3 selection DUPs its index, and
    Item.copy() preserves the origin, so the second OP_ROLL is handed the value cached the first
    time round rather than being resolved again."""
    def resolve(sim, idx_item):
        org = idx_item.origin
        if not org.startswith('sigslot:'):
            return
        slot = org[8:]
        if slot not in targets:
            return
        if slot in sim.resolved:
            idx_item.data = scriptnum_bytes(sim.resolved[slot])
            return
        want = targets[slot]
        hits = [k for k, it in enumerate(sim.st)
                if it.data == want and it.origin.startswith('script@')]
        if len(hits) != 1:
            raise ScriptError('roll-resolver: %s -> %d candidate targets (want exactly 1)'
                              % (slot, len(hits)))
        v = len(sim.st) - 1 - hits[0]
        sim.resolved[slot] = v
        idx_item.data = scriptnum_bytes(v)
    return resolve
