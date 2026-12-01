// A legacy (SigVersion::BASE) Bitcoin Script interpreter, transcribed from Bitcoin Core's
// EvalScript / VerifyScript, with a full execution trace.
//
// This is the explorer's own re-execution, not a consensus oracle. The consensus verdict on a
// confirmed transaction is the block it is in. What this adds is *visibility*: every stack,
// every signature hash, what FindAndDelete removed, which key each check used, and, for a
// hash-to-DER puzzle, whether the digest parsed as DER. test/interpreter.test.ts runs it over
// the mainnet QSB spend and a real pqb spend, plus byte-flip controls.

import type { Bytes } from '../lib/bytes.ts';
import { equal } from '../lib/bytes.ts';
import { hash160, hash256, ripemd160, sha1, sha256 } from '../lib/hash.ts';
import { verify as ecdsaVerify } from '../lib/secp256k1.ts';
import { isDefinedHashtype, isLowDERSignature, isValidSignatureEncoding } from './der.ts';
import { OP, ScriptNumError, castToBool, decodeNum, encodeNum, isMinimalPush, isPushOnly, pushBytes, tokenize } from './script.ts';
import type { Token } from './script.ts';
import { findAndDelete, legacySighash } from './sighash.ts';
import type { Tx } from './tx.ts';

export const FLAGS = {
  P2SH: 1 << 0, STRICTENC: 1 << 1, DERSIG: 1 << 2, LOW_S: 1 << 3, NULLDUMMY: 1 << 4,
  SIGPUSHONLY: 1 << 5, MINIMALDATA: 1 << 6, DISCOURAGE_UPGRADABLE_NOPS: 1 << 7, CLEANSTACK: 1 << 8,
  CHECKLOCKTIMEVERIFY: 1 << 9, CHECKSEQUENCEVERIFY: 1 << 10, WITNESS: 1 << 11, NULLFAIL: 1 << 14,
  WITNESS_PUBKEYTYPE: 1 << 15, CONST_SCRIPTCODE: 1 << 16, TAPROOT: 1 << 17,
};

/** GetBlockScriptFlags on today's mainnet (validation.cpp). */
export const CONSENSUS_FLAGS = FLAGS.P2SH | FLAGS.DERSIG | FLAGS.NULLDUMMY | FLAGS.CHECKLOCKTIMEVERIFY |
  FLAGS.CHECKSEQUENCEVERIFY | FLAGS.WITNESS | FLAGS.TAPROOT;

/** STANDARD_SCRIPT_VERIFY_FLAGS (policy/policy.h), the relay rules, minus the segwit-only ones. */
export const POLICY_FLAGS = CONSENSUS_FLAGS | FLAGS.STRICTENC | FLAGS.MINIMALDATA | FLAGS.NULLFAIL |
  FLAGS.LOW_S | FLAGS.SIGPUSHONLY | FLAGS.CLEANSTACK | FLAGS.DISCOURAGE_UPGRADABLE_NOPS |
  FLAGS.CONST_SCRIPTCODE | FLAGS.WITNESS_PUBKEYTYPE;

export const FLAG_NAMES: Record<number, string> = Object.fromEntries(Object.entries(FLAGS).map(([k, v]) => [v, k]));

const MAX_SCRIPT_SIZE = 10_000, MAX_ELEMENT = 520, MAX_OPS = 201, MAX_STACK = 1000, MAX_KEYS = 20;

export interface SigCheck {
  sig: Bytes;
  key: Bytes;
  hashType: number;
  sighash: Bytes | null;   // null when the encoding check failed first
  ok: boolean;
  code?: Bytes;            // the scriptCode that was hashed (after FindAndDelete)
}

export interface SigEvent {
  kind: 'CHECKSIG' | 'CHECKMULTISIG';
  verify: boolean;
  /** FindAndDelete matches per signature (in stack order) */
  found: number[];
  scriptCodeBytes: number;
  checks: SigCheck[];
  result: boolean;
  nKeys?: number;
  nSigs?: number;
  /** the signature operands, in stack order (CHECKMULTISIG: all nSigs of them) */
  sigs: Bytes[];
  /** the fresh boolean this op pushed (for the non-VERIFY forms) */
  resultItem?: Bytes;
}

export interface Step {
  script: 'scriptSig' | 'scriptPubKey';
  index: number;           // token index within that script
  off: number;             // byte offset within that script
  op: number;
  executed: boolean;
  /** stack after the step, top last (items are shared, never mutated) */
  stack: Bytes[];
  alt: number;
  opCount: number;
  sig?: SigEvent;
  /** stack items this step removed for good, and items it created (by object identity) */
  consumed: Bytes[];
  produced: Bytes[];
}

export interface ExecResult {
  ok: boolean;
  error?: string;
  /** where it failed: which script, token index and byte offset */
  failedAt?: { script: 'scriptSig' | 'scriptPubKey'; index: number; off: number; op: number };
  steps: Step[];
  sigEvents: SigEvent[];
  finalStack: Bytes[];
  opCount: { scriptSig: number; scriptPubKey: number };
  peakStack: number;
  /** the token objects the trace refers to; a pushed literal is the same object as token.data */
  tokens: { scriptSig: Token[]; scriptPubKey: Token[] };
}

class ScriptError extends Error {}

/**
 * Which items a step destroyed and which it created, by object identity. Pushes and results are
 * always fresh objects, and ROLL/SWAP/TOALTSTACK only move existing ones, so an object present
 * on both sides was moved, not consumed.
 */
function diffStacks(before: Bytes[], after: Bytes[]): { consumed: Bytes[]; produced: Bytes[] } {
  // Most opcodes touch only the top few items of a deep stack: skip the unchanged prefix.
  let from = 0;
  const common = Math.min(before.length, after.length);
  while (from < common && before[from] === after[from]) from++;
  const a = new Map<Bytes, number>(), b = new Map<Bytes, number>();
  for (let i = from; i < before.length; i++) a.set(before[i], (a.get(before[i]) ?? 0) + 1);
  for (let i = from; i < after.length; i++) b.set(after[i], (b.get(after[i]) ?? 0) + 1);
  const consumed: Bytes[] = [], produced: Bytes[] = [];
  for (const [x, n] of a) for (let k = b.get(x) ?? 0; k < n; k++) consumed.push(x);
  for (const [x, n] of b) for (let k = a.get(x) ?? 0; k < n; k++) produced.push(x);
  return { consumed, produced };
}


export interface EvalContext {
  tx: Tx;
  nIn: number;
  flags: number;
  trace: boolean;
}

function evalScript(stack: Bytes[], script: Bytes, which: 'scriptSig' | 'scriptPubKey', ctx: EvalContext, res: ExecResult): void {
  const { flags } = ctx;
  if (script.length > MAX_SCRIPT_SIZE) throw new ScriptError('SCRIPT_SIZE: script exceeds 10,000 bytes');
  const minimal = (flags & FLAGS.MINIMALDATA) !== 0;
  const toks = tokenize(script);
  res.tokens[which] = toks;
  const alt: Bytes[] = [];
  const vfExec: boolean[] = [];
  let opCount = 0;
  let codeHashBegin = 0;

  const top = (i: number): Bytes => {
    if (stack.length + i < 0 || i >= 0) throw new ScriptError('INVALID_STACK_OPERATION');
    return stack[stack.length + i];
  };
  const pop = (): Bytes => { if (!stack.length) throw new ScriptError('INVALID_STACK_OPERATION'); return stack.pop()!; };
  const num = (b: Bytes, maxLen = 4): bigint => decodeNum(b, minimal, maxLen);
  const boolv = (b: boolean): Bytes => (b ? Uint8Array.of(1) : new Uint8Array());

  const checkSigEnc = (sig: Bytes) => {
    if (sig.length === 0) return;
    if ((flags & (FLAGS.DERSIG | FLAGS.LOW_S | FLAGS.STRICTENC)) && !isValidSignatureEncoding(sig)) throw new ScriptError('SIG_DER: signature is not strict DER');
    if ((flags & FLAGS.LOW_S) && !isLowDERSignature(sig)) throw new ScriptError('SIG_HIGH_S: signature S is not low');
    if ((flags & FLAGS.STRICTENC) && !isDefinedHashtype(sig)) throw new ScriptError('SIG_HASHTYPE: undefined sighash type');
  };
  const checkKeyEnc = (key: Bytes) => {
    if ((flags & FLAGS.STRICTENC) && !((key.length === 33 && (key[0] === 2 || key[0] === 3)) || (key.length === 65 && key[0] === 4))) {
      throw new ScriptError('PUBKEYTYPE: public key is neither compressed nor uncompressed');
    }
  };
  const checkSig = (sig: Bytes, key: Bytes, code: Bytes): SigCheck => {
    if (sig.length === 0) return { sig, key, hashType: 0, sighash: null, ok: false };
    const hashType = sig[sig.length - 1];
    // CPubKey::IsValid: the header byte fixes the length. Core's CheckECDSASignature returns
    // false on an invalid key BEFORE it reads the hashtype or calls SignatureHash, so no digest
    // exists then (an OP_0 puzzle tail: its SIGHASH_SINGLE bug never fires).
    const lenOk = (key.length === 33 && (key[0] === 2 || key[0] === 3)) || (key.length === 65 && [4, 6, 7].includes(key[0]));
    if (!lenOk) return { sig, key, hashType, sighash: null, ok: false, code };
    const z = legacySighash(ctx.tx, ctx.nIn, code, hashType);
    const ok = ecdsaVerify(sig.subarray(0, sig.length - 1), z, key);
    return { sig, key, hashType, sighash: z, ok, code };
  };

  for (let pc = 0; pc < toks.length; pc++) {
    const t: Token = toks[pc];
    const fExec = vfExec.every(Boolean);
    const before = ctx.trace ? stack.slice() : [];
    const altBefore = ctx.trace ? alt.slice() : [];
    const step = (sig?: SigEvent) => {
      if (res.peakStack < stack.length + alt.length) res.peakStack = stack.length + alt.length;
      if (!ctx.trace) return;
      const after = stack.slice();
      const { consumed, produced } = diffStacks(before.concat(altBefore), after.concat(alt));
      res.steps.push({ script: which, index: pc, off: t.off, op: t.op, executed: fExec, stack: after, alt: alt.length, opCount, sig, consumed, produced });
    };
    try {
      if (t.truncated) throw new ScriptError('BAD_OPCODE: push runs past the end of the script');
      if (t.data && t.data.length > MAX_ELEMENT) throw new ScriptError('PUSH_SIZE: push exceeds 520 bytes');
      if (t.op > OP.OP_16 && ++opCount > MAX_OPS) throw new ScriptError('OP_COUNT: more than 201 opcodes');
      if ([OP.OP_CAT, OP.OP_SUBSTR, OP.OP_LEFT, OP.OP_RIGHT, OP.OP_INVERT, OP.OP_AND, OP.OP_OR, OP.OP_XOR,
        OP.OP_2MUL, OP.OP_2DIV, OP.OP_MUL, OP.OP_DIV, OP.OP_MOD, OP.OP_LSHIFT, OP.OP_RSHIFT].includes(t.op)) {
        throw new ScriptError('DISABLED_OPCODE');
      }
      if (t.op === OP.OP_CODESEPARATOR && (flags & FLAGS.CONST_SCRIPTCODE)) throw new ScriptError('OP_CODESEPARATOR (relay policy)');

      let sigEvent: SigEvent | undefined;
      if (fExec && t.op <= OP.OP_PUSHDATA4) {
        if (minimal && !isMinimalPush(t)) throw new ScriptError('MINIMALDATA: non-minimal push');
        stack.push(t.data!);
      } else if (fExec || (t.op >= OP.OP_IF && t.op <= OP.OP_ENDIF)) {
        sigEvent = execOp(t, fExec);
      }
      if (stack.length + alt.length > MAX_STACK) throw new ScriptError('STACK_SIZE: more than 1,000 stack items');
      step(sigEvent);
    } catch (e) {
      step();
      res.failedAt = { script: which, index: pc, off: t.off, op: t.op };
      res.opCount[which] = opCount;
      if (e instanceof ScriptNumError) throw new ScriptError('SCRIPTNUM: ' + e.message);
      throw e;
    }
  }
  res.opCount[which] = opCount;
  if (vfExec.length) throw new ScriptError('UNBALANCED_CONDITIONAL');

  function execOp(t: Token, fExec: boolean): SigEvent | undefined {
    const op = t.op;
    switch (op) {
      case OP.OP_1NEGATE: case OP.OP_1: case OP.OP_2: case OP.OP_3: case OP.OP_4: case OP.OP_5:
      case OP.OP_6: case OP.OP_7: case OP.OP_8: case OP.OP_9: case OP.OP_10: case OP.OP_11:
      case OP.OP_12: case OP.OP_13: case OP.OP_14: case OP.OP_15: case OP.OP_16:
        stack.push(encodeNum(BigInt(op - (OP.OP_1 - 1)))); return;
      case OP.OP_NOP: return;
      case OP.OP_CHECKLOCKTIMEVERIFY: {
        if (!(flags & FLAGS.CHECKLOCKTIMEVERIFY)) return nopUpgradable();
        const lt = num(top(-1), 5);
        if (lt < 0n) throw new ScriptError('NEGATIVE_LOCKTIME');
        const txLt = BigInt(ctx.tx.locktime);
        const TH = 500_000_000n;
        if (!((txLt < TH && lt < TH) || (txLt >= TH && lt >= TH))) throw new ScriptError('UNSATISFIED_LOCKTIME');
        if (lt > txLt) throw new ScriptError('UNSATISFIED_LOCKTIME');
        if (ctx.tx.vin[ctx.nIn].sequence === 0xffffffff) throw new ScriptError('UNSATISFIED_LOCKTIME');
        return;
      }
      case OP.OP_CHECKSEQUENCEVERIFY: {
        if (!(flags & FLAGS.CHECKSEQUENCEVERIFY)) return nopUpgradable();
        const seq = num(top(-1), 5);
        if (seq < 0n) throw new ScriptError('NEGATIVE_LOCKTIME');
        if (seq & (1n << 31n)) return;
        const txSeq = BigInt(ctx.tx.vin[ctx.nIn].sequence);
        if (ctx.tx.version < 2) throw new ScriptError('UNSATISFIED_LOCKTIME');
        if (txSeq & (1n << 31n)) throw new ScriptError('UNSATISFIED_LOCKTIME');
        const mask = (1n << 22n) | 0xffffn;
        const a = txSeq & mask, b = seq & mask, TF = 1n << 22n;
        if (!((a < TF && b < TF) || (a >= TF && b >= TF))) throw new ScriptError('UNSATISFIED_LOCKTIME');
        if (b > a) throw new ScriptError('UNSATISFIED_LOCKTIME');
        return;
      }
      case OP.OP_NOP1: case OP.OP_NOP4: case OP.OP_NOP5: case OP.OP_NOP6: case OP.OP_NOP7:
      case OP.OP_NOP8: case OP.OP_NOP9: case OP.OP_NOP10:
        return nopUpgradable();
      case OP.OP_IF: case OP.OP_NOTIF: {
        let v = false;
        if (fExec) {
          if (stack.length < 1) throw new ScriptError('INVALID_STACK_OPERATION: IF with an empty stack');
          v = castToBool(top(-1));
          if (op === OP.OP_NOTIF) v = !v;
          pop();
        }
        vfExec.push(v);
        return;
      }
      case OP.OP_ELSE:
        if (!vfExec.length) throw new ScriptError('UNBALANCED_CONDITIONAL');
        vfExec[vfExec.length - 1] = !vfExec[vfExec.length - 1];
        return;
      case OP.OP_ENDIF:
        if (!vfExec.length) throw new ScriptError('UNBALANCED_CONDITIONAL');
        vfExec.pop();
        return;
      case OP.OP_VERIFY:
        if (!castToBool(top(-1))) throw new ScriptError('VERIFY failed');
        pop(); return;
      case OP.OP_RETURN: throw new ScriptError('OP_RETURN');
      case OP.OP_TOALTSTACK: alt.push(pop()); return;
      case OP.OP_FROMALTSTACK:
        if (!alt.length) throw new ScriptError('INVALID_ALTSTACK_OPERATION');
        stack.push(alt.pop()!); return;
      case OP.OP_2DROP: top(-2); pop(); pop(); return;
      case OP.OP_2DUP: { const a = top(-2), b = top(-1); stack.push(a, b); return; }
      case OP.OP_3DUP: { const a = top(-3), b = top(-2), c = top(-1); stack.push(a, b, c); return; }
      case OP.OP_2OVER: { const a = top(-4), b = top(-3); stack.push(a, b); return; }
      case OP.OP_2ROT: { top(-6); const [a, b] = stack.splice(stack.length - 6, 2); stack.push(a, b); return; }
      case OP.OP_2SWAP: { top(-4); const [a, b] = stack.splice(stack.length - 4, 2); stack.push(a, b); return; }
      case OP.OP_IFDUP: { const a = top(-1); if (castToBool(a)) stack.push(a); return; }
      case OP.OP_DEPTH: stack.push(encodeNum(BigInt(stack.length))); return;
      case OP.OP_DROP: pop(); return;
      case OP.OP_DUP: stack.push(top(-1)); return;
      case OP.OP_NIP: top(-2); stack.splice(stack.length - 2, 1); return;
      case OP.OP_OVER: stack.push(top(-2)); return;
      case OP.OP_PICK: case OP.OP_ROLL: {
        const n = num(top(-1));
        pop();
        if (n < 0n || n >= BigInt(stack.length)) throw new ScriptError('INVALID_STACK_OPERATION: ' + (op === OP.OP_PICK ? 'PICK' : 'ROLL') + ' depth ' + n + ' out of range');
        const idx = stack.length - 1 - Number(n);
        const v = stack[idx];
        if (op === OP.OP_ROLL) stack.splice(idx, 1);
        stack.push(v);
        return;
      }
      case OP.OP_ROT: { top(-3); const [a] = stack.splice(stack.length - 3, 1); stack.push(a); return; }
      case OP.OP_SWAP: { const a = top(-2), b = top(-1); stack[stack.length - 2] = b; stack[stack.length - 1] = a; return; }
      case OP.OP_TUCK: { const a = top(-2), b = top(-1); stack.splice(stack.length - 2, 0, b); void a; return; }
      case OP.OP_SIZE: stack.push(encodeNum(BigInt(top(-1).length))); return;
      case OP.OP_EQUAL: case OP.OP_EQUALVERIFY: {
        const a = top(-2), b = top(-1);
        const eq = equal(a, b);
        pop(); pop();
        stack.push(boolv(eq));
        if (op === OP.OP_EQUALVERIFY) {
          if (!eq) throw new ScriptError('EQUALVERIFY failed');
          pop();
        }
        return;
      }
      case OP.OP_1ADD: case OP.OP_1SUB: case OP.OP_NEGATE: case OP.OP_ABS: case OP.OP_NOT: case OP.OP_0NOTEQUAL: {
        let n = num(top(-1));
        if (op === OP.OP_1ADD) n += 1n;
        else if (op === OP.OP_1SUB) n -= 1n;
        else if (op === OP.OP_NEGATE) n = -n;
        else if (op === OP.OP_ABS) n = n < 0n ? -n : n;
        else if (op === OP.OP_NOT) n = n === 0n ? 1n : 0n;
        else n = n !== 0n ? 1n : 0n;
        pop();
        stack.push(encodeNum(n));
        return;
      }
      case OP.OP_ADD: case OP.OP_SUB: case OP.OP_BOOLAND: case OP.OP_BOOLOR: case OP.OP_NUMEQUAL:
      case OP.OP_NUMEQUALVERIFY: case OP.OP_NUMNOTEQUAL: case OP.OP_LESSTHAN: case OP.OP_GREATERTHAN:
      case OP.OP_LESSTHANOREQUAL: case OP.OP_GREATERTHANOREQUAL: case OP.OP_MIN: case OP.OP_MAX: {
        const a = num(top(-2)), b = num(top(-1));
        let r: bigint;
        switch (op) {
          case OP.OP_ADD: r = a + b; break;
          case OP.OP_SUB: r = a - b; break;
          case OP.OP_BOOLAND: r = a !== 0n && b !== 0n ? 1n : 0n; break;
          case OP.OP_BOOLOR: r = a !== 0n || b !== 0n ? 1n : 0n; break;
          case OP.OP_NUMEQUAL: case OP.OP_NUMEQUALVERIFY: r = a === b ? 1n : 0n; break;
          case OP.OP_NUMNOTEQUAL: r = a !== b ? 1n : 0n; break;
          case OP.OP_LESSTHAN: r = a < b ? 1n : 0n; break;
          case OP.OP_GREATERTHAN: r = a > b ? 1n : 0n; break;
          case OP.OP_LESSTHANOREQUAL: r = a <= b ? 1n : 0n; break;
          case OP.OP_GREATERTHANOREQUAL: r = a >= b ? 1n : 0n; break;
          case OP.OP_MIN: r = a < b ? a : b; break;
          default: r = a > b ? a : b;
        }
        pop(); pop();
        stack.push(encodeNum(r));
        if (op === OP.OP_NUMEQUALVERIFY) {
          if (r === 0n) throw new ScriptError('NUMEQUALVERIFY failed');
          pop();
        }
        return;
      }
      case OP.OP_WITHIN: {
        const x = num(top(-3)), lo = num(top(-2)), hi = num(top(-1));
        pop(); pop(); pop();
        stack.push(boolv(lo <= x && x < hi));
        return;
      }
      case OP.OP_RIPEMD160: case OP.OP_SHA1: case OP.OP_SHA256: case OP.OP_HASH160: case OP.OP_HASH256: {
        const v = top(-1);
        const h = op === OP.OP_RIPEMD160 ? ripemd160(v) : op === OP.OP_SHA1 ? sha1(v) : op === OP.OP_SHA256 ? sha256(v) : op === OP.OP_HASH160 ? hash160(v) : hash256(v);
        pop();
        stack.push(h);
        return;
      }
      case OP.OP_CODESEPARATOR: codeHashBegin = t.end; return;
      case OP.OP_CHECKSIG: case OP.OP_CHECKSIGVERIFY: {
        const sig = top(-2), key = top(-1);
        let code = script.subarray(codeHashBegin);
        const fd = findAndDelete(code, pushBytes(sig));
        if (fd.found > 0 && (flags & FLAGS.CONST_SCRIPTCODE)) throw new ScriptError('SIG_FINDANDDELETE (relay policy): the signature appears in the script');
        code = fd.script;
        checkSigEnc(sig);
        checkKeyEnc(key);
        const c = checkSig(sig, key, code);
        if (!c.ok && (flags & FLAGS.NULLFAIL) && sig.length) throw new ScriptError('NULLFAIL (relay policy): failed signature check with a non-empty signature');
        pop(); pop();
        const out = boolv(c.ok);
        stack.push(out);
        const ev: SigEvent = { kind: 'CHECKSIG', verify: op === OP.OP_CHECKSIGVERIFY, found: [fd.found], scriptCodeBytes: code.length, checks: [c], result: c.ok, sigs: [sig], resultItem: out };
        res.sigEvents.push(ev);
        if (op === OP.OP_CHECKSIGVERIFY) {
          if (!c.ok) throw new ScriptError('CHECKSIGVERIFY failed');
          pop();
        }
        return ev;
      }
      case OP.OP_CHECKMULTISIG: case OP.OP_CHECKMULTISIGVERIFY: {
        let i = 1;
        if (stack.length < i) throw new ScriptError('INVALID_STACK_OPERATION');
        let nKeys = Number(num(top(-i)));
        if (nKeys < 0 || nKeys > MAX_KEYS) throw new ScriptError('PUBKEY_COUNT');
        opCount += nKeys;
        if (opCount > MAX_OPS) throw new ScriptError('OP_COUNT: more than 201 opcodes (CHECKMULTISIG adds one per key)');
        let ikey = ++i;
        let ikey2 = nKeys + 2;
        i += nKeys;
        if (stack.length < i) throw new ScriptError('INVALID_STACK_OPERATION');
        let nSigs = Number(num(top(-i)));
        if (nSigs < 0 || nSigs > nKeys) throw new ScriptError('SIG_COUNT');
        let isig = ++i;
        i += nSigs;
        if (stack.length < i) throw new ScriptError('INVALID_STACK_OPERATION');
        const keysTotal = nKeys, sigsTotal = nSigs;
        let code = script.subarray(codeHashBegin);
        const found: number[] = [];
        const sigs: Bytes[] = [];
        for (let k = 0; k < nSigs; k++) sigs.push(top(-isig - k));
        for (let k = 0; k < nSigs; k++) {
          const fd = findAndDelete(code, pushBytes(top(-isig - k)));
          if (fd.found > 0 && (flags & FLAGS.CONST_SCRIPTCODE)) throw new ScriptError('SIG_FINDANDDELETE (relay policy): a signature appears in the script');
          found.push(fd.found);
          code = fd.script;
        }
        const checks: SigCheck[] = [];
        let ok = true;
        while (ok && nSigs > 0) {
          const sig = top(-isig), key = top(-ikey);
          checkSigEnc(sig);
          checkKeyEnc(key);
          const c = checkSig(sig, key, code);
          checks.push(c);
          if (c.ok) { isig++; nSigs--; }
          ikey++; nKeys--;
          if (nSigs > nKeys) ok = false;
        }
        while (i-- > 1) {
          if (!ok && (flags & FLAGS.NULLFAIL) && !ikey2 && top(-1).length) throw new ScriptError('NULLFAIL (relay policy): failed multisig with a non-empty signature');
          if (ikey2 > 0) ikey2--;
          pop();
        }
        if (stack.length < 1) throw new ScriptError('INVALID_STACK_OPERATION');
        if ((flags & FLAGS.NULLDUMMY) && top(-1).length) throw new ScriptError('SIG_NULLDUMMY: CHECKMULTISIG dummy is not empty');
        pop();
        const out = boolv(ok);
        stack.push(out);
        const ev: SigEvent = { kind: 'CHECKMULTISIG', verify: op === OP.OP_CHECKMULTISIGVERIFY, found, scriptCodeBytes: code.length, checks, result: ok, nKeys: keysTotal, nSigs: sigsTotal, sigs, resultItem: out };
        res.sigEvents.push(ev);
        if (op === OP.OP_CHECKMULTISIGVERIFY) {
          if (!ok) throw new ScriptError('CHECKMULTISIGVERIFY failed');
          pop();
        }
        return ev;
      }
      default:
        throw new ScriptError('BAD_OPCODE: ' + op.toString(16));
    }
  }

  function nopUpgradable(): undefined {
    if (flags & FLAGS.DISCOURAGE_UPGRADABLE_NOPS) throw new ScriptError('DISCOURAGE_UPGRADABLE_NOPS (relay policy)');
    return undefined;
  }
}

/** VerifyScript for a bare (non-P2SH, non-witness) legacy input. */
export function verifyInput(tx: Tx, nIn: number, scriptPubKey: Bytes, opts: { flags?: number; trace?: boolean } = {}): ExecResult {
  const flags = opts.flags ?? CONSENSUS_FLAGS;
  const ctx: EvalContext = { tx, nIn, flags, trace: opts.trace ?? true };
  const res: ExecResult = { ok: false, steps: [], sigEvents: [], finalStack: [], opCount: { scriptSig: 0, scriptPubKey: 0 }, peakStack: 0, tokens: { scriptSig: [], scriptPubKey: [] } };
  const stack: Bytes[] = [];
  const scriptSig = tx.vin[nIn].scriptSig;
  try {
    if ((flags & FLAGS.SIGPUSHONLY) && !isPushOnly(scriptSig)) throw new ScriptError('SIG_PUSHONLY (relay policy): scriptSig is not push-only');
    evalScript(stack, scriptSig, 'scriptSig', ctx, res);
    const copy = stack.slice();
    evalScript(stack, scriptPubKey, 'scriptPubKey', ctx, res);
    if (!stack.length || !castToBool(stack[stack.length - 1])) throw new ScriptError('EVAL_FALSE: script finished with false on top');
    // P2SH: the explorer's locks are bare, but the interpreter is tested against Core's full suite.
    const isP2sh = scriptPubKey.length === 23 && scriptPubKey[0] === OP.OP_HASH160 && scriptPubKey[1] === 20 && scriptPubKey[22] === OP.OP_EQUAL;
    if ((flags & FLAGS.P2SH) && isP2sh) {
      if (!isPushOnly(scriptSig)) throw new ScriptError('SIG_PUSHONLY: P2SH scriptSig is not push-only');
      stack.length = 0;
      stack.push(...copy);
      const redeem = stack.pop()!;
      evalScript(stack, redeem, 'scriptPubKey', ctx, res);
      if (!stack.length || !castToBool(stack[stack.length - 1])) throw new ScriptError('EVAL_FALSE: redeem script finished with false on top');
    }
    if ((flags & FLAGS.CLEANSTACK) && stack.length !== 1) throw new ScriptError(`CLEANSTACK (relay policy): ${stack.length} items left, needs exactly 1`);
    res.ok = true;
  } catch (e) {
    res.error = e instanceof Error ? e.message : String(e);
  }
  res.finalStack = stack.slice();
  return res;
}

export function flagNames(flags: number): string[] {
  return Object.entries(FLAGS).filter(([, v]) => flags & v).map(([k]) => k);
}
