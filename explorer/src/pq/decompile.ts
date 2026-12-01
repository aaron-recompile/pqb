// Decompile one executed input into readable pseudocode.
//
// Bitcoin Script has no variables, only a stack, and these scripts spend most of their opcodes
// moving things around it (OP_ROLL and OP_PICK with witness-chosen depths). Decompiling
// statically would lose track at the first data-dependent OP_ROLL. So this decompiler is trace-guided: it follows
// the actual execution, names every stack object by where it came from (witness slot, script
// literal, or the operation that produced it), hides pure stack plumbing, and prints what the
// script *checks*: asserts, signature checks, branches, and the result.

import type { Bytes } from '../lib/bytes.ts';
import { toHex } from '../lib/bytes.ts';
import { OP, decodeNum, opName } from '../btc/script.ts';
import type { Step } from '../btc/interpreter.ts';
import type { SpendAnalysis } from './analyze.ts';
import { tokenRoles } from './analyze.ts';
import type { Node } from './structure.ts';
import { scriptStructure, unitIndex } from './structure.ts';

export type TokClass = 'kw' | 'fn' | 'op' | 'num' | 'secret' | 'key' | 'idx' | 'lit' | 'tmp' | 'plain' | 'com';
export interface Tok { c: TokClass; s: string }
export interface Line { indent: number; toks: Tok[]; step?: number; off?: number; kind: 'stmt' | 'comment' | 'header' | 'block' }

type E =
  | { t: 'name'; name: string; cls: TokClass }
  | { t: 'num'; v: bigint }
  | { t: 'call'; fn: string; args: E[] }
  | { t: 'bin'; op: string; a: E; b: E }
  | { t: 'list'; items: E[] };

const T = (c: TokClass, s: string): Tok => ({ c, s });

function render(e: E, top = true): Tok[] {
  switch (e.t) {
    case 'name': return [T(e.cls, e.name)];
    case 'num': return [T('num', e.v.toString())];
    case 'list': return [T('plain', '['), ...e.items.flatMap((x, i) => (i ? [T('plain', ', '), ...render(x)] : render(x))), T('plain', ']')];
    case 'call': return [T('fn', e.fn), T('plain', '('), ...e.args.flatMap((x, i) => (i ? [T('plain', ', '), ...render(x)] : render(x))), T('plain', ')')];
    case 'bin': {
      const inner = [...render(e.a, false), T('op', ` ${e.op} `), ...render(e.b, false)];
      return top ? inner : [T('plain', '('), ...inner, T('plain', ')')];
    }
  }
}

const HASH: Record<number, string> = { [OP.OP_SHA256]: 'sha256', [OP.OP_RIPEMD160]: 'ripemd160', [OP.OP_HASH160]: 'hash160', [OP.OP_SHA1]: 'sha1', [OP.OP_HASH256]: 'hash256' };
const BIN: Record<number, string> = {
  [OP.OP_ADD]: '+', [OP.OP_SUB]: '-', [OP.OP_EQUAL]: '==', [OP.OP_NUMEQUAL]: '==', [OP.OP_NUMNOTEQUAL]: '!=',
  [OP.OP_LESSTHAN]: '<', [OP.OP_GREATERTHAN]: '>', [OP.OP_LESSTHANOREQUAL]: '<=', [OP.OP_GREATERTHANOREQUAL]: '>=',
  [OP.OP_BOOLAND]: '&&', [OP.OP_BOOLOR]: '||',
};
const FN1: Record<number, string> = { [OP.OP_1ADD]: 'inc', [OP.OP_1SUB]: 'dec', [OP.OP_NEGATE]: 'neg', [OP.OP_ABS]: 'abs', [OP.OP_NOT]: 'not', [OP.OP_0NOTEQUAL]: 'nonzero' };
const PLUMBING = new Set([OP.OP_DUP, OP.OP_2DUP, OP.OP_3DUP, OP.OP_OVER, OP.OP_2OVER, OP.OP_SWAP, OP.OP_2SWAP, OP.OP_ROT, OP.OP_2ROT, OP.OP_TUCK, OP.OP_TOALTSTACK, OP.OP_FROMALTSTACK, OP.OP_IFDUP, OP.OP_NOP]);

export interface Decompiled {
  lines: Line[];
  /** signature checks whose boolean nobody reads */
  unread: string[];
  hiddenPlumbing: number;
}

export function decompile(a: SpendAnalysis, nodes?: Node[]): Decompiled {
  const steps = a.exec.steps;
  const spkToks = a.exec.tokens.scriptPubKey;
  const tree = nodes ?? scriptStructure(a.lock, spkToks);
  const units = unitIndex(tree);
  const { slot } = tokenRoles(a.lock, spkToks);
  const expr = new Map<Bytes, E>();
  const lines: Line[] = [];
  let indent = 0, tmp = 0, hidden = 0;
  const sigTemps = new Map<Bytes, string>();

  // Witness items: generator slot names, or a name from what the item turned out to be.
  for (const it of a.items) {
    const cls: TokClass = it.secret ? 'secret' : it.kind === 'key' || it.kind === 'puzzle-key' || it.kind === 'cosig-key' || it.kind === 'cosig-sig' ? 'key' : it.kind === 'index' || it.kind === 'ladder-bit' ? 'idx' : 'plain';
    const name = it.slot ?? ({ 'hors-preimage': 'pre', 'menu-secret': 'menu', 'ladder-preimage': 'lad', index: 'idx', key: 'key', 'puzzle-key': 'xkey', 'ladder-bit': 'bit', 'cosig-sig': 'cosig_sig', 'cosig-key': 'cosig_pk', other: 'w' } as Record<string, string>)[it.kind] + it.pos;
    expr.set(it.data, { t: 'name', name, cls });
  }
  if (a.lock.qsb && a.items.length >= 2) {
    expr.set(a.items[a.items.length - 1].data, { t: 'name', name: 'key_nonce', cls: 'key' });
    expr.set(a.items[a.items.length - 2].data, { t: 'name', name: 'key_puzzle', cls: 'key' });
  }

  // How often each object is consumed: results used more than once get a temporary.
  const uses = new Map<Bytes, number>();
  for (const s of steps) if (s.script === 'scriptPubKey') for (const c of s.consumed) uses.set(c, (uses.get(c) ?? 0) + 1);

  const literal = (s: Step, obj: Bytes): E => {
    const tok = spkToks[s.index];
    if (tok.op >= OP.OP_1 && tok.op <= OP.OP_16) return { t: 'num', v: BigInt(tok.op - 0x50) };
    if (tok.op === OP.OP_1NEGATE) return { t: 'num', v: -1n };
    if (obj.length <= 4) { try { return { t: 'num', v: decodeNum(obj, false, 4) }; } catch { /* not a number */ } }
    const sl = slot[s.index];
    if (sl && !sl.startsWith('#')) return { t: 'name', name: sl, cls: 'lit' };
    if (obj.length === 33 || obj.length === 65) return { t: 'name', name: `pk@${tok.off}`, cls: 'lit' };
    if (obj.length >= 9 && obj[0] === 0x30) return { t: 'name', name: `sig@${tok.off}`, cls: 'lit' };
    return { t: 'name', name: `0x${toHex(obj).slice(0, 8)}…@${tok.off}`, cls: 'lit' };
  };
  const E_ = (o: Bytes): E => expr.get(o) ?? { t: 'name', name: '?', cls: 'plain' };
  const emit = (toks: Tok[], s?: Step, kind: Line['kind'] = 'stmt') => lines.push({ indent, toks, step: s ? steps.indexOf(s) : undefined, off: s?.off, kind });
  const bind = (s: Step, obj: Bytes, e: E, forceTemp = false, prefix = 't') => {
    if (forceTemp || (uses.get(obj) ?? 0) > 1) {
      const name = `${prefix}${++tmp}`;
      emit([T('kw', 'let '), T('tmp', name), T('plain', ' = '), ...render(e)], s);
      expr.set(obj, { t: 'name', name, cls: 'tmp' });
      return name;
    }
    expr.set(obj, e);
    return null;
  };

  let lastUnit: unknown = null, lastCtx = '';
  let skipped: string[] = [];
  const flushSkipped = () => { if (skipped.length) { emit([T('com', `// not taken: ${skipped.join(' ')}`)], undefined, 'comment'); skipped = []; } };

  for (let i = 0; i < steps.length; i++) {
    const s = steps[i];
    if (s.script !== 'scriptPubKey') continue;
    const before = i > 0 ? steps[i - 1].stack : [];
    // Operands by position, the way Core reads them: top(-1) is the last element.
    const top = (k: number): Bytes => before[before.length - k];
    const op = s.op;

    // section and unit headers
    const u = units.get(s.index);
    if (u && u.unit !== lastUnit && !u.unit.data) {
      flushSkipped();
      if (u.unit.ctx !== lastCtx) { lines.push({ indent, toks: [T('com', `// ═══ ${u.unit.ctx} ═══`)], kind: 'header', off: s.off, step: i }); lastCtx = u.unit.ctx; }
      lines.push({ indent, toks: [T('com', `// ${u.unit.title}`)], kind: 'header', off: s.off, step: i });
      lastUnit = u.unit;
    }

    if (!s.executed) {
      if (op === OP.OP_ELSE) { flushSkipped(); indent--; emit([T('plain', '} '), T('kw', 'else'), T('plain', ' {')], s, 'block'); indent++; }
      else if (op === OP.OP_ENDIF) { flushSkipped(); indent--; emit([T('plain', '}')], s, 'block'); }
      else skipped.push(opName(op).replace('OP_', ''));
      continue;
    }
    flushSkipped();

    if (op <= OP.OP_16 && op !== OP.OP_RESERVED) { if (s.produced[0]) expr.set(s.produced[0], literal(s, s.produced[0])); continue; }

    if (PLUMBING.has(op)) { hidden++; continue; }
    if (op === OP.OP_PICK || op === OP.OP_ROLL) {
      const depth = top(1);
      const de = depth ? E_(depth) : null;
      const moved = s.stack[s.stack.length - 1];
      if (de && de.t !== 'num') {
        let v = '?';
        try { v = decodeNum(depth!, false, 4).toString(); } catch { /* ignore */ }
        emit([T('fn', op === OP.OP_ROLL ? 'roll' : 'pick'), T('plain', '('), ...render(de), T('op', ' = '), T('num', v), T('plain', ')  → '), ...render(E_(moved)), T('com', op === OP.OP_ROLL ? '   // the witness chose which item to fetch' : '   // the witness chose which item to copy')], s, 'comment');
      } else hidden++;
      continue;
    }
    if (op === OP.OP_DROP || op === OP.OP_2DROP || op === OP.OP_NIP) {
      const gone = op === OP.OP_DROP ? [top(1)] : op === OP.OP_2DROP ? [top(2), top(1)] : [top(2)];
      for (const c of gone) {
        const n = sigTemps.get(c);
        if (n) emit([T('fn', 'discard'), T('plain', '('), T('tmp', n), T('plain', ')'), T('com', '   // the boolean is dropped: only DER-validity was enforced')], s);
      }
      hidden++;
      continue;
    }
    if (op === OP.OP_DEPTH) { if (s.produced[0]) expr.set(s.produced[0], { t: 'call', fn: 'depth', args: [] }); continue; }
    if (op === OP.OP_SIZE) { const x = before[before.length - 1]; if (s.produced[0]) bind(s, s.produced[0], { t: 'call', fn: 'size', args: [E_(x)] }); continue; }
    if (HASH[op]) { bind(s, s.produced[0], { t: 'call', fn: HASH[op], args: [E_(top(1))] }); continue; }
    if (FN1[op]) { bind(s, s.produced[0], { t: 'call', fn: FN1[op], args: [E_(top(1))] }); continue; }
    if (op === OP.OP_MIN || op === OP.OP_MAX) { bind(s, s.produced[0], { t: 'call', fn: op === OP.OP_MIN ? 'min' : 'max', args: [E_(top(2)), E_(top(1))] }); continue; }
    if (op === OP.OP_WITHIN) { bind(s, s.produced[0], { t: 'call', fn: 'within', args: [E_(top(3)), E_(top(2)), E_(top(1))] }); continue; }
    if (BIN[op]) { bind(s, s.produced[0], { t: 'bin', op: BIN[op], a: E_(top(2)), b: E_(top(1)) }); continue; }

    const verifyEq = (label: Tok[]) => emit([T('kw', 'assert '), ...label], s);
    if (op === OP.OP_EQUALVERIFY || op === OP.OP_NUMEQUALVERIFY) { verifyEq(render({ t: 'bin', op: '==', a: E_(top(2)), b: E_(top(1)) })); continue; }
    if (op === OP.OP_VERIFY) { verifyEq(render(E_(top(1)))); continue; }

    if (op === OP.OP_CHECKSIG || op === OP.OP_CHECKSIGVERIFY) {
      const call: E = { t: 'call', fn: 'checksig', args: [E_(top(2)), E_(top(1))] };
      if (op === OP.OP_CHECKSIGVERIFY) emit([T('kw', 'assert '), ...render(call)], s);
      else {
        const res = s.produced[0];
        const name = bind(s, res, call, true, 'ok')!;
        sigTemps.set(res, name);
      }
      continue;
    }
    if (op === OP.OP_CHECKMULTISIG || op === OP.OP_CHECKMULTISIGVERIFY) {
      const nK = s.sig?.nKeys ?? 0, nS = s.sig?.nSigs ?? 0;
      // stack, top first: n, key_n..key_1, m, sig_m..sig_1, dummy
      const keys = Array.from({ length: nK }, (_, k) => E_(top(1 + nK - k)));
      const sigs = Array.from({ length: nS }, (_, k) => E_(top(2 + nK + nS - k)));
      const call: E = { t: 'call', fn: 'checkmultisig', args: [{ t: 'list', items: sigs }, { t: 'list', items: keys }] };
      if (op === OP.OP_CHECKMULTISIGVERIFY) emit([T('kw', 'assert '), ...render(call)], s);
      else { const res = s.produced[0]; const name = bind(s, res, call, true, 'ok')!; sigTemps.set(res, name); }
      continue;
    }
    if (op === OP.OP_IF || op === OP.OP_NOTIF) {
      const c = render(E_(top(1)));
      emit([T('kw', 'if '), T('plain', '('), ...(op === OP.OP_NOTIF ? [T('op', '!'), T('plain', '('), ...c, T('plain', ')')] : c), T('plain', ') {')], s, 'block');
      indent++;
      continue;
    }
    if (op === OP.OP_ELSE) { indent--; emit([T('plain', '} '), T('kw', 'else'), T('plain', ' {')], s, 'block'); indent++; continue; }
    if (op === OP.OP_ENDIF) { indent--; emit([T('plain', '}')], s, 'block'); continue; }
    if (op === OP.OP_RETURN) { emit([T('kw', 'fail'), T('plain', '()')], s); continue; }
    if (op === OP.OP_CHECKLOCKTIMEVERIFY) { emit([T('kw', 'assert '), T('fn', 'tx.locktime'), T('op', ' >= '), ...render(E_(top(1)))], s); continue; }
    if (op === OP.OP_CHECKSEQUENCEVERIFY) { emit([T('kw', 'assert '), T('fn', 'input.sequence'), T('op', ' >= '), ...render(E_(top(1)))], s); continue; }
    emit([T('com', `// ${opName(op)}`)], s, 'comment');
  }
  flushSkipped();

  // The result, and anything nobody read.
  const fin = a.exec.finalStack;
  const unread: string[] = [];
  lines.push({ indent: 0, toks: [T('com', '// ═══ result ═══')], kind: 'header' });
  if (!a.exec.ok) {
    lines.push({ indent: 0, toks: [T('kw', 'fail'), T('plain', '('), T('plain', JSON.stringify(a.exec.error ?? '')), T('plain', ')')], kind: 'stmt', off: a.exec.failedAt?.off });
  } else if (fin.length) {
    lines.push({ indent: 0, toks: [T('kw', 'return '), ...render(E_(fin[fin.length - 1]))], kind: 'stmt' });
    for (const [obj, name] of sigTemps) if (fin.includes(obj) && obj !== fin[fin.length - 1]) unread.push(name);
    if (unread.length) lines.push({ indent: 0, toks: [T('com', `// ${unread.join(', ')} ${unread.length === 1 ? 'is' : 'are'} never read: left on the stack, so a failing check would not stop the spending transaction`)], kind: 'comment' });
    lines.push({ indent: 0, toks: [T('com', `// ${fin.length - 1} other item${fin.length === 2 ? '' : 's'} left on the stack, unread (breaks the CLEANSTACK relay policy rule; consensus rules allow it)`)], kind: 'comment' });
  }
  return { lines, unread, hiddenPlumbing: hidden };
}
