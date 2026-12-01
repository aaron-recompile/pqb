// The debugger's logic, with no DOM in it: where the stages fall along the step axis, which steps
// are worth jumping to, what a step changed on the stack, and what a signature check did in plain
// words. debugger.ts draws it; test/tracelogic.test.ts checks it against the two real spends.
//
// Everything here is read off the interpreter's own trace (src/btc/interpreter.ts) by object
// identity, the way analyze.ts does it. Nothing re-runs the script, and a sentence is only
// written when the trace holds the facts it states.

import type { Bytes } from '../lib/bytes.ts';
import { equal, toHex } from '../lib/bytes.ts';
import { hashtypeName } from '../btc/der.ts';
import type { Step } from '../btc/interpreter.ts';
import { OP, castToBool, decodeNum, opName } from '../btc/script.ts';
import type { Opening, SpendAnalysis, WitnessItem } from '../pq/analyze.ts';
import { tokenRoles } from '../pq/analyze.ts';
import { sectionName, sectionNote } from '../pq/templates.ts';

export type Script = 'scriptSig' | 'scriptPubKey';

/** Names for the kinds of witness item, shared with the unlocking-script table. */
export const KIND_LABEL: Record<WitnessItem['kind'], [string, string]> = {
  'hors-preimage': ['HORS secret', 'k-secret'],
  'menu-secret': ['menu secret', 'k-secret'],
  'ladder-preimage': ['ladder secret', 'k-secret'],
  'ladder-bit': ['ladder bit', 'k-index'],
  index: ['index', 'k-index'],
  key: ['recovered key', 'k-key'],
  'puzzle-key': ['puzzle key', 'k-key'],
  'cosig-sig': ['owner’s ECDSA signature', 'k-key'],
  'cosig-key': ['owner’s public key', 'k-key'],
  other: ['item', ''],
};

export const scriptName = (s: Script): string => (s === 'scriptSig' ? 'unlocking script' : 'locking script');

const cap = (s: string): string => s.charAt(0).toUpperCase() + s.slice(1);
const plural = (n: number, w: string): string => `${n} ${w}${n === 1 ? '' : 's'}`;
/** The generator's own vocabulary for the two scripts, in the site's: it writes "scriptSig" where the page says "unlocking script". */
export const words = (t: string): string => t.replace(/\bscriptSig\b/g, 'unlocking script').replace(/\bscriptPubKey\b/g, 'locking script');
const noDot = (t: string): string => t.replace(/\.$/, '');
const comma = (n: number): string => n.toLocaleString('en-US');
const hexShort = (b: Bytes, n = 6): string => { const h = toHex(b); return h.length <= 2 * n + 2 ? h : `${h.slice(0, 2 * n)}…`; };

// Phases ----------------------------------------------------------------------------------

/** A run of consecutive steps that belong to one part of the scripts: the unlocking script, then the locking script's sections. */
export interface Phase { name: string; title: string; from: number; to: number; note: string }

/** What a QSB section is, for a reader who has not met it. The facts come from the decoded layout. */
function qsbNote(a: SpendAnalysis, name: string): string {
  const q = a.lock.qsb;
  if (!q) return '';
  if (name === 'pinning') return `A hard-coded signature is checked against a key the spender supplies, so that key must be the one recovered from this transaction’s digest. Its ${q.pinHash} is then the pinning puzzle: it must parse as a DER signature.`;
  const m = /^round (\d+)$/.exec(name);
  const r = m ? q.rounds.find(x => x.r === Number(m[1])) : undefined;
  if (!r) return '';
  return `A table of ${r.n} HASH160 commitments and ${r.n} dummy signatures, then ${r.signed} selections that open a commitment and ${r.bonus} that only feed FindAndDelete, a puzzle, and ${r.endsVerify ? 'OP_CHECKMULTISIGVERIFY' : 'OP_CHECKMULTISIG, whose result is left on the stack'}.`;
}

export function phasesOf(a: SpendAnalysis): Phase[] {
  const tm = a.lock.template;
  const out: Phase[] = [];
  a.exec.steps.forEach((s, i) => {
    let name = 'unlocking script', note = '';
    if (s.script === 'scriptPubKey') {
      // the section's own name, not sectionAt()'s: that one has already been renumbered for display
      const sec = tm ? [...tm.template.sections].reverse().find(x => s.off >= x.start) : undefined;
      const raw = sec ? sectionName(sec) : a.roleOf('scriptPubKey', s.index).ctx || 'locking script';
      // QSB writes each round as a table section followed by its checks; a reader thinks "round 1"
      name = raw.replace(/^(round \d+) table$/, '$1');
      note = sec && tm ? sectionNote(sec, tm.template) : qsbNote(a, name);
    } else {
      note = `The spender’s side: ${plural(a.items.length, 'item')} pushed onto the stack (secrets, indices and keys). Nothing is checked yet; the locking script consumes them.`;
    }
    const last = out[out.length - 1];
    if (last && last.name === name) { last.to = i; return; }
    out.push({ name, title: cap(name), from: i, to: i, note: words(note) });
  });
  return out;
}

// Jump targets ----------------------------------------------------------------------------

/** The smallest value in `sorted` greater than `i`, or -1. */
export function after(sorted: number[], i: number): number {
  let lo = 0, hi = sorted.length;
  while (lo < hi) { const mid = (lo + hi) >> 1; if (sorted[mid] > i) hi = mid; else lo = mid + 1; }
  return lo < sorted.length ? sorted[lo] : -1;
}

/** The largest value in `sorted` smaller than `i`, or -1. */
export function before(sorted: number[], i: number): number {
  let lo = 0, hi = sorted.length;
  while (lo < hi) { const mid = (lo + hi) >> 1; if (sorted[mid] < i) lo = mid + 1; else hi = mid; }
  return lo > 0 ? sorted[lo - 1] : -1;
}

/** For each token of each script, the step that executed it (-1 where it never ran). */
export function tokenSteps(a: SpendAnalysis): Record<Script, number[]> {
  const out: Record<Script, number[]> = {
    scriptSig: new Array(a.exec.tokens.scriptSig.length).fill(-1),
    scriptPubKey: new Array(a.exec.tokens.scriptPubKey.length).fill(-1),
  };
  a.exec.steps.forEach((s, i) => { if (out[s.script][s.index] === -1) out[s.script][s.index] = i; });
  return out;
}

/** The step where each secret is opened, or tried: the EQUAL(VERIFY) that compares a revealed value with a commitment. */
export function openingSteps(a: SpendAnalysis): Map<number, Opening> {
  const byCommitment = new Map<Bytes, Opening>();
  for (const o of a.openings) byCommitment.set(o.commitment, o);
  const out = new Map<number, Opening>();
  if (!byCommitment.size) return out;
  a.exec.steps.forEach((s, i) => {
    if (s.script !== 'scriptPubKey' || (s.op !== OP.OP_EQUAL && s.op !== OP.OP_EQUALVERIFY)) return;
    for (const c of s.consumed) { const o = byCommitment.get(c); if (o) { out.set(i, o); break; } }
  });
  return out;
}

/** Did this opening step find its two values equal? A forged spend can fail right here. */
export const openedOk = (s: Step): boolean => s.consumed.length === 2 && equal(s.consumed[0], s.consumed[1]);

/** The step where the spend stopped being valid, or -1 if it is valid. A failure with no opcode to blame ends on the last step. */
export function failureStep(a: SpendAnalysis): number {
  if (a.exec.ok || !a.exec.steps.length) return -1;
  const f = a.exec.failedAt;
  if (f) {
    const i = a.exec.steps.findIndex(s => s.script === f.script && s.index === f.index);
    if (i >= 0) return i;
  }
  return a.exec.steps.length - 1;
}

export type Go =
  | 'first' | 'prev' | 'next' | 'last' | 'prev10' | 'next10'
  | 'sig' | 'sigprev' | 'open' | 'openprev' | 'stage' | 'stageprev' | 'spk' | 'fail';

/** Everything the debugger looks things up in, built once per spend. */
export interface TraceModel {
  a: SpendAnalysis;
  n: number;
  phases: Phase[];
  /** the phase of each step */
  phaseOf: Uint16Array;
  starts: number[];
  sig: number[];
  opens: Map<number, Opening>;
  openAt: number[];
  fail: number;
  stepOf: Record<Script, number[]>;
  /** first step of the locking script, or -1 */
  spk: number;
  labels: Map<Bytes, string>;
  producer: Map<Bytes, number>;
  /** the stack height after each step */
  depth: number[];
}

/** What each witness item and each literal in the locking script is, by object identity. */
export function labelsFor(a: SpendAnalysis): Map<Bytes, string> {
  const m = new Map<Bytes, string>();
  a.items.forEach(it => m.set(it.data, `#${it.pos} ${it.slot ?? KIND_LABEL[it.kind][0]}`));
  const toks = a.exec.tokens.scriptPubKey;
  const { slot } = tokenRoles(a.lock, toks);
  toks.forEach((t, i) => {
    if (!t.data || !t.data.length) return;
    const r = a.roleOf('scriptPubKey', i).role.trim();
    m.set(t.data, words([r || `literal @${t.off}`, slot[i] && !r.includes(slot[i]) ? slot[i] : ''].filter(Boolean).join(' ')));
  });
  return m;
}

export function buildModel(a: SpendAnalysis): TraceModel {
  const steps = a.exec.steps;
  const phases = phasesOf(a);
  const phaseOf = new Uint16Array(steps.length);
  phases.forEach((p, k) => { for (let i = p.from; i <= p.to; i++) phaseOf[i] = k; });
  const opens = openingSteps(a);
  const producer = new Map<Bytes, number>();
  steps.forEach((s, i) => { for (const p of s.produced) if (!producer.has(p)) producer.set(p, i); });
  return {
    a, n: steps.length, phases, phaseOf, starts: phases.map(p => p.from),
    sig: steps.flatMap((s, i) => (s.sig ? [i] : [])),
    opens, openAt: [...opens.keys()].filter(i => openedOk(steps[i])).sort((x, y) => x - y),
    fail: failureStep(a),
    stepOf: tokenSteps(a),
    spk: steps.findIndex(s => s.script === 'scriptPubKey'),
    labels: labelsFor(a), producer,
    depth: steps.map(s => s.stack.length),
  };
}

/** Where a jump from step `i` lands, or -1 when there is nowhere to go. */
export function target(m: TraceModel, i: number, go: Go): number {
  const last = m.n - 1;
  const clamp = (x: number) => Math.max(0, Math.min(last, x));
  let to: number;
  switch (go) {
    case 'first': to = 0; break;
    case 'last': to = last; break;
    case 'prev': to = i - 1; break;
    case 'next': to = i + 1; break;
    case 'prev10': to = clamp(i - 10); break;
    case 'next10': to = clamp(i + 10); break;
    case 'sig': to = after(m.sig, i); break;
    case 'sigprev': to = before(m.sig, i); break;
    case 'open': to = after(m.openAt, i); break;
    case 'openprev': to = before(m.openAt, i); break;
    case 'stage': to = after(m.starts, i); break;
    case 'stageprev': to = before(m.starts, i); break;
    case 'spk': to = m.spk; break;
    case 'fail': to = m.fail; break;
  }
  return to < 0 || to > last || to === i ? -1 : to;
}

/**
 * "Go to": a step number (1-based, as the counter shows it) or a byte offset in one of the two
 * scripts. A byte inside a push lands on that push; a byte past the end of the script, or in a
 * script the run never reached, says so instead of guessing.
 */
export function resolveGoto(m: TraceModel, kind: 'step' | 'lock' | 'unlock', n: number): { step: number; note: string } {
  if (!Number.isInteger(n) || n < 0) return { step: -1, note: 'Enter a whole number.' };
  if (kind === 'step') {
    if (n < 1 || n > m.n) return { step: -1, note: `This spending transaction has ${m.n.toLocaleString('en-US')} steps, numbered from 1.` };
    return { step: n - 1, note: '' };
  }
  const script: Script = kind === 'lock' ? 'scriptPubKey' : 'scriptSig';
  const len = kind === 'lock' ? m.a.script.length : m.a.tx.vin[m.a.nIn].scriptSig.length;
  const toks = m.a.exec.tokens[script];
  const k = toks.findIndex(t => n >= t.off && n < t.end);
  if (k < 0) return { step: -1, note: `The ${scriptName(script)} is ${len.toLocaleString('en-US')} bytes long, so byte ${n.toLocaleString('en-US')} is past its end.` };
  const step = m.stepOf[script][k];
  if (step < 0) return { step: -1, note: `Byte ${n.toLocaleString('en-US')} is never reached: the run stopped before it.` };
  return { step, note: toks[k].off === n ? '' : `Byte ${n.toLocaleString('en-US')} is inside the ${opName(toks[k].op)} that starts at byte ${toks[k].off.toLocaleString('en-US')}.` };
}

// Items and the stack ---------------------------------------------------------------------

/**
 * What a stack item is: the witness item or script literal it came from, or "SHA256(...)" of what
 * it was made from, or just the opcode that made it. Never empty for an item that was on the stack.
 */
export function itemLabel(m: TraceModel, x: Bytes, depth = 0): string {
  const l = m.labels.get(x);
  if (l) return l;
  const si = m.producer.get(x);
  if (si === undefined) return '';
  const s = m.a.exec.steps[si];
  const name = opName(s.op).replace(/^OP_/, '');
  if (depth < 3 && s.consumed.length === 1 && s.produced.length === 1 && /^(RIPEMD160|SHA1|SHA256|HASH160|HASH256)$/.test(name)) {
    const inner = itemLabel(m, s.consumed[0], depth + 1);
    return `${name}(${inner || 'value'})`;
  }
  return `made by ${opName(s.op)} at byte ${s.off.toLocaleString('en-US')} of the ${scriptName(s.script)}`;
}

export interface StackRow { item: Bytes; depth: number; mark: '' | 'new' | 'moved' }
export interface StackView {
  /** top first, at most `limit` rows */
  rows: StackRow[];
  total: number;
  /** items this step removed for good */
  consumed: Bytes[];
  added: number;
  moved: number;
  /** the height before this step */
  was: number;
}

/** Which of `ta` is part of the longest run `tb` and `ta` have in common, by object identity. */
function lcsKeep(tb: Bytes[], ta: Bytes[]): boolean[] {
  const w = ta.length + 1;
  const t = new Uint16Array((tb.length + 1) * w);
  for (let i = tb.length - 1; i >= 0; i--) {
    for (let j = ta.length - 1; j >= 0; j--) {
      t[i * w + j] = tb[i] === ta[j] ? t[(i + 1) * w + j + 1] + 1 : Math.max(t[(i + 1) * w + j], t[i * w + j + 1]);
    }
  }
  const keep = ta.map(() => false);
  let i = 0, j = 0;
  while (i < tb.length && j < ta.length) {
    if (tb[i] === ta[j]) { keep[j] = true; i++; j++; }
    else if (t[(i + 1) * w + j] >= t[i * w + j + 1]) i++;
    else j++;
  }
  return keep;
}

/**
 * The stack after step `i`, with what the step did to it marked: an item the step created is
 * "new", one it only moved (ROLL, SWAP, ...) is "moved". Items the step removed are in `consumed`.
 * Only the part of the stack that differs from before the step is compared.
 */
export function stackAt(m: TraceModel, i: number, limit = 24): StackView {
  const s = m.a.exec.steps[i];
  const prev = i > 0 ? m.a.exec.steps[i - 1].stack : [];
  const now = s.stack;
  let p = 0;
  const common = Math.min(prev.length, now.length);
  while (p < common && prev[p] === now[p]) p++;
  const tb = prev.slice(p), ta = now.slice(p);
  const marks: ('' | 'new' | 'moved')[] = ta.map(() => '');
  const made = new Map<Bytes, number>();
  for (const x of s.produced) made.set(x, (made.get(x) ?? 0) + 1);
  // a long tail (a ROLL from deep down) is compared properly while that is cheap, and by
  // membership beyond it
  const keep = tb.length * ta.length <= 250_000 ? lcsKeep(tb, ta) : (() => { const had = new Set(tb); return ta.map(x => had.has(x) && !made.has(x)); })();
  ta.forEach((x, k) => {
    if (keep[k]) return;
    const left = made.get(x) ?? 0;
    if (left > 0) { made.set(x, left - 1); marks[k] = 'new'; } else marks[k] = 'moved';
  });
  const rows: StackRow[] = [];
  for (let d = 0; d < Math.min(limit, now.length); d++) {
    const at = now.length - 1 - d;
    rows.push({ item: now[at], depth: d, mark: at >= p ? marks[at - p] : '' });
  }
  return { rows, total: now.length, consumed: s.consumed, added: marks.filter(x => x === 'new').length, moved: marks.filter(x => x === 'moved').length, was: prev.length };
}

/**
 * What is on the alternate stack after step `i`. The trace records only its height, so this
 * replays OP_TOALTSTACK and OP_FROMALTSTACK; if that does not reproduce the recorded height it
 * returns nothing rather than a wrong list. No post-quantum lock uses the alternate stack.
 */
export function altAt(steps: Step[], i: number): Bytes[] {
  if (!steps[i] || !steps[i].alt) return [];
  let alt: Bytes[] = [];
  for (let k = 0; k <= i; k++) {
    const s = steps[k];
    if (k > 0 && steps[k - 1].script !== s.script) alt = [];
    if (!s.executed) continue;
    if (s.op === OP.OP_TOALTSTACK) { const was = k > 0 ? steps[k - 1].stack : []; if (was.length) alt.push(was[was.length - 1]); }
    else if (s.op === OP.OP_FROMALTSTACK) alt.pop();
  }
  return alt.length === steps[i].alt ? alt : [];
}

// What a step did, in words -------------------------------------------------------------------

/** What each opcode does in general, as this interpreter does it. Pushes are described separately. */
const DOC: Record<number, string> = {
  [OP.OP_NOP]: 'Does nothing.',
  [OP.OP_IF]: 'Takes the top item off the stack; the block up to OP_ELSE or OP_ENDIF runs only if it was true.',
  [OP.OP_NOTIF]: 'Takes the top item off the stack; the block up to OP_ELSE or OP_ENDIF runs only if it was false.',
  [OP.OP_ELSE]: 'Flips whether the current conditional block runs.',
  [OP.OP_ENDIF]: 'Ends a conditional block.',
  [OP.OP_VERIFY]: 'Rejects the spending transaction unless the top item is true; removes it if it is.',
  [OP.OP_RETURN]: 'Ends execution with an error, rejecting the spending transaction.',
  [OP.OP_TOALTSTACK]: 'Moves the top item to the alternate stack.',
  [OP.OP_FROMALTSTACK]: 'Moves the top item of the alternate stack back to the stack.',
  [OP.OP_2DROP]: 'Removes the top two items.',
  [OP.OP_2DUP]: 'Copies the top two items.',
  [OP.OP_3DUP]: 'Copies the top three items.',
  [OP.OP_2OVER]: 'Copies the third and fourth items to the top.',
  [OP.OP_2ROT]: 'Moves the fifth and sixth items to the top.',
  [OP.OP_2SWAP]: 'Swaps the top two pairs of items.',
  [OP.OP_IFDUP]: 'Copies the top item if it is not zero.',
  [OP.OP_DEPTH]: 'Pushes how many items are on the stack.',
  [OP.OP_DROP]: 'Removes the top item.',
  [OP.OP_DUP]: 'Copies the top item.',
  [OP.OP_NIP]: 'Removes the second item.',
  [OP.OP_OVER]: 'Copies the second item to the top.',
  [OP.OP_PICK]: 'Takes a depth n off the stack, then copies the item n places below the top (0 is the top) to the top.',
  [OP.OP_ROLL]: 'Takes a depth n off the stack, then moves the item n places below the top (0 is the top) to the top.',
  [OP.OP_ROT]: 'Moves the third item to the top.',
  [OP.OP_SWAP]: 'Swaps the top two items.',
  [OP.OP_TUCK]: 'Copies the top item and inserts the copy below the second.',
  [OP.OP_SIZE]: 'Pushes the length in bytes of the top item, leaving the item in place.',
  [OP.OP_EQUAL]: 'Takes the top two items and pushes true if they are byte-for-byte equal, false if not.',
  [OP.OP_EQUALVERIFY]: 'Takes the top two items and rejects the spending transaction unless they are byte-for-byte equal.',
  [OP.OP_1ADD]: 'Adds 1 to the top number.',
  [OP.OP_1SUB]: 'Subtracts 1 from the top number.',
  [OP.OP_NEGATE]: 'Flips the sign of the top number.',
  [OP.OP_ABS]: 'Replaces the top number with its absolute value.',
  [OP.OP_NOT]: 'Pushes 1 if the top number is 0, otherwise 0.',
  [OP.OP_0NOTEQUAL]: 'Pushes 1 if the top number is not 0, otherwise 0.',
  [OP.OP_ADD]: 'Adds the top two numbers.',
  [OP.OP_SUB]: 'Subtracts the top number from the one below it.',
  [OP.OP_BOOLAND]: 'Pushes 1 if both of the top two numbers are not 0.',
  [OP.OP_BOOLOR]: 'Pushes 1 if either of the top two numbers is not 0.',
  [OP.OP_NUMEQUAL]: 'Pushes 1 if the top two numbers are equal.',
  [OP.OP_NUMEQUALVERIFY]: 'Rejects the spending transaction unless the top two numbers are equal.',
  [OP.OP_NUMNOTEQUAL]: 'Pushes 1 if the top two numbers differ.',
  [OP.OP_LESSTHAN]: 'Pushes 1 if the second number is less than the top one.',
  [OP.OP_GREATERTHAN]: 'Pushes 1 if the second number is greater than the top one.',
  [OP.OP_LESSTHANOREQUAL]: 'Pushes 1 if the second number is at most the top one.',
  [OP.OP_GREATERTHANOREQUAL]: 'Pushes 1 if the second number is at least the top one.',
  [OP.OP_MIN]: 'Keeps the smaller of the top two numbers.',
  [OP.OP_MAX]: 'Keeps the larger of the top two numbers.',
  [OP.OP_WITHIN]: 'Pushes 1 if the third number is at least the second and below the top one.',
  [OP.OP_RIPEMD160]: 'Replaces the top item with its RIPEMD-160 hash (20 bytes).',
  [OP.OP_SHA1]: 'Replaces the top item with its SHA-1 hash (20 bytes).',
  [OP.OP_SHA256]: 'Replaces the top item with its SHA-256 hash (32 bytes).',
  [OP.OP_HASH160]: 'Replaces the top item with RIPEMD-160 of its SHA-256 (20 bytes).',
  [OP.OP_HASH256]: 'Replaces the top item with SHA-256 of its SHA-256 (32 bytes).',
  [OP.OP_CODESEPARATOR]: 'Marks where the script that signatures cover begins.',
  [OP.OP_CHECKSIG]: 'Takes a public key and a signature, checks the signature against this transaction’s digest, and pushes true or false.',
  [OP.OP_CHECKSIGVERIFY]: 'OP_CHECKSIG, but rejects the spending transaction if the check fails instead of pushing false.',
  [OP.OP_CHECKMULTISIG]: 'Checks several signatures against several public keys, in order, and pushes true or false. It also takes one extra item off the stack.',
  [OP.OP_CHECKMULTISIGVERIFY]: 'OP_CHECKMULTISIG, but rejects the spending transaction if the check fails instead of pushing false.',
  [OP.OP_CHECKLOCKTIMEVERIFY]: 'Rejects the spending transaction unless the transaction’s locktime has reached the top number. Leaves the number in place.',
  [OP.OP_CHECKSEQUENCEVERIFY]: 'Rejects the spending transaction unless this input’s sequence number allows the relative time lock in the top number. Leaves the number in place.',
};

/** What an opcode does in general, in one sentence. */
export function opDoc(op: number, data?: Bytes): string {
  if (op === OP.OP_0) return 'Pushes an empty item (the number 0, which is also false).';
  if (op === OP.OP_1NEGATE) return 'Pushes the number -1.';
  if (op >= OP.OP_1 && op <= OP.OP_16) return `Pushes the number ${op - 0x50}.`;
  if (op <= OP.OP_PUSHDATA4) return `Pushes the next ${data ? plural(data.length, 'byte') : 'bytes'} of the script onto the stack.`;
  return DOC[op] ?? '';
}

const num = (b: Bytes | undefined): bigint | null => { if (!b) return null; try { return decodeNum(b, false, 5); } catch { return null; } };
const BIN_SYMBOL: Record<number, string> = {
  [OP.OP_ADD]: '+', [OP.OP_SUB]: '-', [OP.OP_BOOLAND]: 'and', [OP.OP_BOOLOR]: 'or', [OP.OP_NUMEQUAL]: '==', [OP.OP_NUMNOTEQUAL]: '!=',
  [OP.OP_LESSTHAN]: '<', [OP.OP_GREATERTHAN]: '>', [OP.OP_LESSTHANOREQUAL]: '<=', [OP.OP_GREATERTHANOREQUAL]: '>=',
};

export interface Check { key: Bytes; sig: Bytes; keyLabel: string; sigLabel: string; hashType: string; ok: boolean }
export interface SigInfo {
  title: string;
  /** plain sentences, in reading order */
  lines: string[];
  digest: Bytes | null;
  checks: Check[];
  result: boolean;
  verdict: string;
  /** ok: it enforces something and passed; info: dropped on purpose; warn: it enforces nothing; bad: it failed */
  level: 'ok' | 'info' | 'warn' | 'bad';
}

/** A signature check, step by step, in plain language: which key, which signature, what was cut from the script, what the digest is, and whether the answer matters. */
export function sigInfo(m: TraceModel, i: number): SigInfo | null {
  const s = m.a.exec.steps[i];
  const ev = s.sig;
  if (!ev) return null;
  const k = m.sig.indexOf(i);
  const stage = k >= 0 ? m.a.stages[k] : undefined;
  const lbl = (x: Bytes) => itemLabel(m, x) || `a ${x.length}-byte item`;
  const checks: Check[] = ev.checks.map(c => ({
    key: c.key, sig: c.sig, keyLabel: lbl(c.key), sigLabel: lbl(c.sig),
    hashType: c.sig.length ? hashtypeName(c.hashType) : 'no signature', ok: c.ok,
  }));
  const lines: string[] = [];
  const deleted = ev.found.reduce((x, y) => x + y, 0);
  const lockLen = m.a.script.length;
  const c0 = ev.checks[0];

  if (ev.kind === 'CHECKSIG') {
    lines.push('Takes the top two items: the public key on top, the signature just below it.');
    if (c0) {
      lines.push(!c0.sig.length ? 'Signature: empty, so the check fails without hashing anything.'
        : stage?.puzzle ? `Signature: ${lbl(c0.sig)}, ${plural(c0.sig.length, 'byte')}. It is a hash, not a signature anyone made; its last byte, 0x${c0.hashType.toString(16).padStart(2, '0')}, is read as the hashtype.`
        : `Signature: ${lbl(c0.sig)}, ${plural(c0.sig.length, 'byte')}, ending in the hashtype ${hashtypeName(c0.hashType)}.`);
      lines.push(`Public key: ${lbl(c0.key)}, ${plural(c0.key.length, 'byte')}.`);
    }
    const co = stage?.cosig;
    if (co) lines.push(`This is the ECDSA half of the hybrid signature: an ordinary signature by the owner. The key was checked against the locking script’s HASH160 just before (${co.matches ? 'it matched' : 'it did not match'}); the signature covers the whole transaction with ${hashtypeName(co.hashType)}${co.lowS ? '' : ', with a high S value that nodes refuse to relay'}. A forger needs it as well as the hash-based witness.`);
    const r = stage?.recovery;
    if (r) lines.push(`That key was not chosen: it is recovery point ${r.candidate} of ${r.candidates} that this signature and this transaction’s digest allow (${r.xIsRPlusN ? 'x = r + n' : 'x = r'}, ${r.odd ? 'odd' : 'even'} y, ${r.form} encoding). Changing the transaction changes the key.`);
  } else {
    lines.push(`Takes ${plural(ev.nKeys ?? 0, 'public key')}, ${plural(ev.nSigs ?? 0, 'signature')} and one extra item (an old off-by-one in this opcode, which must be empty).`);
    lines.push(`It tries each signature against the keys in order: a match moves on to the next signature, a miss moves on to the next key, and it stops as soon as fewer keys remain than signatures.`);
  }

  // FindAndDelete
  if (deleted) {
    const what = stage?.deleted.length ? `: ${stage.deleted.slice(0, 4).join(', ')}${stage.deleted.length > 4 ? ` and ${stage.deleted.length - 4} more` : ''}` : '';
    lines.push(`FindAndDelete cut ${deleted} signature ${deleted === 1 ? 'copy' : 'copies'} out of the locking script before hashing${what}. The script that was hashed is ${comma(ev.scriptCodeBytes)} bytes${ev.scriptCodeBytes < lockLen ? ` instead of ${comma(lockLen)}` : ''}.`);
  } else {
    lines.push(`FindAndDelete found no copy of ${ev.kind === 'CHECKSIG' ? 'the signature' : 'any signature'} in the locking script, so nothing was cut${ev.scriptCodeBytes === lockLen ? ` and all ${lockLen.toLocaleString('en-US')} bytes of it were hashed` : ''}.`);
  }

  // the digest
  const single = c0 && c0.sig.length > 0 && c0.sighash !== null && (c0.hashType & 0x1f) === 3 && m.a.nIn >= m.a.tx.vout.length;
  if (single) lines.push('The transaction digest is the constant 1, not a hash of the transaction: a SIGHASH_SINGLE signature on an input with no output at the same position signs the number 1 (the SIGHASH_SINGLE bug), so every such check signs the same value.');

  if (ev.kind === 'CHECKMULTISIG') {
    const okN = checks.filter(c => c.ok).length;
    lines.push(`${plural(checks.length, 'signature check')} ran: ${okN} matched${checks.length - okN ? `, ${checks.length - okN} did not` : ''}.`);
  }

  // does the answer matter?
  let verdict: string, level: SigInfo['level'];
  const name = `${opName(s.op)}`;
  if (stage?.puzzle) {
    const p = stage.puzzle;
    lines.push(`This is a puzzle: the “signature” is a SHA-256 hash of a key, and read as a signature it ${p.valid ? 'is strictly valid DER' : `is not valid DER (${p.failure})`}. A random hash almost never is, so the spender had to search for a transaction whose key hashes to one that is.`);
    if (p.singleClass && p.hashtypeRead) lines.push('Its last byte, read as a hashtype, is SIGHASH_SINGLE-class, and this check computes its digest and needs it to pass: that is a demonstrated way to steal the bitcoin.');
    else if (p.singleClass) lines.push('Its last byte, read as a hashtype, is SIGHASH_SINGLE-class. That is harmless here: the public key is empty (OP_0), so Bitcoin Core rejects it before it reads the hashtype or computes a digest, and the result is never used.');
  }
  if (!ev.result && ev.verify) { verdict = `${name} failed, so the script stops here.`; level = 'bad'; }
  else if (!stage) { verdict = ev.result ? 'The check passed.' : 'The check failed.'; level = ev.result ? 'ok' : 'info'; }
  else if (stage.enforcement === 'verify') { verdict = `Passed. ${name} rejects the spending transaction if a check fails, so this one is enforced.`; level = 'ok'; }
  else if (stage.enforcement === 'discarded') { verdict = `${ev.result ? 'True' : 'False'}, and the result is ${/left on the stack/.test(stage.enforcementDetail) ? 'left on the stack and never read, on purpose' : 'dropped on purpose by the next opcode'}. What is enforced is that the “signature” is strictly encoded DER: a non-DER one fails the whole script.`; level = 'info'; }
  else if (stage.enforcement === 'unread') { verdict = `${ev.result ? 'True' : 'False'}, but ${noDot(stage.enforcementDetail)}.`; level = 'warn'; }
  else if (stage.enforcement === 'final-stack') { verdict = `${ev.result ? 'True' : 'False'}. ${cap(noDot(stage.enforcementDetail))}.`; level = ev.result ? 'ok' : 'bad'; }
  else { verdict = `${ev.result ? 'True' : 'False'}: ${noDot(stage.enforcementDetail)}.`; level = ev.result ? 'ok' : 'info'; }

  return {
    title: ev.kind === 'CHECKSIG' ? 'One signature against one public key' : `${ev.nSigs} of ${ev.nKeys} signatures against public keys`,
    lines, digest: c0?.sighash ?? null, checks, result: ev.result, verdict, level,
  };
}

export interface StepInfo {
  script: Script;
  phase: Phase;
  op: string;
  data?: Bytes;
  /** the lock's own reason for this opcode, or the opcode's plain meaning where the lock gives none */
  role: string;
  roleIsGeneric: boolean;
  doc: string;
  /** what it did this time */
  effect: string[];
  opens?: Opening;
  /** the opening's two values were equal: the secret really opened the commitment */
  opensOk?: boolean;
  sig: SigInfo | null;
  /** set on the step the spend stopped at */
  failure?: string;
  skipped: boolean;
}

/** What it did on this execution: values, results and what they were. */
function effectLines(m: TraceModel, i: number): string[] {
  const s = m.a.exec.steps[i];
  const out: string[] = [];
  const c = s.consumed, p = s.produced;
  const lab = (x: Bytes) => itemLabel(m, x) || `${plural(x.length, 'byte')} (${hexShort(x)})`;
  const op = s.op;
  if (!s.executed) return ['Not run: it sits in a conditional block that was skipped.'];
  if (op === OP.OP_PICK || op === OP.OP_ROLL) {
    const n = num(c[0]);
    const top = s.stack[s.stack.length - 1];
    if (n !== null && top) out.push(`Depth ${n} (0 is the top, counted after the depth itself is removed): ${op === OP.OP_ROLL ? 'moved' : 'copied'} ${lab(top)} to the top.`);
  } else if (/^OP_(RIPEMD160|SHA1|SHA256|HASH160|HASH256)$/.test(opName(op)) && c.length === 1 && p.length === 1) {
    out.push(`${opName(op).replace('OP_', '')} of ${lab(c[0])} (${plural(c[0].length, 'byte')}) gives ${hexShort(p[0], 8)} (${plural(p[0].length, 'byte')}).`);
  } else if ((op === OP.OP_EQUAL || op === OP.OP_EQUALVERIFY) && c.length === 2) {
    out.push(equal(c[0], c[1]) ? `Equal: ${lab(c[0])} matches ${lab(c[1])}.` : `Not equal: ${lab(c[0])} differs from ${lab(c[1])}.`);
  } else if (op in BIN_SYMBOL && c.length === 2) {
    const [x, y] = [num(c[0]), num(c[1])], r = num(p[0]);
    if (x !== null && y !== null) out.push(`${x} ${BIN_SYMBOL[op]} ${y}${r !== null ? ` = ${r}` : ''}.`);
  } else if ((op === OP.OP_MIN || op === OP.OP_MAX) && c.length === 2) {
    const [x, y] = [num(c[0]), num(c[1])], r = num(p[0]);
    if (x !== null && y !== null && r !== null) out.push(`${opName(op).replace('OP_', '').toLowerCase()}(${x}, ${y}) = ${r}.`);
  } else if (op === OP.OP_DEPTH && p[0]) {
    out.push(`The stack held ${num(p[0])} items.`);
  } else if (op === OP.OP_SIZE && p[0]) {
    out.push(`The top item is ${plural(Number(num(p[0])), 'byte')} long.`);
  } else if ((op === OP.OP_IF || op === OP.OP_NOTIF) && c.length === 1) {
    const t = castToBool(c[0]) !== (op === OP.OP_NOTIF);
    out.push(`The top item was ${castToBool(c[0]) ? 'true' : 'false'}, so the block that follows ${t ? 'runs' : 'is skipped'}.`);
  } else if (op === OP.OP_VERIFY && c.length === 1) {
    out.push('The top item was true, so it was removed and the script goes on.');
  } else if ((op === OP.OP_DROP || op === OP.OP_2DROP || op === OP.OP_NIP) && c.length) {
    out.push(`Removed ${c.map(lab).join(' and ')}.`);
  } else if (op <= OP.OP_PUSHDATA4 && p[0] && op !== OP.OP_0) {
    out.push(`Pushed ${lab(p[0])} (${plural(p[0].length, 'byte')}).`);
  } else if (op >= OP.OP_1 && op <= OP.OP_16) {
    out.push(`Pushed the number ${op - 0x50}.`);
  }
  return out;
}

export function stepInfo(m: TraceModel, i: number): StepInfo {
  const a = m.a, s = a.exec.steps[i];
  const tok = a.exec.tokens[s.script][s.index];
  const { role } = a.roleOf(s.script, s.index);
  const doc = opDoc(s.op, tok?.data);
  const data = tok?.data && tok.op !== 0 ? tok.data : undefined;
  const witness = s.script === 'scriptSig' ? a.items[s.index] : undefined;
  const generic = !role.trim();
  const fallback = witness ? `Pushes witness item #${witness.pos} (${plural(witness.data.length, 'byte')}).` : doc;
  const info: StepInfo = {
    script: s.script, phase: m.phases[m.phaseOf[i]], op: opName(s.op), data,
    role: generic ? fallback : words(role), roleIsGeneric: generic, doc, effect: effectLines(m, i),
    opens: m.opens.get(i), opensOk: openedOk(s), sig: sigInfo(m, i), skipped: !s.executed,
  };
  if (i === m.fail) {
    const f = a.exec.failedAt;
    info.failure = words(f ? `${a.exec.error}` : `The script ended without success: ${a.exec.error}`);
  } else if (i === m.n - 1 && a.exec.ok) {
    const fin = a.exec.finalStack;
    info.effect.push(`The script ended with ${plural(fin.length, 'item')} on the stack and a true value on top, which is all consensus asks for. ${fin.length > 1 ? `The other ${fin.length - 1} are never read. ` : ''}`.trim());
  }
  return info;
}

/** The progress strip's stack-height curve, as at most `buckets` (x, y) points with y in 0..1: the tallest stack in each bucket. */
export function depthCurve(depth: number[], buckets = 480): [number, number][] {
  const n = depth.length;
  if (!n) return [];
  const max = Math.max(1, ...depth);
  const k = Math.min(buckets, n);
  const pts: [number, number][] = [];
  for (let b = 0; b < k; b++) {
    const from = Math.floor((b * n) / k), to = Math.max(from + 1, Math.floor(((b + 1) * n) / k));
    let h = 0;
    for (let i = from; i < to && i < n; i++) if (depth[i] > h) h = depth[i];
    pts.push([k === 1 ? 0 : b / (k - 1), h / max]);
  }
  return pts;
}
