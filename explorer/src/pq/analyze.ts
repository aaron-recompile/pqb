// Explain one post-quantum spend: run it, then read the trace.
//
// Everything here is derived from the execution trace by object identity: a literal pushed by
// the script is the same object as its token's data, and every opcode result is a fresh object.
// So "which witness item opened which commitment" and "which table entries did FindAndDelete
// remove" are facts about this execution, not guesses from byte patterns.

import type { Bytes } from '../lib/bytes.ts';
import { toHex } from '../lib/bytes.ts';
import { parsePubKey, recover } from '../lib/secp256k1.ts';
import { derFailure, derPrefixBytes, hashtypeName, isLowDERSignature, isValidSignatureEncoding, splitDer } from '../btc/der.ts';
import { hash160 } from '../lib/hash.ts';
import { CONSENSUS_FLAGS, verifyInput } from '../btc/interpreter.ts';
import { policyReport } from '../btc/policy.ts';
import type { PolicyReport } from '../btc/policy.ts';
import type { ExecResult, SigEvent, Step } from '../btc/interpreter.ts';
import { OP, opName } from '../btc/script.ts';
import type { Token } from '../btc/script.ts';
import type { Tx } from '../btc/tx.ts';
import type { LockInfo, Verdict } from './classify.ts';
import { classifyLock, isStandardType } from './classify.ts';
import { sectionAt, str } from './templates.ts';
import { SCHEME } from './brand.ts';

export type ItemKind = 'hors-preimage' | 'menu-secret' | 'ladder-preimage' | 'index' | 'key' | 'puzzle-key' | 'ladder-bit' | 'cosig-sig' | 'cosig-key' | 'other';

export interface WitnessItem {
  pos: number;              // 0 = bottom of the stack (first push)
  data: Bytes;
  slot?: string;            // generator slot name (pqb only)
  note: string;
  kind: ItemKind;
  secret: boolean;          // a secret the spend had to publish
  consumedBy?: { off: number; op: number; role: string };
  opens?: string;           // "table entry 57", "menu entry 3"
}

export interface Opening {
  stage: string;
  target: string;           // "table entry 57"
  commitment: Bytes;
  commitmentOff: number;
  preimage: Bytes;
  itemPos: number;
  hashes: string[];         // e.g. ['OP_SHA256', 'OP_HASH160']
}

export interface Puzzle {
  digest: Bytes;
  valid: boolean;
  failure: string | null;
  prefix: number;
  hashtype: number;
  singleClass: boolean;
  /** true when the check that consumed it was OP_CHECKSIG OP_DROP (only DER-ness matters) */
  derOnly: boolean;
  /**
   * Whether anything can observe this digest's hashtype byte (pqb rules.filter_needed). False
   * only for a DER-only OP_CHECKSIG on an empty (OP_0) pubkey whose result is dropped or never
   * read: Core's CheckECDSASignature fails the empty pubkey before it reads the hashtype or
   * computes a sighash, so a SINGLE-class byte there selects nothing. Anything else is true.
   */
  hashtypeRead: boolean;
}

/**
 * The ECDSA half of the hybrid signature: an ordinary OP_CHECKSIGVERIFY against the owner's key,
 * whose HASH160 the lock carries. Everything a reader needs to judge it is here.
 */
export interface CoSignature {
  key: Bytes;
  keyForm: string;            // compressed / uncompressed / hybrid-encoded
  keyHash: Bytes;             // HASH160 of the key the spend supplied
  lockHash: Bytes | null;     // the HASH160 the lock commits to
  matches: boolean;
  sig: Bytes;
  hashType: number;
  strictDer: boolean;
  lowS: boolean;
  valid: boolean;             // the signature verified
}

export interface KeyRecovery {
  /** which of the recoverable keys the spender supplied: lift_x(r or r+n), y parity, encoding */
  candidate: number;
  candidates: number;
  xIsRPlusN: boolean;
  odd: boolean;
  form: string;
}

export interface Stage {
  name: string;             // 'pinning', 'round 1', …
  off: number;
  kind: 'CHECKSIG' | 'CHECKMULTISIG';
  verify: boolean;
  sighash: Bytes | null;
  hashType: number;
  found: number;            // FindAndDelete matches in total
  deleted: string[];        // which entries were deleted: "table entry 12", "round sig_nonce"
  key?: Bytes;
  sig?: Bytes;
  code?: Bytes;             // the scriptCode its transaction digest covered
  /** every signature check the opcode made (CHECKMULTISIG makes several), in order */
  checks?: { sighash: Bytes | null; hashType: number; key: Bytes; sig: Bytes; ok: boolean }[];
  /** the signature operands, in stack order: what FindAndDelete cut from the script before hashing */
  sigs?: Bytes[];
  recovery?: KeyRecovery;
  puzzle?: Puzzle;
  cosig?: CoSignature;
  result: boolean;
  enforcement: 'verify' | 'final-stack' | 'discarded' | 'consumed' | 'unread';
  enforcementDetail: string;
  role: string;
}

export interface SpendAnalysis {
  lock: LockInfo;
  exec: ExecResult;
  /** every relay policy rule this input breaks, each tested on its own */
  policy: PolicyReport;
  items: WitnessItem[];
  openings: Opening[];
  stages: Stage[];
  /** the ECDSA co-signature, when the lock has one */
  cosig: CoSignature | null;
  revealed: { hors: number; menu: number; ladder: number; total: number };
  verdicts: Verdict[];
  roleOf: (script: 'scriptSig' | 'scriptPubKey', index: number) => { role: string; ctx: string };
  tx: Tx;
  nIn: number;
  /** the locking script this input spends */
  script: Bytes;
}

const HASH_OPS = new Set([OP.OP_RIPEMD160, OP.OP_SHA1, OP.OP_SHA256, OP.OP_HASH160, OP.OP_HASH256]);

/**
 * The generator's role names in plain words (the generator is vendored, so translate here). A
 * sentinel is the one-byte push under the table that depths are counted from (v1 keeps only this
 * one, TSENT; the menus have none). Each table entry is two items, a dummy signature directly
 * followed by its commitment, with nothing between them.
 */
const PLAIN: [RegExp, string][] = [
  [/\bsentinel\b/g, 'floor marker'],
  [/explicit TRUE: no leftover stack item is load-bearing/g, 'explicit TRUE: ends the script with a value of its own'],
];
const plain = (r: string): string => PLAIN.reduce((v, [re, to]) => v.replace(re, to), r);

export function tokenRoles(lock: LockInfo, toks: Token[]): { role: string[]; ctx: string[]; slot: string[] } {
  const role = toks.map(() => ''), ctx = toks.map(() => ''), slot = toks.map(() => '');
  const tm = lock.template;
  if (tm && tm.template.role.length === toks.length) {
    toks.forEach((t, i) => {
      role[i] = plain(str(tm.template.role[i]).replace(/\s*\([^)]*\bR\d[^)]*\)/g, ''));
      slot[i] = str(tm.template.slot[i]);
      ctx[i] = sectionAt(tm.template, t.off)?.context ?? '';
    });
  } else if (lock.qsb) {
    toks.forEach((_, i) => { role[i] = plain(lock.qsb!.roles[i] ?? ''); ctx[i] = lock.qsb!.ctx[i] ?? ''; });
    for (const [i, e] of lock.qsb.entry) slot[i] = (e.kind === 'commitment' ? 'C_' : 'D_') + e.k;
  }
  return { role, ctx, slot };
}

/** "C_57" → "table entry 57"; "MC_3" / "MC0_3" → "menu entry 3". */
function entryName(slot: string, ctx: string): string {
  let m = /^C_(\d+)$/.exec(slot);
  if (m) return `table entry ${m[1]}` + (ctx.startsWith('round') && ctx.includes('table') ? ` (${ctx.replace(' table', '')})` : '');
  m = /^MC(\d*)_(\d+)$/.exec(slot);
  if (m) return `menu entry ${m[2]}${m[1] ? ` (round ${Number(m[1]) + 1} menu)` : ' (pinning menu)'}`;
  m = /^D_(\d+)$/.exec(slot);
  if (m) return `dummy signature ${m[1]}`;
  return slot || 'a script constant';
}

/**
 * `allPrevScripts[i]` is the script input i spends, when known; it only feeds the whole-transaction
 * BIP-54 sigop count. The input being analysed always uses `prevScript`.
 */
export function analyzeSpend(tx: Tx, nIn: number, prevScript: Bytes, lockIn?: LockInfo | null, allPrevScripts?: (Bytes | null)[]): SpendAnalysis | null {
  const lock = lockIn ?? classifyLock(prevScript);
  if (!lock) return null;
  const exec = verifyInput(tx, nIn, prevScript, { flags: CONSENSUS_FLAGS, trace: true });
  const prevs = tx.vin.map((_, i) => (i === nIn ? prevScript : allPrevScripts?.[i] ?? null));
  const pol = policyReport(tx, nIn, prevs, s => !isStandardType(s));
  const spkToks = exec.tokens.scriptPubKey.length ? exec.tokens.scriptPubKey : [];
  const { role, ctx, slot } = tokenRoles(lock, spkToks);

  // identity maps --------------------------------------------------------------------------
  const literal = new Map<Bytes, number>();          // spk literal object -> token index
  spkToks.forEach((t, i) => { if (t.data && t.data.length) literal.set(t.data, i); });
  const producer = new Map<Bytes, number>();         // object -> first step that produced it
  exec.steps.forEach((s, i) => { for (const p of s.produced) if (!producer.has(p)) producer.set(p, i); });
  const firstConsumer = new Map<Bytes, number>();
  exec.steps.forEach((s, i) => { for (const c of s.consumed) if (!firstConsumer.has(c)) firstConsumer.set(c, i); });

  // witness items, bottom first ---------------------------------------------------------------
  const itemObj: Bytes[] = [];
  exec.steps.filter(s => s.script === 'scriptSig').forEach(s => { if (s.produced[0]) itemObj.push(s.produced[0]); });
  const itemPos = new Map<Bytes, number>();
  itemObj.forEach((o, i) => itemPos.set(o, i));
  const tSlots = lock.template?.template.slots;
  const tNotes = lock.template?.template.slot_notes;
  const slotsFit = !!tSlots && tSlots.length === itemObj.length;

  const items: WitnessItem[] = itemObj.map((o, pos) => {
    const ci = firstConsumer.get(o);
    const cs = ci !== undefined ? exec.steps[ci] : undefined;
    const it: WitnessItem = {
      pos, data: o, note: '', kind: 'other', secret: false,
      consumedBy: cs && cs.script === 'scriptPubKey' ? { off: cs.off, op: cs.op, role: role[cs.index] } : undefined,
    };
    if (slotsFit) { it.slot = tSlots![pos]; it.note = tNotes![pos]; }
    return it;
  });

  // openings: every executed EQUAL(VERIFY) with a script literal on one side --------------------
  const openings: Opening[] = [];
  const stageOf = (index: number) => ctx[index] || 'script';
  const traceBack = (obj: Bytes): { item?: number; hashes: string[] } => {
    const hashes: string[] = [];
    let cur = obj;
    for (let guard = 0; guard < 64; guard++) {
      const pi = itemPos.get(cur);
      if (pi !== undefined) return { item: pi, hashes: hashes.reverse() };
      const si = producer.get(cur);
      if (si === undefined) return { hashes };
      const st = exec.steps[si];
      if (HASH_OPS.has(st.op) && st.consumed.length === 1) { hashes.push(opName(st.op)); cur = st.consumed[0]; continue; }
      return { hashes };
    }
    return { hashes };
  };
  for (const s of exec.steps) {
    if (s.script !== 'scriptPubKey' || !(s.op === OP.OP_EQUALVERIFY || s.op === OP.OP_EQUAL) || s.consumed.length !== 2) continue;
    const [a, b] = s.consumed;
    const li = literal.has(a) ? literal.get(a)! : literal.has(b) ? literal.get(b)! : -1;
    if (li < 0) continue;
    // the co-signature binds a public key to its hash: a key, not a one-time secret
    if (ctx[li] === 'co-signature') continue;
    // OP_EQUAL that came out false opened nothing (the elided puzzle stand-in compares a digest
    // with a public key and is meant to fail)
    if (s.op === OP.OP_EQUAL && !(s.produced[0]?.length && s.produced[0].some(x => x !== 0))) continue;
    const other = literal.has(a) ? b : a;
    const tb = traceBack(other);
    if (tb.item === undefined || !tb.hashes.length) continue;
    const target = entryName(slot[li], ctx[li]);
    openings.push({ stage: stageOf(s.index), target, commitment: spkToks[li].data!, commitmentOff: spkToks[li].off, preimage: itemObj[tb.item], itemPos: tb.item, hashes: tb.hashes });
    const it = items[tb.item];
    it.opens = target;
    it.secret = true;
    it.kind = target.startsWith('menu') ? 'menu-secret' : 'hors-preimage';
  }

  // classify the rest of the items from the generator slot, or from what consumed them ----------
  for (const it of items) {
    const sl = it.slot ?? '';
    if (/_u\d+$/.test(sl)) { it.kind = 'ladder-preimage'; it.secret = true; }
    else if (/_b\d+$/.test(sl)) it.kind = 'ladder-bit';
    else if (/^(menu_sig|msig)/.test(sl)) { it.kind = 'menu-secret'; it.secret = true; }
    else if (sl === 'cosig_sig') it.kind = 'cosig-sig';
    else if (sl === 'cosig_pk') it.kind = 'cosig-key';
    else if (it.kind !== 'other') { /* set by an opening */ }
    else if (/^(menu_idx|midx|i\d)/.test(sl)) it.kind = 'index';
    else if (/^X/.test(sl)) it.kind = 'puzzle-key';
    else if (/^(kn|k\d)/.test(sl)) it.kind = 'key';
    else if (!sl) {
      const op = it.consumedBy?.op;
      if (it.data.length === 33 || it.data.length === 65) it.kind = 'key';
      else if (op === OP.OP_MIN || op === OP.OP_ROLL || op === OP.OP_PICK || it.data.length <= 2) it.kind = 'index';
    }
    if (!it.note) {
      it.note = ({
        'hors-preimage': 'a HORS preimage: one of the secrets that authorises this spending transaction, now public',
        'menu-secret': 'a menu entry (a one-time secret, now public)',
        'ladder-preimage': 'a Lamport secret opening one level of the hash ladder (now public)',
        index: 'a selection index: which table entry to fetch',
        key: 'a public key, recovered from this transaction’s own transaction digest',
        'puzzle-key': 'a puzzle key: recovered from the solved digest read as a signature',
        'ladder-bit': 'one bit of the hash-ladder choice',
        'cosig-sig': 'the owner’s ECDSA signature over this transaction (the ECDSA half of the hybrid signature)',
        'cosig-key': 'the owner’s ECDSA public key; the locking script holds only its HASH160',
        other: '',
      } as Record<ItemKind, string>)[it.kind];
    }
  }
  // QSB: the two top items are key_puzzle then key_nonce (key_nonce on top).
  if (lock.qsb && items.length >= 2) {
    items[items.length - 1].note = 'key_nonce: recovered from the pinning signature and this transaction’s digest';
    items[items.length - 2].kind = 'puzzle-key';
    items[items.length - 2].note = 'key_puzzle: recovered from the pinning digest read as a signature';
  }

  // stages: one per signature-checking opcode ---------------------------------------------------
  const stages: Stage[] = [];
  const finalTop = exec.finalStack[exec.finalStack.length - 1];
  for (const s of exec.steps) {
    const ev: SigEvent | undefined = s.sig;
    if (!ev) continue;
    const r = role[s.index] || '';
    const c0 = ev.checks[0];
    const st: Stage = {
      name: stageOf(s.index), off: s.off, kind: ev.kind, verify: ev.verify, sighash: c0?.sighash ?? null,
      hashType: c0?.hashType ?? 0, found: ev.found.reduce((x, y) => x + y, 0), deleted: [],
      result: ev.result, enforcement: 'verify', enforcementDetail: '', role: r, sig: c0?.sig, code: c0?.code,
      checks: ev.checks.map(c => ({ sighash: c.sighash, hashType: c.hashType, key: c.key, sig: c.sig, ok: c.ok })), sigs: ev.sigs,
    };
    // FindAndDelete: which script literals were the signatures being deleted?
    ev.sigs.forEach((sg, k) => {
      if (!ev.found[k]) return;
      const li = literal.get(sg);
      st.deleted.push(li !== undefined ? (slot[li] ? entryName(slot[li], ctx[li]) : role[li] || 'a hard-coded signature') : 'a witness-supplied signature');
    });
    if (ev.kind === 'CHECKSIG' && c0) {
      st.key = c0.key;
      const isPuzzle = /puzzle/.test(r) || (lock.qsb && r.includes('digest must be valid DER'));
      if (stageOf(s.index) === 'co-signature') {
        const pk = parsePubKey(c0.key);
        const lit = spkToks.find((t, i) => ctx[i] === 'co-signature' && t.data?.length === 20)?.data ?? null;
        const kh = hash160(c0.key);
        st.cosig = {
          key: c0.key, keyForm: pk ? (pk.form === 'hybrid' ? 'hybrid-encoded' : pk.form) : 'invalid', keyHash: kh, lockHash: lit,
          matches: !!lit && toHex(lit) === toHex(kh), sig: c0.sig, hashType: c0.hashType,
          strictDer: isValidSignatureEncoding(c0.sig), lowS: isLowDERSignature(c0.sig), valid: c0.ok,
        };
      } else if (isPuzzle) {
        const d = c0.sig;
        st.puzzle = {
          digest: d, valid: isValidSignatureEncoding(d), failure: derFailure(d), prefix: derPrefixBytes(d),
          hashtype: d[d.length - 1], singleClass: (d[d.length - 1] & 0x1f) === 3, derOnly: !ev.verify,
          hashtypeRead: true,      // decided below, once the result's fate is known
        };
      } else if (c0.sighash) {
        st.recovery = recoveryOf(c0.sig, c0.sighash, c0.key) ?? undefined;
      }
    }
    // Is the boolean read by anything?
    if (!ev.verify && ev.resultItem) {
      const ci = firstConsumer.get(ev.resultItem);
      if (ci !== undefined) {
        const cop = exec.steps[ci].op;
        if (cop === OP.OP_DROP || cop === OP.OP_2DROP) { st.enforcement = 'discarded'; st.enforcementDetail = 'the boolean is dropped on purpose: only DER validity is enforced (by DERSIG, which hard-fails a non-DER signature)'; }
        else { st.enforcement = 'consumed'; st.enforcementDetail = `the boolean is consumed by ${opName(cop)} at byte ${exec.steps[ci].off}`; }
      } else if (ev.resultItem === finalTop) {
        st.enforcement = 'final-stack'; st.enforcementDetail = 'the boolean is the final top of the stack, which VerifyScript requires to be true';
      } else if (st.puzzle && lock.template && /result is never read/.test(r)) {
        // a pqb puzzle stage declared DER-only by the generator: its result is left on the stack
        // instead of dropped, which saves an opcode and enforces exactly the same thing
        st.enforcement = 'discarded'; st.enforcementDetail = 'the boolean is left on the stack on purpose and never read: only DER validity is enforced (by DERSIG, which hard-fails a non-DER signature)';
      } else {
        const depth = exec.finalStack.length - 1 - exec.finalStack.indexOf(ev.resultItem);
        st.enforcement = 'unread';
        st.enforcementDetail = `the boolean is never read: it ends buried ${depth} items below the top of a ${exec.finalStack.length}-item final stack. A forger could make this check fail and the script would still pass.`;
      }
    } else {
      st.enforcementDetail = `${ev.kind}VERIFY aborts the script if the check fails`;
    }
    if (st.puzzle) st.puzzle.hashtypeRead = hashtypeRead(ev.kind, ev.verify, c0?.key, st.enforcement);
    stages.push(st);
  }

  const revealed = {
    hors: items.filter(i => i.kind === 'hors-preimage').length,
    menu: items.filter(i => i.kind === 'menu-secret').length,
    ladder: items.filter(i => i.kind === 'ladder-preimage').length,
    total: 0,
  };
  revealed.total = revealed.hors + revealed.menu + revealed.ladder;

  const cosig = stages.find(s => s.cosig)?.cosig ?? null;
  const verdicts = spendVerdicts(lock, exec, pol, stages, revealed, cosig);
  const roleOf = (script: 'scriptSig' | 'scriptPubKey', index: number) =>
    script === 'scriptPubKey'
      ? { role: role[index] ?? '', ctx: ctx[index] ?? '' }
      : { role: items[index] ? (items[index].slot ? `${items[index].slot}: ${items[index].note}` : items[index].note) : '', ctx: 'scriptSig' };
  return { lock, exec, policy: pol, items, openings, stages, cosig, revealed, verdicts, roleOf, tx, nIn, script: prevScript };
}

/**
 * pqb's rules.filter_needed, from the executed script: can anything observe a puzzle digest's
 * hashtype byte? No only for a non-VERIFY OP_CHECKSIG on an empty (OP_0) public key whose result
 * is dropped or never read. Everything else, a missing key included, says yes: fail closed.
 */
export function hashtypeRead(kind: string, verify: boolean, key: Bytes | undefined, enforcement: Stage['enforcement']): boolean {
  const emptyKey = kind === 'CHECKSIG' && key !== undefined && key.length === 0;
  return !(emptyKey && !verify && (enforcement === 'discarded' || enforcement === 'unread'));
}

/** Which of the (up to four) recoverable keys the witness supplied, and in which encoding. */
function recoveryOf(sig: Bytes, sighash: Bytes, key: Bytes): KeyRecovery | null {
  const d = splitDer(sig);
  const pk = parsePubKey(key);
  if (!d || !pk || !pk.point) return null;
  const cands = recover(d.r, d.s, sighash);
  // libsecp verifies with low-s; recovering with (r, n-s) yields the negated key, same x.
  for (let i = 0; i < cands.length; i++) {
    const c = cands[i];
    if (c.point.x === pk.point.x) {
      const same = c.point.y === pk.point.y;
      return { candidate: i + 1, candidates: cands.length, xIsRPlusN: c.xr !== d.r, odd: same ? c.odd : !c.odd, form: pk.form };
    }
  }
  return null;
}

export function spendVerdicts(lock: LockInfo, exec: ExecResult, pol: PolicyReport, stages: Stage[], rev: SpendAnalysis['revealed'], cosig: CoSignature | null): Verdict[] {
  const v: Verdict[] = [];
  v.push(exec.ok
    ? { level: 'ok', code: 'EXEC', title: 'Re-executed: valid under consensus rules', detail: `The explorer's own interpreter ran the unlocking script (scriptSig) then scriptPubKey with the mainnet block flags and the script finished true. ${exec.opCount.scriptPubKey}/201 opcodes, peak stack ${exec.peakStack}/1,000. This is a re-execution, not a consensus oracle; for a confirmed transaction the block itself is the verdict.` }
    : { level: 'critical', code: 'EXEC', title: 'Re-execution failed', detail: `${exec.error}${exec.failedAt ? ` at byte ${exec.failedAt.off} of the ${exec.failedAt.script} (${opName(exec.failedAt.op)})` : ''}.` });
  v.push(pol.standard
    ? { level: 'warn', code: 'POLICY', title: 'Passes every relay policy rule', detail: 'Unexpected for this family: the spending transaction would relay through default mempools.' }
    : { level: 'info', code: 'POLICY', title: `Breaks ${pol.violations.length} relay policy rule${pol.violations.length === 1 ? '' : 's'} (expected)`,
        detail: `Breaks: ${pol.violations.map(c => c.label.toLowerCase()).join('; ')}. Each rule was tested on its own, so none hides another. Default nodes refuse to relay it, so it went to a miner directly. The Relay policy tab has the detail.` });
  const unread = stages.filter(s => s.enforcement === 'unread');
  if (unread.length) {
    v.push({ level: 'critical', code: 'R1', title: `${unread.length} signature check${unread.length > 1 ? 's' : ''} never read`, detail: unread.map(s => `${s.name} ${s.kind} at byte ${s.off}: ${s.enforcementDetail}`).join(' ') });
  }
  const tl = lock.template?.template.params.t_list as number[] | undefined;
  const rounds = stages.filter(s => s.kind === 'CHECKMULTISIG');
  if (tl && rounds.length === tl.length) {
    const got = rounds.map(s => s.found);
    const okR3 = got.every((g, i) => g === tl[i]);
    v.push({ level: okR3 ? 'ok' : 'critical', code: 'R3', title: okR3 ? 'FindAndDelete removed exactly t entries per round' : 'FindAndDelete removed the wrong number of entries',
      detail: `Removed ${got.join(', ')}; the configuration asks for ${tl.join(', ')}. FindAndDelete matches only the exact minimal push encoding, so any other encoding deletes nothing and the round binds no entropy.` });
  } else if (rounds.length) {
    v.push({ level: 'info', code: 'R3', title: 'FindAndDelete per round', detail: `Removed ${rounds.map(s => s.found).join(', ')} signatures per round.` });
  }
  const puzzles = stages.filter(s => s.puzzle);
  if (puzzles.length) {
    const bad = puzzles.filter(s => s.puzzle!.singleClass && s.puzzle!.hashtypeRead);
    const moot = puzzles.filter(s => s.puzzle!.singleClass && !s.puzzle!.hashtypeRead);
    const mootNote = moot.length
      ? ` ${moot.map(s => s.name).join(', ')}: SINGLE-class, which is harmless here. The check takes an empty (OP_0) public key and its result is ${moot.every(s => /left on the stack/.test(s.enforcementDetail)) ? 'never read' : 'dropped or never read'}, and Bitcoin Core rejects the empty key before it reads the hashtype byte or computes a transaction digest. Only DER validity is enforced there.`
      : '';
    v.push(bad.length
      ? { level: 'critical', code: 'R5', title: 'A puzzle hash is in the SIGHASH_SINGLE family', detail: `${bad.map(s => s.name).join(', ')}: the digest’s last byte, read as a hashtype, is SINGLE-class, and this check computes its digest and needs it to pass. That is demonstrated theft.${mootNote}` }
      : moot.length
        ? { level: 'info', code: 'R5', title: `${puzzles.length} puzzle${puzzles.length > 1 ? 's' : ''} solved; ${moot.length} SINGLE-class where the hashtype is never read`, detail: puzzles.map(s => `${s.name}: ${hashtypeName(s.puzzle!.hashtype)}`).join('; ') + '.' + mootNote }
        : { level: 'ok', code: 'R5', title: `${puzzles.length} puzzle${puzzles.length > 1 ? 's' : ''} solved, none SINGLE-class`, detail: puzzles.map(s => `${s.name}: ${hashtypeName(s.puzzle!.hashtype)}`).join('; ') + '.' });
  }
  if (cosig) {
    const sighashAll = cosig.hashType === 1;
    const ok = exec.ok && cosig.valid && cosig.matches && sighashAll;
    v.push(ok
      ? { level: 'ok', code: 'COSIG', title: 'ECDSA co-signature valid, SIGHASH_ALL',
          detail: `The ECDSA half of the hybrid signature: the owner’s ${cosig.keyForm} public key hashes to the HASH160 the locking script carries, and its signature commits to the whole transaction (SIGHASH_ALL)${cosig.lowS ? '' : ', though with a high S value, which relay policy rejects'}. A forger needs this signature as well as the hash-based witness.` }
      : !sighashAll
        ? { level: 'critical', code: 'COSIG', title: `ECDSA co-signature uses ${hashtypeName(cosig.hashType)}`,
            detail: 'Consensus accepts any hashtype here, but only SIGHASH_ALL commits to every input and output. A SIGHASH_SINGLE signature on an input with no matching output signs the constant 1, and would then co-sign any transaction spending any output under this locking script.' }
        : { level: 'critical', code: 'COSIG', title: 'ECDSA co-signature does not check out', detail: !cosig.matches ? 'The public key does not hash to the HASH160 the locking script carries.' : 'The signature did not verify.' });
  }
  if (rev.total) {
    const cfg = lock.template?.config;
    const second = cfg?.exposure?.second_broadcast_grover;
    v.push({ level: 'info', code: 'REVEALED', title: `This spending transaction published ${rev.total} secrets`,
      detail: `${rev.hors} HORS secrets${rev.menu ? `, ${rev.menu} menu entries` : ''}${rev.ladder ? `, ${rev.ladder} ladder secrets` : ''}. That is the one-time signature doing its job. It is also why a locking script is spent once${second ? `: for ${SCHEME.name}, a second witness drops the hash-based half to ${second.toFixed(2)} Grover bits` : ''}${cosig ? `. The ECDSA co-signature still holds against an attacker without a quantum computer (about 2^${cfg?.cosig?.classical_bits ?? 128}), but this spending transaction has published its public key, so it no longer holds against one with` : ''}.` });
  }
  return v;
}

export type { Step };
