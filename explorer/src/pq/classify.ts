// What kind of post-quantum lock is this scriptPubKey? Three answers, in decreasing certainty:
//   pqb  -- the skeleton matches a configuration exported from pqb itself
//   qsb      -- the structure of StarkWare's QSB
//   hashlock -- neither, but it looks like the same family (bare, big, hash commitments,
//               signature checks). Flagged as a heuristic, never as a recognised scheme.

import type { Bytes } from '../lib/bytes.ts';
import { toHex } from '../lib/bytes.ts';
import { sha256 } from '../lib/hash.ts';
import type { Token } from '../btc/script.ts';
import { OP, decodeNum, legacySigOps, pushValue, staticOpCount, tokenize } from '../btc/script.ts';
import { isValidSignatureEncoding } from '../btc/der.ts';
import type { TemplateMatch } from './templates.ts';
import { DATA, matchTemplate, str } from './templates.ts';
import type { QsbLayout } from './qsb.ts';
import { decodeQsb } from './qsb.ts';
import { SCHEME, schemeLabel } from './brand.ts';

export type Family = 'pqb' | 'qsb' | 'hashlock';
export type Level = 'critical' | 'warn' | 'info' | 'ok';

export interface Verdict {
  level: Level;
  code: string;
  title: string;
  detail: string;
}

export interface LockInfo {
  family: Family;
  /** short human name: the shipped scheme (see brand.ts), "QSB", or "unrecognised hash-based lock" */
  label: string;
  /** sha256(scriptPubKey): the lock's identity, and mempool.space's /scripthash key */
  id: string;
  bytes: number;
  staticOps: number;
  sigops: number;
  hashCommitments: number;
  template?: TemplateMatch;
  qsb?: QsbLayout;
  verdicts: Verdict[];
}

/** Standard output types never get classified: they are what everyone else uses. */
export function isStandardType(s: Bytes): boolean {
  const n = s.length;
  if (n === 25 && s[0] === OP.OP_DUP && s[1] === OP.OP_HASH160 && s[2] === 20 && s[23] === OP.OP_EQUALVERIFY && s[24] === OP.OP_CHECKSIG) return true;
  if (n === 23 && s[0] === OP.OP_HASH160 && s[1] === 20 && s[22] === OP.OP_EQUAL) return true;
  if (n >= 4 && n <= 42 && (s[0] === 0 || (s[0] >= OP.OP_1 && s[0] <= OP.OP_16)) && s[1] === n - 2) return true;
  if ((n === 35 || n === 67) && s[n - 1] === OP.OP_CHECKSIG) return true;
  if (n > 0 && s[0] === OP.OP_RETURN) return true;
  return false;
}

export function classifyLock(script: Bytes): LockInfo | null {
  if (script.length < 500 || isStandardType(script)) return null;
  const toks = tokenize(script);
  const id = toHex(sha256(script));
  const hashCommitments = toks.filter(t => t.data?.length === 20).length;
  const base = {
    id, bytes: script.length, staticOps: staticOpCount(script), sigops: legacySigOps(script),
    hashCommitments, verdicts: [] as Verdict[],
  };

  const tm = matchTemplate(script);
  if (tm) {
    const info: LockInfo = { ...base, family: 'pqb', label: schemeLabel(tm.config.tag), template: tm };
    info.verdicts = staticVerdicts(info, script);
    return info;
  }
  const q = decodeQsb(script);
  if (q) {
    const info: LockInfo = { ...base, family: 'qsb', label: 'QSB', qsb: q };
    info.verdicts = staticVerdicts(info, script);
    return info;
  }
  // Anything else is not a lock this explorer can decode, so it renders as an ordinary transaction.
  return null;
}

/** Everything that can be said from the locking script alone. */
function staticVerdicts(info: LockInfo, script: Bytes): Verdict[] {
  const v: Verdict[] = [];
  const toks = tokenize(script);
  const tm = info.template;
  if (tm?.publicSeed) {
    v.push({ level: 'critical', code: 'K0', title: 'Anyone can spend this: it is the published research artefact',
      detail: `This is byte-for-byte the published ${SCHEME.name} test vector, built from a public seed whose HORS secrets are printed in its source. It exists to reproduce a published sha256 and must never hold funds.` });
  }
  if (tm && tm.version !== DATA.latest) {
    // 'ok': an earlier script is decoded and spent by its own rules, not a defect
    v.push({ level: 'ok', code: 'VERSION',
      title: `An earlier ${SCHEME.name} script`,
      detail: `This locking script’s skeleton matches an earlier ${SCHEME.name} script, so it is decoded and replayed with that script’s template. New locking scripts use the current script, and the cost and comparison pages quote its numbers.` });
  }
  if (tm && !tm.template.real_puzzles) {
    v.push({ level: 'warn', code: 'ELIDED', title: 'Anti-replay puzzles are elided',
      detail: `The ${tm.template.elided.length} hash-to-DER puzzle stages are stubbed (${tm.template.elided.map(e => e.sub).join('; ')}). The stub keeps the script the same size and shape, so Core accepts it, but anyone who sees a spending transaction can replay it to a different destination. The wallet only funds this on regtest. Seeing it on any other network is a defect.` });
  } else if (tm) {
    v.push({ level: 'ok', code: 'PUZZLES', title: 'Anti-replay puzzles are real',
      detail: `All ${tm.config.stages.length} stages end in a hash-to-DER puzzle (about 2⁻⁴⁶ per try). Spending needs the grind; a forger who watched one spending transaction is locked to the revealed secrets.` });
  }
  // The hybrid signature's ECDSA half: exactly OP_DUP OP_HASH160 <20> OP_EQUALVERIFY
  // OP_CHECKSIGVERIFY, right where the configuration puts it. Anything looser (no OP_DUP, a
  // non-VERIFY check) lets a forger satisfy the hash with one key and the signature with another.
  const cs = tm?.config.cosig;
  if (cs) {
    const at = toks.findIndex(t => t.off === cs.offset);
    const w = at >= 0 ? toks.slice(at, at + 5) : [];
    const exact = w.length === 5 && w[0].op === OP.OP_DUP && w[1].op === OP.OP_HASH160 && w[2].data?.length === 20
      && w[3].op === OP.OP_EQUALVERIFY && w[4].op === OP.OP_CHECKSIGVERIFY;
    v.push(exact
      ? { level: 'ok', code: 'COSIG', title: 'Hybrid signature: an ECDSA co-signature is required',
          detail: `Byte ${cs.offset} starts an ordinary ECDSA check, ${cs.script}, ANDed with everything after it. A spending transaction needs the owner’s ECDSA signature (${cs.hashtype}) as well as the hash-based witness, so an attacker without a quantum computer faces about 2^${cs.classical_bits} however many hash-based witnesses are public. The locking script holds only the key’s HASH160: the public key first appears in the spending transaction.` }
      : { level: 'critical', code: 'COSIG', title: 'The ECDSA co-signature is not in its exact form',
          detail: `Expected ${cs.script} at byte ${cs.offset}. Without OP_DUP a forger can satisfy the hash with the owner’s key and the signature with their own.` });
  }
  // R1: no signature check may leave a boolean nobody reads.
  const bad: string[] = [];
  let puzzles = 0;
  for (let i = 0; i < toks.length; i++) {
    const op = toks[i].op;
    // The last opcode's result is what VerifyScript reads, so that one is enforced.
    if (op === OP.OP_CHECKMULTISIG && i !== toks.length - 1) bad.push(`OP_CHECKMULTISIG at byte ${toks[i].off}`);
    else if (op === OP.OP_CHECKSIG) {
      if (toks[i + 1]?.op === OP.OP_DROP) puzzles++;
      // a puzzle the generator declares DER-only, whose result it leaves on the stack unread
      else if (tm && tm.template.role.length === toks.length && /puzzle: digest must be valid DER; the result is never read/.test(str(tm.template.role[i]))) puzzles++;
      else if (i !== toks.length - 1) bad.push(`OP_CHECKSIG at byte ${toks[i].off}`);
    }
  }
  if (bad.length) {
    const qsbNote = info.family === 'qsb'
      ? ' This is the known defect in the mainnet QSB deployment: that round’s result stays buried on the stack and nothing reads it, so under consensus the round enforces nothing, and security drops from the intended ~2¹¹⁸ to about 2⁷⁴. NULLFAIL cannot save it, because it exempts the empty signature.'
      : '';
    v.push({ level: 'critical', code: 'R1', title: 'A signature check leaves its result unread',
      detail: `${bad.join('; ')}. Under consensus a failed check just pushes false and execution continues, so a forger can make that round fail and still spend.${qsbNote}` });
  } else {
    const finalCms = toks.length > 0 && toks[toks.length - 1].op === OP.OP_CHECKMULTISIG;
    const finalNote = finalCms ? ` The last stage ends the script in OP_CHECKMULTISIG at byte ${toks[toks.length - 1].off}: its result is the final stack item, which a bare script needs to be true, so it is enforced exactly as OP_CHECKMULTISIGVERIFY would enforce it.` : '';
    v.push({ level: 'ok', code: 'R1', title: finalCms ? 'Every stage ends in a VERIFY-form opcode or ends the script' : 'Every stage ends in a VERIFY-form opcode',
      detail: (puzzles ? `${puzzles} puzzle stages ignore their OP_CHECKSIG boolean on purpose (dropped, or left on the stack unread): the digest only has to parse as DER. That leans on NULLFAIL staying a relay policy rule, never a consensus rule (see the NULLFAIL verdict).` : 'No signature check leaves a boolean for nobody to read.') + finalNote });
  }
  // R2: every dummy-signature fetch is OP_ROLL; OP_PICK only in the bound pick2 form; every
  // index bounded. Mirrors pqb rules.py `_r2_roll_not_pick` / `_pick_problems`.
  const roleOf = (i: number): string => tm && tm.template.role.length === toks.length ? str(tm.template.role[i]) : '';
  const fetchNotRoll = toks.some((t, i) => /fetch dummy signature/.test(roleOf(i)) && t.op !== OP.OP_ROLL);
  const pickBad = pickProblems(toks, tm ? toks.flatMap((t, i) => /^dummy signature/.test(roleOf(i)) ? [i] : []) : []);
  const picks = toks.filter(t => t.op === OP.OP_PICK).length;
  const hasDepth = toks.some(t => t.op === OP.OP_DEPTH), clamps = toks.filter(t => t.op === OP.OP_MIN).length;
  const bound = `${hasDepth ? 'an OP_DEPTH guard' : ''}${hasDepth && clamps ? ' and ' : ''}${clamps ? clamps + ' OP_MIN clamps' : ''}`;
  if (fetchNotRoll) v.push({ level: 'critical', code: 'R2', title: 'A dummy-signature fetch is not OP_ROLL', detail: 'A copy leaves the signature in place, so one revealed preimage can be counted again.' });
  else if (pickBad.length) v.push({ level: 'critical', code: 'R2', title: `OP_PICK outside the bound pick form (${picks}×)`, detail: pickBad.join('; ') + '.' });
  else if (!hasDepth && !clamps) v.push({ level: 'warn', code: 'R2', title: 'Selections are unbounded', detail: 'No OP_DEPTH guard and no OP_MIN clamp: a witness-chosen index can reach past the table.' });
  else if (picks) v.push({ level: 'ok', code: 'R2', title: 'OP_ROLL fetches; OP_PICK only to copy a commitment it binds at once',
    detail: `Every dummy-signature fetch is OP_ROLL. Each of the ${picks} OP_PICKs sits in OP_DUP OP_PICK <const> OP_ROLL <rung> OP_EQUALVERIFY OP_ROLL: it copies a commitment that OP_EQUALVERIFY binds immediately, and the next OP_ROLL at the same index consumes the dummy signature directly under it. Every table dummy signature is immediately followed by its commitment, and none of the ${toks.filter(t => t.data?.length === 20).length} 20-byte pushes, nor the item under the table, parses as strict DER, so a re-selected commitment cannot hand OP_CHECKMULTISIG a signature. Indices bounded by ${bound}.` });
  else v.push({ level: 'ok', code: 'R2', title: 'OP_ROLL selections, bounded', detail: `No OP_PICK; indices bounded by ${bound}.` });
  // R4: hard-coded signatures' hashtype
  const hard = toks.filter(t => t.data && t.data.length >= 50 && isValidSignatureEncoding(t.data));
  const notAll = hard.filter(t => t.data![t.data!.length - 1] !== 0x01);
  if (hard.length) {
    v.push(notAll.length
      ? { level: 'warn', code: 'R4', title: 'A hard-coded signature is not SIGHASH_ALL', detail: `${notAll.length} of ${hard.length} hard-coded signatures end in a hashtype other than 0x01. That byte, the sighash flag, sets the SIGHASH mode; a SINGLE-class byte is demonstrated theft.` }
      : { level: 'ok', code: 'R4', title: 'Hard-coded signatures are SIGHASH_ALL', detail: `${hard.length} hard-coded signature nonces, every one ending 0x01.` });
  }
  if (info.qsb) {
    const hts = [...new Set(info.qsb.rounds.flatMap(r => r.dummyHashtypes))];
    if (hts.includes(3)) v.push({ level: 'info', code: 'SINGLE-BUG', title: 'Dummy signatures rely on the SIGHASH_SINGLE bug',
      detail: 'The 9-byte dummy signatures end 0x03 (SIGHASH_SINGLE). When the input index is past the last output, legacy SignatureHash returns the constant 1, so a signature with tiny r and s verifies. The spending transaction must keep that shape (QSB used 2 inputs, 1 output, spending input 1).' });
  }
  // NULLFAIL dependence
  if (tm?.config.nullfail_dependence && tm.template.real_puzzles) {
    v.push({ level: 'info', code: 'NULLFAIL', title: 'Depends on NULLFAIL staying a relay policy rule',
      detail: 'Puzzle stages ignore the result of an OP_CHECKSIG whose signature is the puzzle digest. If NULLFAIL ever became consensus, a non-empty failing signature would abort and this script would become unspendable. No proposal to make NULLFAIL consensus exists; the soft-fork notes track it.' });
  }
  // C0
  const ops = tm?.template.model_ops ?? info.staticOps;
  v.push({ level: ops > 201 || script.length > 10_000 ? 'critical' : 'ok', code: 'C0', title: 'Consensus caps',
    detail: `${script.length.toLocaleString('en-US')}/10,000 bytes, ${ops}/201 opcodes${tm ? ` (including the CHECKMULTISIG key surcharge), peak stack ${tm.template.peak_stack}/1,000` : ' counted statically (CHECKMULTISIG adds one per key at run time)'}.` });
  v.push({ level: 'info', code: 'O4', title: 'Breaks relay policy: funding and spending are miner-direct',
    detail: 'Both transactions follow every consensus rule. They break relay policy rules (a bare multi-kilobyte scriptPubKey is not a template ordinary nodes forward), so both go straight to a miner instead of over the peer-to-peer network. That is also why they cannot be pinned or replacement-cycled.' });
  return v;
}

/** A script number from a push token (OP_0, OP_1..OP_16, or up to 4 data bytes), or null. */
function constNum(t: Token): bigint | null {
  if (t.op === OP.OP_0) return 0n;
  if (t.op >= OP.OP_1 && t.op <= OP.OP_16) return BigInt(t.op - 0x50);
  if (!t.data || t.data.length > 4) return null;
  try { return decodeNum(t.data, false); } catch { return null; }
}

/** Tokens from toks[i] that form one HORS rung (OP_RIPEMD160, or OP_SHA256^k OP_HASH160), or 0. */
function rungLen(toks: Token[], i: number): number {
  if (toks[i]?.op === OP.OP_RIPEMD160) return 1;
  let k = i;
  while (toks[k]?.op === OP.OP_SHA256) k++;
  return toks[k]?.op === OP.OP_HASH160 ? k - i + 1 : 0;
}

/**
 * Everything that would make an OP_PICK in this script unsound (pqb rules.py `_pick_problems`).
 * The admissible form is  OP_DUP OP_PICK <const> OP_ROLL <rung> OP_EQUALVERIFY OP_ROLL : the PICK
 * copies a commitment EQUALVERIFY binds at once, and the final ROLL at the same (DUPed) index
 * consumes the item one deeper, the dummy signature directly under it. Sound only if every table
 * dummy signature is immediately followed by its commitment and nothing a re-selected commitment
 * could hand to CHECKMULTISIG instead (a 20-byte push, or the item under the table) is strict DER.
 * `dummies` are token indices of the table's dummy signatures, from the generator's roles.
 */
export function pickProblems(toks: Token[], dummies: number[]): string[] {
  const bad: string[] = [];
  const picks = toks.flatMap((t, i) => t.op === OP.OP_PICK ? [i] : []);
  for (const i of picks) {
    let ok = i >= 1 && toks[i - 1].op === OP.OP_DUP && i + 2 < toks.length && constNum(toks[i + 1]) !== null && toks[i + 2].op === OP.OP_ROLL;
    if (ok) {
      const rl = rungLen(toks, i + 3), j = i + 3 + rl;
      ok = rl > 0 && j + 1 < toks.length && toks[j].op === OP.OP_EQUALVERIFY && toks[j + 1].op === OP.OP_ROLL;
    }
    if (!ok) bad.push(`OP_PICK at byte ${toks[i].off} is not OP_DUP OP_PICK <const> OP_ROLL <rung> OP_EQUALVERIFY OP_ROLL. Anywhere else OP_PICK copies rather than consumes, so a forger can name one index t times and reach 2^t deletion sets from one revealed preimage`);
  }
  if (!picks.length) return bad;
  if (!dummies.length) { bad.push('the script has OP_PICK selections but no recognised table of dummy signatures'); return bad; }
  for (const i of dummies) {
    if (toks[i + 1]?.data?.length !== 20) {
      bad.push(`the table dummy signature at byte ${toks[i].off} is not immediately followed by a 20-byte commitment, so the OP_ROLL after an OP_PICK does not consume the signature under the commitment it bound`);
      break;
    }
  }
  const first = Math.min(...dummies);
  const under = first > 0 ? pushValue(toks[first - 1]) : null;
  if (!under) bad.push('the item directly under the table is not a script constant, so nothing proves it is not strict DER');
  else if (isValidSignatureEncoding(under)) bad.push(`the item directly under the table (byte ${toks[first - 1].off}) parses as strict DER`);
  const der20 = toks.filter(t => t.data?.length === 20 && isValidSignatureEncoding(t.data));
  if (der20.length) bad.push(`${der20.length} 20-byte push(es) parse as strict DER (byte ${der20.slice(0, 4).map(t => t.off).join(', ')}): after a re-selected commitment, OP_CHECKMULTISIG would take one as a signature, and nFound == t would no longer prove t distinct openings`);
  return bad;
}
