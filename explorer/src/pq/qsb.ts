// StarkWare's QSB (Levy, "Quantum-Safe Bitcoin Transactions Without Softforks", 2026) decoded
// from raw bytes. There is no generator manifest for a QSB script, so this recognises its
// structure: a pinning puzzle, then per round a table of HASH160 commitments, a table of 9-byte
// dummy signatures, a hard-coded round signature, the selections, the puzzle and a CHECKMULTISIG.

import type { Bytes } from '../lib/bytes.ts';
import { OP, tokenize } from '../btc/script.ts';
import type { Token } from '../btc/script.ts';
import { isValidSignatureEncoding } from '../btc/der.ts';

export interface QsbRound {
  r: number;
  n: number;
  commitStart: number;     // token index of the first commitment
  dummyStart: number;      // token index of the first dummy signature
  sigNonceIndex: number;   // token index of the hard-coded round signature
  signed: number;          // selections that open a HORS commitment
  bonus: number;           // selections that only feed FindAndDelete (skip the hash check)
  endIndex: number;        // token index of the CHECKMULTISIG(VERIFY)
  endsVerify: boolean;
  dummyHashtypes: number[];
}

export interface QsbLayout {
  pinHash: 'SHA256' | 'RIPEMD160';
  rounds: QsbRound[];
  roles: string[];
  ctx: string[];
  /** structural group per token: qsb:pin, qsb:signed#k, qsb:bonus#k, qsb:puzzle, qsb:cms, … */
  group: string[];
  /** table index for commitment / dummy tokens, by token index */
  entry: Map<number, { kind: 'commitment' | 'dummy'; round: number; k: number }>;
}

const isData = (x: Token) => x.op <= OP.OP_16;
const isPushLen = (t: Token | undefined, len?: number) => !!t && t.data !== undefined && t.op !== 0 && (len === undefined || t.data.length === len);

export function decodeQsb(script: Bytes): QsbLayout | null {
  const t = tokenize(script);
  if (t.length < 50 || t.some(x => x.truncated)) return null;
  // Pinning: <sig_nonce> OVER CHECKSIGVERIFY (SHA256|RIPEMD160) SWAP CHECKSIGVERIFY
  if (!isPushLen(t[0]) || !isValidSignatureEncoding(t[0].data!)) return null;
  if (t[1].op !== OP.OP_OVER || t[2].op !== OP.OP_CHECKSIGVERIFY) return null;
  if (t[3].op !== OP.OP_SHA256 && t[3].op !== OP.OP_RIPEMD160) return null;
  if (t[4].op !== OP.OP_SWAP || t[5].op !== OP.OP_CHECKSIGVERIFY) return null;

  const roles: string[] = new Array(t.length).fill('');
  const ctx: string[] = new Array(t.length).fill('');
  const entry = new Map<number, { kind: 'commitment' | 'dummy'; round: number; k: number }>();
  const group: string[] = new Array(t.length).fill('');
  for (let i = 0; i < 6; i++) group[i] = i < 3 ? 'qsb:pin' : 'qsb:pinpuzzle';
  const pinHash = t[3].op === OP.OP_SHA256 ? 'SHA256' : 'RIPEMD160';
  const pinRoles = ['pinning sig_nonce (hard-coded)', 'pin: copy key_nonce', 'pin: key_nonce := Recover(sig_nonce, z)',
    `pin puzzle: hash key_nonce (${pinHash})`, 'pin puzzle: bring key_puzzle up', 'pin puzzle: digest must be valid DER'];
  for (let i = 0; i < 6; i++) { roles[i] = pinRoles[i]; ctx[i] = 'pinning'; }

  const rounds: QsbRound[] = [];
  let i = 6;
  while (i < t.length) {
    const r = rounds.length + 1;              // rounds are counted from 1, as people count them
    const cs = i;
    while (isPushLen(t[i], 20)) i++;
    const n = i - cs;
    if (n < 16) return null;
    const ds = i;
    while (isPushLen(t[i], 9)) i++;
    if (i - ds !== n) return null;
    if (t[i]?.op !== OP.OP_0) return null;
    const dummyIdx = i++;
    if (!isPushLen(t[i]) || !isValidSignatureEncoding(t[i].data!)) return null;
    const sn = i++;
    for (let k = 0; k < n; k++) {
      roles[cs + k] = `commitment ${k}`; ctx[cs + k] = `round ${r} table`;
      entry.set(cs + k, { kind: 'commitment', round: r, k });
      roles[ds + k] = `dummy signature ${k}`; ctx[ds + k] = `round ${r} table`;
      entry.set(ds + k, { kind: 'dummy', round: r, k });
    }
    for (let k = cs; k < dummyIdx; k++) group[k] = 'qsb:table';
    roles[dummyIdx] = 'CHECKMULTISIG NULLDUMMY placeholder'; ctx[dummyIdx] = `round ${r}`;
    group[dummyIdx] = 'qsb:nulldummy';
    roles[sn] = `round ${r} sig_nonce (hard-coded)`; ctx[sn] = `round ${r}`;
    group[sn] = 'qsb:roundsig';
    let signed = 0, bonus = 0;
    const bodyStart = i;
    while (i < t.length && t[i].op !== OP.OP_CHECKMULTISIG && t[i].op !== OP.OP_CHECKMULTISIGVERIFY) i++;
    if (i >= t.length) return null;
    for (let j = bodyStart; j <= i; j++) {
      ctx[j] = `round ${r}`;
      const op = t[j].op;
      if (op === OP.OP_HASH160) { roles[j] = 'hash secret'; signed++; }
      else if (op === OP.OP_EQUALVERIFY) roles[j] = 'bind secret to commitment';
      else if (op === OP.OP_MIN) roles[j] = 'clamp index (OP_MIN)';
      else if (op === OP.OP_ADD) roles[j] = 'offset from commitment to its dummy signature';
      else if (op === OP.OP_DUP) roles[j] = 'copy';
      else if (op === OP.OP_ROLL) roles[j] = 'fetch (OP_ROLL)';
      else if (op === OP.OP_SHA256 || op === OP.OP_RIPEMD160) roles[j] = 'puzzle: hash key_nonce';
      else if (op === OP.OP_CHECKSIGVERIFY) roles[j] = 'puzzle: digest must be valid DER';
      else if (op === OP.OP_CHECKMULTISIG) roles[j] = `round ${r} CHECKMULTISIG, result left on the stack`;
      else if (op === OP.OP_CHECKMULTISIGVERIFY) roles[j] = `round ${r} CHECKMULTISIGVERIFY`;
      else if (op >= OP.OP_1 && op <= OP.OP_16) roles[j] = 'count / depth constant';
      else if (isPushLen(t[j])) roles[j] = 'depth constant';
    }
    // Groups: signed selections (13 tokens), bonus selections (5), the puzzle, then the multisig.
    const opsAt = (j: number, n: number) => t.slice(j, j + n).map(x => (isData(x) ? 'P' : x.op));
    const SIGNED = ['P', OP.OP_ROLL, 'P', OP.OP_MIN, OP.OP_DUP, 'P', OP.OP_ADD, OP.OP_ROLL, 'P', OP.OP_ROLL, OP.OP_HASH160, OP.OP_EQUALVERIFY, OP.OP_ROLL];
    const BONUS = ['P', OP.OP_ROLL, 'P', OP.OP_MIN, OP.OP_ROLL];
    const same = (a: unknown[], b: unknown[]) => a.length === b.length && a.every((x, k) => x === b[k]);
    let j = bodyStart, ns = 0, nb = 0;
    while (j < i) {
      if (same(opsAt(j, 13), SIGNED)) { for (let k = j; k < j + 13; k++) group[k] = `qsb:signed#${r}.${ns}`; ns++; j += 13; continue; }
      if (same(opsAt(j, 5), BONUS)) { for (let k = j; k < j + 5; k++) group[k] = `qsb:bonus#${r}.${nb}`; nb++; j += 5; continue; }
      break;
    }
    const csv = t.findIndex((x, k) => k >= j && k < i && x.op === OP.OP_CHECKSIGVERIFY);
    const pEnd = csv >= 0 ? csv : j - 1;
    for (let k = j; k <= pEnd; k++) group[k] = 'qsb:puzzle';
    for (let k = pEnd + 1; k <= i; k++) group[k] = 'qsb:cms';
    // Selections: every OP_MIN clamps one index. Signed ones also hash; the rest are bonus.
    const clamps = t.slice(bodyStart, i).filter(x => x.op === OP.OP_MIN).length;
    bonus = Math.max(0, clamps - signed);
    const dummyHashtypes = [...new Set(t.slice(ds, ds + n).map(x => x.data![x.data!.length - 1]))];
    rounds.push({ r, n, commitStart: cs, dummyStart: ds, sigNonceIndex: sn, signed, bonus, endIndex: i, endsVerify: t[i].op === OP.OP_CHECKMULTISIGVERIFY, dummyHashtypes });
    i++;
  }
  if (!rounds.length) return null;
  return { pinHash, rounds, roles, ctx, entry, group };
}

/**
 * Security of a QSB lock, in Grover bits. The mainnet deployment ends round 1 in a plain
 * OP_CHECKMULTISIG whose result is never read, so that round enforces nothing: about 2^74, or 37
 * Grover bits. With every round but the last ending in OP_CHECKMULTISIGVERIFY (the last one's result
 * is the script's final value) all rounds count, and Config A is the paper's 2^118, about 59.
 * Other parameter sets have no published figure here.
 */
export function qsbSecurity(q: QsbLayout): { value: string; sub: string; enforced: boolean } {
  const enforced = q.rounds.slice(0, -1).every(r => r.endsVerify);
  const configA = q.rounds.length === 2 && q.rounds.every(r => r.n === 150)
    && q.rounds[0].signed === 8 && q.rounds[1].signed === 7;
  if (!configA) return { value: 'unknown', sub: 'a QSB parameter set with no published figure', enforced };
  return enforced
    ? { value: '~59 bits', sub: 'Grover · every round enforced (the paper’s Config A figure)', enforced }
    : { value: '~37 bits', sub: 'Grover · as deployed: round 1 is never enforced', enforced };
}
