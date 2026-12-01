// Real grind candidates, for the "Watch the spend" replay: pinning and rounds.
//
// The pinning stage hashes the spending transaction, recovers a public key from a signature the
// script fixes, and requires SHA-256 of that key to read as a DER signature. The spender's only
// freedom is the transaction itself: nLockTime and the lock input's nSequence. So a candidate is
// just the transaction with other values there, run through the same hash, recovery and SHA-256.
// setup() checks that the real values reproduce the real key and digest; if they do not, there
// is no grind to show and the replay shows only the recorded result.

import type { Bytes } from '../lib/bytes.ts';
import { toHex } from '../lib/bytes.ts';
import { sha256 } from '../lib/hash.ts';
import { P, encodePubKey, parsePubKey, recover } from '../lib/secp256k1.ts';
import { splitDer } from '../btc/der.ts';
import { findAndDelete, legacySighash } from '../btc/sighash.ts';
import { pushBytes, tokenize } from '../btc/script.ts';
import { tokenRoles } from './analyze.ts';
import type { SpendAnalysis } from './analyze.ts';

export interface PinningGrind {
  locktime: number;
  sequence: number;
  /** The puzzle digest this transaction would have with these two values. */
  digest(locktime: number, sequence: number): Bytes;
  /** The whole chain for these values: the transaction hash, the key recovered from it, the digest. */
  trial(locktime: number, sequence: number): Trial;
}

export interface Trial { sighash: Bytes; key: Bytes; digest: Bytes }

export function pinningGrind(a: SpendAnalysis): PinningGrind | null {
  const st = a.stages.filter(s => s.name === 'pinning');
  const check = st.find(s => s.kind === 'CHECKSIG' && !s.puzzle && s.sig && s.code && s.key && s.sighash);
  const puz = st.find(s => s.puzzle);
  if (!check || !puz?.puzzle) return null;
  const sig = check.sig!, code = check.code!, key = check.key!, hashType = check.hashType;
  const d = splitDer(sig), pk = parsePubKey(key);
  if (!d || !pk?.point) return null;
  // which of the recoverable keys the spender used, so every candidate picks the same one
  const real = recover(d.r, d.s, check.sighash!);
  const i = real.findIndex(c => c.point.x === pk.point!.x);
  if (i < 0) return null;
  const negate = real[i].point.y !== pk.point.y;
  const { tx, nIn } = a;
  const trial = (locktime: number, sequence: number): Trial => {
    const t = { ...tx, locktime, vin: tx.vin.map((v, k) => (k === nIn ? { ...v, sequence } : v)) };
    const sighash = legacySighash(t, nIn, code, hashType);
    const c = recover(d.r, d.s, sighash)[i];
    if (!c) return { sighash, key: new Uint8Array(33), digest: new Uint8Array(32) };
    const key = encodePubKey(negate ? { x: c.point.x, y: P - c.point.y } : c.point, pk.form);
    return { sighash, key, digest: sha256(key) };
  };
  const digest = (locktime: number, sequence: number) => trial(locktime, sequence).digest;
  const g: PinningGrind = { locktime: tx.locktime, sequence: tx.vin[nIn].sequence, digest, trial };
  return toHex(digest(g.locktime, g.sequence)) === toHex(puz.puzzle.digest) ? g : null;
}

// ── rounds ─────────────────────────────────────────────────────────────────────────────────────
//
// A round's CHECKMULTISIG hashes the locking script after FindAndDelete has cut out every
// signature it was given: the dummy signatures of the chosen entries (and any hard-coded ones).
// One of its checks is over SIGHASH_ALL; the key recovered for that check hashes (SHA-256) to
// the round's puzzle digest. A candidate is the same transaction with other entries chosen:
// their dummy signatures cut instead, the script hashed, the key recovered, SHA-256'd.
// setup verifies the real choice reproduces both the real scriptCode and the real digest.

export interface RoundGrind {
  chosen: number[];              // the entries the spend chose, in stack order
  entries: number[];             // every entry in this round's table
  digest(choice: number[]): Bytes;
  trial(choice: number[]): Trial;
}

export function roundGrind(a: SpendAnalysis, name: string): RoundGrind | null {
  const m = /^round (\d+)$/.exec(name);
  if (!m) return null;
  const st = a.stages.filter(s => s.name === name);
  const cms = st.find(s => s.kind === 'CHECKMULTISIG'), puz = st.find(s => s.puzzle);
  if (!cms?.sigs || !cms.checks || !cms.code || !puz?.puzzle) return null;
  const d0 = toHex(puz.puzzle.digest);
  const check = cms.checks.find(c => c.sighash && toHex(sha256(c.key)) === d0);
  if (!check?.sighash) return null;
  // this round's dummy signatures: table entry -> the literal in the script
  const toks = tokenize(a.script);
  const { role, slot, ctx } = tokenRoles(a.lock, toks);
  const dummy = new Map<number, Bytes>();
  toks.forEach((t, i) => {
    if (!t.data) return;
    // QSB: each round has its own table (both number their entries from 0); PQB: one shared table
    const k = a.lock.qsb ? (ctx[i] === `round ${m[1]} table` ? /^dummy signature (\d+)$/.exec(role[i]) : null) : /^D_(\d+)$/.exec(slot[i]);
    if (k) dummy.set(Number(k[1]), t.data);
  });
  const byHex = new Map([...dummy].map(([k, b]) => [toHex(b), k]));
  const slots = cms.sigs.map(sg => byHex.get(toHex(sg)));
  const chosen = slots.filter((x): x is number => x !== undefined);
  if (!chosen.length) return null;
  const codeFor = (choice: number[]) => {
    let j = 0, code = a.script;
    cms.sigs!.forEach((sg, i) => { const lit = slots[i] !== undefined ? dummy.get(choice[j++])! : sg; code = findAndDelete(code, pushBytes(lit)).script; });
    return code;
  };
  const d = splitDer(check.sig), pk = parsePubKey(check.key);
  if (!d || !pk?.point) return null;
  const real = recover(d.r, d.s, check.sighash);
  const i = real.findIndex(c => c.point.x === pk.point!.x);
  if (i < 0) return null;
  const negate = real[i].point.y !== pk.point.y;
  const trial = (choice: number[]): Trial => {
    const sighash = legacySighash(a.tx, a.nIn, codeFor(choice), check.hashType);
    const c = recover(d.r, d.s, sighash)[i];
    if (!c) return { sighash, key: new Uint8Array(33), digest: new Uint8Array(32) };
    const key = encodePubKey(negate ? { x: c.point.x, y: P - c.point.y } : c.point, pk.form);
    return { sighash, key, digest: sha256(key) };
  };
  const digest = (choice: number[]) => trial(choice).digest;
  if (toHex(codeFor(chosen)) !== toHex(cms.code) || toHex(digest(chosen)) !== d0) return null;
  return { chosen, entries: [...dummy.keys()].sort((x, y) => x - y), digest, trial };
}
