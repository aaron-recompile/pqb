// Which of a lock's one-time secrets are public, and which transaction published them.
//
// A lock commits to a table of hashed secrets, and (for PQB) a small menu per stage. Spending it
// opens a few of them: the spend pushes a preimage and the script hashes it back to its
// commitment. Everything still closed is what stops anyone from writing a second spend, so
// "which entries are open" is the one number that says how much of a lock's security is left.
//
// Both halves are read off the chain, not off the configuration: the entries come from the
// script's own commitment pushes, and the openings from each spend's execution trace (by the
// byte offset of the commitment it matched, so no name parsing is involved).
//
// PQB shares one table between its two rounds at two depths: round 1 publishes the deeper
// secret, whose SHA-256 is what round 2 would need, and round 2 publishes that upper one. So an
// entry can be open all the way down or only one level up; `steps` says which.

import type { Bytes } from '../lib/bytes.ts';
import { tokenize } from '../btc/script.ts';
import { tokenRoles } from './analyze.ts';
import type { SpendAnalysis } from './analyze.ts';
import type { LockInfo } from './classify.ts';

/** Hash steps an opcode is worth: HASH160 is RIPEMD160(SHA256(x)), so it is two. */
const STEPS: Record<string, number> = { OP_HASH160: 2, OP_HASH256: 2 };
const chainSteps = (hashes: string[]): number => hashes.reduce((n, h) => n + (STEPS[h] ?? 1), 0);

export interface Reveal {
  /** the spends that published it; more than one means the lock was spent twice */
  txids: string[];
  /** the deepest stage that opened it ('pinning', 'round 1', …) */
  stage: string;
  /** hash steps from the published secret to the commitment: deeper is more exposed */
  steps: number;
  /** the opcodes the script applied to get from the preimage back to the commitment */
  hashes: string[];
  preimage: Bytes;
}

export interface SecretGroup {
  key: string;
  label: string;
  kind: 'table' | 'menu';
  /** how many entries the script commits to */
  n: number;
  /** entry index → the hash the script commits to, and where it sits in the script */
  commit: Map<number, { off: number; hash: Bytes }>;
  /** entry index → what is public about it */
  open: Map<number, Reveal>;
  /** the depths this group has been opened at, deepest first */
  depths: number[];
}

const cap = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);

/** "round 1 table" → "Round 1 table"; the PQB table carries no round of its own. */
function tableLabel(ctx: string): { key: string; label: string } {
  const m = /round (\d+)/.exec(ctx);
  return m ? { key: `table:${m[1]}`, label: `Round ${m[1]} table` } : { key: 'table', label: 'One-time table' };
}

/** "MC_3" is the pinning menu; "MC0_3" is round 1's (the research data counts rounds from 0). */
function menuLabel(round: string): { key: string; label: string } {
  return round === '' ? { key: 'menu:pin', label: 'Pinning menu' } : { key: `menu:${round}`, label: `Round ${Number(round) + 1} menu` };
}

/**
 * Every hash commitment in the locking script, grouped, with the openings each spend published
 * written into it. `spends` is every spend of this lock the explorer has (normally one).
 */
export function secretGroups(lock: LockInfo, script: Bytes, spends: { txid: string; a: SpendAnalysis }[]): SecretGroup[] {
  const toks = tokenize(script);
  const { ctx, slot } = tokenRoles(lock, toks);
  const groups = new Map<string, SecretGroup>();
  const at = new Map<number, { g: SecretGroup; k: number }>();   // commitment byte offset → entry
  const put = (key: string, label: string, kind: 'table' | 'menu', k: number, off: number, hash: Bytes) => {
    let g = groups.get(key);
    if (!g) { g = { key, label, kind, n: 0, commit: new Map(), open: new Map(), depths: [] }; groups.set(key, g); }
    g.n = Math.max(g.n, k + 1);
    g.commit.set(k, { off, hash });
    at.set(off, { g, k });
  };
  toks.forEach((t, i) => {
    const s = slot[i];
    if (!t.data) return;
    let m = /^C_(\d+)$/.exec(s);
    if (m) { const { key, label } = tableLabel(ctx[i] || ''); put(key, label, 'table', Number(m[1]), t.off, t.data); return; }
    m = /^MC(\d*)_(\d+)$/.exec(s);
    if (m) { const { key, label } = menuLabel(m[1]); put(key, label, 'menu', Number(m[2]), t.off, t.data); }
  });
  for (const { txid, a } of spends) {
    for (const o of a.openings) {
      const e = at.get(o.commitmentOff);
      if (!e) continue;
      const steps = chainSteps(o.hashes);
      const prev = e.g.open.get(e.k);
      if (!prev) { e.g.open.set(e.k, { txids: [txid], stage: o.stage, steps, hashes: o.hashes, preimage: o.preimage }); continue; }
      if (!prev.txids.includes(txid)) prev.txids.push(txid);
      // keep the deepest reveal: it is the one that exposes the most of the entry's chain
      if (steps > prev.steps) { prev.steps = steps; prev.stage = o.stage; prev.hashes = o.hashes; prev.preimage = o.preimage; }
    }
  }
  for (const g of groups.values()) g.depths = [...new Set([...g.open.values()].map(r => r.steps))].sort((a, b) => b - a);
  return [...groups.values()];
}

/** Totals across every group: how many secrets the lock holds, and how many are public. */
export function secretTally(gs: SecretGroup[]): { n: number; open: number; reused: boolean } {
  let n = 0, open = 0, reused = false;
  for (const g of gs) {
    n += g.n;
    open += g.open.size;
    for (const r of g.open.values()) if (r.txids.length > 1) reused = true;
  }
  return { n, open, reused };
}

/** The stage names that opened anything, in the order the script runs them. */
export const openStages = (gs: SecretGroup[]): string[] =>
  [...new Set(gs.flatMap(g => [...g.open.values()].map(r => r.stage)))].map(cap);
