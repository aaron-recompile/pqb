// Find post-quantum activity in a raw block. Shared by the browser ("scan this block") and the
// Node indexer. Outputs are classified directly. Inputs only carry a scriptSig, not the script
// they spend, so a spend is found two ways: it spends an output this scan (or the index) already
// knows is a lock, or its scriptSig has the family's shape and the caller confirms it by looking
// up the prevout.

import type { Bytes } from '../lib/bytes.ts';
import { isPushOnly, tokenize } from '../btc/script.ts';
import { parseBlock } from '../btc/tx.ts';
import type { Tx } from '../btc/tx.ts';
import { classifyLock } from './classify.ts';

export interface Found {
  txid: string;
  role: 'funding' | 'spend';
  vout?: number;           // funding: which output is the lock
  vin?: number;            // spend: which input spends it
  lockId?: string;         // sha256(scriptPubKey), when known
  label?: string;
  value?: number;
  height: number;
  time: number;
}

/** A scriptSig that looks like a FindAndDelete/HORS witness: large, push-only, many items. */
export function looksLikePqWitness(ss: Bytes): boolean {
  if (ss.length < 600) return false;
  if (!isPushOnly(ss)) return false;
  const items = tokenize(ss);
  const keys = items.filter(t => t.data && (t.data.length === 33 || t.data.length === 65)).length;
  const h20 = items.filter(t => t.data && (t.data.length === 20 || t.data.length === 32)).length;
  return items.length >= 30 && keys >= 4 && h20 >= 6;
}

export interface BlockScan {
  hash: string;
  height: number;
  time: number;
  txCount: number;
  found: Found[];
  /** spends whose prevout the caller must fetch to confirm */
  candidates: { txid: string; vin: number; prev: string; prevVout: number }[];
}

export function scanBlock(raw: Bytes, height: number, knownLocks?: Map<string, { lockId: string; label: string }>): BlockScan {
  const { header, txs } = parseBlock(raw);
  const found: Found[] = [];
  const candidates: BlockScan['candidates'] = [];
  const outpoints = new Map<string, { lockId: string; label: string }>(knownLocks ?? []);
  for (const tx of txs) scanTx(tx, height, header.time, outpoints, found, candidates);
  return { hash: header.hash, height, time: header.time, txCount: txs.length, found, candidates };
}

export function scanTx(tx: Tx, height: number, time: number, outpoints: Map<string, { lockId: string; label: string }>, found: Found[], candidates: BlockScan['candidates']): void {
  tx.vin.forEach((i, n) => {
    const key = `${i.txid}:${i.vout}`;
    const k = outpoints.get(key);
    if (k) found.push({ txid: tx.txid, role: 'spend', vin: n, lockId: k.lockId, label: k.label, height, time });
    else if (looksLikePqWitness(i.scriptSig)) candidates.push({ txid: tx.txid, vin: n, prev: i.txid, prevVout: i.vout });
  });
  tx.vout.forEach((o, n) => {
    const c = classifyLock(o.script);
    if (!c) return;
    found.push({ txid: tx.txid, role: 'funding', vout: n, lockId: c.id, label: c.label, value: Number(o.value), height, time });
    outpoints.set(`${tx.txid}:${n}`, { lockId: c.id, label: c.label });
  });
}
