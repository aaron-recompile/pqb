// The post-quantum index: one JSON document per network listing every post-quantum lock funded
// and spent from a start height on. extend() scans blocks through any mempool.space-compatible
// API, one raw block per height. It runs in the Node CLI (npm run index), the Worker's cron
// (into KV) and the regtest bridge.
//
// Newest first: each run catches up with the tip, then works down through unscanned history.
// The order can't cause a miss: when a funding is found, its spends are looked up directly.

import type { Api } from '../app/api.ts';
import { fromHex } from '../lib/bytes.ts';
import { classifyLock } from '../pq/classify.ts';
import type { Found } from '../pq/scan.ts';
import { scanBlock } from '../pq/scan.ts';
import { SCHEME } from '../pq/brand.ts';

/**
 * Where scanning starts. Mainnet: block 949,973, the first known post-quantum transaction
 * (StarkWare's QSB dry run, May 2026). testnet4: 2026-03-30, a day before the QSB paper.
 */
export const START: Record<string, number> = { mainnet: 949_973, testnet4: 128_011 };

/**
 * Confirmations before a block is indexed. One, like other explorers: a reorg can leave a stale
 * row, but every page re-checks its transaction against the chain anyway.
 */
export const CONFIRMATIONS = 1;

/** Blocks downloaded ahead of the one being scanned: enough to hide latency, few enough to stay polite. */
const PREFETCH = 2;

/**
 * At least this long per block. Public APIs rate-limit bulk raw-block downloads (both mempool.space
 * and Blockstream blocked a faster backfill), so a backfill goes at a steady trickle.
 */
export const PACE_MS = 1500;

export interface Range { from: number; to: number }

export interface IndexFile {
  network: string;
  start: number;
  /** heights scanned so far, merged and sorted */
  scanned: Range[];
  updated: number;          // unix seconds
  found: Found[];
}

export function emptyIndex(network: string): IndexFile {
  return { network, start: START[network] ?? 0, scanned: [], updated: 0, found: [] };
}

function merge(rs: Range[]): Range[] {
  const out: Range[] = [];
  for (const r of [...rs].sort((a, b) => a.from - b.from)) {
    const l = out[out.length - 1];
    if (l && r.from <= l.to + 1) l.to = Math.max(l.to, r.to); else out.push({ ...r });
  }
  return out;
}

/** Old scheme names, read as today's. */
const LEGACY_LABELS = new Map([['P2HORS', SCHEME.name], ['QSB (StarkWare)', 'QSB']]);

/** Accept an index written by any version (older ones had indexedTo instead of ranges). */
export function normalise(network: string, v: unknown): IndexFile {
  const e = emptyIndex(network);
  if (!v || typeof v !== 'object') return e;
  const o = v as Partial<IndexFile> & { indexedTo?: number };
  const found = (Array.isArray(o.found) ? o.found.filter(f => typeof f?.txid === 'string' && /^[0-9a-f]{64}$/.test(f.txid)) : [])
    .map(f => (f.label && LEGACY_LABELS.has(f.label) ? { ...f, label: LEGACY_LABELS.get(f.label)! } : f));
  const rs = (Array.isArray(o.scanned) ? o.scanned : []).filter(r => Number.isInteger(r?.from) && Number.isInteger(r?.to) && r.from <= r.to);
  if (typeof o.indexedTo === 'number' && o.indexedTo >= e.start) rs.push({ from: e.start, to: o.indexedTo });
  return { network, start: e.start, scanned: merge(rs.map(r => ({ from: Math.max(r.from, e.start), to: r.to })).filter(r => r.from <= r.to)), updated: o.updated ?? 0, found };
}

export const isScanned = (idx: IndexFile, h: number) => idx.scanned.some(r => h >= r.from && h <= r.to);

/**
 * What the index covers. `backfilling`: the oldest range hasn't reached `start`. `missing` without
 * a backfill: routine holes under the tip, left because the newest block goes first.
 */
export function coverage(idx: IndexFile): { top: number | null; from: number | null; complete: boolean; share: number; missing: number; backfilling: boolean } {
  const top = idx.scanned[idx.scanned.length - 1];
  if (!top) return { top: null, from: null, complete: false, share: 0, missing: 0, backfilling: false };
  const span = top.to - idx.start + 1;
  // clipped to [start, top]: a start that has since moved up would otherwise count heights twice
  const n = idx.scanned.reduce((a, r) => a + Math.max(0, Math.min(r.to, top.to) - Math.max(r.from, idx.start) + 1), 0);
  return { top: top.to, from: top.from, complete: n >= span, share: n / span, missing: Math.max(0, span - n), backfilling: idx.scanned[0].from > idx.start };
}

/** The highest height in [start, target] not yet scanned, or null when everything is. */
function nextHeight(idx: IndexFile, target: number): number | null {
  let h = target;
  for (let i = idx.scanned.length - 1; i >= 0 && h >= idx.start; i--) {
    const r = idx.scanned[i];
    if (h > r.to) return h;
    if (h >= r.from) h = r.from - 1;
  }
  return h >= idx.start ? h : null;
}

const key = (f: Found) => `${f.txid}:${f.role}:${f.vout ?? ''}:${f.vin ?? ''}`;

/**
 * Scan unscanned blocks, newest first, in place. Stops when everything from start to the
 * confirmed tip is scanned, after maxBlocks, or once `deadline` (ms since epoch) passes. Returns
 * how many blocks it scanned.
 */
export async function extend(api: Api, idx: IndexFile, opts: { maxBlocks?: number; deadline?: number; confirmations?: number; prefetch?: number; paceMs?: number; log?: (s: string) => void } = {}): Promise<number> {
  const { maxBlocks = Infinity, deadline = Infinity, confirmations = CONFIRMATIONS, prefetch = PREFETCH, paceMs = PACE_MS, log } = opts;
  const target = (await api.tipHeight()) - (confirmations - 1);
  const have = new Set(idx.found.map(key));
  const add = (f: Found) => { if (!have.has(key(f))) { idx.found.push(f); have.add(key(f)); log?.(`${f.height}  ${f.role.padEnd(7)} ${f.txid}  ${f.label ?? ''}`); } };
  // known lock outpoints: a spend of an indexed lock is caught without looking up its prevout
  const locks = new Map<string, { lockId: string; label: string; value?: number }>();
  for (const f of idx.found) if (f.role === 'funding' && f.lockId && f.label) locks.set(`${f.txid}:${f.vout}`, { lockId: f.lockId, label: f.label, value: f.value });

  // raw blocks take seconds each to download, so fetch the next few while scanning this one
  const ahead = new Map<number, Promise<Uint8Array>>();
  const fetchBlock = (h: number) => { if (!ahead.has(h)) { const p = api.blockHash(h).then(x => api.blockRaw(x)); p.catch(() => {}); ahead.set(h, p); } return ahead.get(h)!; };
  let n = 0;
  for (let h = nextHeight(idx, target); h !== null && n < maxBlocks && Date.now() < deadline; h = nextHeight(idx, target)) {
    const began = Date.now();
    for (let k = 1; k < prefetch && h - k >= idx.start && !isScanned(idx, h - k); k++) fetchBlock(h - k);
    const raw = await fetchBlock(h);
    ahead.delete(h);
    const s = scanBlock(raw, h, locks);
    // a spend of a lock the index hasn't seen funded (yet): confirm it by its prevout
    for (const c of s.candidates) {
      const p = (await api.tx(c.txid)).vin[c.vin]?.prevout;
      const lock = p && classifyLock(fromHex(p.scriptpubkey));
      if (lock) s.found.push({ txid: c.txid, role: 'spend', vin: c.vin, lockId: lock.id, label: lock.label, value: p!.value, height: h, time: s.time });
    }
    for (const f of s.found) {
      add(f);
      if (f.role !== 'funding' || !f.lockId || !f.label) continue;
      locks.set(`${f.txid}:${f.vout}`, { lockId: f.lockId, label: f.label, value: f.value });
      // its spend may be in a block already scanned (newer blocks go first): ask directly
      const o = (await api.outspends(f.txid))[f.vout!];
      if (o?.spent && o.txid && o.status?.confirmed && o.status.block_height !== undefined && o.status.block_height <= target) {
        add({ txid: o.txid, role: 'spend', vin: o.vin, lockId: f.lockId, label: f.label, value: f.value, height: o.status.block_height, time: o.status.block_time ?? 0 });
      }
    }
    idx.scanned = merge([...idx.scanned, { from: h, to: h }]);
    n++;
    const wait = paceMs - (Date.now() - began);
    if (wait > 0) await new Promise(r => setTimeout(r, wait));
  }
  idx.found.sort((a, b) => a.height - b.height);
  idx.updated = Math.floor(Date.now() / 1000);
  return n;
}
