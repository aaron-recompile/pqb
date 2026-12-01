// Post-quantum activity on a network: the index (one JSON document per network, kept current by
// the Worker's cron; see src/pqindex/sync.ts), merged with the built-in seed of known txids and
// notes. The index only says where to look: every page re-checks the transactions themselves.

import type { Found } from '../pq/scan.ts';
import { KNOWN_TXS } from '../pq/known.ts';
import { SCHEME } from '../pq/brand.ts';
import { coverage, isScanned, normalise } from '../pqindex/sync.ts';
import type { Network } from './networks.ts';
import { healthUrl, indexUrl } from './networks.ts';

/** Labels saved by older versions ("pqb PQB") are shown under today's scheme name. */
export function displayLabel(label: string | undefined): string | undefined {
  if (!label) return label;
  if (new RegExp(`^pqb ${SCHEME.config}\\b`).test(label)) return SCHEME.name;
  if (/^pqb /.test(label)) return 'unsupported locking script';
  return label;
}

export type Entry = Found;

export interface PqIndex {
  entries: Entry[];          // newest first
  start: number;             // first height scanned
  top: number | null;        // newest height scanned
  from: number | null;       // every height from here to top is scanned
  complete: boolean;         // …and that reaches all the way back to start
  share: number;             // fraction of start..top scanned
  missing: number;           // unscanned heights between start and top
  backfilling: boolean;      // the oldest scanned range has not reached start yet
  scanned: (h: number) => boolean;
  updated: number;           // unix seconds; 0 if never
  available: boolean;        // false when the index could not be fetched
  /** why it could not be fetched, for the page to show; null when it was */
  reason: string | null;
  /** the indexer's own report on its last run; null when it has not reported one */
  health: IndexHealth | null;
}

/** One network's row from /index/health.json, written by the Worker's cron after every run. */
export interface IndexHealth { at: number; ok: boolean; scanned: number; ms: number; top: number | null; tip: number | null; behind: number | null; error?: string; /** consecutive failed runs; absent on rows written before it was recorded */ fails?: number }

/**
 * Blocks behind (or unscanned under the tip) before the site says so. A healthy index sits 0-1
 * back; 12 is about two hours.
 */
export const STALE_BLOCKS = 12;
/** Failed runs in a row before the site says so: one failure (a 429, a timeout) is routine. */
export const STALE_RUNS = 3;

/** A sentence for a stalled or failing indexer, or null when it is keeping up. */
export function indexTrouble(h: IndexHealth | null, missing = 0): string | null {
  if (!h) return null;
  // What actually matters is whether the index is current, so that is the first question.
  if (h.behind !== null && h.behind > STALE_BLOCKS) return `the index is ${h.behind} blocks behind the chain`;
  const fails = h.fails ?? (h.ok ? 0 : 1);
  if (fails >= STALE_RUNS) return `the indexer has failed ${fails} runs in a row${h.error ? `: ${h.error}` : ''}`;
  // a few skipped blocks are routine and say nothing; a backlog of them means the runs are losing
  if (missing > STALE_BLOCKS) return `${missing} blocks under the tip are still unscanned`;
  return null;
}

const cache = new Map<string, { at: number; v: PqIndex }>();
/** The last index that was read successfully, per network: what to show if a later read fails. */
const lastGood = new Map<string, PqIndex>();
/** One fetch per network at a time (main.ts starts it early; the page's call reuses it). */
const inflight = new Map<string, Promise<PqIndex>>();

export function loadIndex(net: Network): Promise<PqIndex> {
  const c = cache.get(net.id);
  if (c && Date.now() - c.at < 60_000) return Promise.resolve(c.v);
  const running = inflight.get(net.id);
  if (running) return running;
  const p = fetchIndex(net);
  inflight.set(net.id, p);
  // settled, not resolved: a failed fetch must not pin the network to a rejected promise
  p.then(() => {}, () => {}).then(() => { if (inflight.get(net.id) === p) inflight.delete(net.id); });
  return p;
}

async function fetchIndex(net: Network): Promise<PqIndex> {
  let raw: unknown = null, available = false, reason: string | null = null;
  const hUrl = healthUrl(net);
  const hReq = hUrl ? fetch(hUrl, { headers: { Accept: 'application/json' }, signal: AbortSignal.timeout(8_000) }).then(r => (r.ok ? r.json() : null)).catch(() => null) : Promise.resolve(null);
  // two tries before giving up
  for (let attempt = 0; attempt < 2 && !available; attempt++) try {
    if (attempt) await new Promise(r => setTimeout(r, 400));
    const r = await fetch(indexUrl(net), { headers: { Accept: 'application/json' }, signal: AbortSignal.timeout(8_000) });
    // The Worker never answers 403: it is a web filter between the visitor and the site.
    if (r.status === 403) reason = 'the index request was blocked (403), most likely by a web filter on your network: reload the page';
    else if (!r.ok) reason = `the index answered ${r.status}`;
    else {
      // A 200 that isn't JSON is the app shell: a routing fault, not an empty chain.
      const body = await r.text();
      try { raw = JSON.parse(body); available = true; }
      catch { reason = 'the index path returned the app, not an index: it is not being served'; }
    }
  } catch (e) {
    reason = e instanceof Error && e.name === 'TimeoutError' ? 'the index did not answer in time' : 'the index could not be reached';
  }
  if (available) reason = null;
  // On failure keep the last good index, and retry after 15 s rather than 60.
  const prev = lastGood.get(net.id);
  if (!available && prev) { cache.set(net.id, { at: Date.now() - 45_000, v: prev }); return prev; }
  const health = ((await hReq) as Record<string, IndexHealth> | null)?.[net.id] ?? null;
  const idx = normalise(net.id, raw);
  const out = new Map<string, Entry>();
  for (const f of idx.found) out.set(`${f.txid}:${f.role}`, { ...f, label: displayLabel(f.label) });
  for (const k of KNOWN_TXS.filter(k => k.network === net.id)) {
    const { network: _n, ...f } = k;
    out.set(`${f.txid}:${f.role}`, { ...out.get(`${f.txid}:${f.role}`), ...f });
  }
  const v: PqIndex = { entries: [...out.values()].sort((a, b) => (b.height || 0) - (a.height || 0)), start: idx.start, ...coverage(idx), scanned: (h: number) => isScanned(idx, h), updated: idx.updated, available, reason, health };
  cache.set(net.id, { at: Date.now(), v });
  if (available) lastGood.set(net.id, v);
  return v;
}
