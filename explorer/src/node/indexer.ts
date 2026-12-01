// Backfill or extend index/<network>.json from the command line, with the same extend() the
// Worker's cron runs (src/pqindex/sync.ts). Resumable: it always continues from where the file
// stops. Use it for the one-time backfill, then upload the file to the Worker's KV (see
// worker/README.md); the cron keeps it current from there.
//
//   npm run index -- --network mainnet [--blocks 500] [--ahead 2] [--pace 1500]
//   npm run index -- --network mainnet --api https://blockstream.info/api   (any Esplora)
//   npm run index -- --network regtest --api http://127.0.0.1:8999/api

import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Api } from '../app/api.ts';
import { DEFAULT_NETWORKS, validApiUrl } from '../app/networks.ts';
import { coverage, extend, normalise } from '../pqindex/sync.ts';

const arg = (k: string, d?: string) => { const i = process.argv.indexOf('--' + k); return i > 0 ? process.argv[i + 1] : d; };
const netId = arg('network', 'mainnet')!;
const base = DEFAULT_NETWORKS.find(n => n.id === netId);
if (!base) { console.error(`unknown network ${netId}`); process.exit(2); }
const apiUrl = arg('api', base.api)!;
const bad = validApiUrl(apiUrl);
if (bad) { console.error(`--api: ${bad}`); process.exit(2); }
// an explicit --api is the only endpoint asked: a run pointed at your own node must not quietly
// fall back to the public mirrors
const api = new Api({ ...base, api: apiUrl.replace(/\/+$/, ''), fallbacks: arg('api') ? [] : base.fallbacks });
const blocks = Number(arg('blocks', 'Infinity'));
const ahead = Number(arg('ahead', '2'));
const pace = Number(arg('pace', '1500'));   // ms per block at least: public APIs rate-limit

const root = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const outPath = join(root, 'index', `${netId}.json`);
const idx = normalise(netId, existsSync(outPath) ? JSON.parse(readFileSync(outPath, 'utf8')) : null);
const save = () => { mkdirSync(dirname(outPath), { recursive: true }); writeFileSync(outPath, JSON.stringify(idx) + '\n'); };

const t0 = Date.now();
let total = 0;
const where = () => { const c = coverage(idx); return c.top === null ? 'nothing yet' : `${c.from}–${c.top}${c.complete ? ' (complete)' : ''}`; };
console.error(`${netId}: indexed ${where()}, ${idx.found.length} entries`);
// in chunks, saving after each, so an interrupted backfill loses at most one chunk
while (total < blocks) {
  let n: number;
  try {
    n = await extend(api, idx, { maxBlocks: Math.min(50, blocks - total), prefetch: ahead, paceMs: pace, log: s => console.log(s) });
  } catch (e) {
    // a long backfill will meet network trouble: keep what's scanned, wait, carry on
    save();
    console.error(`… ${e instanceof Error ? e.message : e}; retrying in 60 s`);
    await new Promise(r => setTimeout(r, 60_000));
    continue;
  }
  total += n;
  save();
  if (n === 0) break;
  console.error(`… ${where()} (${total} blocks, ${((Date.now() - t0) / total / 1000).toFixed(2)} s/block)`);
}
console.error(`scanned ${total} blocks; indexed ${where()}; ${idx.found.length} entries in ${outPath}`);
