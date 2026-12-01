// The index backend: extend() finds a lock funded in one block and spent in a later one, stops
// at the confirmed tip, and resumes; the Worker serves each network's index from KV.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { parseTx } from '../src/btc/tx.ts';
import { toHex } from '../src/lib/bytes.ts';
import { CONFIRMATIONS, START, coverage, emptyIndex, extend, normalise } from '../src/pqindex/sync.ts';

const fx = (n: string) => parseTx(readFileSync(new URL('./fixtures/' + n, import.meta.url), 'utf8').trim());
const FUND = fx('main-43d8d42e3c2b986cd3791eae6ee09775eab2b16b78705305ded2e7b45a23c8b4.hex');
const SPEND = fx('main-305a24ffea912b9cf428f29ebf952321c96dab5bab284fc0d0801562f5abab07.hex');
const OTHER = fx('main-ff70bb3068c8692e391c3f848118724365985547c2a30c1cfc425a86ff3e2072.hex');

/** A raw block: an 80-byte header (only its time matters here) and the given transactions. */
function block(time: number, txs: { raw: Uint8Array }[]): Uint8Array {
  const h = new Uint8Array(80);
  new DataView(h.buffer).setUint32(68, time, true);
  const body = txs.flatMap(t => [...t.raw]);
  return Uint8Array.from([...h, txs.length, ...body]);
}

test('extend() indexes a funding and its spend, stops at the confirmed tip, resumes', async () => {
  const S = START.mainnet;
  const chain = new Map([[S, block(1, [FUND])], [S + 1, block(2, [SPEND])], [S + 2, block(3, [OTHER])], [S + 3, block(4, [OTHER])]]);
  let tip = S + 2;
  const api = {
    tipHeight: async () => tip,
    blockHash: async (h: number) => String(h),
    blockRaw: async (hash: string) => chain.get(Number(hash))!,
    // newest first: the spend's block is scanned before the funding's, so the spend is first
    // confirmed by its prevout, and again by the funding's outspend lookup (recorded once)
    tx: async (id: string) => { assert.equal(id, SPEND.txid); return { vin: SPEND.vin.map((_, i) => ({ prevout: i === 1 ? { scriptpubkey: toHex(FUND.vout[0].script), value: Number(FUND.vout[0].value) } : null })) }; },
    outspends: async (id: string) => { if (id !== FUND.txid) return [{ spent: false }, { spent: false }]; return FUND.vout.map((_, i) => (i === 0 ? { spent: true, txid: SPEND.txid, vin: 1, status: { confirmed: true, block_height: S + 1, block_time: 2 } } : { spent: false })); },
  } as any;
  const idx = emptyIndex('mainnet');
  assert.equal(await extend(api, idx, { paceMs: 0 }), 3 - CONFIRMATIONS + 1);
  assert.equal(coverage(idx).top, tip - (CONFIRMATIONS - 1));
  assert.ok(coverage(idx).complete);
  assert.deepEqual(idx.found.map(f => [f.role, f.height, f.label]), [['funding', S, 'QSB'], ['spend', S + 1, 'QSB'], ['funding', S + 2, 'QSB']]);
  tip = S + 3;
  assert.equal(await extend(api, idx, { paceMs: 0 }), 1, 'resumes where it stopped');
  const n = idx.found.length;
  assert.equal(await extend(api, idx, { paceMs: 0 }), 0, 'nothing new at the same tip');
  assert.equal(idx.found.length, n, 'no duplicates');
  assert.ok(idx.found.every(f => f.height <= S + 2));
  // older index files (scanned ranges) still load
  assert.equal(coverage(normalise('mainnet', { indexedTo: S + 5, found: [] })).top, S + 5, 'old indexedTo files load');
});

test('coverage() tells a hole under the tip apart from a backfill', () => {
  const S = START.mainnet;
  // what mainnet actually looked like: every block from the start scanned, then a gap of three
  // under the tip, left by a run that could only reach the newest two blocks of a burst
  const holed = normalise('mainnet', { network: 'mainnet', start: S, updated: 0, found: [], scanned: [{ from: S, to: S + 21450 }, { from: S + 21454, to: S + 21455 }] });
  const c = coverage(holed);
  assert.equal(c.complete, false);
  assert.equal(c.missing, 3);
  assert.equal(c.backfilling, false, 'the oldest range reaches the start, so no history is outstanding');
  assert.ok(c.share > 0.999);

  // a real backfill: the oldest scanned block is above the start, so history is still to walk
  const young = coverage(normalise('mainnet', { network: 'mainnet', start: S, updated: 0, found: [], scanned: [{ from: S + 100, to: S + 199 }] }));
  assert.equal(young.backfilling, true);
  assert.equal(young.missing, 100);
  assert.equal(young.complete, false);

  const done = coverage(normalise('mainnet', { network: 'mainnet', start: S, updated: 0, found: [], scanned: [{ from: S, to: S + 9 }] }));
  assert.deepEqual([done.complete, done.missing, done.backfilling, done.share], [true, 0, false, 1]);
});

test('social cards: every route gets its own, and the index names the known ones', async () => {
  const { card, entryFor } = await import('../worker/preview.ts');
  const found = [
    { txid: '5e'.repeat(32), role: 'spend' as const, vin: 0, lockId: 'ab'.repeat(32), label: 'PQB', height: 980_000, time: 1 },
    { txid: 'f0'.repeat(32), role: 'funding' as const, vout: 0, lockId: 'ab'.repeat(32), label: 'PQB', height: 979_000, time: 1 },
  ];

  const home = card('/');
  assert.match(home.title, /Post-Quantum Bitcoin Block Explorer/);
  assert.equal(home.image, 'home');
  assert.equal(card('/how-it-works').image, 'learn', 'the path segment, not the internal page name');
  assert.equal(card('/compare').image, 'compare');
  assert.match(card('/testnet4').title, /Testnet4/, 'the network is named when it is not mainnet');

  // a transaction the index knows is described as what it is
  const spend = card('/tx/' + found[0].txid, entryFor('/tx/' + found[0].txid, found));
  assert.match(spend.title, /PQB spending transaction/);
  assert.match(spend.description, /block 980,000/);
  assert.equal(spend.image, 'tx');
  assert.equal(card('/tx/' + found[1].txid, entryFor('/tx/' + found[1].txid, found)).image, 'lock', 'a funding shows the lock card');

  // one it does not know still gets a card, without claiming anything about it
  const plain = card('/tx/' + 'ff'.repeat(32), entryFor('/tx/' + 'ff'.repeat(32), found));
  assert.match(plain.title, /^Transaction ffffffff…ffffffff/);
  assert.doesNotMatch(plain.description, /post-quantum spending transaction/);

  // a lock page is keyed by its address, which decodes to the script hash the index holds
  assert.match(card('/address/pqb1xyz', entryFor('/address/pqb1xyz', found, 'ab'.repeat(32))).title, /PQB lock/);

  // and nothing a URL carries gets quoted back into a headline unless it looks like an id
  assert.match(card('/block/<script>').title, /^Block · /);
  assert.match(card('/tx/' + 'a'.repeat(200)).title, /^Transaction · /);
});

test('the Worker serves /index/<network>.json from KV and everything else from assets', async () => {
  const worker = (await import('../worker/index.ts')).default;
  const kv = new Map([['mainnet', '{"network":"mainnet","found":[]}']]);
  const env = {
    INDEX: { get: async (k: string) => kv.get(k) ?? null, put: async (k: string, v: string) => { kv.set(k, v); } },
    ASSETS: { fetch: async (r: Request) => new Response('asset ' + new URL(r.url).pathname) },
  } as any;
  const waited: Promise<unknown>[] = [];
  const ctx = { waitUntil: (p: Promise<unknown>) => { waited.push(p); } } as any;
  const r1 = await worker.fetch(new Request('https://x/index/mainnet.json'), env, ctx);
  assert.equal(await r1.text(), kv.get('mainnet'));
  assert.equal(r1.headers.get('content-type'), 'application/json');
  const r2 = await worker.fetch(new Request('https://x/index/testnet4.json'), env, ctx);
  assert.equal(JSON.parse(await r2.text()).start, START.testnet4, 'an empty index before the first cron run');
  assert.equal(await (await worker.fetch(new Request('https://x/tx/abc'), env, ctx)).text(), 'asset /tx/abc');
  assert.equal(await (await worker.fetch(new Request('https://x/index/regtest.json'), env, ctx)).text(), 'asset /index/regtest.json');
  // an index request also schedules a background top-up, so a dead cron cannot freeze the index
  assert.equal(waited.length, 2, 'one top-up per served index, none for assets');
  await Promise.all(waited);
  assert.ok(JSON.parse(kv.get('health') ?? '{}').mainnet, 'the top-up recorded what it did');
  // …but a burst of requests must not become a burst of upstream calls
  const before = JSON.parse(kv.get('health') ?? '{}').mainnet.at;
  const burst: Promise<unknown>[] = [];
  const ctx2 = { waitUntil: (p: Promise<unknown>) => { burst.push(p); } } as any;
  for (let i = 0; i < 20; i++) await worker.fetch(new Request(`https://x/index/mainnet.json?cb=${i}`), env, ctx2);
  await Promise.all(burst);
  assert.equal(JSON.parse(kv.get('health') ?? '{}').mainnet.at, before, '20 requests started no further scans');
});

test('labels from before a rename read as the current scheme name', async () => {
  const { normalise } = await import('../src/pqindex/sync.ts');
  const { SCHEME } = await import('../src/pq/brand.ts');
  const idx = normalise('mainnet', { found: [{ txid: 'ab'.repeat(32), role: 'funding', label: 'P2HORS' }, { txid: 'cd'.repeat(32), role: 'funding', label: 'QSB (StarkWare)' }, { txid: 'ef'.repeat(32), role: 'funding', label: 'QSB' }] });
  assert.deepEqual(idx.found.map(f => f.label), [SCHEME.name, 'QSB', 'QSB'], 'both renames are read as the current name');
});

// A web filter that blocks one background request must not replace an index already read.
test('a failed index read keeps the last good index', async () => {
  const { loadIndex } = await import('../src/app/store.ts');
  const net = { id: 'mainnet', name: 'Mainnet', api: 'https://example.invalid/api', web: null, hrp: 'bc', color: '#000' };
  const realFetch = globalThis.fetch, realNow = Date.now;
  let status = 200;
  globalThis.fetch = (async (u: unknown) => String(u).includes('health')
    ? new Response('{}', { status: 200 })
    : status === 200 ? new Response(JSON.stringify(emptyIndex('mainnet')), { status: 200 }) : new Response('<html>blocked</html>', { status: 403 })) as typeof fetch;
  try {
    assert.equal((await loadIndex(net)).available, true);
    status = 403;
    Date.now = () => realNow() + 120_000;                       // past the 60 s cache
    assert.equal((await loadIndex(net)).available, true, 'kept the earlier index');
  } finally { globalThis.fetch = realFetch; Date.now = realNow; }
});
