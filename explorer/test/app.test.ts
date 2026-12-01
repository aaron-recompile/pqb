// The browser-side safety boundaries that do not need a browser.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { extLink, href, html } from '../src/app/html.ts';
import { addressExposure } from '../src/pq/exposure.ts';
import { validApiUrl } from '../src/app/networks.ts';

test('html escapes every interpolation, including nested arrays and attributes', () => {
  const evil = '<img src=x onerror=alert(1)>"\'`&';
  const h = html`<a title="${evil}">${[evil, html`<b>${evil}</b>`]}</a>`;
  assert.ok(!h.s.includes('<img'));
  assert.ok(!/title="[^"]*"[^>]*onerror/.test(h.s));
  assert.equal((h.s.match(/<b>/g) ?? []).length, 1);
});

test('links: internal routes only; external links https only', () => {
  assert.throws(() => href('javascript:alert(1)'));
  assert.throws(() => href('//evil.example/x'));
  assert.equal(href('/tx/00'), '/tx/00');
  assert.ok(!extLink('javascript:alert(1)', 'x').s.includes('href'));
  assert.ok(extLink('https://mempool.space', 'x').s.includes('rel="noopener noreferrer"'));
});

// the site has no endpoint picker; the Node indexer's --api flag still goes through this
test('api urls: https anywhere, plain http only for loopback', () => {
  assert.equal(validApiUrl('https://mempool.space/api'), null);
  assert.equal(validApiUrl('http://localhost:8999/api'), null);
  assert.equal(validApiUrl('http://127.0.0.1:3000/api'), null);
  assert.notEqual(validApiUrl('http://mempool.example.com/api'), null);
  assert.notEqual(validApiUrl('ftp://x'), null);
});

test('exposure: taproot and spent-from addresses are exposed; unspent hashed ones are not', () => {
  assert.equal(addressExposure('v1_p2tr', 0, 1000).level, 'critical');
  assert.equal(addressExposure('v0_p2wpkh', 1, 1000).level, 'critical');
  assert.equal(addressExposure('v0_p2wpkh', 0, 1000).level, 'info');
  assert.equal(addressExposure('p2pkh', 3, 0).level, 'warn');
});

test('naming: old stored labels show as the scheme name; nothing else is called pqb', async () => {
  globalThis.localStorage ??= { getItem: () => null, setItem() {}, removeItem() {} } as unknown as Storage;
  const { displayLabel } = await import('../src/app/store.ts');
  const { SCHEME, schemeLabel } = await import('../src/pq/brand.ts');
  assert.equal(displayLabel('pqb PQB'), SCHEME.name);
  // any other configuration is refused rather than rendered: only PQB is bundled
  assert.equal(displayLabel('pqb OTHER (a configuration that does not ship)'), 'unsupported locking script');
  assert.equal(displayLabel('QSB'), 'QSB');
  assert.equal(schemeLabel(SCHEME.config), SCHEME.name);
  assert.doesNotMatch(schemeLabel('OTHER'), /pqb|OTHER/);
});

test('pricing: the published footprint, fee floored at 1 sat/vB', async () => {
  const { pqbCost, FEE_FLOOR, PQB_CHAIN_VB } = await import('../src/app/pricing.ts');
  const { DATA, LATEST } = await import('../src/pq/templates.ts');
  assert.equal(LATEST, DATA.versions[DATA.latest]);
  assert.equal(PQB_CHAIN_VB, LATEST.cost!.chain_vb);   // one source: published.json, latest version
  assert.equal(PQB_CHAIN_VB, 6303);
  assert.equal(FEE_FLOOR, 1);
  assert.equal(pqbCost(0.2, 100_000).sats, 6_303);        // below the floor: priced at 1 sat/vB
  const five = pqbCost(5, 85_000);
  assert.equal(five.sats, 31_515);
  assert.ok(Math.abs(five.chain - LATEST.cost!.chain_usd!) < 0.01, String(five.chain));
  // the grind is priced in real RTX 4090-hours (8.0 at ~$0.35, plus ~$0.37 start-up), not
  // published.json's 4070 SUPER-hours-at-4090-rates grind_usd: about $3, as the README says
  assert.ok(Math.abs(five.grind - (8.0 * 0.35 + 0.37)) < 1e-9, String(five.grind));
});

test('routes: mempool.space-style paths, old names and hash links still resolve', async () => {
  const { route, parseRoute, legacyHash } = await import('../src/app/state.ts');
  const tx = '305a24ffea912b9cf428f29ebf952321c96dab5bab284fc0d0801562f5abab07';
  assert.equal(route('mainnet', 'tx/' + tx), '/tx/' + tx);
  assert.equal(route('testnet4', 'block/5'), '/testnet4/block/5');
  assert.equal(route('mainnet'), '/');
  assert.equal(route('mainnet', 'lock/' + tx), '/address/' + tx);           // a lock is addressed like an address
  assert.equal(route('mainnet', 'configs'), '/compare');
  assert.deepEqual(parseRoute('/tx/' + tx), { net: 'mainnet', page: 'tx', arg: tx });
  assert.deepEqual(parseRoute('/regtest/address/' + tx), { net: 'regtest', page: 'address', arg: tx });
  assert.deepEqual(parseRoute('/how-it-works'), { net: 'mainnet', page: 'learn', arg: '' });
  assert.equal(legacyHash('#/mainnet/lock/' + tx), '/address/' + tx);
  assert.equal(legacyHash('#/testnet4/tx/' + tx), '/testnet4/tx/' + tx);
});

test('bech32m: BIP-350 vectors, and lock addresses round-trip and catch typos', async () => {
  const { bech32mDecode } = await import('../src/lib/bech32.ts');
  const { encodeLockAddress, decodeLockAddress } = await import('../src/pq/lockaddr.ts');
  // valid bech32m strings from BIP-350
  for (const v of ['A1LQFN3A', 'a1lqfn3a', 'abcdef1l7aum6echk45nj3s0wdvt2fg8x9yrzpqzd3ryx',
    'split1checkupstagehandshakeupstreamerranterredcaperredlc445v', '?1v759aa'])
    assert.ok(bech32mDecode(v), v);
  // invalid ones (bech32, not bech32m; mixed case; bad checksum)
  for (const v of ['a12uel5l', 'A1lqfn3a', 'abc1rzg', 'split1checkupstagehandshakeupstreamerranterredcaperredlc445x'])
    assert.equal(bech32mDecode(v), null, v);
  const qsb = 'd1cb69194e5e0720ff9eda420db67df6f2b54747ee9c90ff6b9450cffa51f56f';
  // the prefix names the scheme: QSB is StarkWare's, and addressing it pqb1 claimed it
  const a = encodeLockAddress(qsb, 'mainnet', 'qsb');
  assert.match(a, /^qsb1p[02-9ac-hj-np-z]{58}$/);
  assert.deepEqual(decodeLockAddress(a), { network: ['mainnet'], family: 'qsb', scriptHash: qsb });
  assert.match(encodeLockAddress(qsb, 'testnet4', 'qsb'), /^tqsb1p/);
  assert.match(encodeLockAddress(qsb, 'regtest', 'qsb'), /^rqsb1p/);
  // PQB's own prefixes are untouched, so every lock address already published still resolves
  assert.match(encodeLockAddress(qsb, 'mainnet', 'pqb'), /^pqb1q/);
  assert.match(encodeLockAddress(qsb, 'testnet4', 'pqb'), /^tpqb1q/);
  assert.match(encodeLockAddress(qsb, 'regtest', 'pqb'), /^rpqb1q/);
  // and an address written under the old scheme still decodes to the family it always meant,
  // because the family is read from the type byte rather than from the prefix
  const { bech32mEncode, convertBits } = await import('../src/lib/bech32.ts');
  const { fromHex } = await import('../src/lib/bytes.ts');
  const legacy = bech32mEncode('pqb', [1, ...convertBits([...fromHex(qsb)], 8, 5, true)!]);
  assert.match(legacy, /^pqb1p/);
  assert.deepEqual(decodeLockAddress(legacy), { network: ['mainnet'], family: 'qsb', scriptHash: qsb });
  // one wrong character is always caught
  const typo = a.slice(0, 20) + (a[20] === 'q' ? 'p' : 'q') + a.slice(21);
  assert.throws(() => decodeLockAddress(typo), /checksum/);
  assert.equal(decodeLockAddress('bc1qs6u2fzrtf6hz5carswh7f345yfh9hgdl84eedu'), null);   // an ordinary address
});

test('a stalled or repeatedly failing indexer is reported; one bad run is not', async () => {
  const { indexTrouble, STALE_BLOCKS, STALE_RUNS } = await import('../src/app/store.ts');
  const row = (o: Record<string, unknown>) => ({ at: 1, ok: true, scanned: 1, ms: 10, top: 100, tip: 100, behind: 0, ...o });
  assert.equal(indexTrouble(null), null);                           // nothing reported yet
  assert.equal(indexTrouble(row({})), null);                        // keeping up
  assert.equal(indexTrouble(row({ behind: STALE_BLOCKS })), null);  // at the limit, still fine
  assert.match(indexTrouble(row({ behind: STALE_BLOCKS + 1 }))!, /blocks behind/);
  // the 2026-10-09 stall: runs "succeed" while the index sits ~173 blocks back
  assert.match(indexTrouble(row({ behind: 173 }))!, /173 blocks behind/);
  // One failed run against a free public API is routine. The next cron resumes where it stopped,
  // and while the index is still current the reader has nothing to act on, so say nothing.
  const once = { ok: false, fails: 1, behind: 1, error: '429 from the API' };
  assert.equal(indexTrouble(row(once)), null);
  assert.equal(indexTrouble(row({ ...once, fails: STALE_RUNS - 1 })), null);
  // a run of them is a real fault, and then the reason matters
  const bad = indexTrouble(row({ ...once, fails: STALE_RUNS }))!;
  assert.match(bad, new RegExp(`failed ${STALE_RUNS} runs in a row`));
  assert.match(bad, /429 from the API/);
  // falling behind outranks the streak: that is the thing a reader can see for themselves
  assert.match(indexTrouble(row({ ...once, fails: STALE_RUNS, behind: 99 }))!, /99 blocks behind/);
  // a row written before `fails` existed still reports a failure, once
  assert.equal(indexTrouble(row({ ok: false, behind: 1, error: 'x' })), null);
});

test('the lock view opens on the stage map, and the address page leads with the chain, not prose', async () => {
  globalThis.localStorage ??= { getItem: () => null, setItem() {}, removeItem() {} } as unknown as Storage;
  const { readFileSync } = await import('node:fs');
  const { parseTx } = await import('../src/btc/tx.ts');
  const { classifyLock } = await import('../src/pq/classify.ts');
  const { lockView } = await import('../src/app/lockview.ts');
  const { SCHEME } = await import('../src/pq/brand.ts');
  const fund = parseTx(readFileSync(new URL('./fixtures/regtest-d6ac5e288bdcd050c0f5e8436fe331c45318f68cdb364ad41ffbdd7dca5f6ba2.hex', import.meta.url), 'utf8').trim());
  const script = fund.vout[0].script;
  const lock = classifyLock(script)!;
  const page = lockView({ net: 'regtest', lock, script, context: { kind: 'page', title: 'Locking script', icon: 'closed' } }).s;
  // the stage map is the first tab and the one that is open: it says what the script checks, in
  // the order it checks it, and a spend can be replayed through it
  const tabOrder = [...page.matchAll(/data-tab="([a-z]+)"/g)].map(m => m[1]);
  assert.equal(tabOrder[0], 'flow');
  assert.match(page, /aria-selected="true"[^>]*data-tab="flow"/);
  assert.ok(!tabOrder.includes('reqs'), 'the "What it checks" tab is gone');
  assert.doesNotMatch(page, /What it checks/);
  // each stage still says why it is there, now in the stage map itself
  assert.match(page, /class="sm-why">Binds the spending transaction to its exact contents/);
  // an address page has already introduced the scheme in its badges: no second explainer here
  assert.ok(!page.includes(SCHEME.tagline), 'the one-line description is for a transaction page');
  // an unspent lock shows no still picture of a spend that has not happened
  assert.doesNotMatch(page, /What spending it takes/);
  assert.doesNotMatch(page, /replay-static/);
  const onTx = lockView({ net: 'regtest', lock, script, context: { kind: 'tx', vout: 0, value: 100_000 } }).s;
  assert.ok(onTx.includes(SCHEME.tagline), 'a transaction page still says in one line what it is');
  // the hybrid signature's ECDSA half has its own stage, and the review says it is in its exact form
  assert.match(page, /class="sm-why">The ECDSA half of the hybrid signature/);
  assert.match(page, /Hybrid signature: an ECDSA co-signature is required/);
  // the current construction is plain "PQB": no version talk anywhere on the page
  assert.match(onTx, /class="badge b-pq">PQB</);
  assert.doesNotMatch(page + onTx, /PQB v1|Construction PQB|earlier script/);
});

test('the spend view names the hybrid signature and shows the co-signature check', async () => {
  globalThis.localStorage ??= { getItem: () => null, setItem() {}, removeItem() {} } as unknown as Storage;
  const { readFileSync } = await import('node:fs');
  const { parseTx } = await import('../src/btc/tx.ts');
  const { analyzeSpend } = await import('../src/pq/analyze.ts');
  const { spendView } = await import('../src/app/spendview.ts');
  const fx = (n: string) => parseTx(readFileSync(new URL('./fixtures/' + n, import.meta.url), 'utf8').trim());
  const fund = fx('regtest-d6ac5e288bdcd050c0f5e8436fe331c45318f68cdb364ad41ffbdd7dca5f6ba2.hex');
  const spend = fx('regtest-32ddded68e0b202bd01a8e190569920a471e71a318b234f3802be81ebf1fd219.hex');
  const page = spendView('regtest', 0, analyzeSpend(spend, 0, fund.vout[0].script)!).s;
  assert.match(page, /Spent with a .*hybrid signature.*: hash secrets and an ECDSA signature/);
  assert.match(page, /hashes to the locking script’s HASH160/);
  assert.match(page, /ECDSA co-signature valid, SIGHASH_ALL/);
  assert.match(page, /owner’s ECDSA signature/);
});

test('timeAgo does not claim an age from a block whose clock runs ahead', async () => {
  const { timeAgo } = await import('../src/app/format.ts');
  const now = 1794302741;
  assert.equal(timeAgo(now - 5, now), 'just now');
  assert.equal(timeAgo(now - 600, now), '10 min ago');
  assert.equal(timeAgo(now - 86400 * 3, now), '3 days ago');
  assert.equal(timeAgo(now + 30, now), 'just now');          // ordinary clock skew
  // testnet4 runs its timestamps forward: block 160,358 was stated ~2 h ahead of real time, and
  // clamping that to zero would print "0s ago" on a block nobody had just mined.
  assert.equal(timeAgo(1794309910, now), '10 Nov 2026, 11:25:10 UTC');
});

test('a script that is neither the shipped lock nor QSB is not named at all', async () => {
  const { classifyLock } = await import('../src/pq/classify.ts');
  // the shape the old heuristic caught: bare, big, many 20-byte commitments, hash ops, DER
  // pushes. An earlier PQB generation looks like this from here, and calling it an
  // "unrecognised hash-based lock" put a lock the explorer cannot decode on the page.
  const sig = Buffer.from('3006020101020111' + '01', 'hex');
  const parts: Buffer[] = [];
  for (let i = 0; i < 40; i++) parts.push(Buffer.concat([Buffer.from([20]), Buffer.alloc(20, i + 1)]));
  for (let i = 0; i < 6; i++) parts.push(Buffer.concat([Buffer.from([sig.length]), sig]));
  for (let i = 0; i < 8; i++) parts.push(Buffer.from([0xa9]));      // OP_HASH160
  for (let i = 0; i < 4; i++) parts.push(Buffer.from([0xad]));      // OP_CHECKSIGVERIFY
  assert.equal(classifyLock(new Uint8Array(Buffer.concat(parts))), null);
});
