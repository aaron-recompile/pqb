// The first PQB v1 vault on mainnet: lock 7bad128d… (block 975,813) and spend 0b2b0ea1… (block
// 975,838), both mined by MARA through Slipstream, with the real puzzles ground on rented GPUs.
// Plus the testnet4 v1 lock cab358a3… (block 161,350). Raw hex from mempool.space. These are the
// only fixtures with real, solved v1 puzzle stages, so they check the decoder end to end on a
// spend nobody built for the tests.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { parseTx } from '../src/btc/tx.ts';
import type { Tx } from '../src/btc/tx.ts';
import { POLICY_FLAGS, verifyInput } from '../src/btc/interpreter.ts';
import { classifyLock } from '../src/pq/classify.ts';
import { analyzeSpend } from '../src/pq/analyze.ts';
import { looksLikePqWitness } from '../src/pq/scan.ts';
import { DATA } from '../src/pq/templates.ts';
import { SCHEME } from '../src/pq/brand.ts';
import { KNOWN_TXS } from '../src/pq/known.ts';

const fx = (n: string): Tx => parseTx(readFileSync(new URL('./fixtures/' + n, import.meta.url), 'utf8').trim());
const LOCK = fx('main-7bad128d9968b6256977061ea896b838fd2564a51d1dd6ecc9c95bc4c0d66788.hex');
const SPEND = fx('main-0b2b0ea10d58adf4e35e6010ad345d53ff0c40b75ef0c9b5d6082223b1611757.hex');
const T4_LOCK = fx('testnet4-cab358a3d8b08341ebaf38172b09e0f0d95c8d696c7668e48a80bdac1f55f900.hex');
const SPK = LOCK.vout[0].script;

test('mainnet v1: txids and sizes match the chain', () => {
  assert.equal(LOCK.txid, '7bad128d9968b6256977061ea896b838fd2564a51d1dd6ecc9c95bc4c0d66788');
  assert.equal(SPEND.txid, '0b2b0ea10d58adf4e35e6010ad345d53ff0c40b75ef0c9b5d6082223b1611757');
  assert.equal(T4_LOCK.txid, 'cab358a3d8b08341ebaf38172b09e0f0d95c8d696c7668e48a80bdac1f55f900');
  assert.equal(LOCK.vout[0].value, 17730n);
  assert.equal(Math.ceil(SPEND.weight / 4), 1508);           // mempool.space: 1,508 vB
  assert.equal(SPEND.vin[0].txid, LOCK.txid);
  assert.equal(SPEND.vin[0].scriptSig.length, 1424);
});

test('mainnet and testnet4 v1 locks classify as PQB v1 with real puzzles', () => {
  for (const [tx, id] of [[LOCK, '94ff13a690e817e765afdce95739ed280166b924c229ddc654df8d98c6cc64fe'], [T4_LOCK, '45305de8efba1a6e87d9fea7eaff7d1d533de9600bb0cc8b377a9b94b350d9de']] as const) {
    const l = classifyLock(tx.vout[0].script)!;
    assert.equal(l.family, 'pqb');
    assert.equal(l.label, SCHEME.name);
    assert.equal(l.id, id);
    assert.equal(l.template!.version, 'v1');
    assert.equal(l.template!.config, DATA.versions.v1);
    assert.equal(l.template!.template.real_puzzles, true);
    assert.equal(tx.vout[0].script.length, 4696);
    for (const c of ['PUZZLES', 'R1', 'COSIG']) assert.equal(l.verdicts.find(v => v.code === c)?.level, 'ok', c);
    assert.ok(!l.verdicts.some(v => v.level === 'critical'), JSON.stringify(l.verdicts.filter(v => v.level === 'critical')));
  }
});

test('mainnet v1 spend: valid under consensus rules, fails the four relay policy flags', () => {
  const r = verifyInput(SPEND, 0, SPK);
  assert.equal(r.ok, true, r.error);
  assert.equal(r.opCount.scriptPubKey, DATA.versions.v1.script.opcodes);
  assert.equal(verifyInput(SPEND, 0, SPK, { flags: POLICY_FLAGS, trace: false }).ok, false);
  const a = analyzeSpend(SPEND, 0, SPK)!;
  const rules = a.policy.violations.map(c => c.rule);
  for (const f of ['CONST_SCRIPTCODE', 'STRICTENC', 'CLEANSTACK', 'NULLFAIL']) assert.ok(rules.includes(f), `${f} in ${rules.join(', ')}`);
  assert.ok(looksLikePqWitness(SPEND.vin[0].scriptSig));
});

test('mainnet v1 spend: all three puzzles solved, 17 HORS + 3 menu secrets, co-signature valid', () => {
  const a = analyzeSpend(SPEND, 0, SPK)!;
  assert.ok(a.exec.ok);
  const puzzles = a.stages.filter(s => s.puzzle);
  assert.equal(puzzles.length, 3);
  assert.ok(puzzles.every(s => s.puzzle!.valid));
  assert.deepEqual([a.revealed.hors, a.revealed.menu], [17, 3]);
  assert.ok(a.cosig && a.cosig.valid && a.cosig.matches && a.cosig.hashType === 1);
  assert.ok(!a.verdicts.some(v => v.level === 'critical'), JSON.stringify(a.verdicts.filter(v => v.level === 'critical')));
});

test('mainnet v1: every tab of the lock and spend views decodes', async () => {
  globalThis.localStorage ??= { getItem: () => null, setItem() {}, removeItem() {} } as unknown as Storage;
  const { lockView } = await import('../src/app/lockview.ts');
  const { spendView } = await import('../src/app/spendview.ts');
  const { decompile } = await import('../src/pq/decompile.ts');
  const lock = classifyLock(SPK)!;
  const lp = lockView({ net: 'mainnet', lock, script: SPK, context: { kind: 'tx', vout: 0, value: 17730 } }).s;
  assert.match(lp, /class="badge b-pq">PQB</);
  assert.doesNotMatch(lp, /PQB v1|earlier script/);
  assert.deepEqual([...lp.matchAll(/data-tab="([a-z]+)"/g)].map(m => m[1]), ['flow', 'disasm', 'raw', 'grind', 'review']);
  const a = analyzeSpend(SPEND, 0, SPK)!;
  const sp = spendView('mainnet', 0, a).s;
  assert.deepEqual([...sp.matchAll(/data-tab="([a-z]+)"/g)].map(m => m[1]),
    ['watch', 'flow', 'debugger', 'code', 'stages', 'secrets', 'witness', 'disasm', 'raw', 'grind', 'policy', 'review']);
  assert.match(sp, /Spent with a .*hybrid signature/);
  assert.doesNotMatch(sp, /does not verify/);
  // the real pinning puzzle's OP_CHECKSIG result is left unread on purpose (a DER-only digest
  // leaves an empty false); nothing else is
  assert.deepEqual(decompile(a).unread, ['ok1']);
});

test('the v1 mainnet round is in the index seed, the spend newest', () => {
  const main = KNOWN_TXS.filter(k => k.network === 'mainnet').sort((x, y) => y.height - x.height);
  assert.deepEqual(main.slice(0, 2).map(k => [k.txid, k.role, k.lockId]), [
    [SPEND.txid, 'spend', classifyLock(SPK)!.id],
    [LOCK.txid, 'funding', classifyLock(SPK)!.id],
  ]);
  assert.ok(KNOWN_TXS.some(k => k.network === 'testnet4' && k.txid === T4_LOCK.txid && k.role === 'funding' && k.lockId === classifyLock(T4_LOCK.vout[0].script)!.id));
});
