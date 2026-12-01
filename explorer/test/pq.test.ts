// Real post-quantum spends: StarkWare's QSB on mainnet, and a PQB lock and spend mined on
// regtest by pqb's tests (puzzle stages stubbed: the hash-to-DER stages are stand-ins of the same size,
// so the QSB spend is what exercises the puzzle and grind code). Plus negative controls:
// a checker that accepts everything would pass the positive cases, so each control flips one
// thing and requires rejection at the opcode that should catch it.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash, randomBytes } from 'node:crypto';
import { toHex } from '../src/lib/bytes.ts';
import { ripemd160, sha1, sha256 } from '../src/lib/hash.ts';
import { parseTx } from '../src/btc/tx.ts';
import type { Tx } from '../src/btc/tx.ts';
import { POLICY_FLAGS, verifyInput } from '../src/btc/interpreter.ts';
import { classifyLock, pickProblems } from '../src/pq/classify.ts';
import { analyzeSpend, hashtypeRead, spendVerdicts } from '../src/pq/analyze.ts';
import { DATA } from '../src/pq/templates.ts';
import { SCHEME } from '../src/pq/brand.ts';
import { tokenize } from '../src/btc/script.ts';

const fx = (n: string): Tx => parseTx(readFileSync(new URL('./fixtures/' + n, import.meta.url), 'utf8').trim());
const QSB_FUND = fx('main-43d8d42e3c2b986cd3791eae6ee09775eab2b16b78705305ded2e7b45a23c8b4.hex');
const QSB_SPEND = fx('main-305a24ffea912b9cf428f29ebf952321c96dab5bab284fc0d0801562f5abab07.hex');
const QSB_DRY = fx('main-ff70bb3068c8692e391c3f848118724365985547c2a30c1cfc425a86ff3e2072.hex');
const PQB_FUND = fx('regtest-d6ac5e288bdcd050c0f5e8436fe331c45318f68cdb364ad41ffbdd7dca5f6ba2.hex');
const PQB_SPEND = fx('regtest-32ddded68e0b202bd01a8e190569920a471e71a318b234f3802be81ebf1fd219.hex');
const QSB_SPK = QSB_FUND.vout[0].script, PQB_SPK = PQB_FUND.vout[0].script;

test('hashes agree with node:crypto', () => {
  for (let n = 0; n < 200; n++) {
    const m = new Uint8Array(randomBytes(n));
    assert.equal(toHex(sha256(m)), createHash('sha256').update(m).digest('hex'));
    assert.equal(toHex(sha1(m)), createHash('sha1').update(m).digest('hex'));
    assert.equal(toHex(ripemd160(m)), createHash('ripemd160').update(m).digest('hex'));
  }
});

test('transaction ids round-trip', () => {
  assert.equal(QSB_SPEND.txid, '305a24ffea912b9cf428f29ebf952321c96dab5bab284fc0d0801562f5abab07');
  assert.equal(QSB_FUND.txid, '43d8d42e3c2b986cd3791eae6ee09775eab2b16b78705305ded2e7b45a23c8b4');
  assert.equal(PQB_SPEND.txid, '32ddded68e0b202bd01a8e190569920a471e71a318b234f3802be81ebf1fd219');
  assert.equal(QSB_SPEND.weight, 5282);         // mempool.space reports 5,282 WU
  assert.equal(QSB_SPEND.size, 1403);
});

test('QSB mainnet spend re-executes: valid, 201/201 opcodes, non-standard', () => {
  const r = verifyInput(QSB_SPEND, 1, QSB_SPK);
  assert.equal(r.ok, true, r.error);
  assert.equal(r.opCount.scriptPubKey, 201);
  // Every CHECKMULTISIG checks 9 dummies under the SIGHASH_SINGLE bug: sighash "1".
  const cms = r.sigEvents.filter(e => e.kind === 'CHECKMULTISIG');
  assert.equal(cms.length, 2);
  assert.equal(toHex(cms[0].checks[0].sighash!), '01' + '00'.repeat(31));
  const pol = verifyInput(QSB_SPEND, 1, QSB_SPK, { flags: POLICY_FLAGS, trace: false });
  assert.equal(pol.ok, false);
  assert.match(pol.error!, /SIG_FINDANDDELETE/);
});

test('pqb PQB spend re-executes and matches the manifest', () => {
  const r = verifyInput(PQB_SPEND, 0, PQB_SPK);
  assert.equal(r.ok, true, r.error);
  const row = classifyLock(PQB_SPK)!.template!.config;                       // its own version's row
  assert.equal(row.version, 'v1');
  assert.equal(r.opCount.scriptPubKey, row.script.opcodes);                  // 199
  assert.equal(r.peakStack, row.script.peak_stack);                          // 307
  assert.equal(PQB_SPK.length, row.script.bytes);                            // 4,696
  const nf = r.sigEvents.filter(e => e.kind === 'CHECKMULTISIG').map(e => e.found.reduce((a, b) => a + b, 0));
  assert.deepEqual([0, ...nf], row.script.find_and_delete_nfound);           // [0, 8, 9]
});

test('classifier: PQB template, QSB structure, nothing standard', () => {
  const a = classifyLock(PQB_SPK)!;
  assert.equal(a.family, 'pqb');
  assert.equal(a.template!.config.tag, 'PQB');
  // the construction version is detected, and the lock decodes with that version's own row
  assert.equal(a.template!.version, 'v1');
  assert.deepEqual(a.template!.versions, ['v1']);
  assert.equal(a.template!.config, DATA.versions.v1);
  assert.ok(!a.verdicts.some(v => v.code === 'VERSION'), 'the current construction gets no version notice');
  assert.equal(a.label, SCHEME.name);
  assert.equal(a.template!.template.real_puzzles, false);
  assert.equal(a.id, 'b843a675e955f55c607003f7eb5e6b9479d71941958298e3fe4aa4670066d407'); // the vault's script_sha256
  assert.ok(a.verdicts.some(v => v.code === 'COSIG' && v.level === 'ok'), 'the ECDSA co-signature is in its exact form');
  assert.ok(a.verdicts.some(v => v.code === 'R1' && v.level === 'ok'));
  // v1 ends in the last round's OP_CHECKMULTISIG (no OP_1 after it): R1 admits it because it is
  // the script's last opcode, while QSB's buried round-0 OP_CHECKMULTISIG below stays critical
  assert.equal(PQB_SPK[PQB_SPK.length - 1], 0xae);
  assert.match(a.verdicts.find(v => v.code === 'R1')!.detail, /ends the script in OP_CHECKMULTISIG at byte 4,?695/);
  // the real-puzzle build of the same configuration: the pinning puzzle leaves its result on the
  // stack unread on purpose, and R1 knows that from the generator's role, not from a DROP
  const real = DATA.templates.find(t => t.real_puzzles)!;
  assert.ok(real.role.some(i => /result is never read/.test(DATA.strings[i])));
  for (const s of [QSB_SPK, QSB_DRY.vout[0].script]) {
    const q = classifyLock(s)!;
    assert.equal(q.family, 'qsb');
    assert.deepEqual(q.qsb!.rounds.map(r => [r.n, r.signed, r.bonus]), [[150, 8, 1], [150, 7, 2]]); // Config A
    assert.ok(q.verdicts.some(v => v.code === 'R1' && v.level === 'critical'));
  }
  assert.equal(classifyLock(QSB_SPEND.vout[0].script), null);  // a P2WPKH change output
});

test('R2: the shipped pick2 table passes; a stray OP_PICK or a DER-parsable commitment fires', () => {
  const a = classifyLock(PQB_SPK)!;
  const r2 = a.verdicts.find(v => v.code === 'R2')!;
  assert.equal(r2.level, 'ok', r2.detail);
  const toks = tokenize(PQB_SPK);
  const role = a.template!.template.role;
  const dummies = toks.flatMap((_t, i) => /^dummy signature/.test(DATA.strings[role[i]]) ? [i] : []);
  const picks = toks.filter(t => t.op === 0x79).length;
  assert.ok(picks >= 17 && dummies.length > 100, `${picks} picks, ${dummies.length} table entries`);
  assert.deepEqual(pickProblems(toks, dummies), []);
  // every table D is followed by its 20-byte C, and the selection reads DUP PICK <c> ROLL
  assert.ok(dummies.every(i => toks[i + 1].data?.length === 20));
  // a stray OP_PICK anywhere else (here: OP_0 OP_PICK after the last opcode) is critical
  const stray = new Uint8Array([...PQB_SPK, 0x00, 0x79]);
  const p1 = pickProblems(tokenize(stray), dummies);
  assert.equal(p1.length, 1);
  assert.match(p1[0], new RegExp(`OP_PICK at byte ${PQB_SPK.length + 1} is not`));
  // the same with no recognised table at all (no template): still critical
  assert.ok(pickProblems(tokenize(stray), []).length > 0);
  // a commitment that parses as strict DER: 30 11 02 06 <r:6> 02 07 <s:7> 01 (20 bytes)
  const der = Uint8Array.from([0x30, 0x11, 0x02, 0x06, 1, 2, 3, 4, 5, 6, 0x02, 0x07, 1, 2, 3, 4, 5, 6, 7, 0x01]);
  assert.equal(der.length, 20);
  const c = toks[dummies[5] + 1];
  const forged = PQB_SPK.slice();
  forged.set(der, c.off + 1);
  const f = classifyLock(forged)!;
  assert.equal(f.family, 'pqb', 'same skeleton, still recognised');
  const fr2 = f.verdicts.find(v => v.code === 'R2')!;
  assert.equal(fr2.level, 'critical');
  assert.match(fr2.detail, new RegExp(`1 20-byte push\\(es\\) parse as strict DER \\(byte ${c.off}\\)`));
});

test('a real-puzzle PQB lock: puzzles real, R1 accepts the declared DER-only pinning puzzle, co-signature exact', () => {
  // built by pqb from a random seed and discarded; only the locking script is kept
  const spk = new Uint8Array(Buffer.from(readFileSync(new URL('./fixtures/pqb-lock-real-puzzles.hex', import.meta.url), 'utf8').trim(), 'hex'));
  const l = classifyLock(spk)!;
  assert.equal(l.family, 'pqb');
  assert.equal(l.template!.template.real_puzzles, true);
  const v = (c: string) => l.verdicts.find(x => x.code === c)!;
  assert.equal(v('PUZZLES').level, 'ok');
  assert.equal(v('R1').level, 'ok', v('R1').detail);
  assert.match(v('R1').detail, /3 puzzle stages/);
  assert.equal(v('COSIG').level, 'ok');
  // R1 keys off the generator's role for this one OP_CHECKSIG, so one anywhere else still fails it
  const pin = tokenize(spk).findIndex(t => t.op === 0xac);
  assert.ok(/result is never read/.test(DATA.strings[l.template!.template.role[pin]]));
});

test('analysis: PQB publishes 17 HORS preimages and 3 menu entries, and an ECDSA co-signature', () => {
  const a = analyzeSpend(PQB_SPEND, 0, PQB_SPK)!;
  assert.deepEqual([a.revealed.hors, a.revealed.menu], [17, 3]);
  assert.ok(!a.verdicts.some(v => v.level === 'critical'), JSON.stringify(a.verdicts.filter(v => v.level === 'critical')));
  // the final round's OP_CHECKMULTISIG is read: its result is the final stack top
  const cms = a.stages.filter(s => s.kind === 'CHECKMULTISIG');
  assert.deepEqual(cms.map(s => [s.verify, s.enforcement]), [[true, 'verify'], [false, 'final-stack']]);
  // every opening names a table or menu entry and a witness item; the co-signature's key-hash
  // check is not one of them, and neither is the elided puzzle's stand-in OP_EQUAL
  assert.equal(a.openings.length, 20);
  assert.ok(a.openings.every(o => /^(table|menu) entry \d+/.test(o.target)));
  // the top two unlocking-script items are the owner's public key, then their signature
  assert.deepEqual(a.items.slice(-3).map(i => [i.slot, i.kind]), [['knpin', 'key'], ['cosig_sig', 'cosig-sig'], ['cosig_pk', 'cosig-key']]);
  assert.ok(!a.items.slice(-2).some(i => i.secret));
  const st = a.stages.map(s => [s.name, s.kind, s.enforcement]);
  assert.deepEqual(st[0], ['co-signature', 'CHECKSIG', 'verify']);
  assert.ok(a.cosig && a.cosig.matches && a.cosig.valid && a.cosig.lowS && a.cosig.strictDer && a.cosig.hashType === 1 && a.cosig.keyForm === 'compressed');
  assert.ok(a.verdicts.some(v => v.code === 'COSIG' && v.level === 'ok'));
  assert.equal(a.stages[0].recovery, undefined, 'the owner’s key is not recovered from the digest');
});

test('analysis: QSB leaves round 0 unread, reads round 1 through the final stack', () => {
  const a = analyzeSpend(QSB_SPEND, 1, QSB_SPK)!;
  const cms = a.stages.filter(s => s.kind === 'CHECKMULTISIG');
  assert.deepEqual(cms.map(s => s.enforcement), ['unread', 'final-stack']);
  assert.equal(a.revealed.hors, 15);
  assert.ok(a.verdicts.some(v => v.code === 'R1' && v.level === 'critical'));
});

test('R5: a SINGLE-class puzzle digest is CRITICAL only where its hashtype is read', () => {
  // the predicate: only an OP_0 DER-only OP_CHECKSIG whose false is dropped or never read is moot
  const none = new Uint8Array(0), g = new Uint8Array(33).fill(2);
  assert.equal(hashtypeRead('CHECKSIG', false, none, 'discarded'), false);
  assert.equal(hashtypeRead('CHECKSIG', false, none, 'unread'), false);
  assert.equal(hashtypeRead('CHECKSIG', true, none, 'verify'), true, 'VERIFY form');
  assert.equal(hashtypeRead('CHECKSIG', false, g, 'discarded'), true, 'a real public key (G)');
  assert.equal(hashtypeRead('CHECKSIG', false, none, 'final-stack'), true, 'the result is read');
  assert.equal(hashtypeRead('CHECKSIG', false, none, 'consumed'), true);
  assert.equal(hashtypeRead('CHECKSIG', false, undefined, 'discarded'), true, 'no key: fail closed');
  assert.equal(hashtypeRead('CHECKMULTISIG', false, none, 'discarded'), true);
  // StarkWare's QSB puzzles are VERIFY-form: their hashtype is read, so the alarm still applies
  const q = analyzeSpend(QSB_SPEND, 1, QSB_SPK)!;
  const qp = q.stages.filter(s => s.puzzle);
  assert.ok(qp.length >= 3 && qp.every(s => s.puzzle!.hashtypeRead), 'QSB keeps the alarm');
  const r5 = (stages: typeof q.stages) =>
    spendVerdicts(q.lock, q.exec, q.policy, stages, q.revealed, q.cosig).find(v => v.code === 'R5')!;
  const forced = (read: boolean) => q.stages.map(s => s === qp[0]
    ? { ...s, puzzle: { ...s.puzzle!, hashtype: 0x83, singleClass: true, hashtypeRead: read } } : s);
  assert.equal(r5(forced(true)).level, 'critical');
  assert.match(r5(forced(true)).detail, /demonstrated theft/);
  const moot = r5(forced(false));
  assert.notEqual(moot.level, 'critical');
  assert.match(moot.detail, /empty \(OP_0\) public key/);
  assert.equal(r5(q.stages).level, 'ok');
});

// Negative controls ------------------------------------------------------------------------

function mutateItem(tx: Tx, nIn: number, pos: number, f: (b: Uint8Array) => void): Tx {
  const raw = Uint8Array.from(tx.raw);
  const t = parseTx(raw);
  // locate item `pos` of the scriptSig inside raw and flip it in place
  const ss = t.vin[nIn].scriptSig;
  let i = 0, k = 0;
  while (i < ss.length) {
    const op = ss[i];
    let n = 0, h = 1;
    if (op >= 1 && op <= 75) n = op; else if (op === 0x4c) { n = ss[i + 1]; h = 2; } else if (op === 0x4d) { n = ss[i + 1] | (ss[i + 2] << 8); h = 3; }
    if (k === pos) { f(ss.subarray(i + h, i + h + n)); break; }
    i += h + n; k++;
  }
  return parseTx(t.raw);
}

test('controls: one wrong HORS preimage fails at the EQUALVERIFY that binds it', () => {
  for (const [tx, nIn, spk] of [[PQB_SPEND, 0, PQB_SPK], [QSB_SPEND, 1, QSB_SPK]] as const) {
    const a = analyzeSpend(tx, nIn, spk)!;
    const pre = a.items.find(i => i.kind === 'hors-preimage')!;
    const bad = mutateItem(tx, nIn, pre.pos, b => { b[0] ^= 1; });
    const r = verifyInput(bad, nIn, spk, { trace: false });
    assert.equal(r.ok, false);
    assert.match(r.error!, /^EQUALVERIFY/);
  }
});

test('controls: one bit flipped in a recovered key fails a signature check', () => {
  const a = analyzeSpend(PQB_SPEND, 0, PQB_SPK)!;
  const key = a.items.find(i => i.kind === 'key' && i.slot?.startsWith('k0_'))!;
  const bad = mutateItem(PQB_SPEND, 0, key.pos, b => { b[b.length - 1] ^= 1; });
  const r = verifyInput(bad, 0, PQB_SPK, { trace: false });
  assert.equal(r.ok, false);
  assert.match(r.error!, /CHECKMULTISIGVERIFY failed/);
});

test('controls: the ECDSA co-signature is checked: a bit flipped in it, or in the owner’s key, fails', () => {
  const a = analyzeSpend(PQB_SPEND, 0, PQB_SPK)!;
  const sig = a.items.find(i => i.kind === 'cosig-sig')!, pk = a.items.find(i => i.kind === 'cosig-key')!;
  const badSig = mutateItem(PQB_SPEND, 0, sig.pos, b => { b[10] ^= 1; });
  const r1 = verifyInput(badSig, 0, PQB_SPK, { trace: false });
  assert.equal(r1.ok, false);
  assert.match(r1.error!, /CHECKSIGVERIFY failed/);
  const badKey = mutateItem(PQB_SPEND, 0, pk.pos, b => { b[b.length - 1] ^= 1; });
  const r2 = verifyInput(badKey, 0, PQB_SPK, { trace: false });
  assert.equal(r2.ok, false);
  assert.match(r2.error!, /^EQUALVERIFY/, 'a different key fails the HASH160 binding first');
});

test('controls: a lock whose co-signature lacks OP_DUP is flagged, not recognised as safe', () => {
  // OP_HASH160 <h> OP_EQUALVERIFY OP_CHECKSIGVERIFY with the key pushed twice lets a forger hash
  // the owner's key and sign with their own; the classifier must refuse the shape
  const s = PQB_SPK.slice();
  const at = classifyLock(PQB_SPK)!.template!.config.cosig!.offset;
  assert.equal(s[at], 0x76);
  s[at] = 0x61;   // OP_DUP -> OP_NOP: same size, so only the exact-form check can catch it
  const l = classifyLock(s);
  assert.ok(!l || l.family !== 'pqb' || l.verdicts.some(v => v.code === 'COSIG' && v.level === 'critical'));
});

test('controls: changing nLockTime moves the sighash and the pinning key stops verifying', () => {
  const raw = Uint8Array.from(PQB_SPEND.raw);
  raw[raw.length - 4] ^= 1;
  const r = verifyInput(parseTx(raw), 0, PQB_SPK, { trace: false });
  assert.equal(r.ok, false);
  assert.match(r.error!, /CHECKSIGVERIFY failed/);
  const raw2 = Uint8Array.from(QSB_SPEND.raw);
  raw2[raw2.length - 4] ^= 1;
  assert.equal(verifyInput(parseTx(raw2), 1, QSB_SPK, { trace: false }).ok, false);
});

test('templates: only the shipped scheme is bundled, with no seed material exported', () => {
  // the bundle ships exactly the branded configuration, with real and elided puzzles
  assert.deepEqual([...new Set(DATA.templates.map(t => t.config))], [SCHEME.config]);
  // every construction version, each with both kinds of template, and the latest among them
  assert.ok(DATA.latest in DATA.versions);
  for (const v of Object.keys(DATA.versions)) {
    const ts = DATA.templates.filter(t => t.version === v);
    assert.ok(ts.some(t => t.real_puzzles) && ts.some(t => !t.real_puzzles), v);
    assert.equal(DATA.versions[v].version, v);
  }
  assert.ok(DATA.templates.some(t => t.real_puzzles) && DATA.templates.some(t => !t.real_puzzles));
  for (const t of DATA.templates) assert.equal('seed' in t.params, false);
});

test('scanner: mainnet block 964,199 yields exactly one candidate, the QSB spend', async () => {
  const { gunzipSync } = await import('node:zlib');
  const { scanBlock } = await import('../src/pq/scan.ts');
  const raw = new Uint8Array(gunzipSync(readFileSync(new URL('./fixtures/main-block-964199.bin.gz', import.meta.url))));
  const s = scanBlock(raw, 964199);
  assert.equal(s.hash, '00000000000000000001a6e1437fb135437beb6544cce31872cf883a2ab5bbcf');
  assert.deepEqual(s.candidates.map(c => [c.txid, c.vin]), [['305a24ffea912b9cf428f29ebf952321c96dab5bab284fc0d0801562f5abab07', 1]]);
  assert.equal(s.found.length, 0);   // no lock is funded in this block
  // with the funding outpoint known, the spend is found directly
  const known = new Map([['43d8d42e3c2b986cd3791eae6ee09775eab2b16b78705305ded2e7b45a23c8b4:0', { lockId: 'd1cb', label: 'QSB' }]]);
  assert.equal(scanBlock(raw, 964199, known).found[0].txid, '305a24ffea912b9cf428f29ebf952321c96dab5bab284fc0d0801562f5abab07');
});

test('policy: every rule broken is listed, each tested on its own', () => {
  const names = (a: ReturnType<typeof analyzeSpend>) => a!.policy.violations.map(c => c.rule).sort();
  assert.deepEqual(names(analyzeSpend(QSB_SPEND, 1, QSB_SPK)), ['CLEANSTACK', 'CONST_SCRIPTCODE', 'STRICTENC', 'nonstandard-inputs']);
  // this PQB spend's puzzles are elided, so it breaks neither NULLFAIL nor STRICTENC (real puzzle
  // stages ignore a failing OP_CHECKSIG, which NULLFAIL rejects); the co-signature breaks nothing
  assert.deepEqual(names(analyzeSpend(PQB_SPEND, 0, PQB_SPK)), ['CLEANSTACK', 'CONST_SCRIPTCODE', 'nonstandard-inputs']);
  // both are far inside BIP-54's proposed 2,500 legacy-sigop limit
  assert.ok(analyzeSpend(QSB_SPEND, 1, QSB_SPK)!.policy.bip54Sigops <= 30);
  assert.ok(analyzeSpend(PQB_SPEND, 0, PQB_SPK)!.policy.bip54Sigops <= 30);
});

test('structure: selections collapse, rounds and stages are named', async () => {
  const { scriptStructure } = await import('../src/pq/structure.ts');
  const { tokenize } = await import('../src/btc/script.ts');
  const titles = (s: Uint8Array) => scriptStructure(classifyLock(s), tokenize(s)).filter(n => n.kind === 'unit').map(n => (n as { title: string }).title);
  const pqb = titles(PQB_SPK);
  assert.ok(pqb.includes('8 × selection (1.0–1.7)') && pqb.includes('9 × selection (2.0–2.8)'), pqb.join(' | '));
  assert.equal(pqb[1], 'co-signature: the owner’s ECDSA signature', pqb.join(' | '));
  const qsb = titles(QSB_SPK);
  assert.ok(qsb.includes('8 × signed selection (1.0–1.7)') && qsb.includes('2 × bonus selection (2.0–2.1)'), qsb.join(' | '));
});

test('decompiler: PQB opens 17 table entries; QSB leaves exactly one check unread', async () => {
  const { decompile } = await import('../src/pq/decompile.ts');
  const text = (d: { lines: { toks: { s: string }[] }[] }) => d.lines.map(l => l.toks.map(t => t.s).join(''));
  const r = decompile(analyzeSpend(PQB_SPEND, 0, PQB_SPK)!);
  const rl = text(r);
  assert.equal(rl.filter(l => /^assert C_\d+ == (hash160|ripemd160)\(pre[01]_\d\)$/.test(l)).length, 17);
  assert.ok(rl.includes('assert checksig(menu_sig, knpin)'));          // operand order as Core reads it
  assert.ok(rl.includes('assert checksig(cosig_sig, cosig_pk)'));
  assert.ok(rl.includes('assert depth() == 62'));
  assert.deepEqual(r.unread, []);
  const q = decompile(analyzeSpend(QSB_SPEND, 1, QSB_SPK)!);
  assert.equal(q.unread.length, 1);
  assert.ok(text(q).some(l => l.startsWith('return ok')));
  assert.ok(text(q).includes('assert checksig(sha256(key_nonce), key_puzzle)'));
});

test('stage map: IF/ELSE steps are marked as branches; untrusted text is escaped', async () => {
  const { scriptStructure } = await import('../src/pq/structure.ts');
  const { flowchart } = await import('../src/app/flowchart.ts');
  const { tokenize } = await import('../src/btc/script.ts');
  // OP_IF OP_DUP OP_HASH160 <20> OP_EQUALVERIFY OP_ELSE OP_2 OP_ENDIF OP_CHECKSIG
  const s = Uint8Array.from([0x63, 0x76, 0xa9, 0x14, ...new Array(20).fill(7), 0x88, 0x67, 0x52, 0x68, 0xac]);
  const nodes = scriptStructure(null, tokenize(s));
  const br = nodes.find(n => n.kind === 'if') as { then: unknown[]; else: unknown[] } | undefined;
  assert.ok(br && br.then.length && br.else.length);
  const svg = flowchart(nodes, tokenize(s)).s;
  assert.ok(svg.includes('if true') && svg.includes('otherwise'), 'both branches are labelled');
  assert.ok(!svg.includes('sm-fail') && !svg.includes('sm-ran'), 'a lock that never ran shows no run state');
  const nodes2 = scriptStructure(classifyLock(QSB_SPK), tokenize(QSB_SPK));
  (nodes2[1] as { title: string }).title = '<script>alert(1)</script>';
  assert.ok(!flowchart(nodes2, tokenize(QSB_SPK)).s.includes('<script>'));
});

// The replay's pinning candidates: this transaction with other nLockTime / nSequence values. With
// the real values it must reproduce the real puzzle digest, for both schemes.
test('pinning grind candidates reproduce the real digest', async () => {
  const { pinningGrind } = await import('../src/pq/candidate.ts');
  assert.equal(pinningGrind(analyzeSpend(PQB_SPEND, 0, PQB_SPK)!), null, 'elided puzzles: nothing to replay');
  for (const a of [analyzeSpend(QSB_SPEND, 1, QSB_SPK)!]) {
    const g = pinningGrind(a);
    assert.ok(g, 'real nLockTime / nSequence reproduce the pinning digest');
    assert.equal(g.locktime, a.tx.locktime);
    assert.notEqual(toHex(g.digest(g.locktime + 1, g.sequence)), toHex(g.digest(g.locktime, g.sequence)), 'nLockTime feeds the digest');
    assert.notEqual(toHex(g.digest(g.locktime, g.sequence ^ 1)), toHex(g.digest(g.locktime, g.sequence)), 'nSequence feeds the digest');
  }
});

// Every round's puzzle digest is SHA-256 of the key recovered by the one real check inside its
// CHECKMULTISIG, made over the script after FindAndDelete: what the replay shows per round.
test('round digests come from the post-deletion CHECKMULTISIG check', () => {
  for (const [a, spk] of [[analyzeSpend(QSB_SPEND, 1, QSB_SPK)!, QSB_SPK]] as const) {
    for (const r of ['round 1', 'round 2']) {
      const st = a.stages.filter(s => s.name === r);
      const d = toHex(st.find(s => s.puzzle)!.puzzle!.digest);
      const cms = st.find(s => s.kind === 'CHECKMULTISIG')!;
      assert.ok(cms.deleted.length > 0 && cms.code!.length < spk.length, `${r}: FindAndDelete shortened the script`);
      assert.ok(cms.checks!.some(c => toHex(sha256(c.key)) === d), `${r}: digest = SHA-256 of a key the CHECKMULTISIG checked`);
    }
  }
});

// StarkWare's fix: round 0 ends in OP_CHECKMULTISIGVERIFY instead of a CHECKMULTISIG whose result
// is never read. Such a lock must still be recognised as QSB, with every round enforced.
test('a fixed QSB lock (round 0 → CHECKMULTISIGVERIFY) is recognised, enforced, ~59 bits', async () => {
  const { tokenize, OP } = await import('../src/btc/script.ts');
  const { qsbSecurity } = await import('../src/pq/qsb.ts');
  const deployed = classifyLock(QSB_SPK)!;
  assert.equal(qsbSecurity(deployed.qsb!).value, '~37 bits');
  const fixed = QSB_SPK.slice();
  fixed[tokenize(QSB_SPK)[deployed.qsb!.rounds[0].endIndex].off] = OP.OP_CHECKMULTISIGVERIFY;
  const l = classifyLock(fixed)!;
  assert.equal(l.family, 'qsb');
  assert.deepEqual(l.qsb!.rounds.map(r => r.endsVerify), [true, false]);
  assert.ok(!l.verdicts.some(v => v.level === 'critical'), 'no critical verdicts');
  assert.equal(qsbSecurity(l.qsb!).value, '~59 bits');
  const { scanTx } = await import('../src/pq/scan.ts');
  const found: any[] = [];
  scanTx({ ...QSB_FUND, vout: [{ ...QSB_FUND.vout[0], script: fixed }] } as any, 1, 1, new Map(), found, []);
  assert.equal(found[0]?.label, 'QSB', 'the indexer finds fixed locks too');
});

// A spend whose lock the index hasn't seen funded yet (newest blocks are scanned first) is caught
// by its scriptSig's shape and confirmed by its prevout: both real spends must have that shape.
test('both real spends look like post-quantum witnesses to the block scanner', async () => {
  const { looksLikePqWitness } = await import('../src/pq/scan.ts');
  assert.ok(looksLikePqWitness(QSB_SPEND.vin[1].scriptSig), 'QSB spend');
  assert.ok(looksLikePqWitness(PQB_SPEND.vin[0].scriptSig), 'PQB spend');
  assert.ok(!looksLikePqWitness(QSB_SPEND.vin[0].scriptSig), 'its ordinary input does not');
});

// The replay's round candidates: the same transaction with other entries chosen. With the real
// choice they must reproduce the real scriptCode and digest, for every round of both schemes.
test('round grind candidates reproduce the real digests', async () => {
  const { roundGrind } = await import('../src/pq/candidate.ts');
  const { sigParts } = await import('../src/btc/der.ts');
  assert.equal(roundGrind(analyzeSpend(PQB_SPEND, 0, PQB_SPK)!, 'round 1'), null, 'elided puzzles: nothing to replay');
  for (const a of [analyzeSpend(QSB_SPEND, 1, QSB_SPK)!]) {
    for (const r of ['round 1', 'round 2']) {
      const g = roundGrind(a, r);
      assert.ok(g, `${r} reproduces`);
      const other = g.chosen.map((k, j) => g.entries[(g.entries.indexOf(k) + 1 + j) % g.entries.length]);
      assert.notEqual(toHex(g.digest(other)), toHex(a.stages.find(s => s.name === r && s.puzzle)!.puzzle!.digest), 'another choice, another digest');
      // every pinned byte of the real digest fits
      assert.ok(sigParts(a.stages.find(s => s.name === r && s.puzzle)!.puzzle!.digest).every(p => !p.pinned || p.ok));
    }
  }
});

test('secrets map: which one-time secrets a spend made public, and which are still closed', async () => {
  const { secretGroups, secretTally } = await import('../src/pq/secrets.ts');
  const lock = classifyLock(PQB_SPK)!;
  const a = analyzeSpend(PQB_SPEND, 0, PQB_SPK)!;
  const spend = { txid: PQB_SPEND.txid, a };
  const gs = secretGroups(lock, PQB_SPK, [spend]);
  // the shared table and one menu per stage, in the order the script pushes them
  assert.deepEqual(gs.map(g => [g.label, g.n, g.open.size]),
    [['Pinning menu', 12, 1], ['One-time table', 109, 17], ['Round 1 menu', 16, 1], ['Round 2 menu', 16, 1]]);
  assert.deepEqual(secretTally(gs), { n: 153, open: 20, reused: false });
  // PQB opens the one table at two depths: round 1 reveals the deeper secret (HASH160 is two
  // steps), round 2 the one above it (RIPEMD160, one step). Depth is what says how exposed an
  // entry is, so it is read off the trace rather than assumed.
  const table = gs.find(g => g.label === 'One-time table')!;
  assert.deepEqual(table.depths, [2, 1]);
  assert.equal([...table.open.values()].filter(r => r.steps === 2).length, 8);   // round 1
  assert.equal([...table.open.values()].filter(r => r.steps === 1).length, 9);   // round 2
  // which entries a spend opens is its own choice: read them off this spend
  const r1 = [...table.open].find(([, r]) => r.stage === 'round 1')![0];
  const r2 = [...table.open].find(([, r]) => r.stage === 'round 2')![0];
  const closedK = Array.from({ length: table.n }, (_, k) => k).find(k => !table.open.has(k))!;
  assert.equal(table.open.get(r1)!.steps, 2);
  assert.equal(table.open.get(r2)!.steps, 1);
  assert.ok(!table.open.has(closedK), 'an entry no spend opened stays closed');
  for (const r of table.open.values()) assert.deepEqual(r.txids, [PQB_SPEND.txid]);
  // an unspent lock has published nothing at all
  assert.deepEqual(secretTally(secretGroups(lock, PQB_SPK, [])), { n: 153, open: 0, reused: false });
  // two different spends of one lock: the reuse that breaks a one-time signature is visible here
  const twice = secretGroups(lock, PQB_SPK, [spend, { txid: 'ff'.repeat(32), a }]);
  assert.equal(secretTally(twice).reused, true);
  assert.deepEqual(twice.find(g => g.label === 'One-time table')!.open.get(r1)!.txids, [PQB_SPEND.txid, 'ff'.repeat(32)]);
  // QSB keeps a separate table per round, each opened at one depth
  const q = secretGroups(classifyLock(QSB_SPK)!, QSB_SPK, [{ txid: QSB_SPEND.txid, a: analyzeSpend(QSB_SPEND, 1, QSB_SPK)! }]);
  assert.deepEqual(q.map(g => [g.label, g.n, g.open.size, g.depths]),
    [['Round 1 table', 150, 8, [2]], ['Round 2 table', 150, 7, [2]]]);
  assert.deepEqual(secretTally(q), { n: 300, open: 15, reused: false });

  // every cell carries what the chain says about it, so hovering or tapping one shows the real
  // bytes: the commitment the script holds, and the preimage the spend published for it
  globalThis.localStorage ??= { getItem: () => null, setItem() {}, removeItem() {} } as unknown as Storage;
  const { secretsPanel } = await import('../src/app/secrets.ts');
  const panel = secretsPanel({ net: 'regtest', lock, script: PQB_SPK, spends: [spend] }).s;
  const opened = table.open.get(r1)!;
  const commit = table.commit.get(r1)!;
  assert.match(panel, new RegExp(`data-scp="${toHex(opened.preimage)}"`), 'an opened cell carries its preimage');
  assert.match(panel, new RegExp(`data-scc="${toHex(commit.hash)}"`), 'and the commitment it hashes to');
  assert.equal((panel.match(/data-scp="/g) ?? []).length, 20);   // one per published secret
  assert.equal((panel.match(/data-scc="/g) ?? []).length, 153);  // every entry shows its commitment
  const closed = panel.slice(panel.indexOf(`data-sck="${closedK}"`));
  assert.ok(!closed.slice(0, closed.indexOf('</i>')).includes('data-scp'), 'a closed entry publishes nothing');
  // the ECDSA half is not a one-time secret, so the map leaves it out
  assert.doesNotMatch(panel, /ECDSA co-signature/);
});

test('templates.gen.ts is the generator’s own output, not an edited copy', async () => {
  // The file is one JSON blob with its own sha256 in the header. A hand-edit of the data (a
  // find-and-replace across the tree, say) leaves that hash behind, and nothing else would
  // notice: the explorer reads the data and never checks it. This is the check.
  const { readFileSync } = await import('node:fs');
  const { createHash } = await import('node:crypto');
  const src = readFileSync(new URL('../src/pq/templates.gen.ts', import.meta.url), 'utf8').split('\n');
  const want = /sha256\(json\) = ([0-9a-f]{64})/.exec(src[1])?.[1];
  const body = src[2].replace(/^export const PQB = /, '').replace(/;$/, '');
  assert.equal(createHash('sha256').update(body).digest('hex'), want,
    'src/pq/templates.gen.ts was edited by hand: re-run `npm run templates`');
  JSON.parse(body);
});
