// Bitcoin Core's own test vectors (src/test/data, Core 31.99, copied into test/core/):
// sighash.json for the legacy signature hash, script_tests.json for the interpreter, and the
// FindAndDelete cases from script_tests.cpp.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { concat, fromHex, toHex, utf8 } from '../src/lib/bytes.ts';
import { hash256 } from '../src/lib/hash.ts';
import { OP, encodeNum, pushBytes } from '../src/btc/script.ts';
import { findAndDelete, legacySighash } from '../src/btc/sighash.ts';
import { FLAGS, verifyInput } from '../src/btc/interpreter.ts';
import { parseTx, serializeTx } from '../src/btc/tx.ts';
import type { Tx } from '../src/btc/tx.ts';
import { reverse } from '../src/lib/bytes.ts';

const load = (n: string) => JSON.parse(readFileSync(new URL('./core/' + n, import.meta.url), 'utf8'));

test('FindAndDelete: every case from Core script_tests.cpp', () => {
  const h = fromHex;
  const S = (...ops: number[]) => Uint8Array.from(ops);
  const cases: [Uint8Array, Uint8Array, number, Uint8Array][] = [
    [S(0x51, 0x52), new Uint8Array(), 0, S(0x51, 0x52)],
    [S(0x51, 0x52, 0x53), S(0x52), 1, S(0x51, 0x53)],
    [S(0x53, 0x51, 0x53, 0x53, 0x54, 0x53), S(0x53), 4, S(0x51, 0x54)],
    [h('0302ff03'), h('0302ff03'), 1, new Uint8Array()],
    [h('0302ff030302ff03'), h('0302ff03'), 2, new Uint8Array()],
    [h('0302ff030302ff03'), h('02'), 0, h('0302ff030302ff03')],
    [h('0302ff030302ff03'), h('ff'), 0, h('0302ff030302ff03')],
    [h('0302ff030302ff03'), h('03'), 2, h('02ff0302ff03')],
    [h('02feed5169'), h('feed51'), 0, h('02feed5169')],
    [h('02feed5169'), h('02feed51'), 1, h('69')],
    [h('516902feed5169'), h('feed51'), 0, h('516902feed5169')],
    [h('516902feed5169'), h('02feed51'), 1, h('516969')],
    [S(0, 0, 0x51, 0x51), S(0, 0x51), 1, S(0, 0x51)],
    [S(0, 0, 0x51, 0, 0x51, 0x51), S(0, 0x51), 2, S(0, 0x51)],
    [h('0003feed'), h('03feed'), 1, h('00')],
    [h('0003feed'), h('00'), 1, h('03feed')],
  ];
  for (const [s, d, n, want] of cases) {
    const r = findAndDelete(s, d);
    assert.equal(r.found, n, `${toHex(s)} - ${toHex(d)}`);
    assert.equal(toHex(r.script), toHex(want), `${toHex(s)} - ${toHex(d)}`);
  }
});

test('legacy sighash: all of Core sighash.json', () => {
  const rows = load('sighash.json').filter((r: unknown[]) => r.length === 5);
  assert.ok(rows.length > 400);
  for (const [raw, script, nIn, ht, want] of rows as [string, string, number, number, string][]) {
    const tx = parseTx(raw);
    // Core's test uses the signed 32-bit hashtype as-is; the serialised form is its low 32 bits.
    const got = legacySighash(tx, nIn, fromHex(script), ht >>> 0);
    assert.equal(toHex(reverse(got)), want, `sighash vector ${raw.slice(0, 16)}… in ${nIn} ht ${ht}`);
  }
});

// Core's test-asm (core_io.cpp ParseScript) --------------------------------------------------
function parseCoreAsm(s: string): Uint8Array {
  const out: Uint8Array[] = [];
  for (const w of s.split(/[ \t\n]+/)) {
    if (!w) continue;
    if (/^-?\d+$/.test(w)) {
      const n = BigInt(w);
      if (n === -1n || (n >= 0n && n <= 16n)) out.push(Uint8Array.of(n === 0n ? 0 : n === -1n ? OP.OP_1NEGATE : Number(n) + 0x50));
      else out.push(pushBytes(encodeNum(n)));
    } else if (w.startsWith('0x') && w.length > 2) out.push(fromHex(w.slice(2)));
    else if (w.length >= 2 && w.startsWith("'") && w.endsWith("'")) out.push(pushBytes(utf8(w.slice(1, -1))));
    else {
      const name = w.startsWith('OP_') ? w : 'OP_' + w;
      const alias: Record<string, string> = { OP_FALSE: 'OP_0', OP_TRUE: 'OP_1', OP_NOP2: 'OP_CHECKLOCKTIMEVERIFY', OP_NOP3: 'OP_CHECKSEQUENCEVERIFY' };
      const op = OP[alias[name] ?? name];
      if (op === undefined) throw new Error('unknown opcode ' + w);
      out.push(Uint8Array.of(op));
    }
  }
  return concat(...out);
}

function spendingTx(scriptSig: Uint8Array, spk: Uint8Array, value = 0n): Tx {
  const credit = {
    version: 1, locktime: 0,
    vin: [{ txid: '00'.repeat(32), vout: 0xffffffff, scriptSig: Uint8Array.of(0, 0), sequence: 0xffffffff, witness: [] }],
    vout: [{ value, script: spk }],
  };
  const creditId = toHex(reverse(hash256(serializeTx(credit))));
  const spend = {
    version: 1, locktime: 0,
    vin: [{ txid: creditId, vout: 0, scriptSig, sequence: 0xffffffff, witness: [] }],
    vout: [{ value, script: new Uint8Array() }],
  };
  return parseTx(serializeTx(spend));
}

// Our error strings start with Core's error name (minus SCRIPT_ERR_), with a few spelled out.
function errorCode(e: string | undefined): string {
  if (!e) return 'OK';
  const head = e.split(/[: (]/)[0];
  const map: Record<string, string> = {
    EQUALVERIFY: 'EQUALVERIFY', VERIFY: 'VERIFY', NUMEQUALVERIFY: 'NUMEQUALVERIFY', CHECKSIGVERIFY: 'CHECKSIGVERIFY',
    CHECKMULTISIGVERIFY: 'CHECKMULTISIGVERIFY', NULLFAIL: 'NULLFAIL', OP_CODESEPARATOR: 'OP_CODESEPARATOR',
    SIG_FINDANDDELETE: 'SIG_FINDANDDELETE',
  };
  return map[head] ?? head;
}

test('interpreter: Core script_tests.json (non-witness cases)', () => {
  const rows = load('script_tests.json') as unknown[][];
  let run = 0, skipped = 0;
  const wrongVerdict: string[] = [], wrongCode: string[] = [];
  for (const r of rows) {
    if (r.length < 4 || Array.isArray(r[0])) { skipped++; continue; }
    const [sigAsm, spkAsm, flagStr, expect] = r as string[];
    let flags = 0;
    for (const f of flagStr.split(',').filter(Boolean)) {
      if (f === 'MINIMALIF') continue; // witness-only rule
      flags |= (FLAGS as Record<string, number>)[f] ?? 0;
    }
    let scriptSig: Uint8Array, spk: Uint8Array;
    try { scriptSig = parseCoreAsm(sigAsm); spk = parseCoreAsm(spkAsm); } catch { skipped++; continue; }
    // Witness programs (bare or P2SH-wrapped) need the segwit path, which the explorer never runs.
    const isWitProg = (s: Uint8Array) => s.length >= 4 && s.length <= 42 && (s[0] === 0 || (s[0] >= 0x51 && s[0] <= 0x60)) && s[1] === s.length - 2;
    if (isWitProg(spk) || (flags & FLAGS.WITNESS && /WITNESS/.test(String(expect)))) { skipped++; continue; }
    const tx = spendingTx(scriptSig, spk);
    const res = verifyInput(tx, 0, spk, { flags, trace: false });
    run++;
    const got = errorCode(res.error);
    if ((got === 'OK') !== (expect === 'OK')) wrongVerdict.push(`${sigAsm} | ${spkAsm} | ${flagStr}: want ${expect}, got ${res.error ?? 'OK'}`);
    else if (got !== expect && expect !== "OK") wrongCode.push(`${expect} vs ${got}: ${sigAsm} | ${spkAsm} | ${res.error}`);
  }
  assert.ok(run > 1000, `ran ${run}`);
  assert.deepEqual(wrongVerdict, [], `${wrongVerdict.length} wrong verdicts of ${run}`);
  // Error names are cosmetic, but they should agree too.
  assert.deepEqual(wrongCode, [], `${wrongCode.length} wrong error names of ${run}`);
});
