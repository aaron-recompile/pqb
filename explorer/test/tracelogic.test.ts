// The debugger's logic and markup, on the two real post-quantum spends that exist: the stage map,
// the jump targets, the stack diff, the plain-language signature check, and the wording rules
// the site holds itself to. No browser: the DOM part of the debugger is a function from state to
// markup, so it renders here too.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { toHex } from '../src/lib/bytes.ts';
import { parseTx } from '../src/btc/tx.ts';
import type { Tx } from '../src/btc/tx.ts';
import { OP, opName, tokenize } from '../src/btc/script.ts';
import type { Step } from '../src/btc/interpreter.ts';
import { analyzeSpend } from '../src/pq/analyze.ts';
import type { SpendAnalysis } from '../src/pq/analyze.ts';
import { after, altAt, before, buildModel, depthCurve, failureStep, opDoc, resolveGoto, sigInfo, stackAt, stepInfo, target } from '../src/app/tracelogic.ts';
import type { Go } from '../src/app/tracelogic.ts';

const fx = (n: string): Tx => parseTx(readFileSync(new URL('./fixtures/' + n, import.meta.url), 'utf8').trim());
const QSB_SPK = fx('main-43d8d42e3c2b986cd3791eae6ee09775eab2b16b78705305ded2e7b45a23c8b4.hex').vout[0].script;
const QSB_SPEND = fx('main-305a24ffea912b9cf428f29ebf952321c96dab5bab284fc0d0801562f5abab07.hex');
const PQB_SPK = fx('regtest-d6ac5e288bdcd050c0f5e8436fe331c45318f68cdb364ad41ffbdd7dca5f6ba2.hex').vout[0].script;
const PQB_SPEND = fx('regtest-32ddded68e0b202bd01a8e190569920a471e71a318b234f3802be81ebf1fd219.hex');

const qsb = analyzeSpend(QSB_SPEND, 1, QSB_SPK)!;
const pqb = analyzeSpend(PQB_SPEND, 0, PQB_SPK)!;
const both: [string, SpendAnalysis][] = [['QSB', qsb], ['PQB', pqb]];

test('phases tile the whole run, in order, and carry the display names', () => {
  for (const [name, a] of both) {
    const m = buildModel(a);
    assert.equal(m.phases[0].from, 0, name);
    assert.equal(m.phases[m.phases.length - 1].to, m.n - 1, name);
    m.phases.forEach((p, k) => {
      assert.ok(p.from <= p.to, `${name} ${p.name}`);
      if (k) assert.equal(p.from, m.phases[k - 1].to + 1, `${name} ${p.name} follows ${m.phases[k - 1].name}`);
      assert.ok(p.note.length > 20, `${name} ${p.name} has a note`);
      for (let i = p.from; i <= p.to; i++) assert.equal(m.phaseOf[i], k);
    });
    // the unlocking script is its own phase, and ends where the locking script begins
    assert.equal(m.phases[0].name, 'unlocking script');
    assert.equal(m.phases[1].from, m.spk);
  }
  // QSB writes "round 1 table" then "round 1": one stage to a reader
  assert.deepEqual(buildModel(qsb).phases.map(p => p.name), ['unlocking script', 'pinning', 'round 1', 'round 2']);
  // PQB's stage names agree with the Stages tab (round 1 is the first round, not the second)
  assert.deepEqual(buildModel(pqb).phases.map(p => p.name), ['unlocking script', 'depth guard', 'co-signature', 'pinning', 'shared table', 'round 1', 'round 2']);
  assert.deepEqual([...new Set(pqb.stages.map(s => s.name))], ['co-signature', 'pinning', 'round 1', 'round 2']);
});

test('jump targets: one signature step per stage check, one opening step per opening', () => {
  for (const [name, a] of both) {
    const m = buildModel(a);
    assert.equal(m.sig.length, a.stages.length, name);
    m.sig.forEach((i, k) => assert.equal(a.exec.steps[i].off, a.stages[k].off, `${name} sig ${k} is stage ${k}`));
    assert.equal(m.openAt.length, a.openings.length, name);
    for (const i of m.openAt) {
      const s = a.exec.steps[i];
      assert.equal(s.script, 'scriptPubKey');
      assert.ok(s.op === OP.OP_EQUAL || s.op === OP.OP_EQUALVERIFY, opName(s.op));
      assert.ok(m.opens.get(i)!.target.length > 0);
    }
    // the opening's commitment really is the literal the step compared
    for (const [i, o] of m.opens) assert.ok(a.exec.steps[i].consumed.includes(o.commitment));
    assert.equal(m.fail, -1);
    assert.equal(m.depth.length, m.n);
    assert.equal(Math.max(...m.depth), a.exec.steps.reduce((p, s) => Math.max(p, s.stack.length), 0));
  }
  assert.deepEqual(buildModel(qsb).sig, [59, 62, 480, 503, 913, 936]);
});

test('after / before find the neighbours in a sorted list', () => {
  const xs = [3, 8, 8, 20];
  assert.equal(after(xs, 0), 3); assert.equal(after(xs, 3), 8); assert.equal(after(xs, 8), 20); assert.equal(after(xs, 20), -1);
  assert.equal(before(xs, 21), 20); assert.equal(before(xs, 20), 8); assert.equal(before(xs, 8), 3); assert.equal(before(xs, 3), -1);
  assert.equal(after([], 0), -1); assert.equal(before([], 0), -1);
});

test('target: every jump lands somewhere real and never on the step it started from', () => {
  const GOS: Go[] = ['first', 'prev', 'next', 'last', 'prev10', 'next10', 'sig', 'sigprev', 'open', 'openprev', 'stage', 'stageprev', 'spk', 'fail'];
  for (const [name, a] of both) {
    const m = buildModel(a);
    for (const i of [0, 1, 57, 60, 100, m.n >> 1, m.n - 2, m.n - 1]) {
      for (const go of GOS) {
        const to = target(m, i, go);
        assert.ok(to === -1 || (to >= 0 && to < m.n && to !== i), `${name} ${go} from ${i} -> ${to}`);
      }
    }
    assert.equal(target(m, 0, 'prev'), -1);
    assert.equal(target(m, m.n - 1, 'next'), -1);
    assert.equal(target(m, 0, 'prev10'), -1);
    assert.equal(target(m, 3, 'prev10'), 0);
    assert.equal(target(m, 0, 'fail'), -1, 'a valid spend has nowhere to fail');
    // walking "next signature check" visits every one, in order, then stops
    const seen: number[] = [];
    for (let i = target(m, 0, 'sig'); i >= 0; i = target(m, i, 'sig')) seen.push(i);
    assert.deepEqual(seen, m.sig);
    // "next stage" walks the phase starts; "previous stage" mid-stage goes to this stage's start
    const starts: number[] = [];
    for (let i = target(m, 0, 'stage'); i >= 0; i = target(m, i, 'stage')) starts.push(i);
    assert.deepEqual(starts, m.starts.slice(1));
    const mid = m.phases[2].from + 1;
    assert.equal(target(m, mid, 'stageprev'), m.phases[2].from);
    assert.equal(target(m, m.phases[2].from, 'stageprev'), m.phases[1].from);
  }
});

test('go to: step numbers count from 1; bytes land on the push they are inside; bad input says why', () => {
  const m = buildModel(pqb);
  assert.deepEqual(resolveGoto(m, 'step', 1), { step: 0, note: '' });
  assert.equal(resolveGoto(m, 'step', m.n).step, m.n - 1);
  assert.equal(resolveGoto(m, 'step', 0).step, -1);
  assert.match(resolveGoto(m, 'step', m.n + 1).note, /579 steps/);
  // the PQB lock's last opcode is the OP_CHECKMULTISIG that closes its final round: going to
  // its byte lands on that very opcode (offsets are read off the lock: they move between versions)
  const toks = tokenize(PQB_SPK);
  const cmsv = toks.at(-1)!.off;
  assert.equal(toks.at(-1)!.op, OP.OP_CHECKMULTISIG);
  const at = resolveGoto(m, 'lock', cmsv);
  assert.equal(pqb.exec.steps[at.step].off, cmsv); assert.equal(pqb.exec.steps[at.step].op, OP.OP_CHECKMULTISIG);
  assert.equal(at.note, '');
  // a byte inside a multi-byte push lands on the push and says so
  const push = toks.filter(t => (t.data?.length ?? 0) >= 2 && t.off < cmsv).at(-1)!;
  const inside = resolveGoto(m, 'lock', push.off + 1);
  assert.equal(pqb.exec.steps[inside.step].off, push.off);
  assert.match(inside.note, new RegExp(`inside the OP_PUSHBYTES_${push.data!.length} that starts at byte ${push.off.toLocaleString('en-US')}`));
  assert.match(resolveGoto(m, 'lock', PQB_SPK.length).note, /past its end/);
  assert.equal(resolveGoto(m, 'unlock', 0).step, 0);
  assert.equal(resolveGoto(m, 'lock', Number.NaN).step, -1);
  assert.equal(resolveGoto(m, 'lock', -3).step, -1);
  assert.equal(resolveGoto(m, 'lock', 1.5).step, -1);
});

test('stack diff: pushes are new, a ROLL moves one item, a swap moves one of two, consumption is listed', () => {
  for (const [name, a] of both) {
    const m = buildModel(a), steps = a.exec.steps;
    // pushes
    const push = steps.findIndex(s => s.script === 'scriptPubKey' && s.op <= OP.OP_PUSHDATA4 && s.op !== 0);
    const pv = stackAt(m, push);
    assert.equal(pv.rows[0].mark, 'new', name);
    assert.equal(pv.added, 1);
    assert.equal(pv.total, pv.was + 1);
    // ROLL: the operand is consumed, the rolled item is moved to the top and nothing is new
    const roll = steps.findIndex(s => s.op === OP.OP_ROLL);
    const rv = stackAt(m, roll);
    assert.equal(rv.rows[0].mark, 'moved', `${name} ROLL`);
    assert.equal(rv.consumed.length, 1);
    assert.equal(rv.added, 0);
    assert.equal(rv.moved, 1);
    assert.equal(rv.total, rv.was - 1);
    // EQUALVERIFY: two consumed, no marks at all
    const eq = steps.findIndex(s => s.op === OP.OP_EQUALVERIFY);
    const ev = stackAt(m, eq);
    assert.equal(ev.consumed.length, 2);
    assert.deepEqual([ev.added, ev.moved], [0, 0]);
    assert.ok(ev.rows.every(r => r.mark === ''));
    // every step: rows are the real top of the stack, counts add up, nothing throws
    steps.forEach((s, i) => {
      const v = stackAt(m, i, 10);
      assert.equal(v.total, s.stack.length);
      assert.equal(v.rows.length, Math.min(10, s.stack.length));
      v.rows.forEach((r, d) => { assert.equal(r.item, s.stack[s.stack.length - 1 - d]); assert.equal(r.depth, d); });
      assert.equal(v.consumed, s.consumed);
      assert.ok(v.added <= s.produced.length, `${name} step ${i}`);
    });
  }
  // QSB's pinning SWAP exchanges two items: one is reported as moved, none as new
  const m = buildModel(qsb);
  const swap = qsb.exec.steps.findIndex(s => s.op === OP.OP_SWAP);
  const sv = stackAt(m, swap);
  assert.deepEqual([sv.added, sv.moved, sv.consumed.length], [0, 1, 0]);
  const prev = qsb.exec.steps[swap - 1].stack;
  assert.equal(sv.rows[0].item, prev[prev.length - 2]);
  assert.equal(sv.rows[1].item, prev[prev.length - 1]);
});

test('stack diff: a DUP is a new copy of an item that is already there', () => {
  const m = buildModel(qsb);
  const dup = qsb.exec.steps.findIndex(s => s.op === OP.OP_DUP);
  const v = stackAt(m, dup);
  assert.equal(v.rows[0].item, v.rows[1].item);
  assert.equal(v.rows[0].mark, 'new');
  assert.equal(v.rows[1].mark, '');
});

test('the alternate stack is replayed only when that reproduces the recorded height', () => {
  const x = new Uint8Array([1]), y = new Uint8Array([2]);
  const mk = (op: number, stack: Uint8Array[], alt: number, script: Step['script'] = 'scriptPubKey'): Step =>
    ({ script, index: 0, off: 0, op, executed: true, stack, alt, opCount: 0, consumed: [], produced: [] });
  const steps = [mk(OP.OP_1, [x, y], 0), mk(OP.OP_TOALTSTACK, [x], 1), mk(OP.OP_TOALTSTACK, [], 2), mk(OP.OP_FROMALTSTACK, [y], 1)];
  assert.deepEqual(altAt(steps, 0), []);
  assert.deepEqual(altAt(steps, 1), [y]);
  assert.deepEqual(altAt(steps, 2), [y, x]);
  assert.deepEqual(altAt(steps, 3), [y]);
  // a recorded height the replay cannot explain gives nothing rather than a guess
  assert.deepEqual(altAt([mk(OP.OP_NOP, [x], 3)], 0), []);
  // the alternate stack starts empty again for each script
  assert.deepEqual(altAt([mk(OP.OP_TOALTSTACK, [], 1, 'scriptSig'), mk(OP.OP_TOALTSTACK, [], 1)], 1), []);
});

test('signature check, QSB: pinning is enforced, round 1 is never read, round 2 ends the script', () => {
  const m = buildModel(qsb);
  const [pin, , , r1, , r2] = m.sig.map(i => sigInfo(m, i)!);
  assert.equal(pin.level, 'ok');
  assert.match(pin.lines.join(' '), /FindAndDelete cut 1 signature copy/);
  assert.match(pin.lines.join(' '), /recovery point/);
  assert.equal(r1.level, 'warn');
  assert.match(r1.verdict, /never read/);
  assert.equal(r1.checks.length, 10);
  assert.ok(r1.checks.every(c => c.ok));
  assert.match(r1.lines.join(' '), /FindAndDelete cut 10 signature copies/);
  assert.match(r1.lines.join(' '), /constant 1/);
  assert.equal(toHex(r1.digest!), '01' + '00'.repeat(31));
  assert.equal(r2.level, 'ok');
  assert.match(r2.verdict, /final top of the stack/);
  // QSB's puzzles are CHECKSIGVERIFY: the signature check has to pass, and says so
  const puzzle = sigInfo(m, m.sig[2])!;
  assert.equal(puzzle.level, 'ok');
  assert.match(puzzle.lines.join(' '), /strictly valid DER/);
  assert.equal(sigInfo(m, 0), null);
});

test('signature check, PQB: the co-signature is the ECDSA half; the SIGHASH_SINGLE bug is only claimed where it applies', () => {
  const m = buildModel(pqb);
  const infos = m.sig.map(i => sigInfo(m, i)!);
  // co-signature, pinning, round 1, round 2: all VERIFY forms (this spend's puzzles are elided)
  assert.deepEqual(infos.map(i => i.level), ['ok', 'ok', 'ok', 'ok']);
  assert.match(infos[0].lines.join(' '), /ECDSA half of the hybrid signature/);
  assert.match(infos[0].lines.join(' '), /it matched/);
  assert.match(infos[0].lines.join(' '), /SIGHASH_ALL/);
  assert.match(infos[0].lines.join(' '), new RegExp(`all ${PQB_SPK.length.toLocaleString('en-US')} bytes of it were hashed`));
  assert.doesNotMatch(infos[0].lines.join(' '), /recovery point/, 'the owner’s key is not recovered');
  assert.match(infos[1].lines.join(' '), /recovery point/);
  for (const i of infos) assert.doesNotMatch(i.lines.join(' '), /constant 1/, 'PQB has outputs to match, so no SIGHASH_SINGLE bug');
  assert.equal(infos[2].checks.length, 9);
  assert.match(infos[2].lines.join(' '), /FindAndDelete cut 8 signature copies/);
  // FindAndDelete's byte count is what the interpreter hashed
  const ev = pqb.exec.steps[m.sig[2]].sig!;
  assert.match(infos[2].lines.join(' '), new RegExp(`is ${ev.scriptCodeBytes.toLocaleString('en-US')} bytes instead of ${PQB_SPK.length.toLocaleString('en-US')}`));
});

test('every step has a role, a phase and an effect that can be shown; nothing breaks the wording rules', () => {
  const banned = [/scriptSig/i, /scriptPubKey/i, /lock id/i, /quantum-safe/i, /\bpolicy\b/i, /non-?standard/i];
  for (const [name, a] of both) {
    const m = buildModel(a);
    let generic = 0;
    a.exec.steps.forEach((s, i) => {
      const info = stepInfo(m, i);
      assert.ok(info.role.trim().length > 0, `${name} step ${i} (${info.op}) has no role`);
      assert.ok(info.phase, `${name} step ${i}`);
      if (info.roleIsGeneric) generic++;
      const text = [info.role, info.doc, ...info.effect, info.failure ?? '', ...(info.sig ? [info.sig.title, info.sig.verdict, ...info.sig.lines, ...info.sig.checks.flatMap(c => [c.keyLabel, c.sigLabel])] : [])].join('\n');
      for (const re of banned) assert.doesNotMatch(text, re, `${name} step ${i}: ${text.match(re)}`);
    });
    for (const p of m.phases) for (const re of banned) assert.doesNotMatch(p.note + p.title, re, `${name} ${p.name}`);
    assert.equal(generic, 0, `${name}: the lock names every step`);
  }
  // the fallback is the opcode's plain meaning, and is never empty for an opcode the scripts use
  for (const op of [OP.OP_ROLL, OP.OP_EQUALVERIFY, OP.OP_HASH160, OP.OP_CHECKSIG, OP.OP_CHECKMULTISIGVERIFY, OP.OP_DEPTH, OP.OP_1, OP.OP_0]) assert.ok(opDoc(op).length > 10, opName(op));
  assert.match(opDoc(0x21, new Uint8Array(33)), /33 bytes/);
});

test('effects: openings, hashes and the final stack are stated from the trace', () => {
  const m = buildModel(qsb), steps = qsb.exec.steps;
  const i = m.openAt[0];
  const info = stepInfo(m, i);
  assert.match(info.effect[0], /^Equal: .* matches HASH160\(#\d+ HORS secret\)\.$/);
  assert.equal(info.opens!.target, qsb.openings[0].target);
  const roll = steps.findIndex(s => s.op === OP.OP_ROLL);
  assert.match(stepInfo(m, roll).effect[0], /^Depth \d+ \(0 is the top, counted after the depth itself is removed\): moved /);
  const last = stepInfo(m, m.n - 1);
  assert.match(last.effect.at(-1)!, /^The script ended with 569 items on the stack and a true value on top/);
  assert.match(last.effect.at(-1)!, /The other 568 are never read\.$/);
});

function flipItem(tx: Tx, nIn: number, pos: number): Tx {
  const t = parseTx(Uint8Array.from(tx.raw));
  const ss = t.vin[nIn].scriptSig;
  let i = 0, k = 0;
  while (i < ss.length) {
    const op = ss[i];
    let n = 0, h = 1;
    if (op >= 1 && op <= 75) n = op; else if (op === 0x4c) { n = ss[i + 1]; h = 2; } else if (op === 0x4d) { n = ss[i + 1] | (ss[i + 2] << 8); h = 3; }
    if (k === pos) { ss[i + h] ^= 1; break; }
    i += h + n; k++;
  }
  return parseTx(t.raw);
}

test('a failing spend: the debugger knows where it stopped and says why', () => {
  const pre = pqb.items.find(i => i.kind === 'hors-preimage')!;
  const bad = analyzeSpend(flipItem(PQB_SPEND, 0, pre.pos), 0, PQB_SPK)!;
  assert.equal(bad.exec.ok, false);
  const m = buildModel(bad);
  const f = failureStep(bad);
  assert.ok(f > 0 && f === m.fail);
  assert.equal(bad.exec.steps.length, f + 1, 'nothing runs after the failure');
  assert.equal(bad.exec.steps[f].op, OP.OP_EQUALVERIFY);
  assert.equal(target(m, 0, 'fail'), f);
  const info = stepInfo(m, f);
  assert.match(info.failure!, /EQUALVERIFY/);
  assert.match(info.effect[0], /^Not equal: /);
  // the markers stop at the failure too, and the failed opening is not counted as a secret opened
  assert.ok(m.sig.every(i => i <= f));
  assert.ok(m.opens.has(f) && !m.openAt.includes(f));
  assert.equal(info.opensOk, false);
  assert.equal(stepInfo(m, m.openAt[0]).opensOk, true);
});

test('failure with no opcode to blame (the script ran out false) ends on the last step', () => {
  const fake = (ok: boolean, n: number, failedAt?: unknown) => ({ exec: { ok, steps: Array.from({ length: n }, () => ({})), failedAt } }) as unknown as SpendAnalysis;
  assert.equal(failureStep(fake(true, 5)), -1);
  assert.equal(failureStep(fake(false, 5)), 4);
  assert.equal(failureStep(fake(false, 0)), -1);
});

test('depth curve: at most one point per bucket, left to right, scaled to the tallest stack', () => {
  const m = buildModel(pqb);
  const c = depthCurve(m.depth, 100);
  assert.equal(c.length, 100);
  assert.equal(c[0][0], 0); assert.equal(c[99][0], 1);
  assert.ok(c.every(([x, y], k) => y >= 0 && y <= 1 && (k === 0 || x > c[k - 1][0])));
  assert.equal(Math.max(...c.map(p => p[1])), 1);
  assert.deepEqual(depthCurve([]), []);
  assert.equal(depthCurve([5], 100).length, 1);
  // tens of thousands of steps still draw in a few hundred points
  assert.equal(depthCurve(Array.from({ length: 30_000 }, (_, i) => i % 300)).length, 480);
});

test('the debugger renders every step of both spends, escapes what it prints, and says what it can do', async () => {
  globalThis.localStorage ??= { getItem: () => null, setItem() {}, removeItem() {} } as unknown as Storage;
  const { newTraceState, shell, opCard, stackParts, windowHtml } = await import('../src/app/debugger.ts');
  for (const [name, a] of both) {
    const st = newTraceState('1', a);
    const sh = shell('1', st.m).s;
    assert.match(sh, /<input type="range" class="tr-range"/);
    assert.match(sh, new RegExp(`max="${st.m.n - 1}"`));
    assert.equal((sh.match(/class="tr-chip/g) ?? []).length, st.m.phases.length);
    assert.match(sh, /Signature check/); assert.match(sh, /Secret opened/); assert.match(sh, /Back/);
    assert.match(sh, /Go to/); assert.match(sh, /<kbd>S<\/kbd> signature check/);
    assert.doesNotMatch(sh, /scriptSig|scriptPubKey|<script/i);
    for (let i = 0; i < st.m.n; i += 1) {
      st.i = i;
      const parts = [opCard(st, stepInfo(st.m, i)).s, windowHtml(st).s, stackParts(st, stackAt(st.m, i)).rows.s];
      for (const p of parts) assert.doesNotMatch(p, /<script|onerror=|javascript:|scriptSig|scriptPubKey/i, `${name} step ${i}`);
      assert.match(parts[1], /aria-current="step"/);
    }
    // the card tells an opening that worked from one that did not
    const open0 = st.m.openAt[0];
    st.i = open0;
    assert.match(opCard(st, stepInfo(st.m, open0)).s, /Opens <strong>.*<\/strong>: witness item #\d+.* equals the commitment/);
    // window: always the current line, and a full screen of them, clickable except lines never reached
    st.i = st.m.spk + 10;
    assert.equal((windowHtml(st).s.match(/class="tw-l/g) ?? []).length, 16);
    st.i = 0;
    assert.match(windowHtml(st).s, /class="tw-l cur"/);
  }
});

test('the debugger says a failed opening failed', async () => {
  globalThis.localStorage ??= { getItem: () => null, setItem() {}, removeItem() {} } as unknown as Storage;
  const { newTraceState, opCard } = await import('../src/app/debugger.ts');
  const bad = analyzeSpend(flipItem(PQB_SPEND, 0, pqb.items.find(i => i.kind === 'hors-preimage')!.pos), 0, PQB_SPK)!;
  const st = newTraceState('0', bad);
  st.i = st.m.fail;
  const card = opCard(st, stepInfo(st.m, st.i)).s;
  assert.match(card, /Tries to open <strong>.*<\/strong>.* does not equal the commitment/);
  assert.match(card, /class="tr-fail"/);
  assert.doesNotMatch(card, /The secret is public now/);
});
