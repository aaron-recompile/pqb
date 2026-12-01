// The vast.ai-API-only fleet, against a fake vast.ai with the real one's limits (32 KB env,
// 16 KB onstart, ~1012-char label, logs through request_logs).
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { Fleet, GRINDER_PATH, LIMITS, bootScript, toBase64 } from '../src/fleet.js';
import { HitChecker, Packet, problemFromPacket, quoteBigInts } from '../src/grind.js';
import { Vast } from '../src/vast.js';

const V = JSON.parse(quoteBigInts(readFileSync(new URL('../../test/vectors.json', import.meta.url), 'utf8')));
const KEY = 'a'.repeat(64);
const IMG = 'ghcr.io/example/pq-grinder:1';

/** A fake vast.ai: rents, serves logs, and enforces the limits the probes measured. */
function fakeVast(opts: { hits: (box: number) => string[]; offers?: number; boom?: boolean }) {
  const state = { created: [] as any[], labels: new Map<number, string>(), destroyed: [] as number[],
    logCalls: 0, env: '' };
  let next = 1000;
  const fetchFn = (async (url: string, init: RequestInit = {}) => {
    const path = url.replace(/^https:\/\/[^/]+\/api\/v0/, '');
    const body = init.body ? JSON.parse(String(init.body)) : {};
    if (path === '/bundles/') {
      return Response.json({ offers: Array.from({ length: opts.offers ?? 2 }, (_, i) => ({
        id: 500 + i, num_gpus: 2, dph_total: 0.8, geolocation: 'US' })) });
    }
    if (path === '/users/current/') return Response.json({ credit: 25 });
    if (path.startsWith('/asks/')) {
      const env = Object.entries(body.env ?? {}).reduce((a, [k, v]) => a + k.length + String(v).length, 0);
      if (env > 32 * 1024) return Response.json({ success: false, msg: 'env > 32KB' }, { status: 400 });
      if ((body.onstart ?? '').length > 16384) return Response.json({ success: false, msg: 'args' }, { status: 400 });
      state.env = String((body.env ?? {}).PQ_PACKET ?? '');
      const id = next++;
      state.created.push({ id, body });
      state.labels.set(id, body.label);
      return Response.json({ success: true, new_contract: id });
    }
    const m = /^\/instances\/(\d+)\/(\?.*)?$/.exec(path);
    if (m && init.method === 'GET') {
      const id = Number(m[1]);
      if (state.destroyed.includes(id)) return Response.json({ instances: null });
      return Response.json({ instances: { id, actual_status: 'running', label: state.labels.get(id) } });
    }
    if (m && init.method === 'PUT') {
      if ((body.label ?? '').length > 1012) return Response.json({ msg: 'label' }, { status: 400 });
      state.labels.set(Number(m[1]), body.label);
      return Response.json({ success: true });
    }
    if (m && init.method === 'DELETE') { state.destroyed.push(Number(m[1])); return Response.json({ success: true }); }
    const lm = /^\/instances\/request_logs\/(\d+)\/$/.exec(path);
    if (lm) { state.logCalls++; return Response.json({ success: true, result_url: 'https://logs.example/' + lm[1] }); }
    if (path === '/instances/' || path.startsWith('/instances/?')) {
      return Response.json({ instances: state.created.filter((c) => !state.destroyed.includes(c.id)).map((c) => ({ id: c.id })) });
    }
    if (url.startsWith('https://logs.example/')) {
      const id = Number(url.split('/').pop());
      if (opts.boom) return new Response('nope', { status: 500 });
      const n = state.created.findIndex((c) => c.id === id);
      return new Response(['@boot problem 1 bytes', ...opts.hits(n).map((h) => '@hit ' + h)].join('\n'));
    }
    return new Response('?', { status: 404 });
  }) as unknown as typeof fetch;
  return { state, vast: new Vast(KEY, { fetch: fetchFn }) };
}

const stage = (i: number) => V.grind[i];
// these replay a real solved hit; the vectors carry one only once the script's grind has run
const NO_SOLVE = V.grind.some((g: { solved: unknown }) => g.solved === null) &&
  'the vectors carry no real solve of this script (regenerate with PQB_E2E_GRIND_DIR)';
const packetOf = (i: number) => stage(i).packet as Packet;

test('the boot script and the packet fit vast.ai\'s measured limits', async () => {
  const boot = bootScript({ deadmanSeconds: 1800, deadline: 2e9, gpus: 8 });
  assert.ok(boot.length < LIMITS.onstartBytes, `boot script ${boot.length} B`);
  assert.match(boot, /CONTAINER_API_KEY/);
  assert.match(boot, /selfdestroy/);
  assert.ok(boot.includes(GRINDER_PATH), 'the boot script runs the grinder from the image');
  assert.ok(!boot.includes(KEY));
  for (const row of V.grind) {
    const prob = problemFromPacket(row.packet as Packet);
    const raw = new TextEncoder().encode(JSON.stringify(prob, (_k, v) => (typeof v === 'bigint' ? v.toString() : v)));
    assert.ok(toBase64(raw).length < LIMITS.envBytes * 4, 'sanity');
  }
});

test('a stage is ground, solved, and every box destroyed', { skip: NO_SOLVE }, async () => {
  const solvedLine = stage(0).solved.line;
  const { state, vast } = fakeVast({ hits: (n) => (n === 0 ? [solvedLine] : []) });
  const seen: string[] = [];
  let t = 0;
  const fleet = new Fleet(vast, { gpus: 4, maxUsd: 5, image: IMG, now: () => t, sleep: async () => { t += 15000; },
    onProgress: (p) => seen.push(p.kind) });
  const plan = await fleet.plan();
  assert.equal(plan.gpus, 4);
  assert.equal(plan.credit, 25);
  const r = await fleet.grindStage(packetOf(0));
  assert.equal(r.solved, true);
  assert.equal(r.checker.stats().fullSolutions, 1);
  assert.equal(state.created.length, 2);
  assert.equal(state.destroyed.length, 2, 'every box destroyed');
  assert.ok(seen.includes('solved'));
  // the work went in as base64 gzip, under the env limit, and the packet is public data only
  assert.ok(state.env.length > 100 && state.env.length < LIMITS.envBytes);
  assert.ok(!state.env.includes(KEY));
  assert.ok(state.created.every((c) => c.body.label.startsWith('GO')));
});

test('a lying box is caught, and the boxes still go away', { skip: NO_SOLVE }, async () => {
  const bad = stage(0).solved.line.replace(/\d+$/, '9');
  const { state, vast } = fakeVast({ hits: () => [bad] });
  let t = 0;
  const fleet = new Fleet(vast, { gpus: 2, maxUsd: 5, image: IMG, now: () => t, sleep: async () => { t += 15000; } });
  await assert.rejects(fleet.grindStage(packetOf(0)), /does not reproduce|does not parse|menu entry/);
  assert.equal(state.destroyed.length, state.created.length);
  assert.ok(state.created.length > 0);
});

test('the cap and the stop button end the run, and destroy everything', async () => {
  for (const mode of ['cap', 'stop'] as const) {
    let t = 0;
    const { state, vast } = fakeVast({ hits: () => [] });
    const fleet = new Fleet(vast, {
      gpus: 2, maxUsd: mode === 'cap' ? 0.01 : 99, image: IMG, sleep: async () => { t += 3.6e6; },
      now: () => t, shouldStop: () => mode === 'stop' && t > 3.6e6,
    });
    const r = await fleet.grindStage(packetOf(1));
    assert.equal(r.solved, false);
    assert.equal(r.stoppedBecause, mode === 'cap' ? 'cap' : 'stopped');
    assert.equal(state.destroyed.length, state.created.length);
    // the boxes are gone, their bill is not: a caller adds this to what the withdrawal cost
    const spent = fleet.spentUsd();
    assert.ok(spent > 0, 'spentUsd survives destroying the boxes');
    t += 3.6e6;
    assert.equal(fleet.spentUsd(), spent, 'a destroyed box costs nothing more');
  }
});

test('refusing the plan rents nothing', async () => {
  const { state, vast } = fakeVast({ hits: () => [] });
  const fleet = new Fleet(vast, { gpus: 2, maxUsd: 5, image: IMG, confirm: async () => false, sleep: async () => {} });
  const r = await fleet.grindStage(packetOf(0));
  assert.equal(r.stoppedBecause, 'not confirmed');
  assert.equal(state.created.length, 0);
});

test('an unreadable log is survivable, not a crash', async () => {
  let t = 0;
  const { state, vast } = fakeVast({ hits: () => [], boom: true });
  const fleet = new Fleet(vast, { gpus: 2, maxUsd: 0.01, image: IMG, now: () => t,
    sleep: async () => { t += 3.6e6; } });
  const r = await fleet.grindStage(packetOf(0));
  assert.equal(r.solved, false);
  assert.equal(state.destroyed.length, state.created.length);
});

test('a hit is checked with the real checker, not trusted', { skip: NO_SOLVE }, () => {
  const p = packetOf(2);
  const ck = new HitChecker(p, problemFromPacket(p));
  ck.check(stage(2).solved.line);
  assert.equal(ck.bestFull, true);
});

test('a fleet without a grinder image refuses to rent', async () => {
  const { state, vast } = fakeVast({ hits: () => [] });
  const fleet = new Fleet(vast, { gpus: 2, maxUsd: 5, image: '', sleep: async () => {} });
  await assert.rejects(fleet.grindStage(packetOf(0)), /no grinder image/);
  assert.equal(state.created.length, 0);
});
