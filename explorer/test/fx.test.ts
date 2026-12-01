// The backdrop shader, rendered headless with vgpu/node (Dawn): it must compile, be dark enough
// to read text over (mean brightness well under half), and actually vary (not a flat fill).
// Skipped where no GPU adapter is available.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';

test('backdrop (scene + bloom chain) renders dark, varied pixels', async t => {
  const { resolveShader } = await import('@vgpu/wgsl/runtime');
  const resolved = await resolveShader({ entry: fileURLToPath(new URL('../src/app/fx/backdrop.wgsl', import.meta.url)) });
  let vg: typeof import('vgpu/node');
  let gpu;
  try { vg = await import('vgpu/node'); gpu = await vg.init(); } catch (e) { t.skip(`no GPU adapter: ${e instanceof Error ? e.message : e}`); return; }
  try {
    // the whole chain the browser runs: scene, bright pass, blur, composite
    const { bloomChain } = await import('../src/app/fx/bloom.ts');
    const [w, h] = [384, 216];
    const target = vg.target(gpu, { size: [w, h] });
    const chain = bloomChain(vg as never, gpu, [w, h], { time: 12, intensity: 1, aspect: w / h, scroll: 0, mouse: [0.5, 0.5] });
    vg.frame(gpu, f => chain.draw(f, target));
    const px = await target.color.read({ mipLevel: 0, region: 'all' });
    let sum = 0, min = 255, max = 0;
    for (let i = 0; i < px.length; i += 4) { const l = (px[i] + px[i + 1] + px[i + 2]) / 3; sum += l; min = Math.min(min, l); max = Math.max(max, l); }
    const mean = sum / (px.length / 4);
    assert.ok(mean > 5 && mean < 60, `mean brightness ${mean.toFixed(1)}`);
    assert.ok(max - min > 40, `contrast ${max - min}`);
  } finally { gpu.dispose(); }
  // the generated module the browser imports matches the resolver's output
  const gen = (await import('../src/app/fx/backdrop.wgsl.gen.ts')).default;
  const stripped = resolved.wgsl.replace(/^\/\/ vgsl-module: .*$/gm, '').replace(/\n{3,}/g, '\n\n');
  // vgsl mangles names with a hash of each module's absolute path, so a checkout elsewhere gets
  // other prefixes: number them in order of first use before comparing
  const canon = (s: string) => { const ids = new Map<string, number>(); return s.replace(/_vgsl_[0-9a-f]{8}__/g, m => `_vgsl_${ids.has(m) ? ids.get(m) : (ids.set(m, ids.size), ids.size - 1)}__`); };
  assert.equal(canon(gen), canon(stripped), 'backdrop.wgsl.gen.ts is stale: run npm run build');
  assert.ok(!gen.includes('/Users/'), 'no local paths ship');
});

// The processor path's specialised one-block hash has to be SHA-256 exactly, or the demo would
// score the wrong digests and the GPU cross-check below would start disagreeing with it.
test('the grind demo\u2019s specialised hash is SHA-256', async () => {
  const { sha256 } = await import('../src/lib/hash.ts');
  const { toHex } = await import('../src/lib/bytes.ts');
  const { _hash40 } = await import('../src/app/fx/grind.ts');
  const seed = new Uint8Array(32).map((_, i) => (i * 37 + 11) & 255);
  const sw = new Uint32Array(8), sv = new DataView(seed.buffer);
  for (let i = 0; i < 8; i++) sw[i] = sv.getUint32(i * 4);
  const buf = new Uint8Array(40); buf.set(seed);
  const dv = new DataView(buf.buffer);
  for (const n of [0, 1, 255, 65535, 2 ** 32 - 1, 2 ** 32, 2 ** 32 + 12345, 2 ** 40 + 7]) {
    const hi = Math.floor(n / 2 ** 32), lo = n >>> 0;
    dv.setUint32(32, hi); dv.setUint32(36, lo);
    assert.equal(toHex(_hash40(sw, hi, lo)), toHex(sha256(buf)), `counter ${n}`);
  }
});

// The GPU grinder must find exactly what the CPU finds: the first candidate reaching each level.
test('grind shader agrees with the CPU (sha256 + DER scoring)', async t => {
  let vg: typeof import('vgpu/node');
  let gpu;
  try { vg = await import('vgpu/node'); gpu = await vg.init(); } catch (e) { t.skip(`no GPU adapter: ${e instanceof Error ? e.message : e}`); return; }
  const { sha256 } = await import('../src/lib/hash.ts');
  const { level } = await import('../src/app/fx/grind.ts');
  const { isValidSignatureEncoding } = await import('../src/btc/der.ts');
  const WGSL = (await import('../src/app/fx/grind.wgsl.gen.ts')).default;
  try {
    const seed = new Uint8Array(32).map((_, i) => i * 7 + 1);
    const base = 2 ** 32 - 5000;                      // crosses the lo-word carry
    const job = vg.storage(gpu, 48, 'read'), hits = vg.storage(gpu, 32, 'read-write');
    const cs = vg.compute(gpu, WGSL, { set: { job, hits } });
    const words = new Uint32Array(12);
    const sv = new DataView(seed.buffer);
    for (let i = 0; i < 8; i++) words[i] = sv.getUint32(i * 4);
    words[8] = Math.floor(base / 2 ** 32); words[9] = base >>> 0; words[10] = 4;
    job.write(words); hits.write(new Uint32Array(8).fill(0xffffffff));
    cs.dispatch(1024);                                // 64 × 1024 × 4 = 262,144 candidates
    const r = new Uint32Array(await hits.read());
    const buf = new Uint8Array(40); buf.set(seed);
    const dv = new DataView(buf.buffer);
    const first: number[] = Array(8).fill(0xffffffff);
    for (let i = 0; i < 64 * 1024 * 4; i++) {
      const n = base + i;
      dv.setUint32(32, Math.floor(n / 2 ** 32)); dv.setUint32(36, n >>> 0);
      const d = sha256(buf), k = level(d);
      assert.equal(k === 8, isValidSignatureEncoding(d), 'level 8 is exactly a valid signature');
      for (let j = 0; j < k; j++) if (first[j] === 0xffffffff) first[j] = i;
    }
    assert.deepEqual([...r.slice(0, 8)], first);
    assert.ok(first[1] !== 0xffffffff, 'reached 2 bytes somewhere in 262k candidates');
  } finally { gpu.dispose(); }
});
