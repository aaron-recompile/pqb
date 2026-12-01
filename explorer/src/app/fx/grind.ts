// "Try the grind yourself": the browser really hashes candidates and shows how close each gets
// to reading as a signature (30 · 1d · 02 · …). It makes 2⁴⁶ tangible. The first bytes match in
// a blink; each further step takes hundreds of times longer, and a log-scale track shows how far
// the whole signature still is. Every hit records exactly how many tries it took.
//
// The hashing runs on the GPU through vgpu's compute() (grind.wgsl). Every GPU hit is re-checked
// on the CPU; on a mismatch, or without WebGPU, the search runs on the CPU. The display is
// interpolated between batches so it moves smoothly.

import GRIND_WGSL from './grind.wgsl.gen.ts';
import { sha256 } from '../../lib/hash.ts';
import { toHex } from '../../lib/bytes.ts';
import type { Html } from '../html.ts';
import { html } from '../html.ts';
import { icon } from './icons.ts';

/** 1 in this many random digests get at least this far (see sigLevel for what each step checks). */
const ODDS = [
  256,                                        // 1: 30
  65_536,                                     // 2: 1d
  16_777_216,                                 // 3: 02
  16_777_216 * 256 / 26,                      // 4: an R length of 1..26
  16_777_216 * 256 / 26 * 2,                  // 5: R not negative
  16_777_216 * 256 / 26 * 2 * 256,            // 6: 02 where R ends
  16_777_216 * 256 / 24 * 2 * 65_536,         // 7: S's length adds up (R must then be 1..24 long)
  16_777_216 * 256 / 24 * 4 * 65_536,         // 8: S not negative: a valid signature, ≈ 2⁴⁵·⁴
];
const LEVELS = ODDS.length;
const LEVEL_NAMES = ['1 byte', '2 bytes', '3 bytes', '4 bytes', '5 bytes', 'S’s tag', 'S’s length', 'a whole signature'];
const LEVEL_WHAT = ['30: “a sequence”', '1d: “29 bytes long”', '02: “an integer, R”', 'R’s length fits', 'R is not negative',
  '02 exactly where R ends: “an integer, S”', 'S’s length makes it all add up to 32', 'S is not negative: a valid signature'];
const MAX_LOG = 46;                     // the track runs from 1 try to 2⁴⁶

export function grindMarkup(): Html {
  const ticks = [0, 8, 16, 24, 32, 40, 46];
  const pos = (v: number) => `${(Math.log2(v) / MAX_LOG) * 100}%`;
  return html`<div class="grind" data-grind>
    <div class="gr-head">
      <div><div class="gr-title">Try the grind yourself <span class="gr-engine"></span></div>
        <div class="muted small">Your browser hashes candidates, looking for one whose SHA-256 reads as a signature. The first bytes come quickly. A whole signature is about 1 in 2⁴⁶, so how far you get depends on the machine you are on.</div></div>
      <button class="primary small gr-toggle">${icon.play()} Start grinding</button>
    </div>
    <div class="gr-live mono"><span class="gr-k">trying</span><span class="gr-cur">press start</span></div>
    <div class="gr-live gr-best-live mono" hidden><span class="gr-k">closest so far</span><span class="gr-bestd"></span></div>
    <div class="gr-legend small" hidden><span><i class="b-hdr"></i>header: 30 1d 02 and R’s length</span><span><i class="b-r"></i>R</span><span><i class="b-shdr"></i>S’s tag and length</span><span><i class="b-s"></i>S</span><span><i class="b-ht"></i>sighash flag</span><span class="muted">in the closest so far; grey where it doesn’t fit yet</span></div>
    <div class="gr-stats">
      <div><div class="gr-k">tried</div><div class="gr-v gr-tries">0</div></div>
      <div><div class="gr-k">per second</div><div class="gr-v gr-rate">0</div></div>
      <div><div class="gr-k">best so far</div><div class="gr-v gr-best">nothing yet</div></div>
      <div><div class="gr-k">a whole signature, at this speed</div><div class="gr-v gr-eta">-</div></div>
    </div>
    <div class="gr-track" aria-label="Tries so far, on a log scale">
      <div class="gr-track-head"><span class="gr-k">How far the search has got <span class="gr-key">marks 1–8 are the steps below; <b>8</b> is a whole signature</span></span><span class="gr-here mono"></span></div>
      <div class="gr-pins">${ODDS.map((o, i) => html`<span class="gr-pin${i === LEVELS - 1 ? ' gr-pin-last' : ''}" data-n="${i + 1}" style="left:${pos(o)}"><b>${i + 1}</b><i></i></span>`)}</div>
      <div class="gr-rail"><i class="gr-fill"></i></div>
      <div class="gr-ticks">${ticks.map(t => html`<span style="left:${(t / MAX_LOG) * 100}%">${t === 0 ? '1 try' : html`2<sup>${t}</sup>`}</span>`)}</div>
      <div class="gr-track-foot muted small">Tries so far, on a log scale: every gridline is 256× more tries than the one before. The marks are where each step is expected.</div>
    </div>
    <div class="gr-ladder">${LEVEL_NAMES.map((name, i) => html`<div class="gr-rung" data-n="${i + 1}">
      <span class="gr-n">${name}</span><span class="gr-what">${LEVEL_WHAT[i]}</span><span class="gr-odds">1 in ${fmtBig(ODDS[i])}</span>
      <code class="gr-hit mono">not yet</code><span class="gr-when">-</span></div>`)}</div>
    <details class="gr-why"><summary>Why do the first few steps arrive in seconds, and the last ones take hours?</summary>
      <p>A signature is a small structure, and every part of it is checked. The first five bytes are a fixed header: “a sequence, 29 bytes long, starting with an integer R, this long, not negative”. Random bytes match all five about once in 330 million tries. How long that takes depends on your hardware, so this page counts tries, not seconds.</p>
      <p>A whole signature also needs a <em>second</em> header in the middle (steps 6 and 7): S’s own <code>02</code> tag at the exact byte where R ends, and S’s length making the total come out at 32. Then S must not be negative (step 8). Those three are another 1 in about 140,000 on top. So a whole signature is about 1 in 47 trillion, or 2⁴⁵·⁴. Each puzzle in a real spending transaction is one such search, and there are three.</p>
    </details>
  </div>`;
}

function fmtBig(v: number): string {
  return v >= 1e12 ? `${(v / 1e12).toFixed(v >= 1e13 ? 0 : 1)} trillion` : v >= 1e9 ? `${(v / 1e9).toFixed(2)} billion` : v >= 1e6 ? `${(v / 1e6).toFixed(1)} million` : Math.round(v).toLocaleString('en-US');
}

/** An estimate, rounded so it doesn't flicker: "~40 min", "~35 hours", "~3 days". */
function round(sec: number): string {
  const r = (v: number) => (v >= 10 ? Math.round(v) : Math.round(v * 2) / 2);
  if (sec < 1) return 'under a second';
  if (sec < 60) return `${r(sec)} s`;
  if (sec < 3600) return `${r(sec / 60)} min`;
  if (sec < 86400 * 2) return `${r(sec / 3600)} hours`;
  return `${r(sec / 86400)} days`;
}

function dur(sec: number): string {
  if (sec < 0.001) return `${Math.max(1, Math.round(sec * 1e6))} µs`;
  if (sec < 1) return `${Math.round(sec * 1000)} ms`;
  if (sec < 90) return `${sec.toFixed(1)} s`;
  if (sec < 5400) return `${Math.round(sec / 60)} min`;
  if (sec < 86400 * 2) return `${(sec / 3600).toFixed(1)} hours`;
  if (sec < 86400 * 365 * 2) return `${Math.round(sec / 86400)} days`;
  return `${Math.round(sec / 86400 / 365).toLocaleString('en-US')} years`;
}

// ── the two engines: same candidates, same scoring ────────────────────────────────────────────

/** The candidate for counter n: seed (32 bytes) || n as a big-endian u64. */
function candidate(seed: Uint8Array, n: number): Uint8Array {
  const b = new Uint8Array(40);
  b.set(seed);
  const dv = new DataView(b.buffer);
  dv.setUint32(32, Math.floor(n / 2 ** 32));
  dv.setUint32(36, n >>> 0);
  return b;
}

/**
 * How far a digest reads as a 32-byte signature, 0..8, checking its parts in order (the same
 * steps as score() in grind.wgsl). 8 means IsValidSignatureEncoding holds.
 */
export function sigLevel(d: Uint8Array): number {
  if (d[0] !== 0x30) return 0;
  if (d[1] !== 29) return 1;
  if (d[2] !== 0x02) return 2;
  const lenR = d[3];
  if (lenR === 0 || 5 + lenR >= 32) return 3;
  if (d[4] & 0x80) return 4;
  if (d[lenR + 4] !== 0x02) return 5;
  const lenS = d[5 + lenR];
  if (lenS === 0 || lenR + lenS + 7 !== 32) return 6;
  if (d[lenR + 6] & 0x80) return 7;
  if (lenR > 1 && d[4] === 0 && !(d[5] & 0x80)) return 7;
  if (lenS > 1 && d[lenR + 6] === 0 && !(d[lenR + 7] & 0x80)) return 7;
  return 8;
}
export const level = sigLevel;

/** What each byte of a digest would be, read as a signature, and whether it fits yet. */
function roles(d: Uint8Array): { role: string; ok: boolean }[] {
  const out = [...d].map(() => ({ role: 'x', ok: false }));
  out[0] = { role: 'hdr', ok: d[0] === 0x30 };
  out[1] = { role: 'hdr', ok: d[1] === 29 };
  out[2] = { role: 'hdr', ok: d[2] === 0x02 };
  const lenR = d[3], rOk = lenR > 0 && 5 + lenR < 32;
  out[3] = { role: 'hdr', ok: rOk };
  if (!rOk) return out;
  for (let i = 4; i < 4 + lenR; i++) out[i] = { role: 'r', ok: i > 4 || !(d[4] & 0x80) };
  const lenS = d[5 + lenR], sOk = lenS > 0 && lenR + lenS + 7 === 32;
  out[4 + lenR] = { role: 'shdr', ok: d[4 + lenR] === 0x02 };
  out[5 + lenR] = { role: 'shdr', ok: sOk };
  if (sOk) {
    for (let i = 6 + lenR; i < 31; i++) out[i] = { role: 's', ok: i > 6 + lenR || !(d[6 + lenR] & 0x80) };
    out[31] = { role: 'ht', ok: true };
  }
  return out;
}

interface Batch { tries: number; first: (number | null)[] }   // first[k-1]: first counter reaching level k
interface Engine { kind: 'gpu' | 'cpu'; batch(base: number): Promise<Batch>; dispose(): void }

const SHA_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2]);
const SHA_W = new Uint32Array(64);
const SHA_D = new Uint8Array(32), SHA_DV = new DataView(SHA_D.buffer);

/**
 * SHA-256 of a 40-byte candidate (one block), with reused buffers: about 3x the general sha256().
 * The returned array is reused, so read it before the next call.
 */
function hash40(sw: Uint32Array, hi: number, lo: number): Uint8Array {
  const W = SHA_W;
  W[0] = sw[0]; W[1] = sw[1]; W[2] = sw[2]; W[3] = sw[3];
  W[4] = sw[4]; W[5] = sw[5]; W[6] = sw[6]; W[7] = sw[7];
  W[8] = hi; W[9] = lo; W[10] = 0x80000000; W[11] = 0; W[12] = 0; W[13] = 0; W[14] = 0; W[15] = 320;
  for (let i = 16; i < 64; i++) {
    const x = W[i - 15], y = W[i - 2];
    const s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
    const s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
    W[i] = (W[i - 16] + s0 + W[i - 7] + s1) | 0;
  }
  let a = 0x6a09e667, b = 0xbb67ae85, c = 0x3c6ef372, d = 0xa54ff53a;
  let e = 0x510e527f, f = 0x9b05688c, g = 0x1f83d9ab, h = 0x5be0cd19;
  for (let i = 0; i < 64; i++) {
    const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
    const t1 = (h + S1 + ((e & f) ^ (~e & g)) + SHA_K[i] + W[i]) | 0;
    const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
    const t2 = (S0 + ((a & b) ^ (a & c) ^ (b & c))) | 0;
    h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
  }
  SHA_DV.setUint32(0, (a + 0x6a09e667) >>> 0); SHA_DV.setUint32(4, (b + 0xbb67ae85) >>> 0);
  SHA_DV.setUint32(8, (c + 0x3c6ef372) >>> 0); SHA_DV.setUint32(12, (d + 0xa54ff53a) >>> 0);
  SHA_DV.setUint32(16, (e + 0x510e527f) >>> 0); SHA_DV.setUint32(20, (f + 0x9b05688c) >>> 0);
  SHA_DV.setUint32(24, (g + 0x1f83d9ab) >>> 0); SHA_DV.setUint32(28, (h + 0x5be0cd19) >>> 0);
  return SHA_D;
}
export const _hash40 = hash40;   // for the test that pins it to sha256()

function cpuEngine(seed: Uint8Array): Engine {
  const sw = new Uint32Array(8);
  const sv = new DataView(seed.buffer, seed.byteOffset, 32);
  for (let i = 0; i < 8; i++) sw[i] = sv.getUint32(i * 4);
  return {
    kind: 'cpu',
    async batch(base) {
      await new Promise(r => requestAnimationFrame(r));
      const first: (number | null)[] = Array(LEVELS).fill(null);
      const until = performance.now() + 14;
      let n = base;
      while (performance.now() < until) {
        for (let j = 0; j < 64; j++, n++) {
          const k = level(hash40(sw, Math.floor(n / 2 ** 32), n >>> 0));
          for (let i = 0; i < k; i++) if (first[i] === null) first[i] = n;
        }
      }
      return { tries: n - base, first };
    },
    dispose() {},
  };
}

const WG = 64, GROUPS = 4096, THREADS = WG * GROUPS;

/** The GPU engine, or the reason there isn't one (shown, so the slower CPU rate makes sense). */
async function gpuEngine(seed: Uint8Array): Promise<Engine | { why: string }> {
  if (!('gpu' in navigator)) return { why: 'This browser doesn’t offer WebGPU, so the search runs on the processor, roughly a hundred times slower than a graphics card.' };
  try {
    const { init, compute, storage } = await import('vgpu');
    const gpu = await init();
    const job = storage(gpu, 48, 'read');
    const hits = storage(gpu, 32, 'read-write');
    const cs = compute(gpu, GRIND_WGSL, { label: 'grind', set: { job, hits } });
    const words = new Uint32Array(12);
    const sv = new DataView(seed.buffer, seed.byteOffset, 32);
    for (let i = 0; i < 8; i++) words[i] = sv.getUint32(i * 4);
    const none = new Uint32Array(8).fill(0xffffffff);
    let iters = 4;
    return {
      kind: 'gpu',
      async batch(base) {
        words[8] = Math.floor(base / 2 ** 32); words[9] = base >>> 0; words[10] = iters;
        job.write(words);
        hits.write(none);
        const t = performance.now();
        cs.dispatch(GROUPS);
        const r = new Uint32Array(await hits.read());
        const ms = performance.now() - t;
        const tries = THREADS * iters;
        // aim for ~70 ms a dispatch: long enough to be efficient, short enough to stay responsive
        iters = Math.max(1, Math.min(4096, Math.round(iters * Math.min(4, Math.max(0.25, 70 / Math.max(ms, 1))))));
        return { tries, first: [...r.slice(0, LEVELS)].map(x => (x === 0xffffffff ? null : base + x)) };
      },
      dispose() { gpu.dispose(); },
    };
  } catch (e) {
    return { why: `WebGPU is there but would not start (${e instanceof Error ? e.message : String(e)}), so the search is running on the processor instead, which is far slower.` };
  }
}

// ── the widget ────────────────────────────────────────────────────────────────────────────────

export function mountGrinds(root: ParentNode): void {
  root.querySelectorAll<HTMLElement>('[data-grind]:not([data-mounted])').forEach(el => {
    el.dataset.mounted = '1';
    const q = (s: string) => el.querySelector(s) as HTMLElement;
    const btn = q('.gr-toggle'), cur = q('.gr-cur'), tries = q('.gr-tries'), rate = q('.gr-rate'), best = q('.gr-best'), eta = q('.gr-eta'), badge = q('.gr-engine');
    const fill = q('.gr-fill'), here = q('.gr-here'), bestd = q('.gr-bestd');
    let textAt = 0, bestShown = 0;
    const rungs = [...el.querySelectorAll<HTMLElement>('.gr-rung')], pins = [...el.querySelectorAll<HTMLElement>('.gr-pin')];
    const START = btn.innerHTML;
    const seed = crypto.getRandomValues(new Uint8Array(32));
    let engine: Engine | null = null, running = false, gone = false, looping = false;
    // the engine's side: tries confirmed, time spent (pauses excluded), smoothed rate
    let done = 0, inflight = 0, active = 0, speed = 0, lastAt = 0;
    // what each level's first hit was: how many tries it took, when, and its digest
    const hits: ({ tries: number; at: number; digest: Uint8Array } | null)[] = Array(LEVELS).fill(null);
    const shown = Array(LEVELS).fill(false);
    let flash: { digest: Uint8Array; k: number; until: number } | null = null;

    const setText = (e: HTMLElement, v: string) => { if (e.textContent !== v) e.textContent = v; };
    // the live candidate: plain, the same every frame
    const showLive = (d: Uint8Array) => setText(cur, toHex(d).match(/../g)!.join(' '));
    // the closest so far, coloured by what each byte would be in a signature
    const showBest = (d: Uint8Array) => {
      bestd.textContent = '';
      bestd.classList.remove('muted');
      const rs = roles(d);
      toHex(d).match(/../g)!.forEach((b, i) => { const s = document.createElement('span'); s.textContent = b; s.className = rs[i].ok ? `b-${rs[i].role}` : 'b-no'; bestd.appendChild(s); bestd.append(' '); });
    };



    // drawn every frame: the counters move between batches at the measured speed
    const frame = () => {
      if (gone) return;
      const now = performance.now();
      const n = running && speed > 0 ? Math.min(done + inflight, done + speed * (now - lastAt) / 1000) : done;
      setText(tries, fmtBig(n));
      const lg = n > 1 ? Math.log2(n) : 0;
      fill.style.width = `${Math.min(100, (lg / MAX_LOG) * 100)}%`;
      setText(here, n > 1 ? `you are here: about 2^${lg.toFixed(1)} tries` : '');
      // a hit appears when the count passes it, so each lands at its own moment
      let bestK = 0;
      hits.forEach((h, i) => {
        if (!h || h.tries > n) return;
        bestK = i + 1;
        if (shown[i]) return;
        shown[i] = true;
        const row = rungs[i];
        row.classList.add('hit'); pins[i].classList.add('hit');
        (row.querySelector('.gr-hit') as HTMLElement).textContent = toHex(h.digest).slice(0, 24) + '…';
        // one candidate can clear several steps at once (a 4-byte hit has even odds of a non-negative R)
        const same = i > 0 && hits[i - 1]?.tries === h.tries;
        (row.querySelector('.gr-when') as HTMLElement).textContent = same ? 'the same candidate as above' : `after ${h.tries.toLocaleString('en-US')} tries · ${dur(h.at)}`;
        flash = { digest: h.digest, k: i + 1, until: now + 900 };
      });
      setText(best, bestK ? LEVEL_NAMES[bestK - 1] : 'nothing yet');
      if (bestK > bestShown) {
        // the closest-so-far line (and its key) appears with the first hit
        if (!bestShown) { q('.gr-best-live').hidden = false; q('.gr-legend').hidden = false; }
        bestShown = bestK; showBest(hits[bestK - 1]!.digest);
      }
      // rates and waits: from the average speed, refreshed every 2 s, so they read steadily
      const avg = active > 0 ? done / active : 0;
      if (now - textAt > 2000 && avg > 0) {
        textAt = now;
        setText(rate, fmtBig(avg));
        setText(eta, round(ODDS[LEVELS - 1] / avg));
        rungs.forEach((row, i) => {
          // memoryless: from here on, the wait is the same however long it has run
          if (!shown[i]) setText(row.querySelector('.gr-when') as HTMLElement, `expected in ~${round(ODDS[i] / avg)}`);
        });
      }
      if (flash && now < flash.until) { if (cur.dataset.f !== '1') { showLive(flash.digest); cur.dataset.f = '1'; cur.classList.add('gr-flash'); } }
      else if (running) { cur.dataset.f = ''; cur.classList.remove('gr-flash'); showLive(sha256(candidate(seed, Math.floor(n)))); }
      requestAnimationFrame(frame);
    };

    const loop = async () => {
      if (looping) return;
      looping = true;
      while (running && !gone) {
        const base = done;
        const t = performance.now();
        const b = await engine!.batch(base);
        const dt = (performance.now() - t) / 1000;
        for (let k = 1; k <= LEVELS; k++) {
          const c = b.first[k - 1];
          if (c === null || hits[k - 1]) continue;
          const d = sha256(candidate(seed, c));
          if (level(d) < k) {
            // the GPU reported a hit the CPU cannot reproduce: trust only the CPU from here on
            engine!.dispose(); engine = cpuEngine(seed); badge.textContent = 'on your processor'; badge.classList.remove('gpu');
            break;
          }
          // when, within this batch, that candidate came up
          hits[k - 1] = { tries: c + 1, at: active + dt * ((c - base) / b.tries), digest: d };
        }
        active += dt;
        done += b.tries;
        inflight = b.tries;
        speed = speed ? speed * 0.8 + (b.tries / dt) * 0.2 : b.tries / dt;
        lastAt = performance.now();
      }
      inflight = 0;
      looping = false;
    };

    btn.addEventListener('click', async () => {
      running = !running;
      if (!running) { btn.innerHTML = START.replace('Start grinding', 'Resume'); return; }
      btn.innerHTML = icon.pause().s + ' Pause';
      if (!engine) {
        badge.textContent = 'starting…';
        const got = await gpuEngine(seed);
        if ('why' in got) {
          engine = cpuEngine(seed);
          badge.textContent = 'on your processor';
          badge.dataset.tip = got.why;
        } else {
          engine = got;
          badge.textContent = 'on your GPU';
        }
        badge.classList.toggle('gpu', engine.kind === 'gpu');
        requestAnimationFrame(frame);
      }
      lastAt = performance.now();
      loop();
    });
    // stop, and free the GPU, when it leaves the page (navigation replaces the element)
    const obs = new MutationObserver(() => {
      if (!el.isConnected) { gone = true; running = false; engine?.dispose(); obs.disconnect(); }
    });
    obs.observe(document.body, { childList: true, subtree: true });
  });
}
