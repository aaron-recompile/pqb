// Backdrop frames for the social preview images, rendered headless through the same shader and
// bloom chain the site runs in the browser (see tools/render-backdrop.ts). One frame per card, at
// a different moment and with the light in a different place, so the cards are a family rather
// than one picture repeated.
//
//   node tools/render-og.ts [outdir]      -> <outdir>/<name>.png, 1200x630
//
// tools/og.py draws the type on top. `npm run og` runs both.

import { mkdirSync, writeFileSync } from 'node:fs';
import { PNG } from 'pngjs';
import * as v from 'vgpu/node';
import { bloomChain } from '../src/app/fx/bloom.ts';

const out = process.argv[2] ?? 'tools/.og-frames';
mkdirSync(out, { recursive: true });

/** 1200x630 is what Open Graph and Twitter's large card both want. */
const [w, h] = [1200, 630];

/** name, time, intensity, where the light sits (0-1 of the frame) */
const FRAMES: [string, number, number, [number, number]][] = [
  ['home', 12, 1, [0.72, 0.3]],
  ['learn', 31, 0.95, [0.3, 0.35]],
  ['compare', 47, 0.95, [0.5, 0.25]],
  ['decode', 63, 0.9, [0.75, 0.6]],
  ['tx', 88, 1, [0.62, 0.45]],
  ['lock', 104, 0.95, [0.35, 0.55]],
  ['block', 126, 0.95, [0.55, 0.65]],
];

const gpu = await v.init();
const dst = v.target(gpu, { size: [w, h] });
const chain = bloomChain(v as never, gpu, [w, h], { time: 0, intensity: 1, aspect: w / h, scroll: 0, mouse: [0.5, 0.5] });
for (const [name, time, intensity, mouse] of FRAMES) {
  chain.set({ time, intensity, mouse });
  v.frame(gpu, f => chain.draw(f, dst));
  const px = await dst.color.read({ mipLevel: 0, region: 'all' });
  const png = new PNG({ width: w, height: h });
  png.data.set(px);
  writeFileSync(`${out}/${name}.png`, PNG.sync.write(png));
  console.log(`${name}.png  t=${time}s`);
}
gpu.dispose();
