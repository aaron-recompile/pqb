// Render the backdrop headless with vgpu/node, through the same bloom chain the browser runs,
// and write PNGs, so its look is checked against real pixels rather than guessed.
//
//   npm run build && node tools/render-backdrop.ts [outdir]

import { writeFileSync, mkdirSync } from 'node:fs';
import { PNG } from 'pngjs';
import * as v from 'vgpu/node';
import { bloomChain } from '../src/app/fx/bloom.ts';

const out = process.argv[2] ?? 'backdrop-renders';
mkdirSync(out, { recursive: true });
const [w, h] = [960, 540];
const gpu = await v.init();
const dst = v.target(gpu, { size: [w, h] });
const chain = bloomChain(v as never, gpu, [w, h], { time: 0, intensity: 1, aspect: w / h, scroll: 0, mouse: [0.5, 0.5] });
for (const [name, time, intensity, mouse] of [['t0', 0, 1, [0.5, 0.5]], ['t12', 12, 1, [0.7, 0.35]], ['t40', 40, 1, [0.3, 0.6]], ['subtle', 12, 0.4, [0.5, 0.5]]] as const) {
  chain.set({ time, intensity, mouse });
  v.frame(gpu, f => chain.draw(f, dst));
  const px = await dst.color.read({ mipLevel: 0, region: 'all' });
  const png = new PNG({ width: w, height: h });
  png.data.set(px);
  writeFileSync(`${out}/${name}.png`, PNG.sync.write(png));
  let sum = 0;
  for (let i = 0; i < px.length; i += 4) sum += px[i] + px[i + 1] + px[i + 2];
  console.log(`${name}: mean brightness ${(sum / (px.length / 4) / 3).toFixed(1)} / 255`);
}
gpu.dispose();
