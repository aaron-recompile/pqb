// The animated backdrop, rendered with vgpu (vercel-labs/vgpu) on WebGPU.
//
// The shader is src/app/fx/backdrop.wgsl, resolved with vgpu's resolveShader() at build time
// into backdrop.wgsl.gen.ts. vgpu itself is vendored into dist/vendor and mapped by an import
// map (build.ts), so it loads from this origin only. It is imported lazily, after the first
// page render, so the explorer never waits for it. Without WebGPU the page keeps its static CSS
// gradient; under prefers-reduced-motion one frame is drawn and nothing animates.

import { bloomChain } from './bloom.ts';

import { backdropTarget, onBackdropIntensity } from './intensity.ts';

const state = { target: backdropTarget, intensity: 0, mouse: [0.5, 0.5], smooth: [0.5, 0.5], scroll: 0 };
onBackdropIntensity(v => { state.target = v; });

export async function mountBackdrop(canvas: HTMLCanvasElement): Promise<'webgpu' | 'none'> {
  const fail = () => { canvas.remove(); document.documentElement.classList.add('no-gpu'); return 'none' as const; };
  if (!('gpu' in navigator)) return fail();
  let v: typeof import('vgpu');
  try { v = await import('vgpu'); } catch { return fail(); }
  const { clock, frameLoop, init, surface } = v;
  let gpu: Awaited<ReturnType<typeof init>>;
  try { gpu = await init(); } catch { return fail(); }

  // A soft glow needs few pixels: half resolution on a retina screen, at most 1:1 elsewhere.
  const surf = surface(gpu, canvas, { dpr: [0.75, 1] });
  const aspect = () => { const [tx, ty] = surf.texelSize; return ty / tx; };
  // scene -> bright pass -> blur -> composite (bloom.ts), all on vgpu
  let fx: ReturnType<typeof bloomChain>;
  try { fx = bloomChain(v as never, gpu, surf.size, { time: 0, intensity: state.intensity, aspect: aspect(), scroll: 0, mouse: state.smooth }); } catch { return fail(); }
  surf.onResize(() => { fx.resize(surf.size); fx.set({ aspect: aspect() }); });

  addEventListener('pointermove', e => { state.mouse = [e.clientX / innerWidth, 1 - e.clientY / innerHeight]; }, { passive: true });
  addEventListener('scroll', () => { state.scroll = Math.min(1, scrollY / Math.max(1, innerHeight * 2)); }, { passive: true });
  document.documentElement.dataset.fx = 'webgpu';

  if (matchMedia('(prefers-reduced-motion: reduce)').matches) {
    state.intensity = state.target;
    fx.set({ time: 12, intensity: state.intensity });
    v.frame(gpu, f => fx.draw(f, surf));
    return 'webgpu';
  }
  const time = clock(gpu);
  frameLoop(gpu, frame => {
    // A hidden tab still gets frames, and the chain is four passes. Nothing is on screen to
    // show them, and the GPU time competes with whatever is.
    if (document.hidden) return;
    state.intensity += (state.target - state.intensity) * 0.05;
    state.smooth = [state.smooth[0] + (state.mouse[0] - state.smooth[0]) * 0.04, state.smooth[1] + (state.mouse[1] - state.smooth[1]) * 0.04];
    fx.set({ time: time.time, intensity: state.intensity, scroll: state.scroll, mouse: state.smooth });
    fx.draw(frame, surf);
  }, { fps: 30 });
  return 'webgpu';
}
