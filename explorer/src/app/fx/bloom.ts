// The backdrop's render chain, on vgpu: the scene into an HDR target, a bright pass, light
// shafts (a radial blur of the glow toward a drifting light), a wide
// Gaussian blur at quarter resolution (horizontal and vertical, twice), and a composite that adds
// the glow back with a soft shoulder. The same chain for the browser (vgpu) and for headless
// renders and tests (vgpu/node): the caller passes the module in. Pattern from vgpu's
// raymarched-fractal example.

import SCENE_WGSL from './backdrop.wgsl.gen.ts';
import BRIGHT_WGSL from './bloom-bright.wgsl.gen.ts';
import BLUR_WGSL from './bloom-blur.wgsl.gen.ts';
import COMPOSITE_WGSL from './bloom-composite.wgsl.gen.ts';
import RAYS_WGSL from './bloom-rays.wgsl.gen.ts';

/** The subset of vgpu (browser or node) the chain uses. */
interface Vgpu {
  effect: (gpu: any, src: string, opts?: { set?: Record<string, unknown> }) => any;
  target: (gpu: any, opts: { size: readonly [number, number]; format?: GPUTextureFormat }) => any;
  sampler: (gpu: any, opts: Record<string, unknown>) => any;
}

export interface SceneParams { time: number; intensity: number; aspect: number; scroll: number; mouse: readonly [number, number] }

const HDR: GPUTextureFormat = 'rgba16float';
const CLEAR = [0, 0, 0, 1] as const;
const BLOOM = { threshold: 0.5, knee: 0.25, strength: 2.4, spread: 2.4, rays: 2.4, decay: 0.975 };
/** Where the light shafts come from, in uv: a slow drift across the upper part of the screen. */
const lightAt = (time: number) => [0.5 + 0.28 * Math.sin(time * 0.013), 0.18 + 0.08 * Math.cos(time * 0.009)] as const;

export function bloomChain(v: Vgpu, gpu: unknown, size: readonly [number, number], params: SceneParams) {
  // bloom at a quarter of the scene's resolution: a wide, soft glow for the price of a small one
  const half = (s: readonly [number, number]) => [Math.max(1, s[0] >> 2), Math.max(1, s[1] >> 2)] as const;
  const t = { scene: v.target(gpu, { size, format: HDR }), a: v.target(gpu, { size: half(size), format: HDR }), b: v.target(gpu, { size: half(size), format: HDR }), c: v.target(gpu, { size: half(size), format: HDR }) };
  const samp = v.sampler(gpu, { minFilter: 'linear', magFilter: 'linear', addressModeU: 'clamp-to-edge', addressModeV: 'clamp-to-edge' });
  const scene = v.effect(gpu, SCENE_WGSL, { set: { params } });
  const bright = v.effect(gpu, BRIGHT_WGSL, { set: { samp, bright: { threshold: BLOOM.threshold, knee: BLOOM.knee } } });
  const blurH = v.effect(gpu, BLUR_WGSL, { set: { samp } });
  const blurV = v.effect(gpu, BLUR_WGSL, { set: { samp } });
  const rays = v.effect(gpu, RAYS_WGSL, { set: { samp, rays: { light: lightAt(params.time), decay: BLOOM.decay, weight: 1 } } });
  const comp = v.effect(gpu, COMPOSITE_WGSL, { set: { samp, composite: { strength: BLOOM.strength, intensity: params.intensity, rays: BLOOM.rays, time: params.time } } });
  const bind = () => {
    bright.set({ src: t.scene });
    blurH.set({ src: t.a, blur: { texelSize: t.a.texelSize, direction: [1, 0], spread: BLOOM.spread } });
    blurV.set({ src: t.b, blur: { texelSize: t.b.texelSize, direction: [0, 1], spread: BLOOM.spread } });
    rays.set({ src: t.a });
    comp.set({ scene: t.scene, bloom: t.a, shafts: t.c });
  };
  bind();
  return {
    set(p: Partial<SceneParams>) {
      scene.set({ params: p });
      if (p.intensity !== undefined) comp.set({ composite: { intensity: p.intensity } });
      if (p.time !== undefined) { comp.set({ composite: { time: p.time } }); rays.set({ rays: { light: lightAt(p.time) } }); }
    },
    resize(s: readonly [number, number]) {
      t.scene.resize(s); t.a.resize(half(s)); t.b.resize(half(s)); t.c.resize(half(s));
      bind();
    },
    /** Encode the whole chain into a frame, ending on `output` (the canvas surface, or a target). */
    draw(frame: any, output: unknown) {
      frame.pass({ target: t.scene, clear: CLEAR }, (pass: any) => pass.draw(scene));
      frame.pass({ target: t.a, clear: CLEAR }, (pass: any) => pass.draw(bright));
      for (let i = 0; i < 2; i++) {
        frame.pass({ target: t.b, clear: CLEAR }, (pass: any) => pass.draw(blurH));
        frame.pass({ target: t.a, clear: CLEAR }, (pass: any) => pass.draw(blurV));
      }
      frame.pass({ target: t.c, clear: CLEAR }, (pass: any) => pass.draw(rays));
      frame.pass({ target: output, clear: CLEAR }, (pass: any) => pass.draw(comp));
    },
  };
}
