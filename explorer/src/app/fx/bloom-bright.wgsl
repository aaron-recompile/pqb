// Backdrop bloom, pass 1: keep only the light that should glow (pulses, lit blocks, crests),
// with a soft knee so highlights roll in instead of switching on. Pattern from vgpu's
// raymarched-fractal example.

struct Bright { threshold: f32, knee: f32 }

@group(0) @binding(0) var src: texture_2d<f32>;
@group(0) @binding(1) var samp: sampler;
@group(0) @binding(2) var<uniform> bright: Bright;

@fragment fn fs_main(@location(0) uv: vec2f) -> @location(0) vec4f {
  let color = textureSampleLevel(src, samp, uv, 0.0).rgb;
  let l = max(color.r, max(color.g, color.b));
  let soft = clamp((l - bright.threshold + bright.knee) / (2.0 * bright.knee), 0.0, 1.0);
  let contribution = max(soft * soft * bright.knee, l - bright.threshold);
  return vec4f(color * (contribution / max(l, 1e-4)), 1.0);
}
