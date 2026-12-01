// Backdrop bloom, pass 2 and 3: a separable 9-tap Gaussian, run horizontally then vertically
// (twice each, for a wide soft glow), at reduced resolution.

struct Blur { texelSize: vec2f, direction: vec2f, spread: f32 }

@group(0) @binding(0) var src: texture_2d<f32>;
@group(0) @binding(1) var samp: sampler;
@group(0) @binding(2) var<uniform> blur: Blur;

@fragment fn fs_main(@location(0) uv: vec2f) -> @location(0) vec4f {
  let w = array<f32, 5>(0.227027, 0.1945946, 0.1216216, 0.054054, 0.016216);
  let step = blur.texelSize * blur.direction * blur.spread;
  var c = textureSampleLevel(src, samp, uv, 0.0).rgb * w[0];
  for (var i = 1; i < 5; i++) {
    let o = step * f32(i);
    c += textureSampleLevel(src, samp, uv + o, 0.0).rgb * w[i];
    c += textureSampleLevel(src, samp, uv - o, 0.0).rgb * w[i];
  }
  return vec4f(c, 1.0);
}
