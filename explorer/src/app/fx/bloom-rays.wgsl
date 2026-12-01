// Backdrop post, light shafts: the blurred glow smeared radially toward a slowly drifting light,
// so shafts of light stream out through the network (a screen-space "god rays" pass).

struct Rays { light: vec2f, decay: f32, weight: f32 }

@group(0) @binding(0) var src: texture_2d<f32>;
@group(0) @binding(1) var samp: sampler;
@group(0) @binding(2) var<uniform> rays: Rays;

@fragment fn fs_main(@location(0) uv: vec2f) -> @location(0) vec4f {
  const N = 16;
  let step = (uv - rays.light) / f32(N) * 0.9;
  var p = uv;
  var w = 1.0;
  var acc = vec3f(0.0);
  for (var i = 0; i < N; i++) {
    p -= step;
    acc += textureSampleLevel(src, samp, p, 0.0).rgb * w;
    w *= rays.decay;
  }
  return vec4f(acc * rays.weight / f32(N), 1.0);
}
