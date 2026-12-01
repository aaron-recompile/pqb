// Backdrop post, last pass: the scene plus its glow and light shafts, with a soft shoulder so
// bright light saturates gently instead of clipping; a touch of chromatic fringing toward the
// edges and a faint film grain. The scene is authored in display space: no gamma step, so dark
// navy stays exactly the navy it was.

struct Composite { strength: f32, intensity: f32, rays: f32, time: f32 }

@group(0) @binding(0) var scene: texture_2d<f32>;
@group(0) @binding(1) var bloom: texture_2d<f32>;
@group(0) @binding(2) var shafts: texture_2d<f32>;
@group(0) @binding(3) var samp: sampler;
@group(0) @binding(4) var<uniform> composite: Composite;

fn shoulder(x: vec3f) -> vec3f {
  let k = 0.72;
  return select(x, vec3f(k) + (1.0 - k) * (vec3f(1.0) - exp(-(x - vec3f(k)) / (1.0 - k))), x > vec3f(k));
}

fn grain(uv: vec2f, t: f32) -> f32 {
  let q = uv * vec2f(1733.0, 977.0) + vec2f(t * 61.0, t * 37.0);
  return fract(sin(dot(floor(q), vec2f(12.9898, 78.233))) * 43758.5453) - 0.5;
}

@fragment fn fs_main(@location(0) uv: vec2f) -> @location(0) vec4f {
  // chromatic fringing grows toward the edges
  let off = (uv - vec2f(0.5)) * 0.0022;
  let s = vec3f(textureSampleLevel(scene, samp, uv + off, 0.0).r,
                textureSampleLevel(scene, samp, uv, 0.0).g,
                textureSampleLevel(scene, samp, uv - off, 0.0).b);
  let b = textureSampleLevel(bloom, samp, uv, 0.0).rgb;
  let r = textureSampleLevel(shafts, samp, uv, 0.0).rgb;
  let k = composite.intensity;
  let glow = (b * composite.strength + r * composite.rays) * vec3f(0.85, 0.95, 1.15) * k;
  var c = shoulder(s + glow);
  c += vec3f(grain(uv, composite.time) * 0.012);
  return vec4f(c, 1.0);
}
