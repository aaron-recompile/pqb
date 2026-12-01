// PQB Explorer backdrop: a network of blocks drifting over dark lit silk.
//
// Two layers of small rounded blocks, linked by thin chain lines, drift very slowly: a dim,
// dense far layer and a sparser near one, for depth. Now and then a soft pulse of light runs
// along a link, like a transaction propagating. Under it, the domain-warped silk from before,
// lit as a relief. Calm on purpose: everything moves over tens of seconds, nothing blinks, and
// lines are antialiased with fwidth so they don't shimmer. The pointer softly brightens the
// links near it. Resolved at build time by vgpu's resolveShader() (see build.ts) and rendered
// with vgpu's effect(); uv is 0..1 across the canvas.

import { fbmSimplex3d } from "@vgpu/wgsl-std/noise/simplex";
import { hash2 } from "@vgpu/wgsl-std/hash";

struct Params {
  time: f32,
  intensity: f32,   // 1 on the dashboard, lower on detail pages
  aspect: f32,
  scroll: f32,      // 0..1, shifts the field as the page scrolls
  mouse: vec2f,     // 0..1, same orientation as uv
}
@group(0) @binding(0) var<uniform> params: Params;

const BASE = vec3f(0.043, 0.051, 0.110);        // deep navy
const NAVY = vec3f(0.129, 0.149, 0.278);        // #212647
const BLUE = vec3f(0.404, 0.545, 1.000);        // #678BFF
const PERI = vec3f(0.768, 0.800, 0.996);        // #C4CCFE

fn roundBox(p: vec2f, half: f32, r: f32) -> f32 {
  let q = abs(p) - vec2f(half - r);
  return length(max(q, vec2f(0.0))) + min(max(q.x, q.y), 0.0) - r;
}

/** A regular hexagon with flat top and bottom, radius r (iq's sdHexagon); swap x/y for pointy-top. */
fn sdHex(pin: vec2f, r: f32) -> f32 {
  let k = vec3f(-0.866025404, 0.5, 0.577350269);
  var q = abs(pin);
  q -= 2.0 * min(dot(k.xy, q), 0.0) * k.xy;
  q -= vec2f(clamp(q.x, -k.z * r, k.z * r), r);
  return length(q) * sign(q.y);
}

/** Distance from p to the segment ab, and how far along it (0..1) the closest point is. */
fn segment(p: vec2f, a: vec2f, b: vec2f) -> vec2f {
  let pa = p - a; let ba = b - a;
  let h = clamp(dot(pa, ba) / dot(ba, ba), 0.0, 1.0);
  return vec2f(length(pa - ba * h), h);
}

/** Where a cell's block sits: jittered inside the cell, so the network looks organic. */
fn blockAt(cell: vec2f, seed: f32) -> vec2f { return cell + vec2f(0.22) + 0.56 * hash2(cell + vec2f(seed, seed * 1.7)); }

/** An isometric cube at the origin, lit from above-left: x = shaded fill, y = edges, z = coverage. */
fn cube(qin: vec2f, R: f32, px: f32) -> vec3f {
  let q = qin * vec2f(1.0, -1.0);
  let d = sdHex(q.yx, R);
  let inside = smoothstep(px, -px, d);
  let isTop = q.y > 0.57735 * abs(q.x);
  let shade = select(select(0.38, 0.66, q.x < 0.0), 1.0, isTop);
  let yl = min(segment(q, vec2f(0.0), vec2f(0.0, -R)).x,
           min(segment(q, vec2f(0.0), vec2f(-0.866 * R, 0.5 * R)).x, segment(q, vec2f(0.0), vec2f(0.866 * R, 0.5 * R)).x));
  let edge = max(1.0 - smoothstep(0.0, px * 1.4, abs(d)), (1.0 - smoothstep(0.0, px * 1.1, yl)) * inside * 0.75);
  return vec3f(inside * shade, edge, inside);
}

/** The spine's height along x: a slow, gentle wave. */
fn rot(a: f32) -> mat2x2f { let c = cos(a); let s = sin(a); return mat2x2f(c, s, -s, c); }

/** How crowded the network is around a cell: a slow, irregular field, so blocks gather in clusters. */
fn density(c: vec2f, seed: f32) -> f32 {
  return 0.5 + 0.5 * sin(c.x * 0.29 + c.y * 0.17 + seed) * sin(c.y * 0.23 - c.x * 0.13 + seed * 1.7);
}

fn spineY(x: f32, t: f32) -> f32 { return 0.2 + 0.07 * sin(x * 1.25 + t * 0.03) + 0.025 * sin(x * 3.3 - t * 0.05); }

/**
 * The spine: one chain of larger blocks across the screen, each linked to the one before.
 * Every 14 s a new block is appended at the head and the chain slides along to make room.
 * x = link lines, y = block fill, z = block edges, w = the newest block's glow.
 */
fn spine(p: vec2f, px: f32, t: f32, aspect: f32) -> vec4f {
  let S = 0.21;
  let R = 0.034;
  let xHead = aspect * 0.34;
  let n = t / 14.0;
  let k = floor(n);
  let fr = fract(n);                                // a steady drift: one block-spacing every 14 s, never a jump
  let fresh = smoothstep(0.0, 0.35, fr) * (1.0 - smoothstep(0.55, 1.0, fr));
  let fi = (p.x - xHead) / S + k + fr;
  var lines = 0.0; var fill = 0.0; var edge = 0.0; var glow = 0.0;
  for (var o = -1; o <= 1; o++) {
    let i = round(fi) + f32(o);
    if (i > k + 1.0) { continue; }
    let x = xHead - (k + fr - i) * S;
    let c = vec2f(x, spineY(x, t));
    let alpha = select(1.0, fr, i == k + 1.0) * smoothstep(-aspect * 0.62, -aspect * 0.35, x);
    let cb = cube(p - c, R, px);
    fill = max(fill, cb.x * alpha); edge = max(edge, cb.y * alpha);
    if (i == k + 1.0) { glow = max(glow, fresh * (cb.z + 0.7 * exp(-length(p - c) * 55.0))); }
    // the link back to the previous block: two thin parallel rails, like a chain
    let xp = x - S;
    let cp = vec2f(xp, spineY(xp, t));
    let dir = normalize(c - cp);
    let nrm = vec2f(-dir.y, dir.x) * 0.0045;
    let s1 = segment(p, cp + nrm, c + nrm).x; let s2 = segment(p, cp - nrm, c - nrm).x;
    let gap = min(length(p - c), length(p - cp));
    let rail = (1.0 - smoothstep(0.0, px * 1.3, min(s1, s2))) * smoothstep(R * 1.05, R * 1.35, gap);
    lines = max(lines, rail * alpha * smoothstep(-aspect * 0.62, -aspect * 0.35, xp));
  }
  return vec4f(lines, fill, edge, glow);
}

struct Net { lines: f32, fill: f32, edge: f32, pulse: f32, mined: f32 }

/**
 * One layer of the network, in cell units: link lines, blocks (fill and outline), pulses running
 * along links, and blocks being "mined" (a glow that rises and fades over a few seconds, each
 * block roughly once every minute or two). `px` is one pixel in cell units, for antialiasing.
 */
fn network(g: vec2f, px: f32, seed: f32, t: f32) -> Net {
  let c = floor(g);
  var lines = 0.0; var fill = 0.0; var edge = 0.0; var pulse = 0.0; var mined = 0.0;
  let offs = array<vec2f, 3>(vec2f(1.0, 0.0), vec2f(0.0, 1.0), vec2f(1.0, -1.0));
  for (var dy = -1; dy <= 1; dy++) {
    for (var dx = -1; dx <= 1; dx++) {
      let ca = c + vec2f(f32(dx), f32(dy));
      // clusters: a cell holds a block only where the density field is high enough
      if (hash2(ca + vec2f(seed * 3.1, 17.0)).x > density(ca, seed) * 1.15) { continue; }
      let a = blockAt(ca, seed);
      // the block: a small isometric cube, lit from the upper left
      let q = (g - a) * vec2f(1.0, -1.0);           // uv's y runs down the screen: flip so the top face is on top
      let R = 0.09;
      let d = sdHex(q.yx, R);
      let inBlock = smoothstep(px, -px, d);
      let isTop = q.y > 0.57735 * abs(q.x);
      let shade = select(select(0.38, 0.66, q.x < 0.0), 1.0, isTop);
      fill = max(fill, inBlock * shade);
      // its outline and the three inner edges that meet at the front corner
      let yl = min(segment(q, vec2f(0.0), vec2f(0.0, -R)).x,
               min(segment(q, vec2f(0.0), vec2f(-0.866 * R, 0.5 * R)).x, segment(q, vec2f(0.0), vec2f(0.866 * R, 0.5 * R)).x));
      edge = max(edge, max(1.0 - smoothstep(0.0, px * 1.4, abs(d)), (1.0 - smoothstep(0.0, px * 1.1, yl)) * inBlock * 0.75));
      let hm = hash2(ca * 0.73 + vec2f(seed * 2.3, 5.1));
      let rise = pow(max(0.0, sin(t * (0.025 + 0.03 * hm.x) + hm.y * 6.2831)), 14.0);   // a slow swell, never a flash
      mined = max(mined, rise * (inBlock * select(0.45, 1.0, isTop) + 0.6 * exp(-max(d, 0.0) * 30.0)));
      for (var k = 0; k < 3; k++) {
        let cb = ca + offs[k];
        if (hash2(cb + vec2f(seed * 3.1, 17.0)).x > density(cb, seed) * 1.15) { continue; }
        let hl = hash2(ca * 1.31 + cb * 2.17 + vec2f(seed));
        if (hl.x > 0.7) { continue; }              // not every pair of neighbours is linked
        let b = blockAt(cb, seed);
        let sd = segment(g, a, b);
        // stop the line at the blocks' edges
        let inside = min(length(g - a), length(g - b));
        let on = (1.0 - smoothstep(0.0, px * 1.3, sd.x - px * 0.35)) * smoothstep(0.09, 0.12, inside);
        lines = max(lines, on);
        // a pulse travels along some links, one pass every ~20-40 s
        if (hl.y < 0.07) {
          let pos = fract(t * (0.02 + 0.015 * hl.x) + hl.y * 7.0);
          let len = length(b - a);
          let along = (sd.y - pos) * len;
          pulse = max(pulse, exp(-(along * along + sd.x * sd.x) * 420.0));
        }
      }
    }
  }
  return Net(lines, fill, edge, pulse, mined);
}

@fragment fn fs_main(@location(0) uv: vec2f) -> @location(0) vec4f {
  let t = params.time * 0.0022;                 // slow: shapes change over a minute or more
  let p = vec2f((uv.x - 0.5) * params.aspect, uv.y - 0.5 + params.scroll * 0.15);
  let m = (params.mouse - vec2f(0.5)) * vec2f(params.aspect, 1.0) + vec2f(0.0, params.scroll * 0.15);

  // The field: broad noise, gently warped twice, so it folds like silk without tangling.
  let q = vec2f(fbmSimplex3d(vec3f(p * 0.35, t), 3, 2.0, 0.5),
                fbmSimplex3d(vec3f(p * 0.35 + vec2f(5.2, 1.3), t * 1.3), 3, 2.0, 0.5));
  let r = vec2f(fbmSimplex3d(vec3f(p * 0.45 + q * 0.8 + vec2f(1.7, 9.2), t * 1.4), 3, 2.0, 0.5),
                fbmSimplex3d(vec3f(p * 0.45 + q * 0.8 + vec2f(8.3, 2.8), t * 1.1), 3, 2.0, 0.5));
  let base = p * 0.5 + r * 0.7;
  let f = fbmSimplex3d(vec3f(base, t * 0.8 + 4.0), 3, 1.9, 0.5) * 0.5 + 0.5;
  // the field as a relief: its slope, by finite differences, gives a surface normal to light
  // the slope, from two cheap 2-octave samples (the broad shape is what catches the light)
  let e = 0.02;
  let f0 = fbmSimplex3d(vec3f(base, t * 0.8 + 4.0), 2, 1.9, 0.5);
  let fx = fbmSimplex3d(vec3f(base + vec2f(e, 0.0), t * 0.8 + 4.0), 2, 1.9, 0.5);
  let fy = fbmSimplex3d(vec3f(base + vec2f(0.0, e), t * 0.8 + 4.0), 2, 1.9, 0.5);
  let nrm = normalize(vec3f((f0 - fx) / e * 0.18, (f0 - fy) / e * 0.18, 1.0));
  let sun = normalize(vec3f(0.55 * cos(t * 5.0), 0.45 + 0.35 * sin(t * 4.0), 0.75));
  let diffuse = clamp(dot(nrm, sun), 0.0, 1.0);
  let sheen = pow(max(dot(reflect(-sun, nrm), vec3f(0.0, 0.0, 1.0)), 0.0), 18.0);

  // Two large soft lights drifting slowly: the depth behind the silk.
  let c1 = vec2f(-0.55 + 0.25 * sin(t * 6.0), 0.05 + 0.15 * cos(t * 5.0));
  let c2 = vec2f(0.60 + 0.20 * cos(t * 5.5), -0.20 + 0.12 * sin(t * 7.0));
  let glow = exp(-dot(p - c1, p - c1) * 2.6) + 0.8 * exp(-dot(p - c2, p - c2) * 3.4);

  // Light: navy body, blue folds, periwinkle on the brightest crests.
  var col = mix(BASE, NAVY, smoothstep(0.35, 0.85, f) * 0.85);
  col += BLUE * glow * (0.05 + 0.20 * smoothstep(0.45, 0.9, f));
  col += BLUE * smoothstep(0.62, 0.98, f) * 0.09;
  col += PERI * smoothstep(0.78, 1.0, f) * glow * 0.10;

  // Relief lighting: folds catch the light and fall into shade; crests get a soft sheen.
  col *= 0.62 + 0.55 * diffuse;
  col += PERI * sheen * (0.08 + 0.16 * glow) * smoothstep(0.35, 0.85, f);

  // The network of blocks, two layers drifting at different speeds for depth.
  let T = params.time;
  // each layer is turned and gently bent, and shifts with the pointer by its depth (parallax)
  let bend = vec2f(sin(p.y * 1.7 + T * 0.004), sin(p.x * 1.3 - T * 0.003));
  let gFar = rot(0.38) * (p * 9.0 + bend * 0.55 - m * 0.25) + vec2f(T * 0.006, T * 0.0015);
  let gNear = rot(-0.21) * (p * 5.2 + bend * 0.4 - m * 0.6) + vec2f(T * 0.010, -T * 0.002);
  let far = network(gFar, max(fwidth(gFar.x), 1e-4), 3.0, T);
  let nearN = network(gNear, max(fwidth(gNear.x), 1e-4), 11.0, T);
  let near = exp(-dot(p - m, p - m) * 4.0);          // the pointer brightens what's near it
  // the spine, in front of the network
  // the chain runs diagonally, rising to the right, off-centre
  let sp = spine(rot(0.27) * (p - vec2f(0.08, -0.06)) - m * 0.08, max(fwidth(p.x), 1e-4), T, params.aspect);
  // bokeh: a few big, soft, out-of-focus cubes very near the camera, drifting faster
  let gB = rot(0.15) * (p * 2.1 - m * 0.9) + vec2f(T * 0.016, T * 0.004);
  let cB = floor(gB);
  var bokeh = 0.0;
  for (var by = -1; by <= 1; by++) { for (var bx = -1; bx <= 1; bx++) {
    let cc = cB + vec2f(f32(bx), f32(by));
    let hb = hash2(cc + vec2f(31.0, 7.0));
    if (hb.x < 0.72) { continue; }
    let bc = cc + vec2f(0.2) + 0.6 * hash2(cc + vec2f(3.0, 91.0));
    let cb = cube(gB - bc, 0.16 + 0.08 * hb.y, 0.035);
    bokeh = max(bokeh, cb.x * 0.55 + cb.z * 0.45);
  } }
  // a confirmation wave: a broad soft band of light crossing the network every ~45 s
  let wdir = normalize(vec2f(0.8, 0.45));
  let wpos = fract(T / 45.0) * 3.6 - 1.8;
  let wave = exp(-pow((dot(p, wdir) - wpos) * 3.2, 2.0));
  // far dust: tiny faint points, for depth
  let dg = p * 42.0 + vec2f(T * 0.02, 0.0);
  let dh = hash2(floor(dg));
  let dust = step(0.965, dh.x) * smoothstep(0.18, 0.0, length(fract(dg) - vec2f(0.5) - (dh - vec2f(0.5)) * 0.5)) * (0.5 + 0.5 * dh.y);
  col += PERI * dust * 0.12;
  col += BLUE * far.lines * (0.030 + 0.03 * glow) + mix(NAVY, BLUE, 0.5) * far.fill * 0.10 + PERI * far.edge * 0.035;
  col += mix(BLUE, PERI, 0.3) * bokeh * 0.13;
  col += mix(BLUE, PERI, 0.35) * sp.x * (0.42 + 0.2 * wave) + mix(NAVY, BLUE, 0.7) * sp.y * 0.45 + PERI * sp.z * (0.38 + 0.2 * wave);
  col += mix(BLUE, PERI, 0.4) * sp.w * 1.3;
  col += BLUE * far.lines * wave * 0.10 + PERI * nearN.lines * wave * 0.30 + PERI * nearN.edge * wave * 0.35;
  col += BLUE * nearN.lines * (0.055 + 0.05 * glow + 0.06 * near) + mix(NAVY, BLUE, 0.55) * nearN.fill * (0.30 + 0.12 * glow + 0.15 * near) + PERI * nearN.edge * (0.10 + 0.10 * near);
  // emissive light, above what the page otherwise shows: the bloom pass makes these glow
  col += mix(BLUE, PERI, 0.6) * (far.pulse * 0.35 + nearN.pulse * 1.5);
  col += mix(BLUE, PERI, 0.25) * (far.mined * 0.3 + nearN.mined * 0.95);
  col += BLUE * near * 0.025;

  col *= smoothstep(1.50, 0.15, length(p * vec2f(0.70, 1.10)));
  col = mix(BASE, col, params.intensity);
  return vec4f(col, 1.0);
}
