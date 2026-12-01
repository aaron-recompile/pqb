// "Try the grind yourself", on the GPU. Each invocation hashes `iters` candidates
//   message = seed (32 bytes) || counter (u64, big-endian)        (one SHA-256 block)
// and scores how far the digest reads as a signature (score(), 0..8; 8 is a valid DER signature,
// IsValidSignatureEncoding). For every level k it keeps the smallest in-dispatch index that
// reached it, so the host can recompute that candidate on the CPU and check the GPU's work.

@group(0) @binding(0) var<storage, read> job: array<u32, 12>;          // seed[8], base_hi, base_lo, iters, unused
@group(0) @binding(1) var<storage, read_write> hits: array<atomic<u32>, 8>; // hits[k-1] = first index reaching level k

const K = array<u32, 64>(
  0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
  0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
  0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
  0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
  0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
  0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
  0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
  0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
);

fn rotr(x: u32, n: u32) -> u32 { return (x >> n) | (x << (32u - n)); }

fn byteAt(h: ptr<function, array<u32, 8>>, i: u32) -> u32 {
  return ((*h)[i >> 2u] >> (24u - 8u * (i & 3u))) & 0xffu;
}

/**
 * How far the digest reads as a 32-byte signature, checking its parts in order:
 *   1 30 (a sequence)  2 1d (29 bytes long)  3 02 (an integer, R)  4 R's length fits
 *   5 R not negative   6 02 where R ends (S's tag)  7 S's length makes it all add up
 *   8 S not negative, and no needless leading zeros: IsValidSignatureEncoding holds.
 * Mirrors sigLevel() in grind.ts; the test checks they agree.
 */
fn score(h: ptr<function, array<u32, 8>>) -> u32 {
  if (byteAt(h, 0u) != 0x30u) { return 0u; }
  if (byteAt(h, 1u) != 29u) { return 1u; }
  if (byteAt(h, 2u) != 0x02u) { return 2u; }
  let lenR = byteAt(h, 3u);
  if (lenR == 0u || 5u + lenR >= 32u) { return 3u; }
  if ((byteAt(h, 4u) & 0x80u) != 0u) { return 4u; }
  if (byteAt(h, lenR + 4u) != 0x02u) { return 5u; }
  let lenS = byteAt(h, 5u + lenR);
  if (lenS == 0u || lenR + lenS + 7u != 32u) { return 6u; }
  if ((byteAt(h, lenR + 6u) & 0x80u) != 0u) { return 7u; }
  if (lenR > 1u && byteAt(h, 4u) == 0u && (byteAt(h, 5u) & 0x80u) == 0u) { return 7u; }
  if (lenS > 1u && byteAt(h, lenR + 6u) == 0u && (byteAt(h, lenR + 7u) & 0x80u) == 0u) { return 7u; }
  return 8u;
}

@compute @workgroup_size(64)
fn main(@builtin(global_invocation_id) gid: vec3u) {
  let iters = job[10];
  for (var it = 0u; it < iters; it++) {
    let local = gid.x * iters + it;
    let lo = job[9] + local;
    let hi = job[8] + select(0u, 1u, lo < job[9]);
    var w: array<u32, 64>;
    for (var i = 0u; i < 8u; i++) { w[i] = job[i]; }
    w[8] = hi; w[9] = lo; w[10] = 0x80000000u;
    for (var i = 11u; i < 15u; i++) { w[i] = 0u; }
    w[15] = 320u;
    for (var i = 16u; i < 64u; i++) {
      let s0 = rotr(w[i - 15u], 7u) ^ rotr(w[i - 15u], 18u) ^ (w[i - 15u] >> 3u);
      let s1 = rotr(w[i - 2u], 17u) ^ rotr(w[i - 2u], 19u) ^ (w[i - 2u] >> 10u);
      w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
    }
    var a = 0x6a09e667u; var b = 0xbb67ae85u; var c = 0x3c6ef372u; var d = 0xa54ff53au;
    var e = 0x510e527fu; var f = 0x9b05688cu; var g = 0x1f83d9abu; var hh = 0x5be0cd19u;
    for (var i = 0u; i < 64u; i++) {
      let S1 = rotr(e, 6u) ^ rotr(e, 11u) ^ rotr(e, 25u);
      let ch = (e & f) ^ (~e & g);
      let t1 = hh + S1 + ch + K[i] + w[i];
      let S0 = rotr(a, 2u) ^ rotr(a, 13u) ^ rotr(a, 22u);
      let maj = (a & b) ^ (a & c) ^ (b & c);
      let t2 = S0 + maj;
      hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    var h = array<u32, 8>(a + 0x6a09e667u, b + 0xbb67ae85u, c + 0x3c6ef372u, d + 0xa54ff53au,
                          e + 0x510e527fu, f + 0x9b05688cu, g + 0x1f83d9abu, hh + 0x5be0cd19u);
    let s = score(&h);
    for (var k = 1u; k <= s; k++) { atomicMin(&hits[k - 1u], local); }
  }
}
