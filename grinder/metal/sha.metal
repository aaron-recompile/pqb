// FOR SECURITY RESEARCH ONLY — NOT FOR PRODUCTION USE
// From the Metal research grinder's generated b_sha.metal (the source ../common.cuh was ported from):
// the same arithmetic as ../common.cuh, in Metal syntax.
// SHA-256 compression, fully unrolled, message words passed by value so constant words fold.
// Rotations via a 64-bit funnel shift: ~11% faster than rotate() on the M1 GPU (./ar micro).
#define SHA_XX(x) as_type<ulong>(uint2((x), (x)))
#define SHA_ROTR(x, n) ((uint)(SHA_XX(x) >> (n)))
#define SHA_S0(x) SHA_ROTR((x) ^ SHA_ROTR((x) ^ SHA_ROTR((x), 9), 11), 2)      // = ROTR2^ROTR13^ROTR22
#define SHA_S1(x) SHA_ROTR((x) ^ SHA_ROTR((x) ^ SHA_ROTR((x), 14), 5), 6)      // = ROTR6^ROTR11^ROTR25 (0.8% faster)
#define SHA_s0(x) (SHA_ROTR(x, 7) ^ SHA_ROTR(x, 18) ^ ((x) >> 3))
#define SHA_s1(x) (SHA_ROTR(x, 17) ^ SHA_ROTR(x, 19) ^ ((x) >> 10))
#define SHA_CH(e, f, g) ((g) ^ ((e) & ((f) ^ (g))))
#define SHA_MAJ(a, b, c) (((a) & (b)) | ((c) & ((a) | (b))))

struct shst { uint a, b, c, d, e, f, g, h; };

constant shst SHA_IV = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
                        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};

inline __attribute__((always_inline)) shst sha_blk(shst s, uint w0, uint w1, uint w2, uint w3, uint w4, uint w5, uint w6, uint w7, uint w8, uint w9, uint w10, uint w11, uint w12, uint w13, uint w14, uint w15) {
    uint a = s.a, b = s.b, c = s.c, d = s.d, e = s.e, f = s.f, g = s.g, h = s.h;
    uint bc = b ^ c, ab;
    { uint t1 = h + SHA_S1(e) + SHA_CH(e, f, g) + 0x428a2f98u + w0; d += t1; ab = a ^ b; h = t1 + SHA_S0(a) + (b ^ (ab & bc)); bc = ab; }
    { uint t1 = g + SHA_S1(d) + SHA_CH(d, e, f) + 0x71374491u + w1; c += t1; ab = h ^ a; g = t1 + SHA_S0(h) + (a ^ (ab & bc)); bc = ab; }
    { uint t1 = f + SHA_S1(c) + SHA_CH(c, d, e) + 0xb5c0fbcfu + w2; b += t1; ab = g ^ h; f = t1 + SHA_S0(g) + (h ^ (ab & bc)); bc = ab; }
    { uint t1 = e + SHA_S1(b) + SHA_CH(b, c, d) + 0xe9b5dba5u + w3; a += t1; ab = f ^ g; e = t1 + SHA_S0(f) + (g ^ (ab & bc)); bc = ab; }
    { uint t1 = d + SHA_S1(a) + SHA_CH(a, b, c) + 0x3956c25bu + w4; h += t1; ab = e ^ f; d = t1 + SHA_S0(e) + (f ^ (ab & bc)); bc = ab; }
    { uint t1 = c + SHA_S1(h) + SHA_CH(h, a, b) + 0x59f111f1u + w5; g += t1; ab = d ^ e; c = t1 + SHA_S0(d) + (e ^ (ab & bc)); bc = ab; }
    { uint t1 = b + SHA_S1(g) + SHA_CH(g, h, a) + 0x923f82a4u + w6; f += t1; ab = c ^ d; b = t1 + SHA_S0(c) + (d ^ (ab & bc)); bc = ab; }
    { uint t1 = a + SHA_S1(f) + SHA_CH(f, g, h) + 0xab1c5ed5u + w7; e += t1; ab = b ^ c; a = t1 + SHA_S0(b) + (c ^ (ab & bc)); bc = ab; }
    { uint t1 = h + SHA_S1(e) + SHA_CH(e, f, g) + 0xd807aa98u + w8; d += t1; ab = a ^ b; h = t1 + SHA_S0(a) + (b ^ (ab & bc)); bc = ab; }
    { uint t1 = g + SHA_S1(d) + SHA_CH(d, e, f) + 0x12835b01u + w9; c += t1; ab = h ^ a; g = t1 + SHA_S0(h) + (a ^ (ab & bc)); bc = ab; }
    { uint t1 = f + SHA_S1(c) + SHA_CH(c, d, e) + 0x243185beu + w10; b += t1; ab = g ^ h; f = t1 + SHA_S0(g) + (h ^ (ab & bc)); bc = ab; }
    { uint t1 = e + SHA_S1(b) + SHA_CH(b, c, d) + 0x550c7dc3u + w11; a += t1; ab = f ^ g; e = t1 + SHA_S0(f) + (g ^ (ab & bc)); bc = ab; }
    { uint t1 = d + SHA_S1(a) + SHA_CH(a, b, c) + 0x72be5d74u + w12; h += t1; ab = e ^ f; d = t1 + SHA_S0(e) + (f ^ (ab & bc)); bc = ab; }
    { uint t1 = c + SHA_S1(h) + SHA_CH(h, a, b) + 0x80deb1feu + w13; g += t1; ab = d ^ e; c = t1 + SHA_S0(d) + (e ^ (ab & bc)); bc = ab; }
    { uint t1 = b + SHA_S1(g) + SHA_CH(g, h, a) + 0x9bdc06a7u + w14; f += t1; ab = c ^ d; b = t1 + SHA_S0(c) + (d ^ (ab & bc)); bc = ab; }
    { uint t1 = a + SHA_S1(f) + SHA_CH(f, g, h) + 0xc19bf174u + w15; e += t1; ab = b ^ c; a = t1 + SHA_S0(b) + (c ^ (ab & bc)); bc = ab; }
    w0 += SHA_s1(w14) + w9 + SHA_s0(w1);
    { uint t1 = h + SHA_S1(e) + SHA_CH(e, f, g) + 0xe49b69c1u + w0; d += t1; ab = a ^ b; h = t1 + SHA_S0(a) + (b ^ (ab & bc)); bc = ab; }
    w1 += SHA_s1(w15) + w10 + SHA_s0(w2);
    { uint t1 = g + SHA_S1(d) + SHA_CH(d, e, f) + 0xefbe4786u + w1; c += t1; ab = h ^ a; g = t1 + SHA_S0(h) + (a ^ (ab & bc)); bc = ab; }
    w2 += SHA_s1(w0) + w11 + SHA_s0(w3);
    { uint t1 = f + SHA_S1(c) + SHA_CH(c, d, e) + 0x0fc19dc6u + w2; b += t1; ab = g ^ h; f = t1 + SHA_S0(g) + (h ^ (ab & bc)); bc = ab; }
    w3 += SHA_s1(w1) + w12 + SHA_s0(w4);
    { uint t1 = e + SHA_S1(b) + SHA_CH(b, c, d) + 0x240ca1ccu + w3; a += t1; ab = f ^ g; e = t1 + SHA_S0(f) + (g ^ (ab & bc)); bc = ab; }
    w4 += SHA_s1(w2) + w13 + SHA_s0(w5);
    { uint t1 = d + SHA_S1(a) + SHA_CH(a, b, c) + 0x2de92c6fu + w4; h += t1; ab = e ^ f; d = t1 + SHA_S0(e) + (f ^ (ab & bc)); bc = ab; }
    w5 += SHA_s1(w3) + w14 + SHA_s0(w6);
    { uint t1 = c + SHA_S1(h) + SHA_CH(h, a, b) + 0x4a7484aau + w5; g += t1; ab = d ^ e; c = t1 + SHA_S0(d) + (e ^ (ab & bc)); bc = ab; }
    w6 += SHA_s1(w4) + w15 + SHA_s0(w7);
    { uint t1 = b + SHA_S1(g) + SHA_CH(g, h, a) + 0x5cb0a9dcu + w6; f += t1; ab = c ^ d; b = t1 + SHA_S0(c) + (d ^ (ab & bc)); bc = ab; }
    w7 += SHA_s1(w5) + w0 + SHA_s0(w8);
    { uint t1 = a + SHA_S1(f) + SHA_CH(f, g, h) + 0x76f988dau + w7; e += t1; ab = b ^ c; a = t1 + SHA_S0(b) + (c ^ (ab & bc)); bc = ab; }
    w8 += SHA_s1(w6) + w1 + SHA_s0(w9);
    { uint t1 = h + SHA_S1(e) + SHA_CH(e, f, g) + 0x983e5152u + w8; d += t1; ab = a ^ b; h = t1 + SHA_S0(a) + (b ^ (ab & bc)); bc = ab; }
    w9 += SHA_s1(w7) + w2 + SHA_s0(w10);
    { uint t1 = g + SHA_S1(d) + SHA_CH(d, e, f) + 0xa831c66du + w9; c += t1; ab = h ^ a; g = t1 + SHA_S0(h) + (a ^ (ab & bc)); bc = ab; }
    w10 += SHA_s1(w8) + w3 + SHA_s0(w11);
    { uint t1 = f + SHA_S1(c) + SHA_CH(c, d, e) + 0xb00327c8u + w10; b += t1; ab = g ^ h; f = t1 + SHA_S0(g) + (h ^ (ab & bc)); bc = ab; }
    w11 += SHA_s1(w9) + w4 + SHA_s0(w12);
    { uint t1 = e + SHA_S1(b) + SHA_CH(b, c, d) + 0xbf597fc7u + w11; a += t1; ab = f ^ g; e = t1 + SHA_S0(f) + (g ^ (ab & bc)); bc = ab; }
    w12 += SHA_s1(w10) + w5 + SHA_s0(w13);
    { uint t1 = d + SHA_S1(a) + SHA_CH(a, b, c) + 0xc6e00bf3u + w12; h += t1; ab = e ^ f; d = t1 + SHA_S0(e) + (f ^ (ab & bc)); bc = ab; }
    w13 += SHA_s1(w11) + w6 + SHA_s0(w14);
    { uint t1 = c + SHA_S1(h) + SHA_CH(h, a, b) + 0xd5a79147u + w13; g += t1; ab = d ^ e; c = t1 + SHA_S0(d) + (e ^ (ab & bc)); bc = ab; }
    w14 += SHA_s1(w12) + w7 + SHA_s0(w15);
    { uint t1 = b + SHA_S1(g) + SHA_CH(g, h, a) + 0x06ca6351u + w14; f += t1; ab = c ^ d; b = t1 + SHA_S0(c) + (d ^ (ab & bc)); bc = ab; }
    w15 += SHA_s1(w13) + w8 + SHA_s0(w0);
    { uint t1 = a + SHA_S1(f) + SHA_CH(f, g, h) + 0x14292967u + w15; e += t1; ab = b ^ c; a = t1 + SHA_S0(b) + (c ^ (ab & bc)); bc = ab; }
    w0 += SHA_s1(w14) + w9 + SHA_s0(w1);
    { uint t1 = h + SHA_S1(e) + SHA_CH(e, f, g) + 0x27b70a85u + w0; d += t1; ab = a ^ b; h = t1 + SHA_S0(a) + (b ^ (ab & bc)); bc = ab; }
    w1 += SHA_s1(w15) + w10 + SHA_s0(w2);
    { uint t1 = g + SHA_S1(d) + SHA_CH(d, e, f) + 0x2e1b2138u + w1; c += t1; ab = h ^ a; g = t1 + SHA_S0(h) + (a ^ (ab & bc)); bc = ab; }
    w2 += SHA_s1(w0) + w11 + SHA_s0(w3);
    { uint t1 = f + SHA_S1(c) + SHA_CH(c, d, e) + 0x4d2c6dfcu + w2; b += t1; ab = g ^ h; f = t1 + SHA_S0(g) + (h ^ (ab & bc)); bc = ab; }
    w3 += SHA_s1(w1) + w12 + SHA_s0(w4);
    { uint t1 = e + SHA_S1(b) + SHA_CH(b, c, d) + 0x53380d13u + w3; a += t1; ab = f ^ g; e = t1 + SHA_S0(f) + (g ^ (ab & bc)); bc = ab; }
    w4 += SHA_s1(w2) + w13 + SHA_s0(w5);
    { uint t1 = d + SHA_S1(a) + SHA_CH(a, b, c) + 0x650a7354u + w4; h += t1; ab = e ^ f; d = t1 + SHA_S0(e) + (f ^ (ab & bc)); bc = ab; }
    w5 += SHA_s1(w3) + w14 + SHA_s0(w6);
    { uint t1 = c + SHA_S1(h) + SHA_CH(h, a, b) + 0x766a0abbu + w5; g += t1; ab = d ^ e; c = t1 + SHA_S0(d) + (e ^ (ab & bc)); bc = ab; }
    w6 += SHA_s1(w4) + w15 + SHA_s0(w7);
    { uint t1 = b + SHA_S1(g) + SHA_CH(g, h, a) + 0x81c2c92eu + w6; f += t1; ab = c ^ d; b = t1 + SHA_S0(c) + (d ^ (ab & bc)); bc = ab; }
    w7 += SHA_s1(w5) + w0 + SHA_s0(w8);
    { uint t1 = a + SHA_S1(f) + SHA_CH(f, g, h) + 0x92722c85u + w7; e += t1; ab = b ^ c; a = t1 + SHA_S0(b) + (c ^ (ab & bc)); bc = ab; }
    w8 += SHA_s1(w6) + w1 + SHA_s0(w9);
    { uint t1 = h + SHA_S1(e) + SHA_CH(e, f, g) + 0xa2bfe8a1u + w8; d += t1; ab = a ^ b; h = t1 + SHA_S0(a) + (b ^ (ab & bc)); bc = ab; }
    w9 += SHA_s1(w7) + w2 + SHA_s0(w10);
    { uint t1 = g + SHA_S1(d) + SHA_CH(d, e, f) + 0xa81a664bu + w9; c += t1; ab = h ^ a; g = t1 + SHA_S0(h) + (a ^ (ab & bc)); bc = ab; }
    w10 += SHA_s1(w8) + w3 + SHA_s0(w11);
    { uint t1 = f + SHA_S1(c) + SHA_CH(c, d, e) + 0xc24b8b70u + w10; b += t1; ab = g ^ h; f = t1 + SHA_S0(g) + (h ^ (ab & bc)); bc = ab; }
    w11 += SHA_s1(w9) + w4 + SHA_s0(w12);
    { uint t1 = e + SHA_S1(b) + SHA_CH(b, c, d) + 0xc76c51a3u + w11; a += t1; ab = f ^ g; e = t1 + SHA_S0(f) + (g ^ (ab & bc)); bc = ab; }
    w12 += SHA_s1(w10) + w5 + SHA_s0(w13);
    { uint t1 = d + SHA_S1(a) + SHA_CH(a, b, c) + 0xd192e819u + w12; h += t1; ab = e ^ f; d = t1 + SHA_S0(e) + (f ^ (ab & bc)); bc = ab; }
    w13 += SHA_s1(w11) + w6 + SHA_s0(w14);
    { uint t1 = c + SHA_S1(h) + SHA_CH(h, a, b) + 0xd6990624u + w13; g += t1; ab = d ^ e; c = t1 + SHA_S0(d) + (e ^ (ab & bc)); bc = ab; }
    w14 += SHA_s1(w12) + w7 + SHA_s0(w15);
    { uint t1 = b + SHA_S1(g) + SHA_CH(g, h, a) + 0xf40e3585u + w14; f += t1; ab = c ^ d; b = t1 + SHA_S0(c) + (d ^ (ab & bc)); bc = ab; }
    w15 += SHA_s1(w13) + w8 + SHA_s0(w0);
    { uint t1 = a + SHA_S1(f) + SHA_CH(f, g, h) + 0x106aa070u + w15; e += t1; ab = b ^ c; a = t1 + SHA_S0(b) + (c ^ (ab & bc)); bc = ab; }
    w0 += SHA_s1(w14) + w9 + SHA_s0(w1);
    { uint t1 = h + SHA_S1(e) + SHA_CH(e, f, g) + 0x19a4c116u + w0; d += t1; ab = a ^ b; h = t1 + SHA_S0(a) + (b ^ (ab & bc)); bc = ab; }
    w1 += SHA_s1(w15) + w10 + SHA_s0(w2);
    { uint t1 = g + SHA_S1(d) + SHA_CH(d, e, f) + 0x1e376c08u + w1; c += t1; ab = h ^ a; g = t1 + SHA_S0(h) + (a ^ (ab & bc)); bc = ab; }
    w2 += SHA_s1(w0) + w11 + SHA_s0(w3);
    { uint t1 = f + SHA_S1(c) + SHA_CH(c, d, e) + 0x2748774cu + w2; b += t1; ab = g ^ h; f = t1 + SHA_S0(g) + (h ^ (ab & bc)); bc = ab; }
    w3 += SHA_s1(w1) + w12 + SHA_s0(w4);
    { uint t1 = e + SHA_S1(b) + SHA_CH(b, c, d) + 0x34b0bcb5u + w3; a += t1; ab = f ^ g; e = t1 + SHA_S0(f) + (g ^ (ab & bc)); bc = ab; }
    w4 += SHA_s1(w2) + w13 + SHA_s0(w5);
    { uint t1 = d + SHA_S1(a) + SHA_CH(a, b, c) + 0x391c0cb3u + w4; h += t1; ab = e ^ f; d = t1 + SHA_S0(e) + (f ^ (ab & bc)); bc = ab; }
    w5 += SHA_s1(w3) + w14 + SHA_s0(w6);
    { uint t1 = c + SHA_S1(h) + SHA_CH(h, a, b) + 0x4ed8aa4au + w5; g += t1; ab = d ^ e; c = t1 + SHA_S0(d) + (e ^ (ab & bc)); bc = ab; }
    w6 += SHA_s1(w4) + w15 + SHA_s0(w7);
    { uint t1 = b + SHA_S1(g) + SHA_CH(g, h, a) + 0x5b9cca4fu + w6; f += t1; ab = c ^ d; b = t1 + SHA_S0(c) + (d ^ (ab & bc)); bc = ab; }
    w7 += SHA_s1(w5) + w0 + SHA_s0(w8);
    { uint t1 = a + SHA_S1(f) + SHA_CH(f, g, h) + 0x682e6ff3u + w7; e += t1; ab = b ^ c; a = t1 + SHA_S0(b) + (c ^ (ab & bc)); bc = ab; }
    w8 += SHA_s1(w6) + w1 + SHA_s0(w9);
    { uint t1 = h + SHA_S1(e) + SHA_CH(e, f, g) + 0x748f82eeu + w8; d += t1; ab = a ^ b; h = t1 + SHA_S0(a) + (b ^ (ab & bc)); bc = ab; }
    w9 += SHA_s1(w7) + w2 + SHA_s0(w10);
    { uint t1 = g + SHA_S1(d) + SHA_CH(d, e, f) + 0x78a5636fu + w9; c += t1; ab = h ^ a; g = t1 + SHA_S0(h) + (a ^ (ab & bc)); bc = ab; }
    w10 += SHA_s1(w8) + w3 + SHA_s0(w11);
    { uint t1 = f + SHA_S1(c) + SHA_CH(c, d, e) + 0x84c87814u + w10; b += t1; ab = g ^ h; f = t1 + SHA_S0(g) + (h ^ (ab & bc)); bc = ab; }
    w11 += SHA_s1(w9) + w4 + SHA_s0(w12);
    { uint t1 = e + SHA_S1(b) + SHA_CH(b, c, d) + 0x8cc70208u + w11; a += t1; ab = f ^ g; e = t1 + SHA_S0(f) + (g ^ (ab & bc)); bc = ab; }
    w12 += SHA_s1(w10) + w5 + SHA_s0(w13);
    { uint t1 = d + SHA_S1(a) + SHA_CH(a, b, c) + 0x90befffau + w12; h += t1; ab = e ^ f; d = t1 + SHA_S0(e) + (f ^ (ab & bc)); bc = ab; }
    w13 += SHA_s1(w11) + w6 + SHA_s0(w14);
    { uint t1 = c + SHA_S1(h) + SHA_CH(h, a, b) + 0xa4506cebu + w13; g += t1; ab = d ^ e; c = t1 + SHA_S0(d) + (e ^ (ab & bc)); bc = ab; }
    w14 += SHA_s1(w12) + w7 + SHA_s0(w15);
    { uint t1 = b + SHA_S1(g) + SHA_CH(g, h, a) + 0xbef9a3f7u + w14; f += t1; ab = c ^ d; b = t1 + SHA_S0(c) + (d ^ (ab & bc)); bc = ab; }
    w15 += SHA_s1(w13) + w8 + SHA_s0(w0);
    { uint t1 = a + SHA_S1(f) + SHA_CH(f, g, h) + 0xc67178f2u + w15; e += t1; ab = b ^ c; a = t1 + SHA_S0(b) + (c ^ (ab & bc)); bc = ab; }
    shst r; r.a = s.a + a; r.b = s.b + b; r.c = s.c + c; r.d = s.d + d;
    r.e = s.e + e; r.f = s.f + f; r.g = s.g + g; r.h = s.h + h;
    return r;
}

// The 64 rounds alone, over a precomputed schedule wk[i] = W[i] + K[i] (a fixed message block's,
// computed on the host): ~30 % fewer operations than sha_blk for blocks whose message never changes.
inline __attribute__((always_inline)) shst sha_wk(shst s, device const uint4 *wk) {
    uint a = s.a, b = s.b, c = s.c, d = s.d, e = s.e, f = s.f, g = s.g, h = s.h;
    uint bc = b ^ c, ab, k0, k1, k2, k3;
    { uint4 q = wk[0]; k0 = q.x; k1 = q.y; k2 = q.z; k3 = q.w; }
    { uint t1 = h + SHA_S1(e) + SHA_CH(e, f, g) + k0; d += t1; ab = a ^ b; h = t1 + SHA_S0(a) + (b ^ (ab & bc)); bc = ab; }
    { uint t1 = g + SHA_S1(d) + SHA_CH(d, e, f) + k1; c += t1; ab = h ^ a; g = t1 + SHA_S0(h) + (a ^ (ab & bc)); bc = ab; }
    { uint t1 = f + SHA_S1(c) + SHA_CH(c, d, e) + k2; b += t1; ab = g ^ h; f = t1 + SHA_S0(g) + (h ^ (ab & bc)); bc = ab; }
    { uint t1 = e + SHA_S1(b) + SHA_CH(b, c, d) + k3; a += t1; ab = f ^ g; e = t1 + SHA_S0(f) + (g ^ (ab & bc)); bc = ab; }
    { uint4 q = wk[1]; k0 = q.x; k1 = q.y; k2 = q.z; k3 = q.w; }
    { uint t1 = d + SHA_S1(a) + SHA_CH(a, b, c) + k0; h += t1; ab = e ^ f; d = t1 + SHA_S0(e) + (f ^ (ab & bc)); bc = ab; }
    { uint t1 = c + SHA_S1(h) + SHA_CH(h, a, b) + k1; g += t1; ab = d ^ e; c = t1 + SHA_S0(d) + (e ^ (ab & bc)); bc = ab; }
    { uint t1 = b + SHA_S1(g) + SHA_CH(g, h, a) + k2; f += t1; ab = c ^ d; b = t1 + SHA_S0(c) + (d ^ (ab & bc)); bc = ab; }
    { uint t1 = a + SHA_S1(f) + SHA_CH(f, g, h) + k3; e += t1; ab = b ^ c; a = t1 + SHA_S0(b) + (c ^ (ab & bc)); bc = ab; }
    { uint4 q = wk[2]; k0 = q.x; k1 = q.y; k2 = q.z; k3 = q.w; }
    { uint t1 = h + SHA_S1(e) + SHA_CH(e, f, g) + k0; d += t1; ab = a ^ b; h = t1 + SHA_S0(a) + (b ^ (ab & bc)); bc = ab; }
    { uint t1 = g + SHA_S1(d) + SHA_CH(d, e, f) + k1; c += t1; ab = h ^ a; g = t1 + SHA_S0(h) + (a ^ (ab & bc)); bc = ab; }
    { uint t1 = f + SHA_S1(c) + SHA_CH(c, d, e) + k2; b += t1; ab = g ^ h; f = t1 + SHA_S0(g) + (h ^ (ab & bc)); bc = ab; }
    { uint t1 = e + SHA_S1(b) + SHA_CH(b, c, d) + k3; a += t1; ab = f ^ g; e = t1 + SHA_S0(f) + (g ^ (ab & bc)); bc = ab; }
    { uint4 q = wk[3]; k0 = q.x; k1 = q.y; k2 = q.z; k3 = q.w; }
    { uint t1 = d + SHA_S1(a) + SHA_CH(a, b, c) + k0; h += t1; ab = e ^ f; d = t1 + SHA_S0(e) + (f ^ (ab & bc)); bc = ab; }
    { uint t1 = c + SHA_S1(h) + SHA_CH(h, a, b) + k1; g += t1; ab = d ^ e; c = t1 + SHA_S0(d) + (e ^ (ab & bc)); bc = ab; }
    { uint t1 = b + SHA_S1(g) + SHA_CH(g, h, a) + k2; f += t1; ab = c ^ d; b = t1 + SHA_S0(c) + (d ^ (ab & bc)); bc = ab; }
    { uint t1 = a + SHA_S1(f) + SHA_CH(f, g, h) + k3; e += t1; ab = b ^ c; a = t1 + SHA_S0(b) + (c ^ (ab & bc)); bc = ab; }
    { uint4 q = wk[4]; k0 = q.x; k1 = q.y; k2 = q.z; k3 = q.w; }
    { uint t1 = h + SHA_S1(e) + SHA_CH(e, f, g) + k0; d += t1; ab = a ^ b; h = t1 + SHA_S0(a) + (b ^ (ab & bc)); bc = ab; }
    { uint t1 = g + SHA_S1(d) + SHA_CH(d, e, f) + k1; c += t1; ab = h ^ a; g = t1 + SHA_S0(h) + (a ^ (ab & bc)); bc = ab; }
    { uint t1 = f + SHA_S1(c) + SHA_CH(c, d, e) + k2; b += t1; ab = g ^ h; f = t1 + SHA_S0(g) + (h ^ (ab & bc)); bc = ab; }
    { uint t1 = e + SHA_S1(b) + SHA_CH(b, c, d) + k3; a += t1; ab = f ^ g; e = t1 + SHA_S0(f) + (g ^ (ab & bc)); bc = ab; }
    { uint4 q = wk[5]; k0 = q.x; k1 = q.y; k2 = q.z; k3 = q.w; }
    { uint t1 = d + SHA_S1(a) + SHA_CH(a, b, c) + k0; h += t1; ab = e ^ f; d = t1 + SHA_S0(e) + (f ^ (ab & bc)); bc = ab; }
    { uint t1 = c + SHA_S1(h) + SHA_CH(h, a, b) + k1; g += t1; ab = d ^ e; c = t1 + SHA_S0(d) + (e ^ (ab & bc)); bc = ab; }
    { uint t1 = b + SHA_S1(g) + SHA_CH(g, h, a) + k2; f += t1; ab = c ^ d; b = t1 + SHA_S0(c) + (d ^ (ab & bc)); bc = ab; }
    { uint t1 = a + SHA_S1(f) + SHA_CH(f, g, h) + k3; e += t1; ab = b ^ c; a = t1 + SHA_S0(b) + (c ^ (ab & bc)); bc = ab; }
    { uint4 q = wk[6]; k0 = q.x; k1 = q.y; k2 = q.z; k3 = q.w; }
    { uint t1 = h + SHA_S1(e) + SHA_CH(e, f, g) + k0; d += t1; ab = a ^ b; h = t1 + SHA_S0(a) + (b ^ (ab & bc)); bc = ab; }
    { uint t1 = g + SHA_S1(d) + SHA_CH(d, e, f) + k1; c += t1; ab = h ^ a; g = t1 + SHA_S0(h) + (a ^ (ab & bc)); bc = ab; }
    { uint t1 = f + SHA_S1(c) + SHA_CH(c, d, e) + k2; b += t1; ab = g ^ h; f = t1 + SHA_S0(g) + (h ^ (ab & bc)); bc = ab; }
    { uint t1 = e + SHA_S1(b) + SHA_CH(b, c, d) + k3; a += t1; ab = f ^ g; e = t1 + SHA_S0(f) + (g ^ (ab & bc)); bc = ab; }
    { uint4 q = wk[7]; k0 = q.x; k1 = q.y; k2 = q.z; k3 = q.w; }
    { uint t1 = d + SHA_S1(a) + SHA_CH(a, b, c) + k0; h += t1; ab = e ^ f; d = t1 + SHA_S0(e) + (f ^ (ab & bc)); bc = ab; }
    { uint t1 = c + SHA_S1(h) + SHA_CH(h, a, b) + k1; g += t1; ab = d ^ e; c = t1 + SHA_S0(d) + (e ^ (ab & bc)); bc = ab; }
    { uint t1 = b + SHA_S1(g) + SHA_CH(g, h, a) + k2; f += t1; ab = c ^ d; b = t1 + SHA_S0(c) + (d ^ (ab & bc)); bc = ab; }
    { uint t1 = a + SHA_S1(f) + SHA_CH(f, g, h) + k3; e += t1; ab = b ^ c; a = t1 + SHA_S0(b) + (c ^ (ab & bc)); bc = ab; }
    { uint4 q = wk[8]; k0 = q.x; k1 = q.y; k2 = q.z; k3 = q.w; }
    { uint t1 = h + SHA_S1(e) + SHA_CH(e, f, g) + k0; d += t1; ab = a ^ b; h = t1 + SHA_S0(a) + (b ^ (ab & bc)); bc = ab; }
    { uint t1 = g + SHA_S1(d) + SHA_CH(d, e, f) + k1; c += t1; ab = h ^ a; g = t1 + SHA_S0(h) + (a ^ (ab & bc)); bc = ab; }
    { uint t1 = f + SHA_S1(c) + SHA_CH(c, d, e) + k2; b += t1; ab = g ^ h; f = t1 + SHA_S0(g) + (h ^ (ab & bc)); bc = ab; }
    { uint t1 = e + SHA_S1(b) + SHA_CH(b, c, d) + k3; a += t1; ab = f ^ g; e = t1 + SHA_S0(f) + (g ^ (ab & bc)); bc = ab; }
    { uint4 q = wk[9]; k0 = q.x; k1 = q.y; k2 = q.z; k3 = q.w; }
    { uint t1 = d + SHA_S1(a) + SHA_CH(a, b, c) + k0; h += t1; ab = e ^ f; d = t1 + SHA_S0(e) + (f ^ (ab & bc)); bc = ab; }
    { uint t1 = c + SHA_S1(h) + SHA_CH(h, a, b) + k1; g += t1; ab = d ^ e; c = t1 + SHA_S0(d) + (e ^ (ab & bc)); bc = ab; }
    { uint t1 = b + SHA_S1(g) + SHA_CH(g, h, a) + k2; f += t1; ab = c ^ d; b = t1 + SHA_S0(c) + (d ^ (ab & bc)); bc = ab; }
    { uint t1 = a + SHA_S1(f) + SHA_CH(f, g, h) + k3; e += t1; ab = b ^ c; a = t1 + SHA_S0(b) + (c ^ (ab & bc)); bc = ab; }
    { uint4 q = wk[10]; k0 = q.x; k1 = q.y; k2 = q.z; k3 = q.w; }
    { uint t1 = h + SHA_S1(e) + SHA_CH(e, f, g) + k0; d += t1; ab = a ^ b; h = t1 + SHA_S0(a) + (b ^ (ab & bc)); bc = ab; }
    { uint t1 = g + SHA_S1(d) + SHA_CH(d, e, f) + k1; c += t1; ab = h ^ a; g = t1 + SHA_S0(h) + (a ^ (ab & bc)); bc = ab; }
    { uint t1 = f + SHA_S1(c) + SHA_CH(c, d, e) + k2; b += t1; ab = g ^ h; f = t1 + SHA_S0(g) + (h ^ (ab & bc)); bc = ab; }
    { uint t1 = e + SHA_S1(b) + SHA_CH(b, c, d) + k3; a += t1; ab = f ^ g; e = t1 + SHA_S0(f) + (g ^ (ab & bc)); bc = ab; }
    { uint4 q = wk[11]; k0 = q.x; k1 = q.y; k2 = q.z; k3 = q.w; }
    { uint t1 = d + SHA_S1(a) + SHA_CH(a, b, c) + k0; h += t1; ab = e ^ f; d = t1 + SHA_S0(e) + (f ^ (ab & bc)); bc = ab; }
    { uint t1 = c + SHA_S1(h) + SHA_CH(h, a, b) + k1; g += t1; ab = d ^ e; c = t1 + SHA_S0(d) + (e ^ (ab & bc)); bc = ab; }
    { uint t1 = b + SHA_S1(g) + SHA_CH(g, h, a) + k2; f += t1; ab = c ^ d; b = t1 + SHA_S0(c) + (d ^ (ab & bc)); bc = ab; }
    { uint t1 = a + SHA_S1(f) + SHA_CH(f, g, h) + k3; e += t1; ab = b ^ c; a = t1 + SHA_S0(b) + (c ^ (ab & bc)); bc = ab; }
    { uint4 q = wk[12]; k0 = q.x; k1 = q.y; k2 = q.z; k3 = q.w; }
    { uint t1 = h + SHA_S1(e) + SHA_CH(e, f, g) + k0; d += t1; ab = a ^ b; h = t1 + SHA_S0(a) + (b ^ (ab & bc)); bc = ab; }
    { uint t1 = g + SHA_S1(d) + SHA_CH(d, e, f) + k1; c += t1; ab = h ^ a; g = t1 + SHA_S0(h) + (a ^ (ab & bc)); bc = ab; }
    { uint t1 = f + SHA_S1(c) + SHA_CH(c, d, e) + k2; b += t1; ab = g ^ h; f = t1 + SHA_S0(g) + (h ^ (ab & bc)); bc = ab; }
    { uint t1 = e + SHA_S1(b) + SHA_CH(b, c, d) + k3; a += t1; ab = f ^ g; e = t1 + SHA_S0(f) + (g ^ (ab & bc)); bc = ab; }
    { uint4 q = wk[13]; k0 = q.x; k1 = q.y; k2 = q.z; k3 = q.w; }
    { uint t1 = d + SHA_S1(a) + SHA_CH(a, b, c) + k0; h += t1; ab = e ^ f; d = t1 + SHA_S0(e) + (f ^ (ab & bc)); bc = ab; }
    { uint t1 = c + SHA_S1(h) + SHA_CH(h, a, b) + k1; g += t1; ab = d ^ e; c = t1 + SHA_S0(d) + (e ^ (ab & bc)); bc = ab; }
    { uint t1 = b + SHA_S1(g) + SHA_CH(g, h, a) + k2; f += t1; ab = c ^ d; b = t1 + SHA_S0(c) + (d ^ (ab & bc)); bc = ab; }
    { uint t1 = a + SHA_S1(f) + SHA_CH(f, g, h) + k3; e += t1; ab = b ^ c; a = t1 + SHA_S0(b) + (c ^ (ab & bc)); bc = ab; }
    { uint4 q = wk[14]; k0 = q.x; k1 = q.y; k2 = q.z; k3 = q.w; }
    { uint t1 = h + SHA_S1(e) + SHA_CH(e, f, g) + k0; d += t1; ab = a ^ b; h = t1 + SHA_S0(a) + (b ^ (ab & bc)); bc = ab; }
    { uint t1 = g + SHA_S1(d) + SHA_CH(d, e, f) + k1; c += t1; ab = h ^ a; g = t1 + SHA_S0(h) + (a ^ (ab & bc)); bc = ab; }
    { uint t1 = f + SHA_S1(c) + SHA_CH(c, d, e) + k2; b += t1; ab = g ^ h; f = t1 + SHA_S0(g) + (h ^ (ab & bc)); bc = ab; }
    { uint t1 = e + SHA_S1(b) + SHA_CH(b, c, d) + k3; a += t1; ab = f ^ g; e = t1 + SHA_S0(f) + (g ^ (ab & bc)); bc = ab; }
    { uint4 q = wk[15]; k0 = q.x; k1 = q.y; k2 = q.z; k3 = q.w; }
    { uint t1 = d + SHA_S1(a) + SHA_CH(a, b, c) + k0; h += t1; ab = e ^ f; d = t1 + SHA_S0(e) + (f ^ (ab & bc)); bc = ab; }
    { uint t1 = c + SHA_S1(h) + SHA_CH(h, a, b) + k1; g += t1; ab = d ^ e; c = t1 + SHA_S0(d) + (e ^ (ab & bc)); bc = ab; }
    { uint t1 = b + SHA_S1(g) + SHA_CH(g, h, a) + k2; f += t1; ab = c ^ d; b = t1 + SHA_S0(c) + (d ^ (ab & bc)); bc = ab; }
    { uint t1 = a + SHA_S1(f) + SHA_CH(f, g, h) + k3; e += t1; ab = b ^ c; a = t1 + SHA_S0(b) + (c ^ (ab & bc)); bc = ab; }
    shst r; r.a = s.a + a; r.b = s.b + b; r.c = s.c + c; r.d = s.d + d;
    r.e = s.e + e; r.f = s.f + f; r.g = s.g + g; r.h = s.h + h;
    return r;
}
