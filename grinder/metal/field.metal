// FOR SECURITY RESEARCH ONLY — NOT FOR PRODUCTION USE
// From the Metal research grinder's generated a_field.metal (the source ../common.cuh was ported from):
// the same results as ../common.cuh, bit for bit; fe_mul, fe_sqr and fe_sub are written for the
// Apple GPU (column accumulators, a branch-free borrow), the rest is unchanged.
#include <metal_stdlib>
using namespace metal;
// secp256k1 field arithmetic, 8 x 32-bit scalar limbs, weakly normalized (< 2^256).

struct fe { uint v0, v1, v2, v3, v4, v5, v6, v7; };
struct ge { fe x; fe y; };               // affine point
struct gej { fe x; fe y; fe z; };        // Jacobian point

// r += k * (2^32 + 977) for k in {0,1}; r is 256-bit. The carry past limb 1 (and a second wrap)
// only happens when r is within 2^33 of 2^256: a practically never taken branch.
inline void fe_fold(thread fe &r, uint k) {
    uint t0 = r.v0 + 977u * k, c = (t0 < r.v0) ? 1u : 0u;
    uint y = k + c, t1 = r.v1 + y;
    r.v0 = t0; r.v1 = t1;
    if (t1 < y) {
        uint w = 1;
        r.v2 += w; w = (r.v2 == 0u); r.v3 += w; w &= (r.v3 == 0u); r.v4 += w; w &= (r.v4 == 0u);
        r.v5 += w; w &= (r.v5 == 0u); r.v6 += w; w &= (r.v6 == 0u); r.v7 += w; w &= (r.v7 == 0u);
        if (w) { uint u = r.v0 + 977u; r.v1 += 1u + ((u < 977u) ? 1u : 0u); r.v0 = u; }   // wrapped again: r < 2^33
    }
}

// branch-free variant for the mul/sqr reduction tail (k is almost always 0 there; a branch in the
// hot squaring loop of fe_inv cost ~15%)
inline void fe_fold_nb(thread fe &r, uint k) {
    ulong d = (ulong)r.v0 + 977u * k; r.v0 = (uint)d; d >>= 32;
    d += (ulong)r.v1 + k; r.v1 = (uint)d; d >>= 32;
    d += r.v2; r.v2 = (uint)d; d >>= 32;
    d += r.v3; r.v3 = (uint)d; d >>= 32;
    d += r.v4; r.v4 = (uint)d; d >>= 32;
    d += r.v5; r.v5 = (uint)d; d >>= 32;
    d += r.v6; r.v6 = (uint)d; d >>= 32;
    d += r.v7; r.v7 = (uint)d; d >>= 32;
    uint e = (uint)d;                             // wrapped again (r tiny): one more fold, no carry
    uint u = r.v0 + 977u * e; r.v1 += e + ((u < r.v0) ? 1u : 0u); r.v0 = u;
}

// r -= k * (2^32 + 977) for k in {0,1} (used after a borrow out of 2^256)
inline void fe_unfold(thread fe &r, uint k) {
    uint s0 = 977u * k, b = (r.v0 < s0) ? 1u : 0u;
    r.v0 -= s0;
    uint y = k + b, b1 = (r.v1 < y) ? 1u : 0u;
    r.v1 -= y;
    if (b1) {
        uint w = 1;
        w = (r.v2 == 0u); r.v2 -= 1u; if (w) { w = (r.v3 == 0u); r.v3 -= 1u;
        if (w) { w = (r.v4 == 0u); r.v4 -= 1u; if (w) { w = (r.v5 == 0u); r.v5 -= 1u;
        if (w) { w = (r.v6 == 0u); r.v6 -= 1u; if (w) { w = (r.v7 == 0u); r.v7 -= 1u;
        if (w) { uint bb = (r.v0 < 977u) ? 1u : 0u; r.v0 -= 977u; r.v1 -= 1u + bb; } } } } } }   // borrowed past 2^256 again: r > 2^256 - 2^33
    }
}

// Product scanning, one column at a time: every 32x32 product is split into its low word (a * b)
// and high word (mulhi) and both are summed into a 64-bit column accumulator (at most 15 terms
// < 2^32, so no carry checks per product; the CUDA build's version keeps a 64-bit product and
// counts carries instead, ~5 % slower here). Same results, bit for bit.
inline fe fe_mul(fe a, fe b) {
    ulong acc = 0;
    acc += (ulong)(a.v0 * b.v0); uint t0 = (uint)acc; acc >>= 32;
    acc += (ulong)(a.v0 * b.v1) + (ulong)(a.v1 * b.v0) + (ulong)mulhi(a.v0, b.v0); uint t1 = (uint)acc; acc >>= 32;
    acc += (ulong)(a.v0 * b.v2) + (ulong)(a.v1 * b.v1) + (ulong)(a.v2 * b.v0) + (ulong)mulhi(a.v0, b.v1) + (ulong)mulhi(a.v1, b.v0); uint t2 = (uint)acc; acc >>= 32;
    acc += (ulong)(a.v0 * b.v3) + (ulong)(a.v1 * b.v2) + (ulong)(a.v2 * b.v1) + (ulong)(a.v3 * b.v0) + (ulong)mulhi(a.v0, b.v2) + (ulong)mulhi(a.v1, b.v1) + (ulong)mulhi(a.v2, b.v0); uint t3 = (uint)acc; acc >>= 32;
    acc += (ulong)(a.v0 * b.v4) + (ulong)(a.v1 * b.v3) + (ulong)(a.v2 * b.v2) + (ulong)(a.v3 * b.v1) + (ulong)(a.v4 * b.v0) + (ulong)mulhi(a.v0, b.v3) + (ulong)mulhi(a.v1, b.v2) + (ulong)mulhi(a.v2, b.v1) + (ulong)mulhi(a.v3, b.v0); uint t4 = (uint)acc; acc >>= 32;
    acc += (ulong)(a.v0 * b.v5) + (ulong)(a.v1 * b.v4) + (ulong)(a.v2 * b.v3) + (ulong)(a.v3 * b.v2) + (ulong)(a.v4 * b.v1) + (ulong)(a.v5 * b.v0) + (ulong)mulhi(a.v0, b.v4) + (ulong)mulhi(a.v1, b.v3) + (ulong)mulhi(a.v2, b.v2) + (ulong)mulhi(a.v3, b.v1) + (ulong)mulhi(a.v4, b.v0); uint t5 = (uint)acc; acc >>= 32;
    acc += (ulong)(a.v0 * b.v6) + (ulong)(a.v1 * b.v5) + (ulong)(a.v2 * b.v4) + (ulong)(a.v3 * b.v3) + (ulong)(a.v4 * b.v2) + (ulong)(a.v5 * b.v1) + (ulong)(a.v6 * b.v0) + (ulong)mulhi(a.v0, b.v5) + (ulong)mulhi(a.v1, b.v4) + (ulong)mulhi(a.v2, b.v3) + (ulong)mulhi(a.v3, b.v2) + (ulong)mulhi(a.v4, b.v1) + (ulong)mulhi(a.v5, b.v0); uint t6 = (uint)acc; acc >>= 32;
    acc += (ulong)(a.v0 * b.v7) + (ulong)(a.v1 * b.v6) + (ulong)(a.v2 * b.v5) + (ulong)(a.v3 * b.v4) + (ulong)(a.v4 * b.v3) + (ulong)(a.v5 * b.v2) + (ulong)(a.v6 * b.v1) + (ulong)(a.v7 * b.v0) + (ulong)mulhi(a.v0, b.v6) + (ulong)mulhi(a.v1, b.v5) + (ulong)mulhi(a.v2, b.v4) + (ulong)mulhi(a.v3, b.v3) + (ulong)mulhi(a.v4, b.v2) + (ulong)mulhi(a.v5, b.v1) + (ulong)mulhi(a.v6, b.v0); uint t7 = (uint)acc; acc >>= 32;
    acc += (ulong)(a.v1 * b.v7) + (ulong)(a.v2 * b.v6) + (ulong)(a.v3 * b.v5) + (ulong)(a.v4 * b.v4) + (ulong)(a.v5 * b.v3) + (ulong)(a.v6 * b.v2) + (ulong)(a.v7 * b.v1) + (ulong)mulhi(a.v0, b.v7) + (ulong)mulhi(a.v1, b.v6) + (ulong)mulhi(a.v2, b.v5) + (ulong)mulhi(a.v3, b.v4) + (ulong)mulhi(a.v4, b.v3) + (ulong)mulhi(a.v5, b.v2) + (ulong)mulhi(a.v6, b.v1) + (ulong)mulhi(a.v7, b.v0); uint t8 = (uint)acc; acc >>= 32;
    acc += (ulong)(a.v2 * b.v7) + (ulong)(a.v3 * b.v6) + (ulong)(a.v4 * b.v5) + (ulong)(a.v5 * b.v4) + (ulong)(a.v6 * b.v3) + (ulong)(a.v7 * b.v2) + (ulong)mulhi(a.v1, b.v7) + (ulong)mulhi(a.v2, b.v6) + (ulong)mulhi(a.v3, b.v5) + (ulong)mulhi(a.v4, b.v4) + (ulong)mulhi(a.v5, b.v3) + (ulong)mulhi(a.v6, b.v2) + (ulong)mulhi(a.v7, b.v1); uint t9 = (uint)acc; acc >>= 32;
    acc += (ulong)(a.v3 * b.v7) + (ulong)(a.v4 * b.v6) + (ulong)(a.v5 * b.v5) + (ulong)(a.v6 * b.v4) + (ulong)(a.v7 * b.v3) + (ulong)mulhi(a.v2, b.v7) + (ulong)mulhi(a.v3, b.v6) + (ulong)mulhi(a.v4, b.v5) + (ulong)mulhi(a.v5, b.v4) + (ulong)mulhi(a.v6, b.v3) + (ulong)mulhi(a.v7, b.v2); uint t10 = (uint)acc; acc >>= 32;
    acc += (ulong)(a.v4 * b.v7) + (ulong)(a.v5 * b.v6) + (ulong)(a.v6 * b.v5) + (ulong)(a.v7 * b.v4) + (ulong)mulhi(a.v3, b.v7) + (ulong)mulhi(a.v4, b.v6) + (ulong)mulhi(a.v5, b.v5) + (ulong)mulhi(a.v6, b.v4) + (ulong)mulhi(a.v7, b.v3); uint t11 = (uint)acc; acc >>= 32;
    acc += (ulong)(a.v5 * b.v7) + (ulong)(a.v6 * b.v6) + (ulong)(a.v7 * b.v5) + (ulong)mulhi(a.v4, b.v7) + (ulong)mulhi(a.v5, b.v6) + (ulong)mulhi(a.v6, b.v5) + (ulong)mulhi(a.v7, b.v4); uint t12 = (uint)acc; acc >>= 32;
    acc += (ulong)(a.v6 * b.v7) + (ulong)(a.v7 * b.v6) + (ulong)mulhi(a.v5, b.v7) + (ulong)mulhi(a.v6, b.v6) + (ulong)mulhi(a.v7, b.v5); uint t13 = (uint)acc; acc >>= 32;
    acc += (ulong)(a.v7 * b.v7) + (ulong)mulhi(a.v6, b.v7) + (ulong)mulhi(a.v7, b.v6); uint t14 = (uint)acc; acc >>= 32;
    acc += (ulong)mulhi(a.v7, b.v7); uint t15 = (uint)acc;
    ulong c = 0;
    c += (ulong)t0 + (ulong)(t8 * 977u); uint r0 = (uint)c; c >>= 32;
    c += (ulong)t1 + (ulong)(t9 * 977u) + (ulong)mulhi(t8, 977u) + (ulong)t8; uint r1 = (uint)c; c >>= 32;
    c += (ulong)t2 + (ulong)(t10 * 977u) + (ulong)mulhi(t9, 977u) + (ulong)t9; uint r2 = (uint)c; c >>= 32;
    c += (ulong)t3 + (ulong)(t11 * 977u) + (ulong)mulhi(t10, 977u) + (ulong)t10; uint r3 = (uint)c; c >>= 32;
    c += (ulong)t4 + (ulong)(t12 * 977u) + (ulong)mulhi(t11, 977u) + (ulong)t11; uint r4 = (uint)c; c >>= 32;
    c += (ulong)t5 + (ulong)(t13 * 977u) + (ulong)mulhi(t12, 977u) + (ulong)t12; uint r5 = (uint)c; c >>= 32;
    c += (ulong)t6 + (ulong)(t14 * 977u) + (ulong)mulhi(t13, 977u) + (ulong)t13; uint r6 = (uint)c; c >>= 32;
    c += (ulong)t7 + (ulong)(t15 * 977u) + (ulong)mulhi(t14, 977u) + (ulong)t14; uint r7 = (uint)c; c >>= 32;
    c += (ulong)mulhi(t15, 977u) + (ulong)t15;
    fe r; ulong d;
    d = (ulong)r0 + c * 977u; r.v0 = (uint)d; d >>= 32;
    d += (ulong)r1 + c; r.v1 = (uint)d; d >>= 32;
    d += r2; r.v2 = (uint)d; d >>= 32;
    d += r3; r.v3 = (uint)d; d >>= 32;
    d += r4; r.v4 = (uint)d; d >>= 32;
    d += r5; r.v5 = (uint)d; d >>= 32;
    d += r6; r.v6 = (uint)d; d >>= 32;
    d += r7; r.v7 = (uint)d; d >>= 32;
    fe_fold_nb(r, (uint)d);
    return r;
}

// The same with each cross product counted once and the column's cross sum doubled (< 2^36).
inline fe fe_sqr(fe a) {
    ulong acc = 0;
    acc += (ulong)(a.v0 * a.v0); uint t0 = (uint)acc; acc >>= 32;
    acc += (((ulong)(a.v0 * a.v1)) << 1) + (ulong)mulhi(a.v0, a.v0); uint t1 = (uint)acc; acc >>= 32;
    acc += (((ulong)(a.v0 * a.v2) + (ulong)mulhi(a.v0, a.v1)) << 1) + (ulong)(a.v1 * a.v1); uint t2 = (uint)acc; acc >>= 32;
    acc += (((ulong)(a.v0 * a.v3) + (ulong)(a.v1 * a.v2) + (ulong)mulhi(a.v0, a.v2)) << 1) + (ulong)mulhi(a.v1, a.v1); uint t3 = (uint)acc; acc >>= 32;
    acc += (((ulong)(a.v0 * a.v4) + (ulong)(a.v1 * a.v3) + (ulong)mulhi(a.v0, a.v3) + (ulong)mulhi(a.v1, a.v2)) << 1) + (ulong)(a.v2 * a.v2); uint t4 = (uint)acc; acc >>= 32;
    acc += (((ulong)(a.v0 * a.v5) + (ulong)(a.v1 * a.v4) + (ulong)(a.v2 * a.v3) + (ulong)mulhi(a.v0, a.v4) + (ulong)mulhi(a.v1, a.v3)) << 1) + (ulong)mulhi(a.v2, a.v2); uint t5 = (uint)acc; acc >>= 32;
    acc += (((ulong)(a.v0 * a.v6) + (ulong)(a.v1 * a.v5) + (ulong)(a.v2 * a.v4) + (ulong)mulhi(a.v0, a.v5) + (ulong)mulhi(a.v1, a.v4) + (ulong)mulhi(a.v2, a.v3)) << 1) + (ulong)(a.v3 * a.v3); uint t6 = (uint)acc; acc >>= 32;
    acc += (((ulong)(a.v0 * a.v7) + (ulong)(a.v1 * a.v6) + (ulong)(a.v2 * a.v5) + (ulong)(a.v3 * a.v4) + (ulong)mulhi(a.v0, a.v6) + (ulong)mulhi(a.v1, a.v5) + (ulong)mulhi(a.v2, a.v4)) << 1) + (ulong)mulhi(a.v3, a.v3); uint t7 = (uint)acc; acc >>= 32;
    acc += (((ulong)(a.v1 * a.v7) + (ulong)(a.v2 * a.v6) + (ulong)(a.v3 * a.v5) + (ulong)mulhi(a.v0, a.v7) + (ulong)mulhi(a.v1, a.v6) + (ulong)mulhi(a.v2, a.v5) + (ulong)mulhi(a.v3, a.v4)) << 1) + (ulong)(a.v4 * a.v4); uint t8 = (uint)acc; acc >>= 32;
    acc += (((ulong)(a.v2 * a.v7) + (ulong)(a.v3 * a.v6) + (ulong)(a.v4 * a.v5) + (ulong)mulhi(a.v1, a.v7) + (ulong)mulhi(a.v2, a.v6) + (ulong)mulhi(a.v3, a.v5)) << 1) + (ulong)mulhi(a.v4, a.v4); uint t9 = (uint)acc; acc >>= 32;
    acc += (((ulong)(a.v3 * a.v7) + (ulong)(a.v4 * a.v6) + (ulong)mulhi(a.v2, a.v7) + (ulong)mulhi(a.v3, a.v6) + (ulong)mulhi(a.v4, a.v5)) << 1) + (ulong)(a.v5 * a.v5); uint t10 = (uint)acc; acc >>= 32;
    acc += (((ulong)(a.v4 * a.v7) + (ulong)(a.v5 * a.v6) + (ulong)mulhi(a.v3, a.v7) + (ulong)mulhi(a.v4, a.v6)) << 1) + (ulong)mulhi(a.v5, a.v5); uint t11 = (uint)acc; acc >>= 32;
    acc += (((ulong)(a.v5 * a.v7) + (ulong)mulhi(a.v4, a.v7) + (ulong)mulhi(a.v5, a.v6)) << 1) + (ulong)(a.v6 * a.v6); uint t12 = (uint)acc; acc >>= 32;
    acc += (((ulong)(a.v6 * a.v7) + (ulong)mulhi(a.v5, a.v7)) << 1) + (ulong)mulhi(a.v6, a.v6); uint t13 = (uint)acc; acc >>= 32;
    acc += (((ulong)mulhi(a.v6, a.v7)) << 1) + (ulong)(a.v7 * a.v7); uint t14 = (uint)acc; acc >>= 32;
    acc += (ulong)mulhi(a.v7, a.v7); uint t15 = (uint)acc;
    ulong c = 0;
    c += (ulong)t0 + (ulong)(t8 * 977u); uint r0 = (uint)c; c >>= 32;
    c += (ulong)t1 + (ulong)(t9 * 977u) + (ulong)mulhi(t8, 977u) + (ulong)t8; uint r1 = (uint)c; c >>= 32;
    c += (ulong)t2 + (ulong)(t10 * 977u) + (ulong)mulhi(t9, 977u) + (ulong)t9; uint r2 = (uint)c; c >>= 32;
    c += (ulong)t3 + (ulong)(t11 * 977u) + (ulong)mulhi(t10, 977u) + (ulong)t10; uint r3 = (uint)c; c >>= 32;
    c += (ulong)t4 + (ulong)(t12 * 977u) + (ulong)mulhi(t11, 977u) + (ulong)t11; uint r4 = (uint)c; c >>= 32;
    c += (ulong)t5 + (ulong)(t13 * 977u) + (ulong)mulhi(t12, 977u) + (ulong)t12; uint r5 = (uint)c; c >>= 32;
    c += (ulong)t6 + (ulong)(t14 * 977u) + (ulong)mulhi(t13, 977u) + (ulong)t13; uint r6 = (uint)c; c >>= 32;
    c += (ulong)t7 + (ulong)(t15 * 977u) + (ulong)mulhi(t14, 977u) + (ulong)t14; uint r7 = (uint)c; c >>= 32;
    c += (ulong)mulhi(t15, 977u) + (ulong)t15;
    fe r; ulong d;
    d = (ulong)r0 + c * 977u; r.v0 = (uint)d; d >>= 32;
    d += (ulong)r1 + c; r.v1 = (uint)d; d >>= 32;
    d += r2; r.v2 = (uint)d; d >>= 32;
    d += r3; r.v3 = (uint)d; d >>= 32;
    d += r4; r.v4 = (uint)d; d >>= 32;
    d += r5; r.v5 = (uint)d; d >>= 32;
    d += r6; r.v6 = (uint)d; d >>= 32;
    d += r7; r.v7 = (uint)d; d >>= 32;
    fe_fold_nb(r, (uint)d);
    return r;
}

inline fe fe_add(fe a, fe b) {
    fe r;
    ulong c = 0;
    c += (ulong)a.v0 + b.v0; r.v0 = (uint)c; c >>= 32;
    c += (ulong)a.v1 + b.v1; r.v1 = (uint)c; c >>= 32;
    c += (ulong)a.v2 + b.v2; r.v2 = (uint)c; c >>= 32;
    c += (ulong)a.v3 + b.v3; r.v3 = (uint)c; c >>= 32;
    c += (ulong)a.v4 + b.v4; r.v4 = (uint)c; c >>= 32;
    c += (ulong)a.v5 + b.v5; r.v5 = (uint)c; c >>= 32;
    c += (ulong)a.v6 + b.v6; r.v6 = (uint)c; c >>= 32;
    c += (ulong)a.v7 + b.v7; r.v7 = (uint)c; c >>= 32;
    uint k = (uint)c;
    fe_fold(r, k);
    return r;
}
inline fe fe_sub(fe a, fe b) {
    fe r; uint br = 0, t;
    t = a.v0 - b.v0; uint n0 = (a.v0 < b.v0) ? 1u : 0u; r.v0 = t - br; n0 |= (t < br) ? 1u : 0u; br = n0;
    t = a.v1 - b.v1; uint n1 = (a.v1 < b.v1) ? 1u : 0u; r.v1 = t - br; n1 |= (t < br) ? 1u : 0u; br = n1;
    t = a.v2 - b.v2; uint n2 = (a.v2 < b.v2) ? 1u : 0u; r.v2 = t - br; n2 |= (t < br) ? 1u : 0u; br = n2;
    t = a.v3 - b.v3; uint n3 = (a.v3 < b.v3) ? 1u : 0u; r.v3 = t - br; n3 |= (t < br) ? 1u : 0u; br = n3;
    t = a.v4 - b.v4; uint n4 = (a.v4 < b.v4) ? 1u : 0u; r.v4 = t - br; n4 |= (t < br) ? 1u : 0u; br = n4;
    t = a.v5 - b.v5; uint n5 = (a.v5 < b.v5) ? 1u : 0u; r.v5 = t - br; n5 |= (t < br) ? 1u : 0u; br = n5;
    t = a.v6 - b.v6; uint n6 = (a.v6 < b.v6) ? 1u : 0u; r.v6 = t - br; n6 |= (t < br) ? 1u : 0u; br = n6;
    t = a.v7 - b.v7; uint n7 = (a.v7 < b.v7) ? 1u : 0u; r.v7 = t - br; n7 |= (t < br) ? 1u : 0u; br = n7;
    fe_unfold(r, br);                              // branch-free: about half the lanes borrow
    return r;
}

inline fe fe_dbl(fe a) { return fe_add(a, a); }

// canonical value < p
inline fe fe_norm(fe a) {
    ulong d = (ulong)a.v0 + 977u; fe t; t.v0 = (uint)d; d >>= 32;
    d += (ulong)a.v1 + 1u; t.v1 = (uint)d; d >>= 32;
    d += a.v2; t.v2 = (uint)d; d >>= 32;
    d += a.v3; t.v3 = (uint)d; d >>= 32;
    d += a.v4; t.v4 = (uint)d; d >>= 32;
    d += a.v5; t.v5 = (uint)d; d >>= 32;
    d += a.v6; t.v6 = (uint)d; d >>= 32;
    d += a.v7; t.v7 = (uint)d; d >>= 32;
    return d ? t : a;                              // a + (2^256 - p) overflowed <=> a >= p
}

inline bool fe_is_zero(fe a) {                     // a weak: zero means 0 or p
    fe n = fe_norm(a);
    return (n.v0 | n.v1 | n.v2 | n.v3 | n.v4 | n.v5 | n.v6 | n.v7) == 0u;
}

inline fe fe_neg(fe a) {                           // p - a  (a weak)
    fe n = fe_norm(a), r; long c;
    c = (long)0xFFFFFC2Fu - n.v0; r.v0 = (uint)c; c >>= 32;
    c += (long)0xFFFFFFFEu - n.v1; r.v1 = (uint)c; c >>= 32;
    c += (long)0xFFFFFFFFu - n.v2; r.v2 = (uint)c; c >>= 32;
    c += (long)0xFFFFFFFFu - n.v3; r.v3 = (uint)c; c >>= 32;
    c += (long)0xFFFFFFFFu - n.v4; r.v4 = (uint)c; c >>= 32;
    c += (long)0xFFFFFFFFu - n.v5; r.v5 = (uint)c; c >>= 32;
    c += (long)0xFFFFFFFFu - n.v6; r.v6 = (uint)c; c >>= 32;
    c += (long)0xFFFFFFFFu - n.v7; r.v7 = (uint)c;
    return r;
}

inline fe fe_zero() { fe r; r.v0 = r.v1 = r.v2 = r.v3 = r.v4 = r.v5 = r.v6 = r.v7 = 0u; return r; }
inline fe fe_one() { fe r = fe_zero(); r.v0 = 1u; return r; }

fe fe_sqrn(fe a, int n) { for (int i = 0; i < n; i++) a = fe_sqr(a); return a; }

fe fe_inv(fe a) {                                  // a^(p-2), libsecp256k1's addition chain
    fe x2 = fe_mul(fe_sqr(a), a);
    fe x3 = fe_mul(fe_sqr(x2), a);
    fe x6 = fe_mul(fe_sqrn(x3, 3), x3);
    fe x9 = fe_mul(fe_sqrn(x6, 3), x3);
    fe x11 = fe_mul(fe_sqrn(x9, 2), x2);
    fe x22 = fe_mul(fe_sqrn(x11, 11), x11);
    fe x44 = fe_mul(fe_sqrn(x22, 22), x22);
    fe x88 = fe_mul(fe_sqrn(x44, 44), x44);
    fe x176 = fe_mul(fe_sqrn(x88, 88), x88);
    fe x220 = fe_mul(fe_sqrn(x176, 44), x44);
    fe x223 = fe_mul(fe_sqrn(x220, 3), x3);
    fe t = fe_mul(fe_sqrn(x223, 23), x22);
    t = fe_mul(fe_sqrn(t, 5), a);
    t = fe_mul(fe_sqrn(t, 3), x2);
    return fe_mul(fe_sqrn(t, 2), a);
}

