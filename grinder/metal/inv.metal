// FOR SECURITY RESEARCH ONLY — NOT FOR PRODUCTION USE
// From the Metal research grinder's generated a_inv.metal (the source ../common.cuh was ported from):
// the same arithmetic as ../common.cuh, in Metal syntax.
// fe_inv_sg(a) = a^-1 mod p by safegcd (Bernstein-Yang divsteps, libsecp256k1 modinv32 algorithm):
// p = -0x3D1 - 4*2^30 + 65536*2^240 in signed 30-bit limbs, p^-1 mod 2^30 = 0x2DDACACF.

inline int sg_divsteps_30(int zeta, uint f0, uint g0, thread int &tu, thread int &tv, thread int &tq, thread int &tr) {
    uint u = 1, v = 0, q = 0, r = 1, f = f0, g = g0;
    for (int i = 0; i < 30; i++) {
        uint c1 = (uint)(zeta >> 31), c2 = 0u - (g & 1u);
        uint x = (f ^ c1) - c1, y = (u ^ c1) - c1, z = (v ^ c1) - c1;
        g += x & c2; q += y & c2; r += z & c2;
        c1 &= c2;
        zeta = (zeta ^ (int)c1) - 1;
        f += g & c1; u += q & c1; v += r & c1;
        g >>= 1; u <<= 1; v <<= 1;
    }
    tu = (int)u; tv = (int)v; tq = (int)q; tr = (int)r;
    return zeta;
}

fe fe_inv_sg(fe a) {
    a = fe_norm(a);
    const int M30 = 0x3FFFFFFF;
    int g0 = (int)(a.v0 & 0x3FFFFFFFu);
    int g1 = (int)(((a.v0 >> 30) | (a.v1 << 2)) & 0x3FFFFFFFu);
    int g2 = (int)(((a.v1 >> 28) | (a.v2 << 4)) & 0x3FFFFFFFu);
    int g3 = (int)(((a.v2 >> 26) | (a.v3 << 6)) & 0x3FFFFFFFu);
    int g4 = (int)(((a.v3 >> 24) | (a.v4 << 8)) & 0x3FFFFFFFu);
    int g5 = (int)(((a.v4 >> 22) | (a.v5 << 10)) & 0x3FFFFFFFu);
    int g6 = (int)(((a.v5 >> 20) | (a.v6 << 12)) & 0x3FFFFFFFu);
    int g7 = (int)(((a.v6 >> 18) | (a.v7 << 14)) & 0x3FFFFFFFu);
    int g8 = (int)(a.v7 >> 16);
    int f0 = -0x3D1, f1 = -4, f2 = 0, f3 = 0, f4 = 0, f5 = 0, f6 = 0, f7 = 0, f8 = 65536;
    int d0 = 0; int d1 = 0; int d2 = 0; int d3 = 0; int d4 = 0; int d5 = 0; int d6 = 0; int d7 = 0; int d8 = 0;
    int e0 = 1; int e1 = 0; int e2 = 0; int e3 = 0; int e4 = 0; int e5 = 0; int e6 = 0; int e7 = 0; int e8 = 0;
    int zeta = -1;
    for (int it = 0; it < 20; it++) {
        int u, v, q, r;
        zeta = sg_divsteps_30(zeta, (uint)f0, (uint)g0, u, v, q, r);
        {
            int sd = d8 >> 31, se = e8 >> 31;
            int md = (u & sd) + (v & se), me = (q & sd) + (r & se);
            long cd = (long)u * d0 + (long)v * e0, ce = (long)q * d0 + (long)r * e0;
            md -= (int)((0x2DDACACFu * (uint)cd + (uint)md) & 0x3FFFFFFFu);
            me -= (int)((0x2DDACACFu * (uint)ce + (uint)me) & 0x3FFFFFFFu);
            cd += (long)(-0x3D1) * md; ce += (long)(-0x3D1) * me;
            cd >>= 30; ce >>= 30;
            { int di = d1, ei = e1;
              cd += (long)u * di + (long)v * ei; ce += (long)q * di + (long)r * ei;
              cd -= (long)md * 4; ce -= (long)me * 4;
              d0 = (int)cd & M30; cd >>= 30; e0 = (int)ce & M30; ce >>= 30; }
            { int di = d2, ei = e2;
              cd += (long)u * di + (long)v * ei; ce += (long)q * di + (long)r * ei;
              d1 = (int)cd & M30; cd >>= 30; e1 = (int)ce & M30; ce >>= 30; }
            { int di = d3, ei = e3;
              cd += (long)u * di + (long)v * ei; ce += (long)q * di + (long)r * ei;
              d2 = (int)cd & M30; cd >>= 30; e2 = (int)ce & M30; ce >>= 30; }
            { int di = d4, ei = e4;
              cd += (long)u * di + (long)v * ei; ce += (long)q * di + (long)r * ei;
              d3 = (int)cd & M30; cd >>= 30; e3 = (int)ce & M30; ce >>= 30; }
            { int di = d5, ei = e5;
              cd += (long)u * di + (long)v * ei; ce += (long)q * di + (long)r * ei;
              d4 = (int)cd & M30; cd >>= 30; e4 = (int)ce & M30; ce >>= 30; }
            { int di = d6, ei = e6;
              cd += (long)u * di + (long)v * ei; ce += (long)q * di + (long)r * ei;
              d5 = (int)cd & M30; cd >>= 30; e5 = (int)ce & M30; ce >>= 30; }
            { int di = d7, ei = e7;
              cd += (long)u * di + (long)v * ei; ce += (long)q * di + (long)r * ei;
              d6 = (int)cd & M30; cd >>= 30; e6 = (int)ce & M30; ce >>= 30; }
            { int di = d8, ei = e8;
              cd += (long)u * di + (long)v * ei; ce += (long)q * di + (long)r * ei;
              cd += (long)md * 65536; ce += (long)me * 65536;
              d7 = (int)cd & M30; cd >>= 30; e7 = (int)ce & M30; ce >>= 30; }
            d8 = (int)cd; e8 = (int)ce;
        }
        {
            long cf = (long)u * f0 + (long)v * g0, cg = (long)q * f0 + (long)r * g0;
            cf >>= 30; cg >>= 30;
            { int fi = f1, gi = g1;
              cf += (long)u * fi + (long)v * gi; cg += (long)q * fi + (long)r * gi;
              f0 = (int)cf & M30; cf >>= 30; g0 = (int)cg & M30; cg >>= 30; }
            { int fi = f2, gi = g2;
              cf += (long)u * fi + (long)v * gi; cg += (long)q * fi + (long)r * gi;
              f1 = (int)cf & M30; cf >>= 30; g1 = (int)cg & M30; cg >>= 30; }
            { int fi = f3, gi = g3;
              cf += (long)u * fi + (long)v * gi; cg += (long)q * fi + (long)r * gi;
              f2 = (int)cf & M30; cf >>= 30; g2 = (int)cg & M30; cg >>= 30; }
            { int fi = f4, gi = g4;
              cf += (long)u * fi + (long)v * gi; cg += (long)q * fi + (long)r * gi;
              f3 = (int)cf & M30; cf >>= 30; g3 = (int)cg & M30; cg >>= 30; }
            { int fi = f5, gi = g5;
              cf += (long)u * fi + (long)v * gi; cg += (long)q * fi + (long)r * gi;
              f4 = (int)cf & M30; cf >>= 30; g4 = (int)cg & M30; cg >>= 30; }
            { int fi = f6, gi = g6;
              cf += (long)u * fi + (long)v * gi; cg += (long)q * fi + (long)r * gi;
              f5 = (int)cf & M30; cf >>= 30; g5 = (int)cg & M30; cg >>= 30; }
            { int fi = f7, gi = g7;
              cf += (long)u * fi + (long)v * gi; cg += (long)q * fi + (long)r * gi;
              f6 = (int)cf & M30; cf >>= 30; g6 = (int)cg & M30; cg >>= 30; }
            { int fi = f8, gi = g8;
              cf += (long)u * fi + (long)v * gi; cg += (long)q * fi + (long)r * gi;
              f7 = (int)cf & M30; cf >>= 30; g7 = (int)cg & M30; cg >>= 30; }
            f8 = (int)cf; g8 = (int)cg;
        }
    }
    {
        int ca = d8 >> 31;
        d0 += -0x3D1 & ca; d1 += -4 & ca; d8 += 65536 & ca;
        int cn = f8 >> 31;
        d0 = (d0 ^ cn) - cn;
        d1 = (d1 ^ cn) - cn;
        d2 = (d2 ^ cn) - cn;
        d3 = (d3 ^ cn) - cn;
        d4 = (d4 ^ cn) - cn;
        d5 = (d5 ^ cn) - cn;
        d6 = (d6 ^ cn) - cn;
        d7 = (d7 ^ cn) - cn;
        d8 = (d8 ^ cn) - cn;
        d1 += d0 >> 30; d0 &= M30;
        d2 += d1 >> 30; d1 &= M30;
        d3 += d2 >> 30; d2 &= M30;
        d4 += d3 >> 30; d3 &= M30;
        d5 += d4 >> 30; d4 &= M30;
        d6 += d5 >> 30; d5 &= M30;
        d7 += d6 >> 30; d6 &= M30;
        d8 += d7 >> 30; d7 &= M30;
        ca = d8 >> 31;
        d0 += -0x3D1 & ca; d1 += -4 & ca; d8 += 65536 & ca;
        d1 += d0 >> 30; d0 &= M30;
        d2 += d1 >> 30; d1 &= M30;
        d3 += d2 >> 30; d2 &= M30;
        d4 += d3 >> 30; d3 &= M30;
        d5 += d4 >> 30; d4 &= M30;
        d6 += d5 >> 30; d5 &= M30;
        d7 += d6 >> 30; d6 &= M30;
        d8 += d7 >> 30; d7 &= M30;
    }
    fe r;
    r.v0 = (uint)d0 | ((uint)d1 << 30);
    r.v1 = ((uint)d1 >> 2) | ((uint)d2 << 28);
    r.v2 = ((uint)d2 >> 4) | ((uint)d3 << 26);
    r.v3 = ((uint)d3 >> 6) | ((uint)d4 << 24);
    r.v4 = ((uint)d4 >> 8) | ((uint)d5 << 22);
    r.v5 = ((uint)d5 >> 10) | ((uint)d6 << 20);
    r.v6 = ((uint)d6 >> 12) | ((uint)d7 << 18);
    r.v7 = ((uint)d7 >> 14) | ((uint)d8 << 16);
    return r;
}
