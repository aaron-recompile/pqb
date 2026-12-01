// FOR SECURITY RESEARCH ONLY — NOT FOR PRODUCTION USE
// The grinder's kernels for an Apple-silicon GPU: the same search as ../grind.cu (the same
// z-blocks, field and hash results and hit encoding), restructured where the M1's occupancy rules
// call for it. grind.mm compiles this file at run time with the problem's shape as macros
// (QG_K, QG_NP, QG_NENC, QG_H, QG_T; QG_T == 0 is the pinning stage) and the batch geometry
// (QG_ZB, QG_ZBM, QG_IG, QG_HASH_EACH, QG_WK2). Per batch, in one command buffer:
//   zgen_pin : (pin) one thread per z-block over a precomputed midstate
//   zpre     : (round) persistent lanes: a (t-1)-prefix per item, a full sweep of its completions
//   ztail    : (round) persistent lanes hash each subset's tail, over precomputed schedules
//   zouter   : (round) the outer SHA-256 of each subset's digest
//   ec_fwd1, 4 x [ec_inv, ec_step<L>], ec_invm, ec_menu : W = z*B and Q = W + C[j][rid], affine,
//              stored K * npts points per z-block (see "EC" below)
//   hash_pts : every encoding of every point -> SHA-256 ladder -> gate -> hits
// Where grind.cu fuses the menu with the hashing and keeps W Jacobian, this splits them: fused,
// the menu's registers starve the SHA-256 of occupancy (measured 0.73x), and the affine tree
// needs no Z per menu denominator. Profile with grind.mm's QG_STAGE / QG_PROFILE.

#ifndef QG_ZB
#define QG_ZB 4u
#endif
#ifndef QG_HIT_CAP
#define QG_HIT_CAP (1u << 20)
#endif
#define ZB QG_ZB
#define QG_BN 129                                  // a <= 128: up to 129 live slots
#define QG_BK 10                                   // b <= 9: t <= 10

struct Hit { uint a, b, c, d; };                   // c = j | recid<<8 | enc<<16 | lvl<<24

// grind.cu's __constant__ memory, as one constant buffer (buffer 0 of every kernel)
struct Consts {
    ge cpts[64];                                   // C[j][recid] at j * npts + recid
    uint gate[2];                                  // gate_bits, tag
    uint pad[2];
    ulong binom[QG_BN * QG_BK];                    // C(a, b) for unranking a (t-1)-prefix
};

inline uint qg_rotl(uint x, uint n) { return (x << n) | (x >> (32 - n)); }

// ------------------------------------------------------------------------------ group law
inline gej gej_add_ge(gej p, ge q) {               // p (Jacobian, not infinity) + q (affine), p != +-q
    fe z1z1 = fe_sqr(p.z);
    fe u2 = fe_mul(q.x, z1z1);
    fe s2 = fe_mul(fe_mul(q.y, p.z), z1z1);
    fe h = fe_sub(u2, p.x);
    fe rr = fe_sub(s2, p.y);
    fe hh = fe_sqr(h);
    fe hhh = fe_mul(h, hh);
    fe v = fe_mul(p.x, hh);
    gej r;
    r.x = fe_sub(fe_sub(fe_sqr(rr), hhh), fe_dbl(v));
    r.y = fe_sub(fe_mul(rr, fe_sub(v, r.x)), fe_mul(p.y, hhh));
    r.z = fe_mul(p.z, h);
    return r;
}

inline gej gej_double(gej p) {                     // dbl-2009-l (a = 0), p not infinity
    fe A = fe_sqr(p.x), B = fe_sqr(p.y), C = fe_sqr(B);
    fe D = fe_dbl(fe_sub(fe_sub(fe_sqr(fe_add(p.x, B)), A), C));
    fe E = fe_add(fe_dbl(A), A);
    gej r;
    r.x = fe_sub(fe_sqr(E), fe_dbl(D));
    fe C8 = fe_dbl(fe_dbl(fe_dbl(C)));
    r.y = fe_sub(fe_mul(E, fe_sub(D, r.x)), C8);
    r.z = fe_dbl(fe_mul(p.y, p.z));
    return r;
}

// Comb table, 16-bit windows: table[w*65536 + d] = d * 2^(16w) * B (entry 0 unused), 64 MiB.
#define TB_CHUNK 64u
kernel void build_table(device ge *table [[buffer(1)]], device const ge *bases [[buffer(2)]],
                        device fe *zq [[buffer(3)]], device fe *zz [[buffer(4)]],
                        uint tid [[thread_position_in_grid]]) {
    if (tid >= 16 * (65536 / TB_CHUNK)) return;
    uint w = tid / (65536 / TB_CHUNK), c = tid % (65536 / TB_CHUNK);
    ge base = bases[w];
    uint lo = max(c * TB_CHUNK, 1u), hi = c * TB_CHUNK + TB_CHUNK;
    gej acc; acc.x = base.x; acc.y = base.y; acc.z = fe_one();
    int top = 31 - (int)clz(lo);
    for (int bit = top - 1; bit >= 0; bit--) {
        acc = gej_double(acc);
        if ((lo >> bit) & 1u) acc = gej_add_ge(acc, base);
    }
    uint o = w * 65536;
    fe q = fe_one();
    for (uint d = lo; d < hi; d++) {
        if (d > lo) acc = (d == 2) ? gej_double(acc) : gej_add_ge(acc, base);
        q = (d == lo) ? acc.z : fe_mul(q, acc.z);
        zq[o + d] = q; zz[o + d] = acc.z;
        table[o + d].x = acc.x; table[o + d].y = acc.y;
    }
    fe inv = fe_inv(q);
    for (uint d = hi - 1; ; d--) {
        fe zi = (d > lo) ? fe_mul(inv, zq[o + d - 1]) : inv;
        if (d > lo) inv = fe_mul(inv, zz[o + d]);
        fe zi2 = fe_sqr(zi);
        ge r;
        r.x = fe_norm(fe_mul(table[o + d].x, zi2));
        r.y = fe_norm(fe_mul(table[o + d].y, fe_mul(zi2, zi)));
        table[o + d] = r;
        if (d == lo) break;
    }
}

// ------------------------------------------------------------------------------ SHA helpers
inline bool gate(constant Consts &cc, uint w0) {
    uint sh = 32 - cc.gate[0];
    return (w0 >> sh) == (cc.gate[1] >> sh);
}

inline shst sha_of_digest(shst d) {
    return sha_blk(SHA_IV, d.a, d.b, d.c, d.d, d.e, d.f, d.g, d.h,
                   0x80000000u, 0u, 0u, 0u, 0u, 0u, 0u, 256u);
}

inline void emit(device atomic_uint *count, device Hit *hits, uint4 id, uint c) {
    uint i = atomic_fetch_add_explicit(count, 1u, memory_order_relaxed);
    if (i < QG_HIT_CAP) { hits[i].a = id.x; hits[i].b = id.y; hits[i].c = c; hits[i].d = id.z; }
}

// ------------------------------------------------------------------------------ z generation
// zinfo[z]: pin (seq, lt, 0, 0); round the sorted subset as bytes over (x, y, z).
struct PinParams {
    uint mid[8];          // SHA-256 state after the fixed block-aligned prefix
    uint tail[32];        // the remaining bytes, exactly padded, big-endian words (nblk blocks)
    uint seq, lt_base, seq_pos, lt_pos, nblk;
};

inline void put_le32(thread uint *words, uint pos, uint v) {
    for (uint k = 0; k < 4; k++) {
        uint q = pos + k, sh = 24 - 8 * (q & 3);
        words[q >> 2] = (words[q >> 2] & ~(0xFFu << sh)) | (((v >> (8 * k)) & 0xFFu) << sh);
    }
}

#if defined(QG_T) && QG_T == 0
kernel void zgen_pin(constant PinParams &pp [[buffer(1)]], device uint *zbuf [[buffer(2)]],
                     device uint4 *zinfo [[buffer(3)]], constant uint &nz [[buffer(4)]],
                     uint gid [[thread_position_in_grid]]) {
    if (gid >= nz) return;
    uint lt = pp.lt_base + gid;
    uint w[32];
    for (int i = 0; i < 32; i++) w[i] = pp.tail[i];
    put_le32(w, pp.seq_pos, pp.seq);
    put_le32(w, pp.lt_pos, lt);
    shst s; s.a = pp.mid[0]; s.b = pp.mid[1]; s.c = pp.mid[2]; s.d = pp.mid[3];
    s.e = pp.mid[4]; s.f = pp.mid[5]; s.g = pp.mid[6]; s.h = pp.mid[7];
    s = sha_blk(s, w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7], w[8], w[9], w[10], w[11], w[12], w[13], w[14], w[15]);
    if (pp.nblk == 2)
        s = sha_blk(s, w[16], w[17], w[18], w[19], w[20], w[21], w[22], w[23], w[24], w[25], w[26], w[27], w[28], w[29], w[30], w[31]);
    s = sha_of_digest(s);
    device uint4 *zo = (device uint4 *)(zbuf + gid * 8);
    zo[0] = uint4(s.a, s.b, s.c, s.d); zo[1] = uint4(s.e, s.f, s.g, s.h);
    zinfo[gid] = uint4(pp.seq, lt, 0u, 0u);
}
#endif

inline ulong splitmix(thread ulong &s) {
    s += 0x9E3779B97F4A7C15ul;
    ulong z = s;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ul;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBul;
    return z ^ (z >> 31);
}

inline uint xoshiro(thread uint4 &s) {             // xoshiro128**, 32-bit ops only
    uint r = qg_rotl(s.y * 5u, 7u) * 9u, t = s.y << 9;
    s.z ^= s.x; s.w ^= s.y; s.y ^= s.z; s.x ^= s.w; s.z ^= t; s.w = qg_rotl(s.w, 11u);
    return r;
}

// Round z-blocks (see grind.cu): zpre emits each subset's midstate after its boundary block,
// ztail hashes the rest of the stream, zouter the outer SHA-256. The tail (region T) is the same
// message for every subset, so ztail runs only the rounds over its blocks' schedules, which the host
// precomputes (wk: W[i] + K[i], 64 words per block): 0.65x the time of computing them (grind.cu
// computes them). The outer hash is a kernel of its own so that every ztail pass is the same code.
// ctr: [0] items pulled, [1] slots reserved, [2] accepted z-blocks (= nz of the batch), [3] ztail
struct RoundGeo { uint nslots, slen, nblk, rwn; };
struct ZpreArgs { ulong seed; ulong base; uint budget; uint nitems; RoundGeo g; };

#if defined(QG_T) && QG_T > 0
#define T QG_T
// Stream words: rw[r * rwn + m] = big-endian word at extended preimage byte 4m + L*r, region
// r = 0..T (+1 spare). A word a boundary cuts at byte q in 1..3 takes bytes [0, q) from region k
// and the rest from region k+1.
inline void stream_block(thread uint *w, device const uint *rw, uint rwn, uint o, thread const uint *sk) {
    uint k0 = 0, nb = 0xFFFFFFFFu, n2 = 0xFFFFFFFFu, n3 = 0xFFFFFFFFu;   // deletions <= o; next 3 after o
    for (int d = 0; d < T; d++) {
        uint v = sk[d];
        k0 += (v <= o) ? 1u : 0u;
        bool g = v > o;                               // sk ascending: the first three > o, in order
        n3 = (g && v < n3) ? max(v, n2) : n3;
        n2 = (g && v < n2) ? max(v, nb) : n2;
        nb = (g && v < nb) ? v : nb;
    }
    device const uint *src = rw + k0 * rwn + (o >> 2);
    for (int i = 0; i < 16; i++) {                    // <= 3 boundaries per block (>= 21 B apart: host check)
        uint p = o + 4 * i;
        uint k = ((nb <= p) ? 1u : 0u) + ((n2 <= p) ? 1u : 0u) + ((n3 <= p) ? 1u : 0u);
        uint cut = (nb - p - 1 < 3u) ? nb - p : (n2 - p - 1 < 3u) ? n2 - p : (n3 - p - 1 < 3u) ? n3 - p : 4u;
        uint v1 = src[k * rwn + i], v2 = src[(k + 1) * rwn + i];
        uint msk = (uint)(0xFFFFFFFFul << (8 * (4 - cut)));
        w[i] = (v1 & msk) | (v2 & ~msk);
    }
}

kernel void zpre(constant Consts &cc [[buffer(0)]], constant ZpreArgs &za [[buffer(1)]],
                 device uint *zbuf [[buffer(2)]], device uint4 *zinfo [[buffer(3)]],
                 device atomic_uint *ctr [[buffer(4)]], device const uint *rw [[buffer(5)]],
                 device const uint *soff [[buffer(6)]], device const uint *mids [[buffer(7)]],
                 uint gid [[thread_position_in_grid]]) {
    const ulong seed = za.seed, base = za.base;
    const uint budget = za.budget, nitems = za.nitems;
    const RoundGeo g = za.g;
    uint sk[T];
    uint px = 0, py = 0, c = 0, k = 0, zs = 0, cb = 0, nsl = 0, il = 0;
    shst A = SHA_IV;
    bool need = true;
    for (;;) {
        if (need) {
            uint item = atomic_fetch_add_explicit(&ctr[0], 1u, memory_order_relaxed);
            uint idx[T - 1];
            if (nitems) {                             // deterministic: prefix rank base + item
                if (item >= nitems) break;
                ulong rank = base + item;             // lexicographic (t-1)-subset of [0, n-1)
                uint xs = 0, rem = T - 1, o = 0, N = g.nslots - 1;
                while (rem) {
                    ulong cnt = cc.binom[(N - xs - 1) * QG_BK + (rem - 1)];
                    if (rank < cnt) { idx[o++] = xs; rem--; } else rank -= cnt;
                    xs++;
                }
            } else {
                ulong rs = seed ^ ((ulong)item * 0xD6E8FEB86659FD93ul);
                ulong a = splitmix(rs), b = splitmix(rs);
                uint4 x = uint4((uint)a, (uint)(a >> 32), (uint)b, (uint)(b >> 32) | 1u);
                for (int i = 0; i < T - 1; i++) {     // uniform (t-1)-subset of [0, n-1): c >= 1
                    uint v; bool ok;
                    do {
                        v = mulhi(xoshiro(x), g.nslots - 1);
                        ok = true;
                        for (int j = 0; j < i; j++) ok = ok && (idx[j] != v);
                    } while (!ok);
                    idx[i] = v;
                }
                for (int i = 1; i < T - 1; i++)
                    for (int j = i; j > 0 && idx[j - 1] > idx[j]; j--) { uint t = idx[j]; idx[j] = idx[j - 1]; idx[j - 1] = t; }
            }
            il = idx[T - 2];
            c = g.nslots - 1 - il;
            zs = atomic_fetch_add_explicit(&ctr[1], c, memory_order_relaxed);
            if (!nitems) {                            // random: the budget decides; deterministic:
                if (zs >= budget) break;              // the host set ctr[2] to the exact total
                atomic_fetch_max_explicit(&ctr[2], zs + c, memory_order_relaxed);
            }
            px = 0; py = 0;
            for (int i = 0; i < T - 1; i++) {
                sk[i] = soff[idx[i]] - g.slen * i;
                if (i < 4) px |= idx[i] << (8 * i); else py |= idx[i] << (8 * (i - 4));
            }
            cb = sk[0] / 64;                          // blocks before the first deletion: precomputed
            A.a = mids[cb * 8 + 0]; A.b = mids[cb * 8 + 1]; A.c = mids[cb * 8 + 2]; A.d = mids[cb * 8 + 3];
            A.e = mids[cb * 8 + 4]; A.f = mids[cb * 8 + 5]; A.g = mids[cb * 8 + 6]; A.h = mids[cb * 8 + 7];
            k = 0;
            nsl = soff[il + 1] - g.slen * (T - 1);
            need = false;
        }
        bool comp = (nsl >> 6) == cb;                 // this block holds completion k's boundary
        sk[T - 1] = comp ? nsl : 0xFFFFFFF0u;
        uint w[16];
        stream_block(w, rw, g.rwn, cb * 64, sk);
        shst r = sha_blk(A, w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7], w[8], w[9], w[10], w[11], w[12], w[13], w[14], w[15]);
        if (comp) {
            uint zi = zs + k, ic = il + 1 + k;
            device uint4 *zo = (device uint4 *)(zbuf + zi * 8);
            zo[0] = uint4(r.a, r.b, r.c, r.d); zo[1] = uint4(r.e, r.f, r.g, r.h);
            uint4 id = uint4(px, py, 0u, cb + 1);     // .w: the subset's next stream block
            if (T - 1 < 4) id.x |= ic << (8 * ((T - 1) & 3));
            else if (T - 1 < 8) id.y |= ic << (8 * ((T - 5) & 3));
            else id.z = ic;
            zinfo[zi] = id;
            k++;
            if (k == c) need = true;
            else nsl = soff[il + 1 + k] - g.slen * (T - 1);
        } else { A = r; cb++; }
    }
}

kernel void ztail(constant RoundGeo &g [[buffer(1)]], device uint *zbuf [[buffer(2)]],
                  device const uint4 *zinfo [[buffer(3)]], device atomic_uint *ctr [[buffer(4)]],
                  device const uint4 *wk [[buffer(5)]], uint gid [[thread_position_in_grid]]) {
    uint nz = atomic_load_explicit(&ctr[2], memory_order_relaxed);
    uint zi = atomic_fetch_add_explicit(&ctr[3], 1u, memory_order_relaxed);
    if (zi >= nz) return;
    device uint4 *zo = (device uint4 *)(zbuf + zi * 8);
    uint4 s0 = zo[0], s1 = zo[1];
    shst S; S.a = s0.x; S.b = s0.y; S.c = s0.z; S.d = s0.w; S.e = s1.x; S.f = s1.y; S.g = s1.z; S.h = s1.w;
    uint b = zinfo[zi].w;
    for (;;) {                                        // every lane runs one tail block per pass
        if (b < g.nblk) { S = sha_wk(S, wk + b * 16); b++; }
        if (b < g.nblk) continue;
        zo[0] = uint4(S.a, S.b, S.c, S.d); zo[1] = uint4(S.e, S.f, S.g, S.h);
        zi = atomic_fetch_add_explicit(&ctr[3], 1u, memory_order_relaxed);
        if (zi >= nz) break;
        zo = (device uint4 *)(zbuf + zi * 8);
        s0 = zo[0]; s1 = zo[1];
        S.a = s0.x; S.b = s0.y; S.c = s0.z; S.d = s0.w; S.e = s1.x; S.f = s1.y; S.g = s1.z; S.h = s1.w;
        b = zinfo[zi].w;
    }
}

// z = SHA-256 of the subset's sighash digest: one thread per z-block
kernel void zouter(device uint *zbuf [[buffer(2)]], device atomic_uint *ctr [[buffer(4)]],
                   uint zi [[thread_position_in_grid]]) {
    uint nz = atomic_load_explicit(&ctr[2], memory_order_relaxed);
    if (zi >= nz) return;
    device uint4 *zo = (device uint4 *)(zbuf + zi * 8);
    uint4 s0 = zo[0], s1 = zo[1];
    shst r = sha_blk(SHA_IV, s0.x, s0.y, s0.z, s0.w, s1.x, s1.y, s1.z, s1.w, 0x80000000u, 0u, 0u, 0u, 0u, 0u, 0u, 256u);
    zo[0] = uint4(r.a, r.b, r.c, r.d); zo[1] = uint4(r.e, r.f, r.g, r.h);
}
#undef T
#endif

// ------------------------------------------------------------------------------ EC
// W = z*B as a 4-level binary tree of AFFINE additions over the 16 comb points
// T_w = d_w * 2^(16w) * B, every level batched across the thread's ZB z-blocks with one Montgomery
// inversion; then the menu Q = W + C[j][rid] (affine W: D = x_C - x_W) as a fifth batch over ZBM
// z-blocks per thread. Kernels, each thread with its own scratch (strided by thread):
//   ec_fwd1      load T_w, level-1 prefix products
//   ec_inv       1 / (product), after every tree forward pass: QG_IG threads' products are
//                inverted together (one safegcd per QG_IG threads, see inv_group)
//   ec_step<L>   level-L back pass (the adds) fused with level L+1's forward pass; L = 4 writes W
//                and the menu's forward products into the menu's own scratch
//   ec_invm      the menu's inversion
//   ec_menu      the menu's back pass: stores K * npts affine points per z-block
//   hash_pts     SHA-256 of each encoding, ladder, gate -> hits
// A digit 0 is the point at infinity: a per-z-block mask marks it, its denominator is 1 and the
// add passes the other point through. Partial sums of disjoint windows are never +-each other
// (except z = 0 or z = n, where W is infinity under any formula). Forward orders alternate (odd
// levels ascending, even descending) so a back pass yields the next level's pairs in exactly the
// order the next forward pass accumulates them. Splitting these out, rather than one fused
// kernel, keeps each kernel's register use low enough for the occupancy the M1 needs.
#if defined(QG_K)
#ifndef QG_ZBM
#define QG_ZBM ZB
#endif
#define QG_NPAIR ((uint)(QG_K * QG_NP / 2))           // recid pairs per z-block (one denominator each)
#define QG_PPZ ((uint)(QG_K * QG_NP))                 // points per z-block
#define TN ZB                                         // z-blocks per tree thread
#define TNM QG_ZBM                                    // z-blocks per menu thread (divides TN)
#define PS_B (16u * TN)                               // point slots: A = [0, 16 TN), B = [16 TN, 24 TN)
#define NSQ0 (8u * TN)
#define OFF_SQ0 (48u * TN)                            // fe offsets
#define OFF_SQ1 (OFF_SQ0 + NSQ0)
#define OFF_QT (OFF_SQ1 + 4u * TN)
#define OFF_FL (OFF_QT + 1u)
#define OFF_QP (OFF_FL + (TN + 7u) / 8u)              // grouped inversion: prefix products
#define SCR(i) scratch[(i) * nth + gid]
#define MOFF_SQ (2u * TNM)                            // the menu's scratch: W, prefix products, inverse
#define MOFF_QT (MOFF_SQ + QG_NPAIR * TNM)
#define MOFF_QP (MOFF_QT + 1u)
#ifndef QG_IG
#define QG_IG 16u
#endif
#define SCRM(i) mscr[(i) * nthM + gm]

inline ge ldp(device const fe *scratch, uint ps, uint nth, uint gid) {
    ge p; p.x = SCR(2 * ps); p.y = SCR(2 * ps + 1); return p;
}
inline void stp(device fe *scratch, uint ps, uint nth, uint gid, ge p) {
    SCR(2 * ps) = p.x; SCR(2 * ps + 1) = p.y;
}

kernel void ec_fwd1(device const uint *zbuf [[buffer(1)]], device const ge *table [[buffer(2)]],
                    device fe *scratch [[buffer(3)]], device const uint *nzp [[buffer(4)]],
                    uint gid [[thread_position_in_grid]]) {
    uint nz = nzp[0], nth = (nz + TN - 1) / TN;
    if (gid >= nth) return;
    device uint *fl = (device uint *)(scratch + OFF_FL * nth);
    fe q = fe_one();
    uint s = 0;
    for (uint b = 0; b < TN; b++) {
        uint zi = min(gid * TN + b, nz - 1);           // (a tail thread repeats the last z-block)
        device const uint4 *zw4 = (device const uint4 *)(zbuf + zi * 8);
        uint4 z0 = zw4[0], z1 = zw4[1];                  // big-endian words: z1.w is the least significant
        uint lw[8] = {z1.w, z1.z, z1.y, z1.x, z0.w, z0.z, z0.y, z0.x};
        uint mask = 0;
        for (uint k = 0; k < 8; k++) {                   // pair k = windows (2k, 2k+1) = one 32-bit limb
            uint d0 = lw[k] & 0xFFFFu, d1 = lw[k] >> 16;
            ge P = table[(2 * k) * 65536 + d0], Q = table[(2 * k + 1) * 65536 + d1];
            stp(scratch, b * 16 + 2 * k, nth, gid, P);
            stp(scratch, b * 16 + 2 * k + 1, nth, gid, Q);
            bool f = (d0 == 0) || (d1 == 0);
            mask |= ((d0 == 0) ? 1u : 0u) << (2 * k);
            mask |= ((d1 == 0) ? 1u : 0u) << (2 * k + 1);
            fe d = f ? fe_one() : fe_sub(Q.x, P.x);
            q = s ? fe_mul(q, d) : d;
            SCR(OFF_SQ0 + s) = q; s++;
        }
        fl[b * nth + gid] = mask;
    }
    SCR(OFF_QT) = q;
}

// Inverts row `qt` of n threads' scratch (rows strided by n): thread t takes elements t, t + m,
// t + 2m, ... (m = ceil(n / QG_IG): coalesced across a SIMD-group) and inverts them all with one
// inversion, a Montgomery batch across threads; the prefix products go to row `qp`.
inline void inv_group(device fe *s, uint n, uint qt, uint qp, uint t) {
    uint m = (n + QG_IG - 1) / QG_IG, cnt = (n - t + m - 1) / m;    // t < m: cnt >= 1
    device fe *a = s + (ulong)qt * n + t, *q = s + (ulong)qp * n + t;
    fe acc = a[0];
    q[0] = acc;
    for (uint i = 1; i < cnt; i++) { acc = fe_mul(acc, a[i * m]); q[i * m] = acc; }
    fe inv = fe_inv_sg(acc);
    for (uint i = cnt - 1; i > 0; i--) {
        fe ai = a[i * m];
        a[i * m] = fe_mul(inv, q[(i - 1) * m]);
        inv = fe_mul(inv, ai);
    }
    a[0] = inv;
}

kernel void ec_inv(device fe *scratch [[buffer(3)]], device const uint *nzp [[buffer(4)]],
                   uint t [[thread_position_in_grid]]) {
    uint nz = nzp[0], nth = (nz + TN - 1) / TN;
    if (t >= (nth + QG_IG - 1) / QG_IG) return;
    inv_group(scratch, nth, OFF_QT, OFF_QP, t);
}

kernel void ec_invm(device fe *mscr [[buffer(5)]], device const uint *nzp [[buffer(4)]],
                    uint t [[thread_position_in_grid]]) {
    uint nz = nzp[0], nthM = (nz + TNM - 1) / TNM;
    if (t >= (nthM + QG_IG - 1) / QG_IG) return;
    inv_group(mscr, nthM, MOFF_QT, MOFF_QP, t);
}

template <uint L>
inline void ec_step_impl(constant Consts &cc, device fe *scratch, device fe *mscr, uint nz, uint gid) {
    const uint K = 8u >> (L - 1), M = K * TN;
    const bool asc = (L & 1u) != 0;                     // level L's forward order
    const uint inB = (L & 1u) ? 0u : PS_B, inS = (L & 1u) ? 16u : 8u;
    const uint outB = (L & 1u) ? PS_B : 0u, outS = (L & 1u) ? 8u : 16u;
    const uint sqIn = ((L - 1) & 1u) ? OFF_SQ1 : OFF_SQ0, sqOut = (L & 1u) ? OFF_SQ1 : OFF_SQ0;
    uint nth = (nz + TN - 1) / TN;
    if (gid >= nth) return;
    device uint *fl = (device uint *)(scratch + OFF_FL * nth);
    fe inv = SCR(OFF_QT);
    fe q2 = fe_one();
    uint s2 = 0, mask = 0, nmask = 0;
    ge prev; prev.x = fe_zero(); prev.y = fe_zero();
    bool prevInf = false;
    for (int s = (int)M - 1; s >= 0; s--) {
        uint sp = asc ? (uint)s : M - 1 - (uint)s;
        uint b = sp / K, k = sp % K;
        if (asc ? (k == K - 1) : (k == 0)) { mask = fl[b * nth + gid]; nmask = 0; }
        ge P = ldp(scratch, inB + b * inS + 2 * k, nth, gid), Q = ldp(scratch, inB + b * inS + 2 * k + 1, nth, gid);
        bool f1 = (mask >> (2 * k)) & 1u, f2 = (mask >> (2 * k + 1)) & 1u;
        fe d = (f1 || f2) ? fe_one() : fe_sub(Q.x, P.x);
        fe ie = s > 0 ? fe_mul(inv, SCR(sqIn + (uint)s - 1)) : inv;
        if (s > 0) inv = fe_mul(inv, d);
        fe lam = fe_mul(fe_sub(Q.y, P.y), ie);
        fe x3 = fe_sub(fe_sub(fe_sqr(lam), P.x), Q.x);
        fe y3 = fe_sub(fe_mul(lam, fe_sub(P.x, x3)), P.y);
        ge R;
        R.x = f1 ? Q.x : (f2 ? P.x : x3);
        R.y = f1 ? Q.y : (f2 ? P.y : y3);
        bool fR = f1 && f2;
        stp(scratch, outB + b * outS + k, nth, gid, R);
        nmask |= (fR ? 1u : 0u) << k;
        if (asc ? (k == 0) : (k == K - 1)) fl[b * nth + gid] = nmask;
        if (L < 4) {                                     // next level's forward pass
            if (asc ? ((k & 1u) == 0) : ((k & 1u) == 1)) {
                ge P2 = asc ? R : prev, Q2 = asc ? prev : R;     // slots (2m, 2m+1)
                bool g1 = asc ? fR : prevInf, g2 = asc ? prevInf : fR;
                fe d2 = (g1 || g2) ? fe_one() : fe_sub(Q2.x, P2.x);
                q2 = s2 ? fe_mul(q2, d2) : d2;
                SCR(sqOut + s2) = q2; s2++;
            }
            prev = R; prevInf = fR;
        } else {                                         // R = W_b (affine): the menu's forward pass, in
            uint zb = gid * TN + b, gm = zb / TNM, bm = zb % TNM;    // the menu's layout (b ascending)
            uint nthM = (nz + TNM - 1) / TNM;
            if (zb < nz) {                               // (the tail tree thread repeats z-blocks >= nz)
                SCRM(2 * bm) = R.x; SCRM(2 * bm + 1) = R.y;
                for (uint p = 0; p < QG_NPAIR; p++) {
                    fe d2 = fe_sub(cc.cpts[2 * p].x, R.x);
                    q2 = (bm || p) ? fe_mul(q2, d2) : d2;
                    SCRM(MOFF_SQ + bm * QG_NPAIR + p) = q2;
                }
                if (bm == TNM - 1 || zb == nz - 1) SCRM(MOFF_QT) = q2;
            }
        }
    }
    if (L < 4) SCR(OFF_QT) = q2;
}
// 384 threads/TG by the compiler's default: capping registers for 512 (more occupancy) is faster
#define EC_STEP(L) [[max_total_threads_per_threadgroup(512)]] kernel void ec_step##L( \
    constant Consts &cc [[buffer(0)]], device fe *scratch [[buffer(3)]], device const uint *nzp [[buffer(4)]], \
    device fe *mscr [[buffer(5)]], uint gid [[thread_position_in_grid]]) { ec_step_impl<L>(cc, scratch, mscr, nzp[0], gid); }
EC_STEP(1)
EC_STEP(2)
EC_STEP(3)
EC_STEP(4)

inline void store_pt(device uint4 *pts, uint i, fe x, fe y) {
    x = fe_norm(x); y = fe_norm(y);
    pts[i * 4 + 0] = uint4(x.v7, x.v6, x.v5, x.v4);
    pts[i * 4 + 1] = uint4(x.v3, x.v2, x.v1, x.v0);
    pts[i * 4 + 2] = uint4(y.v7, y.v6, y.v5, y.v4);
    pts[i * 4 + 3] = uint4(y.v3, y.v2, y.v1, y.v0);
}

[[max_total_threads_per_threadgroup(512)]]
kernel void ec_menu(constant Consts &cc [[buffer(0)]], device const uint *nzp [[buffer(4)]],
                    device fe *mscr [[buffer(5)]], device uint4 *pts [[buffer(6)]],
                    uint gm [[thread_position_in_grid]]) {
    uint nz = nzp[0], nthM = (nz + TNM - 1) / TNM;
    if (gm >= nthM) return;
    uint nb = min((uint)TNM, nz - gm * TNM);             // the last menu thread may hold fewer z-blocks
    fe inv = SCRM(MOFF_QT);
    ge W; W.x = fe_zero(); W.y = fe_zero();
    for (int s = (int)(QG_NPAIR * nb) - 1; s >= 0; s--) {
        uint b = (uint)s / QG_NPAIR, p = (uint)s % QG_NPAIR;
        if (p == QG_NPAIR - 1) { W.x = SCRM(2 * b); W.y = SCRM(2 * b + 1); }
        ge c0 = cc.cpts[2 * p], c1 = cc.cpts[2 * p + 1];
        fe d = fe_sub(c0.x, W.x);
        fe ie = s > 0 ? fe_mul(inv, SCRM(MOFF_SQ + (uint)s - 1)) : inv;     // 1/(x_C - x_W)
        if (s > 0) inv = fe_mul(inv, d);
        fe l0 = fe_mul(fe_sub(c0.y, W.y), ie);
        fe x0 = fe_sub(fe_sub(fe_sqr(l0), W.x), c0.x);
        fe y0 = fe_sub(fe_mul(l0, fe_sub(W.x, x0)), W.y);
        fe l1 = fe_mul(fe_sub(c1.y, W.y), ie);
        fe x1 = fe_sub(fe_sub(fe_sqr(l1), W.x), c1.x);
        fe y1 = fe_sub(fe_mul(l1, fe_sub(W.x, x1)), W.y);
        uint zi = gm * TNM + b;
        store_pt(pts, zi * QG_PPZ + 2 * p, x0, y0);
        store_pt(pts, zi * QG_PPZ + 2 * p + 1, x1, y1);
    }
}

// ------------------------------------------------------------------------------ hashing
// QG_HASH_EACH = 1 (pinning): one thread per (point, encoding), each 1/QG_NENC of the grid one
// encoding (SIMD-uniform); its small grid of EC threads leaves room for the other batch in flight,
// and this fills it best. 0 (rounds): one thread per point, all its encodings (the point is
// loaded once; ~2 % faster on round 0, the same on round 1).
// QG_WK2: the second block of the uncompressed and hybrid encodings (y's last byte, padding, length)
// runs over a precomputed schedule from wk2[y & 0xFF] (grind.mm): +7 % on round 0.
#ifndef QG_HASH_EACH
#define QG_HASH_EACH 0
#endif
kernel void hash_pts(constant Consts &cc [[buffer(0)]], device const uint4 *pts [[buffer(1)]],
                     device const uint4 *zinfo [[buffer(2)]], device atomic_uint *count [[buffer(3)]],
                     device Hit *hits [[buffer(4)]], device const uint *nzp [[buffer(5)]],
                     device const uint4 *wk2 [[buffer(6)]],
                     uint tid [[thread_position_in_grid]]) {
    uint npts = nzp[0] * QG_PPZ;
#if QG_HASH_EACH
    uint e0 = tid / npts, gid = tid - e0 * npts, e1 = e0 + 1;
    if (e0 >= (uint)QG_NENC) return;
#else
    uint e0 = 0, gid = tid, e1 = QG_NENC;
    if (gid >= npts) return;
#endif
    uint zi = gid / QG_PPZ;
    uint4 X0 = pts[gid * 4], X1 = pts[gid * 4 + 1];
    uint x0 = X0.x, x1 = X0.y, x2 = X0.z, x3 = X0.w, x4 = X1.x, x5 = X1.y, x6 = X1.z, x7 = X1.w;
#if QG_HASH_EACH                                        // y only where this thread's encoding needs it
#define QG_LOAD_Y uint4 Y0 = pts[gid * 4 + 2], Y1 = pts[gid * 4 + 3];
#else
    uint4 Y0 = pts[gid * 4 + 2], Y1 = pts[gid * 4 + 3];
#define QG_LOAD_Y
#endif
    uint jr = gid - zi * QG_PPZ;                        // j * npts + recid
    uint c = (jr / QG_NP) | ((jr % QG_NP) << 8);
    for (uint e = e0; e < e1; e++) {
        shst s;
        if (e == 0) {
#if QG_HASH_EACH
            uint par = pts[gid * 4 + 3].w & 1u;
#else
            uint par = Y1.w & 1u;
#endif
            s = sha_blk(SHA_IV, 0x02000000u | (par << 24) | (x0 >> 8), (x0 << 24) | (x1 >> 8), (x1 << 24) | (x2 >> 8),
                        (x2 << 24) | (x3 >> 8), (x3 << 24) | (x4 >> 8), (x4 << 24) | (x5 >> 8), (x5 << 24) | (x6 >> 8),
                        (x6 << 24) | (x7 >> 8), (x7 << 24) | 0x00800000u, 0u, 0u, 0u, 0u, 0u, 0u, 264u);
        } else {
            QG_LOAD_Y
            uint y0 = Y0.x, y1 = Y0.y, y2 = Y0.z, y3 = Y0.w, y4 = Y1.x, y5 = Y1.y, y6 = Y1.z, y7 = Y1.w;
            uint pfx = e == 1 ? 0x04000000u : (0x06000000u | ((y7 & 1u) << 24));
            s = sha_blk(SHA_IV, pfx | (x0 >> 8), (x0 << 24) | (x1 >> 8), (x1 << 24) | (x2 >> 8),
                        (x2 << 24) | (x3 >> 8), (x3 << 24) | (x4 >> 8), (x4 << 24) | (x5 >> 8), (x5 << 24) | (x6 >> 8),
                        (x6 << 24) | (x7 >> 8), (x7 << 24) | (y0 >> 8), (y0 << 24) | (y1 >> 8), (y1 << 24) | (y2 >> 8),
                        (y2 << 24) | (y3 >> 8), (y3 << 24) | (y4 >> 8), (y4 << 24) | (y5 >> 8), (y5 << 24) | (y6 >> 8),
                        (y6 << 24) | (y7 >> 8));
#if QG_WK2
            s = sha_wk(s, wk2 + (y7 & 0xFFu) * 16);
#else
            s = sha_blk(s, (y7 << 24) | 0x00800000u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 520u);
#endif
        }
        uint ce = c | (e << 16);
        if (gate(cc, s.a)) emit(count, hits, zinfo[zi], ce | (1u << 24));
        for (uint lvl = 2; lvl <= (uint)QG_H; lvl++) {
            s = sha_of_digest(s);
            if (gate(cc, s.a)) emit(count, hits, zinfo[zi], ce | (lvl << 24));
        }
    }
}
#endif
