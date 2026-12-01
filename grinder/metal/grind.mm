// FOR SECURITY RESEARCH ONLY — NOT FOR PRODUCTION USE
// Metal grinder host: the CUDA grinder (../grind.cu) for an Apple-silicon GPU. Same problem files,
// same flags, same stdout records and the same hits format, so pqb treats both alike. The host
// logic (problem, precomputation, the queue/done bookkeeping, batch sizing, output) is grind.cu's,
// line for line; the device side differs: one Metal command buffer per batch, two in flight,
// kernels compiled at run time from the embedded *.metal sources with the problem's shape as
// macros (grind.cu instantiates a template per shape instead), and the EC split into more, smaller
// kernels than grind.cu's (kernels.metal says why).
//
//   grind --problem P.json --hits hits.txt --seconds S     (reads P.txt next to P.json)
//         [--queue Q.txt --done D.txt]   round stages: see ../README.md
//         [--candidate-dir DIR]          accepted and ignored, as by grind.cu
//   grind --bench S --problem A.json [--problem B.json ...]
//                                        S seconds per problem, hits discarded; prints one
//                                        @bench line each: steady-state tries/s on this GPU
//   grind --info                         prints @device {"name": ...}
//
// Diagnostics: QG_TIMING=1 prints setup phase times; QG_NZ_MAX caps z-blocks per batch; QG_STAGE=k
// runs only the first k stages of each batch; QG_PROFILE=1 times each kernel alone (@profile lines);
// QG_ZBT / QG_ZBM set the EC batch sizes.
#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <map>
#include <fstream>
#include <sstream>
#include <string>
#include <thread>
#include <vector>
#include <unistd.h>
#include "metal_src.h"                             // QG_METAL_SRC: field, inv, sha, kernels (Makefile)

typedef unsigned int uint;
typedef unsigned long long qg_u64;

static const uint TPB = 128;                       // threads per threadgroup (capped by the pipeline)
static const uint IG = 16;                         // EC threads whose products share one inversion
static const uint LANES = 65536;                   // round: persistent zpre / ztail lanes
static const uint ZSLACK = 128;                    // round: a batch may overrun its budget by < c_max
#ifndef QG_HIT_CAP
#define QG_HIT_CAP (1u << 20)                      // -DQG_HIT_CAP=k: tests the @lost path
#endif
static const uint HIT_CAP = QG_HIT_CAP;
#define QG_BN 129
#define QG_BK 10

// The device structs (kernels.metal), host side
struct Hit { uint a, b, c, d; };
struct Consts { uint32_t cpts[64 * 16]; uint32_t gate[2]; uint32_t pad[2]; uint64_t binom[QG_BN * QG_BK]; };
struct PinParams { uint mid[8]; uint tail[32]; uint seq, lt_base, seq_pos, lt_pos, nblk; };
struct RoundGeo { uint nslots, slen, nblk, rwn; };
struct ZpreArgs { uint64_t seed; uint64_t base; uint budget; uint nitems; RoundGeo g; };
static_assert(sizeof(ZpreArgs) == 40, "ZpreArgs layout");
static_assert(offsetof(Consts, binom) == 4112, "Consts layout");

// ------------------------------------------------------------------------------ host SHA-256
static const uint32_t K256[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
static const uint32_t IV[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
                               0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
static inline uint32_t rotr(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }
static void compress(uint32_t *st, const uint8_t *p) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) w[i] = (uint32_t)p[4*i] << 24 | (uint32_t)p[4*i+1] << 16 | (uint32_t)p[4*i+2] << 8 | p[4*i+3];
    for (int i = 16; i < 64; i++)
        w[i] = w[i-16] + (rotr(w[i-15],7) ^ rotr(w[i-15],18) ^ (w[i-15] >> 3)) + w[i-7] + (rotr(w[i-2],17) ^ rotr(w[i-2],19) ^ (w[i-2] >> 10));
    uint32_t a=st[0],b=st[1],c=st[2],d=st[3],e=st[4],f=st[5],g=st[6],h=st[7];
    for (int i = 0; i < 64; i++) {
        uint32_t t1 = h + (rotr(e,6)^rotr(e,11)^rotr(e,25)) + ((e&f)^(~e&g)) + K256[i] + w[i];
        uint32_t t2 = (rotr(a,2)^rotr(a,13)^rotr(a,22)) + ((a&b)^(a&c)^(b&c));
        h=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
    }
    st[0]+=a; st[1]+=b; st[2]+=c; st[3]+=d; st[4]+=e; st[5]+=f; st[6]+=g; st[7]+=h;
}

// ------------------------------------------------------------------------------ host secp256k1
// The 16 comb window bases 2^(16w) * B, affine (setup only, ~1 ms).
typedef unsigned __int128 u128;
struct U256 { uint64_t w[4]; };
static const U256 PP = {{0xFFFFFFFEFFFFFC2Full, ~0ull, ~0ull, ~0ull}};
static bool geq(const U256 &a, const U256 &b) {
    for (int i = 3; i >= 0; i--) { if (a.w[i] != b.w[i]) return a.w[i] > b.w[i]; }
    return true;
}
static U256 addm(U256 a, const U256 &b) {
    u128 c = 0; for (int i = 0; i < 4; i++) { c += (u128)a.w[i] + b.w[i]; a.w[i] = (uint64_t)c; c >>= 64; }
    if (c || geq(a, PP)) { u128 d = 0; for (int i = 0; i < 4; i++) { d = (u128)a.w[i] - PP.w[i] - (uint64_t)d; a.w[i] = (uint64_t)d; d = (d >> 64) & 1; } }
    return a;
}
static U256 subm(U256 a, const U256 &b) {
    u128 d = 0; for (int i = 0; i < 4; i++) { d = (u128)a.w[i] - b.w[i] - (uint64_t)d; a.w[i] = (uint64_t)d; d = (d >> 64) & 1; }
    if (d) { u128 c = 0; for (int i = 0; i < 4; i++) { c += (u128)a.w[i] + PP.w[i]; a.w[i] = (uint64_t)c; c >>= 64; } }
    return a;
}
static U256 mulm(const U256 &a, const U256 &b) {
    uint64_t t[8] = {0};
    for (int i = 0; i < 4; i++) {
        u128 c = 0;
        for (int j = 0; j < 4; j++) { c += (u128)a.w[i] * b.w[j] + t[i + j]; t[i + j] = (uint64_t)c; c >>= 64; }
        t[i + 4] = (uint64_t)c;
    }
    for (int round = 0; round < 2; round++) {
        u128 c = 0; uint64_t hi[4] = {t[4], t[5], t[6], t[7]};
        for (int i = 0; i < 4; i++) { c += (u128)hi[i] * 0x1000003D1ull + t[i]; t[i] = (uint64_t)c; c >>= 64; }
        t[4] = (uint64_t)c; t[5] = t[6] = t[7] = 0;
    }
    U256 r = {{t[0], t[1], t[2], t[3]}};
    if (t[4]) { U256 k = {{0x1000003D1ull * t[4], 0, 0, 0}}; r = addm(r, k); }
    while (geq(r, PP)) r = subm(r, PP);
    return r;
}
static U256 invm(const U256 &a) {
    U256 e = PP; e.w[0] -= 2; U256 r = {{1, 0, 0, 0}}, b = a;
    for (int i = 0; i < 256; i++) { if ((e.w[i / 64] >> (i % 64)) & 1) r = mulm(r, b); b = mulm(b, b); }
    return r;
}
static void window_bases(const uint32_t *B32, uint32_t *out) {   // 16 x (x, y), 8 LE 32-bit limbs each
    U256 x, y;
    for (int i = 0; i < 4; i++) { x.w[i] = (uint64_t)B32[2 * i] | (uint64_t)B32[2 * i + 1] << 32; y.w[i] = (uint64_t)B32[8 + 2 * i] | (uint64_t)B32[8 + 2 * i + 1] << 32; }
    for (int w = 0; w < 16; w++) {
        if (w) for (int k = 0; k < 16; k++) {
            U256 x2 = mulm(x, x), num = addm(addm(x2, x2), x2), den = invm(addm(y, y));
            U256 l = mulm(num, den), nx = subm(subm(mulm(l, l), x), x);
            y = subm(mulm(l, subm(x, nx)), y); x = nx;
        }
        for (int i = 0; i < 4; i++) {
            out[w * 16 + 2 * i] = (uint32_t)x.w[i]; out[w * 16 + 2 * i + 1] = (uint32_t)(x.w[i] >> 32);
            out[w * 16 + 8 + 2 * i] = (uint32_t)y.w[i]; out[w * 16 + 8 + 2 * i + 1] = (uint32_t)(y.w[i] >> 32);
        }
    }
}

// ------------------------------------------------------------------------------ problem (P.txt)
struct Problem {
    std::string track, kind;
    int gate_bits = 0, K = 0, npts = 0, nenc = 0, H = 0, t = 0, n_slots = 0, slot_len = 0;
    int seq_off = 0, lt_off = 0;
    uint32_t tag = 0;
    std::vector<uint32_t> slot_offs, B = std::vector<uint32_t>(16), C;
    std::vector<uint8_t> pre;
};

static void fe_from_hex(const std::string &s, uint32_t *limbs) {   // 64 hex chars BE -> 8 LE limbs
    for (int i = 0; i < 8; i++) limbs[7 - i] = (uint32_t)strtoul(s.substr(8 * i, 8).c_str(), nullptr, 16);
}

static Problem load(const std::string &json_path) {
    std::string p = json_path;
    size_t dot = p.rfind('.');
    p = (dot == std::string::npos ? p : p.substr(0, dot)) + ".txt";
    std::ifstream f(p);
    if (!f) { fprintf(stderr, "cannot read %s\n", p.c_str()); exit(2); }
    Problem P;
    std::string line;
    std::vector<std::vector<std::string>> cs;
    while (std::getline(f, line)) {
        std::istringstream ss(line);
        std::string k; ss >> k;
        if (k == "track") ss >> P.track;
        else if (k == "kind") ss >> P.kind;
        else if (k == "gate_bits") ss >> P.gate_bits;
        else if (k == "gate_tag") { long long v; ss >> v; P.tag = (uint32_t)v; }
        else if (k == "K") ss >> P.K;
        else if (k == "npts") ss >> P.npts;
        else if (k == "nenc") ss >> P.nenc;
        else if (k == "H") ss >> P.H;
        else if (k == "t") ss >> P.t;
        else if (k == "n_slots") ss >> P.n_slots;
        else if (k == "slot_len") ss >> P.slot_len;
        else if (k == "seq_off") ss >> P.seq_off;
        else if (k == "lt_off") ss >> P.lt_off;
        else if (k == "slot") { int i; uint32_t o; ss >> i >> o; if ((int)P.slot_offs.size() != i) exit(2); P.slot_offs.push_back(o); }
        else if (k == "B") { std::string x, y; ss >> x >> y; fe_from_hex(x, &P.B[0]); fe_from_hex(y, &P.B[8]); }
        else if (k == "C") { std::string j, r, x, y; ss >> j >> r >> x >> y; cs.push_back({j, r, x, y}); }
        else if (k == "preimage") {
            std::string h; ss >> h;
            P.pre.resize(h.size() / 2);
            for (size_t i = 0; i < P.pre.size(); i++) P.pre[i] = (uint8_t)strtoul(h.substr(2 * i, 2).c_str(), nullptr, 16);
        }
    }
    P.C.assign((size_t)P.K * P.npts * 16, 0);
    for (auto &c : cs) {
        int j = atoi(c[0].c_str()), r = atoi(c[1].c_str());
        if (j < 0 || r < 0 || j >= P.K || r >= P.npts) { fprintf(stderr, "bad C line\n"); exit(2); }
        fe_from_hex(c[2], &P.C[(j * P.npts + r) * 16]);
        fe_from_hex(c[3], &P.C[(j * P.npts + r) * 16 + 8]);
    }
    return P;
}

// ------------------------------------------------------------------------------ deterministic rounds
// A round's (t-1)-prefixes of [0, n-1), numbered in lexicographic order (pqb.grind.unrank_subset
// with n - 1 and t - 1). Prefix p covers its completions il+1 .. n-1, so the prefixes partition
// the round's t-subsets and visiting every rank once visits every subset once.
struct Range { qg_u64 lo, hi; };

static void unrank_host(qg_u64 rank, uint N, uint k, const std::vector<qg_u64> &C, uint *idx) {
    uint x = 0, rem = k, o = 0;
    while (rem) {
        qg_u64 cnt = C[(N - x - 1) * QG_BK + (rem - 1)];
        if (rank < cnt) { idx[o++] = x; rem--; } else rank -= cnt;
        x++;
    }
}

static void next_subset(uint N, uint k, uint *idx) {   // lexicographic successor (caller bounds it)
    int i = (int)k - 1;
    while (i >= 0 && idx[i] == N - k + (uint)i) i--;
    if (i < 0) return;
    idx[i]++;
    for (uint j = (uint)i + 1; j < k; j++) idx[j] = idx[j - 1] + 1;
}

// `r` minus every range in `done` (sorted by lo, may overlap), appended to `out` in order.
static void subtract(Range r, std::vector<Range> done, std::deque<Range> &out) {
    std::sort(done.begin(), done.end(), [](const Range &a, const Range &b) { return a.lo < b.lo; });
    qg_u64 at = r.lo;
    for (const Range &d : done) {
        if (d.hi <= at || d.lo >= r.hi) continue;
        if (d.lo > at) out.push_back({at, std::min(d.lo, r.hi)});
        at = std::max(at, d.hi);
        if (at >= r.hi) return;
    }
    if (at < r.hi) out.push_back({at, r.hi});
}

// ------------------------------------------------------------------------------ Metal
struct Gpu {
    id<MTLDevice> dev;
    id<MTLCommandQueue> q;
};

static id<MTLComputePipelineState> pso(id<MTLDevice> dev, id<MTLLibrary> lib, const char *name) {
    NSError *e = nil;
    id<MTLFunction> fn = [lib newFunctionWithName:@(name)];
    if (!fn) { fprintf(stderr, "metal: no kernel %s\n", name); exit(3); }
    MTLComputePipelineDescriptor *pd = [MTLComputePipelineDescriptor new];
    pd.computeFunction = fn; pd.label = @(name);
    id<MTLComputePipelineState> p = [dev newComputePipelineStateWithDescriptor:pd options:0 reflection:nil error:&e];
    if (!p) { fprintf(stderr, "metal pipeline %s: %s\n", name, e.localizedDescription.UTF8String); exit(3); }
    return p;
}

static NSUInteger tg(id<MTLComputePipelineState> p, NSUInteger want) {
    return std::min(want, (NSUInteger)p.maxTotalThreadsPerThreadgroup);
}

static void dispatch(id<MTLComputeCommandEncoder> ce, id<MTLComputePipelineState> p, size_t n, NSUInteger want) {
    if (!n) return;
    [ce setComputePipelineState:p];
    [ce dispatchThreads:MTLSizeMake(n, 1, 1) threadsPerThreadgroup:MTLSizeMake(tg(p, want), 1, 1)];
}

struct Slot {
    id<MTLBuffer> zbuf, zinfo, scratch, mscr, pts, count, hits;   // count: [0] hits, [4..7] ctr
    id<MTLCommandBuffer> cb;
    uint nz = 0;
    double t0 = 0;
    qg_u64 lo = 0, hi = 0;                         // deterministic round batch: prefix ranks [lo, hi)
};

// ------------------------------------------------------------------------------ the grind loop
struct RunOut { qg_u64 zblocks = 0; double elapsed = 0, steady_s = 0; qg_u64 steady_z = 0; };

static int grind(Gpu &G, const Problem &P, const std::string &hitsPath, double seconds,
                 const std::string &queuePath, const std::string &donePath, RunOut &res) {
    auto t0 = std::chrono::steady_clock::now();
    auto elapsed = [&] { return std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count(); };
    const int K = P.K, NP = P.npts, NE = P.nenc, H = P.H, T = P.kind == "round" ? P.t : 0;
    const bool ROUND = T > 0;
    const uint PPZ = K * NP, NPAIR = PPZ / 2;
    // z-blocks per thread of the comb tree (ZB) and of the menu (ZBM, divides ZB), measured on an
    // M1 Pro. Rounds: small batches, for occupancy (inversions are cheap: QG_IG threads share one).
    // Pinning: large ones; its few EC threads leave the GPU to the other batch in flight, and that
    // overlap is what made 32 / 32 fastest.
    uint ZB = ROUND ? 2 : 32, ZBM = ROUND ? 1 : 32;
    if (const char *e = getenv("QG_ZBT")) ZB = (uint)atoi(e);
    if (const char *e = getenv("QG_ZBM")) ZBM = (uint)atoi(e);
    // The second block of an uncompressed or hybrid key's hash is the same message for all points
    // but y's last byte: its 256 possible schedules (+ round constants), for hash_pts. Rounds only:
    // pinning hashes one encoding per thread, and there the table measured slower (0.97x).
    const int WK2 = ROUND && NE > 1;
    std::vector<uint32_t> wk2(256 * 64);
    for (uint yb = 0; yb < 256; yb++) {
        uint32_t *w = &wk2[yb * 64];
        for (int i = 0; i < 16; i++) w[i] = 0;
        w[0] = (yb << 24) | 0x00800000u; w[15] = 520;
        for (int i = 16; i < 64; i++)
            w[i] = w[i-16] + (rotr(w[i-15],7) ^ rotr(w[i-15],18) ^ (w[i-15] >> 3)) + w[i-7] + (rotr(w[i-2],17) ^ rotr(w[i-2],19) ^ (w[i-2] >> 10));
        for (int i = 0; i < 64; i++) w[i] += K256[i];
    }
    if (!ZB || !ZBM || ZB % ZBM) { fprintf(stderr, "bad QG_ZBT / QG_ZBM\n"); return 2; }
    if (PPZ > 64 || NP % 2) { fprintf(stderr, "menu too large\n"); return 2; }
    for (uint p = 0; p < NPAIR; p++)                // a recid pair must share x
        if (memcmp(&P.C[(2 * p) * 16], &P.C[(2 * p + 1) * 16], 32)) { fprintf(stderr, "C[j][2h].x != C[j][2h+1].x\n"); return 2; }
    const bool timing = getenv("QG_TIMING") != nullptr;   // setup phase times (diagnostic only)
    // QG_STAGE=k (diagnostic only: no hits) dispatches the first k stages of a batch: 1 sighash,
    // 2 comb tree, 3 menu inversion, 4 menu adds, 5 hashing (all, the default)
    const int stage = getenv("QG_STAGE") ? atoi(getenv("QG_STAGE")) : 5;
    // QG_PROFILE=1 (diagnostic only: slow) runs every kernel in a command buffer of its own and
    // prints @profile lines: GPU ns per z-block of each kernel with nothing else running
    const bool profile = getenv("QG_PROFILE") != nullptr;
    std::map<std::string, double> kernel_s;
    auto mark = [&](const char *what) { if (timing) printf("@timing %s %.3f\n", what, elapsed()); };
    mark("start");
    Consts *cc = (Consts *)calloc(1, sizeof(Consts));
    memcpy(cc->cpts, P.C.data(), P.C.size() * 4);
    cc->gate[0] = (uint32_t)P.gate_bits; cc->gate[1] = P.tag;
    const std::vector<uint8_t> &pre = P.pre;

    // ---- host precomputation
    PinParams pp = {};
    std::vector<uint32_t> rwords, mids, wks;
    RoundGeo geo = {};
    uint rwn = 0, nblk = 0;
    qg_u64 seed = 0;
    if (!ROUND) {
        size_t start = (size_t)(P.seq_off / 64) * 64;
        uint32_t st[8]; memcpy(st, IV, 32);
        for (size_t o = 0; o < start; o += 64) compress(st, &pre[o]);
        memcpy(pp.mid, st, 32);
        uint8_t tail[128] = {0};
        size_t tl = pre.size() - start;
        if (tl + 9 > 128 || P.lt_off < (int)start) { fprintf(stderr, "tail too long\n"); return 4; }
        pp.nblk = (uint)((tl + 9 + 63) / 64);
        memcpy(tail, &pre[start], tl);
        tail[tl] = 0x80;
        uint64_t bitlen = (uint64_t)pre.size() * 8;
        for (int i = 0; i < 8; i++) tail[pp.nblk * 64 - 1 - i] = (uint8_t)(bitlen >> (8 * i));
        for (int i = 0; i < 32; i++) pp.tail[i] = (uint32_t)tail[4*i] << 24 | (uint32_t)tail[4*i+1] << 16 | (uint32_t)tail[4*i+2] << 8 | tail[4*i+3];
        pp.seq_pos = (uint)(P.seq_off - start); pp.lt_pos = (uint)(P.lt_off - start);
    } else {
        int slen = P.slot_len;
        if ((int)P.slot_offs.size() != P.n_slots) { fprintf(stderr, "bad problem\n"); return 2; }
        for (size_t i = 1; i < P.slot_offs.size(); i++)
            // stream_block() merges at most 3 deletion boundaries strictly inside a 64-byte block,
            // so consecutive boundaries in the deleted stream must be >= 21 B apart (3 * 21 = 63).
            if (P.slot_offs[i] < P.slot_offs[i - 1] + (uint32_t)slen + 21) { fprintf(stderr, "slots too close\n"); return 4; }
        size_t L = pre.size(), Lm = L - (size_t)T * slen;
        nblk = (uint)((Lm + 9 + 63) / 64);
        std::vector<uint8_t> E(pre);
        size_t lenAt = (size_t)nblk * 64 - 8 + (size_t)T * slen;
        E.resize(lenAt + 16, 0);
        E[L] = 0x80;
        uint64_t bitlen = (uint64_t)Lm * 8;
        for (int i = 0; i < 8; i++) E[lenAt + 7 - i] = (uint8_t)(bitlen >> (8 * i));
        size_t nw = (size_t)nblk * 16;
        auto be = [&](size_t o) { return o + 3 < E.size() ? (uint32_t)E[o] << 24 | (uint32_t)E[o+1] << 16 | (uint32_t)E[o+2] << 8 | E[o+3] : 0u; };
        rwords.assign(nw * (T + 2), 0);             // + 1 spare region: the branch-free merge reads k + 1
        for (int r = 0; r <= T; r++) for (size_t m = 0; m < nw; m++) rwords[r * nw + m] = be(4 * m + (size_t)slen * r);
        rwn = (uint)nw;
        geo.nslots = (uint)P.n_slots; geo.slen = (uint)slen; geo.nblk = nblk; geo.rwn = rwn;
        size_t nb = L / 64 + 1;
        mids.resize(nb * 8);
        uint32_t st[8]; memcpy(st, IV, 32);
        for (size_t b = 0; b < nb; b++) {
            memcpy(&mids[b * 8], st, 32);
            if ((b + 1) * 64 <= L) compress(st, &pre[b * 64]);
        }
        // ztail's tail blocks never change: their message schedules (+ round constants), precomputed
        wks.resize((size_t)nblk * 64);
        for (uint b = 0; b < nblk; b++) {
            uint32_t *w = &wks[(size_t)b * 64];
            for (int i = 0; i < 16; i++) w[i] = rwords[(size_t)T * nw + b * 16 + i];
            for (int i = 16; i < 64; i++)
                w[i] = w[i-16] + (rotr(w[i-15],7) ^ rotr(w[i-15],18) ^ (w[i-15] >> 3)) + w[i-7] + (rotr(w[i-2],17) ^ rotr(w[i-2],19) ^ (w[i-2] >> 10));
            for (int i = 0; i < 64; i++) w[i] += K256[i];
        }
        arc4random_buf(&seed, sizeof seed);
    }

    // ---- deterministic rounds: the work list
    const bool DET = ROUND && !queuePath.empty();
    const uint DN = ROUND ? (uint)P.n_slots - 1 : 0, DK = ROUND ? (uint)T - 1 : 0;
    std::vector<qg_u64> binom;
    qg_u64 ptot = 0;
    std::vector<Range> done_r;
    std::deque<Range> todo;
    long qoff = 0;
    FILE *donef = nullptr;
    if (DET) {
        if (P.n_slots - 1 >= QG_BN || T - 1 >= QG_BK || T < 2) { fprintf(stderr, "deterministic mode: shape out of range\n"); return 4; }
        binom.assign((size_t)QG_BN * QG_BK, 0);
        for (uint a = 0; a < QG_BN; a++) {
            binom[a * QG_BK] = 1;
            for (uint b = 1; b < QG_BK && b <= a; b++)
                binom[a * QG_BK + b] = binom[(a - 1) * QG_BK + b - 1] + (b < a ? binom[(a - 1) * QG_BK + b] : 0);
        }
        memcpy(cc->binom, binom.data(), binom.size() * sizeof(qg_u64));
        ptot = binom[DN * QG_BK + DK];
        if (!donePath.empty()) {
            if (FILE *df = fopen(donePath.c_str(), "r")) {
                unsigned long long a, b;
                while (fscanf(df, "%llu %llu", &a, &b) == 2) if (a < b && b <= ptot) done_r.push_back({a, b});
                fclose(df);
            }
            donef = fopen(donePath.c_str(), "a");
            if (!donef) { fprintf(stderr, "cannot append to %s\n", donePath.c_str()); return 2; }
        }
        printf("@space {\"prefixes\": %llu}\n", (unsigned long long)ptot);
    }
    // New "lo hi" lines appended to the queue since the last read; whole lines only.
    auto read_queue = [&]() {
        FILE *qf = fopen(queuePath.c_str(), "r");
        if (!qf) return;
        if (fseek(qf, qoff, SEEK_SET) == 0) {
            char line[128];
            while (fgets(line, sizeof line, qf)) {
                size_t n = strlen(line);
                if (!n || line[n - 1] != '\n') {
                    if (n + 1 < sizeof line) break;          // a line still being written
                    qoff += (long)n;                         // an over-long line: not ours, skip it
                    fprintf(stderr, "queue: ignoring an over-long line\n");
                    int ch;
                    while ((ch = fgetc(qf)) != EOF) { qoff++; if (ch == '\n') break; }
                    continue;
                }
                qoff += (long)n;
                unsigned long long a, b;
                if (sscanf(line, "%llu %llu", &a, &b) != 2 || !(a < b) || b > ptot) {
                    fprintf(stderr, "queue: ignoring bad range %s", line);
                    continue;
                }
                subtract({a, b}, done_r, todo);
            }
        }
        fclose(qf);
    };
    // The next batch: consecutive prefixes from the front range until their completions reach
    // `target` z-blocks. Overshoot < c_max <= n - 1 < ZSLACK, so it always fits the buffers.
    auto take = [&](uint target, qg_u64 &lo, qg_u64 &hi, uint &nzx) -> bool {
        while (!todo.empty() && todo.front().lo >= todo.front().hi) todo.pop_front();
        if (todo.empty()) read_queue();
        while (!todo.empty() && todo.front().lo >= todo.front().hi) todo.pop_front();
        if (todo.empty()) return false;
        Range &r = todo.front();
        uint idx[QG_BK];
        unrank_host(r.lo, DN, DK, binom, idx);
        qg_u64 rk = r.lo;
        uint sum = 0;
        while (rk < r.hi && sum < target) {
            sum += DN - idx[DK ? DK - 1 : 0];
            rk++;
            if (rk < r.hi) next_subset(DN, DK, idx);
        }
        lo = r.lo; hi = rk; nzx = sum; r.lo = rk;
        return true;
    };
    mark("host-pre");

    // ---- kernels, compiled for this shape
    id<MTLDevice> dev = G.dev;
    NSMutableString *src = [NSMutableString string];
    [src appendFormat:@"#define QG_K %d\n#define QG_NP %d\n#define QG_NENC %d\n#define QG_H %d\n#define QG_T %d\n"
                      "#define QG_ZB %uu\n#define QG_ZBM %uu\n#define QG_IG %uu\n#define QG_HASH_EACH %d\n#define QG_HIT_CAP %uu\n#define QG_WK2 %d\n", K, NP, NE, H, T, ZB, ZBM, IG, ROUND ? 0 : 1, HIT_CAP, WK2];
    [src appendString:@(QG_METAL_SRC)];
    NSError *err = nil;
    MTLCompileOptions *opt = [MTLCompileOptions new];
    id<MTLLibrary> lib = [dev newLibraryWithSource:src options:opt error:&err];
    if (!lib) { fprintf(stderr, "metal compile failed:\n%s\n", err.localizedDescription.UTF8String); return 3; }
    id<MTLComputePipelineState> p_table = pso(dev, lib, "build_table");
    id<MTLComputePipelineState> p_zgen = ROUND ? nil : pso(dev, lib, "zgen_pin");
    id<MTLComputePipelineState> p_zpre = ROUND ? pso(dev, lib, "zpre") : nil;
    id<MTLComputePipelineState> p_ztail = ROUND ? pso(dev, lib, "ztail") : nil;
    id<MTLComputePipelineState> p_zouter = ROUND ? pso(dev, lib, "zouter") : nil;
    id<MTLComputePipelineState> p_fwd1 = pso(dev, lib, "ec_fwd1"), p_inv = pso(dev, lib, "ec_inv");
    id<MTLComputePipelineState> p_step[4] = {pso(dev, lib, "ec_step1"), pso(dev, lib, "ec_step2"),
                                             pso(dev, lib, "ec_step3"), pso(dev, lib, "ec_step4")};
    id<MTLComputePipelineState> p_invm = pso(dev, lib, "ec_invm"), p_menu = pso(dev, lib, "ec_menu");
    id<MTLComputePipelineState> p_hash = pso(dev, lib, "hash_pts");
    mark("compile");

    // ---- buffers (2 slots in flight); unified memory: small and host-read buffers are shared
    uint NZ_MAX = 1u << 17;                        // z-blocks per batch (~40 ms of pinning on an M1 Pro)
    if (const char *e = getenv("QG_NZ_MAX")) NZ_MAX = std::max(4096u, (uint)atoi(e));
    const uint NZ_CAP = NZ_MAX + ZSLACK;
    const size_t SCR_FE = 60 * ZB + 1 + (ZB + 7) / 8 + 1;       // OFF_QP + 1 in kernels.metal
    const size_t MSCR_FE = 2 * ZBM + NPAIR * ZBM + 2;           // MOFF_QP + 1
    Slot slots[2];
    size_t scr = (size_t)(NZ_CAP / ZB + 1) * SCR_FE * 32;
    scr = std::max(scr, (size_t)16 * 65536 * 32);
    const MTLResourceOptions PRIV = MTLResourceStorageModePrivate, SHARED = MTLResourceStorageModeShared;
    for (Slot &s : slots) {
        s.zbuf = [dev newBufferWithLength:(size_t)NZ_CAP * 32 options:PRIV];
        s.zinfo = [dev newBufferWithLength:(size_t)NZ_CAP * 16 options:PRIV];
        s.scratch = [dev newBufferWithLength:scr options:PRIV];
        s.mscr = [dev newBufferWithLength:(size_t)(NZ_CAP / ZBM + 1) * MSCR_FE * 32 options:PRIV];
        s.pts = [dev newBufferWithLength:(size_t)NZ_CAP * PPZ * 64 options:PRIV];
        s.count = [dev newBufferWithLength:32 options:SHARED];
        s.hits = [dev newBufferWithLength:(size_t)HIT_CAP * sizeof(Hit) options:SHARED];
        if (!s.zbuf || !s.zinfo || !s.scratch || !s.mscr || !s.pts || !s.count || !s.hits) { fprintf(stderr, "out of GPU memory\n"); return 5; }
    }
    id<MTLBuffer> wk2d = [dev newBufferWithBytes:wk2.data() length:wk2.size() * 4 options:SHARED];
    id<MTLBuffer> consts = [dev newBufferWithBytes:cc length:sizeof(Consts) options:SHARED];
    free(cc);
    id<MTLBuffer> rwd = nil, midd = nil, soffd = nil, wkd = nil;
    if (ROUND) {
        rwd = [dev newBufferWithBytes:rwords.data() length:rwords.size() * 4 options:SHARED];
        midd = [dev newBufferWithBytes:mids.data() length:mids.size() * 4 options:SHARED];
        soffd = [dev newBufferWithBytes:P.slot_offs.data() length:P.slot_offs.size() * 4 options:SHARED];
        wkd = [dev newBufferWithBytes:wks.data() length:wks.size() * 4 options:SHARED];
    }
    mark("buffers");

    // ---- comb table (on the GPU; the grind command buffers queue behind it)
    std::vector<uint32_t> bases(16 * 16);
    window_bases(P.B.data(), bases.data());
    id<MTLBuffer> table = [dev newBufferWithLength:(size_t)16 * 65536 * 64 options:PRIV];
    {
        id<MTLCommandBuffer> cb = [G.q commandBuffer];
        id<MTLComputeCommandEncoder> ce = [cb computeCommandEncoder];
        [ce setBuffer:table offset:0 atIndex:1];
        [ce setBytes:bases.data() length:bases.size() * 4 atIndex:2];
        [ce setBuffer:slots[0].scratch offset:0 atIndex:3];
        [ce setBuffer:slots[1].scratch offset:0 atIndex:4];
        dispatch(ce, p_table, 16 * (65536 / 64), 64);
        [ce endEncoding];
        [cb commit];
        if (timing) { [cb waitUntilCompleted]; mark("table"); }
    }
    printf("@setup {\"t_s\": %.3f, \"kernel\": \"ec_menu\", \"device\": \"%s\", \"max_threads_per_tg\": %lu, "
           "\"simd_width\": %lu, \"tg_used\": %lu}\n",
           elapsed(), dev.name.UTF8String, (unsigned long)p_menu.maxTotalThreadsPerThreadgroup,
           (unsigned long)p_menu.threadExecutionWidth, (unsigned long)tg(p_menu, TPB));
    fflush(stdout);

    // ---- batches
    FILE *out = fopen(hitsPath.c_str(), "w");
    if (!out) { fprintf(stderr, "cannot write %s\n", hitsPath.c_str()); return 2; }
    // pin z-blocks = (nSequence, nLockTime), restricted to values a real spend can use (grind.cu):
    // nSequence 0x80000000..0xFFFFFFFD, nLockTime timestamps [5e8, 1.7e9), from random starts.
    const uint64_t LT_LO = 500000000ull, LT_HI = 1700000000ull;
    const uint32_t SEQ_LO = 0x80000000u, SEQ_N = 0x7FFFFFFEu;
    uint64_t rnd[2] = {0, 0};
    if (!ROUND) arc4random_buf(rnd, sizeof rnd);
    uint64_t lt_next = LT_LO + rnd[0] % (LT_HI - LT_LO), zblocks = 0;
    uint32_t seq = SEQ_LO + (uint32_t)(rnd[1] % SEQ_N);
    uint nz = std::min(NZ_MAX, 1u << 16);
    const double target = 0.1;                     // seconds of GPU per batch
    double last_done = elapsed(), per_z = 0, t_ref = 0;
    uint64_t z_ref = 0, st_z0 = 0;
    double st_t0 = 0;
    int nbatches = 0;

    auto submit = [&](Slot &s) -> bool {
        s.nz = nz;
        uint cap = ROUND ? nz + ZSLACK : nz;                // round: the GPU decides nz <= cap
        uint ctr2 = ROUND ? 0u : nz;
        if (DET) {                                          // deterministic: the host decides nz
            uint nzx = 0;
            if (!take(nz, s.lo, s.hi, nzx)) return false;
            s.nz = cap = ctr2 = nzx;
        }
        uint *cnt = (uint *)s.count.contents;               // set_ctr: the slot is idle here
        cnt[0] = 0; cnt[4] = 0; cnt[5] = 0; cnt[6] = ctr2; cnt[7] = 0;
        s.t0 = elapsed();
        s.cb = [G.q commandBuffer];
        id<MTLComputeCommandEncoder> ce = [s.cb computeCommandEncoder];
        // Bindings go through B / Y and dispatches through D so that QG_PROFILE can give every
        // kernel a command buffer of its own (re-binding everything) and time it alone.
        struct Bind { int idx; id<MTLBuffer> b; size_t off; std::vector<uint8_t> bytes; };
        std::vector<Bind> binds;
        auto B = [&](id<MTLBuffer> b, size_t off, int idx) {
            [ce setBuffer:b offset:off atIndex:idx];
            binds.push_back({idx, b, off, {}});
        };
        auto Y = [&](const void *p, size_t len, int idx) {
            [ce setBytes:p length:len atIndex:idx];
            binds.push_back({idx, nil, 0, std::vector<uint8_t>((const uint8_t *)p, (const uint8_t *)p + len)});
        };
        auto D = [&](id<MTLComputePipelineState> p, size_t n, NSUInteger t) {
            dispatch(ce, p, n, t);
            if (!profile) return;
            [ce endEncoding]; [s.cb commit]; [s.cb waitUntilCompleted];
            kernel_s[p.label.UTF8String] += s.cb.GPUEndTime - s.cb.GPUStartTime;
            s.cb = [G.q commandBuffer]; ce = [s.cb computeCommandEncoder];
            for (auto &x : binds) {
                if (x.b) [ce setBuffer:x.b offset:x.off atIndex:x.idx];
                else [ce setBytes:x.bytes.data() length:x.bytes.size() atIndex:x.idx];
            }
        };
        B(consts, 0, 0);
        if (!ROUND) {
            if (lt_next + nz > LT_HI) { lt_next = LT_LO; seq = SEQ_LO + (seq - SEQ_LO + 1) % SEQ_N; }
            pp.seq = seq; pp.lt_base = (uint32_t)lt_next;
            lt_next += nz;
            Y(&pp, sizeof pp, 1);
            B(s.zbuf, 0, 2);
            B(s.zinfo, 0, 3);
            Y(&nz, 4, 4);
            D(p_zgen, nz, TPB);
        } else {
            seed = seed * 6364136223846793005ull + 1442695040888963407ull;
            ZpreArgs za = {seed, DET ? s.lo : 0ull, nz, DET ? (uint)(s.hi - s.lo) : 0u, geo};
            Y(&za, sizeof za, 1);
            B(s.zbuf, 0, 2);
            B(s.zinfo, 0, 3);
            B(s.count, 16, 4);
            B(rwd, 0, 5);
            B(soffd, 0, 6);
            B(midd, 0, 7);
            D(p_zpre, LANES, 64);
            Y(&geo, sizeof geo, 1);                  // ztail: the same buffers at 2..4
            B(wkd, 0, 5);
            D(p_ztail, LANES, 64);
            D(p_zouter, cap, TPB);
        }
        // EC + hashing: every kernel reads the batch's nz from ctr[2] (count + 24) and sizes its
        // scratch from it; the grids are launched for the cap and the excess threads return.
        uint nth = (cap + ZB - 1) / ZB, nthM = (cap + ZBM - 1) / ZBM;
        B(s.zbuf, 0, 1);
        B(table, 0, 2);
        B(s.scratch, 0, 3);
        B(s.count, 24, 4);                                  // nzp = ctr + 2
        B(s.mscr, 0, 5);
        B(s.pts, 0, 6);
        if (stage >= 2) {
            D(p_fwd1, nth, TPB);
            for (int L = 0; L < 4; L++) {
                D(p_inv, (nth + IG - 1) / IG, TPB);
                D(p_step[L], nth, TPB);
            }
        }
        if (stage >= 3) D(p_invm, (nthM + IG - 1) / IG, TPB);
        if (stage >= 4) D(p_menu, nthM, TPB);
        B(s.pts, 0, 1);                                     // hash_pts
        B(s.zinfo, 0, 2);
        B(s.count, 0, 3);
        B(s.hits, 0, 4);
        B(s.count, 24, 5);
        B(wk2d, 0, 6);                                      // (QG_WK2 only)
        if (stage >= 5) D(p_hash, (size_t)cap * PPZ * (ROUND ? 1 : NE), TPB);
        [ce endEncoding];
        [s.cb commit];
        return true;
    };
    auto finish = [&](Slot &s) -> int {
        [s.cb waitUntilCompleted];
        if (s.cb.status != MTLCommandBufferStatusCompleted) {
            // Nothing of this batch is reported: no @batch, no done record, so it is never credited.
            fprintf(stderr, "metal: command buffer failed: %s\n",
                    s.cb.error ? s.cb.error.localizedDescription.UTF8String : "unknown error");
            return 5;
        }
        double gpu = s.cb.GPUEndTime - s.cb.GPUStartTime;
        double now = elapsed();
        const uint *cnt = (const uint *)s.count.contents;
        uint n = cnt[0];
        s.nz = cnt[4 + 2];                          // round: accepted z-blocks (>= budget)
        double wall = now - last_done;
        const uint nhits = n;
        last_done = now;
        nbatches++;
        zblocks += s.nz;
        // A batch whose hits did not all reach the hits file is *lost*: it gets an @lost line
        // instead of @batch and no done record, so a controller never credits it as searched.
        const char *lost = nullptr;
        if (n > HIT_CAP) { fprintf(stderr, "warning: hit buffer overflow, %u lost\n", n - HIT_CAP); n = HIT_CAP; lost = "overflow"; }
        if (n) {
            const Hit *hh = (const Hit *)s.hits.contents;
            for (uint i = 0; i < n; i++) {
                const Hit &h = hh[i];
                uint j = h.c & 0xFF, rid = (h.c >> 8) & 0xFF, enc = (h.c >> 16) & 0xFF, lvl = h.c >> 24;
                if (!ROUND) fprintf(out, "%u %u %u %u %u %u\n", h.a, h.b, j, rid, enc, lvl);
                else {
                    uint32_t w[3] = {h.a, h.b, h.d};
                    for (int k = 0; k < T; k++) fprintf(out, k ? ",%u" : "%u", (w[k >> 2] >> (8 * (k & 3))) & 0xFF);
                    fprintf(out, " %u %u %u %u\n", j, rid, enc, lvl);
                }
            }
            if (fflush(out) != 0 || ferror(out)) {
                if (!lost) fprintf(stderr, "error: cannot write %s: batch lost\n", hitsPath.c_str());
                lost = lost ? lost : "write";
                clearerr(out);
            }
        }
        // The @batch line (and the done record) only after the batch's hits are on disk.
        if (lost) {
            printf("@lost {\"why\": \"%s\", \"z\": %u, \"hits\": %u, \"lo\": %llu, \"hi\": %llu}\n",
                   lost, s.nz, nhits, (unsigned long long)(DET ? s.lo : 0), (unsigned long long)(DET ? s.hi : 0));
        } else if (DET) {
            printf("@batch {\"z\": %u, \"gpu_ms\": %.3f, \"wall_ms\": %.3f, \"hits\": %u, \"lo\": %llu, \"hi\": %llu}\n",
                   s.nz, gpu * 1e3, wall * 1e3, nhits, (unsigned long long)s.lo, (unsigned long long)s.hi);
            if (donef) { fprintf(donef, "%llu %llu\n", (unsigned long long)s.lo, (unsigned long long)s.hi); fflush(donef); }
        } else {
            printf("@batch {\"z\": %u, \"gpu_ms\": %.3f, \"wall_ms\": %.3f, \"hits\": %u}\n", s.nz, gpu * 1e3, wall * 1e3, nhits);
        }
        fflush(stdout);
        if (nbatches == 1) { t_ref = now; z_ref = zblocks; }
        else if (zblocks - z_ref >= 65536) {
            per_z = (now - t_ref) / (double)(zblocks - z_ref);
            nz = (uint)std::min((double)NZ_MAX, std::max(4096.0, target / per_z)) / 256 * 256;
        }
        if (nbatches == 1) { st_t0 = now; st_z0 = zblocks; }   // steady state: batches 2.. (bench)
        return 0;
    };
    auto fit = [&](double busy_until) -> bool {     // the last batches shrink to end at the deadline
        double avail = seconds - 0.03 - busy_until;
        if (per_z <= 0) return avail > 0.5;
        uint n = (uint)std::max(0.0, avail / per_z) / 256 * 256;
        if (n < 4096) return false;
        nz = std::min(nz, n);
        return true;
    };
    const int NSLOT = 2;
    bool live[NSLOT];
    int cur = 0, nlive = 0;
    for (int i = 0; i < NSLOT; i++) { live[i] = submit(slots[i]); nlive += live[i]; }
    for (;;) {
        if (!nlive) {                               // deterministic and out of work: wait for more
            if (!DET || elapsed() > seconds - 0.6) break;
            std::this_thread::sleep_for(std::chrono::milliseconds(250));
            for (int i = 0; i < NSLOT; i++)
                if (fit(elapsed()) && submit(slots[i])) { live[i] = true; nlive++; }
            if (nlive) {                            // the wait is not work: keep it out of the
                last_done = elapsed();              // next @batch wall time and the batch sizing
                t_ref = last_done; z_ref = zblocks;
            }
            continue;
        }
        Slot &s = slots[cur];
        double now = 0, other = 0;
        if (live[cur]) {
            if (int rc = finish(s)) return rc;
            live[cur] = false; nlive--;
        } else if (!DET) {
            cur = (cur + 1) % NSLOT;
            continue;
        }
        now = elapsed();                            // the in-flight batches run until ~now + their durations
        for (int i = 0; i < NSLOT; i++) if (live[i]) other += slots[i].nz * per_z;
        // deterministic: a slot left idle by an empty queue takes new work as soon as it comes
        if (fit(now + other) && submit(s)) { live[cur] = true; nlive++; }
        cur = (cur + 1) % NSLOT;
    }
    if (donef) fclose(donef);
    fclose(out);
    res.zblocks = zblocks;
    res.elapsed = elapsed();
    res.steady_s = nbatches > 1 ? last_done - st_t0 : 0;
    res.steady_z = nbatches > 1 ? zblocks - st_z0 : 0;
    for (auto &kv : kernel_s)                       // QG_PROFILE: each kernel's GPU time, alone
        printf("@profile {\"kernel\": \"%s\", \"ns_per_z\": %.2f}\n", kv.first.c_str(), kv.second * 1e9 / std::max<qg_u64>(zblocks, 1));
    printf("@done {\"zblocks\": %llu, \"elapsed_s\": %.3f}\n", (unsigned long long)zblocks, elapsed());
    fflush(stdout);
    return 0;
}

static bool known_shape(const Problem &P) {         // the PQB track shapes grind.cu instantiates
    if (P.kind == "pin" && P.K == 12 && P.npts == 2 && P.nenc == 3 && P.H == 1) return true;
    if (P.kind == "round" && P.K == 16 && P.npts == 4 && P.nenc == 3 && P.H == 1 && P.t == 8) return true;
    if (P.kind == "round" && P.K == 16 && P.npts == 4 && P.nenc == 1 && P.H == 1 && P.t == 9) return true;
    return false;
}

int main(int argc, const char **argv) {
    @autoreleasepool {
        std::string hitsPath, queuePath, donePath;
        std::vector<std::string> probs;
        double seconds = 10, bench = 0;
        bool info = false;
        for (int i = 1; i < argc; i++) {
            std::string k = argv[i];
            if (k == "--info") { info = true; continue; }
            if (i + 1 >= argc) break;
            if (k == "--problem") probs.push_back(argv[++i]);
            else if (k == "--hits") hitsPath = argv[++i];
            else if (k == "--seconds") seconds = atof(argv[++i]);
            else if (k == "--queue") queuePath = argv[++i];
            else if (k == "--done") donePath = argv[++i];
            else if (k == "--bench") bench = atof(argv[++i]);
            else i++;                                  // --candidate-dir and anything else: value ignored
        }
        Gpu G;
        G.dev = MTLCreateSystemDefaultDevice();
        if (!G.dev) { fprintf(stderr, "no Metal GPU\n"); return 5; }
        if (info) {
            printf("@device {\"name\": \"%s\", \"unified_memory\": %s, \"max_buffer\": %llu}\n", G.dev.name.UTF8String,
                   G.dev.hasUnifiedMemory ? "true" : "false", (unsigned long long)G.dev.maxBufferLength);
            return 0;
        }
        G.q = [G.dev newCommandQueue];
        if (probs.empty()) { fprintf(stderr, "usage: grind --problem P.json --hits hits.txt --seconds S [--queue Q --done D]\n"
                                              "       grind --bench S --problem P.json [--problem ...]\n       grind --info\n"); return 2; }
        if (bench <= 0 && probs.size() > 1) { fprintf(stderr, "one --problem per run (several only with --bench)\n"); return 2; }
        for (const std::string &pp : probs) {
            Problem P = load(pp);
            if (P.gate_bits < 1 || P.gate_bits > 32 || P.pre.empty()) { fprintf(stderr, "bad problem\n"); return 2; }
            if (!known_shape(P)) {
                fprintf(stderr, "no kernel instance for track %s (K=%d npts=%d nenc=%d H=%d t=%d)\n",
                        P.track.c_str(), P.K, P.npts, P.nenc, P.H, P.t);
                return 2;
            }
            RunOut r;
            int rc = bench > 0 ? grind(G, P, "/dev/null", bench, "", "", r)
                               : grind(G, P, hitsPath, seconds, queuePath, donePath, r);
            if (rc) return rc;
            if (bench > 0) {
                double tpz = (double)P.K * P.npts * P.nenc * P.H;
                double rate = r.steady_s > 0 ? r.steady_z * tpz / r.steady_s : 0;
                printf("@bench {\"track\": \"%s\", \"kind\": \"%s\", \"tries_per_z\": %.0f, \"zblocks\": %llu, "
                       "\"steady_s\": %.3f, \"tries_per_s\": %.0f, \"device\": \"%s\"}\n",
                       P.track.c_str(), P.kind.c_str(), tpz, (unsigned long long)r.zblocks, r.steady_s, rate,
                       G.dev.name.UTF8String);
                fflush(stdout);
            }
        }
    }
    return 0;
}
