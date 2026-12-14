// Copyright (c) 2025-2026 Pankaj KC. All rights reserved. Proprietary - see LICENSE.
// lpc3p.hpp - fast lossless audio codec for 16-bit PCM (1 or 2 channels), added in v18.48.
//
// Used for 16-bit WAV audio in Fast (-f), Balanced (-z0) and Max (-m), only where it is smaller. Built so that decoding is fast:
//   * per 4096-frame block: a stereo mode (L/R, L/S, R/S, M/S) and, per channel signal, a quantised LPC filter
//     (order 0..32, 32-bit wrap-around integer arithmetic, so every platform decodes the same bytes), or one bit
//     saying "same as the previous block". Filter history and scale state run on across blocks, so no warm-up
//     samples are stored;
//   * residual u (zigzag) is scaled by an adaptive shift kq taken from a running mean of u. The scaled value, or its
//     bit-length class when large, is rANS-coded with one static table per (channel slot, context); the low kq bits
//     go to a raw bit stream. Context = kq class x position of the running mean inside its octave (16 contexts);
//   * each channel slot has its own rANS stream and its own raw bit stream, and the decoder interleaves the two
//     slots sample by sample, so the CPU runs two independent dependency chains side by side;
//   * the LPC filter keeps the 8 newest samples in registers (no store-to-load stall) and does the older taps with
//     AVX2 when the CPU has it (runtime check), with an exact scalar fallback.
// The encoder analyses each block (integer window and autocorrelation, Levinson-Durbin in plain IEEE double with no
// fused operations, integer size estimates), so its output is the same on every platform; only the quantised
// integers are stored, and the decoder never uses floating point.
//
// Payload of one segment:
//   varint frames, u8 channels, varint headerBytes, header bit stream (block headers with run counts),
//   per channel slot: varint context mask, the used frequency tables, varint ransBytes, rANS words (two interleaved
//   states), varint rawBytes, raw bit stream.
#pragma once
#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <stdexcept>
#include <vector>
#if defined(__x86_64__) || defined(_M_X64)
#include <immintrin.h>
#define P3LPC_X86 1
#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
#define P3LPC_AVX2_FN inline                                   // MSVC: AVX2 intrinsics need no target attribute
#else
#define P3LPC_AVX2_FN __attribute__((target("avx2"))) inline
#endif
#endif
#if defined(__GNUC__)
#define P3LPC_UNLIKELY(x) __builtin_expect(!!(x), 0)
#else
#define P3LPC_UNLIKELY(x) (x)
#endif
#ifdef P3LPC_PROF
#include <chrono>
inline double g_prof[4];
#define P3LPC_T0 auto _t = std::chrono::steady_clock::now()
#define P3LPC_T1(k) { auto _n = std::chrono::steady_clock::now(); g_prof[k] += std::chrono::duration<double>(_n - _t).count(); _t = _n; }
#else
#define P3LPC_T0
#define P3LPC_T1(k)
#endif

namespace p3lpc {
using u8 = uint8_t; using u16 = uint16_t; using u32 = uint32_t; using u64 = uint64_t; using i32 = int32_t; using i64 = int64_t;

struct Error : std::runtime_error { using std::runtime_error::runtime_error; };

constexpr int kBlock = 4096;          // frames per block (the last block may be shorter)
constexpr int kMaxOrder = 32;         // longest LPC filter
constexpr int kHist = 40;             // history samples kept in front of each block signal (>= 36: the AVX2 filter reads lags 5..36)
static_assert(kHist >= 36 && kHist % 8 == 0, "the AVX2 filter reads up to 36 samples back");
constexpr int kDirect = 24;           // scaled values 0..23 are their own symbol; larger ones use a bit-length class
constexpr int kNsym = kDirect + 28;   // 24 direct symbols + classes for bit lengths 5..32
constexpr int kProbBits = 11, kProbScale = 1 << kProbBits;
constexpr int kCtx = 16;              // contexts per channel slot
constexpr u32 kRansL = 1u << 16;      // rANS lower bound; renormalisation reads one 16-bit word

// ---------------------------------------------------------------- small helpers
// Number of significant bits of v (0 for 0).
#if defined(_MSC_VER) && !defined(__clang__)
inline int bitlen(u32 v) { unsigned long i; return _BitScanReverse(&i, v) ? (int)i + 1 : 0; }
#else
inline int bitlen(u32 v) { return v ? 32 - __builtin_clz(v) : 0; }
#endif
// Append an unsigned LEB128 varint.
inline void put_var(std::vector<u8>& o, u64 v) { while (v >= 128) { o.push_back((u8)(v | 128)); v >>= 7; } o.push_back((u8)v); }
// Read an unsigned LEB128 varint; throws on truncation.
inline u64 get_var(const u8*& p, const u8* e) {
    u64 v = 0; for (int s = 0; s < 64; s += 7) { if (p >= e) throw Error("lpc: truncated"); u8 c = *p++; v |= (u64)(c & 127) << s; if (!(c & 128)) return v; }
    throw Error("lpc: bad varint");
}
inline u32 zig(i32 r) { return ((u32)r << 1) ^ (u32)(r >> 31); }          // signed -> unsigned (0,-1,1,-2 ...)
inline i32 unzig(u32 u) { return (i32)((u >> 1) ^ (0u - (u & 1u))); }       // inverse of zig
inline u32 rd16(const u8* p) { return (u32)p[0] | ((u32)p[1] << 8); }      // little-endian 16-bit word

// Adaptive scale state: a ~ 16 x running mean of u. The shift kq and the context of sample i come from the state
// after sample i-2 (lag b), so consecutive samples do not wait on each other in the decoder.
struct Scale {
    u32 a = 0, b = 0;
    // Shift kq (low kq bits of u go raw) and context 0..15, from one bit-length computation.
    inline void get(int& kq, int& cx) const {
        u32 m = b >> 2; int n = bitlen(m);
        kq = n > 4 ? n - 4 : 0;
        int kc = n > 4 ? 3 : (n > 2 ? n - 2 : 0);
        int frac = n >= 3 ? (int)((m >> (n - 3)) & 3) : (int)(m & 3);
        cx = kc * 4 + frac;
    }
    // Move the running mean towards u (u capped so a never overflows).
    inline void update(u32 u) { if (u > (1u << 24)) u = 1u << 24; b = a; a += u - (a >> 4); }
};

// ---------------------------------------------------------------- bit streams (LSB first)
struct BitW {
    std::vector<u8> o; u64 acc = 0; int n = 0;
    // Append the low b bits (0..32) of v.
    inline void put(u32 v, int b) { if (!b) return; acc |= (u64)v << n; n += b; while (n >= 8) { o.push_back((u8)acc); acc >>= 8; n -= 8; } }
    void flush() { if (n > 0) o.push_back((u8)acc); acc = 0; n = 0; }
};
struct BitR {
    const u8* p = nullptr; const u8* e = nullptr; u64 acc = 0; int n = 0;
    BitR() = default;
    BitR(const u8* b, const u8* en) : p(b), e(en) {}
    // Top up the bit buffer (to at least 56 bits while 8 or more bytes remain).
    inline void refill() {
        if (e - p >= 8) { u64 w; std::memcpy(&w, p, 8); acc |= w << n; p += (63 - n) >> 3; n |= 56; }
        else while (n <= 56 && p < e) { acc |= (u64)*p++ << n; n += 8; }
    }
    // Read b bits (0..32); throws when the stream runs out.
    inline u32 get(int b) {
        if (n < b) { refill(); if (n < b) throw Error("lpc: raw bits truncated"); }
        u32 v = (u32)(acc & ((1ull << b) - 1)); acc >>= b; n -= b; return v;
    }
};

// ---------------------------------------------------------------- rANS tables
// Normalise counts to kProbScale (every used symbol keeps freq >= 1).
inline void normalise(const u32* cnt, u16* f) {
    u64 tot = 0; for (int s = 0; s < kNsym; s++) tot += cnt[s];
    for (int s = 0; s < kNsym; s++) f[s] = 0;
    if (!tot) { f[0] = kProbScale; return; }
    int sum = 0, best = 0;
    for (int s = 0; s < kNsym; s++) if (cnt[s]) { u64 v = (u64)cnt[s] * kProbScale / tot; f[s] = (u16)(v ? v : 1); sum += f[s]; if (cnt[s] > cnt[best]) best = s; }
    while (sum > kProbScale) {                         // take from the largest entries that can spare it
        int m = -1; for (int s = 0; s < kNsym; s++) if (f[s] > 1 && (m < 0 || f[s] > f[m])) m = s;
        int d = std::min(sum - kProbScale, f[m] - 1); f[m] = (u16)(f[m] - d); sum -= d;
    }
    f[best] = (u16)(f[best] + (kProbScale - sum));
}
// Table on the wire: count of leading symbols that are listed, then their frequencies.
inline void write_table(std::vector<u8>& o, const u16* f) {
    int last = kNsym; while (last > 0 && !f[last - 1]) last--;
    put_var(o, (u64)last);
    for (int s = 0; s < last; s++) put_var(o, f[s]);
}
// Decoder tables of one channel slot: slot -> symbol, and per symbol (frequency, start) packed in one u32.
struct DecTables {
    u8 sym[kCtx][kProbScale];
    u32 fs[kCtx][kNsym];      // freq | start << 16
};
// Read the table of context cx; the frequencies must add up to exactly kProbScale.
inline void read_table(const u8*& p, const u8* e, DecTables& t, int cx) {
    u64 last = get_var(p, e); if (last > (u64)kNsym || last == 0) throw Error("lpc: bad table");
    u32 c = 0;
    for (int s = 0; s < kNsym; s++) {
        u64 v = (u64)s < last ? get_var(p, e) : 0; if (v > (u64)kProbScale - c) throw Error("lpc: bad table");
        t.fs[cx][s] = (u32)v | (c << 16);
        std::memset(t.sym[cx] + c, s, (size_t)v); c += (u32)v;
    }
    if (c != (u32)kProbScale) throw Error("lpc: bad table");
}

// ---------------------------------------------------------------- LPC prediction (exact integer, wrap-around)
// pred(n) = (sum_j c[j] * x[n-1-j]) >> shift, summed in 32-bit unsigned wrap-around arithmetic.
inline i32 pred_ref(const i32* c, int order, const i32* x, int shift) {      // x points at the sample being predicted
    u32 s = 0; for (int j = 0; j < order; j++) s += (u32)c[j] * (u32)x[-1 - j];
    return (i32)s >> shift;
}
// Rebuild n samples of a signal from residuals r. x points at the first output sample; x[-kHist..-1] is history.
// Scalar version: the 8 newest samples live in registers, older taps (lags 9..order) come from memory.
template <int NV>
inline void restore_scalar(const i32* c, i32* x, const i32* r, int n, int shift, int order) {
    const u32 c0 = (u32)c[0], c1 = (u32)c[1], c2 = (u32)c[2], c3 = (u32)c[3], c4 = (u32)c[4], c5 = (u32)c[5], c6 = (u32)c[6], c7 = (u32)c[7];
    u32 x1 = (u32)x[-1], x2 = (u32)x[-2], x3 = (u32)x[-3], x4 = (u32)x[-4], x5 = (u32)x[-5], x6 = (u32)x[-6], x7 = (u32)x[-7], x8 = (u32)x[-8];
    for (int i = 0; i < n; i++) {
        u32 s = 0;
        if (NV) for (int j = 8; j < order; j++) s += (u32)c[j] * (u32)x[i - 1 - j];
        s += c7 * x8 + c6 * x7 + c5 * x6 + c4 * x5 + c3 * x4 + c2 * x3 + c1 * x2 + c0 * x1;
        u32 v = (u32)r[i] + (u32)((i32)s >> shift);
        x[i] = (i32)v; x8 = x7; x7 = x6; x6 = x5; x5 = x4; x4 = x3; x3 = x2; x2 = x1; x1 = v;
    }
}
#ifdef P3LPC_X86
template <int NV>
P3LPC_AVX2_FN void restore_avx2(const i32* c, i32* x, const i32* r, int n, int shift) {
    // the 4 newest samples live in registers; lags 5 .. 4 + 8*NV come from memory (stored >= 5 samples ago: no
    // store-to-load stall; measured: 4 is faster than 8 or 2 register taps). cr is reversed: lane l of vector v
    // multiplies x[i - 4 - 8*NV + 8*v + l].
    alignas(32) i32 cr[32] = {};
    for (int j = 4; j < 4 + 8 * NV && j < kMaxOrder; j++) cr[8 * NV - 1 - (j - 4)] = c[j];
    __m256i v0 = _mm256_load_si256((const __m256i*)cr), v1 = _mm256_load_si256((const __m256i*)(cr + 8)), v2 = _mm256_load_si256((const __m256i*)(cr + 16)), v3 = _mm256_load_si256((const __m256i*)(cr + 24));
    const u32 c0 = (u32)c[0], c1 = (u32)c[1], c2 = (u32)c[2], c3 = (u32)c[3];
    u32 x1 = (u32)x[-1], x2 = (u32)x[-2], x3 = (u32)x[-3], x4 = (u32)x[-4];
    for (int i = 0; i < n; i++) {
        const i32* h = x + i - 4 - 8 * NV;
        __m256i acc = _mm256_mullo_epi32(v0, _mm256_loadu_si256((const __m256i*)h));
        if (NV > 1) acc = _mm256_add_epi32(acc, _mm256_mullo_epi32(v1, _mm256_loadu_si256((const __m256i*)(h + 8))));
        if (NV > 2) acc = _mm256_add_epi32(acc, _mm256_mullo_epi32(v2, _mm256_loadu_si256((const __m256i*)(h + 16))));
        if (NV > 3) acc = _mm256_add_epi32(acc, _mm256_mullo_epi32(v3, _mm256_loadu_si256((const __m256i*)(h + 24))));
        __m128i q = _mm_add_epi32(_mm256_castsi256_si128(acc), _mm256_extracti128_si256(acc, 1));
        q = _mm_add_epi32(q, _mm_shuffle_epi32(q, 0x4E)); q = _mm_add_epi32(q, _mm_shuffle_epi32(q, 0xB1));
        u32 s = (u32)_mm_cvtsi128_si32(q);
        s += c3 * x4 + c2 * x3 + c1 * x2 + c0 * x1;
        u32 v = (u32)r[i] + (u32)((i32)s >> shift);
        x[i] = (i32)v; x4 = x3; x3 = x2; x2 = x1; x1 = v;
    }
}
#if defined(_MSC_VER) && !defined(__clang__)
inline bool have_avx2() {                                      // CPUID leaf 7 AVX2 bit + OS saves the YMM registers
    static const bool v = [] { int r[4]; __cpuid(r, 0); if (r[0] < 7) return false; __cpuid(r, 1); if (!(r[2] & (1 << 27)) || !(r[2] & (1 << 28))) return false;
                               if ((_xgetbv(0) & 6) != 6) return false; __cpuidex(r, 7, 0); return (r[1] & (1 << 5)) != 0; }();
    return v;
}
#else
inline bool have_avx2() { static const bool v = __builtin_cpu_supports("avx2"); return v; }
#endif
#endif
// c: coefficients by lag (c[j] for lag j+1), zero-padded to kMaxOrder.
inline void restore(const i32* c, int order, i32* x, const i32* r, int n, int shift) {
    if (order == 0) { std::memcpy(x, r, (size_t)n * sizeof(i32)); return; }
#if defined(P3LPC_X86) && !defined(P3LPC_NO_AVX2)       // P3LPC_NO_AVX2: test switch for the scalar path
    if (order > 4 && have_avx2()) {                    // AVX2 path: 1..4 vectors of taps from lag 5 on
        int v4 = (order - 4 + 7) >> 3; if (v4 == 1) restore_avx2<1>(c, x, r, n, shift); else if (v4 == 2) restore_avx2<2>(c, x, r, n, shift); else if (v4 == 3) restore_avx2<3>(c, x, r, n, shift); else restore_avx2<4>(c, x, r, n, shift); return; }
#endif
    if (order > 8) restore_scalar<1>(c, x, r, n, shift, order); else restore_scalar<0>(c, x, r, n, shift, order);
}

// ---------------------------------------------------------------- stereo modes
// signals: 0 L/R, 1 L/S, 2 R/S, 3 M/S   (S = L - R, M = (L + R) >> 1)
inline void make_signals(int mode, const i32* L, const i32* R, i32* a, i32* b, int n) {
    for (int i = 0; i < n; i++) {
        i32 l = L[i], r = R[i], s = l - r;
        switch (mode) { case 0: a[i] = l; b[i] = r; break; case 1: a[i] = l; b[i] = s; break; case 2: a[i] = r; b[i] = s; break; default: a[i] = (l + r) >> 1; b[i] = s; }
    }
}
// Rebuild L/R from the two block signals of a stereo mode and write them as interleaved 16-bit PCM.
inline void unmake_store(int mode, const i32* a, const i32* b, i32* L, i32* R, u8* o, int n) {
    for (int i = 0; i < n; i++) {
        u32 x = (u32)a[i], y = (u32)b[i], l, r;
        switch (mode) {
            case 0: l = x; r = y; break;
            case 1: l = x; r = x - y; break;
            case 2: r = x; l = x + y; break;
            default: { u32 sum = (x << 1) + (y & 1u); l = (u32)((i32)(sum + y) >> 1); r = (u32)((i32)(sum - y) >> 1); }
        }
        L[i] = (int16_t)l; R[i] = (int16_t)r;           // history = the PCM actually written (keeps M/S sums in range)
        o[4 * i] = (u8)l; o[4 * i + 1] = (u8)(l >> 8); o[4 * i + 2] = (u8)r; o[4 * i + 3] = (u8)(r >> 8);
    }
}

// ---------------------------------------------------------------- encoder analysis (encoder only)
// Determinism: the same input must give the same bytes on every OS, CPU and compiler (FORMAT.md section 5). So the
// window and the autocorrelation are integer; Levinson-Durbin uses only IEEE double +, -, *, / with every product
// rounded on its own (fmul: no fused multiply-add, whatever the compiler's contraction setting); size estimates
// and all comparisons are integer (fixed-point log2). No libm function feeds a decision.
struct Filter { int order = 0, shift = 0, prec = 15; i32 c[kMaxOrder] = {}; };

// a * b rounded to double (a volatile store stops the compiler from fusing it into a following add).
inline double fmul(double a, double b) { volatile double t = a * b; return t; }
// log2(x) in Q16, bit-exact integer (x = 0 or 1 -> 0).
inline i64 log2_q16(u64 x) {
    if (x <= 1) return 0;
    int e = 63; while (!(x >> e)) e--;
    u64 m = e >= 31 ? x >> (e - 31) : x << (31 - e);      // mantissa in [2^31, 2^32)
    i64 r = (i64)e << 16;
    for (int i = 15; i >= 0; i--) { m = (m * m) >> 31; if (m >= ((u64)1 << 32)) { m >>= 1; r |= (i64)1 << i; } }
    return r;
}
// Tukey-like window in Q15: flat middle, smoothstep (3t^2 - 2t^3) tapers over the outer quarters. Integer only.
inline const std::vector<i32>& window(int n) {
    static thread_local std::vector<i32> w; static thread_local int wn = -1;
    if (wn == n) return w;
    w.assign((size_t)n, 32768); const int np = n / 4;
    for (int i = 0; i < np; i++) {
        i64 t = ((i64)(2 * i + 1) << 15) / (2 * (i64)np);         // (i + 0.5) / np in Q15
        i64 v = (3 * t * t * 32768 - 2 * t * t * t) >> 30;        // 3t^2 - 2t^3 in Q15
        w[(size_t)i] = w[(size_t)(n - 1 - i)] = (i32)v;
    }
    wn = n; return w;
}
// Autocorrelation (lags 0..maxLag) of the windowed block, exact in 64-bit integers (|sum| < 2^47).
inline void autocorr(const i32* x, int n, int maxLag, double* ac) {
    static thread_local std::vector<i64> xw; xw.resize((size_t)n);
    const std::vector<i32>& w = window(n);
    for (int i = 0; i < n; i++) xw[(size_t)i] = ((i64)x[i] * w[(size_t)i]) >> 15;
    for (int l = 0; l <= maxLag; l++) { i64 s = 0; for (int i = l; i < n; i++) s += xw[(size_t)i] * xw[(size_t)(i - l)]; ac[l] = (double)s; }
}
// Levinson-Durbin: predictor coefficients lpc[o-1][0..o) for every order o = 1..returned, and the error per order.
inline int levinson(const double* ac, int maxOrder, double lpc[][kMaxOrder], double* err) {
    double a[kMaxOrder + 1] = {}, tmp[kMaxOrder + 1]; double e = ac[0]; err[0] = e;
    if (e <= 0) return 0;
    int o = 0;
    for (; o < maxOrder; o++) {
        double k = -ac[o + 1]; for (int j = 0; j < o; j++) k = k - fmul(a[j + 1], ac[o - j]);
        k = k / e; if (!(k > -1.0 && k < 1.0)) break;
        for (int j = 0; j <= o; j++) tmp[j] = a[j];
        a[o + 1] = k; for (int j = 1; j <= o; j++) a[j] = tmp[j] + fmul(k, tmp[o + 1 - j]);
        e = fmul(e, 1.0 - fmul(k, k)); if (e < 1e-9) e = 1e-9; err[o + 1] = e;
        for (int j = 0; j <= o; j++) lpc[o][j] = -a[j + 1];   // x[n] ~ sum_j lpc[j] * x[n-1-j]
    }
    return o;
}
// Quantise coefficients to prec signed bits with error feedback; false if they cannot be represented.
// (frexp and lround are exact operations; lp * 2^shift is exact.)
inline bool quantise(const double* lp, int order, int prec, Filter& f) {
    double cmax = 0; for (int j = 0; j < order; j++) cmax = std::max(cmax, std::fabs(lp[j]));
    if (cmax <= 0) return false;
    int lg; std::frexp(cmax, &lg);
    int shift = prec - 1 - lg; if (shift > 20) shift = 20; if (shift < 0) return false;
    const long lim = (1L << (prec - 1)) - 1; double e = 0;
    f = Filter(); f.order = order; f.shift = shift; f.prec = prec;
    for (int j = 0; j < order; j++) {
        e = e + std::ldexp(lp[j], shift); long q = std::lround(e);
        q = std::min<long>(std::max<long>(q, -lim - 1), lim);
        f.c[j] = (i32)q; e = e - (double)q;
    }
    return true;
}
// Residuals of signal x (history in front) with filter f, exactly as the decoder will rebuild them.
inline void residuals(const Filter& f, const i32* x, int n, i32* r) {
    for (int i = 0; i < n; i++) r[i] = (i32)((u32)x[i] - (u32)(f.order ? pred_ref(f.c, f.order, x + i, f.shift) : 0));
}
// Rough coded size of a residual block under the adaptive-shift model, in 1/100 bit (integer).
inline i64 est_bits(const i32* r, int n, Scale s) {
    i64 bits = 0;
    for (int i = 0; i < n; i++) { u32 u = zig(r[i]); int k, cx; s.get(k, cx); u32 v = u >> k; bits += 100 * k + (v < (u32)kDirect ? 100 + 55 * (i64)v : 200 * (i64)bitlen(v)); s.update(u); }
    return bits;
}
// Levinson analysis of one block signal: coefficients per order and the order with the lowest estimated size.
// Estimate (Q16 bits): n/2 * log2(error energy) + 15 bits per coefficient.
struct Analysis { double lpc[kMaxOrder][kMaxOrder]; int order = 0; i64 est = 0; };
inline void analyse(const i32* x, int n, Analysis& A) {
    A.order = 0; A.est = 0;
    if (n < 64) return;
    double ac[kMaxOrder + 1], err[kMaxOrder + 1];
    autocorr(x, n, kMaxOrder, ac);
    if (ac[0] <= 0) { A.est = INT64_MIN / 4; return; }                // digital silence: costs nothing
    double a0 = ac[0]; ac[0] = a0 + fmul(a0, 1e-9);
    int maxo = levinson(ac, kMaxOrder, A.lpc, err);
    auto bits = [n](double e) { return (i64)n * log2_q16(e < 1.0 ? 1u : (u64)e) / 2; };
    A.est = bits(ac[0]);                                                // order 0
    for (int o = 1; o <= maxo; o++) { i64 e = bits(err[o]) + ((i64)o * 15 << 16); if (e < A.est) { A.est = e; A.order = o; } }
}
// Best filter for one block signal (x has kHist history samples in front) given its analysis: order 0, or the
// estimated best order at 12- or 15-bit precision, by exact trial. Its residuals are left in r.
inline Filter choose_filter(const i32* x, int n, const Analysis& A, const Scale& sc, std::vector<i32>& r) {
    Filter best; r.resize((size_t)n);
    residuals(best, x, n, r.data()); i64 bestBits = est_bits(r.data(), n, sc) + 600;
    if (A.order == 0) return best;
    static thread_local std::vector<i32> tr; tr.resize((size_t)n);
    for (int prec : {12, 15}) {
        Filter f; if (!quantise(A.lpc[A.order - 1], A.order, prec, f)) continue;
        residuals(f, x, n, tr.data());
        i64 b = est_bits(tr.data(), n, sc) + 100 * (15 + (i64)f.order * prec);
        if (b < bestBits) { bestBits = b; best = f; r.swap(tr); tr.resize((size_t)n); }
    }
    return best;
}

// ---------------------------------------------------------------- segment encoder
struct EncSlot { std::vector<u16> syms; std::vector<u8> ctx; BitW raw; u32 cnt[kCtx][kNsym] = {}; };

// Block header of one signal: order (6), then precision-1 (4), shift (5) and the coefficients.
inline void header_filter(BitW& hb, const Filter& f) {
    hb.put((u32)f.order, 6);
    if (f.order) { hb.put((u32)f.prec - 1, 4); hb.put((u32)f.shift, 5); for (int j = 0; j < f.order; j++) hb.put((u32)f.c[j] & ((1u << f.prec) - 1), f.prec); }
}
// Elias gamma code of v >= 1: (bit length - 1) zero bits, then v's bits from the top (as a value, LSB-first stream).
inline void put_gamma(BitW& b, u32 v) { int n = bitlen(v); b.put(0, n - 1); b.put(1, 1); b.put(v & ((1u << (n - 1)) - 1), n - 1); }
inline u32 get_gamma(BitR& b) { int z = 0; while (!b.get(1)) if (++z > 31) throw Error("lpc: bad run"); return (1u << z) | b.get(z); }
// rANS-code a slot's symbols (encoded backwards, written as 16-bit words, decoded forwards).
inline void rans_encode(const std::vector<u16>& syms, const std::vector<u8>& ctx, const u16 (*freq)[kNsym], const u16 (*start)[kNsym], std::vector<u8>& out) {
    std::vector<u16> rev; rev.reserve(syms.size() / 4 + 16); u32 xs[2] = {kRansL, kRansL};
    for (size_t i = syms.size(); i-- > 0;) {                                       // two interleaved states: sample i uses state i & 1
        u32& x = xs[i & 1]; u32 f = freq[ctx[i]][syms[i]], st = start[ctx[i]][syms[i]];
        if ((u64)x >= ((u64)f << (32 - kProbBits))) { rev.push_back((u16)x); x >>= 16; }   // keeps x < 2^32 after coding
        x = ((x / f) << kProbBits) + (x % f) + st;
    }
    for (int k = 1; k >= 0; k--) { rev.push_back((u16)xs[k]); rev.push_back((u16)(xs[k] >> 16)); }   // decoder reads state 0 first
    for (size_t i = rev.size(); i-- > 0;) { out.push_back((u8)rev[i]); out.push_back((u8)(rev[i] >> 8)); }
    out.push_back(0); out.push_back(0);                                             // padding: lets the decoder read a word ahead
}
// Encode n frames of interleaved 16-bit little-endian PCM (nch = 1 or 2).
inline void encode(const u8* pcm, size_t frames, int nch, std::vector<u8>& out) {
    if (nch != 1 && nch != 2) throw Error("lpc: channels");
    const size_t N = frames;
    std::vector<i32> ch[2]; for (int c = 0; c < nch; c++) ch[c].assign(N + kHist, 0);
    for (size_t i = 0; i < N; i++) for (int c = 0; c < nch; c++) { const u8* q = pcm + (i * nch + c) * 2; ch[c][kHist + i] = (int16_t)(q[0] | q[1] << 8); }
    BitW hb; std::unique_ptr<EncSlot> slot[2]; Scale sc[2];
    for (int c = 0; c < nch; c++) slot[c].reset(new EncSlot());
    std::vector<i32> sig[4], res[4];                     // stereo: L, R, S, M signals of the block (history in front)
    for (int m = 0; m < 4; m++) sig[m].resize(kHist + kBlock);
    int prevMode = 0; Filter prevF[2]; u32 run = 0;
    std::unique_ptr<Analysis> an[4]; for (int m = 0; m < 4; m++) an[m].reset(new Analysis());
    for (size_t b0 = 0; b0 < N; b0 += kBlock) {
        const int n = (int)std::min<size_t>(kBlock, N - b0);
        int mode = 0; Filter fl[2]; const i32* rr[2] = {nullptr, nullptr};
        if (nch == 2) {                                   // analyse L, R, S, M; the pair with the lowest estimate wins
            make_signals(1, &ch[0][b0], &ch[1][b0], sig[0].data(), sig[2].data(), kHist + n);    // L, S
            make_signals(3, &ch[0][b0], &ch[1][b0], sig[3].data(), sig[2].data(), kHist + n);    // M, S
            make_signals(2, &ch[0][b0], &ch[1][b0], sig[1].data(), sig[2].data(), kHist + n);    // R, S
            for (int s = 0; s < 4; s++) analyse(sig[s].data() + kHist, n, *an[s]);
            static const int pa[4] = {0, 0, 1, 3}, pb[4] = {1, 2, 2, 2};    // mode -> (first, second) signal
            i64 best = INT64_MAX;
            for (int m = 0; m < 4; m++) if (an[pa[m]]->est + an[pb[m]]->est < best) { best = an[pa[m]]->est + an[pb[m]]->est; mode = m; }
            fl[0] = choose_filter(sig[pa[mode]].data() + kHist, n, *an[pa[mode]], sc[0], res[0]);
            fl[1] = choose_filter(sig[pb[mode]].data() + kHist, n, *an[pb[mode]], sc[1], res[1]);
            rr[0] = res[0].data(); rr[1] = res[1].data();
        } else {
            analyse(&ch[0][b0 + kHist], n, *an[0]); fl[0] = choose_filter(&ch[0][b0 + kHist], n, *an[0], sc[0], res[0]); rr[0] = res[0].data();
        }
        // block headers: (stereo mode, one filter per signal, Elias-gamma count of following blocks that reuse them)
        bool same = b0 > 0 && mode == prevMode;
        for (int c = 0; c < nch && same; c++) same = fl[c].order == prevF[c].order && fl[c].shift == prevF[c].shift && fl[c].prec == prevF[c].prec && std::equal(fl[c].c, fl[c].c + fl[c].order, prevF[c].c);
        if (same) run++;
        else {
            if (b0 > 0) put_gamma(hb, run + 1);
            hb.put((u32)mode, 2); for (int c = 0; c < nch; c++) header_filter(hb, fl[c]);
            run = 0;
        }
        prevMode = mode; prevF[0] = fl[0]; prevF[1] = fl[1];
        for (int c = 0; c < nch; c++) {
            EncSlot& s = *slot[c];
            for (int i = 0; i < n; i++) {
                u32 u = zig(rr[c][i]); int k, cx; sc[c].get(k, cx); u32 v = u >> k; u16 sym;
                if (v < (u32)kDirect) sym = (u16)v; else { int nb = bitlen(v); sym = (u16)(kDirect + nb - 5); s.raw.put(v & ((1u << (nb - 1)) - 1), nb - 1); }
                s.syms.push_back(sym); s.ctx.push_back((u8)cx); s.cnt[cx][sym]++;
                s.raw.put(u & ((1u << k) - 1), k);
                sc[c].update(u);
            }
        }
    }
    if (N) put_gamma(hb, run + 1);
    hb.flush();
    put_var(out, N); out.push_back((u8)nch); put_var(out, hb.o.size()); out.insert(out.end(), hb.o.begin(), hb.o.end());
    for (int c = 0; c < nch; c++) {
        EncSlot& s = *slot[c]; s.raw.flush();
        u16 freq[kCtx][kNsym], start[kCtx][kNsym];
        u32 used = 0; for (int x = 0; x < kCtx; x++) for (int y = 0; y < kNsym; y++) if (s.cnt[x][y]) { used |= 1u << x; break; }
        put_var(out, used);                                 // only contexts that occur carry a table
        for (int x = 0; x < kCtx; x++) {
            normalise(s.cnt[x], freq[x]); if (used >> x & 1) write_table(out, freq[x]);
            u16 c0 = 0; for (int y = 0; y < kNsym; y++) { start[x][y] = c0; c0 = (u16)(c0 + freq[x][y]); }
        }
        std::vector<u8> rb; rans_encode(s.syms, s.ctx, freq, start, rb);
        put_var(out, rb.size()); out.insert(out.end(), rb.begin(), rb.end());
        put_var(out, s.raw.o.size()); out.insert(out.end(), s.raw.o.begin(), s.raw.o.end());
    }
}

// ---------------------------------------------------------------- decoder
struct DecSlot {
    DecTables t; const u8* rp = nullptr; const u8* re = nullptr; u32 xs[2] = {0, 0}; BitR raw; Scale sc;
    // Decode one residual with rANS state x (checked path, used near the end of the streams).
    inline i32 next(u32& x) {
        int k, cx; sc.get(k, cx);
        u32 slotv = x & (kProbScale - 1); u32 sym = t.sym[cx][slotv], fs = t.fs[cx][sym];
        x = (fs & 0xFFFF) * (x >> kProbBits) + slotv - (fs >> 16);
        if (x < kRansL) { if (re - rp < 2) throw Error("lpc: rANS truncated"); x = (x << 16) | rd16(rp); rp += 2; }
        u32 v = sym;
        if (sym >= (u32)kDirect) {                          // large value: its low bits are raw
            int nb = (int)sym - kDirect + 5; v = (1u << (nb - 1)) | raw.get(nb - 1);
            if (k && v > (0xFFFFFFFFu >> k)) throw Error("lpc: bad residual");
        }
        u32 u = (v << k) | raw.get(k);
        sc.update(u); return unzig(u);
    }
};
// Working copy of one slot's decoder state, kept in local variables while a block decodes (the residual stores
// could otherwise alias the state and force a reload after every sample).
struct FastSt { u32 a, b, x0, x1; const u8* rp; u64 acc; int n; const u8* bp; const DecTables* t; };
#if defined(__GNUC__)
#define P3LPC_INLINE inline __attribute__((always_inline))
#else
#define P3LPC_INLINE inline
#endif
// One residual on the fast path (checked by the caller: >= 2 rANS bytes and >= 8 raw bytes readable per sample).
// Large values (bit-length class symbols) return false so that the caller can use the checked slow path.
P3LPC_INLINE i32 fast_step(FastSt& s, u32& x) {
    u32 m = s.b >> 2; int nb = bitlen(m);
    int k = nb > 4 ? nb - 4 : 0, kc = nb > 4 ? 3 : (nb > 2 ? nb - 2 : 0);
    int frac = nb >= 3 ? (int)((m >> (nb - 3)) & 3) : (int)(m & 3), cx = kc * 4 + frac;
    u32 slotv = x & (kProbScale - 1); u32 sym = s.t->sym[cx][slotv], fs = s.t->fs[cx][sym];
    x = (fs & 0xFFFF) * (x >> kProbBits) + slotv - (fs >> 16);
    { u32 w = rd16(s.rp); bool need = x < kRansL; x = need ? (x << 16) | w : x; s.rp += need ? 2 : 0; }
    { u64 w; std::memcpy(&w, s.bp, 8); s.acc |= w << s.n; s.bp += (63 - s.n) >> 3; s.n |= 56; }        // branch-free refill
    u32 v = sym;
    if (P3LPC_UNLIKELY(sym >= (u32)kDirect)) {      // large value: its low bits are raw (<= 31 bits, refill first)
        int nbits = (int)sym - kDirect + 4; v = (1u << nbits) | (u32)(s.acc & ((1ull << nbits) - 1)); s.acc >>= nbits; s.n -= nbits;
        { u64 w; std::memcpy(&w, s.bp, 8); s.acc |= w << s.n; s.bp += (63 - s.n) >> 3; s.n |= 56; }
        if (k && v > (0xFFFFFFFFu >> k)) throw Error("lpc: bad residual");
    }
    u32 u = (v << k) | (u32)(s.acc & ((1ull << k) - 1)); s.acc >>= k; s.n -= k;
    u32 uc = u > (1u << 24) ? (1u << 24) : u; s.b = s.a; s.a += uc - (s.a >> 4);
    return unzig(u);
}
inline FastSt load_st(const DecSlot& d) { return FastSt{d.sc.a, d.sc.b, d.xs[0], d.xs[1], d.rp, d.raw.acc, d.raw.n, d.raw.p, &d.t}; }
inline void store_st(DecSlot& d, const FastSt& s) { d.sc.a = s.a; d.sc.b = s.b; d.xs[0] = s.x0; d.xs[1] = s.x1; d.rp = s.rp; d.raw.acc = s.acc; d.raw.n = s.n; d.raw.p = s.bp; }

// Decode n residuals of one slot, or of two slots sample by sample (independent dependency chains).
inline void residuals_dec(DecSlot* s0, i32* r0, DecSlot* s1, i32* r1, int n) {
    // fast path: enough rANS bytes for a word per sample, and >= 8 raw bytes left after the worst case per sample
    // (23 + 31 bits = 7 bytes), so the branch-free reads stay inside the payload
    auto ok = [n](const DecSlot* s) { return s->re - s->rp >= 2 * (ptrdiff_t)n + 2 && s->raw.e - s->raw.p >= 7 * (ptrdiff_t)n + 8; };
    const bool fast = ok(s0) && (!s1 || ok(s1));
    int i = 0;
    // samples are taken in pairs (even sample: rANS state 0, odd sample: state 1)
    if (fast && s1) {
        FastSt a = load_st(*s0), b = load_st(*s1);
        int j = 0;
        for (; i + 1 < n; i += 2) { r0[i] = fast_step(a, a.x0); r0[i + 1] = fast_step(a, a.x1); }
        for (; j + 1 < n; j += 2) { r1[j] = fast_step(b, b.x0); r1[j + 1] = fast_step(b, b.x1); }
        store_st(*s0, a); store_st(*s1, b);
    } else if (fast) {
        FastSt a = load_st(*s0);
        for (; i + 1 < n; i += 2) { r0[i] = fast_step(a, a.x0); r0[i + 1] = fast_step(a, a.x1); }
        store_st(*s0, a);
    }
    for (; i < n; i++) { r0[i] = s0->next(s0->xs[i & 1]); if (s1) r1[i] = s1->next(s1->xs[i & 1]); }
}

// Decode a segment payload into interleaved 16-bit PCM (frames x nch).
inline void decode(const u8* p, size_t plen, u8* pcm, size_t frames, int nch) {
    const u8* e = p + plen;
    if (get_var(p, e) != frames || p >= e || *p++ != (u8)nch || (nch != 1 && nch != 2)) throw Error("lpc: header mismatch");
    u64 hl = get_var(p, e); if ((u64)(e - p) < hl) throw Error("lpc: truncated");
    BitR hb(p, p + hl); p += hl;
    std::unique_ptr<DecSlot> slot[2];
    for (int c = 0; c < nch; c++) {
        slot[c].reset(new DecSlot()); DecSlot& s = *slot[c];
        u64 used = get_var(p, e); if (used >> kCtx) throw Error("lpc: bad table mask");
        for (int x = 0; x < kCtx; x++) {
            if (used >> x & 1) read_table(p, e, s.t, x);
            else { std::memset(s.t.sym[x], 0, kProbScale); s.t.fs[x][0] = kProbScale; for (int y = 1; y < kNsym; y++) s.t.fs[x][y] = (u32)kProbScale << 16; }   // never used: any valid table
        }
        u64 rl = get_var(p, e); if ((u64)(e - p) < rl || rl < 10) throw Error("lpc: truncated");
        s.xs[0] = (rd16(p) << 16) | rd16(p + 2); s.xs[1] = (rd16(p + 4) << 16) | rd16(p + 6); s.rp = p + 8; s.re = p + rl; p += rl;
        u64 wl = get_var(p, e); if ((u64)(e - p) < wl) throw Error("lpc: truncated");
        s.raw = BitR(p, p + wl); p += wl;
    }
    std::vector<i32> sg[2], rs[2]; for (int c = 0; c < 2; c++) { sg[c].assign(kHist + kBlock, 0); rs[c].resize(kBlock); }
    std::vector<i32> L(kHist, 0), R(kHist, 0), Lb(kHist + kBlock), Rb(kHist + kBlock);   // last kHist decoded L/R frames
    i32 cf[2][kMaxOrder] = {}; int ord[2] = {0, 0}, sh[2] = {0, 0}, mode = 0; u32 run = 0;
    for (size_t b0 = 0; b0 < frames; b0 += kBlock) {
        const int n = (int)std::min<size_t>(kBlock, frames - b0);
        if (run) run--;                                                     // same mode and filters as the previous block
        else {
            mode = (int)hb.get(2); if (nch == 1 && mode) throw Error("lpc: bad mode");
            for (int c = 0; c < nch; c++) {
                int order = (int)hb.get(6); if (order > kMaxOrder) throw Error("lpc: bad order");
                std::memset(cf[c], 0, sizeof cf[c]); ord[c] = order; sh[c] = 0;
                if (order) {
                    int prec = (int)hb.get(4) + 1; sh[c] = (int)hb.get(5); if (prec < 2) throw Error("lpc: bad precision");
                    for (int j = 0; j < order; j++) { u32 v = hb.get(prec); cf[c][j] = (i32)(v << (32 - prec)) >> (32 - prec); }
                }
            }
            run = get_gamma(hb) - 1;
        }
        P3LPC_T0;
        if (nch == 2) {
            make_signals(mode, L.data(), R.data(), sg[0].data(), sg[1].data(), kHist);      // history in this block's signal space
            residuals_dec(slot[0].get(), rs[0].data(), slot[1].get(), rs[1].data(), n); P3LPC_T1(0);
            restore(cf[0], ord[0], sg[0].data() + kHist, rs[0].data(), n, sh[0]);
            restore(cf[1], ord[1], sg[1].data() + kHist, rs[1].data(), n, sh[1]); P3LPC_T1(1);
            std::memcpy(Lb.data(), L.data(), kHist * sizeof(i32)); std::memcpy(Rb.data(), R.data(), kHist * sizeof(i32));
            unmake_store(mode, sg[0].data() + kHist, sg[1].data() + kHist, Lb.data() + kHist, Rb.data() + kHist, pcm + b0 * 4, n);
            std::memcpy(L.data(), Lb.data() + n, kHist * sizeof(i32)); std::memcpy(R.data(), Rb.data() + n, kHist * sizeof(i32)); P3LPC_T1(2);
        } else {
            std::memcpy(sg[0].data(), L.data(), kHist * sizeof(i32));
            residuals_dec(slot[0].get(), rs[0].data(), nullptr, nullptr, n); P3LPC_T1(0);
            restore(cf[0], ord[0], sg[0].data() + kHist, rs[0].data(), n, sh[0]); P3LPC_T1(1);
            u8* o = pcm + b0 * 2;
            for (int i = 0; i < n; i++) { u32 l = (u32)sg[0][(size_t)(kHist + i)]; o[2 * i] = (u8)l; o[2 * i + 1] = (u8)(l >> 8); }
            std::memcpy(L.data(), sg[0].data() + n, kHist * sizeof(i32)); P3LPC_T1(2);
        }
    }
}
}  // namespace p3lpc
