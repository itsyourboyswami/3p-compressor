// Copyright (c) 2025-2026 Pankaj KC. All rights reserved. Proprietary - see LICENSE.
// turbo3p.hpp - 3P "Turbo" mode: GB/s-class LZ + Huffman codec (header-only, C++17)
//
// ASSEMBLER: new code - not from sources. The existing 3P fast mode (namespace p3::fast: 4-way hashed LZ77 + rANS with
// order-1 contexts, after dedup/detection passes) tops out near 9 MB/s, so Turbo is a separate, speed-first codec.
// Ideas kept from 3P fast mode: split the LZ output into separate byte streams (literals / tokens / offset bytes /
// extras) and entropy-code each stream on its own.
//
// Layout
//   file   := "P3T" chunkLog(1) varint(total) { mode(1) [varint(len) if mode=1] chunk }*
//   chunk  := raw bytes (mode 0)  |  lz (mode 1): varint(nseq) stream*6 (lits, toks, offLo, offMid, offHi, extra)
//   stream := varint(n) kind(0=raw,1=huffman,2=one symbol) payload
//   token  := [7..5] literal run (7 = +varint)  [4] repeat-offset flag  [3..0] match length-4 (15 = +varint)
// Chunks are independent (window = chunk), so they compress and decompress in parallel.
#pragma once
#include <algorithm>
#include <array>
#include <atomic>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <string>
#include <stdexcept>
#if !(defined(__MINGW32__) && !defined(_GLIBCXX_HAS_GTHREADS))
#include <thread>
#endif
#include <vector>
#include <unordered_map>
// MSVC: compiler intrinsics must be declared at global scope (the includes further down sit inside namespaces
// and are no-ops once these have run). Without this, __cpuid / __cpuidex are hidden inside a namespace.
#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
#include <immintrin.h>
#endif

namespace p3turbo {
typedef uint8_t u8; typedef uint16_t u16; typedef uint32_t u32; typedef uint64_t u64;

#ifndef P3T_CHUNK_LOG
#define P3T_CHUNK_LOG 20
#endif
constexpr size_t kChunk = (size_t)1 << P3T_CHUNK_LOG;   // independent chunks (default 1 MB)
constexpr int kHashBits = 16;                  // 64K-entry match table (256 KB, stays in L2)
constexpr int kMaxLen = 14;                    // Huffman code length limit -> 16K-entry decode table (4 x 14 bits fit one 64-bit load)
constexpr size_t kSlack = 64;                  // wild-copy / bit-reader overrun room
constexpr u8 kMagic[3] = {'P', '3', 'T'};   // + 1 byte: chunk-size log2

// portable bit scans (GCC/Clang builtins, MSVC intrinsics)
#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
static inline int p3t_ctz64(u64 x) { unsigned long i; _BitScanForward64(&i, x); return (int)i; }   // x != 0
static inline int p3t_clz64(u64 x) { unsigned long i; _BitScanReverse64(&i, x); return 63 - (int)i; } // x != 0
#else
static inline int p3t_ctz64(u64 x) { return __builtin_ctzll(x); }
// Count of leading zero bits of a 64-bit value.
static inline int p3t_clz64(u64 x) { return __builtin_clzll(x); }
#endif

// ---- Deterministic integer math for encoder decisions (v18.40, TODO item 4) ----------------------------------------
// Every encoder decision that used std::log2 / double sums now uses these. They use only integer multiplies and
// shifts, so the same input gives the same bits on every CPU, OS, compiler and FP setting (no libm differences,
// no FMA contraction). Decoders never needed floating point.
// log2(x) in Q32 fixed point (x >= 1), error < 2^-30.
inline u64 log2_q32(u64 x) {
    if (x <= 1) return 0;
    int e = 63 - p3t_clz64(x);
    u64 m = e >= 31 ? x >> (e - 31) : x << (31 - e);          // mantissa in [2^31, 2^32): 1.31 fixed point
    u64 r = (u64)e << 32;
    for (int i = 31; i >= 0; i--) {                            // bit-by-bit: square the mantissa, a carry is a result bit
        m = (m * m) >> 31;
        if (m >= ((u64)1 << 32)) { m >>= 1; r |= (u64)1 << i; }
    }
    return r;
}
// c * log2(c) in Q16 (c up to 2^32)
inline u64 xlog2x_q16(u64 c) { return c * (log2_q32(c) >> 16); }
// order-0 entropy of a histogram in bits per symbol, Q16 (n = sum of counts)
inline u64 entropy_q16(const u32* cnt, int k, u64 n) {
    if (n == 0) return 0;
    u64 s = 0; for (int i = 0; i < k; i++) if (cnt[i]) s += xlog2x_q16(cnt[i]);
    u64 t = xlog2x_q16(n);
    return t > s ? (t - s) / n : 0;
}
// the same as a double; exact conversion, so comparisons with constants are identical everywhere
inline double entropy_bits(const u32* cnt, int k, u64 n) { return (double)entropy_q16(cnt, k, n) / 65536.0; }
struct Error : std::runtime_error { using std::runtime_error::runtime_error; };

// Unaligned 32-bit read.
static inline u32 rd32(const u8* p) { u32 v; std::memcpy(&v, p, 4); return v; }
// Unaligned 64-bit read.
static inline u64 rd64(const u8* p) { u64 v; std::memcpy(&v, p, 8); return v; }
// Append v as a varint.
static inline void put_var(std::vector<u8>& o, u64 v) { while (v >= 128) { o.push_back((u8)(v | 128)); v >>= 7; } o.push_back((u8)v); }
// Read a varint from [p, e) (throws on malformed input).
static inline u64 get_var(const u8*& p, const u8* e) {
    u64 v = 0; int sh = 0;
    while (p < e) { u8 c = *p++; v |= (u64)(c & 127) << sh; if (!(c & 128)) return v; sh += 7; if (sh > 63) break; }
    throw Error("turbo: bad varint");
}

// ================================================================= Huffman (length-limited, canonical, LSB-first)
static void huf_lengths(const u32 cnt0[256], u8 len[256]) {
    u32 cnt[256]; std::memcpy(cnt, cnt0, sizeof cnt);
    for (;;) {
        std::pair<u32, int> lv[256]; int n = 0;
        for (int s = 0; s < 256; s++) { len[s] = 0; if (cnt[s]) lv[n++] = {cnt[s], s}; }
        if (n == 0) return;
        if (n == 1) { len[lv[0].second] = 1; return; }
        std::sort(lv, lv + n);
        u64 w[512]; int par[512], dep[512];
        for (int i = 0; i < n; i++) w[i] = lv[i].first;
        int i = 0, j = n;
        for (int k = n; k < 2 * n - 1; k++) {
            int a = (i < n && (j >= k || w[i] <= w[j])) ? i++ : j++;
            int b = (i < n && (j >= k || w[i] <= w[j])) ? i++ : j++;
            w[k] = w[a] + w[b]; par[a] = par[b] = k;
        }
        dep[2 * n - 2] = 0; int mx = 0;
        for (int k = 2 * n - 3; k >= 0; k--) { dep[k] = dep[par[k]] + 1; if (k < n) mx = std::max(mx, dep[k]); }
        if (mx <= kMaxLen) { for (int k = 0; k < n; k++) len[lv[k].second] = (u8)dep[k]; return; }
        for (int s = 0; s < 256; s++) if (cnt[s]) cnt[s] = (cnt[s] >> 1) | 1;   // flatten and retry
    }
}
static void huf_codes(const u8 len[256], u16 code[256]) {        // canonical codes, bit-reversed for LSB-first output
    int blc[kMaxLen + 1] = {0}; for (int s = 0; s < 256; s++) blc[len[s]]++;
    blc[0] = 0; int next[kMaxLen + 2] = {0}, c = 0;
    for (int l = 1; l <= kMaxLen; l++) { c = (c + blc[l - 1]) << 1; next[l] = c; }
    for (int s = 0; s < 256; s++) if (len[s]) {
        int v = next[len[s]]++, r = 0;
        for (int b = 0; b < len[s]; b++) r |= ((v >> b) & 1) << (len[s] - 1 - b);
        code[s] = (u16)r;
    }
}

// Code one byte stream with a single canonical Huffman table (or store it raw if that is smaller).
static void enc_stream_one(const u8* d, size_t n, std::vector<u8>& o) {
    put_var(o, n);
    if (!n) return;
    u32 cnt[256] = {0}, c4[4][256] = {{0}};
    size_t i = 0;
    for (; i + 4 <= n; i += 4) { c4[0][d[i]]++; c4[1][d[i + 1]]++; c4[2][d[i + 2]]++; c4[3][d[i + 3]]++; }
    for (; i < n; i++) c4[0][d[i]]++;
    int distinct = 0, last = 0, maxs = 0;
    for (int s = 0; s < 256; s++) { cnt[s] = c4[0][s] + c4[1][s] + c4[2][s] + c4[3][s]; if (cnt[s]) { distinct++; last = s; maxs = s; } }
    if (distinct == 1) { o.push_back(2); o.push_back((u8)last); return; }
    u8 len[256]; u16 code[256]; huf_lengths(cnt, len);
    u64 bits = 0; for (int s = 0; s < 256; s++) bits += (u64)cnt[s] * len[s];
    size_t est = (size_t)(bits + 7) / 8 + (size_t)maxs / 2 + 8;
    if (n < 64 || est + n / 64 >= n) { o.push_back(0); o.insert(o.end(), d, d + n); return; }   // not worth it
    huf_codes(len, code);
    o.push_back(1); o.push_back((u8)maxs);
    for (int s = 0; s <= maxs; s += 2) o.push_back((u8)(len[s] | ((s + 1 <= maxs ? len[s + 1] : 0) << 4)));
    // 4 independent bit streams over the 4 quarters of the data (decoded interleaved for speed)
    size_t q = n / 4, seg[5] = {0, q, 2 * q, 3 * q, n};
    std::vector<u8> sub[4];
    for (int t = 0; t < 4; t++) {
        u64 sb = 0; for (size_t k = seg[t]; k < seg[t + 1]; k++) sb += len[d[k]];
        size_t pb = (size_t)(sb + 7) / 8; sub[t].resize(pb + 8);
        u8* w = sub[t].data(); u64 acc = 0; int nb = 0;
        for (size_t k = seg[t]; k < seg[t + 1]; k++) {
            acc |= (u64)code[d[k]] << nb; nb += len[d[k]];
            if (nb >= 32) { u32 lo = (u32)acc; std::memcpy(w, &lo, 4); w += 4; acc >>= 32; nb -= 32; }
        }
        while (nb > 0) { *w++ = (u8)acc; acc >>= 8; nb -= 8; }
        sub[t].resize(pb);
    }
    for (int t = 0; t < 4; t++) put_var(o, sub[t].size());
    for (int t = 0; t < 4; t++) o.insert(o.end(), sub[t].begin(), sub[t].end());
}


// estimated coded size (bytes) of a block from its histogram
static size_t huf_cost(const u32 cnt[256], size_t n) {
    u8 len[256]; huf_lengths(cnt, len); u64 bits = 0; int mx = 0, ds = 0;
    for (int s = 0; s < 256; s++) if (cnt[s]) { bits += (u64)cnt[s] * len[s]; mx = s; ds++; }
    if (ds <= 1) return 4;
    return std::min<size_t>((size_t)(bits + 7) / 8 + (size_t)mx / 2 + 12, n + 4);
}
// block splitting: large streams may be cut into fixed-size blocks, each with its own Huffman table (kind 4).
// Histograms are counted once per 32 KB unit and merged for the 64 KB / 128 KB / whole-stream candidates.
static void enc_stream(const u8* d, size_t n, std::vector<u8>& o) {
    static constexpr size_t U = (size_t)32 << 10;
    if (n >= 4 * U) {
        size_t nu = (n + U - 1) / U;
        static thread_local std::vector<std::array<u32, 256>> H; H.assign(nu, std::array<u32, 256>{});
        for (size_t u = 0; u < nu; u++) { const u8* q = d + u * U; size_t m = std::min(U, n - u * U); u32* h = H[u].data(); for (size_t i = 0; i < m; i++) h[q[i]]++; }
        auto cost_of = [&](size_t per) {           // per = units per block (0 = whole stream)
            size_t c = 8, g = per ? per : nu;
            for (size_t u0 = 0; u0 < nu; u0 += g) {
                u32 acc[256] = {0}; size_t m = 0;
                for (size_t u = u0; u < std::min(nu, u0 + g); u++) { for (int s = 0; s < 256; s++) acc[s] += H[u][s]; m += std::min(U, n - u * U); }
                c += huf_cost(acc, m);
            }
            return c;
        };
        size_t whole = cost_of(0), best = whole, bestB = 0;
        for (size_t per : {(size_t)1, (size_t)2, (size_t)4}) { size_t c = cost_of(per); if (c < best) { best = c; bestB = per * U; } }
        if (bestB && best + whole / 200 < whole) {
            put_var(o, n); o.push_back(4); put_var(o, bestB >> 10);
            for (size_t a = 0; a < n; a += bestB) enc_stream_one(d + a, std::min(bestB, n - a), o);
            return;
        }
    }
    enc_stream_one(d, n, o);
}

// decode a stream into out (resized to n + kSlack); returns n
static void dec_body(const u8*& p, const u8* e, u8* o, u64 n, bool allowSplit);
// Decode one byte stream written by enc_stream (Huffman or raw); returns its length.
static size_t dec_stream(const u8*& p, const u8* e, std::vector<u8>& out) {
    u64 n = get_var(p, e);
    if (n > ((u64)64 << 20)) throw Error("turbo: stream too large");
    out.resize((size_t)n + kSlack);
    if (n) dec_body(p, e, out.data(), n, true);
    return (size_t)n;
}
// decodes n symbols to o (o must have 8 bytes of slack for the tail writes of 4-symbol groups)
static void dec_body(const u8*& p, const u8* e, u8* o, u64 n, bool allowSplit) {
    if (p >= e) throw Error("turbo: truncated stream");
    u8 kind = *p++;
    if (kind == 4 && allowSplit) {
        u64 B = get_var(p, e) << 10; if (!B || B > ((u64)1 << 20)) throw Error("turbo: bad block size");
        for (u64 a = 0; a < n; a += B) { u64 bn = get_var(p, e); if (bn != std::min(B, n - a)) throw Error("turbo: bad block"); dec_body(p, e, o + a, bn, false); }
        return;
    }
    if (kind == 2) { if (p >= e) throw Error("turbo: truncated"); std::memset(o, *p++, (size_t)n); return; }
    if (kind == 0) { if ((u64)(e - p) < n) throw Error("turbo: truncated"); std::memcpy(o, p, (size_t)n); p += n; return; }
    if (kind != 1 || p >= e) throw Error("turbo: bad stream kind");
    int maxs = *p++; u8 len[256] = {0};
    for (int s = 0; s <= maxs; s += 2) { if (p >= e) throw Error("turbo: truncated"); u8 b = *p++; len[s] = b & 15; if (s + 1 <= maxs) len[s + 1] = b >> 4; }
    u64 kraft = 0; for (int s = 0; s < 256; s++) { if (len[s] > kMaxLen) throw Error("turbo: bad code length"); if (len[s]) kraft += (u64)1 << (kMaxLen - len[s]); }
    if (kraft != ((u64)1 << kMaxLen)) throw Error("turbo: bad Huffman table");
    u16 code[256]; huf_codes(len, code);
    static thread_local u16 tbl[1 << kMaxLen];
    for (int s = 0; s < 256; s++) if (len[s]) for (u32 x = code[s]; x < (1u << kMaxLen); x += 1u << len[s]) tbl[x] = (u16)((s << 4) | len[s]);
    u64 pbs[4], tot = 0; for (int t = 0; t < 4; t++) { pbs[t] = get_var(p, e); tot += pbs[t]; }
    if ((u64)(e - p) < tot) throw Error("turbo: truncated payload");
    // copy payloads into one padded buffer so the 8-byte bit readers never read past the end
    static thread_local std::vector<u8> pad; pad.resize((size_t)tot + 4 * 16);
    const u8* src[4]; size_t lim[4]; { u8* w = pad.data(); for (int t = 0; t < 4; t++) { std::memcpy(w, p, (size_t)pbs[t]); std::memset(w + pbs[t], 0, 16); src[t] = w; lim[t] = (size_t)pbs[t] * 8; p += pbs[t]; w += pbs[t] + 16; } }
    const size_t q = (size_t)n / 4, seg[5] = {0, q, 2 * q, 3 * q, (size_t)n};
    const u32 M = (1u << kMaxLen) - 1;
    size_t bp0 = 0, bp1 = 0, bp2 = 0, bp3 = 0;
#define P3T_DEC4(S, BP, K) { u64 v = rd64(src[S] + (BP >> 3)) >> (BP & 7); \
        u16 a0 = tbl[v & M]; v >>= a0 & 15; u16 a1 = tbl[v & M]; v >>= a1 & 15; u16 a2 = tbl[v & M]; v >>= a2 & 15; u16 a3 = tbl[v & M]; \
        u8* oo = o + seg[S] + (K); oo[0] = (u8)(a0 >> 4); oo[1] = (u8)(a1 >> 4); oo[2] = (u8)(a2 >> 4); oo[3] = (u8)(a3 >> 4); \
        BP += (a0 & 15) + (a1 & 15) + (a2 & 15) + (a3 & 15); }
    size_t k = 0;
    for (; k + 4 <= q; k += 4) {
        P3T_DEC4(0, bp0, k) P3T_DEC4(1, bp1, k) P3T_DEC4(2, bp2, k) P3T_DEC4(3, bp3, k)
        if ((bp0 > lim[0] + 64) | (bp1 > lim[1] + 64) | (bp2 > lim[2] + 64) | (bp3 > lim[3] + 64)) throw Error("turbo: corrupt Huffman data");
    }
#undef P3T_DEC4
    size_t bps[4] = {bp0, bp1, bp2, bp3};
    for (int t = 0; t < 4; t++) {
        for (size_t kk = seg[t] + k; kk < seg[t + 1]; kk++) { u64 v = rd64(src[t] + (bps[t] >> 3)) >> (bps[t] & 7); u16 x = tbl[v & M]; o[kk] = (u8)(x >> 4); bps[t] += x & 15; }
        if (bps[t] > lim[t]) throw Error("turbo: corrupt Huffman data");
    }
}

// ================================================================= LZ chunk codec
struct Scratch { std::vector<u32> table; std::vector<u8> lits, toks, lo, mid, hi, extra; };

static inline size_t match_len(const u8* a, const u8* b, const u8* end) {   // common prefix of a (earlier) and b
    const u8* s = b;
    while (b + 8 <= end) { u64 x = rd64(a) ^ rd64(b); if (x) return (size_t)(b - s) + (size_t)(p3t_ctz64(x) >> 3); a += 8; b += 8; }
    while (b < end && *a == *b) { a++; b++; }
    return (size_t)(b - s);
}

// level 1: greedy, 1 candidate (fastest).  level 2: 2-way buckets + 1-step lazy matching (better ratio).
#ifndef P3T_LAZYMAX
#define P3T_LAZYMAX 32
#endif
#ifndef P3T_INSSTEP
#define P3T_INSSTEP 2
#endif
constexpr size_t kLazyMax = P3T_LAZYMAX, kInsStep = P3T_INSSTEP;
template <int LV>
// Greedy / lazy LZ parse of one chunk for Turbo level LV (1 = fastest, 2 = default).
static void enc_chunk_t(const u8* src, size_t n, std::vector<u8>& /*out: unused, the tokens go to S*/, Scratch& S, size_t& anchorOut) {
    static constexpr int HB = LV >= 2 ? kHashBits + 1 : kHashBits, WAYS = LV >= 2 ? 2 : 1;
    S.table.assign(((size_t)1 << HB) * WAYS, 0);
    S.lits.clear(); S.toks.clear(); S.lo.clear(); S.mid.clear(); S.hi.clear(); S.extra.clear();
    S.lits.reserve(n); S.toks.reserve(n / 4 + 16);
    u32* T = S.table.data(); size_t i = 0, anchor = 0; u32 rep = 0;
    const u8* end = src + n;
    auto H = [](u32 v) { return (v * 2654435761u) >> (32 - HB); };
    auto insert = [&](size_t pos) { u32* b = T + (size_t)H(rd32(src + pos)) * WAYS; if (WAYS == 2) b[1] = b[0]; b[0] = (u32)pos + 1; };
    // best match at position p: returns length (0 = none) and offset
    auto find = [&](size_t p, u32& offOut, bool ins) -> size_t {
        u32 cur = rd32(src + p); size_t best = 0; u32 bo = 0;
        if (rep && p >= rep && rd32(src + p - rep) == cur) { best = 4 + match_len(src + p - rep + 4, src + p + 4, end); bo = rep; }
        u32* b = T + (size_t)H(cur) * WAYS;
        for (int w = 0; w < WAYS; w++) {
            u32 c = b[w]; if (!c) break;
            size_t cp = c - 1;
            if (rd32(src + cp) != cur) continue;
            size_t l = 4 + match_len(src + cp + 4, src + p + 4, end);
            if (l > best + (bo == rep ? 1 : 0)) { best = l; bo = (u32)(p - cp); }     // slight preference for the repeat offset
        }
        if (ins) { if (WAYS == 2) b[1] = b[0]; b[0] = (u32)p + 1; }
        offOut = bo; return best;
    };
    while (n >= 16 && i + 12 <= n) {
        u32 off; size_t len = find(i, off, true);
        if (!len) { i += 1 + ((i - anchor) >> (LV >= 2 ? 6 : 5)); continue; }
        if (LV >= 2 && len < kLazyMax) {                 // lazy: a longer match one byte later wins (skipped for long matches)
            while (i + 13 <= n) {
                u32 o2; size_t l2 = find(i + 1, o2, true);
                if (l2 > len + 1 || (l2 > len && o2 == rep)) { i++; len = l2; off = o2; } else break;
            }
        }
        size_t mp = i - off;
        while (i > anchor && mp > 0 && src[i - 1] == src[mp - 1]) { i--; mp--; len++; }
        size_t L = i - anchor;
        S.lits.insert(S.lits.end(), src + anchor, src + i);
        bool isRep = rep && off == rep;
        S.toks.push_back((u8)((std::min<size_t>(L, 7) << 5) | (isRep ? 16 : 0) | std::min<size_t>(len - 4, 15)));
        if (L >= 7) put_var(S.extra, L - 7);
        if (len - 4 >= 15) put_var(S.extra, len - 19);
        if (!isRep) { S.lo.push_back((u8)off); S.mid.push_back((u8)(off >> 8)); S.hi.push_back((u8)(off >> 16)); }
        rep = off;
        size_t mend = i + len;
        if (LV >= 2 && len <= 64) { for (size_t q = i + 1; q < mend && q + 12 <= n; q += kInsStep) insert(q); }
        i = mend; anchor = i;
        if (i + 12 <= n) { insert(i - 2); insert(i - 1); }
    }
    anchorOut = anchor;
}
// level 3 (3P Balanced -z0): hash chains over the whole segment, up to kDepth candidates, 2-step lazy matching.
// Slow to encode (tens of MB/s) but decodes exactly like levels 1-2.
#ifndef P3T_DEPTH
#define P3T_DEPTH 32
#endif
#ifndef P3T_CHB
#define P3T_CHB 20
#endif
#ifndef P3T_MISS
#define P3T_MISS 1000000000
#endif
#ifndef P3T_DEPTH_LO
#define P3T_DEPTH_LO 4
#endif
static void enc_chunk_chain(const u8* src, size_t n, Scratch& S, size_t& anchorOut, int HB = P3T_CHB) {
    static constexpr size_t kNice = 128;
    S.table.assign((size_t)1 << HB, 0);
    static thread_local std::vector<u32> prv; prv.assign(n + 1, 0);
    S.lits.clear(); S.toks.clear(); S.lo.clear(); S.mid.clear(); S.hi.clear(); S.extra.clear();
    S.lits.reserve(n); S.toks.reserve(n / 4 + 16);
    u32* T = S.table.data(); size_t i = 0, anchor = 0, ins = 0; u32 rep = 0; int miss = 0;
    const u8* end = src + n;
    auto H = [HB](u32 v) { return (v * 2654435761u) >> (32 - HB); };
    auto insert_upto = [&](size_t p) { for (; ins < p && ins + 12 <= n; ins++) { u32 h = H(rd32(src + ins)); prv[ins] = T[h]; T[h] = (u32)ins + 1; } };
    auto find = [&](size_t p, u32& offOut) -> size_t {
        insert_upto(p);
        u32 cur = rd32(src + p); size_t best = 0; u32 bo = 0;
        if (rep && p >= rep && rd32(src + p - rep) == cur) { best = 4 + match_len(src + p - rep + 4, src + p + 4, end); bo = rep; }
        u32 c = T[H(cur)]; int depth = miss >= P3T_MISS ? P3T_DEPTH_LO : P3T_DEPTH;
        while (c && depth-- > 0 && best < kNice) {
            size_t cp = c - 1;
            if (p + best < n && src[cp + best] == src[p + best] && rd32(src + cp) == cur) {
                size_t l = 4 + match_len(src + cp + 4, src + p + 4, end); u32 o = (u32)(p - cp);
                // a far offset costs ~2 more bytes than a near one: only take it if the match is clearly longer
                size_t need = best + (bo == rep && best ? 2 : 0) + ((o >> 16) > (bo >> 16) ? 1 : 0);
                if (l > need) { best = l; bo = o; }
            }
            c = prv[cp];
        }
        if (best == 4 && bo > 65535 && bo != rep) best = 0;     // 4-byte match with a 3-byte offset: cheaper as literals
        offOut = bo; return best;
    };
    while (n >= 16 && i + 12 <= n) {
        u32 off; size_t len = find(i, off);
        if (!len) { miss++; i += 1 + ((i - anchor) >> 8); continue; }
        miss = 0;
        for (int step = 0; step < 2 && len < kNice && i + 13 <= n; step++) {   // lazy: up to two bytes ahead
            u32 o2; size_t l2 = find(i + 1, o2);
            if (l2 > len + 1 || (l2 > len && (o2 == rep || (o2 >> 16) <= (off >> 16)))) { i++; len = l2; off = o2; } else break;
        }
        size_t mp = i - off;
        while (i > anchor && mp > 0 && src[i - 1] == src[mp - 1]) { i--; mp--; len++; }
        size_t L = i - anchor;
        S.lits.insert(S.lits.end(), src + anchor, src + i);
        bool isRep = rep && off == rep;
        S.toks.push_back((u8)((std::min<size_t>(L, 7) << 5) | (isRep ? 16 : 0) | std::min<size_t>(len - 4, 15)));
        if (L >= 7) put_var(S.extra, L - 7);
        if (len - 4 >= 15) put_var(S.extra, len - 19);
        if (!isRep) { S.lo.push_back((u8)off); S.mid.push_back((u8)(off >> 8)); S.hi.push_back((u8)(off >> 16)); }
        rep = off; i += len; anchor = i;
    }
    anchorOut = anchor;
}
// ================================================================= LZ v2 (chunk mode 2, used by level 3 / 3P Balanced)
// ASSEMBLER: new code. Sequences carry 3 repeat offsets; lengths and offsets are coded as a Huffman "class" byte plus raw extra
// bits (one shared LSB-first bit stream), zstd-style. Streams: literals, literal-length codes, match-length codes, offset codes.
//   length code: v < 16 -> v;  else b = bitlen(v) (>= 5): code = 11 + b, extra = v - 2^(b-1) in (b-1) bits
//   offset code: 0..2 = repeat offset 0..2;  else b = bitlen(off): code = 2 + b, extra = off - 2^(b-1) in (b-1) bits
struct BitW { std::vector<u8>& o; u64 acc = 0; int nb = 0; explicit BitW(std::vector<u8>& v) : o(v) {}
    // Append the low n bits of v (LSB first).
    void put(u64 v, int n) { if (!n) return; acc |= v << nb; nb += n; while (nb >= 8) { o.push_back((u8)acc); acc >>= 8; nb -= 8; } }
    // Flush the last partial byte.
    void flush() { if (nb > 0) o.push_back((u8)acc); acc = 0; nb = 0; } };
// Number of significant bits in v.
static inline int blen(u64 v) { return v ? 64 - p3t_clz64(v) : 0; }
// Split a length into a code (0..) and extra bits, as described above.
static inline void len_code(u64 v, u8& code, u64& extra, int& nx) { if (v < 16) { code = (u8)v; nx = 0; extra = 0; return; } int b = blen(v); code = (u8)(11 + b); nx = b - 1; extra = v - ((u64)1 << (b - 1)); }

// literal stream with context split: map 0 = one table, 1 = 8 text classes of the previous literal, 2 = high nibble (16)
static inline int lit_ctx(int map, u8 prev) {
    if (map == 2) return prev >> 4;
    static const struct T { u8 c[256]; T() { for (int b = 0; b < 256; b++) c[b] = (u8)(b >= 128 ? 7 : (b >= 'a' && b <= 'z') ? 0 : (b >= 'A' && b <= 'Z') ? 1 : (b >= '0' && b <= '9') ? 2 : b == ' ' ? 3 : (b == '\n' || b == '\r' || b == '\t') ? 4 : (b == '.' || b == ',' || b == ';' || b == ':' || b == '!' || b == '?') ? 5 : 6); } } t;
    return t.c[prev];
}
// Code literals with an order-1 context model (Balanced chunks).
static void enc_lits(const u8* d, size_t n, std::vector<u8>& o) {
    int bestMap = 0; size_t best = (size_t)-1;
    if (n >= 4096) {
        u32 whole[256] = {0}; for (size_t i = 0; i < n; i++) whole[d[i]]++;
        best = huf_cost(whole, n);
        for (int map = 1; map <= 2; map++) {
            static thread_local std::vector<std::array<u32, 256>> h; int K = map == 1 ? 8 : 16; h.assign(K, std::array<u32, 256>{});
            std::vector<size_t> m(K, 0); u8 prev = 0;
            for (size_t i = 0; i < n; i++) { int c = lit_ctx(map, prev); h[c][d[i]]++; m[c]++; prev = d[i]; }
            size_t c = 0; for (int k = 0; k < K; k++) if (m[k]) c += huf_cost(h[k].data(), m[k]) + 4;
            if (c + c / 100 < best) { best = c; bestMap = map; }
        }
    }
    o.push_back((u8)bestMap);
    if (!bestMap) { enc_stream(d, n, o); return; }
    int K = bestMap == 1 ? 8 : 16; std::vector<std::vector<u8>> sub(K); u8 prev = 0;
    for (size_t i = 0; i < n; i++) { sub[lit_ctx(bestMap, prev)].push_back(d[i]); prev = d[i]; }
    put_var(o, n);
    for (int k = 0; k < K; k++) enc_stream(sub[k].data(), sub[k].size(), o);
}
// Decode literals coded by enc_lits.
static size_t dec_lits(const u8*& p, const u8* e, std::vector<u8>& out) {
    if (p >= e) throw Error("turbo: truncated literals");
    int map = *p++;
    if (map == 0) return dec_stream(p, e, out);
    if (map > 2) throw Error("turbo: bad literal map");
    u64 n = get_var(p, e); if (n > ((u64)64 << 20)) throw Error("turbo: literals too large");
    int K = map == 1 ? 8 : 16; static thread_local std::vector<u8> sub[16]; size_t cnt[16], pos[16] = {0}, tot = 0;
    for (int k = 0; k < K; k++) { cnt[k] = dec_stream(p, e, sub[k]); tot += cnt[k]; }
    if (tot != n) throw Error("turbo: literal count mismatch");
    out.resize((size_t)n + kSlack); u8 prev = 0; u8* o = out.data();
    for (size_t i = 0; i < n; i++) { int c = lit_ctx(map, prev); if (pos[c] >= cnt[c]) throw Error("turbo: literal context overrun"); prev = o[i] = sub[c][pos[c]++]; }
    return (size_t)n;
}
// offset slot (v18.37): code 3/4 for offsets 1..3; above, code = 5 + 2*(bitlen-3) + second-highest bit, so the Huffman code
// also learns the shape inside each power-of-two class (xz-style "slot"); the remaining bitlen-2 bits are extra bits.
static inline void off_code(u32 off, u8& code, u64& x, int& nx) {
    int b = blen(off);
    if (b <= 2) { code = (u8)(2 + b); nx = b - 1; x = off - ((u64)1 << (b - 1)); return; }
    code = (u8)(5 + 2 * (b - 3) + ((off >> (b - 2)) & 1)); nx = b - 2; x = off & (((u64)1 << (b - 2)) - 1);
}
struct ScratchV2 { std::vector<u32> head, prv; std::vector<u8> lits, llc, mlc, ofc, ofa, xb; };
#ifndef P3T_LW
#define P3T_LW 16
#endif
#ifndef P3T_RB
#define P3T_RB 4
#endif
#ifndef P3T_OW
#define P3T_OW 4
#endif
#ifndef P3T_OC
#define P3T_OC 4
#endif
#ifndef P3T_LZT
#define P3T_LZT 8
#endif
#ifndef P3T_V2DEPTH
#define P3T_V2DEPTH 8      // v18.38: statistics/guard pass only needs a shallow search (measured: faster and slightly smaller)
#endif
static void enc_chunk_v2(const u8* src, size_t n, std::vector<u8>& out, ScratchV2& S) {
    static constexpr int HB = 20; static constexpr size_t kNice = 160;
    S.head.assign((size_t)1 << HB, 0); S.prv.assign(n + 1, 0);
    S.lits.clear(); S.llc.clear(); S.mlc.clear(); S.ofc.clear(); S.ofa.clear(); S.xb.clear(); S.lits.reserve(n);
    BitW bw(S.xb);
    u32* T = S.head.data(); u32* P = S.prv.data(); const u8* end = src + n;
    size_t i = 0, anchor = 0, ins = 0; u32 rep[3] = {1, 4, 8};
    auto H = [](u32 v) { return (v * 2654435761u) >> (32 - HB); };
    auto insert_upto = [&](size_t p) { for (; ins < p && ins + 12 <= n; ins++) { u32 h = H(rd32(src + ins)); P[ins] = T[h]; T[h] = (u32)ins + 1; } };
    // gain of a match in "quarter bits": 4 per byte saved, minus the offset cost (repeat offsets are nearly free)
    auto gain = [&](size_t len, u32 off, int ri) -> long { return (long)len * P3T_LW - (ri >= 0 ? P3T_RB + ri * 2 : P3T_OW * (blen(off) + P3T_OC)); };
    struct M { size_t len = 0; u32 off = 0; int ri = -1; long g = -1; };
    auto find = [&](size_t p) -> M {
        insert_upto(p);
        M b; u32 cur = rd32(src + p);
        for (int r = 0; r < 3; r++) { u32 o = rep[r]; if (o && p >= o && rd32(src + p - o) == cur) { size_t l = 4 + match_len(src + p - o + 4, src + p + 4, end); long g = gain(l, o, r); if (g > b.g) b = {l, o, r, g}; } }
        u32 c = T[H(cur)]; int depth = P3T_V2DEPTH;
        while (c && depth-- > 0 && b.len < kNice) {
            size_t cp = c - 1; u32 o = (u32)(p - cp);
            if (p + b.len < n && src[cp + b.len] == src[p + b.len] && rd32(src + cp) == cur) {
                size_t l = 4 + match_len(src + cp + 4, src + p + 4, end); long g = gain(l, o, -1);
                if (g > b.g) b = {l, o, -1, g};
            }
            c = P[cp];
        }
        if (b.g <= 0) b = M();
        return b;
    };
    auto emit = [&](size_t L, const M& m) {
        u8 code; u64 ex; int nx;
        len_code(L, code, ex, nx); S.llc.push_back(code); bw.put(ex, nx);
        len_code(m.len - 4, code, ex, nx); S.mlc.push_back(code); bw.put(ex, nx);
        if (m.ri >= 0) {
            S.ofc.push_back((u8)m.ri);
            if (m.ri == 1) std::swap(rep[0], rep[1]); else if (m.ri == 2) { u32 t = rep[2]; rep[2] = rep[1]; rep[1] = rep[0]; rep[0] = t; }
        } else {
            u8 oc; u64 x; int nx; off_code(m.off, oc, x, nx); S.ofc.push_back(oc);
            if (nx >= 4) { S.ofa.push_back((u8)(x & 15)); bw.put(x >> 4, nx - 4); } else bw.put(x, nx);   // low 4 bits: own Huffman stream
            rep[2] = rep[1]; rep[1] = rep[0]; rep[0] = m.off;
        }
    };
    while (n >= 16 && i + 12 <= n) {
        M m = find(i);
        if (!m.len) { i += 1 + ((i - anchor) >> 8); continue; }
        for (int step = 0; step < 2 && m.len < kNice && i + 13 <= n; step++) {        // lazy: compare by gain, one literal = 16
            M m2 = find(i + 1);
            if (m2.len && m2.g > m.g + P3T_LZT) { i++; m = m2; } else break;
        }
        if (m.ri < 0) { size_t mp = i - m.off; while (i > anchor && mp > 0 && src[i - 1] == src[mp - 1]) { i--; mp--; m.len++; } }
        S.lits.insert(S.lits.end(), src + anchor, src + i);
        emit(i - anchor, m);
        i += m.len; anchor = i;
    }
    S.lits.insert(S.lits.end(), src + anchor, end);
    insert_upto(n);                                   // v18.38: complete the chains; the optimal pass reuses them
    bw.flush();
    size_t at = out.size();
    out.push_back(2); put_var(out, S.llc.size());
    enc_lits(S.lits.data(), S.lits.size(), out); enc_stream(S.llc.data(), S.llc.size(), out);
    enc_stream(S.mlc.data(), S.mlc.size(), out); enc_stream(S.ofc.data(), S.ofc.size(), out); enc_stream(S.ofa.data(), S.ofa.size(), out);
    put_var(out, S.xb.size()); out.insert(out.end(), S.xb.begin(), S.xb.end());
    if (out.size() - at >= n + 1) { out.resize(at); out.push_back(0); out.insert(out.end(), src, end); }
}
// ----------------------------------------------------------------- v2 optimal parse (encoder only, same bitstream)
// ASSEMBLER: new code. Windowed 1-arrival forward shortest path (zstd btopt style): every position keeps the cheapest
// way to reach it and its own 3 repeat offsets; prices (1/16 bit) come from the statistics of a first (lazy) pass.
struct V2Prices { u32 lit[256], ll[64], ml[64], of[64], oa[16]; };
// Turn first-pass symbol statistics into bit prices for the optimal parser.
static void v2_prices_from(const ScratchV2& S, V2Prices& P) {
    auto fill = [](const std::vector<u8>& v, u32* out, int K) {
        std::vector<u32> c(K, 0); for (u8 b : v) if (b < K) c[b]++;
        const u64 lN = log2_q32((u64)v.size() + (u64)K);           // price = -16 * log2((c+1)/N) in 1/16 bit, capped at 24 bits
        for (int k = 0; k < K; k++) { u64 d = lN - log2_q32((u64)c[k] + 1); out[k] = (u32)std::min<u64>(16 * 24, (16 * d) >> 32); }
    };
    fill(S.lits, P.lit, 256); fill(S.llc, P.ll, 64); fill(S.mlc, P.ml, 64); fill(S.ofc, P.of, 64); fill(S.ofa, P.oa, 16);
}
#ifndef P3T_V1MAX
#define P3T_V1MAX ((size_t)256 << 10)   // v1 guard trial only for small chunks (it never won on larger ones in testing)
#endif
#ifndef P3T_OPT
#define P3T_OPT 1
#endif
#ifndef P3T_SUFF
#define P3T_SUFF 128
#endif
#ifndef P3T_OPTW
#define P3T_OPTW 2048
#endif
#ifndef P3T_OPTDEPTH
#define P3T_OPTDEPTH 24
#endif
static void enc_chunk_v2opt(const u8* src, size_t n, std::vector<u8>& out, ScratchV2& S, const V2Prices& PR) {
    static constexpr size_t kSuff = P3T_SUFF; static constexpr size_t W = P3T_OPTW;
    // v18.38: S.head / S.prv already hold complete chains from the statistics pass (same 20-bit hash), so no rebuild
    S.lits.clear(); S.llc.clear(); S.mlc.clear(); S.ofc.clear(); S.ofa.clear(); S.xb.clear(); S.lits.reserve(n);
    BitW bw(S.xb);
    u32* Pv = S.prv.data(); const u8* end = src + n;
    // Bit prices (1/16 bit) of lengths and offsets, taken from the first pass's statistics.
    auto lenPrice = [&](const u32* tab, u64 v) -> u32 { u8 c; u64 x; int nx; len_code(v, c, x, nx); return tab[c] + 16u * (u32)nx; };
    static thread_local std::vector<u32> mlTab, llTab;                // precomputed prices for short lengths
    mlTab.resize(4100); llTab.resize(4100);
    for (u32 v = 0; v < 4100; v++) { mlTab[v] = lenPrice(PR.ml, v); llTab[v] = lenPrice(PR.ll, v); }
    auto mlP = [&](u32 v) { return v < 4100 ? mlTab[v] : lenPrice(PR.ml, v); };
    auto llP = [&](u32 v) { return v < 4100 ? llTab[v] : lenPrice(PR.ll, v); };
    auto ofPrice = [&](u32 off, int ri) -> u32 {
        if (ri >= 0) return PR.of[ri];
        u8 oc; u64 x; int nx; off_code(off, oc, x, nx);
        return PR.of[oc] + (nx >= 4 ? PR.oa[x & 15] + 16u * (u32)(nx - 4) : 16u * (u32)nx);
    };
    auto newrep = [](const u32* r, u32 off, int ri, u32* o) {
        if (ri == 0) { o[0] = r[0]; o[1] = r[1]; o[2] = r[2]; }
        else if (ri == 1) { o[0] = r[1]; o[1] = r[0]; o[2] = r[2]; }
        else if (ri == 2) { o[0] = r[2]; o[1] = r[0]; o[2] = r[1]; }
        else { o[0] = off; o[1] = r[0]; o[2] = r[1]; }
    };
    // One node per position: the cheapest way found to reach it, and the repeat offsets on that path.
    struct Node { u32 price, len, off, litlen, rep[3]; int ri; };
    static thread_local std::vector<Node> opt; opt.assign(W + 4096 + 8, Node{});
    struct Cand { u32 len, off; int ri; };
    Cand cands[96];
    u32 rep[3] = {1, 4, 8};
    size_t cur = 0, anchor = 0;
    const u32 INF = 0x3FFFFFFF;
    // Write one sequence (literal run, match length, offset or repeat index) and update the repeat offsets.
    auto emit = [&](size_t L, u32 len, u32 off, int ri) {
        u8 code; u64 ex; int nx;
        len_code(L, code, ex, nx); S.llc.push_back(code); bw.put(ex, nx);
        len_code(len - 4, code, ex, nx); S.mlc.push_back(code); bw.put(ex, nx);
        if (ri >= 0) {
            S.ofc.push_back((u8)ri);
            if (ri == 1) std::swap(rep[0], rep[1]); else if (ri == 2) { u32 t = rep[2]; rep[2] = rep[1]; rep[1] = rep[0]; rep[0] = t; }
        } else {
            u8 oc; u64 x; int nx; off_code(off, oc, x, nx); S.ofc.push_back(oc);
            if (nx >= 4) { S.ofa.push_back((u8)(x & 15)); bw.put(x >> 4, nx - 4); } else bw.put(x, nx);
            rep[2] = rep[1]; rep[1] = rep[0]; rep[0] = off;
        }
    };
    static thread_local std::vector<std::pair<u32, u32>> path;
    // Optimal parse, one window at a time: forward pass over the nodes, then the cheapest path is emitted.
    while (n >= 16 && cur + 16 <= n) {
        size_t last = std::min(W, n - 12 - cur);
        size_t maxEnd = std::min(last + 4096, n - cur);
        for (size_t k = 0; k <= std::min(maxEnd, W + 4096); k++) opt[k].price = INF;
        opt[0].price = 0; opt[0].litlen = (u32)(cur - anchor); opt[0].len = 0; std::memcpy(opt[0].rep, rep, sizeof rep);
        size_t reach = 0, stopAt = last;
        for (size_t i = 0; i < stopAt; i++) {
            Node& o = opt[i]; if (o.price >= INF) continue;
            size_t p = cur + i;
            // Option 1: one more literal.
            { Node& q = opt[i + 1]; u32 np = o.price + PR.lit[src[p]];
              if (np < q.price) { q.price = np; q.len = 0; q.off = 0; q.ri = -1; q.litlen = o.litlen + 1; std::memcpy(q.rep, o.rep, sizeof rep); } }
            if (i + 1 > reach) reach = i + 1;
            // Option 2: matches at the three repeat offsets, then along the hash chain.
            int nc = 0; u32 cur4 = rd32(src + p); u32 best = 3;
            for (int r = 0; r < 3; r++) { u32 of = o.rep[r]; if (of && p >= of && rd32(src + p - of) == cur4) {
                u32 l = 4 + (u32)match_len(src + p - of + 4, src + p + 4, end); if (r == 0 || l > best) cands[nc++] = {l, of, r}; if (l > best) best = l; } }
            { u32 c = Pv[p]; int depth = P3T_OPTDEPTH; u32 chainBest = 3;   // previous occurrence = head at insert time
              while (c && depth-- > 0 && nc < 90) {
                size_t cp = c - 1; u32 of = (u32)(p - cp);
                if (p + chainBest < n && src[cp + chainBest] == src[p + chainBest] && rd32(src + cp) == cur4) {
                    u32 l = 4 + (u32)match_len(src + cp + 4, src + p + 4, end);
                    if (l > chainBest) { cands[nc++] = {l, of, -1}; chainBest = l; if (l > best) best = l; if (l >= kSuff) break; }
                }
                c = Pv[cp];
              } }
            if (!nc) continue;
            u32 llp = llP(o.litlen);
            u32 prevChain = 3;
            for (int k = 0; k < nc; k++) {
                Cand& cd = cands[k]; u32 ofp = ofPrice(cd.off, cd.ri);
                u32 lo = cd.ri >= 0 ? 4 : prevChain + 1; if (cd.ri < 0) prevChain = cd.len;
                u32 hi = std::min<u32>(cd.len, (u32)std::min<size_t>(n - p, maxEnd - i));   // clamp to the window
                if (hi >= kSuff) lo = std::max(lo, hi);                 // very long: only the full length
                for (u32 l = lo; l <= hi; l++) {
                    if (i + l > maxEnd) break;
                    u32 np = o.price + llp + mlP(l - 4) + ofp;
                    Node& q = opt[i + l];
                    if (np < q.price) { q.price = np; q.len = l; q.off = cd.off; q.ri = cd.ri; q.litlen = 0; newrep(o.rep, cd.off, cd.ri, q.rep); }
                }
                if (i + hi > reach) reach = i + hi;
            }
            if (best >= kSuff) { stopAt = std::min(stopAt, i + 1); }    // long match: commit the window here
        }
        size_t e = std::max(reach, (size_t)1); while (e > 0 && opt[e].price >= INF) e--;
        if (e == 0) { cur++; continue; }
        path.clear(); for (size_t k = e; k > 0;) { const Node& q = opt[k]; if (q.len == 0) { path.push_back({0, 0}); k -= 1; } else { path.push_back({q.len, (u32)k}); k -= q.len; } }
        size_t pos = cur;
        for (auto it = path.rbegin(); it != path.rend(); ++it) {
            if (it->first == 0) { pos++; continue; }
            const Node& q = opt[it->second]; u32 l = q.len; u32 of = q.off; int ri = q.ri;
            // re-derive the repeat index from the live repeat state (identical to the DP state on this path)
            S.lits.insert(S.lits.end(), src + anchor, src + pos);
            emit(pos - anchor, l, of, ri);
            pos += l; anchor = pos;
        }
        cur = pos;
    }
    S.lits.insert(S.lits.end(), src + anchor, end);
    bw.flush();
    size_t at = out.size();
    out.push_back(2); put_var(out, S.llc.size());
    enc_lits(S.lits.data(), S.lits.size(), out); enc_stream(S.llc.data(), S.llc.size(), out);
    enc_stream(S.mlc.data(), S.mlc.size(), out); enc_stream(S.ofc.data(), S.ofc.size(), out); enc_stream(S.ofa.data(), S.ofa.size(), out);
    put_var(out, S.xb.size()); out.insert(out.end(), S.xb.begin(), S.xb.end());
    if (out.size() - at >= n + 1) { out.resize(at); out.push_back(0); out.insert(out.end(), src, end); }
}
// Decode a Balanced (v2) chunk: sequences of literals and matches with 3 repeat offsets.
static void dec_chunk_v2(const u8* p, const u8* e, u8* dst, size_t n) {
    static thread_local std::vector<u8> L, LL, ML, OF, OA, XB;
    u64 nseq = get_var(p, e);
    size_t nl = dec_lits(p, e, L), nll = dec_stream(p, e, LL), nml = dec_stream(p, e, ML), nof = dec_stream(p, e, OF);
    if (nll != nseq || nml != nseq || nof != nseq) throw Error("turbo: sequence count mismatch");
    size_t noa = dec_stream(p, e, OA), ai = 0;
    u64 xl = get_var(p, e); if ((u64)(e - p) < xl) throw Error("turbo: truncated extra bits");
    XB.assign(p, p + xl); XB.resize(xl + 16, 0); const u8* xs = XB.data(); size_t bp = 0; const size_t blim = (size_t)xl * 8;
    auto bits = [&](int k) -> u64 { if (!k) return 0; u64 v = (rd64(xs + (bp >> 3)) >> (bp & 7)) & (((u64)1 << k) - 1); bp += k; if (bp > blim) throw Error("turbo: extra bits overrun"); return v; };
    auto dlen = [&](u8 c) -> u64 { if (c < 16) return c; int b = c - 11; if (b > 40) throw Error("turbo: bad length code"); return ((u64)1 << (b - 1)) + bits(b - 1); };
    const u8* lp = L.data(); const u8* lend = lp + nl; u8* op = dst; u8* oend = dst + n; u32 rep[3] = {1, 4, 8};
    for (size_t s = 0; s < nseq; s++) {
        u64 ll = dlen(LL[s]);
        if (ll > (u64)(lend - lp) || ll > (u64)(oend - op)) throw Error("turbo: literal overrun");
        { const u8* a = lp; u8* b = op; u8* be = op + ll; while (b < be) { std::memcpy(b, a, 16); a += 16; b += 16; } lp += ll; op += ll; }
        u64 ml = dlen(ML[s]) + 4; u8 oc = OF[s]; u32 off;
        if (oc < 3) { off = rep[oc]; if (oc == 1) std::swap(rep[0], rep[1]); else if (oc == 2) { rep[2] = rep[1]; rep[1] = rep[0]; rep[0] = off; } }
        else {
            int b, nx; u64 base;
            if (oc <= 4) { b = oc - 2; nx = b - 1; base = (u64)1 << (b - 1); }
            else { int k = oc - 5; b = 3 + k / 2; if (b > 31) throw Error("turbo: bad offset code"); nx = b - 2; base = ((u64)1 << (b - 1)) | ((u64)(k & 1) << (b - 2)); }
            u64 x;
            if (nx >= 4) { if (ai >= noa) throw Error("turbo: offset align overrun"); u64 lo = OA[ai++] & 15; x = (bits(nx - 4) << 4) | lo; } else x = bits(nx);
            off = (u32)(base + x); rep[2] = rep[1]; rep[1] = rep[0]; rep[0] = off; }
        if (!off || off > (size_t)(op - dst) || ml > (u64)(oend - op)) throw Error("turbo: bad match");
        u8* m = op - off; u8* me = op + ml;
        if (off >= 16) { while (op < me) { std::memcpy(op, m, 16); op += 16; m += 16; } }
        else if (off >= 8) { while (op < me) { std::memcpy(op, m, 8); op += 8; m += 8; } }
        else { while (op < me) *op++ = *m++; }
        op = me;
    }
    size_t rest = (size_t)(lend - lp);
    if (rest != (size_t)(oend - op)) throw Error("turbo: length mismatch");
    std::memcpy(op, lp, rest);
}

static void enc_chunk_v1(const u8* src, size_t n, std::vector<u8>& out, Scratch& S, int level, int hb);
// level 3 guard: v2 (repeat offsets, context literals) and v1 (byte-coded offsets) are both tried, the smaller chunk is kept,
// so level 3 is never larger than the v1 format; chunks <= 2 MB also try v1 with the v18.35 18-bit hash.
static void enc_chunk(const u8* src, size_t n, std::vector<u8>& out, Scratch& S, int level) {
    if (level < 3) { enc_chunk_v1(src, n, out, S, level, P3T_CHB); return; }
    static thread_local ScratchV2 S2; static thread_local std::vector<u8> a, b;
    a.clear(); enc_chunk_v2(src, n, a, S2);
#if P3T_OPT
    { V2Prices PR; v2_prices_from(S2, PR); b.clear(); enc_chunk_v2opt(src, n, b, S2, PR); if (b.size() < a.size()) a.swap(b); }
#endif
    if (n <= (size_t)P3T_V1MAX) { b.clear(); enc_chunk_v1(src, n, b, S, 3, P3T_CHB); if (b.size() < a.size()) a.swap(b); }
    if (n <= (size_t)P3T_V1MAX) { b.clear(); enc_chunk_v1(src, n, b, S, 3, 18); if (b.size() < a.size()) a.swap(b); }   // v18.38: small chunks only
    out.insert(out.end(), a.begin(), a.end());
}
// Encode a Turbo v1 chunk: LZ parse, then Huffman-coded literal / token / offset streams.
static void enc_chunk_v1(const u8* src, size_t n, std::vector<u8>& out, Scratch& S, int level, int hb) {
    size_t anchor = 0; const u8* end = src + n;
    if (level >= 3) enc_chunk_chain(src, n, S, anchor, hb); else if (level >= 2) enc_chunk_t<2>(src, n, out, S, anchor); else enc_chunk_t<1>(src, n, out, S, anchor);
    size_t nseq = S.toks.size();
    S.lits.insert(S.lits.end(), src + anchor, end);
    size_t at = out.size();
    out.push_back(1); put_var(out, nseq);
    enc_stream(S.lits.data(), S.lits.size(), out); enc_stream(S.toks.data(), S.toks.size(), out);
    enc_stream(S.lo.data(), S.lo.size(), out); enc_stream(S.mid.data(), S.mid.size(), out);
    enc_stream(S.hi.data(), S.hi.size(), out); enc_stream(S.extra.data(), S.extra.size(), out);
    if (out.size() - at >= n + 1) { out.resize(at); out.push_back(0); out.insert(out.end(), src, end); }   // store raw
}

// decode one chunk into dst[0..n); dst must have kSlack writable bytes after n
static void dec_chunk(u8 mode, const u8* p, const u8* e, u8* dst, size_t n) {
    if (mode == 0) { if ((size_t)(e - p) != n) throw Error("turbo: bad raw chunk"); std::memcpy(dst, p, n); return; }
    if (mode == 2) { dec_chunk_v2(p, e, dst, n); return; }
    if (mode != 1) throw Error("turbo: bad chunk mode");
    static thread_local std::vector<u8> L, T, LO, MI, HI, X;
    u64 nseq = get_var(p, e);
    size_t nl = dec_stream(p, e, L), nt = dec_stream(p, e, T), nlo = dec_stream(p, e, LO);
    dec_stream(p, e, MI); dec_stream(p, e, HI); size_t nx = dec_stream(p, e, X);
    if (nt != nseq) throw Error("turbo: token count mismatch");
    const u8* lp = L.data(); const u8* lend = lp + nl; const u8* xp = X.data(); const u8* xend = xp + nx;
    u8* op = dst; u8* oend = dst + n; size_t oi = 0; u32 rep = 0;
    for (size_t s = 0; s < nseq; s++) {
        u32 t = T[s]; size_t ll = t >> 5;
        if (ll == 7) ll += (size_t)get_var(xp, xend);
        if (ll > (size_t)(lend - lp) || ll > (size_t)(oend - op)) throw Error("turbo: literal overrun");
        { const u8* a = lp; u8* b = op; u8* be = op + ll; while (b < be) { std::memcpy(b, a, 16); a += 16; b += 16; } lp += ll; op += ll; }
        size_t ml = (t & 15) + 4; if ((t & 15) == 15) ml += (size_t)get_var(xp, xend);
        u32 off;
        if (t & 16) off = rep;
        else { if (oi >= nlo) throw Error("turbo: offset overrun"); off = LO[oi] | ((u32)MI[oi] << 8) | ((u32)HI[oi] << 16); oi++; }
        if (!off || off > (size_t)(op - dst) || ml > (size_t)(oend - op)) throw Error("turbo: bad match");
        rep = off;
        u8* m = op - off; u8* me = op + ml;
        if (off >= 16) { while (op < me) { std::memcpy(op, m, 16); op += 16; m += 16; } }
        else if (off >= 8) { while (op < me) { std::memcpy(op, m, 8); op += 8; m += 8; } }
        else { while (op < me) *op++ = *m++; }
        op = me;
    }
    size_t rest = (size_t)(lend - lp);
    if (rest != (size_t)(oend - op)) throw Error("turbo: length mismatch");
    std::memcpy(op, lp, rest);
}


// ================================================================= light audio predictor for Balanced (-z0)
// ASSEMBLER: new code. 16-bit PCM, 1 or 2 channels (stereo as mid/side). Per channel: first difference, then an 8-tap NLMS on past
// differences plus an 8-tap NLMS on stage-1 errors. Normalisation uses an 8-bit reciprocal table instead of a division, so it is
// pure integer arithmetic (identical on every platform) and ~4x faster to invert than 3P's 48+16-tap AudioCodec.
struct LiteAudio {
    static constexpr int N = 8, NB = 8, MU = 3;
    struct Ch { int32_t h[N] = {}, w[N] = {}, eh[NB] = {}, wb[NB] = {}; int64_t E = 0, EB = 0; int s1 = 0; } c[2];
    int nch;
    // Lightweight audio predictor for Balanced WAV segments (1 or 2 channels).
    explicit LiteAudio(int channels) : nch(channels) {}
    // Shared table of reciprocal step sizes, built once.
    static const int32_t* rtab() { static int32_t t[128]; static bool init = [] { for (int m = 0; m < 128; m++) t[m] = (int32_t)((1 << 24) / (m + 128)); return true; }(); (void)init; return t; }
    static inline int64_t gain(int64_t err, int64_t E, int sh) {       // ~ (err << sh) / E, via 8-bit mantissa reciprocal
        uint64_t v = (uint64_t)(E < 0 ? 0 : E) + 64; int bl = 64 - p3t_clz64(v), k = bl - 8;   // v >= 64, so k >= -1
        int m = (int)(k >= 0 ? (v >> k) : (v << -k)) - 128; int64_t r = rtab()[m];
        int64_t num = err * r;                                         // |err| < 2^17, r < 2^17
        int s = 24 + k - sh; return s >= 0 ? num >> s : num * ((int64_t)1 << -s);
    }
    // Wrap to a signed 16-bit value.
    static inline int w16(int v) { return (int16_t)v; }
    // Predict the next sample of a channel; pa receives the long-term part.
    inline int pred(Ch& s, int& pa) const {
        int64_t a = 0, b = 0;
        for (int i = 0; i < N; i++) a += (int64_t)s.w[i] * s.h[i];
        for (int i = 0; i < NB; i++) b += (int64_t)s.wb[i] * s.eh[i];
        pa = (int)(a >> 14); return pa + (int)(b >> 14);
    }
    // Adapt a channel's weights after the real sample d.
    inline void upd(Ch& s, int d, int pa, int p) const {
        int eA = d - pa, eB = d - p;
        int64_t g = gain(eA, s.E, 30 - MU), g2 = gain(eB, s.EB, 29 - MU);
        for (int i = 0; i < N; i++) { int64_t w = s.w[i] + ((g * s.h[i]) >> 16); s.w[i] = (int32_t)(w > (1 << 20) ? (1 << 20) : (w < -(1 << 20) ? -(1 << 20) : w)); }
        for (int i = 0; i < NB; i++) { int64_t w = s.wb[i] + ((g2 * s.eh[i]) >> 16); s.wb[i] = (int32_t)(w > (1 << 20) ? (1 << 20) : (w < -(1 << 20) ? -(1 << 20) : w)); }
        s.E += (int64_t)d * d - (int64_t)s.h[N - 1] * s.h[N - 1];
        s.EB += (int64_t)eA * eA - (int64_t)s.eh[NB - 1] * s.eh[NB - 1];
        for (int i = N - 1; i > 0; i--) { s.h[i] = s.h[i - 1]; } s.h[0] = d;
        for (int i = NB - 1; i > 0; i--) { s.eh[i] = s.eh[i - 1]; } s.eh[0] = eA;
    }
    // Replace frames of 16-bit PCM in p by prediction residuals.
    void forward(u8* p, size_t frames) {
        for (size_t f = 0; f < frames; f++, p += 2 * nch) {
            int v[2];
            if (nch == 2) { int L = (int16_t)(p[0] | p[1] << 8), R = (int16_t)(p[2] | p[3] << 8), S = w16(L - R); v[0] = w16(R + (S >> 1)); v[1] = S; }
            else v[0] = (int16_t)(p[0] | p[1] << 8);
            for (int ch = 0; ch < nch; ch++) { Ch& s = c[ch]; int d = w16(v[ch] - s.s1), pa, pr = pred(s, pa); int r = w16(d - pr);
                uint16_t z = (uint16_t)(((uint32_t)r << 1) ^ (uint32_t)(r >> 15)); p[2 * ch] = (u8)z; p[2 * ch + 1] = (u8)(z >> 8); upd(s, d, pa, pr); s.s1 = v[ch]; }
        }
    }
    // Rebuild 16-bit PCM from residuals (exact inverse of forward()).
    void inverse(u8* p, size_t frames) {
        for (size_t f = 0; f < frames; f++, p += 2 * nch) {
            int v[2];
            for (int ch = 0; ch < nch; ch++) { Ch& s = c[ch]; uint16_t z = (uint16_t)(p[2 * ch] | p[2 * ch + 1] << 8); int r = (int)((z >> 1) ^ (0u - (z & 1u)));
                int pa, pr = pred(s, pa), d = w16(r + pr); upd(s, d, pa, pr); v[ch] = w16(s.s1 + d); s.s1 = v[ch]; }
            if (nch == 2) { int R = w16(v[0] - (v[1] >> 1)), L = w16(v[1] + R); p[0] = (u8)L; p[1] = (u8)(L >> 8); p[2] = (u8)R; p[3] = (u8)(R >> 8); }
            else { p[0] = (u8)v[0]; p[1] = (u8)(v[0] >> 8); }
        }
    }
};

// ================================================================= 3P Balanced (-z0) segment codec
// One LZ chunk over the whole 3P segment (window = segment). If 3P passes image geometry (stride, bytes per pixel),
// pixels may first be replaced by their residual against the MED/LOCO-I predictor (chosen by a sample entropy test).
// segment := filter(1) chunkmode(1) chunk
static inline int med(int a, int b, int c) { int mx = std::max(a, b), mn = std::min(a, b); return c >= mx ? mn : (c <= mn ? mx : a + b - c); }
// Order-0 entropy of a buffer, in bits.
static double h0(const u8* d, size_t n) { u32 c[256] = {0}; for (size_t i = 0; i < n; i++) c[d[i]]++; return entropy_bits(c, 256, n); }
// Median-edge (MED) image filter: replace each byte by its prediction error.
static void med_forward(const u8* in, u8* out, size_t n, size_t stride, size_t bpp) {
    for (size_t i = 0; i < n; i++) { int a = i >= bpp ? in[i - bpp] : 0, b = i >= stride ? in[i - stride] : 0, c = i >= stride + bpp ? in[i - stride - bpp] : 0; out[i] = (u8)(in[i] - med(a, b, c)); }
}
// Undo the MED filter in place.
static void med_inverse(u8* d, size_t n, size_t stride, size_t bpp) {
    for (size_t i = 0; i < n; i++) { int a = i >= bpp ? d[i - bpp] : 0, b = i >= stride ? d[i - stride] : 0, c = i >= stride + bpp ? d[i - stride - bpp] : 0; d[i] = (u8)(d[i] + med(a, b, c)); }
}
struct SegHint { int stride = 0, bpp = 0; u64 ats = 0, ate = 0; int channels = 0, width = 0; };
// filter 0: plain LZ   1: MED image residual + LZ   2: audio region split into one Huffman stream per frame byte, rest LZ
inline void enc_segment(const u8* d, size_t n, const SegHint& h, std::vector<u8>& out) {
    static thread_local Scratch S; static thread_local std::vector<u8> f;
    size_t fb = (size_t)h.channels * (size_t)h.width;
    if (h.ate > h.ats && h.ate <= n && h.width == 2 && (h.channels == 1 || h.channels == 2)) {
        out.push_back(2);
        size_t a = (size_t)h.ats, e = (size_t)h.ate, alen = (e - a) / fb * fb;
        static thread_local std::vector<u8> res; res.assign(d + a, d + a + alen);
        LiteAudio(h.channels).forward(res.data(), alen / fb);                 // residuals of the light predictor
        f.assign(d, d + a); f.insert(f.end(), d + a + alen, d + n);          // non-audio bytes (header, tail)
        std::vector<u8> blob; enc_chunk(f.data(), f.size(), blob, S, 3);
        put_var(out, blob.size()); out.insert(out.end(), blob.begin(), blob.end());
        std::vector<u8> lane(alen / fb);
        for (size_t k = 0; k < fb; k++) {                                  // each byte lane: its own LZ chunk (repeats + Huffman)
            for (size_t i = 0; i < lane.size(); i++) lane[i] = res[i * fb + k];
            std::vector<u8> lb; enc_chunk(lane.data(), lane.size(), lb, S, 3);
            put_var(out, lb.size()); out.insert(out.end(), lb.begin(), lb.end());
        }
        return;
    }
    int filt = 0;
    if (h.stride > 0 && h.bpp > 0 && h.bpp <= 8 && (size_t)h.stride < n / 4) {
        f.resize(n); med_forward(d, f.data(), n, (size_t)h.stride, (size_t)h.bpp);
        size_t m = std::min<size_t>(n, (size_t)1 << 20);
        if (h0(f.data(), m) + 0.25 < h0(d, m)) filt = 1;
    }
    out.push_back((u8)filt);
    enc_chunk(filt ? f.data() : d, n, out, S, 3);
}
// Decode one Balanced segment (filter byte + chunk) into dst.
inline void dec_segment(const u8* p, size_t plen, u8* dst, size_t n, const SegHint& h) {
    if (plen < 2) throw Error("turbo: short segment");
    const u8* e = p + plen; int filt = *p++;
    static thread_local std::vector<u8> buf;
    if (filt == 2) {
        size_t fb = (size_t)h.channels * (size_t)h.width;
        if (!(h.ate > h.ats && h.ate <= n && h.width == 2 && (h.channels == 1 || h.channels == 2))) throw Error("turbo: audio segment without audio hint");
        size_t a = (size_t)h.ats, alen = ((size_t)h.ate - a) / fb * fb, rest = n - alen;
        u64 bl = get_var(p, e); if (bl < 1 || (u64)(e - p) < bl) throw Error("turbo: truncated");
        buf.resize(rest + kSlack); dec_chunk(p[0], p + 1, p + bl, buf.data(), rest); p += bl;
        std::memcpy(dst, buf.data(), a); std::memcpy(dst + a + alen, buf.data() + a, rest - a);
        size_t m = alen / fb; static thread_local std::vector<u8> lane; lane.resize(m + kSlack);
        for (size_t k = 0; k < fb; k++) {
            u64 ll = get_var(p, e); if (ll < 1 || (u64)(e - p) < ll) throw Error("turbo: truncated audio lane");
            dec_chunk(p[0], p + 1, p + ll, lane.data(), m); p += ll;
            for (size_t i = 0; i < m; i++) dst[a + i * fb + k] = lane[i];
        }
        LiteAudio(h.channels).inverse(dst + a, alen / fb);
        return;
    }
    if (filt > 1 || (filt && (h.stride <= 0 || h.bpp <= 0 || h.bpp > 8))) throw Error("turbo: bad segment filter");
    buf.resize(n + kSlack);
    dec_chunk(p[0], p + 1, e, buf.data(), n);
    std::memcpy(dst, buf.data(), n);
    if (filt) med_inverse(dst, n, (size_t)h.stride, (size_t)h.bpp);
}

// ================================================================= whole buffers, multi-threaded over chunks
inline unsigned pick_threads(unsigned t, size_t chunks) {
    if (!t) t = std::max(1u, std::thread::hardware_concurrency());
    return (unsigned)std::min<size_t>(t, std::max<size_t>(1, chunks));
}
// MinGW with the "win32" thread model has no std::thread: run chunks one after another there (same output, one core)
#if defined(__MINGW32__) && !defined(_GLIBCXX_HAS_GTHREADS)
#define P3T_NO_STD_THREAD 1
#endif
template <class F> inline void parallel_for(size_t count, unsigned threads, F f) {
#ifdef P3T_NO_STD_THREAD
    threads = 1;
#endif
    if (threads <= 1) { for (size_t i = 0; i < count; i++) f(i); return; }
#ifndef P3T_NO_STD_THREAD
    std::atomic<size_t> next{0}; std::vector<std::thread> pool; std::exception_ptr err; std::atomic<bool> bad{false};
    for (unsigned t = 0; t < threads; t++) pool.emplace_back([&] {
        try { for (size_t i; (i = next++) < count && !bad;) f(i); } catch (...) { if (!bad.exchange(true)) err = std::current_exception(); }
    });
    for (auto& th : pool) th.join();
    if (err) std::rethrow_exception(err);
#endif
}

inline u64 checksum(const u8* p, size_t n);
constexpr u8 kChunkSumFlag = 0x80;   // stream byte 3, bit 7: every chunk carries a 32-bit checksum of its decoded bytes (format 2)
// seeded with the chunk index, so chunks that were swapped or duplicated are caught too
inline u32 chunk_sum(const u8* p, size_t n, size_t index) { u64 h = checksum(p, n) ^ ((u64)(index + 1) * 0x9E3779B97F4A7C15ull); h *= 0xBF58476D1CE4E5B9ull; return (u32)(h ^ (h >> 32)); }

// Stream: "P3T" [chunkLog | 0x80 if chunk checksums] varint(n), then per chunk:
//   mode(1) [varint len if mode 1/2] [varint back if mode 3] [u32 LE checksum of the decoded chunk, if flagged] payload
// v18.43 (TODO 15): mode 3 = "same bytes as the full-size chunk <back> chunks earlier" (no payload). Only written when the
// caller allows it (allowRef); the container then marks the file format 3 so older readers refuse it cleanly.
inline std::vector<u8> compress(const u8* src, size_t n, unsigned threads = 0, int level = 2, bool chunkSums = true, bool allowRef = false, bool* usedRef = nullptr) {
    size_t nc = (n + kChunk - 1) / kChunk;
    std::vector<size_t> ref(nc, 0);                  // 0 = coded here, else distance back to the first chunk with the same bytes
    if (allowRef) {
        std::unordered_map<u64, size_t> first;
        for (size_t c = 0; c < nc; c++) {
            size_t a = c * kChunk; if (n - a < kChunk) break;          // only full-size chunks
            u64 h = checksum(src + a, kChunk);
            auto it = first.find(h);
            if (it == first.end()) first.emplace(h, c);
            else if (std::memcmp(src + it->second * kChunk, src + a, kChunk) == 0) ref[c] = c - it->second;
        }
    }
    std::vector<std::vector<u8>> parts(nc); std::vector<u32> sums(nc, 0);
    // Decode chunks in parallel.
    parallel_for(nc, pick_threads(threads, nc), [&](size_t c) {
        static thread_local Scratch S;
        size_t a = c * kChunk, len = std::min(kChunk, n - a);
        if (!ref[c]) { parts[c].reserve(len / 2 + 64); enc_chunk(src + a, len, parts[c], S, level); }
        if (chunkSums) sums[c] = chunk_sum(src + a, len, c);
    });
    bool any = false;
    std::vector<u8> out(kMagic, kMagic + 3); out.push_back((u8)(P3T_CHUNK_LOG | (chunkSums ? kChunkSumFlag : 0))); put_var(out, n);
    for (size_t c = 0; c < nc; c++) {             // raw chunks: just the mode byte (length is known); coded: mode + varint length
        const auto& p = parts[c];
        if (ref[c]) { out.push_back(3); put_var(out, ref[c]); any = true; }
        else if (p[0] == 0) out.push_back(0);
        else { out.push_back(p[0]); put_var(out, p.size() - 1); }        // mode 1 (LZ v1) or 2 (LZ v2)
        if (chunkSums) for (int i = 0; i < 4; i++) out.push_back((u8)(sums[c] >> (8 * i)));
        if (!ref[c]) out.insert(out.end(), p.begin() + 1, p.end());
    }
    if (usedRef) *usedRef = any;
    return out;
}

// fast 64-bit content checksum (4 lanes, ~10 GB/s) used to verify restored files
inline u64 checksum(const u8* p, size_t n) {
    const u64 K1 = 0x9E3779B185EBCA87ull, K2 = 0xC2B2AE3D27D4EB4Full;
    auto mix = [&](u64 h, u64 w) { h ^= w * K2; h = (h << 31) | (h >> 33); return h * K1; };
    u64 a = n ^ K1, b = n ^ K2, c = ~n, d = n * K1; size_t i = 0;
    for (; i + 32 <= n; i += 32) { a = mix(a, rd64(p + i)); b = mix(b, rd64(p + i + 8)); c = mix(c, rd64(p + i + 16)); d = mix(d, rd64(p + i + 24)); }
    u64 h = mix(mix(mix(mix(K2, a), b), c), d);
    for (; i < n; i++) h = mix(h, p[i]);
    h ^= h >> 29; h *= K1; h ^= h >> 32; return h;
}
// True if p starts a Turbo stream ("P3T").
inline bool is_turbo(const u8* p, size_t n) { return n >= 4 && std::memcmp(p, kMagic, 3) == 0; }

// Original size stored in a Turbo stream (0 if the stream is not valid).
inline u64 declared_size(const u8* p, size_t len) {
    if (!p || len < 5) return 0;
    const u8* e = p + len;
    if (len < 5 || (!is_turbo(p, len) && std::memcmp(p, "P3D", 3) != 0)) return 0;   // v18.44: "P3D" = long-range wrapper (format 3)
    p += 4; try { return get_var(p, e); } catch (...) { return 0; }   // (same position in format 1, 2 and 3 streams)
}
// True if the stream carries per-chunk checksums (format 2+).
inline bool has_chunk_sums(const u8* p, size_t len) { return is_turbo(p, len) && (p[3] & kChunkSumFlag) != 0; }
// Decode a whole Turbo stream held in memory.
inline std::vector<u8> decompress(const u8* p, size_t len, unsigned threads = 0, bool allowRef = false) {
    const u8* e = p + len;
    if (!is_turbo(p, len)) throw Error("turbo: not a Turbo stream");
    if ((p[3] & 0x7F) != P3T_CHUNK_LOG) throw Error("turbo: unsupported chunk size");
    const bool sums = (p[3] & kChunkSumFlag) != 0;
    p += 4; u64 n = get_var(p, e); const u64 cs = kChunk;
    if (n > ((u64)1 << 40)) throw Error("turbo: unsupported parameters");
    size_t nc = (size_t)((n + cs - 1) / cs);
    if (nc > (size_t)(e - p)) throw Error("turbo: truncated");          // every chunk needs at least one byte
    std::vector<const u8*> cp(nc); std::vector<size_t> cl(nc); std::vector<u8> cm(nc); std::vector<u32> cs32(nc, 0); std::vector<size_t> cr(nc, 0);
    bool anyRef = false;
    for (size_t c = 0; c < nc; c++) {
        if (p >= e) throw Error("turbo: truncated");
        cm[c] = *p++; u64 l = 0;
        if (cm[c] == 0) l = std::min<u64>(cs, n - (u64)c * cs); else if (cm[c] == 1 || cm[c] == 2) l = get_var(p, e);
        else if (cm[c] == 3 && allowRef) {           // v18.43: copy of an earlier full-size coded chunk
            u64 back = get_var(p, e);
            if (back == 0 || back > c || n - (u64)c * cs < cs || cm[c - (size_t)back] == 3) throw Error("turbo: bad chunk reference");
            cr[c] = c - (size_t)back; anyRef = true;
        }
        else throw Error("turbo: bad chunk mode");
        if (sums) { if (e - p < 4) throw Error("turbo: truncated"); cs32[c] = (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24); p += 4; }
        if ((u64)(e - p) < l) { throw Error("turbo: truncated"); } cp[c] = p; cl[c] = (size_t)l; p += l;
    }
    std::vector<u8> out((size_t)n);
    auto where = [&](size_t c) { size_t a = c * kChunk, l = std::min(kChunk, (size_t)n - a); return "block " + std::to_string(c + 1) + " of " + std::to_string(nc) + " (original bytes " + std::to_string(a) + "-" + std::to_string(a + l - 1) + ")"; };
    // Decode chunks in parallel.
    parallel_for(nc, pick_threads(threads, nc), [&](size_t c) {
        if (cm[c] == 3) return;
        static thread_local std::vector<u8> buf; buf.resize(kChunk + kSlack);    // private padded buffer: wild copies stay inside
        size_t a = c * kChunk, l = std::min(kChunk, (size_t)n - a);
        try { dec_chunk(cm[c], cp[c], cp[c] + cl[c], buf.data(), l); }
        catch (const Error& x) { throw Error(where(c) + " cannot be decoded (" + std::string(x.what()).substr(std::string(x.what()).find(':') == std::string::npos ? 0 : std::string(x.what()).find(':') + 2) + ")"); }
        if (sums && chunk_sum(buf.data(), l, c) != cs32[c]) throw Error(where(c) + " failed its checksum");
        std::memcpy(out.data() + a, buf.data(), l);
    });
    if (anyRef) parallel_for(nc, pick_threads(threads, nc), [&](size_t c) {   // sources are coded chunks, all decoded above
        if (cm[c] != 3) return;
        std::memcpy(out.data() + c * kChunk, out.data() + cr[c] * kChunk, kChunk);
        if (sums && chunk_sum(out.data() + c * kChunk, kChunk, c) != cs32[c]) throw Error(where(c) + " failed its checksum");
    });
    out.resize((size_t)n);
    return out;
}
}  // namespace p3turbo
