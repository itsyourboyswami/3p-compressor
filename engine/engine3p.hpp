// Copyright (c) 2025-2026 Pankaj KC. All rights reserved. Proprietary - see LICENSE.
// =============================================================================
// 3P Compressor v18.48 - Production-Hardened Universal Lossless Engine (engine3p.hpp)
//   v18.44: format 4 (written only when used): Turbo long-range wrapper, record transform for Fast/Balanced, zlib/gzip/zlib-ng
//           exact predictor modes for deflate recipes; Fast samples 4 places before turning dedup off.
//   v18.43: format 3 block kinds (written only when they help): Turbo chunk references, raw 64 KiB sub-blocks in Fast/Balanced,
//           Fast-coded blocks inside Max files; degenerate generator states rejected (zeros files). Older files unchanged.
//   v18.42: --block-size (Options::blockCode) - smaller independent blocks for many-core restore; stored in the existing header field, no format change.
//   v18.41: identical output on every thread count, OS, CPU and compiler - segment size no longer depends on the
//           thread count; every encoder decision uses integer math (p3turbo::log2_q32), no libm or FMA effects;
//           deterministic sort tie-breaks. Same format 2.0. Checked by tests/golden (CI on 7 platforms).
//   v18.40: .3p format 2.0 - 14-byte versioned header (signature, major/minor, codec, flags, CRC), CRC over the codec header,
//           32-bit checksum per Turbo chunk, errors name the damaged block; Options::maxOutputBytes / Status::LimitExceeded;
//           libFuzzer + ASan/UBSan harness in fuzz/. Reads format 1 (18.37-18.39) files. See FORMAT.md.
//   v18.33: Turbo mode (-z / -z1): speed-first LZ + 4-stream Huffman codec in turbo3p.hpp, own '3PTZ' container, multi-threaded 1 MB chunks
//   v18.32: JPEG model v3 - Cb->Cr cross-colour contexts, DC boundary-spread context, 2nd APM, decaying mixer rate, retuned (+0.6% on photo corpus)
//   v18.30: JPEG model v2 - 7x7 interior first, edge + DC prediction from neighbour pixel continuity, 9-context mixing + APM, self-verified (22% vs 16% on test photo)
//   v18.18: Mode 6 compact bitmap+varint 14-bit rANS header (-420B table tax),
//           head-to-head Mode 6 vs Mode 1 selection, H>=7.995 No-Harm threshold
//   v18.30: Production security & correctness hardening (bshuf raw-fallback fix,
//           bounds-checked rANS/JPEG/header parsers, overflow-safe varints & LZ77 scoring,
//           single-match LZ77 fix, Mode 4 rANS fix, C++17 UB elimination, hardened solid .3pa)
//   v18.16: Duplicate-aware No-Harm Gatekeeper (catches duplicated H=8.0 blocks) +
//           phase-safe LZ77 indexing for H=5.5..7.0 (eliminates skip-phase misses)
//   v18.11: No-Harm / No-Compression Gatekeeper (H0 >= 7.99 && delta-H1 >= 7.99 -> instant raw passthrough)
//   v18.10: Parallel embedded-JPEG DCT container recompression (PDF/3PA/DOCX/TAR),
//           kind==12 deflate header fix, <=4MB single-segment window, LZ77 <5% trap fix
// =============================================================================
// Universal Pipeline (Automatic Format & Entropy Routing):
//   0. Baseline JPEG      -> Lossless quantized DCT coefficient recompression
//   0b. Deflate Streams   -> Bit-exact zlib inflate/re-deflate unwrap (PNG/ZIP/PDF/GZ)
//   1. MT19937 PRNG       -> Exact 2.5 KB generator-state capture + verification
//   2. WAV / BMP Headers  -> Adaptive stereo PCM & 2D spatial pixel models
//   3. Global Dedup (v18.6+):
//        * In-RAM 2-way associative 16-byte rolling hash (files <= 256 MB)
//        * 8-byte u64 word match extension + repeat-distance continuation probe
//        * Split-stream + 4-LRU MTF distance-coded rANS header (kind = 10)
//   4. Entropy-Adaptive Segment Calibration (v18.7+ choose_seg_code):
//        * Deduped streams : 1 MB (<4M), 4 MB (4..48M), 8 MB (48..128M), 16 MB (>128M)
//        * Low H0 (< 3.5)  : 4 waves/core (256 KB..2 MB) for L2/L3 cache speed
//        * Mid H0 (3.5-6.5): 2 waves/core (512 KB..8 MB) to cut rANS table tax
//        * High H0 (>= 6.5): 1 wave/core  (512 KB..16 MB) + raw-passthrough gatekeeper
//   5. Dual Entropy Engines:
//        * Fast (-f, default): Multi-threaded LZ77 + Lazy Matching + 14-bit rANS
//        * Max  (-m)         : Multi-threaded Bit-Level PAQ Context Mixer (AVX2)
//   6. Integrity Guarantee:
//        * Per-segment + whole-file CRC-32 verification; automatic raw-passthrough
//          gatekeeper guarantees incompressible H=8.0 noise never bloats.
// =============================================================================
// engine3p.hpp - the 3P compression engine (portable C++17, header-only).
//
//  .3p file layout
//    [0xB3] [varint nameLen] [name, UTF-8] [varint originalSize] [u8 tableBits] [varint pixelStride] ([u8 bytesPerPixel])
//    then one FRAME per 8 MiB segment of the original:
//    [varint payloadLen*2 + modeled] [crc32 of the original segment, 4 bytes LE] [payload]
//
//  * Deflate streams (PNG / ZIP / GZ / zlib / PDF) that zlib's algorithm reproduces exactly are stored inflated (header kind 9).
//    PNG IDAT data is additionally unfiltered to pixels (pix contexts in the model); level-0 stored-block streams are recorded by block length.
//  * Segments are independent, so compression AND extraction run on every CPU core.
//  * Inside a modeled segment: 16 KB blocks, each coded by the model, stored raw, or skipped without
//    touching the model (long incompressible runs run ~15x faster than modeled data).
//  * Integer-only model (context mixing + match + SSE): bit-identical on every machine and compiler.
//  * Memory is bounded: one model (~110 MB) + two 8 MB buffers per worker thread; tables are
//    lazily committed (calloc), so small or incompressible inputs touch very little RAM.
#pragma once
// Optimization stack feature toggles (identical .3p output, ratio untouched):
//   P3_LAYER1_PREFETCH      : 1 (default ON)  - Byte/nibble-boundary prefetch in Model::update()
//   P3_LAYER2_BRANCHLESS_AC : 0 (default OFF) - Branchless arithmetic-coder norm (opt-in; regressed vs L1 on x86-64 GCC)
#ifndef P3_LAYER1_PREFETCH
#define P3_LAYER1_PREFETCH 1
#endif
#ifndef P3_LAYER2_BRANCHLESS_AC
#define P3_LAYER2_BRANCHLESS_AC 0
#endif
//   P3_AVX2_MIXER           : 1 (default ON when compiled with -mavx2 / /arch:AVX2) - 100% bit-identical AVX2 3x16 mixer
#ifndef P3_AVX2_MIXER
#if defined(__AVX2__)
#define P3_AVX2_MIXER 1
#else
#define P3_AVX2_MIXER 0
#endif
#endif
//   P3_FAST_TRIALS          : 1 (default ON)  - Smaller trial-encode windows (32-64 KB) for faster compression (same .3p format)
#ifndef P3_FAST_TRIALS
#define P3_FAST_TRIALS 1
#endif
#if P3_AVX2_MIXER
#include <immintrin.h>
#endif

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <new>
#include <string>
#include <vector>
#include <numeric>
#ifdef _WIN32
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601   // Windows 7+: condition variables
#endif
#ifndef WINVER
#define WINVER 0x0601
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <wchar.h>
#else
#include <condition_variable>
#include <mutex>
#include <thread>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#include "turbo3p.hpp"
#include "lpc3p.hpp"     // v18.48: fast LPC audio frames for Balanced WAV
// MSVC: compiler intrinsics must be declared at global scope (the includes further down sit inside namespaces
// and are no-ops once these have run). Without this, __cpuid / __cpuidex are hidden inside a namespace.
#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
#include <immintrin.h>
#endif
namespace p3 {
namespace fs = std::filesystem;
typedef uint8_t u8; typedef uint16_t u16; typedef uint32_t u32; typedef uint64_t u64;
typedef int16_t i16; typedef int32_t i32; typedef int64_t i64;

constexpr int kVersionMajor = 18;
constexpr int kVersionMinor = 41;
constexpr int kVersionPatch = 0;
// Version of this engine, shown by the CLI, GUI and library.
inline const char* version_string() { return "18.48.1"; }
// ---- .3p format 2 (v18.40): every file starts with a 14-byte versioned header (see FORMAT.md)
//   0  6  signature 89 33 50 0D 0A 1A  ("\x893P\r\n\x1a": catches text-mode / line-ending damage)
//   6  1  format major (2)   - readers refuse a higher major
//   7  1  format minor (0)   - additive changes only; readers accept any minor
//   8  1  codec: 1 = 3P core (Fast / Max / Balanced), 2 = Turbo
//   9  1  flags (0; reserved)
//  10  4  CRC-32 of bytes 0..9, little-endian
constexpr u8 kFormatSig[6] = {0x89, '3', 'P', 0x0D, 0x0A, 0x1A};
constexpr int kFormatMajor = 7, kFormatMinor = 0, kOuterLen = 14;   // v18.43: format 3 = format 2 + new block kinds (FORMAT.md section 6:
// readers must understand them, so the major goes up). Written only when a file uses them; otherwise the file is format 2.0.
constexpr u8 kFlagExt = 1;   // internal: Header::oflags bit set when the file is format 3 or later
constexpr u8 kFlagExt7 = 4;  // v18.48: format 7 = format 6 + LPC audio frames (block kind 3)
constexpr u8 kFlagExt4 = 2;  // v18.44: format 4 = format 3 + Turbo long-range wrapper, record transform, new deflate recipe modes
constexpr u8 kCodecCore = 1, kCodecTurbo = 2;
constexpr u8 kMagic = 0xB8;    // v18.37: Balanced optimal parse + offset slots; v18.36: Balanced (-z0) LZ v2 chunks; v18.35: Balanced audio + dedup changed; v18.32: JPEG coefficient model changed (v18.31: Max-mode model), older .3p files are rejected cleanly instead of mis-decoded
constexpr size_t kSegment = (size_t)8 << 20;    // independent unit of parallel work
constexpr size_t kBlock = 1u << 14;             // model / raw / skip decision granularity
constexpr size_t kMaxName = 1000;
// File extension for compressed files.
inline const char* extension() { return ".3p"; }



// ------------------------------------------------------------------ public API
enum class Status { Ok, Cancelled, IoError, BadFormat, Corrupt, OutOfMemory, DiskFull, LimitExceeded };
// Outcome of a compress / restore call: status, sizes, output path and the stored name.
struct Result {
    Status status = Status::Ok;
    std::string message;
    u64 inSize = 0, outSize = 0;     // compress: original / .3p size.  restore: .3p / restored size
    fs::path outPath;
    std::string storedName;          // original file name (UTF-8) kept in the metadata
    bool isSolid = false;            // true when archive is a multi-file solid .3pa container
    size_t fileCount = 0;            // number of files packed/unpacked for solid archives
};
// Settings for one compress or restore job (mode, threads, limits, output folder).
struct Options {
    unsigned threads = 0;            // 0 = automatic
    u64 memoryBudget = 0;            // bytes the engine may use for worker models; 0 = no limit
    bool verify = false;             // decode every segment right after encoding it
    bool dedup = true;               // find long-distance duplicates (any distance) before compressing
    bool detect = true;              // detect headerless PCM audio and fixed-size records / image rows
    bool noDeflate = false;          // v18.39 internal: skip the deflate-stream transform (Fast mode tries both and keeps the smaller)
    bool noUnwrap = false;           // v18.39 (-u / --no-unwrap): skip deflate-stream and JPEG models - fastest restore, larger PDF/Office/JPEG files
    bool fast = true;                // true = fast 8MB LZ+rANS (default), false = classical bit-level PAQ (-m)
    int turbo = 0;                   // v18.33: 0 = off, 1 = Turbo (fastest LZ+Huffman), 2 = Turbo default (lazy, 2-way matching)
    bool balanced = false;           // v18.34: -z0 Balanced = 3P pipeline (audio/dedup/exec/image transforms) + Turbo level-3 LZ segments; skips slow-to-decode JPEG/deflate models
    fs::path outDir;                 // empty = next to the source file
    u64 maxOutputBytes = 0;          // v18.40: restore refuses files whose original size is larger (0 = no limit)
    int blockCode = 0;               // v18.42 (TODO 12, --block-size): independent block size code 0..5 = 8M/4M/2M/1M/512K/256K; stored in the header, never depends on threads
};
// progress(fractionDone 0..1, outputBytesSoFar). Return false to cancel. Called ~10x per second.
typedef std::function<bool(double, u64)> ProgressFn;

// ------------------------------------------------------------------ platform threading (no std::thread on Windows,
// so there is no dependency on the MinGW threading model)
namespace sys {
#ifdef _WIN32
class Mutex { CRITICAL_SECTION cs_; public:
    // Windows mutex built on a critical section (avoids MinGW's std::thread dependency).
    Mutex() { InitializeCriticalSection(&cs_); } ~Mutex() { DeleteCriticalSection(&cs_); }
    Mutex(const Mutex&) = delete; Mutex& operator=(const Mutex&) = delete;
    // Lock / unlock the critical section; native() gives it to the condition variable.
    void lock() { EnterCriticalSection(&cs_); } void unlock() { LeaveCriticalSection(&cs_); } CRITICAL_SECTION* native() { return &cs_; } };
// Windows condition variable used with Mutex.
class CondVar { CONDITION_VARIABLE cv_; public:
    // Create the condition variable.
    CondVar() { InitializeConditionVariable(&cv_); }
    CondVar(const CondVar&) = delete; CondVar& operator=(const CondVar&) = delete;
    // Wake every waiting thread.
    void notify_all() { WakeAllConditionVariable(&cv_); }
    // Wait until notified (the mutex is released while waiting).
    void wait(Mutex& m) { SleepConditionVariableCS(&cv_, m.native(), INFINITE); }
    // Wait until notified or until `ms` milliseconds pass.
    void wait_ms(Mutex& m, unsigned ms) { SleepConditionVariableCS(&cv_, m.native(), ms); } };
class Thread { HANDLE h_ = nullptr; std::function<void()> fn_;
    // Thread entry point: runs the stored function.
    static DWORD WINAPI tramp(LPVOID p) { static_cast<Thread*>(p)->fn_(); return 0; }
public:
    // Threads cannot be copied (they own an OS handle).
    Thread() {} Thread(const Thread&) = delete; Thread& operator=(const Thread&) = delete;
    // Start the thread running `f`; false if the OS refused.
    bool start(std::function<void()> f) { fn_ = std::move(f); h_ = CreateThread(nullptr, 0, tramp, this, 0, nullptr); return h_ != nullptr; }
    // Wait for the thread to end and release its handle.
    void join() { if (h_) { WaitForSingleObject(h_, INFINITE); CloseHandle(h_); h_ = nullptr; } }
    // A thread is always joined before it is destroyed.
    ~Thread() { join(); } };
// Number of logical processors (at least 1).
inline unsigned hardware_threads() { SYSTEM_INFO si; GetSystemInfo(&si); return si.dwNumberOfProcessors ? (unsigned)si.dwNumberOfProcessors : 1u; }
#else
class Mutex { std::mutex m_; public: void lock() { m_.lock(); } void unlock() { m_.unlock(); } };
// Condition variable for the std::thread build (non-Windows).
class CondVar { std::condition_variable_any cv_; public:
    // Wake every waiting thread.
    void notify_all() { cv_.notify_all(); }
    // Wait until notified.
    void wait(Mutex& m) { cv_.wait(m); }
    // Wait until notified or until `ms` milliseconds pass.
    void wait_ms(Mutex& m, unsigned ms) { cv_.wait_for(m, std::chrono::milliseconds(ms)); } };
// Thread wrapper for the std::thread build (non-Windows).
class Thread { std::thread t_; public:
    // Start the thread running `f`; false if the system refused.
    bool start(std::function<void()> f) { try { t_ = std::thread(std::move(f)); return true; } catch (...) { return false; } }
    // Join on request and always before destruction.
    void join() { if (t_.joinable()) t_.join(); } ~Thread() { join(); } };
// Number of hardware threads (at least 1).
inline unsigned hardware_threads() { unsigned n = std::thread::hardware_concurrency(); return n ? n : 1u; }
#endif
struct Lock { Mutex& m; explicit Lock(Mutex& mm) : m(mm) { m.lock(); } ~Lock() { m.unlock(); } };
}  // namespace sys

// ------------------------------------------------------------------ internals
namespace detail {

struct Failure { Status status; std::string msg; };
struct Cancelled {};

// Clamp v to [lo, hi].
inline int clampi(int v, int lo, int hi) { return v < lo ? lo : (v > hi ? hi : v); }
// Smallest k with 2^k >= x.
inline int ceil_log2(u64 x) { int k = 0; while (k < 63 && ((u64)1 << k) < x) k++; return k; }

#if defined(_MSC_VER)
#include <intrin.h>
#include <xmmintrin.h>
inline void p3_prefetch(const void* p) { _mm_prefetch(static_cast<const char*>(p), _MM_HINT_T0); }
// Count of leading zero bits (MSVC intrinsic).
inline u32  p3_clz32(u32 x) { unsigned long idx; _BitScanReverse(&idx, x); return 31u - (u32)idx; }
// Reverse the byte order of a 32-bit value (MSVC intrinsic).
inline u32  p3_bswap32(u32 x) { return _byteswap_ulong(x); }
#else
inline void p3_prefetch(const void* p) { __builtin_prefetch(p, 0, 3); }
// Count of leading zero bits (GCC / Clang builtin).
inline u32  p3_clz32(u32 x) { return (u32)__builtin_clz(x); }
// Reverse the byte order of a 32-bit value (GCC / Clang builtin).
inline u32  p3_bswap32(u32 x) { return __builtin_bswap32(x); }
#endif

template <class T> struct Arr {                  // zero-initialised, lazily committed & reused across segments
    T* p = nullptr; size_t cap = 0;
    // Arrays are not copyable: they own a large buffer.
    Arr() {} Arr(const Arr&) = delete; Arr& operator=(const Arr&) = delete;
    // Make room for n zeroed elements, reusing the old buffer when it is big enough.
    void alloc(size_t n) {
        size_t need = n ? n : 1;
        if (p && cap >= need) { std::memset(p, 0, need * sizeof(T)); return; }
        std::free(p); p = (T*)std::calloc(need, sizeof(T)); if (!p) { cap = 0; throw std::bad_alloc(); }
        cap = need;
    }
    // Free the buffer.
    ~Arr() { std::free(p); }
    T& operator[](size_t i) { return p[i]; }
};

// Lookup tables shared by every context-mixing model: stretch, squash, adaptation rates, integer log2.
struct Tables {
    short stretch_[4096]; int dt_[1024]; u32 lg1_[4097];   // lg1_: -log2(p/4096) in Q16, integer (deterministic)
    // Logistic squash: maps a stretched value (-2047..2047) to a probability 0..4095.
    static int squash(int d) {
        static const int t[33] = {1,2,3,6,10,16,27,45,73,120,194,310,488,747,1101,1546,2047,
            2549,2994,3348,3607,3785,3901,3975,4022,4050,4068,4079,4085,4089,4092,4093,4094};
        if (d > 2047) return 4095;
        if (d < -2047) return 0;
        int w = d & 127; d = (d >> 7) + 16;
        return (t[d] * (128 - w) + t[d + 1] * w + 64) >> 7;
    }
    // Build the tables once (deterministic integer math only).
    Tables() {
        int pi = 0;
        for (int x = -2047; x <= 2047; x++) { int v = squash(x); for (int i = pi; i <= v; i++) stretch_[i] = (short)x; pi = v + 1; }
        for (int i = pi; i < 4096; i++) stretch_[i] = 2047;
        for (int i = 0; i < 1024; i++) dt_[i] = 16384 / (i + i + 3);
        for (int i = 1; i < 4096; i++) lg1_[i] = (u32)(((u64)12 << 16) - (p3turbo::log2_q32((u64)i) >> 16));   // encoder-only decision aid
        lg1_[0] = lg1_[4096] = 12u << 16;
    }
};
inline const Tables g_tables;
// Access the shared tables.
inline const Tables& tables() { return g_tables; }
// Shorthand for Tables::squash.
inline int squash(int d) { return Tables::squash(d); }

constexpr u32 kInit = 0x80000000u;               // counters are stored XOR kInit so zeroed memory means p=0.5, n=0
// Update a probability counter toward bit y; `limit` caps how slowly it adapts.
inline void sm_up(u32* t, int y, int limit) {
    const Tables& T = tables();
    int n = (int)(*t & 1023), p = (int)(*t >> 10);
    if (n < limit) ++*t; else *t = (*t & 0xfffffc00u) | (u32)limit;
    i64 d = (((i64)(y << 22) - p) >> 3) * T.dt_[n];
    *t = (u32)((i64)*t + (d & ~(i64)1023));
}
// Mix a value into a 32-bit context hash.
inline u32 hmix(u32 h, u32 v) {
    h ^= v + 0x9E3779B9u + (h << 6) + (h >> 2);
    h *= 0x85EBCA6Bu; h ^= h >> 15; h *= 0xC2B2AE35u; h ^= h >> 13;
    return h;
}

// Adaptive probability map: refines a probability given a small context (secondary estimation).
struct APM {
    std::vector<u16> t; int idx = 0;
    // Allocate n contexts of 24 interpolation buckets, initialised to the identity mapping.
    void init(int n) {
        t.resize((size_t)n * 24); idx = 0;
        for (int i = 0; i < n; i++) for (int j = 0; j < 24; j++) t[(size_t)i * 24 + j] = (u16)(squash(((j * 2 + 1) * 4096) / 48 - 2048) * 16);
    }
    // Refined probability for input probability pr in context cx (remembers the bucket for up()).
    int pp(int pr, int cx) {
        int s = (tables().stretch_[pr] + 2048) * 23, wt = s & 0xfff;
        cx = cx * 24 + (s >> 12); idx = cx + (wt >> 11);
        return (t[cx] * (4096 - wt) + t[cx + 1] * wt) >> 16;
    }
    // Move the last used bucket toward the coded bit y.
    void up(int y) { int g = (y << 16) + (y << 7) - y - y; t[idx] = (u16)(t[idx] + ((g - t[idx]) >> 7)); }
};

// ------------------------------------------------------------------ what the model is told about the data
// PCM WAV audio (8/16/24-bit, 1-8 channels): the "data" chunk is turned into prediction residuals before modelling.
struct Audio {
    u64 dataOff = 0, dataLen = 0; int channels = 0, width = 0;
    // True when the file holds PCM audio this engine models.
    bool on() const { return channels > 0; }
    // Bytes per audio frame (all channels of one sample).
    int frame() const { return channels * width; }
};
// whole audio frames of segment [segStart, segStart+L) as local offsets [ts, te); empty region -> ts == te == 0
inline void audio_region(const Audio& a, u64 segStart, size_t L, size_t& ts, size_t& te) {
    ts = te = 0; if (!a.on()) return;
    u64 f = (u64)a.frame(), e = segStart + L;
    u64 lo = std::max(segStart, a.dataOff), hi = std::min(e, a.dataOff + a.dataLen);
    if (hi <= lo) return;
    u64 rel = (lo - a.dataOff) % f; if (rel) lo += f - rel;
    if (lo >= hi) return;
    hi = lo + ((hi - lo) / f) * f; if (hi <= lo) return;
    ts = (size_t)(lo - segStart); te = (size_t)(hi - segStart);
}
struct Hint {                                       // per-segment hints for the model contexts
    int stride = 0, bpp = 0;                        // BMP pixel geometry
    bool pix = false; int phase = 0;                // PNG pixels: richer image contexts; phase = channel index of local byte 0
    u64 ats = 0, ate = 0; int channels = 0, width = 0;   // audio residual region (local offsets)
};

// ------------------------------------------------------------------ the model
class Model {
public:
    // v18.31 Max-mode tuning (see README): 11 hashed byte contexts (adds order-5 and order-6), match recovery after a mismatch,
// faster-adapting counters, and a much larger minimum length for the duplicate-removal stage in Max mode.
#ifndef EXP_NBYTE
#define EXP_NBYTE 11
#endif
#ifndef EXP_RECOVER
#define EXP_RECOVER 16
#endif
    static constexpr int NBIT = 5, NBYTE = EXP_NBYTE, NCTX = NBIT + NBYTE, N_IN = NCTX + 2, MW = (N_IN + 7) / 8 * 8;
    #ifndef EXP_LIMIT
#define EXP_LIMIT 7
#endif
#ifndef EXP_LIMLO
#define EXP_LIMLO 127
#endif
#ifndef EXP_LR1
#define EXP_LR1 32
#endif
#ifndef EXP_LR2
#define EXP_LR2 4
#endif
    static constexpr int MINLEN = 4, LIMIT = EXP_LIMIT, LR1 = EXP_LR1, LR2 = EXP_LR2, BIAS = 77;

    Model() = default;
    // Create a model sized for a segment of len bytes.
    Model(u64 len, int tbMax, const Hint& hint) { reset(len, tbMax, hint); }

    // Reset all model state for a new segment (tables, mixer, contexts).
    void reset(u64 len, int tbMax, const Hint& hint) {
        byteTb_ = clampi(ceil_log2(len ? len * 8 : 1) + 1, 16, tbMax);
        mtBits_ = clampi(ceil_log2(len ? len : 1) + 1, 12, tbMax);
        u64 w = 4096; while (w < len && w < ((u64)1 << 24)) w <<= 1;
        ring_ = (size_t)w; mask_ = w - 1;
        static const int ords[NBIT] = {2, 4, 8, 12, 16};
        for (int i = 0; i < NCTX; i++) tab_[i].alloc((size_t)1 << (i < NBIT ? ords[i] : byteTb_));
        buf_.alloc(ring_); mtab_.alloc((size_t)1 << mtBits_);
        for (int i = 0; i < 64; i++) { mm_[i] = kInit; } mmiss_ = 0;
        mix1_.assign((size_t)256 * MW, 9830); mix2_.assign((size_t)216 * MW, 9830); mix3_.assign((size_t)256 * MW, 9830);
        for (int i = 0; i < 8; i++) for (int j = 0; j < 4; j++) mixf_[i][j] = 21845;
        a1_.init(256); a2_.init(65536);
        hist_ = 0; c0_ = 1; c1_ = 0; c2_ = 0; c3_ = 0; c4_ = 0; word_ = 0;
        pos_ = 0; stride_ = 0; bpp_ = 0; phase_ = 0; pix_ = false;
        ats_ = 0; ate_ = 0; ach_ = 0; aw_ = 0;
        blen_ = 0; mptr_ = 0; mlen_ = 0; mexp_ = -1; mctx_ = 0; pf_ = 2048;
        if (hint.stride > 0 && hint.bpp > 0 && (u64)hint.stride + (u64)hint.bpp + 8 < ring_ / 2) { stride_ = hint.stride; bpp_ = hint.bpp; pix_ = hint.pix; phase_ = hint.phase; }
        if (hint.channels > 0 && hint.width > 0 && hint.ate > hint.ats) { ats_ = hint.ats; ate_ = hint.ate; ach_ = hint.channels; aw_ = hint.width; }
        setByteCtx();
#if P3_LAYER1_PREFETCH
        prefetchBases(0u);
#endif
    }

    // Predict the probability (0..4095) that the next bit is 1.
    int predict() {
        const Tables& T = tables();
        static const int ords[NBIT] = {2, 4, 8, 12, 16};
        // Bit-history contexts (the last 2 to 16 bits) pick their counters.
        for (int i = 0; i < NBIT; i++) slot_[i] = &tab_[i][hist_ & ((1u << ords[i]) - 1)];
#if !P3_LAYER1_PREFETCH
        if (pos_ == 0 || pos_ == 4)                       // one cache line (16 counters) per nibble context
            for (int i = 0; i < NBYTE; i++) base_[i] = (hmix(bh_[i], pos_ == 0 ? 0u : c0_) >> (32 - byteTb_)) & ~15u;
#endif
        // Byte contexts: one counter per partial nibble inside a cache line chosen per nibble.
        int j = pos_ & 3;
        u32 nib = j == 0 ? 1u : ((1u << j) | (c0_ & ((1u << j) - 1)));
        for (int i = 0; i < NBYTE; i++) slot_[NBIT + i] = &tab_[NBIT + i][base_[i] + nib];
        // Every counter becomes a stretched probability: one input of the mixers.
        for (int i = 0; i < NCTX; i++) {
            u32 t = *slot_[i] ^ kInit;
            st_[i] = (t & 1023) ? T.stretch_[clampi((int)(t >> 20), 4, 4091)] : 0;
        }
        // Match model: if an earlier copy of the data predicts this bit, add its vote.
        mctx_ = 0; mexp_ = -1; st_[NCTX] = 0;
        if (mptr_) {
            u32 pb = (u32)buf_[(size_t)(mptr_ & mask_)] | 256u;
            if ((pb >> (8 - pos_)) == c0_) {
                mexp_ = (int)((pb >> (7 - pos_)) & 1);
                mctx_ = mmiss_ ? 32 + (int)(mlen_ < 15 ? mlen_ : 15) + (mmiss_ > 2 ? 16 : 0) : 1 + (int)(mlen_ < 30 ? mlen_ : 30);
                int s = T.stretch_[clampi((int)(mm_[mctx_] >> 20), 41, 4055)];
                st_[NCTX] = mexp_ ? s : -s;
            }
        }
        // Bias input, then three weight sets: by partial byte, by match state, by previous byte.
        st_[NCTX + 1] = BIAS;
        int mb = mexp_ < 0 ? 0 : 1 + (int)((mlen_ < 15 ? mlen_ : 15) / 2);
        wsel_[0] = &mix1_[(size_t)c0_ * MW];
        wsel_[1] = &mix2_[(size_t)(((mb * 3) + (mexp_ + 1)) * 8 + pos_) * MW];
        wsel_[2] = &mix3_[(size_t)c1_ * MW];
// Three mixers: weighted sums of all inputs (AVX2 path, then the plain C++ path).
#if P3_AVX2_MIXER
        __m256i sv[MW / 8], svh[MW / 8];
        for (int v = 0; v < MW / 8; v++) { sv[v] = _mm256_loadu_si256((const __m256i*)(st_ + 8 * v)); svh[v] = _mm256_srli_epi64(sv[v], 32); }
        for (int k = 0; k < 3; k++) {
            __m256i acc = _mm256_setzero_si256();
            for (int v = 0; v < MW / 8; v++) {
                const __m256i w = _mm256_loadu_si256((const __m256i*)(wsel_[k] + 8 * v));
                acc = _mm256_add_epi64(acc, _mm256_add_epi64(_mm256_mul_epi32(w, sv[v]), _mm256_mul_epi32(_mm256_srli_epi64(w, 32), svh[v])));
            }
            __m128i lo = _mm256_castsi256_si128(acc);
            __m128i hi = _mm256_extracti128_si256(acc, 1);
            __m128i sum2 = _mm_add_epi64(lo, hi);
            i64 s = (i64)_mm_cvtsi128_si64(sum2) + (i64)_mm_cvtsi128_si64(_mm_srli_si128(sum2, 8));
            int d = clampi((int)(s >> 16), -2047, 2047);
            p1_[k] = squash(d); st2_[k] = d;
        }
#else
        for (int k = 0; k < 3; k++) {
            i64 s = 0;
            for (int i = 0; i < N_IN; i++) s += (i64)wsel_[k][i] * st_[i];
            int d = clampi((int)(s >> 16), -2047, 2047);
            p1_[k] = squash(d); st2_[k] = d;
        }
#endif
        // A small final mixer combines the three; two APMs refine the result.
        st2_[3] = BIAS;
        i64 s = 0;
        for (int i = 0; i < 4; i++) s += (i64)mixf_[pos_][i] * st2_[i];
        int d = clampi((int)(s >> 16), -2047, 2047);
        pf_ = clampi(squash(d), 1, 4095);
        int a1 = a1_.pp(pf_, (int)c0_), a2 = a2_.pp(pf_, (int)((c1_ << 8) | c0_));
        return clampi((2 * pf_ + a1 + a2 + 2) >> 2, 1, 4095);
    }

    // Train every component on the coded bit y and move to the next bit.
    void update(int y) {
// Optional build flag: prefetch the memory the next bit will use.
#if P3_LAYER1_PREFETCH
        u32 next_mh = 0;
        if (pos_ == 3) {
            u32 next_c0 = (c0_ << 1) | (u32)y;
            prefetchBases(next_c0);
            p3_prefetch(&a2_.t[(size_t)((c1_ << 8) | next_c0) * 24]);
        } else if (pos_ == 7) {
            u32 c = ((c0_ << 1) | (u32)y) & 255u;
            c4_ = c3_; c3_ = c2_; c2_ = c1_; c1_ = c;
            if ((c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57))
                word_ = (word_ * 263u + c + 1u) & 0xFFFFFFu;
            else
                word_ = 0;
            buf_[(size_t)(blen_ & mask_)] = (u8)c;
            blen_++;
            setByteCtx();
            prefetchBases(0u);
            if (blen_ >= (u64)MINLEN) {
                next_mh = hmix(hmix(hmix((u32)back(1), (u32)back(2)), (u32)back(3)), (u32)back(4)) >> (32 - mtBits_);
                p3_prefetch(&mtab_[next_mh]);
            }
            p3_prefetch(&a2_.t[(size_t)((c << 8) | 1u) * 24]);
            p3_prefetch(&mix3_[(size_t)c * MW]);
        }
#endif
// Train the three mixers on their error (skipped when the error is tiny).
#if P3_AVX2_MIXER
        __m256i us[MW / 8];
        for (int v = 0; v < MW / 8; v++) us[v] = _mm256_loadu_si256((const __m256i*)(st_ + 8 * v));
        const __m256i urnd = _mm256_set1_epi32(0x8000);
        for (int k = 0; k < 3; k++) {
            int e0 = (y << 12) - p1_[k];
            if (e0 > 6 || e0 < -6) {
                const __m256i uerr = _mm256_set1_epi32(e0 * LR1);
                for (int v = 0; v < MW / 8; v++) {
                    __m256i d = _mm256_srai_epi32(_mm256_add_epi32(_mm256_mullo_epi32(us[v], uerr), urnd), 16);
                    __m256i w = _mm256_loadu_si256((const __m256i*)(wsel_[k] + 8 * v));
                    _mm256_storeu_si256((__m256i*)(wsel_[k] + 8 * v), _mm256_add_epi32(w, d));
                }
            }
        }
#else
        for (int k = 0; k < 3; k++) {
            int e0 = (y << 12) - p1_[k];
            if (e0 > 6 || e0 < -6) {
                int err = e0 * LR1;
                for (int i = 0; i < N_IN; i++) wsel_[k][i] += (st_[i] * err + 0x8000) >> 16;
            }
        }
#endif
        // Train the final mixer and the two APMs.
        int err = ((y << 12) - pf_) * LR2;
        for (int i = 0; i < 4; i++) mixf_[pos_][i] += (st2_[i] * err + 0x8000) >> 16;
        a1_.up(y); a2_.up(y);
        // Update every counter and the match model's confidence.
        for (int i = 0; i < NCTX; i++) { u32 t = *slot_[i] ^ kInit; sm_up(&t, y, i < NBIT ? EXP_LIMLO : LIMIT); *slot_[i] = t ^ kInit; }
        if (mexp_ >= 0) sm_up(&mm_[mctx_], y == mexp_, 60);
        // Shift the bit into the histories; after 8 bits the byte is complete.
        hist_ = (hist_ << 1) | (u32)y;
        c0_ = (c0_ << 1) | (u32)y;
        if (++pos_ == 8) {
#if P3_LAYER1_PREFETCH
            byteDoneMatch(c0_ & 255u, next_mh);
#else
            byteDone(c0_ & 255u);
#endif
        }
    }

private:
    // Number of significant bits in v.
    static u32 bitlen(u32 v) { u32 n = 0; while (v) { n++; v >>= 1; } return n; }
    int resAt(u64 idx) const {                            // signed residual stored at absolute index idx (aw_ bytes, little endian)
        u32 v = 0; for (int i = aw_ - 1; i >= 0; i--) v = (v << 8) | buf_.p[(size_t)((idx + (u64)i) & mask_)];
        return (int)v;                                   // zigzag value: already a magnitude
    }
    // The byte k positions back in the history (0 if not that far yet).
    int back(u32 k) const { return (k && blen_ >= k) ? buf_.p[(size_t)((blen_ - k) & mask_)] : 0; }

    // Compute the per-byte contexts once a byte is complete.
    void setByteCtx() {
        u32 h;
        bh_[0] = hmix(0xA0, 0);
        h = hmix(0xA1, c1_);     bh_[1] = h;
        h = hmix(h ^ 0xA2, c2_); bh_[2] = h;
        h = hmix(h ^ 0xA3, c3_); bh_[3] = h;
        h = hmix(h ^ 0xA4, c4_); bh_[4] = h;
        bh_[5] = hmix(0xA5, word_);
        if (blen_ >= ats_ && blen_ < ate_ && ach_) {      // audio residuals: magnitude contexts of neighbouring samples
            u64 f = (u64)(ach_ * aw_), rel = (blen_ - ats_) % f, base = blen_ - (rel % (u64)aw_);
            int bi = (int)(rel % (u64)aw_);
            int p1 = base >= ats_ + f ? resAt(base - f) : 0, p2 = base >= ats_ + 2 * f ? resAt(base - 2 * f) : 0;
            int ot = base >= ats_ + (u64)aw_ ? resAt(base - (u64)aw_) : 0;
            u32 q1 = bitlen(p1 < 0 ? -p1 : p1), q2 = bitlen(p2 < 0 ? -p2 : p2), qo = bitlen(ot < 0 ? -ot : ot);
            u32 known = bi ? (u32)back(1) | (bi > 1 ? (u32)back(2) << 8 : 0u) : 0u;       // bytes of this sample already coded
            u32 avg = bitlen((u32)(((p1 < 0 ? -p1 : p1) + (p2 < 0 ? -p2 : p2) + (ot < 0 ? -ot : ot)) / 3));
            bh_[6] = hmix(hmix(0xD0, (u32)rel), q1 | (q2 << 6) | (known >> 4 << 12));
            bh_[7] = hmix(hmix(hmix(0xD1, (u32)rel), qo), known);
            bh_[8] = hmix(hmix(0xD2, (u32)rel), avg | (q1 << 6) | (qo << 12));
        } else if (stride_) {                             // BMP pixels: left / above / above-left neighbours
            int l = back((u32)bpp_), a = back((u32)stride_), al = back((u32)(stride_ + bpp_));
            if (pix_) {                                   // PNG pixels: gradient prediction, previous-channel error, channel index
                int ch = (int)((blen_ + (u64)phase_) % (u64)bpp_);
                int ar = (u32)stride_ > (u32)bpp_ ? back((u32)(stride_ - bpp_)) : a;
                int pg = clampi(l + a - al, 0, 255), e1 = 0;
                if (ch > 0) { int l1 = back((u32)(bpp_ + 1)), a1 = back((u32)(stride_ + 1)), al1 = back((u32)(stride_ + bpp_ + 1)); e1 = (int)c1_ - clampi(l1 + a1 - al1, 0, 255); }
                int pr = clampi(pg + e1, 0, 255);
                auto q = [](int d) { d = d < -24 ? -24 : d > 24 ? 24 : d; return (u32)(d + 24); };
                bh_[4] = hmix(hmix(0xB4, (u32)pg), (u32)ch);
                bh_[5] = ch ? hmix(hmix(0xB5, (u32)pr), (u32)ch) : hmix(hmix(0xB7, (u32)((a + ar + 1) >> 1)), (u32)l);
                bh_[6] = hmix(hmix(0xB0, (u32)a), (u32)l | ((u32)ch << 8));
                bh_[7] = hmix(hmix(0xB6, q(l - al) | (q(a - al) << 6)), (u32)ch | (q(ar - a) << 3));
                bh_[8] = hmix(hmix(0xB2, (u32)((l + a + 1) >> 1)), q(e1) | ((u32)ch << 8));
            } else {
            bh_[6] = hmix(hmix(0xB0, (u32)a), (u32)l);
            bh_[7] = hmix(0xB1, (u32)clampi(l + a - al, 0, 255));
            bh_[8] = hmix(hmix(0xB2, (u32)a), c1_);
            }
        } else {                                          // sparse "skip" contexts
            bh_[6] = hmix(0xC0, c2_);
            bh_[7] = hmix(hmix(0xC1, c2_), c3_);
            bh_[8] = hmix(hmix(0xC2, c1_), c3_);
#if EXP_NBYTE >= 11
            { u32 h5 = hmix(hmix(0xA4, 0), c4_); // order-4 base recomputed below
              u32 hh = bh_[4];
              hh = hmix(hh ^ 0xA5, (u32)back(5)); bh_[9] = hh;
              hh = hmix(hh ^ 0xA6, (u32)back(6)); bh_[10] = hh; (void)h5; }
#endif
#if EXP_NBYTE >= 12
            bh_[11] = hmix(hmix(0xE7, word_), (u32)back(1) == 32 ? 0u : 1u + (u32)c2_);
#endif
        }
#if EXP_NBYTE >= 11
        if (!(blen_ >= ats_ && blen_ < ate_ && ach_) && stride_) { bh_[9] = hmix(0xE9, c1_ | (c2_ << 8)); bh_[10] = hmix(0xEA, c1_); }
        else if (blen_ >= ats_ && blen_ < ate_ && ach_) { bh_[9] = hmix(0xE9, c1_ | (c2_ << 8)); bh_[10] = hmix(0xEA, c1_); }
#endif
#if EXP_NBYTE >= 12
        if (stride_ || (blen_ >= ats_ && blen_ < ate_ && ach_)) bh_[11] = hmix(0xEB, c1_ | (c2_ << 8) | (c3_ << 16));
#endif
    }

    // Record a finished byte c: history, hashes, match model.
    void byteDone(u32 c) {
        pos_ = 0; c0_ = 1;
        c4_ = c3_; c3_ = c2_; c2_ = c1_; c1_ = c;
        if ((c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57)) word_ = (word_ * 263u + c + 1u) & 0xFFFFFFu; else word_ = 0;
        buf_[(size_t)(blen_ & mask_)] = (u8)c; blen_++;
        if (mptr_) {
#if EXP_RECOVER > 0
            if (buf_[(size_t)(mptr_ & mask_)] == c) { mlen_++; mptr_++; if (mlen_ >= 16) mmiss_ = 0; }
            else if (mlen_ >= EXP_RECOVER || (mmiss_ > 0 && mmiss_ < 8)) { mmiss_++; mlen_ = 0; mptr_++; }
            else { mlen_ = 0; mptr_ = 0; mmiss_ = 0; }
#else
            if (buf_[(size_t)(mptr_ & mask_)] == c) { mlen_++; mptr_++; } else { mlen_ = 0; mptr_ = 0; }
#endif
        } else { mlen_ = 0; mmiss_ = 0; }
        if (blen_ >= (u64)MINLEN) {
            u32 h = hmix(hmix(hmix((u32)back(1), (u32)back(2)), (u32)back(3)), (u32)back(4)) >> (32 - mtBits_);
            if (mptr_ == 0) {
                u32 cand = mtab_[h];
                if (cand) {
                    u32 dist = (u32)blen_ - cand;
                    if (dist > 0 && (u64)dist + 40 < ring_) {
                        u64 candAbs = blen_ - dist; u32 l = 0;
                        while (l < 32 && candAbs > l && buf_[(size_t)((candAbs - 1 - l) & mask_)] == buf_[(size_t)((blen_ - 1 - l) & mask_)]) l++;
                        if (l >= (u32)MINLEN) { mptr_ = candAbs; mlen_ = l; }
                    }
                }
            }
            mtab_[h] = (u32)blen_;
        }
        setByteCtx();
    }

#if P3_LAYER1_PREFETCH
    void prefetchBases(u32 nibCtx) {
        for (int i = 0; i < NBYTE; i++) {
            u32 b = (hmix(bh_[i], nibCtx) >> (32 - byteTb_)) & ~15u;
            base_[i] = b;
            p3_prefetch(&tab_[NBIT + i][b]);
        }
    }

    // Update the match model after byte c, with h the hash of the latest bytes.
    void byteDoneMatch(u32 c, u32 h) {
        pos_ = 0; c0_ = 1;
        if (mptr_) {
#if EXP_RECOVER > 0
            if (buf_[(size_t)(mptr_ & mask_)] == c) { mlen_++; mptr_++; if (mlen_ >= 16) mmiss_ = 0; }
            else if (mlen_ >= EXP_RECOVER || (mmiss_ > 0 && mmiss_ < 8)) { mmiss_++; mlen_ = 0; mptr_++; }
            else { mlen_ = 0; mptr_ = 0; mmiss_ = 0; }
#else
            if (buf_[(size_t)(mptr_ & mask_)] == c) { mlen_++; mptr_++; } else { mlen_ = 0; mptr_ = 0; }
#endif
        } else { mlen_ = 0; mmiss_ = 0; }
        if (blen_ >= (u64)MINLEN) {
            if (mptr_ == 0) {
                u32 cand = mtab_[h];
                if (cand) {
                    u32 dist = (u32)blen_ - cand;
                    if (dist > 0 && (u64)dist + 40 < ring_) {
                        u64 candAbs = blen_ - dist; u32 l = 0;
                        while (l < 32 && candAbs > l && buf_[(size_t)((candAbs - 1 - l) & mask_)] == buf_[(size_t)((blen_ - 1 - l) & mask_)]) l++;
                        if (l >= (u32)MINLEN) { mptr_ = candAbs; mlen_ = l; }
                    }
                }
            }
            mtab_[h] = (u32)blen_;
        }
        if (mptr_) p3_prefetch(&buf_[(size_t)(mptr_ & mask_)]);
    }
#endif

    int byteTb_ = 22, mtBits_ = 22;
    size_t ring_ = 4096; u64 mask_ = 4095;
    Arr<u32> tab_[NCTX]; u32* slot_[NCTX] = {}; u32 base_[NBYTE] = {};
    u32 hist_ = 0, c0_ = 1, c1_ = 0, c2_ = 0, c3_ = 0, c4_ = 0, word_ = 0, bh_[NBYTE] = {};
    int pos_ = 0, stride_ = 0, bpp_ = 0, phase_ = 0; bool pix_ = false;
    u64 ats_ = 0, ate_ = 0; int ach_ = 0, aw_ = 0;
    Arr<u8> buf_; u64 blen_ = 0; Arr<u32> mtab_; u64 mptr_ = 0; u32 mlen_ = 0; u32 mm_[64]; int mmiss_ = 0; int mexp_ = -1, mctx_ = 0;
    std::vector<i32> mix1_, mix2_, mix3_; i32 mixf_[8][4]; i32* wsel_[3] = {};
    int st_[MW] = {}, st2_[4] = {}, p1_[3] = {}, pf_ = 2048;
    APM a1_, a2_;
};

// ------------------------------------------------------------------ audio predictor (integer only, bit-exact everywhere)
// Per channel: stage A = normalised LMS over the last `na` sample differences (+`mc` differences of the other channel;
// for the 2nd channel that includes the current sample of the 1st), stage B = a small LMS over stage A's past errors.
// Three presets trade adaptation speed against precision; the encoder picks the best one per segment.
// forward(): samples -> residuals (same byte count).   inverse(): residuals -> samples.
struct AudioPreset { int na, mc, sha, shb; };
// Audio predictor settings by preset number.
inline const AudioPreset& audio_preset(int i) {
    static const AudioPreset t[3] = {{32, 16, 8, 6}, {32, 8, 7, 5}, {16, 8, 6, 5}};
    return t[i < 0 ? 0 : (i > 2 ? 2 : i)];
}
// Reversible audio transform: turns PCM samples into prediction residuals (forward) and back (inverse).
class AudioCodec {
public:
    static constexpr int NAX = 32, MCX = 16, NB = 16;
    AudioCodec(int channels, int width, int preset)
        // Set up one predictor per channel; stereo preset 2 also codes mid/side.
        : C_(channels), W_(width), ms_(channels == 2 && preset == 2), P_(audio_preset(preset)), ch_((size_t)channels) {}
    // Replace `frames` frames in p by their residuals.
    void forward(u8* p, size_t frames) {
        if (ms_) {
            for (size_t f = 0; f < frames; f++) {
                int L = getSample(p), R = getSample(p + W_);
                int S = wrap(L - R), M = wrap(R + (S >> 1));
                int prM = predict(0); putRes(p, zig(wrap(M - prM))); update(0, M);
                int prS = predict(1); putRes(p + W_, zig(wrap(S - prS))); update(1, S);
                p += 2 * W_;
            }
            return;
        }
        for (size_t f = 0; f < frames; f++) for (int c = 0; c < C_; c++) {
            int x = getSample(p), pr = predict(c);
            putRes(p, zig(wrap(x - pr))); update(c, x); p += W_;
        }
    }
    // Rebuild `frames` frames in p from residuals (exact inverse of forward()).
    void inverse(u8* p, size_t frames) {
        if (ms_) {
            for (size_t f = 0; f < frames; f++) {
                int rM = unzig(getU(p)), prM = predict(0), M = wrap(rM + prM); update(0, M);
                int rS = unzig(getU(p + W_)), prS = predict(1), S = wrap(rS + prS); update(1, S);
                int R = wrap(M - (S >> 1)), L = wrap(S + R);
                putSample(p, L); putSample(p + W_, R);
                p += 2 * W_;
            }
            return;
        }
        for (size_t f = 0; f < frames; f++) for (int c = 0; c < C_; c++) {
            int r = unzig(getU(p)), pr = predict(c), x = wrap(r + pr);
            putSample(p, x); update(c, x); p += W_;
        }
    }
private:
    // Per-channel predictor state.
    struct Ch {
        alignas(32) i32 dh[NAX] = {}, eh[NB] = {}, wa[NAX + MCX] = {}, wb[NB] = {}, ia[NAX + MCX] = {};
        i32 s1 = 0, pA = 0, pB = 0; i64 eA = 0, eB = 0;
    };
    // Wrap a value into the sample's bit width (two's complement).
    int wrap(i64 v) const { int bits = 8 * W_; i64 m = ((i64)1 << bits) - 1; v &= m; if (v >= ((i64)1 << (bits - 1))) v -= ((i64)1 << bits); return (int)v; }
    int zig(int s) const {                                   // zigzag: small +/- residuals -> small unsigned values (UB-free)
        int bits = 8 * W_; u32 m = (bits >= 32) ? 0xffffffffu : ((1u << bits) - 1u);
        u32 u = (u32)s;
        return (int)(((u << 1) ^ (s < 0 ? 0xffffffffu : 0u)) & m);
    }
    // Read a little-endian unsigned sample.
    u32 getU(const u8* p) const { u32 v = 0; for (int i = W_ - 1; i >= 0; i--) v = (v << 8) | p[i]; return v; }
    // Undo zigzag coding of a signed residual.
    int unzig(u32 u) const { return (int)((u >> 1) ^ (0u - (u & 1u))); }
    // Read a residual stored as a signed sample.
    int getRes(const u8* p) const { u32 v = 0; for (int i = W_ - 1; i >= 0; i--) v = (v << 8) | p[i]; int bits = 8 * W_; return (int)((v ^ (1u << (bits - 1))) - (1u << (bits - 1))); }
    // Write a residual as a little-endian sample.
    void putRes(u8* p, int r) const { u32 v = (u32)r; for (int i = 0; i < W_; i++) { p[i] = (u8)v; v >>= 8; } }
    // Read a sample (8-bit audio is unsigned with a 128 offset).
    int getSample(const u8* p) const { return W_ == 1 ? (int)p[0] - 128 : getRes(p); }
    // Write a sample (8-bit audio is unsigned with a 128 offset).
    void putSample(u8* p, int x) const { if (W_ == 1) p[0] = (u8)(x + 128); else putRes(p, x); }
#if P3_AVX2_MIXER
    static inline i64 hsum256_epi64(__m256i v) {
        __m128i lo = _mm256_castsi256_si128(v);
        __m128i hi = _mm256_extracti128_si256(v, 1);
        __m128i s = _mm_add_epi64(lo, hi);
        return (i64)_mm_cvtsi128_si64(s) + (i64)_mm_cvtsi128_si64(_mm_srli_si128(s, 8));
    }
    // Dot product and energy of the predictor weights and history (AVX2 path).
    static inline void dot_energy_avx2(const i32* w, const i32* x, int n, i64& outDot, i64& outEn) {
        __m256i vdot = _mm256_setzero_si256(), ven = _mm256_setzero_si256();
        int i = 0;
        for (; i + 8 <= n; i += 8) {
            __m256i vw = _mm256_loadu_si256((const __m256i*)(w + i));
            __m256i vx = _mm256_loadu_si256((const __m256i*)(x + i));
            __m256i vwh = _mm256_srli_epi64(vw, 32);
            __m256i vxh = _mm256_srli_epi64(vx, 32);
            vdot = _mm256_add_epi64(vdot, _mm256_add_epi64(_mm256_mul_epi32(vw, vx), _mm256_mul_epi32(vwh, vxh)));
            ven  = _mm256_add_epi64(ven,  _mm256_add_epi64(_mm256_mul_epi32(vx, vx), _mm256_mul_epi32(vxh, vxh)));
        }
        i64 d = hsum256_epi64(vdot), e = hsum256_epi64(ven);
        for (; i < n; i++) { d += (i64)w[i] * x[i]; e += (i64)x[i] * x[i]; }
        outDot = d; outEn = e;
    }
#endif
    int predict(int c) {
        Ch& s = ch_[(size_t)c]; const int na = P_.na, m = C_ == 2 ? P_.mc : 0;
        const Ch* o = C_ == 2 ? &ch_[(size_t)(1 - c)] : nullptr;
        std::memcpy(s.ia, s.dh, (size_t)na * sizeof(i32));
        if (m) std::memcpy(s.ia + na, o->dh, (size_t)m * sizeof(i32));
        i64 sa = 0, ea = 0, sb = 0, eb = 0;
#if P3_AVX2_MIXER
        dot_energy_avx2(s.wa, s.ia, na + m, sa, ea);
        dot_energy_avx2(s.wb, s.eh, NB, sb, eb);
#else
        for (int i = 0; i < na + m; i++) { sa += (i64)s.wa[i] * s.ia[i]; ea += (i64)s.ia[i] * s.ia[i]; }
        for (int i = 0; i < NB; i++) { sb += (i64)s.wb[i] * s.eh[i]; eb += (i64)s.eh[i] * s.eh[i]; }
#endif
        s.eA = ea; s.pA = (int)((sa + 32768) >> 16);
        s.eB = eb; s.pB = (int)((sb + 32768) >> 16);
        i64 pr = (i64)s.s1 + s.pA + s.pB, lo = -((i64)1 << (8 * W_ - 1)), hi = ((i64)1 << (8 * W_ - 1)) - 1;
        return (int)(pr < lo ? lo : (pr > hi ? hi : pr));
    }
    // Adapt channel c's predictor weights after seeing sample x.
    void update(int c, int x) {
        Ch& s = ch_[(size_t)c]; const int na = P_.na, m = C_ == 2 ? P_.mc : 0;
        int d = x - s.s1, errA = d - s.pA, errB = errA - s.pB;
        const i64 kEps = 2048, kMaxW = (i64)1 << 24;
        i64 g = ((i64)errA * ((i64)1 << (32 - P_.sha))) / (s.eA + kEps);
        for (int i = 0; i < na + m; i++) { i64 w = s.wa[i] + ((g * s.ia[i]) >> 16); s.wa[i] = (i32)(w > kMaxW ? kMaxW : (w < -kMaxW ? -kMaxW : w)); }
        i64 g2 = ((i64)errB * ((i64)1 << (32 - P_.shb))) / (s.eB + kEps);
        for (int i = 0; i < NB; i++) { i64 w = s.wb[i] + ((g2 * s.eh[i]) >> 16); s.wb[i] = (i32)(w > kMaxW ? kMaxW : (w < -kMaxW ? -kMaxW : w)); }
        std::memmove(s.dh + 1, s.dh, (size_t)(na - 1) * sizeof(i32)); s.dh[0] = d;
        std::memmove(s.eh + 1, s.eh, (NB - 1) * sizeof(i32)); s.eh[0] = errA;
        s.s1 = x;
    }
    int C_, W_; bool ms_; AudioPreset P_; std::vector<Ch> ch_;
};

// ------------------------------------------------------------------ grid transform (tables, series, images)
// Words of `width` bytes are replaced by their difference to a prediction: mode 0 = the word one record (stride bytes) back,
// mode 1 = gradient left + above - above-left (images, stride = row bytes). zz = zigzag the signed difference.
struct Grid {
    int stride = 0, width = 0, mode = 0, zz = 0;
    // True when a fixed record or image-row stride was detected.
    bool on() const { return stride > 0; }
};
inline bool grid_region(const Grid& g, u64 segStart, size_t L, size_t& ts, size_t& te) {   // whole records only
    ts = te = 0; if (!g.on()) return false;
    u64 S = (u64)g.stride, first = ((segStart + S - 1) / S) * S;
    if (first >= segStart + L) return false;
    u64 lo = first - segStart, recs = ((u64)L - lo) / S;
    if (recs == 0) return false;
    ts = (size_t)lo; te = (size_t)(lo + recs * S); return true;
}
// Reversible transform for fixed-width records / image rows: each value is predicted from its neighbours.
class GridCodec {
public:
    // Prepare a codec for the detected grid geometry.
    explicit GridCodec(const Grid& g) : g_(g), w_(g.width), cols_((size_t)(g.stride / g.width)), mask_(g.width == 4 ? 0xffffffffull : (((u64)1 << (8 * g.width)) - 1)) {}
    void forward(u8* p, size_t bytes) {            // descending: predictors (earlier words) are still the originals
        for (size_t k = bytes / (size_t)w_; k-- > 0;) { u64 x = get(p, k), pr = predict(p, k); put(p, k, enc((x - pr) & mask_)); }
    }
    void inverse(u8* p, size_t bytes) {            // ascending: predictors are already restored
        size_t n = bytes / (size_t)w_;
        for (size_t k = 0; k < n; k++) { u64 r = dec(get(p, k)), pr = predict(p, k); put(p, k, (r + pr) & mask_); }
    }
private:
    // Read value k of the row (little-endian, width w_).
    u64 get(const u8* p, size_t k) const { u64 v = 0; const u8* q = p + k * (size_t)w_; for (int i = w_ - 1; i >= 0; i--) v = (v << 8) | q[i]; return v; }
    // Write value k of the row.
    void put(u8* p, size_t k, u64 v) const { u8* q = p + k * (size_t)w_; for (int i = 0; i < w_; i++) { q[i] = (u8)v; v >>= 8; } }
    // Predict value k from the left / upper neighbours.
    u64 predict(const u8* p, size_t k) const {
        if (g_.mode == 0) return k >= cols_ ? get(p, k - cols_) : 0;
        size_t col = k % cols_; i64 l = col ? (i64)get(p, k - 1) : 0, a = k >= cols_ ? (i64)get(p, k - cols_) : 0, al = (k >= cols_ && col) ? (i64)get(p, k - cols_ - 1) : 0;
        i64 v = l + a - al; return (u64)(v < 0 ? 0 : (v > (i64)mask_ ? (i64)mask_ : v));
    }
    u64 enc(u64 r) const {                          // r = wrapped difference (UB-free)
        if (!g_.zz) return r;
        i64 sgn = (r >> (8 * w_ - 1)) ? (i64)r - ((i64)1 << (8 * w_)) : (i64)r;
        u64 u = (u64)sgn;
        return ((u << 1) ^ (sgn < 0 ? ~0ull : 0ull)) & mask_;
    }
    // Undo zigzag coding when the grid uses it.
    u64 dec(u64 u) const { if (!g_.zz) return u; return ((u >> 1) ^ (0ull - (u & 1ull))) & mask_; }
    Grid g_; int w_; size_t cols_; u64 mask_;
};

// ------------------------------------------------------------------ executable filters (x86 / ARM64 / ARM32)
// Relative branch targets become absolute addresses, so the same function called from many places gives the same bytes.
// Each rewrite is addition modulo 2^k on a field that is detected from bytes the filter leaves unchanged, so it is
// exactly reversible by construction. base = file offset of the segment (instruction addresses).
//   kind 1: x86 CALL/JMP (E8/E9 rel32 whose top byte is 00/FF: a 25-bit signed value), kind 2: ARM64 BL, kind 3: ARM32 BL.
inline void exec_filter(u8* p, size_t L, u64 base, int kind, bool forward) {
    auto rd = [](const u8* q) { return (u32)q[0] | ((u32)q[1] << 8) | ((u32)q[2] << 16) | ((u32)q[3] << 24); };
    auto wr = [](u8* q, u32 v) { q[0] = (u8)v; q[1] = (u8)(v >> 8); q[2] = (u8)(v >> 16); q[3] = (u8)(v >> 24); };
    if (kind == 1) {
        for (size_t i = 0; i + 5 <= L;) {
            if (p[i] != 0xE8 && p[i] != 0xE9) { i++; continue; }
            u32 v = rd(p + i + 1), top = v >> 24;
            if (top == 0 || top == 0xFF) {
                u32 low = v & 0x1FFFFFFu, off = (u32)((base + i + 5) & 0x1FFFFFFu);
                low = forward ? ((low + off) & 0x1FFFFFFu) : ((low - off) & 0x1FFFFFFu);
                wr(p + i + 1, (low & 0x1000000u) ? (low | 0xFE000000u) : low);
            }
            i += 5;
        }
    } else if (kind == 2) {
        for (size_t i = 0; i + 4 <= L; i += 4) {
            u32 w = rd(p + i);
            if ((w >> 26) == 0x25) {
                u32 pc = (u32)((base + i) >> 2) & 0x3FFFFFFu, imm = w & 0x3FFFFFFu;
                imm = forward ? ((imm + pc) & 0x3FFFFFFu) : ((imm - pc) & 0x3FFFFFFu);
                wr(p + i, (w & 0xFC000000u) | imm);
            }
        }
    } else if (kind == 3) {
        for (size_t i = 0; i + 4 <= L; i += 4) {
            if (p[i + 3] != 0xEB) continue;
            u32 w = rd(p + i), pc = (u32)((base + i + 8) >> 2) & 0xFFFFFFu, imm = w & 0xFFFFFFu;
            imm = forward ? ((imm + pc) & 0xFFFFFFu) : ((imm - pc) & 0xFFFFFFu);
            wr(p + i, (w & 0xFF000000u) | imm);
        }
    }
}

// ------------------------------------------------------------------ arithmetic coder over memory buffers
class Enc {
public:
    // Binary arithmetic encoder writing to o.
    explicit Enc(std::vector<u8>& o) : out_(o) {}
    // Encode bit y with probability p (12-bit) of a 1.
    void bit(int y, int p) {
        u32 xm = x1_ + ((x2_ - x1_) >> 12) * (u32)p;
#if P3_LAYER2_BRANCHLESS_AC
        u32 m = -(u32)(y != 0);
        x2_ = (xm & m) | (x2_ & ~m);
        x1_ = (x1_ & m) | ((xm + 1u) & ~m);
#else
        if (y) x2_ = xm; else x1_ = xm + 1;
#endif
        norm();
    }
    // Encode bit y with probability one half.
    void half(int y) {
        u32 xm = x1_ + ((x2_ - x1_) >> 1);
#if P3_LAYER2_BRANCHLESS_AC
        u32 m = -(u32)(y != 0);
        x2_ = (xm & m) | (x2_ & ~m);
        x1_ = (x1_ & m) | ((xm + 1u) & ~m);
#else
        if (y) x2_ = xm; else x1_ = xm + 1;
#endif
        norm();
    }
    void finish() {                                         // shortest byte string (zero padded by the decoder) inside [x1,x2]
#if P3_LAYER2_BRANCHLESS_AC
        flush();
#endif
        if (x1_ == 0) return;
        for (int nb = 1; nb <= 4; nb++) {
            int shift = 32 - 8 * nb;
            u64 v = (((u64)x1_ + ((u64)1 << shift) - 1) >> shift) << shift;
            if (v <= x2_) { for (int k = 0; k < nb; k++) out_.push_back((u8)(v >> (24 - 8 * k))); return; }
        }
        for (int k = 0; k < 4; k++) out_.push_back((u8)(x1_ >> (24 - 8 * k)));
    }
private:
#if P3_LAYER2_BRANCHLESS_AC
    void flush() { if (bp_) { out_.insert(out_.end(), buf_, buf_ + bp_); bp_ = 0; } }
    // Shift out settled bytes.
    void norm() {
        u32 diff = x1_ ^ x2_;
        u32 nbytes = (diff == 0) ? 4u : (p3_clz32(diff) >> 3);
        u32 be = p3_bswap32(x2_);
        std::memcpy(buf_ + bp_, &be, 4);
        bp_ += nbytes;
        u32 sh = nbytes << 3;
        x1_ = (u32)((u64)x1_ << sh);
        x2_ = (u32)(((u64)x2_ << sh) | ((1ULL << sh) - 1ULL));
        if (bp_ >= 4096) flush();
    }
    u8 buf_[4096 + 8]; size_t bp_ = 0;
#else
    void norm() { while (((x1_ ^ x2_) & 0xff000000u) == 0) { out_.push_back((u8)(x2_ >> 24)); x1_ <<= 8; x2_ = (x2_ << 8) | 255u; } }
#endif
    std::vector<u8>& out_; u32 x1_ = 0, x2_ = 0xffffffffu;
};
// Binary arithmetic decoder, the mirror of Enc.
class Dec {
public:
    // Start decoding n bytes at p.
    Dec(const u8* p, size_t n) : p_(p), n_(n) { for (int i = 0; i < 4; i++) x_ = (x_ << 8) | next(); }
    // Decode one bit with probability p of a 1.
    int bit(int p) {
        u32 xm = x1_ + ((x2_ - x1_) >> 12) * (u32)p;
        int y = x_ <= xm;
#if P3_LAYER2_BRANCHLESS_AC
        u32 m = -(u32)y;
        x2_ = (xm & m) | (x2_ & ~m);
        x1_ = (x1_ & m) | ((xm + 1u) & ~m);
#else
        if (y) x2_ = xm; else x1_ = xm + 1;
#endif
        norm();
        return y;
    }
    // Decode one bit with probability one half.
    int half() {
        u32 xm = x1_ + ((x2_ - x1_) >> 1);
        int y = x_ <= xm;
#if P3_LAYER2_BRANCHLESS_AC
        u32 m = -(u32)y;
        x2_ = (xm & m) | (x2_ & ~m);
        x1_ = (x1_ & m) | ((xm + 1u) & ~m);
#else
        if (y) x2_ = xm; else x1_ = xm + 1;
#endif
        norm();
        return y;
    }
private:
    // Next input byte, or 0 past the end (the encoder flushes enough bytes).
    u8 next() { return pos_ < n_ ? p_[pos_++] : 0; }
    // Shift in new bytes to keep precision.
    void norm() {
#if P3_LAYER2_BRANCHLESS_AC
        if (pos_ + 4 <= n_) {
            u32 diff = x1_ ^ x2_;
            u32 nbytes = (diff == 0) ? 4u : (p3_clz32(diff) >> 3);
            u32 sh = nbytes << 3;
            u32 v; std::memcpy(&v, p_ + pos_, 4);
            v = p3_bswap32(v);
            x1_ = (u32)((u64)x1_ << sh);
            x2_ = (u32)(((u64)x2_ << sh) | ((1ULL << sh) - 1ULL));
            x_  = (u32)(((u64)x_  << sh) | ((u64)v >> (32 - sh)));
            pos_ += nbytes;
            return;
        }
#endif
        while (((x1_ ^ x2_) & 0xff000000u) == 0) { x1_ <<= 8; x2_ = (x2_ << 8) | 255u; x_ = (x_ << 8) | next(); }
    }
    const u8* p_; size_t n_, pos_ = 0; u32 x1_ = 0, x2_ = 0xffffffffu, x_ = 0;
};

// Append n as a varint (7 bits per byte, low bits first).
inline void put_varint_mem(std::vector<u8>& v, u64 n) { while (n >= 128) { v.push_back((u8)(n | 128)); n >>= 7; } v.push_back((u8)n); }

struct Counters { std::atomic<u64> done{0}, out{0}; std::atomic<bool> cancel{false}; };

// order-0 entropy of a block in bits per byte (encoder-side heuristic only, never affects decoding)
inline double block_entropy(const u8* p, size_t n) {
    u32 c[256]; std::memset(c, 0, sizeof c);
    for (size_t i = 0; i < n; i++) c[p[i]]++;
    return p3turbo::entropy_bits(c, 256, n);   // integer math: identical on every platform (TODO item 4)
}

// No-Harm / No-Compression Gatekeeper (v18.16):
// Returns true ONLY when data has H0 >= 7.99, delta-1 H1 >= 7.99, AND no repeated 16-byte blocks across the segment.
inline bool is_incompressible_no_harm(const u8* p, size_t L) {
    if (L < 4096) return false;
    auto check_slice = [](const u8* q, size_t n) -> bool {
        if (block_entropy(q, n) < 7.995) return false;
        u32 dc[256] = {};
        for (size_t i = 1; i < n; i++) dc[(u8)(q[i] - q[i - 1])]++;
        return p3turbo::entropy_bits(dc, 256, n - 1) >= 7.995;
    };
    bool highEnt = (L <= 65536) ? check_slice(p, L)
                                : (check_slice(p, 32768) && check_slice(p + (L / 2 - 16384), 32768));
    if (!highEnt) return false;

    // Fast duplicate probe (< 0.05 ms): sample up to 4096 8-byte words across the segment;
    // if ANY 16-byte duplicate exists (e.g. duplicated H=8.0 blocks), let LZ77 compress it.
    static constexpr size_t kTab = 8192;
    u32 tab[kTab] = {};
    size_t step = L / 4096;
    if (step < 64) step = 64;
    // Round step down to a power of 2 so aligned block duplicates (16K/32K/64K/512K) always land on the same phase
    size_t p2 = 64;
    while ((p2 << 1) <= step) p2 <<= 1;
    step = p2;
    for (size_t pos = 0; pos + 16 <= L; pos += step) {
        u64 w; std::memcpy(&w, p + pos, 8);
        size_t slot = (size_t)((w * 11400714819323198485ull) >> (64 - 13));
        u32 prev = tab[slot];
        if (prev && std::memcmp(p + (prev - 1), p + pos, 16) == 0) return false;
        tab[slot] = (u32)(pos + 1);
    }
    return true;
}

// ------------------------------------------------------------------ segment codec
// Block types: 0 = coded by the model, 1 = stored raw inside the arithmetic stream (model still learns),
// 2 = SKIPPED: the model is not run at all and the bytes go to a plain side area (memcpy speed).
// After 4 raw blocks in a row the encoder skips 15 blocks, then probes one block with the model again;
// repeated failed probes lengthen the skip up to 255 blocks (4 MB); a block whose byte entropy drops below 7.7 bits ends it at once.
// payload = [varint arithLen] [arithmetic stream] [bytes of the skipped blocks, in order]

// ------------------------------------------------------------------ fast byte-level LZ77 + rANS segment codec (tbMax == 1)
namespace fast {
static constexpr u32 kProbBits = 12, kProbScale = 1u << kProbBits;
// log2(i) in Q32 for every u16 frequency + 1, i = 0..65536 (deterministic integer table for the 12-bit and 14-bit
// frequency normalisers; frequencies are u16, so f + 1 <= 65536)
inline const u64* prob_log2_table() {
    static const std::vector<u64> t = [] { std::vector<u64> v((1u << 16) + 1); for (u32 i = 0; i <= (1u << 16); i++) v[i] = p3turbo::log2_q32(i); return v; }();
    return t.data();
}
static constexpr u32 kRansL = 1u << 23;

// Reusable buffers for the Fast LZ + rANS coder, kept per worker thread.
struct FastScratch {
    std::vector<u32> head4, head3;
    std::vector<u8> lits, toks, offLo, offMid, offHi, extra, rev, o0;
    // Size the hash tables and clear the buffers for a segment of L bytes.
    void reset(size_t L, size_t hash4Size, size_t ways, size_t hash3Size) {
        if (head4.size() != hash4Size * ways) head4.assign(hash4Size * ways, 0);
        else std::memset(head4.data(), 0, head4.size() * sizeof(u32));
        if (head3.size() != hash3Size) head3.assign(hash3Size, 0);
        else std::memset(head3.data(), 0, head3.size() * sizeof(u32));
        lits.clear();   if (lits.capacity()   < L / 2 + 64) lits.reserve(L / 2 + 64);
        toks.clear();   if (toks.capacity()   < L / 6 + 64) toks.reserve(L / 6 + 64);
        offLo.clear();  if (offLo.capacity()  < L / 8 + 64) offLo.reserve(L / 8 + 64);
        offMid.clear(); if (offMid.capacity() < L / 8 + 64) offMid.reserve(L / 8 + 64);
        offHi.clear();  if (offHi.capacity()  < L / 8 + 64) offHi.reserve(L / 8 + 64);
        extra.clear();
    }
};

// Append a 32-bit little-endian value.
inline void put_u32_le(std::vector<u8>& o, u32 v) {
    o.push_back((u8)v); o.push_back((u8)(v >> 8)); o.push_back((u8)(v >> 16)); o.push_back((u8)(v >> 24));
}
// Read a 32-bit little-endian value.
inline u32 get_u32_le(const u8* p) {
    return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}

// Scale symbol counts to rANS frequencies that sum to kProbScale (each used symbol gets at least 1).
inline void normalize_freqs(const u32 cnt[256], size_t n, u16 freq[256], u16 cum[256]) {
    u32 total = 0; int nsym = 0;
    for (int i = 0; i < 256; i++) {
        freq[i] = 0;
        if (cnt[i]) {
            nsym++;
            u32 f = (u32)(((u64)cnt[i] * kProbScale + n / 2) / n);
            if (f == 0) f = 1;
            freq[i] = (u16)f; total += f;
        }
    }
    if (total == 0) { freq[0] = (u16)kProbScale; total = kProbScale; }
    // Proportional rescale of symbols with freq > 1 when tail clamping pushes total > kProbScale
    if (total > kProbScale) {
        u32 fixedOnes = 0, flexSum = 0;
        for (int i = 0; i < 256; i++) {
            if (freq[i] == 1) fixedOnes++;
            else if (freq[i] > 1) flexSum += freq[i];
        }
        if (flexSum > 0 && kProbScale > fixedOnes) {
            u32 targetFlex = kProbScale - fixedOnes;
            total = fixedOnes;
            for (int i = 0; i < 256; i++) if (freq[i] > 1) {
                u32 nf = (u32)(((u64)freq[i] * targetFlex + flexSum / 2) / flexSum);
                if (nf < 1) nf = 1;
                freq[i] = (u16)nf; total += nf;
            }
        }
    }
    // Exact 1-unit-at-a-time greedy KL-divergence adjustment (preserves optimal probabilities)
    while (total > kProbScale) {
        int best = -1; u64 bestCost = ~(u64)0; const u64* LG = prob_log2_table();
        for (int i = 0; i < 256; i++) if (freq[i] > 1) {
            u64 cost = (u64)cnt[i] * (LG[freq[i]] - LG[freq[i] - 1]); // cnt * log2(f / (f-1)), Q32 integer
            if (cost < bestCost) { bestCost = cost; best = i; }
        }
        if (best < 0) break;
        freq[best]--; total--;
    }
    while (total < kProbScale) {
        int best = -1; u64 bestGain = 0; bool any = false; const u64* LG = prob_log2_table();
        for (int i = 0; i < 256; i++) if (cnt[i]) {
            u64 gain = (u64)cnt[i] * (LG[freq[i] + 1] - LG[freq[i]]); // cnt * log2((f+1) / f), Q32 integer
            if (!any || gain > bestGain) { bestGain = gain; best = i; any = true; }
        }
        if (best < 0) break;
        freq[best]++; total++;
    }
    u32 c = 0;
    for (int i = 0; i < 256; i++) { cum[i] = (u16)c; c += freq[i]; }
}

// Write a frequency table compactly into the header.
inline void write_freq_table(std::vector<u8>& hdr, const u16 freq[256]) {
    int nsym = 0; for (int i = 0; i < 256; i++) if (freq[i]) nsym++;
    hdr.push_back((u8)(nsym - 1));
    for (int i = 0; i < 256; i++) {
        if (freq[i]) {
            hdr.push_back((u8)i);
            u32 f = freq[i] - 1;
            if (f < 128) hdr.push_back((u8)f);
            else { hdr.push_back((u8)((f & 127) | 128)); hdr.push_back((u8)(f >> 7)); }
        }
    }
}

// Read a frequency table and build the cumulative table and the decode lookup.
inline void read_freq_table(const u8*& p, const u8* end, u16 freq[256], u16 cum[256], u8 lut[kProbScale]) {
    if (p >= end) throw Failure{Status::Corrupt, "fast freq hdr"};
    int nsym = (int)(*p++) + 1;
    std::memset(freq, 0, 256 * sizeof(u16));
    std::memset(cum, 0, 256 * sizeof(u16));
    for (int k = 0; k < nsym; k++) {
        if (p + 2 > end) throw Failure{Status::Corrupt, "fast freq table"};
        u8 s = *p++; u32 lo = *p++;
        u32 f = lo;
        if (lo & 128) {
            if (p >= end) throw Failure{Status::Corrupt, "fast freq table"};
            f = (lo & 127) | ((u32)(*p++) << 7);
        }
        freq[s] = (u16)(f + 1);
    }
    u32 c = 0;
    for (int i = 0; i < 256; i++) {
        if (freq[i]) {
            cum[i] = (u16)c;
            if (c + freq[i] > kProbScale) throw Failure{Status::Corrupt, "fast freq overflow"};
            std::memset(lut + c, i, freq[i]);
            c += freq[i];
        }
    }
    if (c != kProbScale) throw Failure{Status::Corrupt, "fast freq sum"};
}

// Order-0 32-bit rANS stream encoder (falls back to raw if not smaller)
inline void normalize_freqs_14(const u32 cnt[256], size_t n, u16 freq[256], u16 cum[256]) {
    static constexpr u32 kScale14 = 16384u;
    u32 total = 0;
    for (int i = 0; i < 256; i++) {
        freq[i] = 0;
        if (cnt[i]) {
            u32 f = (u32)(((u64)cnt[i] * kScale14 + n / 2) / n);
            if (f == 0) f = 1;
            freq[i] = (u16)f; total += f;
        }
    }
    if (total == 0) { freq[0] = (u16)kScale14; total = kScale14; }
    if (total > kScale14) {
        u32 fixedOnes = 0, flexSum = 0;
        for (int i = 0; i < 256; i++) {
            if (freq[i] == 1) fixedOnes++;
            else if (freq[i] > 1) flexSum += freq[i];
        }
        if (flexSum > 0 && kScale14 > fixedOnes) {
            u32 targetFlex = kScale14 - fixedOnes;
            total = fixedOnes;
            for (int i = 0; i < 256; i++) if (freq[i] > 1) {
                u32 nf = (u32)(((u64)freq[i] * targetFlex + flexSum / 2) / flexSum);
                if (nf < 1) nf = 1;
                freq[i] = (u16)nf; total += nf;
            }
        }
    }
    while (total > kScale14) {
        int best = -1; u64 bestCost = ~(u64)0; const u64* LG = prob_log2_table();
        for (int i = 0; i < 256; i++) if (freq[i] > 1) {
            u64 cost = (u64)cnt[i] * (LG[freq[i]] - LG[freq[i] - 1]); // cnt * log2(f / (f-1)), Q32 integer
            if (cost < bestCost) { bestCost = cost; best = i; }
        }
        if (best < 0) break;
        freq[best]--; total--;
    }
    while (total < kScale14) {
        int best = -1; u64 bestGain = 0; bool any = false; const u64* LG = prob_log2_table();
        for (int i = 0; i < 256; i++) if (cnt[i]) {
            u64 gain = (u64)cnt[i] * (LG[freq[i] + 1] - LG[freq[i]]); // cnt * log2((f+1) / f), Q32 integer
            if (!any || gain > bestGain) { bestGain = gain; best = i; any = true; }
        }
        if (best < 0) break;
        freq[best]++; total++;
    }
    u32 c = 0;
    for (int i = 0; i < 256; i++) { cum[i] = (u16)c; c += freq[i]; }
}

// rANS-code one byte stream with a single order-0 frequency table.
inline void rans_encode_stream(const u8* in, size_t n, std::vector<u8>& out, std::vector<u8>* revBuf = nullptr) {
    put_varint_mem(out, n);
    if (n == 0) return;
    u32 cnt[256] = {};
    for (size_t i = 0; i < n; i++) cnt[in[i]]++;

    // High-precision 14-bit rANS (mode 6: compact 32B bitmap + varint freq table, 16-bit renorm)
    bool haveM6 = false;
    u32 x14 = 0;
    std::vector<u8> hdr14;
    std::vector<u16> rev16;
    size_t compSize6 = ~(size_t)0;
    if (n >= 16384) {
        int rareCount = 0;
        for (int i = 0; i < 256; i++) if (cnt[i] && (u64)cnt[i] * 4096ull < n) rareCount++;
        if (rareCount >= 16) {
            u16 f14[256], c14[256];
            normalize_freqs_14(cnt, n, f14, c14);
            static constexpr u32 kL14 = 1u << 15;
            u64 rcp14[256];
            for (int i = 0; i < 256; i++) rcp14[i] = f14[i] ? (((1ULL << 47) + f14[i] - 1) / f14[i]) : 0;
            rev16.reserve(n / 2 + 64);
            u32 x = kL14;
            for (size_t i = n; i-- > 0;) {
                u8 s = in[i]; u32 f = f14[s];
                u32 x_max = (2u << 16) * f;
                if (x >= x_max) { rev16.push_back((u16)(x & 0xffffu)); x >>= 16; }
                u32 q = (u32)(((u64)x * rcp14[s]) >> 47);
                x = (q << 14) + (x - q * f) + c14[s];
            }
            hdr14.reserve(384);
            u8 bm[32] = {};
            for (int i = 0; i < 256; i++) if (f14[i]) bm[i >> 3] |= (u8)(1u << (i & 7));
            hdr14.insert(hdr14.end(), bm, bm + 32);
            for (int i = 0; i < 256; i++) if (f14[i]) {
                u32 fv = (u32)f14[i] - 1u;
                if (fv < 128u) hdr14.push_back((u8)fv);
                else { hdr14.push_back((u8)((fv & 127u) | 128u)); hdr14.push_back((u8)(fv >> 7)); }
            }
            std::vector<u8> wlenVi;
            put_varint_mem(wlenVi, rev16.size());
            compSize6 = 1 + hdr14.size() + wlenVi.size() + 4 + rev16.size() * 2;
            x14 = x;
            haveM6 = true;
        }
    }

    u16 freq[256], cum[256];
    normalize_freqs(cnt, n, freq, cum);

    std::vector<u8> localRev;
    std::vector<u8>& rev = revBuf ? *revBuf : localRev;
    rev.clear(); if (rev.capacity() < n + 64) rev.reserve(n + 64);
    u64 rcp[256];
    for (int i = 0; i < 256; i++) rcp[i] = freq[i] ? (((1ULL << 43) + freq[i] - 1) / freq[i]) : 0;
    u32 x = kRansL;
    for (size_t i = n; i-- > 0;) {
        u8 s = in[i]; u32 f = freq[s];
        u32 x_max = ((kRansL >> kProbBits) << 8) * f;
        while (x >= x_max) { rev.push_back((u8)(x & 0xff)); x >>= 8; }
        u32 q = (u32)(((u64)x * rcp[s]) >> 43);
        x = (q << kProbBits) + (x - q * f) + cum[s];
    }
    std::vector<u8> hdr; hdr.reserve(512);
    write_freq_table(hdr, freq);
    std::vector<u8> rlenVi;
    put_varint_mem(rlenVi, rev.size());
    size_t compSize = 1 + hdr.size() + rlenVi.size() + 4 + rev.size();

    if (haveM6 && compSize6 <= compSize && compSize6 < 1 + n) {
        out.push_back(6); // mode 6 = Compact bitmap+varint 14-bit-scale Order-0 rANS (16-bit renorm)
        out.insert(out.end(), hdr14.begin(), hdr14.end());
        put_varint_mem(out, rev16.size());
        put_u32_le(out, x14);
        for (size_t i = rev16.size(); i-- > 0;) {
            u16 w = rev16[i];
            out.push_back((u8)(w & 0xff));
            out.push_back((u8)(w >> 8));
        }
        return;
    }

    // For small streams (n < 4096), try compact 8-bit-scale rANS (mode 4) with 32-byte presence bitmap
    if (n < 4096) {
        u16 f8[256] = {}, c8[256] = {};
        u32 tot8 = 0, maxC8 = 0; int maxS8 = 0, nsym8 = 0;
        for (int i = 0; i < 256; i++) if (cnt[i]) {
            nsym8++;
            u32 f = (u32)(((u64)cnt[i] * 256u + n / 2) / n);
            if (f == 0) f = 1;
            f8[i] = (u16)f; tot8 += f;
            if (cnt[i] > maxC8) { maxC8 = cnt[i]; maxS8 = i; }
        }
        if (nsym8 > 0 && nsym8 <= 256) {
            while (tot8 > 256u) {
                int best = -1; u32 bf = 1;
                for (int i = 0; i < 256; i++) if (f8[i] > bf) { bf = f8[i]; best = i; }
                if (best < 0) break;
                u32 sub = std::min(tot8 - 256u, (u32)f8[best] - 1u);
                f8[best] = (u16)(f8[best] - sub); tot8 -= sub;
            }
            if (tot8 < 256u) { f8[maxS8] = (u16)(f8[maxS8] + (256u - tot8)); tot8 = 256u; }
            if (tot8 == 256u) {
                u32 cc = 0; for (int i = 0; i < 256; i++) { c8[i] = (u16)cc; cc += f8[i]; }
                std::vector<u8> rev8; rev8.reserve(n + 32);
                u32 x8 = kRansL;
                for (size_t i = n; i-- > 0;) {
                    u8 s = in[i]; u32 f = f8[s];
                    u32 xm = ((kRansL >> 8) << 8) * f;
                    while (x8 >= xm) { rev8.push_back((u8)(x8 & 0xff)); x8 >>= 8; }
                    x8 = ((x8 / f) << 8) + (x8 % f) + c8[s];
                }
                // Compact header: 32-byte bitmap + 1 byte per active symbol (f8-1)
                size_t m4Size = 1 + 32 + (size_t)nsym8 + 2 + 4 + rev8.size();
                if (m4Size < compSize && m4Size < 1 + n) {
                    out.push_back(4); // mode 4 = Compact 8-bit-scale rANS
                    u8 bm[32] = {};
                    for (int i = 0; i < 256; i++) if (f8[i]) bm[i >> 3] |= (u8)(1u << (i & 7));
                    out.insert(out.end(), bm, bm + 32);
                    for (int i = 0; i < 256; i++) if (f8[i]) out.push_back((u8)(f8[i] - 1));
                    put_varint_mem(out, rev8.size());
                    put_u32_le(out, x8);
                    for (size_t i = rev8.size(); i-- > 0;) out.push_back(rev8[i]);
                    return;
                }
            }
        }
    }

    if (compSize >= 1 + n) {
        out.push_back(0); // raw
        out.insert(out.end(), in, in + n);
        return;
    }
    out.push_back(1); // mode 1 = Order-0 rANS
    out.insert(out.end(), hdr.begin(), hdr.end());
    put_varint_mem(out, rev.size());
    put_u32_le(out, x);
    for (size_t i = rev.size(); i-- > 0;) out.push_back(rev[i]);
}

// Order-1 (16-context, prev >> 4) 32-bit rANS encoder for literals (fast entropy pre-check avoids double encoding)
inline void rans_encode_o1(const u8* in, size_t n, std::vector<u8>& out, FastScratch* sc = nullptr) {
    if (n < 4096) { rans_encode_stream(in, n, out, sc ? &sc->rev : nullptr); return; }
    u32 cnt[16][256] = {};
    u32 cnt0[256] = {};
    size_t ctot[16] = {};
    for (size_t i = 0; i < n; i++) {
        int ctx = i ? (in[i - 1] >> 4) : 0;
        u8 v = in[i];
        cnt[ctx][v]++; ctot[ctx]++; cnt0[v]++;
    }
    // Fast theoretical size estimate: O1 vs O0 (avoids running both rANS loops)
    // integer estimate in 1/65536 bit (identical on every platform): bits = n*log2(n) - sum c*log2(c) per context
    u64 o0Bits = 0, o1Bits = 0; size_t o0Syms = 0, o1Syms = 0;
    { u64 sum = 0; for (int i = 0; i < 256; i++) if (cnt0[i]) { o0Syms++; sum += p3turbo::xlog2x_q16(cnt0[i]); } o0Bits = p3turbo::xlog2x_q16(n) - std::min(sum, p3turbo::xlog2x_q16(n)); }
    for (int c = 0; c < 16; c++) if (ctot[c]) {
        u64 sum = 0, t = p3turbo::xlog2x_q16(ctot[c]);
        for (int i = 0; i < 256; i++) if (cnt[c][i]) { o1Syms++; sum += p3turbo::xlog2x_q16(cnt[c][i]); }
        o1Bits += t - std::min(sum, t);
    }
    // bytes*8*65536: bits + symbols * 2.5 bytes + 16 / 32 bytes of table overhead
    const u64 B = (u64)8 * 65536, estO0 = o0Bits + (u64)o0Syms * 20 * 65536 + 16 * B, estO1 = o1Bits + (u64)o1Syms * 20 * 65536 + 32 * B;
    if (estO1 + 16 * B >= estO0) {
        rans_encode_stream(in, n, out, sc ? &sc->rev : nullptr);
        return;
    }
    u16 freq[16][256], cum[16][256];
    std::vector<u8> hdr; hdr.reserve(4096);
    for (int c = 0; c < 16; c++) {
        normalize_freqs(cnt[c], ctot[c] ? ctot[c] : 1, freq[c], cum[c]);
        write_freq_table(hdr, freq[c]);
    }
    std::vector<u8> localRev;
    std::vector<u8>& rev = sc ? sc->rev : localRev;
    rev.clear(); if (rev.capacity() < n + 64) rev.reserve(n + 64);
    u64 rcp[16][256];
    for (int c = 0; c < 16; c++) for (int i = 0; i < 256; i++) rcp[c][i] = freq[c][i] ? (((1ULL << 43) + freq[c][i] - 1) / freq[c][i]) : 0;
    u32 x = kRansL;
    for (size_t i = n; i-- > 0;) {
        int ctx = i ? (in[i - 1] >> 4) : 0;
        u8 s = in[i]; u32 f = freq[ctx][s];
        u32 x_max = ((kRansL >> kProbBits) << 8) * f;
        while (x >= x_max) { rev.push_back((u8)(x & 0xff)); x >>= 8; }
        u32 q = (u32)(((u64)x * rcp[ctx][s]) >> 43);
        x = (q << kProbBits) + (x - q * f) + cum[ctx][s];
    }
    size_t o1Size = 1 + hdr.size() + 4 + rev.size() + 4;
    if (o1Size >= 1 + n) {
        put_varint_mem(out, n);
        out.push_back(0);
        out.insert(out.end(), in, in + n);
        return;
    }
    put_varint_mem(out, n);
    out.push_back(2); // mode 2 = Order-1 (16-ctx) rANS
    out.insert(out.end(), hdr.begin(), hdr.end());
    put_varint_mem(out, rev.size());
    put_u32_le(out, x);
    for (size_t i = rev.size(); i-- > 0;) out.push_back(rev[i]);
}

inline void rans_decode_stream(const u8*& p, const u8* end, std::vector<u8>& out, size_t maxOut = ((size_t)64 << 20)) { // Bounded rANS stream decoder
    u64 n = 0; int sh = 0; // Decoded output length varint
    for (;;) { if (p >= end || sh > 56) throw Failure{Status::Corrupt, "fast stream header"}; u8 c = *p++; n |= (u64)(c & 127) << sh; if (!(c & 128)) break; sh += 7; } // Read varint
    if (n > (u64)maxOut) throw Failure{Status::Corrupt, "fast stream size exceeds limit"}; // Prevent OOM DoS from crafted varint
    out.resize((size_t)n); // Safe bounded allocation
    if (n == 0) return;
    if (p >= end) throw Failure{Status::Corrupt, "fast stream mode"};
    u8 mode = *p++;
    // Mode 0: the stream is stored raw.
    if (mode == 0) {
        if ((size_t)(end - p) < (size_t)n) throw Failure{Status::Corrupt, "fast raw truncated"};
        std::memcpy(out.data(), p, (size_t)n); p += (size_t)n; return;
    }
    // Mode 1: one order-0 table, 12-bit probabilities, byte-wise refill.
    if (mode == 1) {
        u16 freq[256], cum[256]; u8 lut[kProbScale];
        read_freq_table(p, end, freq, cum, lut);
        u64 rlen = 0; sh = 0;
        for (;;) { if (p >= end || sh > 56) throw Failure{Status::Corrupt, "fast rlen"}; u8 b = *p++; rlen |= (u64)(b & 127) << sh; if (!(b & 128)) break; sh += 7; }
        if ((u64)(end - p) < 4 || rlen > (u64)(end - p) - 4) throw Failure{Status::Corrupt, "fast rans truncated"};
        u32 x = get_u32_le(p); p += 4;
        const u8* rp = p; const u8* rend = p + (size_t)rlen;
        u8* dst = out.data();
        // The low bits of the state select the symbol; then the state is advanced and refilled.
        for (size_t i = 0; i < (size_t)n; i++) {
            u32 slot = x & (kProbScale - 1);
            u8 s = lut[slot];
            dst[i] = s;
            x = freq[s] * (x >> kProbBits) + (slot - cum[s]);
            while (x < kRansL && rp < rend) x = (x << 8) | *rp++;
        }
        p = rend;
        return;
    }
    // Mode 2: 16 tables chosen by the high nibble of the previous byte (order 1).
    if (mode == 2) {
        u16 freq[16][256], cum[16][256];
        std::vector<u8> lut(16 * kProbScale);
        for (int c = 0; c < 16; c++) read_freq_table(p, end, freq[c], cum[c], lut.data() + c * kProbScale);
        u64 rlen = 0; sh = 0;
        for (;;) { if (p >= end || sh > 56) throw Failure{Status::Corrupt, "fast o1 rlen"}; u8 b = *p++; rlen |= (u64)(b & 127) << sh; if (!(b & 128)) break; sh += 7; }
        if ((u64)(end - p) < 4 || rlen > (u64)(end - p) - 4) throw Failure{Status::Corrupt, "fast o1 truncated"};
        u32 x = get_u32_le(p); p += 4;
        const u8* rp = p; const u8* rend = p + (size_t)rlen;
        u8* dst = out.data();
        int ctx = 0;
        for (size_t i = 0; i < (size_t)n; i++) {
            u32 slot = x & (kProbScale - 1);
            u8 s = lut[ctx * kProbScale + slot];
            dst[i] = s;
            x = freq[ctx][s] * (x >> kProbBits) + (slot - cum[ctx][s]);
            while (x < kRansL && rp < rend) x = (x << 8) | *rp++;
            ctx = s >> 4;
        }
        p = rend;
        return;
    }
    // Mode 4: few symbols: a 256-bit presence map, one byte per frequency (8-bit precision).
    if (mode == 4) {
        if ((size_t)(end - p) < 32) throw Failure{Status::Corrupt, "fast m4 bm"};
        const u8* bm = p; p += 32;
        u16 freq[256] = {}, cum[256] = {}; u8 lut[256];
        u32 c = 0;
        for (int i = 0; i < 256; i++) {
            if (bm[i >> 3] & (1u << (i & 7))) {
                if (p >= end) throw Failure{Status::Corrupt, "fast m4 freq"};
                u16 f = (u16)(*p++) + 1;
                freq[i] = f; cum[i] = (u16)c;
                if (c + f > 256u) throw Failure{Status::Corrupt, "fast m4 sum"};
                std::memset(lut + c, i, f);
                c += f;
            }
        }
        if (c != 256u) throw Failure{Status::Corrupt, "fast m4 total"};
        u64 rlen = 0; sh = 0;
        for (;;) { if (p >= end || sh > 56) throw Failure{Status::Corrupt, "fast m4 rlen"}; u8 b = *p++; rlen |= (u64)(b & 127) << sh; if (!(b & 128)) break; sh += 7; }
        if ((u64)(end - p) < 4 || rlen > (u64)(end - p) - 4) throw Failure{Status::Corrupt, "fast m4 trunc"};
        u32 x = get_u32_le(p); p += 4;
        const u8* rp = p; const u8* rend = p + (size_t)rlen;
        u8* dst = out.data();
        for (size_t i = 0; i < (size_t)n; i++) {
            u32 slot = x & 255u;
            u8 s = lut[slot];
            dst[i] = s;
            x = freq[s] * (x >> 8) + (slot - cum[s]);
            while (x < kRansL && rp < rend) x = (x << 8) | *rp++;
        }
        p = rend;
        return;
    }
    // Mode 5: explicit symbol list with 14-bit frequencies, 16-bit refill.
    if (mode == 5) {
        if (p >= end) throw Failure{Status::Corrupt, "fast m5 nsym"};
        int nsym = (int)(*p++) + 1;
        if ((size_t)(end - p) < (size_t)nsym * 3) throw Failure{Status::Corrupt, "fast m5 tbl"};
        u16 freq[256] = {}, cum[256] = {};
        std::vector<u8> lut(16384);
        u32 c = 0;
        for (int k = 0; k < nsym; k++) {
            u8 sym = *p++;
            u16 f = (u16)p[0] | ((u16)p[1] << 8); p += 2;
            if (f == 0 || freq[sym] != 0 || c + f > 16384u) throw Failure{Status::Corrupt, "fast m5 freq"};
            freq[sym] = f; cum[sym] = (u16)c;
            std::memset(lut.data() + c, sym, f);
            c += f;
        }
        if (c != 16384u) throw Failure{Status::Corrupt, "fast m5 total"};
        u64 wlen = 0; sh = 0;
        for (;;) { if (p >= end || sh > 56) throw Failure{Status::Corrupt, "fast m5 wlen"}; u8 b = *p++; wlen |= (u64)(b & 127) << sh; if (!(b & 128)) break; sh += 7; }
        if ((u64)(end - p) < 4 || wlen > ((u64)(end - p) - 4) / 2) throw Failure{Status::Corrupt, "fast m5 trunc"};
        u32 x = get_u32_le(p); p += 4;
        const u8* rp = p; const u8* rend = p + (size_t)(wlen * 2);
        u8* dst = out.data();
        static constexpr u32 kL14 = 1u << 15;
        for (size_t i = 0; i < (size_t)n; i++) {
            u32 slot = x & 16383u;
            u8 s = lut[slot];
            dst[i] = s;
            x = freq[s] * (x >> 14) + (slot - cum[s]);
            if (x < kL14 && rp + 2 <= rend) {
                u32 w = (u32)rp[0] | ((u32)rp[1] << 8); rp += 2;
                x = (x << 16) | w;
            }
        }
        p = rend;
        return;
    }
    // Mode 6: presence map with 1- or 2-byte frequencies (14-bit precision), 16-bit refill.
    if (mode == 6) {
        if ((size_t)(end - p) < 32) throw Failure{Status::Corrupt, "fast m6 bm"};
        const u8* bm = p; p += 32;
        u16 freq[256] = {}, cum[256] = {};
        std::vector<u8> lut(16384);
        u32 c = 0;
        for (int i = 0; i < 256; i++) {
            if (bm[i >> 3] & (1u << (i & 7))) {
                if (p >= end) throw Failure{Status::Corrupt, "fast m6 freq"};
                u32 lo = *p++;
                u32 fv = lo;
                if (lo & 128u) {
                    if (p >= end) throw Failure{Status::Corrupt, "fast m6 freq hi"};
                    fv = (lo & 127u) | ((u32)(*p++) << 7);
                }
                u32 f = fv + 1u;
                if (f == 0 || f > 16384u || c + f > 16384u) throw Failure{Status::Corrupt, "fast m6 sum"};
                freq[i] = (u16)f; cum[i] = (u16)c;
                std::memset(lut.data() + c, i, f);
                c += f;
            }
        }
        if (c != 16384u) throw Failure{Status::Corrupt, "fast m6 total"};
        u64 wlen = 0; sh = 0;
        for (;;) { if (p >= end || sh > 56) throw Failure{Status::Corrupt, "fast m6 wlen"}; u8 b = *p++; wlen |= (u64)(b & 127) << sh; if (!(b & 128)) break; sh += 7; }
        if ((u64)(end - p) < 4 || wlen > ((u64)(end - p) - 4) / 2) throw Failure{Status::Corrupt, "fast m6 trunc"};
        u32 x = get_u32_le(p); p += 4;
        const u8* rp = p; const u8* rend = p + (size_t)(wlen * 2);
        u8* dst = out.data();
        static constexpr u32 kL14 = 1u << 15;
        for (size_t i = 0; i < (size_t)n; i++) {
            u32 slot = x & 16383u;
            u8 s = lut[slot];
            dst[i] = s;
            x = freq[s] * (x >> 14) + (slot - cum[s]);
            if (x < kL14 && rp + 2 <= rend) {
                u32 w = (u32)rp[0] | ((u32)rp[1] << 8); rp += 2;
                x = (x << 16) | w;
            }
        }
        p = rend;
        return;
    }
    // Any other mode means the data is damaged.
    throw Failure{Status::Corrupt, "fast mode invalid"};
}

// 16-context rANS encoder/decoder driven by an explicit context array (0..15) for Fast Audio
inline u32 fast_bitlen(u32 v) { u32 n = 0; while (v) { n++; v >>= 1; } return n; }

// rANS-code a stream with one of 16 frequency tables chosen per byte by ctxArr.
inline void rans_encode_ctx16(const u8* in, const u8* ctxArr, size_t n, std::vector<u8>& out, FastScratch* sc = nullptr) {
    if (n < 2048) { rans_encode_stream(in, n, out, sc ? &sc->rev : nullptr); return; }
    u32 cnt[16][256] = {};
    size_t ctot[16] = {};
    for (size_t i = 0; i < n; i++) {
        int c = ctxArr[i] & 15;
        cnt[c][in[i]]++; ctot[c]++;
    }
    u16 freq[16][256], cum[16][256];
    std::vector<u8> hdr; hdr.reserve(4096);
    for (int c = 0; c < 16; c++) {
        normalize_freqs(cnt[c], ctot[c] ? ctot[c] : 1, freq[c], cum[c]);
        write_freq_table(hdr, freq[c]);
    }
    std::vector<u8> localRev;
    std::vector<u8>& rev = sc ? sc->rev : localRev;
    rev.clear(); if (rev.capacity() < n + 64) rev.reserve(n + 64);
    u64 rcp[16][256];
    for (int c = 0; c < 16; c++) for (int i = 0; i < 256; i++) rcp[c][i] = freq[c][i] ? (((1ULL << 43) + freq[c][i] - 1) / freq[c][i]) : 0;
    u32 x = kRansL;
    for (size_t i = n; i-- > 0;) {
        int c = ctxArr[i] & 15;
        u8 s = in[i]; u32 f = freq[c][s];
        u32 x_max = ((kRansL >> kProbBits) << 8) * f;
        while (x >= x_max) { rev.push_back((u8)(x & 0xff)); x >>= 8; }
        u32 q = (u32)(((u64)x * rcp[c][s]) >> 43);
        x = (q << kProbBits) + (x - q * f) + cum[c][s];
    }
    std::vector<u8> localO0;
    std::vector<u8>& o0 = sc ? sc->o0 : localO0;
    o0.clear(); if (o0.capacity() < n + 512) o0.reserve(n + 512);
    rans_encode_stream(in, n, o0);
    size_t c16Size = 1 + hdr.size() + 4 + rev.size() + 4;
    if (c16Size >= o0.size()) {
        out.insert(out.end(), o0.begin(), o0.end());
        return;
    }
    put_varint_mem(out, n);
    out.push_back(3); // mode 3 = 16-context magnitude-conditioned rANS
    out.insert(out.end(), hdr.begin(), hdr.end());
    put_varint_mem(out, rev.size());
    put_u32_le(out, x);
    for (size_t i = rev.size(); i-- > 0;) out.push_back(rev[i]);
}

// Decodes mode 0/1/2 via rans_decode_stream, or mode 3 via causal context callback
template <class CtxFn> // Template declaration
inline void rans_decode_ctx16(const u8*& p, const u8* end, std::vector<u8>& out, CtxFn nextCtx, size_t maxOut = ((size_t)64 << 20)) { // Bounded 16-ctx rANS decoder
    const u8* p0 = p; // Save start pointer for fallback
    u64 n = 0; int sh = 0; // Decoded length varint
    for (;;) { if (p >= end || sh > 56) throw Failure{Status::Corrupt, "fast ctx16 hdr"}; u8 c = *p++; n |= (u64)(c & 127) << sh; if (!(c & 128)) break; sh += 7; } // Read varint
    if (n > (u64)maxOut) throw Failure{Status::Corrupt, "fast ctx16 size exceeds limit"}; // Prevent OOM DoS
    if (n == 0) { out.clear(); return; } // Empty stream
    if (p >= end) throw Failure{Status::Corrupt, "fast ctx16 mode"}; // Bounds check
    u8 mode = *p; // Stream mode byte
    if (mode != 3) { p = p0; rans_decode_stream(p, end, out, maxOut); return; } // Bounded fallback to O0/O1
    p++; // Consume mode byte
    out.resize((size_t)n); // Safe bounded allocation
    u16 freq[16][256], cum[16][256];
    std::vector<u8> lut(16 * kProbScale);
    for (int c = 0; c < 16; c++) read_freq_table(p, end, freq[c], cum[c], lut.data() + c * kProbScale);
    u64 rlen = 0; sh = 0;
    for (;;) { if (p >= end || sh > 56) throw Failure{Status::Corrupt, "fast ctx16 rlen"}; u8 b = *p++; rlen |= (u64)(b & 127) << sh; if (!(b & 128)) break; sh += 7; }
    if ((u64)(end - p) < 4 || rlen > (u64)(end - p) - 4) throw Failure{Status::Corrupt, "fast ctx16 truncated"};
    u32 x = get_u32_le(p); p += 4;
    const u8* rp = p; const u8* rend = p + (size_t)rlen;
    u8* dst = out.data();
    for (size_t i = 0; i < (size_t)n; i++) {
        int ctx = nextCtx(i) & 15;
        u32 slot = x & (kProbScale - 1);
        u8 s = lut[ctx * kProbScale + slot];
        dst[i] = s;
        x = freq[ctx][s] * (x >> kProbBits) + (slot - cum[ctx][s]);
        while (x < kRansL && rp < rend) x = (x << 8) | *rp++;
    }
    p = rend;
}

// LZMA-style Fast Codec: 8MB window, 4-way 4-byte hash + 3-byte hash, 4 rep-distance caches, bit-cost lazy parse, Order-1 rANS
// Token byte format:
//   bit 7 == 0 (normal match): [0 | llCode(3b: 0..6, 7=extra) | mlCode(4b: 0..14 -> len 3..17, 15=18+extra)]
//   bit 7 == 1 (rep match):    [1 | repIdx(2b: 0..3) | llCode(2b: 0..2, 3=extra) | mlCode(3b: 0..6 -> len 2..8, 7=9+extra)]
inline void encode_segment_fast(const u8* data, size_t L, const Hint& hint, std::vector<u8>& out, Counters& cn, FastScratch* reuseSc = nullptr) {
    if (cn.cancel.load(std::memory_order_relaxed)) throw Cancelled();
    // Fast Audio path: MSB-first byte-plane split + per-channel magnitude-conditioned 16-context rANS
    if (hint.ate > hint.ats && hint.width >= 1 && hint.width <= 3) {
        out.clear();
        const size_t ats = (size_t)hint.ats, ate = (size_t)hint.ate, w = (size_t)hint.width;
        const size_t chs = (size_t)(hint.channels > 0 && hint.channels <= 8 ? hint.channels : 1);
        const size_t nSamp = (ate - ats) / w;
        std::vector<u8> plane(nSamp), ctx(nSamp);
        std::vector<u32> hiAcc(nSamp, 0); // already-coded higher bytes of each sample
        rans_encode_stream(data, ats, out, reuseSc ? &reuseSc->rev : nullptr);
        for (int b = (int)w - 1; b >= 0; b--) {
            const u8* p = data + ats + (size_t)b;
            u32 avg[8] = {};
            for (size_t k = 0; k < nSamp; k++) {
                size_t ch = k % chs;
                u8 v = p[k * w];
                plane[k] = v;
                u32 bl = fast_bitlen(avg[ch] >> 4);
                if (b == (int)w - 1) {
                    // Top byte (MSB): condition on same-channel running magnitude (0..8) + non-zero flag
                    ctx[k] = (u8)std::min<u32>(15u, bl * 2u + (avg[ch] >= 16u ? 1u : 0u));
                } else {
                    // Lower byte (LSB/mid): condition on whether current sample's higher bytes are zero + running magnitude
                    u32 hi = hiAcc[k];
                    if (hi == 0) ctx[k] = (u8)std::min<u32>(11u, bl);
                    else if (hi == 1) ctx[k] = 12;
                    else if (hi == 2) ctx[k] = 13;
                    else if (hi < 8)  ctx[k] = 14;
                    else              ctx[k] = 15;
                }
                u32 curMag = (hiAcc[k] << 8) | (u32)v;
                hiAcc[k] = curMag;
                avg[ch] = (avg[ch] * 3u + (curMag << 4) + 2u) >> 2;
            }
            rans_encode_ctx16(plane.data(), ctx.data(), nSamp, out, reuseSc);
        }
        rans_encode_stream(data + ate, L - ate, out, reuseSc ? &reuseSc->rev : nullptr);
        cn.done.fetch_add(L, std::memory_order_relaxed);
        cn.out.fetch_add(out.size(), std::memory_order_relaxed);
        return;
    }
    if (cn.cancel.load(std::memory_order_relaxed)) throw Cancelled();
    static constexpr size_t kHash4Bits = 15, kHash4Size = 1u << kHash4Bits, kWays = 8;
    static constexpr size_t kHash3Bits = 15, kHash3Size = 1u << kHash3Bits;
    static constexpr size_t kMaxDist = (1u << 23) - 1;
    FastScratch localSc;
    FastScratch& sc = reuseSc ? *reuseSc : localSc;
    sc.reset(L, kHash4Size, kWays, kHash3Size);
    auto& head4 = sc.head4; auto& head3 = sc.head3;
    auto& lits = sc.lits; auto& toks = sc.toks;
    auto& offLo = sc.offLo; auto& offMid = sc.offMid; auto& offHi = sc.offHi; auto& extra = sc.extra;

    auto h4 = [](const u8* p) -> u32 {
        u32 v; std::memcpy(&v, p, 4);
        return (v * 2654435761u) >> (32 - kHash4Bits);
    };
    auto h3 = [](const u8* p) -> u32 {
        u32 v = (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16);
        return (v * 2654435761u) >> (32 - kHash3Bits);
    };

    size_t rep[4] = {1, 1, 1, 1};

    // Best match found so far at the current position.
    struct BestMatch {
        size_t len = 0;
        size_t dist = 0;
        int repIdx = -1; // -1 = normal, 0..3 = rep cache
        int score = 0;   // estimated net bit savings
    };

    // Calibrate literal bit cost from actual segment order-0 entropy (< 0.05 ms)
    const size_t hSample = std::min<size_t>(L, 16384);
    const double segH0 = hSample ? block_entropy(data, hSample) : 8.0;
    const int litBitsQ4 = clampi((int)(segH0 * 16.0 + 0.5), 4, 128);

    const bool highEnt = (segH0 >= 5.5); // v18.16: 1-byte step for H>=5.5 prevents phase-skip duplicate misses
    auto eval_score = [litBitsQ4, highEnt](size_t len, size_t dist, int repIdx) -> int {
        i64 litBits64 = ((i64)len * (i64)litBitsQ4 + 8) >> 4;
        int litBits = (litBits64 > 1000000000LL) ? 1000000000 : (int)litBits64;
        if (repIdx >= 0) {
            int cost = (highEnt ? 4 : 6) + (repIdx > 0 ? 1 : 0) + (len >= 9 ? 7 : 0);
            return litBits - cost;
        }
        int dCost = highEnt
            ? ((dist < 256) ? 8 : (dist < 16384 ? 13 : (dist < 65536 ? 16 : 20)))
            : ((dist < 256) ? 10 : (dist < 16384 ? 16 : (dist < 65536 ? 19 : 24)));
        int cost = (highEnt ? 5 : 7) + dCost + (len >= 18 ? 7 : 0);
        return litBits - cost;
    };

    auto match_len = [&](size_t ref, size_t pos, size_t startLen, size_t maxM) -> size_t {
        size_t mlen = startLen;
        while (mlen + 8 <= maxM && std::memcmp(data + ref + mlen, data + pos + mlen, 8) == 0) mlen += 8;
        while (mlen < maxM && data[ref + mlen] == data[pos + mlen]) mlen++;
        return mlen;
    };

    auto find_best = [&](size_t pos) -> BestMatch {
        BestMatch best;
        size_t maxM = L - pos;
        if (maxM < 3) return best;

        // 1. Check 4 rep-distance caches first (allow len >= 2)
        for (int r = 0; r < 4; r++) {
            size_t d = rep[r];
            if (d == 0 || d > pos) continue;
            size_t ref = pos - d;
            if (data[ref] == data[pos] && data[ref + 1] == data[pos + 1]) {
                size_t ml = match_len(ref, pos, 2, maxM);
                int sc = eval_score(ml, d, r);
                if (sc > best.score) { best = {ml, d, r, sc}; }
            }
        }

        // 2. Check 3-byte hash for short-distance 3-byte matches
        u32 k3 = h3(data + pos);
        u32 cand3 = head3[k3];
        head3[k3] = (u32)(pos + 1);
        if (cand3) {
            size_t ref = (size_t)(cand3 - 1);
            size_t dist = pos - ref;
            if (dist > 0 && dist <= 16384 && data[ref] == data[pos] && data[ref + 1] == data[pos + 1] && data[ref + 2] == data[pos + 2]) {
                size_t ml = match_len(ref, pos, 3, maxM);
                int rIdx = -1;
                for (int r = 0; r < 4; r++) if (rep[r] == dist) { rIdx = r; break; }
                int sc = eval_score(ml, dist, rIdx);
                if (sc > best.score) { best = {ml, dist, rIdx, sc}; }
            }
        }

        // 3. Check 4-way 4-byte hash up to 8 MB
        if (maxM >= 4) {
            u32 k4 = h4(data + pos);
            u32* bucket = &head4[k4 * kWays];
            for (size_t w = 0; w < kWays; w++) {
                u32 cand = bucket[w];
                if (!cand) break;
                size_t ref = (size_t)(cand - 1);
                size_t dist = pos - ref;
                if (dist == 0 || dist > kMaxDist) continue;
                if (best.len >= 4 && best.len < maxM && data[ref + best.len] != data[pos + best.len]) continue;
                if (std::memcmp(data + ref, data + pos, 4) == 0) {
                    size_t ml = match_len(ref, pos, 4, maxM);
                    int rIdx = -1;
                    for (int r = 0; r < 4; r++) if (rep[r] == dist) { rIdx = r; break; }
                    int sc = eval_score(ml, dist, rIdx);
                    if (sc > best.score) { best = {ml, dist, rIdx, sc}; if (ml >= 128) break; }
                }
            }
            for (size_t xw = kWays - 1; xw > 0; xw--) bucket[xw] = bucket[xw - 1];
            bucket[0] = (u32)(pos + 1);
        }
        return best;
    };

    auto update_rep = [&](int rIdx, size_t dist) {
        if (rIdx == 0) return;
        if (rIdx == 1) { std::swap(rep[0], rep[1]); return; }
        if (rIdx == 2) { size_t d = rep[2]; rep[2] = rep[1]; rep[1] = rep[0]; rep[0] = d; return; }
        if (rIdx == 3) { size_t d = rep[3]; rep[3] = rep[2]; rep[2] = rep[1]; rep[1] = rep[0]; rep[0] = d; return; }
        rep[3] = rep[2]; rep[2] = rep[1]; rep[1] = rep[0]; rep[0] = dist;
    };

    size_t i = 0, anchor = 0, misses = 0; bool anyMatch = false;
    while (i + 4 <= L) {
        BestMatch m = find_best(i);
        if (m.score > 0) {
            anyMatch = true;
            misses = 0;
            // 1-step lazy evaluation: check if i+1 saves significantly more bits
            if (m.len < 64 && i + 5 <= L) {
                BestMatch m2 = find_best(i + 1);
                if (m2.score > m.score + 6) {
                    i++;
                    m = m2;
                }
            }
            size_t litLen = i - anchor;
            if (litLen) lits.insert(lits.end(), data + anchor, data + i);

            if (m.repIdx >= 0) {
                u32 llCode = litLen < 3 ? (u32)litLen : 3u;
                u32 mlCode = (m.len - 2) < 7 ? (u32)(m.len - 2) : 7u;
                toks.push_back((u8)(0x80u | ((u32)m.repIdx << 5) | (llCode << 3) | mlCode));
                if (llCode == 3) put_varint_mem(extra, litLen - 3);
                if (mlCode == 7) put_varint_mem(extra, m.len - 2 - 7);
                update_rep(m.repIdx, m.dist);
            } else {
                u32 llCode = litLen < 7 ? (u32)litLen : 7u;
                u32 mlCode = (m.len - 3) < 15 ? (u32)(m.len - 3) : 15u;
                toks.push_back((u8)((llCode << 4) | mlCode));
                if (llCode == 7) put_varint_mem(extra, litLen - 7);
                if (mlCode == 15) put_varint_mem(extra, m.len - 3 - 15);
                offLo.push_back((u8)(m.dist & 0xff));
                offMid.push_back((u8)((m.dist >> 8) & 0xff));
                offHi.push_back((u8)((m.dist >> 16) & 0xff));
                update_rep(-1, m.dist);
            }

            size_t endM = i + m.len;
            size_t step = m.len > 24 ? (m.len >> 3) : 2;
            for (size_t p = i + 2; p < endM && p + 4 <= L; p += step) {
                head3[h3(data + p)] = (u32)(p + 1);
                u32* b = &head4[h4(data + p) * kWays];
                for (size_t xw = kWays - 1; xw > 0; xw--) b[xw] = b[xw - 1];
                b[0] = (u32)(p + 1);
            }
            i = endM;
            anchor = i;
            continue;
        }
        if (highEnt) {
            i++;
        } else {
            size_t skip = 1u + (misses >> 5);
            if (skip > 4u) skip = 4u; // v18.16: tighter cap preserves duplicate recall on low/mid entropy
            i += skip;
            misses++;
        }
    }
    if (anchor < L) {
        size_t litLen = L - anchor;
        u32 llCode = litLen < 7 ? (u32)litLen : 7u;
        toks.push_back((u8)(llCode << 4));
        if (llCode == 7) put_varint_mem(extra, litLen - 7);
        lits.insert(lits.end(), data + anchor, data + L);
    }

    out.clear();
    // Pure-rANS fast path (segMode == 1) only when LZ77 found no matches at all
    if (!anyMatch) {
        out.push_back(1);
        rans_encode_o1(data, L, out, &sc);
    } else {
        out.push_back(0);
        rans_encode_stream(toks.data(), toks.size(), out, &sc.rev);
        rans_encode_o1(lits.data(), lits.size(), out, &sc);
        rans_encode_stream(offLo.data(), offLo.size(), out, &sc.rev);
        rans_encode_stream(offMid.data(), offMid.size(), out, &sc.rev);
        rans_encode_stream(offHi.data(), offHi.size(), out, &sc.rev);
        rans_encode_stream(extra.data(), extra.size(), out, &sc.rev);
        // Safety check: when LZ77 gain is modest (<12.5%) or exceeds O0 estimate, compare against Pure-rANS and keep smaller
        size_t estPure = (size_t)((double)L * segH0 / 8.0) + 512;
        if (lits.size() > (L - L / 8) || out.size() > estPure) {
            std::vector<u8> pure; pure.reserve(estPure + 256);
            pure.push_back(1);
            rans_encode_o1(data, L, pure, &sc);
            if (pure.size() < out.size()) out.swap(pure);
        }
    }
    cn.done.fetch_add(L, std::memory_order_relaxed);
    cn.out.fetch_add(out.size(), std::memory_order_relaxed);
}

// Decode one Fast-mode segment (LZ tokens + rANS streams) into out.
inline void decode_segment_fast(const u8* payload, size_t plen, u8* out, size_t L, const Hint& hint, Counters* cn) {
    if (cn && cn->cancel.load(std::memory_order_relaxed)) throw Cancelled();
    if (hint.ate > hint.ats && hint.width >= 1 && hint.width <= 3) {
        const u8* p = payload; const u8* end = payload + plen;
        const size_t ats = (size_t)hint.ats, ate = (size_t)hint.ate, w = (size_t)hint.width;
        const size_t chs = (size_t)(hint.channels > 0 && hint.channels <= 8 ? hint.channels : 1);
        const size_t nSamp = (ate - ats) / w;
        std::vector<u8> tmp;
        std::vector<u32> hiAcc(nSamp, 0);
        rans_decode_stream(p, end, tmp, ats); // Bounded audio prefix decode
        if (tmp.size() != ats) throw Failure{Status::Corrupt, "fast audio prefix"};
        if (ats) std::memcpy(out, tmp.data(), ats);
        for (int b = (int)w - 1; b >= 0; b--) {
            u32 avg[8] = {};
            size_t prevK = ~(size_t)0;
            // Context for byte k of the literal stream (same rule as the encoder).
            rans_decode_ctx16(p, end, tmp, [&](size_t k) -> int {
                // Update running average from the just-decoded sample k-1
                if (prevK != ~(size_t)0) {
                    size_t pch = prevK % chs;
                    u32 curMag = (hiAcc[prevK] << 8) | (u32)tmp[prevK];
                    hiAcc[prevK] = curMag;
                    avg[pch] = (avg[pch] * 3u + (curMag << 4) + 2u) >> 2;
                }
                prevK = k;
                size_t ch = k % chs;
                u32 bl = fast_bitlen(avg[ch] >> 4);
                if (b == (int)w - 1) return (int)std::min<u32>(15u, bl * 2u + (avg[ch] >= 16u ? 1u : 0u));
                u32 hi = hiAcc[k];
                if (hi == 0) return (int)std::min<u32>(11u, bl);
                if (hi == 1) return 12;
                if (hi == 2) return 13;
                if (hi < 8)  return 14;
                return 15;
            }, nSamp); // Bounded audio plane decode
            if (tmp.size() != nSamp) throw Failure{Status::Corrupt, "fast audio plane"};
            // If mode != 3 (fallback to O0/raw), hiAcc wasn't updated inside callback; update cleanly here
            if (prevK == ~(size_t)0) {
                for (size_t k = 0; k < nSamp; k++) hiAcc[k] = (hiAcc[k] << 8) | (u32)tmp[k];
            } else {
                hiAcc[prevK] = (hiAcc[prevK] << 8) | (u32)tmp[prevK];
            }
            u8* dst = out + ats + (size_t)b;
            for (size_t k = 0; k < nSamp; k++) dst[k * w] = tmp[k];
        }
        rans_decode_stream(p, end, tmp, L - ate); // Bounded audio suffix decode
        if (tmp.size() != L - ate) throw Failure{Status::Corrupt, "fast audio suffix"};
        if (L > ate) std::memcpy(out + ate, tmp.data(), L - ate);
        if (cn) { cn->done.fetch_add(L, std::memory_order_relaxed); cn->out.fetch_add(L, std::memory_order_relaxed); }
        return;
    }
    if (cn && cn->cancel.load(std::memory_order_relaxed)) throw Cancelled();
    const u8* p = payload; const u8* end = payload + plen;
    if (p >= end) throw Failure{Status::Corrupt, "fast seg mode"};
    u8 segMode = *p++;
    if (segMode == 1) {
        std::vector<u8> tmp;
        rans_decode_stream(p, end, tmp, L); // Bounded pure-rANS decode
        if (tmp.size() != L) throw Failure{Status::Corrupt, "fast pure rans length"};
        std::memcpy(out, tmp.data(), L);
        if (cn) { cn->done.fetch_add(L, std::memory_order_relaxed); cn->out.fetch_add(L, std::memory_order_relaxed); }
        return;
    }
    if (segMode != 0) throw Failure{Status::Corrupt, "fast seg mode invalid"};
    std::vector<u8> toks, lits, offLo, offMid, offHi, extra;
    const size_t maxLz = L + 64; // Tight upper bound for any LZ77 component stream
    rans_decode_stream(p, end, toks, maxLz); // Bounded token decode
    rans_decode_stream(p, end, lits, L); // Bounded literal decode
    rans_decode_stream(p, end, offLo, maxLz); // Bounded offset-low decode
    rans_decode_stream(p, end, offMid, maxLz); // Bounded offset-mid decode
    rans_decode_stream(p, end, offHi, maxLz); // Bounded offset-high decode
    rans_decode_stream(p, end, extra, maxLz); // Bounded overflow varints decode

    // Last four match distances (repeat offsets), as in the encoder.
    size_t rep[4] = {1, 1, 1, 1};
    size_t li = 0, oi = 0, ei = 0, op = 0;
    // Lengths that do not fit in a token continue as varints in the `extra` stream.
    auto get_ex = [&]() -> size_t {
        u64 v = 0; int sh = 0;
        for (;;) { if (ei >= extra.size() || sh > 56) throw Failure{Status::Corrupt, "fast extra"}; u8 c = extra[ei++]; v |= (u64)(c & 127) << sh; if (!(c & 128)) break; sh += 7; }
        return (size_t)v;
    };
    // Each token is either a repeat match (high bit set) or literals followed by a new match.
    for (size_t ti = 0; ti < toks.size(); ti++) {
        u8 tk = toks[ti];
        // Repeat match: literals, then a copy from one of the four recent distances (moved to the front).
        if (tk & 0x80u) {
            int rIdx = (tk >> 5) & 3;
            size_t litLen = (tk >> 3) & 3;
            if (litLen == 3) litLen += get_ex();
            if (li + litLen > lits.size() || op + litLen > L) throw Failure{Status::Corrupt, "fast rep lit bounds"};
            if (litLen) { std::memcpy(out + op, lits.data() + li, litLen); li += litLen; op += litLen; }
            size_t mlen = (tk & 7) + 2;
            if ((tk & 7) == 7) mlen += get_ex();
            size_t dist = rep[rIdx];
            if (rIdx == 1) std::swap(rep[0], rep[1]);
            else if (rIdx == 2) { size_t d = rep[2]; rep[2] = rep[1]; rep[1] = rep[0]; rep[0] = d; }
            else if (rIdx == 3) { size_t d = rep[3]; rep[3] = rep[2]; rep[2] = rep[1]; rep[1] = rep[0]; rep[0] = d; }
            // Every copy is bounds-checked: damaged input can never write outside the segment.
            if (dist == 0 || dist > op || op + mlen > L) throw Failure{Status::Corrupt, "fast rep match bounds"};
            u8* dst = out + op; const u8* src = dst - dist;
            if (dist >= mlen) std::memcpy(dst, src, mlen);
            else for (size_t k = 0; k < mlen; k++) dst[k] = src[k];
            op += mlen;
        // New match: literals, then a copy whose 24-bit distance comes from three byte streams.
        } else {
            size_t litLen = (tk >> 4) & 7;
            if (litLen == 7) litLen += get_ex();
            if (li + litLen > lits.size() || op + litLen > L) throw Failure{Status::Corrupt, "fast lit bounds"};
            if (litLen) { std::memcpy(out + op, lits.data() + li, litLen); li += litLen; op += litLen; }
            if (op == L) break;
            size_t mlen = (tk & 15) + 3;
            if ((tk & 15) == 15) mlen += get_ex();
            if (oi >= offLo.size() || oi >= offMid.size() || oi >= offHi.size()) throw Failure{Status::Corrupt, "fast off bounds"};
            size_t dist = (size_t)offLo[oi] | ((size_t)offMid[oi] << 8) | ((size_t)offHi[oi] << 16); oi++;
            rep[3] = rep[2]; rep[2] = rep[1]; rep[1] = rep[0]; rep[0] = dist;
            if (dist == 0 || dist > op || op + mlen > L) throw Failure{Status::Corrupt, "fast match bounds"};
            u8* dst = out + op; const u8* src = dst - dist;
            if (dist >= mlen) std::memcpy(dst, src, mlen);
            else for (size_t k = 0; k < mlen; k++) dst[k] = src[k];
            op += mlen;
        }
    }
    // The tokens must rebuild exactly L bytes.
    if (op != L) throw Failure{Status::Corrupt, "fast length mismatch"};
    if (cn) { cn->done.fetch_add(L, std::memory_order_relaxed); cn->out.fetch_add(L, std::memory_order_relaxed); }
}
}  // namespace fast

// Encode one segment with the context-mixing model (Max mode), choosing raw storage when that is smaller.
inline void encode_segment(const u8* data, size_t L, int tbMax, const Hint& hint, std::vector<u8>& out, Counters& cn, Model* reuseModel = nullptr, fast::FastScratch* reuseFast = nullptr) {
    if (tbMax == 1) { fast::encode_segment_fast(data, L, hint, out, cn, reuseFast); return; }
    if (tbMax == 2) { (void)cn; p3turbo::enc_segment(data, L, p3turbo::SegHint{hint.stride, hint.bpp, hint.ats, hint.ate, hint.channels, hint.width}, out); return; }   // v18.34 Balanced
    const Tables& T = tables();
    std::vector<u8> arith, side; arith.reserve(L / 2 + 64);
    Enc e(arith);
    std::unique_ptr<Model> localModel;
    if (reuseModel) reuseModel->reset(L, tbMax, hint);
    else localModel.reset(new Model(L, tbMax, hint));
    Model& m = reuseModel ? *reuseModel : *localModel;
    std::vector<u16> pk(kBlock * 8);
    u32 fcRaw[3] = {kInit, kInit, kInit}, fcSkip[2] = {kInit, kInit};
    int prevType = 0, rawRun = 0, skipLeft = 0, skipLen = 15; size_t off = 0, lastOut = 0;
    while (off < L) {
        if (cn.cancel.load(std::memory_order_relaxed)) throw Cancelled();
        size_t B = std::min(kBlock, L - off); int type; size_t k = 0;
        if (skipLeft > 0 && block_entropy(data + off, B) < 7.7) { skipLeft = 0; rawRun = 0; skipLen = 15; }   // obvious structure: stop skipping
        if (skipLeft > 0) { type = 2; skipLeft--; }
        else {
            u64 cost = 0;   // Q16 bits
            for (size_t i = 0; i < B; i++) {
                u32 byte = data[off + i];
                for (int b = 7; b >= 0; b--) {
                    int y = (byte >> b) & 1, p = m.predict();
                    cost += y ? T.lg1_[p] : T.lg1_[4096 - p];
                    pk[k++] = (u16)((p << 1) | y);
                    m.update(y);
                }
            }
            type = cost + 32768 >= ((u64)8 * B << 16) ? 1 : 0;
            if (type) { if (++rawRun >= 4) { skipLeft = skipLen; skipLen = std::min(skipLen * 2 + 1, 255); } }
            else { rawRun = 0; skipLen = 15; }
        }
        e.bit(type != 0, clampi((int)(fcRaw[prevType] >> 20), 16, 4080)); sm_up(&fcRaw[prevType], type != 0, 30);
        if (type) { int c = prevType == 2; e.bit(type == 2, clampi((int)(fcSkip[c] >> 20), 16, 4080)); sm_up(&fcSkip[c], type == 2, 30); }
        prevType = type;
        if (type == 0) for (size_t j = 0; j < k; j++) e.bit(pk[j] & 1, pk[j] >> 1);
        else if (type == 1) for (size_t j = 0; j < k; j++) e.half(pk[j] & 1);
        else side.insert(side.end(), data + off, data + off + B);
        off += B;
        cn.done.fetch_add(B, std::memory_order_relaxed);
        size_t now = arith.size() + side.size();
        cn.out.fetch_add(now - lastOut, std::memory_order_relaxed); lastOut = now;
    }
    e.finish();
    cn.out.fetch_add(arith.size() + side.size() - lastOut, std::memory_order_relaxed);
    out.clear(); put_varint_mem(out, arith.size());
    out.insert(out.end(), arith.begin(), arith.end()); out.insert(out.end(), side.begin(), side.end());
}

// Decode one Max-mode segment.
inline void decode_segment(const u8* payload, size_t plen, u8* out, size_t L, int tbMax, const Hint& hint, Counters* cn, Model* reuseModel = nullptr) {
    if (tbMax == 1) { fast::decode_segment_fast(payload, plen, out, L, hint, cn); return; }
    if (tbMax == 2) { (void)cn; try { p3turbo::dec_segment(payload, plen, out, L, p3turbo::SegHint{hint.stride, hint.bpp, hint.ats, hint.ate, hint.channels, hint.width}); } catch (const p3turbo::Error& e) { throw Failure{Status::Corrupt, std::string("file is damaged: ") + e.what()}; } return; }
    u64 alen = 0; size_t hdr = 0; int shift = 0;
    for (;;) { if (hdr >= plen || shift > 56) throw Failure{Status::Corrupt, "file is damaged (segment header)"};
               u8 c = payload[hdr++]; alen |= (u64)(c & 127) << shift; if (!(c & 128)) break; shift += 7; }
    if (alen > plen - hdr) throw Failure{Status::Corrupt, "file is damaged (segment size)"};
    Dec d(payload + hdr, (size_t)alen);
    const u8* side = payload + hdr + alen; size_t sideLeft = plen - hdr - (size_t)alen;
    std::unique_ptr<Model> localModel;
    if (reuseModel) reuseModel->reset(L, tbMax, hint);
    else localModel.reset(new Model(L, tbMax, hint));
    Model& m = reuseModel ? *reuseModel : *localModel;
    u32 fcRaw[3] = {kInit, kInit, kInit}, fcSkip[2] = {kInit, kInit};
    int prevType = 0; size_t off = 0;
    while (off < L) {
        if (cn && cn->cancel.load(std::memory_order_relaxed)) throw Cancelled();
        size_t B = std::min(kBlock, L - off);
        int type = d.bit(clampi((int)(fcRaw[prevType] >> 20), 16, 4080)); sm_up(&fcRaw[prevType], type, 30);
        if (type) { int c = prevType == 2; int sk = d.bit(clampi((int)(fcSkip[c] >> 20), 16, 4080)); sm_up(&fcSkip[c], sk, 30); type = sk ? 2 : 1; }
        prevType = type;
        u8* o = out + off;
        if (type == 2) {
            if (sideLeft < B) throw Failure{Status::Corrupt, "file is damaged (missing data)"};
            std::memcpy(o, side, B); side += B; sideLeft -= B;
        } else for (size_t i = 0; i < B; i++) {
            int v = 0;
            for (int b = 0; b < 8; b++) { int p = m.predict(), y = type ? d.half() : d.bit(p); m.update(y); v = (v << 1) | y; }
            o[i] = (u8)v;
        }
        off += B;
        if (cn) { cn->done.fetch_add(B, std::memory_order_relaxed); cn->out.fetch_add(B, std::memory_order_relaxed); }
    }
}

// ------------------------------------------------------------------ helpers
struct Crc {
    u32 t[8][256];
    // Build the slicing-by-8 CRC-32 tables.
    Crc() {
        for (u32 i = 0; i < 256; i++) { u32 c = i; for (int k = 0; k < 8; k++) c = (c & 1) ? 0xEDB88320u ^ (c >> 1) : c >> 1; t[0][i] = c; }
        for (u32 i = 0; i < 256; i++) for (int k = 1; k < 8; k++) t[k][i] = (t[k - 1][i] >> 8) ^ t[0][t[k - 1][i] & 255];
    }
};
inline const Crc g_crc;
#if defined(P3LPC_X86)
// v18.48: carry-less multiply CRC-32 (same polynomial and result as the table version, ~15x faster).
// Folding method of Gopal, Ozturk et al., "Fast CRC Computation for Generic Polynomials Using PCLMULQDQ" (Intel, 2009),
// with the bit-reflected constants for the gzip polynomial. len >= 64 and a multiple of 16; crc in and out inverted.
#if defined(_MSC_VER) && !defined(__clang__)
#define P3_CLMUL_FN inline
#else
#define P3_CLMUL_FN __attribute__((target("sse4.1,pclmul"))) inline
#endif
P3_CLMUL_FN u32 crc32_clmul(const u8* buf, size_t len, u32 crc) {
    alignas(16) static const uint64_t k1k2[] = {0x0154442bd4, 0x01c6e41596}, k3k4[] = {0x01751997d0, 0x00ccaa009e}, k5k0[] = {0x0163cd6124, 0}, poly[] = {0x01db710641, 0x01f7011641};
    __m128i x0, x1, x2, x3, x4, x5, x6, x7, x8, y5, y6, y7, y8;
    x1 = _mm_loadu_si128((const __m128i*)buf); x2 = _mm_loadu_si128((const __m128i*)(buf + 16)); x3 = _mm_loadu_si128((const __m128i*)(buf + 32)); x4 = _mm_loadu_si128((const __m128i*)(buf + 48));
    x1 = _mm_xor_si128(x1, _mm_cvtsi32_si128((int)crc)); x0 = _mm_load_si128((const __m128i*)k1k2); buf += 64; len -= 64;
    while (len >= 64) {                                     // fold four 128-bit lanes in parallel
        x5 = _mm_clmulepi64_si128(x1, x0, 0x00); x6 = _mm_clmulepi64_si128(x2, x0, 0x00); x7 = _mm_clmulepi64_si128(x3, x0, 0x00); x8 = _mm_clmulepi64_si128(x4, x0, 0x00);
        x1 = _mm_clmulepi64_si128(x1, x0, 0x11); x2 = _mm_clmulepi64_si128(x2, x0, 0x11); x3 = _mm_clmulepi64_si128(x3, x0, 0x11); x4 = _mm_clmulepi64_si128(x4, x0, 0x11);
        y5 = _mm_loadu_si128((const __m128i*)buf); y6 = _mm_loadu_si128((const __m128i*)(buf + 16)); y7 = _mm_loadu_si128((const __m128i*)(buf + 32)); y8 = _mm_loadu_si128((const __m128i*)(buf + 48));
        x1 = _mm_xor_si128(_mm_xor_si128(x1, x5), y5); x2 = _mm_xor_si128(_mm_xor_si128(x2, x6), y6); x3 = _mm_xor_si128(_mm_xor_si128(x3, x7), y7); x4 = _mm_xor_si128(_mm_xor_si128(x4, x8), y8);
        buf += 64; len -= 64;
    }
    x0 = _mm_load_si128((const __m128i*)k3k4);              // fold the four lanes into one
    x5 = _mm_clmulepi64_si128(x1, x0, 0x00); x1 = _mm_clmulepi64_si128(x1, x0, 0x11); x1 = _mm_xor_si128(_mm_xor_si128(x1, x2), x5);
    x5 = _mm_clmulepi64_si128(x1, x0, 0x00); x1 = _mm_clmulepi64_si128(x1, x0, 0x11); x1 = _mm_xor_si128(_mm_xor_si128(x1, x3), x5);
    x5 = _mm_clmulepi64_si128(x1, x0, 0x00); x1 = _mm_clmulepi64_si128(x1, x0, 0x11); x1 = _mm_xor_si128(_mm_xor_si128(x1, x4), x5);
    while (len >= 16) { x2 = _mm_loadu_si128((const __m128i*)buf); x5 = _mm_clmulepi64_si128(x1, x0, 0x00); x1 = _mm_clmulepi64_si128(x1, x0, 0x11); x1 = _mm_xor_si128(_mm_xor_si128(x1, x2), x5); buf += 16; len -= 16; }
    x2 = _mm_clmulepi64_si128(x1, x0, 0x10); x3 = _mm_setr_epi32(~0, 0, ~0, 0); x1 = _mm_srli_si128(x1, 8); x1 = _mm_xor_si128(x1, x2);   // 128 -> 64 bits
    x0 = _mm_loadl_epi64((const __m128i*)k5k0); x2 = _mm_srli_si128(x1, 4); x1 = _mm_and_si128(x1, x3); x1 = _mm_clmulepi64_si128(x1, x0, 0x00); x1 = _mm_xor_si128(x1, x2);
    x0 = _mm_load_si128((const __m128i*)poly); x2 = _mm_and_si128(x1, x3); x2 = _mm_clmulepi64_si128(x2, x0, 0x10); x2 = _mm_and_si128(x2, x3);   // Barrett reduction
    x2 = _mm_clmulepi64_si128(x2, x0, 0x00); x1 = _mm_xor_si128(x1, x2);
    return (u32)_mm_extract_epi32(x1, 1);
}
// True when the CPU has PCLMULQDQ and SSE4.1.
inline bool have_clmul() {
#if defined(_MSC_VER) && !defined(__clang__)
    static const bool v = [] { int r[4]; __cpuid(r, 1); return (r[2] & (1 << 1)) != 0 && (r[2] & (1 << 19)) != 0; }();
#else
    static const bool v = __builtin_cpu_supports("pclmul") && __builtin_cpu_supports("sse4.1");
#endif
    return v;
}
#endif
// Continue a CRC-32 over n more bytes.
inline u32 crc32_update(u32 prev, const u8* p, size_t n) {
#if defined(P3LPC_X86)
    if (n >= 64 && have_clmul()) { size_t c = n & ~(size_t)15; prev = ~crc32_clmul(p, c, ~prev); p += c; n -= c; }
#endif
    const Crc& C = g_crc; u32 r = ~prev;
    while (n >= 8) {
        u32 a = r ^ ((u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24));
        r = C.t[7][a & 255] ^ C.t[6][(a >> 8) & 255] ^ C.t[5][(a >> 16) & 255] ^ C.t[4][a >> 24] ^
            C.t[3][p[4]] ^ C.t[2][p[5]] ^ C.t[1][p[6]] ^ C.t[0][p[7]];
        p += 8; n -= 8;
    }
    while (n--) r = C.t[0][(r ^ *p++) & 255] ^ (r >> 8);
    return ~r;
}
// CRC-32 of a buffer.
inline u32 crc32(const u8* p, size_t n) { return crc32_update(0, p, n); }

// fopen that accepts any Unicode path on every platform.
inline FILE* fopen_path(const fs::path& p, const char* mode) {
#ifdef _WIN32
    std::wstring m(mode, mode + std::strlen(mode)); return _wfopen(p.c_str(), m.c_str());
#else
    return std::fopen(p.c_str(), mode);
#endif
}
// Seek to a 64-bit offset (files over 2 GB).
inline int seek64(FILE* f, u64 off) {
#ifdef _WIN32
    return _fseeki64(f, (__int64)off, SEEK_SET);
#else
    return fseeko(f, (off_t)off, SEEK_SET);
#endif
}
// v18.45: read-only memory map of a whole file (file-backed pages: the OS can drop them under memory pressure)
struct MappedFile {
    const u8* data = nullptr; u64 size = 0;
#ifdef _WIN32
    HANDLE fh = INVALID_HANDLE_VALUE, mh = nullptr;
    // Map a whole file read-only (Windows).
    bool open(const fs::path& p) {
        fh = CreateFileW(p.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (fh == INVALID_HANDLE_VALUE) return false;
        LARGE_INTEGER li; if (!GetFileSizeEx(fh, &li) || li.QuadPart <= 0) return false; size = (u64)li.QuadPart;
        if (sizeof(void*) < 8 && size > ((u64)1 << 30)) return false;
        mh = CreateFileMappingW(fh, nullptr, PAGE_READONLY, 0, 0, nullptr); if (!mh) return false;
        data = (const u8*)MapViewOfFile(mh, FILE_MAP_READ, 0, 0, 0); return data != nullptr;
    }
    // Unmap and close (Windows).
    ~MappedFile() { if (data) UnmapViewOfFile(data); if (mh) CloseHandle(mh); if (fh != INVALID_HANDLE_VALUE) CloseHandle(fh); }
#else
    bool open(const fs::path& p) {
        int fd = ::open(p.c_str(), O_RDONLY); if (fd < 0) return false;
        // Map a whole file read-only (POSIX).
        struct stat st; if (fstat(fd, &st) != 0 || st.st_size <= 0 || (sizeof(void*) < 8 && (u64)st.st_size > ((u64)1 << 30))) { ::close(fd); return false; }
        void* m = mmap(nullptr, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0); ::close(fd);
        if (m == MAP_FAILED) { return false; } data = (const u8*)m; size = (u64)st.st_size; return true;
    }
    // Unmap (POSIX).
    ~MappedFile() { if (data) munmap((void*)data, (size_t)size); }
#endif
    MappedFile() {} MappedFile(const MappedFile&) = delete; MappedFile& operator=(const MappedFile&) = delete;
};
// FILE* owner that closes itself.
struct File {
    FILE* f = nullptr; File() {} File(const File&) = delete; File& operator=(const File&) = delete;
    // Open p with an fopen mode; false on failure.
    bool open(const fs::path& p, const char* mode) { close(); f = fopen_path(p, mode); return f != nullptr; }
    // Close now, and always on destruction.
    void close() { if (f) { std::fclose(f); f = nullptr; } } ~File() { close(); }
};
// Path to a UTF-8 string.
inline std::string to_utf8(const fs::path& p) { auto s = p.u8string(); return std::string(s.begin(), s.end()); }
// UTF-8 string to a path (wide on Windows).
inline fs::path from_utf8(const std::string& s) {
#if defined(__cpp_char8_t)
    return fs::path(std::u8string(s.begin(), s.end()));
#else
    return fs::u8path(s);
#endif
}
inline std::string safe_name(std::string n) {            // never trust a name that came out of a file
    size_t cut = n.find_last_of("/\\"); if (cut != std::string::npos) n = n.substr(cut + 1);
    for (char& c : n) if ((unsigned char)c < 32 || std::strchr("<>:\"|?*", c)) c = '_';
    while (!n.empty() && (n.back() == '.' || n.back() == ' ')) n.pop_back();
    if (n.empty()) n = "restored_file";
    std::string up; for (char c : n.substr(0, n.find('.'))) up += (char)std::toupper((unsigned char)c);
    static const char* bad[] = {"CON","PRN","AUX","NUL","COM1","COM2","COM3","COM4","COM5","COM6","COM7","COM8","COM9","LPT1","LPT2","LPT3","LPT4","LPT5","LPT6","LPT7","LPT8","LPT9"};
    for (const char* b : bad) if (up == b) { n = "_" + n; break; }
    if (n.size() > 200) { size_t dot = n.rfind('.'); std::string ext = (dot != std::string::npos && n.size() - dot < 20) ? n.substr(dot) : ""; n = n.substr(0, 200 - ext.size()) + ext; }
    return n;
}
// A free file name in dir: name, then "name (1)", "name (2)" ...
inline fs::path unique_path(const fs::path& dir, const std::string& name) {
    fs::path base = from_utf8(name), p = dir / base; std::error_code ec;
    if (!fs::exists(p, ec)) return p;
    std::string stem = to_utf8(base.stem()), ext = to_utf8(base.extension());
    for (int i = 1; i < 100000; i++) { p = dir / from_utf8(stem + " (" + std::to_string(i) + ")" + ext); if (!fs::exists(p, ec)) return p; }
    return dir / base;
}
// Append n as a varint.
inline void put_varint(std::vector<u8>& v, u64 n) { while (n >= 128) { v.push_back((u8)(n | 128)); n >>= 7; } v.push_back((u8)n); }
inline bool get_varint(FILE* f, u64& n, u64& used) { // Canonical 64-bit unsigned LEB128 decoder
    n = 0; int shift = 0;
    for (;;) {
        int c = std::fgetc(f);
        if (c == EOF || shift > 63) return false;
        if (shift == 63 && (c & 0xFE)) return false;
        used++;
        n |= (u64)(c & 127) << shift;
        if (!(c & 128)) return true;
        shift += 7;
    }
}
// ------------------------------------------------------------------ v18.43 extended frame kinds (format 3, TODO 13 and 14)
// A frame word is varint(plen << 3 | code << 1 | modeled). Format 2.0 only stores raw frames with code 0. Format 3 files also use raw-bit-clear frames with code != 0:
//   code 1 (split): 64 KiB sub-blocks that looked incompressible are stored raw, the rest is coded as one stream with the
//                   file's codec: varint(innerLen) | bitmap (1 bit per sub-block, LSB first) | inner payload | raw sub-blocks
//   code 2 (alt):   the segment is coded with the Fast codec (LZ + rANS) inside a Max file, when that is smaller
// Both are chosen by trial (kept only when strictly smaller), so they can never make a file larger.
constexpr size_t kSub = (size_t)64 << 10;
constexpr int kFrameSplit = 1, kFrameAlt = 2, kFrameLpc = 3;   // kFrameLpc: v18.48, format 7
// True when no transform hint applies (plain data).
inline bool hint_plain(const Hint& h) { return h.stride == 0 && h.bpp == 0 && !h.pix && h.ate <= h.ats; }
// Try coding a segment as 64 KiB sub-blocks with incompressible ones stored raw ("split" frame); false if not smaller.
inline bool encode_split(const u8* d, size_t L, int tbMax, const Hint& hint, std::vector<u8>& out, Model* m, fast::FastScratch* fsc) {
    if (!hint_plain(hint) || L < 2 * kSub) return false;
    const size_t nsub = (L + kSub - 1) / kSub; std::vector<u8> bm((nsub + 7) / 8, 0); size_t nraw = 0;
    for (size_t i = 0; i < nsub; i++) {
        size_t a = i * kSub, l = std::min(kSub, L - a);
        u32 c[256] = {0}; for (size_t k = 0; k < l; k++) c[d[a + k]]++;
        if (p3turbo::entropy_q16(c, 256, l) >= 517734u) { bm[i >> 3] |= (u8)(1u << (i & 7)); nraw++; }   // >= 7.9 bits/byte (integer, Q16)
    }
    if (nraw == 0 || nraw == nsub) return false;
    std::vector<u8> rest; rest.reserve(L);
    for (size_t i = 0; i < nsub; i++) if (!(bm[i >> 3] >> (i & 7) & 1)) { size_t a = i * kSub; rest.insert(rest.end(), d + a, d + a + std::min(kSub, L - a)); }
    std::vector<u8> inner; Counters dummy; encode_segment(rest.data(), rest.size(), tbMax, hint, inner, dummy, m, fsc);
    out.clear(); put_varint_mem(out, inner.size()); out.insert(out.end(), bm.begin(), bm.end()); out.insert(out.end(), inner.begin(), inner.end());
    for (size_t i = 0; i < nsub; i++) if (bm[i >> 3] >> (i & 7) & 1) { size_t a = i * kSub; out.insert(out.end(), d + a, d + a + std::min(kSub, L - a)); }
    return true;
}
// ------------------------------------------------------------------ v18.48 LPC audio frame (block kind 3, format 7)
// For 16-bit mono/stereo WAV in Fast, Balanced and Max: the segment's whole audio frames go through p3lpc (quantised LPC +
// rANS, decodes at ~190 MB/s); the other bytes of the segment (WAV header, trailing chunks) are coded with the
// Balanced codec (or stored raw when that is not smaller). Payload:
//   [if any non-audio bytes: varint codedLen (0 = raw), then codedLen coded bytes or the raw bytes] [p3lpc payload]
// The encoder keeps the frame only when it is smaller than the mode's normal frame for that segment.
inline bool lpc_eligible(const Hint& h) {
    return h.ate > h.ats && h.width == 2 && (h.channels == 1 || h.channels == 2) && (h.ate - h.ats) / (2u * (u64)h.channels) >= 64;
}
inline void encode_lpc_frame(const u8* d, size_t L, const Hint& h, std::vector<u8>& out, Model* m) {
    const size_t a = (size_t)h.ats, e = (size_t)h.ate, fb = 2u * (size_t)h.channels, restLen = L - (e - a);
    out.clear();
    if (restLen) {
        std::vector<u8> rest(d, d + a); rest.insert(rest.end(), d + e, d + L);
        std::vector<u8> rc; if (restLen >= 64) { Counters dummy; encode_segment(rest.data(), restLen, 2, Hint(), rc, dummy, m); }
        if (!rc.empty() && rc.size() < restLen) { put_varint_mem(out, rc.size()); out.insert(out.end(), rc.begin(), rc.end()); }
        else { put_varint_mem(out, 0); out.insert(out.end(), rest.begin(), rest.end()); }
    }
    p3lpc::encode(d + a, (e - a) / fb, h.channels, out);
}
inline void decode_lpc_frame(const u8* p, size_t plen, u8* out, size_t L, const Hint& h, Counters* cn, Model* m) {
    if (!lpc_eligible(h) || h.ate > L) throw Failure{Status::Corrupt, "file is damaged (audio block kind)"};
    const u8* e = p + plen; const size_t a = (size_t)h.ats, ae = (size_t)h.ate, fb = 2u * (size_t)h.channels, restLen = L - (ae - a);
    if (restLen) {
        u64 cl = 0; int shift = 0;
        for (;;) { if (p >= e || shift > 56) throw Failure{Status::Corrupt, "file is damaged (audio block header)"}; u8 c = *p++; cl |= (u64)(c & 127) << shift; if (!(c & 128)) break; shift += 7; }
        std::vector<u8> rest(restLen);
        if (cl == 0) { if ((size_t)(e - p) < restLen) throw Failure{Status::Corrupt, "file is damaged (audio block)"}; std::memcpy(rest.data(), p, restLen); p += restLen; }
        else { if (cl > (u64)(e - p)) throw Failure{Status::Corrupt, "file is damaged (audio block)"}; decode_segment(p, (size_t)cl, rest.data(), restLen, 2, Hint(), cn, m); p += cl; }
        std::memcpy(out, rest.data(), a); std::memcpy(out + ae, rest.data() + a, restLen - a);
    }
    try { p3lpc::decode(p, (size_t)(e - p), out + a, (ae - a) / fb, h.channels); }
    catch (const p3lpc::Error&) { throw Failure{Status::Corrupt, "file is damaged (audio block)"}; }
    if (cn) { cn->done.fetch_add(ae - a, std::memory_order_relaxed); cn->out.fetch_add(ae - a, std::memory_order_relaxed); }
}

// decodes one coded frame (kind 0 = the file's codec)
inline void decode_frame(int kind, const u8* p, size_t plen, u8* out, size_t L, int tbMax, const Hint& hint, Counters* cn, Model* m) {
    if (kind == 0) { decode_segment(p, plen, out, L, tbMax, hint, cn, m); return; }
    if (kind == kFrameLpc) { decode_lpc_frame(p, plen, out, L, hint, cn, m); return; }   // any core mode (v18.48)
    if (kind == kFrameAlt) { if (tbMax < 16) throw Failure{Status::Corrupt, "file is damaged (block kind)"}; decode_segment(p, plen, out, L, 1, hint, cn, nullptr); return; }
    if (kind != kFrameSplit || tbMax > 2 || !hint_plain(hint) || L < 2 * kSub) throw Failure{Status::Corrupt, "file is damaged (block kind)"};
    size_t hdr = 0; u64 inLen = 0; int shift = 0;
    for (;;) { if (hdr >= plen || shift > 56) throw Failure{Status::Corrupt, "file is damaged (block header)"}; u8 c = p[hdr++]; inLen |= (u64)(c & 127) << shift; if (!(c & 128)) break; shift += 7; }
    const size_t nsub = (L + kSub - 1) / kSub, nb = (nsub + 7) / 8;
    if (plen - hdr < nb) throw Failure{Status::Corrupt, "file is damaged (block header)"};
    const u8* bm = p + hdr; hdr += nb;
    if ((nsub & 7) && (bm[nb - 1] >> (nsub & 7))) throw Failure{Status::Corrupt, "file is damaged (block header)"};
    size_t rawTotal = 0, nraw = 0;
    for (size_t i = 0; i < nsub; i++) if (bm[i >> 3] >> (i & 7) & 1) { rawTotal += std::min(kSub, L - i * kSub); nraw++; }
    if (nraw == 0 || nraw == nsub || inLen > plen - hdr || plen - hdr - inLen != rawTotal) throw Failure{Status::Corrupt, "file is damaged (block sizes)"};
    const size_t M = L - rawTotal; std::vector<u8> tmp(M);
    decode_segment(p + hdr, (size_t)inLen, tmp.data(), M, tbMax, hint, cn, m);
    const u8* raw = p + hdr + inLen; size_t mi = 0;
    for (size_t i = 0; i < nsub; i++) { size_t a = i * kSub, l = std::min(kSub, L - a);
        if (bm[i >> 3] >> (i & 7) & 1) { std::memcpy(out + a, raw, l); raw += l; } else { std::memcpy(out + a, tmp.data() + mi, l); mi += l; } }
}
struct Match { u64 gap = 0, len = 0, dist = 0; };   // gap = literal bytes since the previous match; copy len bytes from dist back
// Segment size in bytes for a block-size code 0..5.
inline size_t seg_size_from_code(int code) {
    static const size_t tbl[8] = {
        (size_t)8 << 20, (size_t)4 << 20, (size_t)2 << 20,
        (size_t)1 << 20, (size_t)512 << 10, (size_t)256 << 10,
        (size_t)16 << 20, (size_t)32 << 20
    };
    return tbl[(code >= 0 && code < 8) ? code : 0];
}
// Pick the segment-size code from the data length, mode and entropy (never from the thread count).
inline int choose_seg_code(u64 streamLen, unsigned wantThreads, bool fast, double sampleH0 = 5.0, bool isDedup = false) {
    if (wantThreads <= 1 || streamLen <= ((u64)4 << 20)) return 0; // Keep <=4 MB solid (full 8 MB window, zero table fragmentation)
    if (!fast) {
        size_t minSeg = (size_t)256 << 10;
        u64 target = streamLen / ((u64)wantThreads * 4u); // ~4 waves per core to eliminate PAQ stragglers
        if (target < minSeg) target = minSeg;
        for (int c = 5; c >= 0; c--) {
            if (seg_size_from_code(c) >= target) return c;
        }
        return 0;
    }
    if (isDedup) {
        if (streamLen < ((u64)4 << 20)) return 3;          // 1 MB
        if (streamLen <= ((u64)48 << 20)) return 1;        // 4 MB (optimal ratio + multi-core balance)
        if (streamLen <= ((u64)128 << 20)) return 0;       // 8 MB
        return 6;                                          // 16 MB
    }
    // Fast mode entropy-adaptive segment sizing:
    //   H0 < 3.5  : 4 waves/core (256 KB..2 MB) for max L2/L3 speed
    //   3.5..6.5  : 2 waves/core (512 KB..8 MB) to cut rANS table tax
    //   H0 >= 6.5 : 1 wave/core  (512 KB..8 MB, 16 MB on >=128 MB) for near-Shannon ratio
    u64 waves = (sampleH0 < 3.5) ? 4u : ((sampleH0 < 6.5) ? 2u : 1u);
    size_t minSeg = (sampleH0 < 3.5) ? ((size_t)256 << 10) : ((size_t)512 << 10);
    size_t maxSeg = (sampleH0 < 3.5) ? ((size_t)2 << 20) : ((size_t)8 << 20);
    u64 target = streamLen / ((u64)wantThreads * waves);
    if (target < minSeg) target = minSeg;
    if (sampleH0 >= 6.5 && streamLen >= ((u64)128 << 20) && target >= ((u64)12 << 20)) return 6; // 16 MB
    if (target > maxSeg) target = maxSeg;
    for (int c = 5; c >= 0; c--) {
        if (seg_size_from_code(c) >= target) return c;
    }
    return 0;
}
// Reversible Byte-Plane Shuffle + Plane-Wise Delta (v18.9 auto-detected stage)
// Separates interleaved multi-byte records (int16/float32/int64) into contiguous byte planes
// and applies mod-256 delta per plane. Tail bytes (L % stride) remain untouched in place.
inline void byte_plane_shuffle_delta(u8* p, size_t L, int stride, bool forward, std::vector<u8>* reuseScratch = nullptr) { // Reversible byte-plane shuffle + delta (zero-churn scratch reuse)
    if (stride != 2 && stride != 4 && stride != 8) return; // Validate supported record stride
    const size_t st = (size_t)stride; // Unsigned stride width
    const size_t count = L / st; // Number of complete multi-byte records
    if (count < 2) return; // Need at least 2 records for delta coding
    const size_t body = count * st; // Total aligned bytes to transform
    std::vector<u8> localTmp; // Fallback scratch if no worker buffer supplied
    std::vector<u8>& tmp = reuseScratch ? *reuseScratch : localTmp; // Reuse per-worker scratch to avoid heap zigzag
    if (tmp.size() < body) tmp.resize(body); // Grow once per worker
    if (forward) { // Forward transform: transpose into byte planes + plane-wise delta
        for (size_t k = 0; k < st; k++) { // Iterate over each byte lane
            u8* dst = tmp.data() + k * count; // Destination plane start
            u8 prev = p[k]; // First sample in lane k
            dst[0] = prev; // Store raw anchor byte
            for (size_t i = 1; i < count; i++) { // Delta-encode remaining lane bytes
                u8 cur = p[i * st + k]; // Read interleaved byte
                dst[i] = (u8)(cur - prev); // Store mod-256 delta
                prev = cur; // Update running predictor
            } // End lane loop
        } // End plane loop
        std::memcpy(p, tmp.data(), body); // Copy transformed planes back in place
    } else { // Inverse transform: undo plane-wise delta + untranspose to interleaved records
        for (size_t k = 0; k < st; k++) { // Iterate over each byte lane
            const u8* sp = p + k * count; // Source plane start
            u8 acc = sp[0]; // Running prefix sum accumulator
            tmp[k] = acc; // Restore first interleaved byte
            for (size_t i = 1; i < count; i++) { // Reconstruct remaining lane bytes
                acc = (u8)(acc + sp[i]); // Accumulate mod-256 delta
                tmp[i * st + k] = acc; // Write back to interleaved slot
            } // End lane loop
        } // End plane loop
        std::memcpy(p, tmp.data(), body); // Copy restored records back in place
    } // End forward/inverse branch
} // End byte_plane_shuffle_delta()

struct EmbedJpegRec { u64 gap = 0, origLen = 0; std::vector<u8> payload; }; // One embedded JPEG stream inside a container (PDF/3PA/TAR/etc.)
// v18.44 (TODO 17): record transform for Fast and Balanced. Fixed-width records (binary structs, fixed-column text,
// table rows) are cut into their R columns; each column is stored as one run, either as it is or as the byte-wise
// difference from the same column of the previous record (chosen per column at compression time). LZ coders then see
// long runs of similar bytes instead of interleaved fields. The tail (< R bytes) of each block stays in place.
inline void rec_transform(u8* p, size_t L, int R, const std::vector<u8>& dmask, bool forward, std::vector<u8>& tmp) {
    const size_t r = (size_t)R, cnt = r ? L / r : 0; if (cnt < 2) return;
    const size_t body = cnt * r; if (tmp.size() < body) tmp.resize(body);
    if (forward) {
        for (size_t k = 0; k < r; k++) {
            u8* dst = tmp.data() + k * cnt; const bool del = (dmask[k >> 3] >> (k & 7)) & 1; u8 prev = 0;
            for (size_t i = 0; i < cnt; i++) { u8 cur = p[i * r + k]; dst[i] = del ? (u8)(cur - prev) : cur; prev = cur; }
        }
    } else {
        for (size_t k = 0; k < r; k++) {
            const u8* sp = p + k * cnt; const bool del = (dmask[k >> 3] >> (k & 7)) & 1; u8 acc = 0;
            for (size_t i = 0; i < cnt; i++) { acc = del ? (u8)(acc + sp[i]) : sp[i]; tmp[i * r + k] = acc; }
        }
    }
    std::memcpy(p, tmp.data(), body);
}
struct Header { int format = 1; u8 oflags = 0; int rec = 0; std::vector<u8> recMask; std::string err; std::string name; u64 total = 0; int tbMax = 22, segCode = 0, stride = 0, bpp = 0; Audio audio; Grid grid; int exec = 0, bshuf = 0; u64 bytes = 0;
                bool dedup = false; u32 fileCrc = 0; u64 litTotal = 0; std::vector<Match> matches;
                bool jpeg = false; std::vector<u8> jpegPayload;
                bool embedJpeg = false; u64 embedGapTotal = 0; std::vector<EmbedJpegRec> embedJpegs; // Embedded baseline JPEGs recompressed in-place
                bool gen = false; std::vector<u8> genPrefix, genTail;
                bool defl = false; int deflFlag = 0, dStride = 0, dBpp = 0, dPix = 0; u64 dPhase = 0; u64 xTotal = 0, deflCount = 0, deflRaw = 0; std::vector<u8> deflTbl; };   // defl: deflate streams replaced by their inflated data          // gen: whole file = Mersenne Twister output
// ext = the file uses format 3 block kinds (Turbo chunk references, core raw-split / alternate-codec frames).
// Without them the header says 2.0 and the bytes are exactly what 18.40-18.42 wrote.
inline std::vector<u8> make_outer(u8 codec, int ext = 0) {   // ext: 0 = format 2, 1 = format 3, 2 = format 4, 3 = format 5 (Turbo stream), 4 = format 6, 5 = format 7
    std::vector<u8> v(kFormatSig, kFormatSig + 6); v.push_back((u8)(ext >= 5 ? 7 : ext >= 4 ? 6 : ext >= 3 ? 5 : 2 + ext)); v.push_back(0); v.push_back(codec); v.push_back(0);
    u32 c = crc32(v.data(), v.size()); for (int i = 0; i < 4; i++) v.push_back((u8)(c >> (8 * i)));
    return v;
}
// Checks a 14-byte format-2 header. Returns "" if valid (codec set), otherwise a clear message.
inline std::string check_outer(const u8* b, u8& codec, u8* flagsOut = nullptr) {
    if (std::memcmp(b, kFormatSig, 6) != 0) return "not a .3p file";
    u32 c = (u32)b[10] | ((u32)b[11] << 8) | ((u32)b[12] << 16) | ((u32)b[13] << 24);
    if (crc32(b, 10) != c) return "file is damaged: the file header failed its checksum";
    if (b[6] > kFormatMajor) return "this .3p file uses format " + std::to_string(b[6]) + "." + std::to_string(b[7]) + ", made by a newer 3P version; please update";
    if (b[6] < 2) return "not a valid .3p file (bad format version)";
    if (b[9] != 0) return "this .3p file uses features this version does not know (flags " + std::to_string(b[9]) + "); please update";
    if (b[8] != kCodecCore && b[8] != kCodecTurbo && !(b[8] == 3 && b[6] >= 5)) return "this .3p file uses an unknown codec (" + std::to_string(b[8]) + "); please update";   // 3 = Turbo stream (format 5, v18.46)
    codec = b[8]; if (flagsOut) *flagsOut = (u8)((b[6] >= 3 ? kFlagExt : 0) | (b[6] >= 4 ? kFlagExt4 : 0) | (b[6] >= 7 ? kFlagExt7 : 0)); return "";
}
// Serialise the core header.
inline std::vector<u8> make_header(const Header& h) {
    std::vector<u8> v; v.push_back(kMagic);
    put_varint(v, h.name.size()); v.insert(v.end(), h.name.begin(), h.name.end());
    put_varint(v, h.total); v.push_back((u8)((h.tbMax & 31) | ((h.segCode & 7) << 5)));
    if (h.audio.on()) { v.push_back(2); put_varint(v, h.audio.dataOff); put_varint(v, h.audio.dataLen); v.push_back((u8)h.audio.channels); v.push_back((u8)h.audio.width); }
    else if (h.stride) { v.push_back(1); put_varint(v, (u64)h.stride); v.push_back((u8)h.bpp); }
    else if (h.dedup) {
        if (!h.exec && h.matches.size() >= 64) {
            std::vector<u8> gBuf, lBuf, dBuf;
            gBuf.reserve(h.matches.size() * 2); lBuf.reserve(h.matches.size() * 2); dBuf.reserve(h.matches.size() * 3);
            u64 dhist[4] = {0, 0, 0, 0};
            for (const Match& m : h.matches) {
                put_varint(gBuf, m.gap);
                put_varint(lBuf, m.len);
                int hit = -1;
                for (int r = 0; r < 4; r++) if (dhist[r] == m.dist) { hit = r; break; }
                if (hit >= 0) {
                    put_varint(dBuf, (u64)hit);
                    u64 d = dhist[hit];
                    for (int r = hit; r > 0; r--) dhist[r] = dhist[r - 1];
                    dhist[0] = d;
                } else {
                    put_varint(dBuf, m.dist + 4u);
                    dhist[3] = dhist[2]; dhist[2] = dhist[1]; dhist[1] = dhist[0]; dhist[0] = m.dist;
                }
            }
            std::vector<u8> cG, cL, cD;
            fast::rans_encode_stream(gBuf.data(), gBuf.size(), cG);
            fast::rans_encode_stream(lBuf.data(), lBuf.size(), cL);
            fast::rans_encode_stream(dBuf.data(), dBuf.size(), cD);
            v.push_back(10); // 10 = split rANS + 4-LRU MTF distance-coded copy records
            put_varint(v, h.matches.size()); for (int i = 0; i < 4; i++) v.push_back((u8)(h.fileCrc >> (8 * i)));
            put_varint(v, cG.size()); v.insert(v.end(), cG.begin(), cG.end());
            put_varint(v, cL.size()); v.insert(v.end(), cL.begin(), cL.end());
            put_varint(v, cD.size()); v.insert(v.end(), cD.begin(), cD.end());
        } else {
            if (h.exec) { v.push_back(7); v.push_back((u8)h.exec); } else v.push_back(3);      // 7 = copy records + executable filter
            put_varint(v, h.matches.size()); for (int i = 0; i < 4; i++) v.push_back((u8)(h.fileCrc >> (8 * i)));
            for (const Match& m : h.matches) { put_varint(v, m.gap); put_varint(v, m.len); put_varint(v, m.dist); }
        }
    }
    else if (h.exec) { v.push_back(6); v.push_back((u8)h.exec); }
    else if (h.bshuf) { v.push_back(11); v.push_back((u8)h.bshuf); } // Byte-plane shuffle + delta stride
    else if (h.rec) { v.push_back(14); put_varint(v, (u64)h.rec); v.insert(v.end(), h.recMask.begin(), h.recMask.end()); }   // v18.44 record transform (format 4)
    else if (h.grid.on()) { v.push_back(4); put_varint(v, (u64)h.grid.stride); v.push_back((u8)h.grid.width); v.push_back((u8)(h.grid.mode | (h.grid.zz << 1))); }
    else if (h.jpeg) { v.push_back(8); for (int i = 0; i < 4; i++) v.push_back((u8)(h.fileCrc >> (8 * i))); put_varint(v, h.jpegPayload.size()); v.insert(v.end(), h.jpegPayload.begin(), h.jpegPayload.end()); }
    else if (h.defl) { v.push_back(12); for (int i = 0; i < 4; i++) v.push_back((u8)(h.fileCrc >> (8 * i))); put_varint(v, h.xTotal); put_varint(v, h.deflCount); put_varint(v, h.deflRaw); v.push_back((u8)h.deflFlag); put_varint(v, (u64)h.dStride); v.push_back((u8)h.dBpp); v.push_back((u8)h.dPix); put_varint(v, h.dPhase); put_varint(v, h.deflTbl.size()); v.insert(v.end(), h.deflTbl.begin(), h.deflTbl.end()); } // kind 12 = deflate-unwrapped container (fixes collision with legacy kind 9)
    else if (h.embedJpeg) { v.push_back(13); for (int i = 0; i < 4; i++) v.push_back((u8)(h.fileCrc >> (8 * i))); put_varint(v, h.embedGapTotal); put_varint(v, h.embedJpegs.size()); for (const EmbedJpegRec& r : h.embedJpegs) { put_varint(v, r.gap); put_varint(v, r.origLen); put_varint(v, r.payload.size()); v.insert(v.end(), r.payload.begin(), r.payload.end()); } } // kind 13 = container with embedded DCT-recompressed JPEGs
    else if (h.gen) { v.push_back(5); v.insert(v.end(), h.genPrefix.begin(), h.genPrefix.end()); for (int i = 0; i < 4; i++) v.push_back((u8)(h.fileCrc >> (8 * i))); v.push_back((u8)h.genTail.size()); v.insert(v.end(), h.genTail.begin(), h.genTail.end()); }
    else v.push_back(0);
    return v;
}
inline bool read_header(FILE* f, Header& h, u64 fileSize = ~(u64)0) { // Security-bounded .3p header parser
    u64 used = 0, n = 0;
    int first = std::fgetc(f);
    if (first == kFormatSig[0]) {                                   // format 2: versioned outer header, then the core header + CRC
        u8 ob[kOuterLen]; ob[0] = (u8)first; u8 codec = 0;
        if (std::fread(ob + 1, 1, kOuterLen - 1, f) != (size_t)(kOuterLen - 1)) { h.err = "file is truncated"; return false; }
        h.err = check_outer(ob, codec, &h.oflags); if (!h.err.empty()) return false;
        if (codec != kCodecCore) { h.err = "not a core-codec .3p file"; return false; }
        h.format = 2; first = std::fgetc(f); used = kOuterLen;
    }
    if (first != kMagic) { if (h.err.empty()) h.err = h.format == 2 ? "file is damaged: bad core header" : "not a valid .3p file"; return false; }
    used += 1;
    if (!get_varint(f, n, used) || n == 0 || n > kMaxName) return false;
    h.name.resize((size_t)n); if (std::fread(&h.name[0], 1, (size_t)n, f) != (size_t)n) return false; used += n;
    if (!get_varint(f, h.total, used)) return false;
    int tbRaw = std::fgetc(f); if (tbRaw < 0) return false; int sc = (tbRaw >> 5) & 7; int tb = tbRaw & 31; if (sc > 7 || (tb != 1 && tb != 2 && (tb < 16 || tb > 22))) return false; h.tbMax = tb; h.segCode = sc; used++;
    int kind = std::fgetc(f); used++;
    if (kind == 7) { int e = std::fgetc(f); used++; if (e < 1 || e > 3) return false; h.exec = e; kind = 3; }
    if (kind == 1) {
        u64 st = 0; if (!get_varint(f, st, used) || st == 0 || st > 0x7fffffff) return false; h.stride = (int)st;
        int b = std::fgetc(f); if (b < 1 || b > 8) return false; h.bpp = b; used++;
    } else if (kind == 2) {
        u64 off = 0, len = 0; if (!get_varint(f, off, used) || !get_varint(f, len, used)) return false;
        int ch = std::fgetc(f), w = std::fgetc(f); used += 2;
        if (ch < 1 || ch > 8 || w < 1 || w > 3 || off > h.total || len > h.total - off) return false;
        h.audio.dataOff = off; h.audio.dataLen = len; h.audio.channels = ch; h.audio.width = w;
    } else if (kind == 10) {
        u64 cnt = 0; if (!get_varint(f, cnt, used) || cnt > h.total / 16 + 1 || cnt > ((u64)16 << 20)) return false; // Cap match count to prevent OOM
        u8 c4[4]; if (std::fread(c4, 1, 4, f) != 4) return false; used += 4;
        h.fileCrc = (u32)c4[0] | ((u32)c4[1] << 8) | ((u32)c4[2] << 16) | ((u32)c4[3] << 24);
        auto read_rans_vec = [&](std::vector<u8>& dst) -> bool {
            u64 clen = 0; if (!get_varint(f, clen, used) || clen > ((u64)64 << 20) || used > fileSize || clen > fileSize - used) return false;
            std::vector<u8> cb((size_t)clen);
            if (clen && std::fread(cb.data(), 1, (size_t)clen, f) != (size_t)clen) return false;
            used += clen;
            try { const u8* p = cb.data(); fast::rans_decode_stream(p, p + cb.size(), dst); } catch (...) { return false; }
            return true;
        };
        std::vector<u8> gBuf, lBuf, dBuf;
        if (!read_rans_vec(gBuf) || !read_rans_vec(lBuf) || !read_rans_vec(dBuf)) return false;
        auto get_vi_mem = [](const u8*& p, const u8* end, u64& v) -> bool {
            v = 0; int sh = 0;
            for (;;) { if (p >= end || sh > 56) return false; u8 b = *p++; v |= (u64)(b & 127) << sh; if (!(b & 128)) return true; sh += 7; }
        };
        const u8 *gp = gBuf.data(), *ge = gp + gBuf.size();
        const u8 *lp = lBuf.data(), *le = lp + lBuf.size();
        const u8 *dp = dBuf.data(), *de = dp + dBuf.size();
        u64 dhist[4] = {0, 0, 0, 0};
        h.matches.reserve((size_t)std::min<u64>(cnt, (fileSize / 3) + 1)); u64 cursor = 0, matched = 0; // Safe bounded reserve
        for (u64 i = 0; i < cnt; i++) {
            Match m; u64 dcode = 0;
            if (!get_vi_mem(gp, ge, m.gap) || !get_vi_mem(lp, le, m.len) || !get_vi_mem(dp, de, dcode)) return false;
            if (dcode < 4u) {
                int hit = (int)dcode; m.dist = dhist[hit];
                for (int r = hit; r > 0; r--) dhist[r] = dhist[r - 1];
                dhist[0] = m.dist;
            } else {
                m.dist = dcode - 4u;
                dhist[3] = dhist[2]; dhist[2] = dhist[1]; dhist[1] = dhist[0]; dhist[0] = m.dist;
            }
            if (m.len == 0 || m.dist == 0 || m.gap > h.total - cursor) return false;
            cursor += m.gap;
            if (m.dist > cursor || m.len > h.total - cursor) return false;
            cursor += m.len;
            matched += m.len; h.matches.push_back(m);
        }
        h.dedup = true; h.litTotal = h.total - matched;
    } else if (kind == 9) {
        u64 cnt = 0; if (!get_varint(f, cnt, used) || cnt > h.total / 16 + 1 || cnt > ((u64)16 << 20)) return false; // Cap match count to prevent OOM
        u8 c4[4]; if (std::fread(c4, 1, 4, f) != 4) return false; used += 4;
        h.fileCrc = (u32)c4[0] | ((u32)c4[1] << 8) | ((u32)c4[2] << 16) | ((u32)c4[3] << 24);
        u64 clen = 0; if (!get_varint(f, clen, used) || clen > ((u64)64 << 20) || used > fileSize || clen > fileSize - used) return false;
        std::vector<u8> compM((size_t)clen);
        if (clen && std::fread(compM.data(), 1, (size_t)clen, f) != (size_t)clen) return false;
        used += clen;
        std::vector<u8> rawM;
        try {
            const u8* p = compM.data(); const u8* end = p + compM.size();
            fast::rans_decode_stream(p, end, rawM);
        } catch (...) { return false; }
        auto get_vi_mem = [](const u8*& p, const u8* end, u64& v) -> bool {
            v = 0; int sh = 0;
            for (;;) { if (p >= end || sh > 56) return false; u8 b = *p++; v |= (u64)(b & 127) << sh; if (!(b & 128)) return true; sh += 7; }
        };
        const u8* rp = rawM.data(); const u8* rend = rp + rawM.size();
        h.matches.reserve((size_t)std::min<u64>(cnt, (fileSize / 3) + 1)); u64 cursor = 0, matched = 0; // Safe bounded reserve
        for (u64 i = 0; i < cnt; i++) {
            Match m; if (!get_vi_mem(rp, rend, m.gap) || !get_vi_mem(rp, rend, m.len) || !get_vi_mem(rp, rend, m.dist)) return false;
            if (m.len == 0 || m.dist == 0 || m.gap > h.total - cursor) return false;
            cursor += m.gap;
            if (m.dist > cursor || m.len > h.total - cursor) return false;
            cursor += m.len;
            matched += m.len; h.matches.push_back(m);
        }
        h.dedup = true; h.litTotal = h.total - matched;
    } else if (kind == 3) {
        u64 cnt = 0; if (!get_varint(f, cnt, used) || cnt > h.total / 16 + 1 || cnt > ((u64)16 << 20)) return false; // Cap match count to prevent OOM
        u8 c4[4]; if (std::fread(c4, 1, 4, f) != 4) return false; used += 4;
        h.fileCrc = (u32)c4[0] | ((u32)c4[1] << 8) | ((u32)c4[2] << 16) | ((u32)c4[3] << 24);
        h.matches.reserve((size_t)std::min<u64>(cnt, (fileSize / 3) + 1)); u64 cursor = 0, matched = 0; // Safe bounded reserve
        for (u64 i = 0; i < cnt; i++) {
            Match m; if (!get_varint(f, m.gap, used) || !get_varint(f, m.len, used) || !get_varint(f, m.dist, used)) return false;
            if (m.len == 0 || m.dist == 0 || m.gap > h.total - cursor) return false;
            cursor += m.gap;
            if (m.dist > cursor || m.len > h.total - cursor) return false;
            cursor += m.len;
            matched += m.len; h.matches.push_back(m);
        }
        h.dedup = true; h.litTotal = h.total - matched;
    } else if (kind == 4) {
        u64 st = 0; if (!get_varint(f, st, used) || st == 0 || st > ((u64)1 << 26)) return false;
        int w = std::fgetc(f), fl = std::fgetc(f); used += 2;
        if ((w != 1 && w != 2 && w != 4) || fl < 0 || fl > 3 || st % (u64)w) return false;
        h.grid.stride = (int)st; h.grid.width = w; h.grid.mode = fl & 1; h.grid.zz = (fl >> 1) & 1;
    } else if (kind == 6) {
        int e = std::fgetc(f); used++; if (e < 1 || e > 3) return false; h.exec = e;
    } else if (kind == 14) {   // v18.44 record transform: varint R, then ceil(R / 8) bytes of per-column delta flags (format 4 only)
        u64 r = 0; if (!(h.oflags & kFlagExt4) || !get_varint(f, r, used) || r < 3 || r > 4096) return false;
        h.rec = (int)r; h.recMask.assign(((size_t)r + 7) / 8, 0);
        if (std::fread(h.recMask.data(), 1, h.recMask.size(), f) != h.recMask.size()) { return false; } used += h.recMask.size();
        if ((r & 7) && (h.recMask.back() >> (r & 7))) return false;
    } else if (kind == 11) { // Byte-plane shuffle + delta header tag
        int bs = std::fgetc(f); used++; if (bs != 2 && bs != 4 && bs != 8) return false; h.bshuf = bs; // Validate and store stride
    } else if (kind == 8) {
        u8 c4[4]; u64 pl = 0; if (std::fread(c4, 1, 4, f) != 4) return false; used += 4;
        h.fileCrc = (u32)c4[0] | ((u32)c4[1] << 8) | ((u32)c4[2] << 16) | ((u32)c4[3] << 24);
        if (!get_varint(f, pl, used) || used > fileSize || pl > fileSize - used || (h.total <= (~(u64)0 - ((u64)1 << 22)) && pl > h.total + ((u64)1 << 22))) return false;
        h.jpegPayload.resize((size_t)pl); if (pl && std::fread(h.jpegPayload.data(), 1, (size_t)pl, f) != (size_t)pl) return false;
        used += pl; h.jpeg = true;
    } else if (kind == 12) { // Deflate-unwrapped container (kind 12 avoids collision with legacy dedup kind 9)
        u8 c4[4]; if (std::fread(c4, 1, 4, f) != 4) return false; used += 4;
        h.fileCrc = (u32)c4[0] | ((u32)c4[1] << 8) | ((u32)c4[2] << 16) | ((u32)c4[3] << 24);
        u64 xt = 0, cnt = 0, rw = 0, pl = 0;
        if (!get_varint(f, xt, used) || !get_varint(f, cnt, used) || !get_varint(f, rw, used)) return false;
        int fl = std::fgetc(f); used++; if (fl != 0 && fl != 1) return false;
        u64 ds = 0; if (!get_varint(f, ds, used) || ds > ((u64)1 << 26)) return false;
        int db = std::fgetc(f); used++; if (db < 0 || db > 8 || (ds && db < 1)) return false;
        int dp = std::fgetc(f); used++; u64 dph = 0; if (dp != 0 && dp != 1) return false;
        if (!get_varint(f, dph, used) || dph > ((u64)3 << 30)) return false;
        h.dStride = (int)ds; h.dBpp = db; h.dPix = dp; h.dPhase = dph;
        if (!get_varint(f, pl, used)) return false;
        if (cnt == 0 || cnt > 200000 || rw > kSegment || pl > kSegment + 65536 || used > fileSize || pl > fileSize - used || xt > ((u64)3 << 30) || (h.total <= ((u64)3 << 30) && xt > h.total * 1100 + 4096)) return false;
        h.deflTbl.resize((size_t)pl); if (pl && std::fread(h.deflTbl.data(), 1, (size_t)pl, f) != (size_t)pl) return false;
        used += pl; h.defl = true; h.xTotal = xt; h.deflCount = cnt; h.deflRaw = rw; h.deflFlag = fl;
    } else if (kind == 13) { // Embedded baseline JPEGs recompressed inside container
        u8 c4[4]; if (std::fread(c4, 1, 4, f) != 4) return false; used += 4;
        h.fileCrc = (u32)c4[0] | ((u32)c4[1] << 8) | ((u32)c4[2] << 16) | ((u32)c4[3] << 24);
        u64 gtot = 0, cnt = 0;
        if (!get_varint(f, gtot, used) || !get_varint(f, cnt, used)) return false;
        if (cnt == 0 || cnt > 65536 || gtot > h.total) return false;
        h.embedJpegs.reserve((size_t)std::min<u64>(cnt, (fileSize / 16) + 1));
        u64 cursor = 0, gapSum = 0;
        for (u64 i = 0; i < cnt; i++) {
            EmbedJpegRec r; u64 plen = 0;
            if (!get_varint(f, r.gap, used) || !get_varint(f, r.origLen, used) || !get_varint(f, plen, used)) return false;
            if (r.origLen < 2048 || used > fileSize || plen > fileSize - used || r.gap > h.total - cursor) return false;
            cursor += r.gap; gapSum += r.gap;
            if (r.origLen > h.total - cursor || gapSum > gtot) return false;
            cursor += r.origLen;
            r.payload.resize((size_t)plen);
            if (plen && std::fread(r.payload.data(), 1, (size_t)plen, f) != (size_t)plen) return false;
            used += plen;
            h.embedJpegs.push_back(std::move(r));
        }
        if (cursor > h.total || gapSum + (h.total - cursor) != gtot) return false;
        h.embedJpeg = true; h.embedGapTotal = gtot;
    } else if (kind == 5) {
        h.genPrefix.resize(624 * 4); u8 c4[4];
        if (std::fread(h.genPrefix.data(), 1, h.genPrefix.size(), f) != h.genPrefix.size() || std::fread(c4, 1, 4, f) != 4) return false;
        h.fileCrc = (u32)c4[0] | ((u32)c4[1] << 8) | ((u32)c4[2] << 16) | ((u32)c4[3] << 24);
        int tl = std::fgetc(f); if (tl < 0 || tl > 3) return false;
        h.genTail.resize((size_t)tl); if (tl && std::fread(h.genTail.data(), 1, (size_t)tl, f) != (size_t)tl) return false;
        used += h.genPrefix.size() + 4 + 1 + (u64)tl;
        if (h.total < h.genPrefix.size() + (u64)tl || (h.total - (u64)tl) % 4) return false;
        h.gen = true;
    } else if (kind != 0) return false;
    if (h.format == 2) {                                            // CRC-32 of the core header (it also holds JPEG / dedup / stream tables)
        u8 c4[4]; if (std::fread(c4, 1, 4, f) != 4) { h.err = "file is truncated"; return false; }
        u32 want = (u32)c4[0] | ((u32)c4[1] << 8) | ((u32)c4[2] << 16) | ((u32)c4[3] << 24);
        u64 len = used - kOuterLen; u32 got = 0; std::vector<u8> buf(1 << 16);
        if (seek64(f, kOuterLen) != 0) return false;
        for (u64 left = len; left;) { size_t k = (size_t)std::min<u64>(left, buf.size()); if (std::fread(buf.data(), 1, k, f) != k) return false; got = crc32_update(got, buf.data(), k); left -= k; }
        if (got != want) { h.err = "file is damaged: the header failed its checksum"; return false; }
        used += 4; if (seek64(f, used) != 0) return false;
    }
    h.bytes = used; return true;
}
inline void detect_geometry(const u8* b, size_t n, int& stride, int& bpp) {      // uncompressed BMP: 8/24/32 bit
    stride = bpp = 0;
    if (n < 30 || b[0] != 'B' || b[1] != 'M') return;
    u32 w = (u32)b[18] | ((u32)b[19] << 8) | ((u32)b[20] << 16); int bits = b[28];
    if ((bits == 8 || bits == 24 || bits == 32) && b[29] == 0 && w > 0 && w < 100000) { bpp = bits / 8; stride = (int)((((u64)w * (u64)bits + 31) / 32) * 4); }
}
// PCM WAV (RIFF/WAVE, 8/16/24-bit, up to 8 channels): finds the "data" chunk
inline bool detect_wav(FILE* f, u64 fileSize, Audio& a) {
    u8 h[12]; if (seek64(f, 0) != 0 || std::fread(h, 1, 12, f) != 12 || std::memcmp(h, "RIFF", 4) || std::memcmp(h + 8, "WAVE", 4)) return false;
    u64 pos = 12; int channels = 0, bits = 0, blockAlign = 0; bool pcm = false;
    for (int guard = 0; guard < 64 && pos + 8 <= fileSize; guard++) {
        u8 c[8]; if (seek64(f, pos) != 0 || std::fread(c, 1, 8, f) != 8) return false;
        u64 size = (u64)c[4] | ((u64)c[5] << 8) | ((u64)c[6] << 16) | ((u64)c[7] << 24);
        if (!std::memcmp(c, "fmt ", 4) && size >= 16) {
            u8 b[40]; size_t want = size >= 40 ? 40 : 16; if (std::fread(b, 1, want, f) != want) return false;
            int tag = b[0] | (b[1] << 8); channels = b[2] | (b[3] << 8); blockAlign = b[12] | (b[13] << 8); bits = b[14] | (b[15] << 8);
            if (tag == 0xFFFE && want == 40) tag = b[24] | (b[25] << 8);                 // WAVE_FORMAT_EXTENSIBLE sub-format
            pcm = (tag == 1);
        } else if (!std::memcmp(c, "data", 4)) {
            if (!pcm || channels < 1 || channels > 8 || (bits != 8 && bits != 16 && bits != 24) || blockAlign != channels * bits / 8) return false;
            u64 off = pos + 8, avail = fileSize > off ? fileSize - off : 0;
            a.dataOff = off; a.dataLen = (size == 0 || size > avail) ? avail : size; a.channels = channels; a.width = bits / 8;
            return a.dataLen >= (u64)a.frame();
        }
        pos += 8 + size + (size & 1);
    }
    return false;
}
// ------------------------------------------------------------------ long-distance duplicate finder
// Rolling hash over a 32-byte window; content-defined anchors (1 in 2^k positions) are remembered in a hash table.
// A hit is verified byte by byte, then extended backwards and forwards. The table is bounded (256 MB), so any
// file size works; the file is read in 16 MB steps and verified through two small block caches.
class FileCache {
public:
    // Read-through cache over a large file for the duplicate finder.
    FileCache(const fs::path& p, u64 size) : size_(size), blk_(kBlk) { ok_ = f_.open(p, "rb"); }
    // True if the file opened.
    bool ok() const { return ok_; }
    // Pointer to the cached bytes at pos and how many follow.
    const u8* get(u64 pos, size_t& avail) {
        if (pos >= size_) { avail = 0; return nullptr; }
        if (pos < off_ || pos >= off_ + len_) {
            off_ = pos & ~(u64)(kBlk - 1);
            if (seek64(f_.f, off_) != 0) { len_ = 0; avail = 0; return nullptr; }
            len_ = std::fread(blk_.data(), 1, kBlk, f_.f);
            if (pos >= off_ + len_) { avail = 0; return nullptr; }
        }
        avail = (size_t)(off_ + len_ - pos); return blk_.data() + (pos - off_);
    }
    // Byte at pos, or -1 past the end.
    int at(u64 pos) { size_t a; const u8* p = get(pos, a); return p ? (int)*p : -1; }
private:
    static constexpr size_t kBlk = (size_t)1 << 22;
    File f_; bool ok_ = false; u64 size_, off_ = ~(u64)0; size_t len_ = 0; std::vector<u8> blk_;
};
// Length of the common run of a at pa and b at pb, up to maxLen.
inline u64 common_forward(FileCache& a, u64 pa, FileCache& b, u64 pb, u64 maxLen) {
    u64 total = 0;
    while (total < maxLen) {
        size_t aa, ab; const u8* x = a.get(pa + total, aa); const u8* y = b.get(pb + total, ab);
        if (!x || !y) break;
        size_t m = (size_t)std::min<u64>(std::min<u64>(aa, ab), maxLen - total), k = 0;
        while (k < m && x[k] == y[k]) k++;
        total += k; if (k < m) break;
    }
    return total;
}
// returns false on cancel/read error. cancelled is set when prog returned false.
inline bool find_duplicates(const fs::path& src, u64 n, u64 tableBudget, const std::function<bool(double)>& prog,
                            std::vector<Match>& out, u64& matched, bool& cancelled, u64 minLen = 16, u64 ramMax = (u64)256 << 20, size_t maxRec = (size_t)-1) {   // v18.45: maxRec caps the copy table (memory limit) // v18.45: ramMax = largest file read whole into memory
    cancelled = false; out.clear(); matched = 0;
    const int k = std::max(3, ceil_log2(n) - 25);
    const u64 minm = std::max<u64>(minLen, (u64)1 << k); // 16B min match (catches 16-255B screen/video blocks)
    u64 anchors = (n >> k) + 1, cap = (u64)1 << 16;
    while (cap < anchors + anchors / 4 && cap < ((u64)1 << 26)) cap <<= 1;
    while (cap * 12 > tableBudget && cap > ((u64)1 << 16)) cap >>= 1;
    std::vector<u64> tpos((size_t)cap, 0); std::vector<u32> tchk((size_t)cap, 0);
    const u64 B = 0x100000001B3ull; u64 Bpow = 1; for (int i = 0; i < 32; i++) Bpow *= B;
    const int shift = 64 - k;

    // Fast in-RAM path for files <= 256 MB: zero random FileCache seeks + 8-byte word matching
    // v18.45: files larger than ramMax are memory-mapped instead of read through the seek cache below, which made Fast
    // 50x slower above 256 MB (400 MB: 225 s in this step). Mapped pages are file cache, not private memory.
    std::vector<u8> mem; MappedFile mf; const u8* mapped = nullptr;
    if (n > ramMax && mf.open(src) && mf.size == n) mapped = mf.data;   // used by the large-file path below (same matches, no seeks)
    if (n <= ramMax) {
        {
            File in; if (!in.open(src, "rb")) return false;
            mem.resize((size_t)n);
            size_t got = 0;
            while (got < (size_t)n) {
                size_t r = std::fread(mem.data() + got, 1, std::min<size_t>((size_t)16 << 20, (size_t)n - got), in.f);
                if (r == 0) return false;
                got += r;
            }
        }
        const u8* ptr = mem.data();
        u64 Bpow16 = 1; for (int i = 0; i < 16; i++) Bpow16 *= B;
        u64 pos = 0, litStart = 0, h = 0, lastDist = 0; int fill = 0;
        u64 nextProg = (u64)16 << 20;
        // Scan the file with a 16-byte rolling hash; only hashes with the top bits zero are anchors.
        while (pos < n && out.size() < maxRec) {
            if (pos >= nextProg) {
                if (prog && !prog((double)pos / (double)n)) { cancelled = true; return false; }
                nextProg = pos + ((u64)16 << 20);
            }
            // Fast repeat-distance continuation: catches inter-frame duplicates at the same stride without waiting for an anchor
            if (lastDist && pos >= lastDist && pos + 16 <= n) {
                u64 a0, b0, a1, b1;
                std::memcpy(&a0, ptr + pos, 8); std::memcpy(&b0, ptr + pos - lastDist, 8);
                if (a0 == b0) {
                    std::memcpy(&a1, ptr + pos + 8, 8); std::memcpy(&b1, ptr + pos - lastDist + 8, 8);
                    if (a1 == b1) {
                        u64 maxf = n - pos, fw = 16;
                        while (fw + 8 <= maxf) {
                            u64 ax, bx; std::memcpy(&ax, ptr + pos + fw, 8); std::memcpy(&bx, ptr + pos - lastDist + fw, 8);
                            if (ax != bx) break;
                            fw += 8;
                        }
                        while (fw < maxf && ptr[pos + fw] == ptr[pos - lastDist + fw]) fw++;
                        out.push_back(Match{pos - litStart, fw, lastDist});
                        matched += fw; litStart = pos + fw;
                        pos = litStart; fill = 0; h = 0;
                        continue;
                    }
                }
            }
            // Update the rolling hash with the next byte.
            u8 c = ptr[pos];
            if (fill < 16) { h = h * B + c; fill++; pos++; if (fill < 16) continue; }
            else { h = h * B + c - (u64)ptr[pos - 16] * Bpow16; pos++; }
            u64 mix = h * 0x9E3779B97F4A7C15ull;
            if ((mix >> shift) != 0) continue;
            // Anchor: look up two table slots for an earlier position with the same hash.
            u64 p = pos;
            size_t s0 = (size_t)((mix >> 8) & (cap - 1));
            size_t s1 = s0 ^ 1u;
            u32 chk = (u32)((h * 0xC2B2AE3D27D4EB4Full) >> 32) | 1u;
            u64 bestLen = 0, bestStart = 0, bestDist = 0;
            // Extend each candidate backward and forward to its full length; keep the longest.
            for (int w = 0; w < 2; w++) {
                size_t sl = (w == 0) ? s0 : s1;
                u64 q = tpos[sl];
                if (q && tchk[sl] == chk) {
                    u64 dist = p - q;
                    u64 maxb = std::min<u64>(std::min<u64>(p - litStart, q), (u64)1 << 20);
                    u64 bk = 0;
                    while (bk + 8 <= maxb) {
                        u64 a, b; std::memcpy(&a, ptr + p - 8 - bk, 8); std::memcpy(&b, ptr + q - 8 - bk, 8);
                        if (a != b) break;
                        bk += 8;
                    }
                    while (bk < maxb && ptr[p - 1 - bk] == ptr[q - 1 - bk]) bk++;
                    u64 maxf = n - p, fw = 0;
                    while (fw + 8 <= maxf) {
                        u64 a, b; std::memcpy(&a, ptr + p + fw, 8); std::memcpy(&b, ptr + q + fw, 8);
                        if (a != b) break;
                        fw += 8;
                    }
                    while (fw < maxf && ptr[p + fw] == ptr[q + fw]) fw++;
                    u64 len = bk + fw, start = p - bk;
                    if (len >= minm && start + len >= p && len > bestLen) {
                        bestLen = len; bestStart = start; bestDist = dist;
                    }
                }
            }
            // Long enough: record the copy and skip past it.
            if (bestLen >= minm) {
                out.push_back(Match{bestStart - litStart, bestLen, bestDist});
                matched += bestLen; litStart = bestStart + bestLen;
                lastDist = bestDist;
                pos = litStart; fill = 0; h = 0;
                continue;
            }
            // No match: remember this anchor (the older entry moves to the second slot).
            tpos[s1] = tpos[s0]; tchk[s1] = tchk[s0];
            tpos[s0] = p; tchk[s0] = chk;
        }
        return true;
    }

    // Files too large for memory: the same search through cached reads.
    FileCache cs(src, mapped ? 1 : n), cd(src, mapped ? 1 : n); File in;
    if ((!mapped && (!cs.ok() || !cd.ok())) || !in.open(src, "rb")) return false;
    const size_t kBuf = (size_t)16 << 20; std::vector<u8> buf(kBuf);
    u64 pos = 0, litStart = 0, bufStart = 0, bufEnd = 0, h = 0; int fill = 0; u8 win[32]; unsigned wi = 0;
    while (pos < n && out.size() < maxRec) {
        if (pos < bufStart || pos >= bufEnd) {
            if (prog && !prog((double)pos / (double)n)) { cancelled = true; return false; }
            if (seek64(in.f, pos) != 0) return false;
            size_t got = std::fread(buf.data(), 1, (size_t)std::min<u64>(kBuf, n - pos), in.f); if (got == 0) return false;
            bufStart = pos; bufEnd = pos + got;
        }
        size_t i = (size_t)(pos - bufStart), end = (size_t)(bufEnd - bufStart); bool jumped = false;
        for (; i < end; i++) {
            u8 c = buf[i];
            if (fill < 32) { h = h * B + c; win[wi] = c; wi = (wi + 1) & 31; if (++fill < 32) continue; }
            else { u8 o = win[wi]; win[wi] = c; wi = (wi + 1) & 31; h = h * B + c - (u64)o * Bpow; }
            u64 mix = h * 0x9E3779B97F4A7C15ull;
            if ((mix >> shift) != 0) continue;
            u64 p = bufStart + i + 1;
            size_t slot = (size_t)((mix >> 8) & (cap - 1)); u32 chk = (u32)((h * 0xC2B2AE3D27D4EB4Full) >> 32) | 1u;
            u64 q = tpos[slot];
            if (q && tchk[slot] == chk) {
                u64 dist = p - q, maxb = std::min<u64>(std::min<u64>(p - litStart, q), (u64)1 << 20), bk = 0;
                u64 fw = 0;
                if (mapped) {
                    while (bk < maxb && mapped[p - 1 - bk] == mapped[q - 1 - bk]) bk++;
                    const u64 mx = n - p; while (fw + 8 <= mx) { u64 x, y; std::memcpy(&x, mapped + p + fw, 8); std::memcpy(&y, mapped + q + fw, 8); if (x != y) break; fw += 8; }
                    while (fw < mx && mapped[p + fw] == mapped[q + fw]) fw++;
                } else {
                    while (bk < maxb && cd.at(p - 1 - bk) == cs.at(q - 1 - bk)) bk++;
                    fw = common_forward(cd, p, cs, q, n - p);
                }
                u64 len = bk + fw, start = p - bk;                                     // len > dist = repeating run / pattern
                if (len >= minm && start + len >= p) {
                    out.push_back(Match{start - litStart, len, dist}); matched += len; litStart = start + len;
                    pos = litStart; fill = 0; h = 0; wi = 0; jumped = true; break;
                }
            }
            tpos[slot] = p; tchk[slot] = chk;
        }
        if (!jumped) pos = bufEnd;
    }
    return true;
}
struct CrcJob { fs::path path; u32 crc = 0; bool ok = true; };
// Worker: CRC-32 of a file range.
inline void crc_file(CrcJob* j) {
    File f; if (!f.open(j->path, "rb")) { j->ok = false; return; }
    std::vector<u8> b((size_t)4 << 20); size_t g;
    while ((g = std::fread(b.data(), 1, b.size(), f.f)) > 0) j->crc = crc32_update(j->crc, b.data(), g);
}
// literal stream = the file without the matched ranges
struct LitRun { u64 off, len, cum; };
// Literal runs left between the copy records.
inline std::vector<LitRun> make_runs(const std::vector<Match>& m, u64 n) {
    std::vector<LitRun> r; u64 cursor = 0, cum = 0;
    for (const Match& x : m) { if (x.gap) { r.push_back(LitRun{cursor, x.gap, cum}); cum += x.gap; } cursor += x.gap + x.len; }
    if (cursor < n) r.push_back(LitRun{cursor, n - cursor, cum});
    return r;
}
// Read the literal bytes of a stream range into dst.
inline bool read_literals(FILE* f, const std::vector<LitRun>& runs, u64 vstart, size_t L, u8* dst) {
    if (runs.empty()) return L == 0;
    size_t lo = 0, hi = runs.size();
    while (lo + 1 < hi) { size_t mid = (lo + hi) / 2; if (runs[mid].cum <= vstart) lo = mid; else hi = mid; }
    u64 v = vstart; size_t need = L;
    for (size_t ri = lo; need && ri < runs.size(); ri++) {
        const LitRun& r = runs[ri]; u64 skip = v - r.cum, take = std::min<u64>(r.len - skip, need);
        if (seek64(f, r.off + skip) != 0 || std::fread(dst, 1, (size_t)take, f) != (size_t)take) return false;
        dst += take; v += take; need -= (size_t)take;
    }
    return need == 0;
}
// Output side: writes literal runs and executes the copy records in order. Matches within the last 64 MB are served
// from an in-memory window; older ones are read back from the output file.
class OutWriter {
public:
    // Writer for restore: literal runs plus copy records, with a 64 MB in-memory window.
    OutWriter(FILE* out, const fs::path& tmp, const std::vector<Match>* m, Counters& cn) : out_(out), tmp_(tmp), m_(m), cn_(cn) {
        if (m_) { ring_.resize(kRing); chunk_.resize(kChunk); gapLeft_ = m_->empty() ? ~(u64)0 : (*m_)[0].gap; }
    }
    // Append L restored literal bytes, running any copy records that fall due.
    void append(const u8* p, size_t L) {
        if (!m_) { write(p, L); return; }
        size_t i = 0;
        for (;;) {
            applyReady();
            if (i >= L) break;
            size_t take = (size_t)std::min<u64>(gapLeft_, (u64)(L - i));
            write(p + i, take); i += take; if (gapLeft_ != ~(u64)0) gapLeft_ -= take;
        }
    }
    // Run the remaining copy records at the end.
    void finish() { if (m_) applyReady(); }
    // Bytes written so far.
    u64 pos() const { return pos_; }
    // CRC-32 of everything written.
    u32 crc() const { return crc_; }
private:
    static constexpr size_t kRing = (size_t)64 << 20, kChunk = (size_t)4 << 20;
    // Run every copy record whose position has been reached.
    void applyReady() {
        while (mi_ < m_->size() && gapLeft_ == 0) { copyMatch((*m_)[mi_]); mi_++; gapLeft_ = mi_ < m_->size() ? (*m_)[mi_].gap : ~(u64)0; }
    }
    // Write bytes to the file and the window, updating the CRC.
    void write(const u8* p, size_t L) {
        if (!L) return;
        if (std::fwrite(p, 1, L, out_) != L) throw Failure{Status::DiskFull, "write failed (disk full?)"};
        if (m_) {
            crc_ = crc32_update(crc_, p, L);
            size_t at = (size_t)(pos_ & (kRing - 1)), first = std::min(L, kRing - at);
            std::memcpy(ring_.data() + at, p, first); if (first < L) std::memcpy(ring_.data(), p + first, L - first);
        }
        pos_ += L;
    }
    void readBack(u64 src, size_t c, u64 dist, u8* dst) {                 // c bytes starting at output offset src
        if (dist <= kRing) {
            size_t at = (size_t)(src & (kRing - 1)), first = std::min(c, kRing - at);
            std::memcpy(dst, ring_.data() + at, first); if (first < c) std::memcpy(dst + first, ring_.data(), c - first);
        } else {
            if (std::fflush(out_) != 0) throw Failure{Status::DiskFull, "write failed (disk full?)"};
            if (!rd_.f && !rd_.open(tmp_, "rb")) throw Failure{Status::IoError, "cannot re-read the output file"};
            if (seek64(rd_.f, src) != 0 || std::fread(dst, 1, c, rd_.f) != c) throw Failure{Status::IoError, "cannot re-read the output file"};
        }
    }
    // Execute one copy record (from the window or from the file).
    void copyMatch(const Match& m) {
        if (m.dist > pos_) throw Failure{Status::Corrupt, "file is damaged (bad copy record)"};
        u64 left = m.len;
        while (left) {
            size_t c = (size_t)std::min<u64>(left, kChunk);
            if (m.dist >= c) readBack(pos_ - m.dist, c, m.dist, chunk_.data());
            else {                                                       // overlapping copy: repeat the last `dist` bytes
                size_t d = (size_t)m.dist; readBack(pos_ - m.dist, d, m.dist, chunk_.data());
                for (size_t i = d; i < c; i++) chunk_[i] = chunk_[i - d];
            }
            write(chunk_.data(), c); cn_.out.fetch_add(c, std::memory_order_relaxed); left -= c;
        }
    }
    FILE* out_; fs::path tmp_; const std::vector<Match>* m_; Counters& cn_; File rd_;
    std::vector<u8> ring_, chunk_; u64 pos_ = 0, gapLeft_ = 0; size_t mi_ = 0; u32 crc_ = 0;
};

// ------------------------------------------------------------------ generator detector (MT19937)
// Files written by Python's random.randbytes / numpy RandomState.bytes are the raw 32-bit outputs of a Mersenne Twister.
// 624 outputs reveal its whole internal state, so the rest of the file can be regenerated exactly.
class Mt19937Stream {
public:
    // Rebuild a Mersenne Twister from 624 consecutive outputs.
    explicit Mt19937Stream(const u32* first624) { for (int i = 0; i < 624; i++) mt_[i] = untemper(first624[i]); idx_ = 624; }
    // Next 32-bit output of the generator.
    u32 next() { if (idx_ == 624) { twist(); idx_ = 0; } return temper(mt_[idx_++]); }
private:
    // MT19937 output tempering.
    static u32 temper(u32 y) { y ^= y >> 11; y ^= (y << 7) & 0x9D2C5680u; y ^= (y << 15) & 0xEFC60000u; y ^= y >> 18; return y; }
    // Inverse of temper(): recovers the internal state word.
    static u32 untemper(u32 y) {
        y ^= y >> 18; y ^= (y << 15) & 0xEFC60000u;
        u32 t = y; for (int i = 0; i < 4; i++) t = y ^ ((t << 7) & 0x9D2C5680u); y = t;
        t = y; for (int i = 0; i < 2; i++) t = y ^ (t >> 11); return t;
    }
    // Advance the 624-word state.
    void twist() {
        for (int i = 0; i < 624; i++) {
            u32 y = (mt_[i] & 0x80000000u) | (mt_[(i + 1) % 624] & 0x7fffffffu);
            mt_[i] = mt_[(i + 397) % 624] ^ (y >> 1) ^ ((y & 1) ? 0x9908B0DFu : 0u);
        }
    }
    u32 mt_[624]; int idx_;
};
// Read a 32-bit little-endian value.
inline u32 rd32le(const u8* p) { return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24); }
// true only if EVERY byte of the file matches the regenerated stream (the last 0-3 bytes are kept raw)
inline bool detect_mt19937(const fs::path& src, u64 n, Header& h) {
    if (n < ((u64)100 << 10)) return false;
    File f; if (!f.open(src, "rb")) return false;
    std::vector<u8> head(624 * 4); if (std::fread(head.data(), 1, head.size(), f.f) != head.size()) return false;
    // v18.43 (TODO 15): a real generator state looks random. An all-zero (or other low-entropy) prefix is a degenerate state
    // that also "regenerates" zero files, but costs 2.5 KB where the normal coders need a few bytes - leave those to them.
    { unsigned cnt[256] = {0}, distinct = 0, top = 0; for (u8 b : head) { if (!cnt[b]++) distinct++; if (cnt[b] > top) top = cnt[b]; }
      if (distinct < 200 || top > 40) return false; }
    u32 w[624]; for (int i = 0; i < 624; i++) w[i] = rd32le(&head[(size_t)i * 4]);
    Mt19937Stream mt(w); u32 crc = crc32_update(0, head.data(), head.size());
    u64 words = n / 4, done = 624; std::vector<u8> buf((size_t)4 << 20); u64 compared = 0;
    while (compared < words - 624) {
        size_t cnt = (size_t)std::min<u64>(buf.size() / 4, words - 624 - compared);
        if (std::fread(buf.data(), 1, cnt * 4, f.f) != cnt * 4) return false;
        for (size_t i = 0; i < cnt; i++) if (rd32le(&buf[i * 4]) != mt.next()) return false;
        crc = crc32_update(crc, buf.data(), cnt * 4); compared += cnt; done += cnt;
    }
    size_t tl = (size_t)(n - words * 4); std::vector<u8> tail(tl);
    if (tl && std::fread(tail.data(), 1, tl, f.f) != tl) return false;
    if (tl) crc = crc32_update(crc, tail.data(), tl);
    h.gen = true; h.genPrefix = head; h.genTail = tail; h.fileCrc = crc; return true;
}

// ------------------------------------------------------------------ JPEG recompression (baseline / extended-sequential Huffman)
// The entropy-coded scan is decoded to quantised DCT coefficients, which are coded with a context-mixing model that looks at
// the neighbouring blocks; extraction re-creates the exact original scan bytes. The compressor re-encodes and compares before
// it accepts the method, so anything unusual (progressive, odd padding, non-canonical Huffman use) just falls back.
// v18.32 JPEG model tuning (measured on an 11-file photo corpus): mixer rate 32 with a decaying boost of 60, slower APM (>>19),
// counter limit 255, two APMs (selector 1 and selector 2), Cb->Cr cross-colour contexts, DC boundary-spread context.
#define JLR 32
#define JLR0 60
#define JLRK 64
#define JMW0 7000
#define JAR 19
#define JLIM 255
#define JTB 20
#define JDCV 1
namespace jpg {
// One JPEG Huffman table and its decode helpers.
struct Huff {
    bool present = false; u8 bits[17] = {}; u8 vals[256] = {}; int mincode[17] = {}, maxcode[18] = {}, valptr[17] = {}; u16 code[256] = {}; u8 len[256] = {};
};
struct Comp { int id = 0, h = 1, v = 1, td = 0, ta = 0, bw = 0, bh = 0, tq = 0; std::vector<i16> coef; std::vector<u8> nz, ne; };
// JPEG frame and scan information parsed from the headers.
struct Info {
    int width = 0, height = 0, ncomp = 0, restart = 0, mcusX = 0, mcusY = 0, hmax = 1, vmax = 1;
    bool progressive = false;                                                 // v18.47: SOF2 frame (multi-scan path only)
    Comp c[4]; Huff dc[4], ac[4]; u16 qz[4][64]; bool qset[4] = {false, false, false, false}; size_t scanStart = 0; Info() { for (int a = 0; a < 4; a++) for (int b = 0; b < 64; b++) qz[a][b] = 1; }
};
// Build the decode tables of a Huffman table; false if it is invalid.
inline bool build(Huff& t) {
    int code = 0, k = 0;
    for (int l = 1; l <= 16; l++) {
        t.valptr[l] = k; t.mincode[l] = code;
        for (int i = 0; i < t.bits[l]; i++) { if (k >= 256 || code >= (1 << l)) return false; t.code[t.vals[k]] = (u16)code; t.len[t.vals[k]] = (u8)l; k++; code++; }
        t.maxcode[l] = t.bits[l] ? code - 1 : -1; code <<= 1;
    }
    t.present = true; return true;
}
// parses the markers up to and including the SOS header; false for anything that is not baseline / extended sequential 8-bit
inline bool parse_header(const u8* d, size_t n, Info& j) {
    if (n < 4 || d[0] != 0xFF || d[1] != 0xD8) return false;
    size_t pos = 2; bool haveSof = false;
    while (pos + 4 <= n) {
        if (d[pos] != 0xFF) return false;
        while (pos + 1 < n && d[pos + 1] == 0xFF) pos++;
        if (pos + 1 >= n) return false;
        int m = d[pos + 1]; pos += 2;
        if (m == 0x01 || (m >= 0xD0 && m <= 0xD8)) continue;
        if (m == 0xD9) return false;
        if (pos + 2 > n) return false;
        size_t len = ((size_t)d[pos] << 8) | d[pos + 1]; if (len < 2 || pos + len > n) return false;
        const u8* s = d + pos + 2; size_t sl = len - 2;
        if (m == 0xC0 || m == 0xC1) {
            if (haveSof || sl < 6 || s[0] != 8) return false;
            j.height = (s[1] << 8) | s[2]; j.width = (s[3] << 8) | s[4]; j.ncomp = s[5];
            if (j.width < 1 || j.height < 1 || j.ncomp < 1 || j.ncomp > 4 || sl < (size_t)(6 + 3 * j.ncomp)) return false;
            for (int i = 0; i < j.ncomp; i++) { j.c[i].id = s[6 + 3 * i]; j.c[i].h = s[7 + 3 * i] >> 4; j.c[i].v = s[7 + 3 * i] & 15; j.c[i].tq = s[8 + 3 * i] & 3; if (j.c[i].h < 1 || j.c[i].h > 4 || j.c[i].v < 1 || j.c[i].v > 4) return false; }
            haveSof = true;
        } else if ((m >= 0xC2 && m <= 0xCF && m != 0xC4 && m != 0xC8 && m != 0xCC) || m == 0xC8 || m == 0xCC) return false;      // progressive / lossless / arithmetic
        else if (m == 0xC4) {
            size_t o = 0;
            while (o + 17 <= sl) {
                int tc = s[o] >> 4, th = s[o] & 15; if (tc > 1 || th > 3) return false;
                Huff& t = tc ? j.ac[th] : j.dc[th]; t = Huff(); size_t tot = 0;
                for (int l = 1; l <= 16; l++) { t.bits[l] = s[o + l]; tot += t.bits[l]; }
                if (tot > 256 || o + 17 + tot > sl) return false;
                for (size_t i = 0; i < tot; i++) t.vals[i] = s[o + 17 + i];
                if (!build(t)) return false;
                o += 17 + tot;
            }
        } else if (m == 0xDB) { size_t o = 0; while (o < sl) { int pq = s[o] >> 4, tq = s[o] & 15; size_t ent = pq ? 2 : 1; if (tq > 3 || pq > 1 || o + 1 + 64 * ent > sl) return false; for (int k = 0; k < 64; k++) { int q = pq ? ((s[o + 1 + 2 * k] << 8) | s[o + 2 + 2 * k]) : s[o + 1 + k]; j.qz[tq][k] = (u16)(q ? q : 1); } j.qset[tq] = true; o += 1 + 64 * ent; }
        } else if (m == 0xDD) { if (sl < 2) return false; j.restart = (s[0] << 8) | s[1]; }
        else if (m == 0xDA) {
            if (!haveSof || sl < 1 || s[0] != j.ncomp || sl < (size_t)(1 + 2 * s[0] + 3)) return false;
            for (int i = 0; i < j.ncomp; i++) {
                int cid = s[1 + 2 * i], td = s[2 + 2 * i] >> 4, ta = s[2 + 2 * i] & 15; if (cid != j.c[i].id || td > 3 || ta > 3) return false;
                if (!j.dc[td].present || !j.ac[ta].present) return false;
                j.c[i].td = td; j.c[i].ta = ta;
            }
            size_t q = 1 + 2 * j.ncomp; if (s[q] != 0 || s[q + 1] != 63 || s[q + 2] != 0) return false;
            j.scanStart = pos + len;
            if (j.ncomp == 1 && (j.c[0].h != 1 || j.c[0].v != 1)) return false;
            for (int i = 0; i < j.ncomp; i++) { j.hmax = std::max(j.hmax, j.c[i].h); j.vmax = std::max(j.vmax, j.c[i].v); }
            j.mcusX = (j.width + 8 * j.hmax - 1) / (8 * j.hmax); j.mcusY = (j.height + 8 * j.vmax - 1) / (8 * j.vmax);
            u64 total = 0;
            for (int i = 0; i < j.ncomp; i++) { j.c[i].bw = j.mcusX * j.c[i].h; j.c[i].bh = j.mcusY * j.c[i].v; total += (u64)j.c[i].bw * j.c[i].bh * 64; }
            if (total > ((u64)200 << 20)) return false;
            for (int i = 0; i < j.ncomp; i++) { size_t nb = (size_t)j.c[i].bw * j.c[i].bh; j.c[i].coef.assign(nb * 64, 0); j.c[i].nz.assign(nb, 0); j.c[i].ne.assign(nb, 0); }
            return true;
        }
        pos += len;
    }
    return false;
}
// Reads entropy-coded JPEG scan bits, skipping 0xFF00 stuffing.
struct BitReader {
    const u8* d; size_t n, pos; u8 cur = 0; int nb = 0; bool err = false;
    // Next bit of the scan (0 past the end).
    int get() {
        if (nb == 0) {
            if (pos >= n) { err = true; return 0; }
            u8 b = d[pos]; if (b == 0xFF) { if (pos + 1 < n && d[pos + 1] == 0x00) pos += 2; else { err = true; return 0; } } else pos++;
            cur = b; nb = 8;
        }
        nb--; return (cur >> nb) & 1;
    }
    // Next k bits as an unsigned number.
    int bits(int k) { int v = 0; while (k--) v = (v << 1) | get(); return v; }
    // True if the bits left in the current byte are the 1-padding JPEG requires.
    bool pad_ok() { if (nb > 0) { int rem = cur & ((1 << nb) - 1); if (rem != (1 << nb) - 1) return false; nb = 0; } return true; }
};
// Decode one Huffman symbol; -1 if the code is invalid.
inline int hdecode(BitReader& br, const Huff& t) {
    int code = 0;
    for (int l = 1; l <= 16; l++) { code = (code << 1) | br.get(); if (t.maxcode[l] >= 0 && code <= t.maxcode[l] && code >= t.mincode[l]) return t.vals[t.valptr[l] + code - t.mincode[l]]; }
    return -1;
}
// JPEG sign extension of an s-bit coefficient value.
inline int extend(int v, int s) { return v < (1 << (s - 1)) ? v - (1 << s) + 1 : v; }
// Decode a baseline scan into coefficients; false if the scan is not one this model can rebuild exactly.
inline bool decode_scan(const u8* d, size_t n, Info& j, size_t& scanEnd) {
    BitReader br{d, n, j.scanStart}; int pred[4] = {0, 0, 0, 0}; size_t total = (size_t)j.mcusX * (size_t)j.mcusY, rst = 0;
    for (size_t m = 0; m < total; m++) {
        if (j.restart && m && m % (size_t)j.restart == 0) {
            if (!br.pad_ok() || br.pos + 2 > n || d[br.pos] != 0xFF || d[br.pos + 1] != 0xD0 + (int)(rst & 7)) return false;
            br.pos += 2; rst++; for (int i = 0; i < 4; i++) pred[i] = 0;
        }
        int mx = (int)(m % (size_t)j.mcusX), my = (int)(m / (size_t)j.mcusX);
        for (int ci = 0; ci < j.ncomp; ci++) {
            Comp& c = j.c[ci];
            for (int vy = 0; vy < c.v; vy++) for (int hx = 0; hx < c.h; hx++) {
                i16* blk = &c.coef[((size_t)(my * c.v + vy) * (size_t)c.bw + (size_t)(mx * c.h + hx)) * 64];
                int t = hdecode(br, j.dc[c.td]); if (t < 0 || t > 11) return false;
                int diff = t ? extend(br.bits(t), t) : 0; pred[ci] += diff; if (pred[ci] < -32000 || pred[ci] > 32000) return false; blk[0] = (i16)pred[ci];
                int k = 1;
                while (k < 64) {
                    int rs = hdecode(br, j.ac[c.ta]); if (rs < 0) return false;
                    int r = rs >> 4, s = rs & 15;
                    if (s == 0) { if (r == 15) { k += 16; continue; } break; }
                    if (s > 10) return false;
                    k += r; if (k > 63) return false; blk[k] = (i16)extend(br.bits(s), s); k++;
                }
                if (br.err) return false;
            }
        }
    }
    if (!br.pad_ok() || br.err) return false;
    scanEnd = br.pos; return true;
}
// Writes JPEG scan bits with 0xFF00 stuffing.
struct BitWriter {
    std::vector<u8>& out; u32 acc = 0; int n = 0;
    // Write into o.
    explicit BitWriter(std::vector<u8>& o) : out(o) {}
    // Append a code of len bits.
    void put(u32 code, int len) {
        acc = (acc << len) | code; n += len;
        while (n >= 8) { u8 b = (u8)(acc >> (n - 8)); out.push_back(b); if (b == 0xFF) out.push_back(0); n -= 8; }
        acc &= (n ? ((1u << n) - 1) : 0u);
    }
    // Pad the last byte with 1 bits.
    void pad() { if (n) put((1u << (8 - n)) - 1, 8 - n); }
};
// Number of significant bits in v.
inline int bitlen(int v) { int n = 0; while (v) { n++; v >>= 1; } return n; }
// Re-encode the coefficients into the original scan bytes (used to check a JPEG rebuilds exactly).
inline bool encode_scan(const Info& j, std::vector<u8>& out) {
    BitWriter bw(out); int pred[4] = {0, 0, 0, 0}; size_t total = (size_t)j.mcusX * (size_t)j.mcusY, rst = 0;
    for (size_t m = 0; m < total; m++) {
        if (j.restart && m && m % (size_t)j.restart == 0) {
            bw.pad(); out.push_back(0xFF); out.push_back((u8)(0xD0 + (rst & 7))); rst++; for (int i = 0; i < 4; i++) pred[i] = 0;
        }
        int mx = (int)(m % (size_t)j.mcusX), my = (int)(m / (size_t)j.mcusX);
        for (int ci = 0; ci < j.ncomp; ci++) {
            const Comp& c = j.c[ci]; const Huff& dc = j.dc[c.td]; const Huff& ac = j.ac[c.ta];
            for (int vy = 0; vy < c.v; vy++) for (int hx = 0; hx < c.h; hx++) {
                const i16* blk = &c.coef[((size_t)(my * c.v + vy) * (size_t)c.bw + (size_t)(mx * c.h + hx)) * 64];
                int diff = blk[0] - pred[ci]; pred[ci] = blk[0]; int a = diff < 0 ? -diff : diff, t = bitlen(a);
                if (t > 11 || !dc.len[t]) return false;
                bw.put(dc.code[t], dc.len[t]); if (t) bw.put((u32)(diff < 0 ? diff + (1 << t) - 1 : diff), t);
                int r = 0;
                for (int k = 1; k < 64; k++) {
                    int v = blk[k]; if (v == 0) { r++; continue; }
                    while (r > 15) { if (!ac.len[0xF0]) return false; bw.put(ac.code[0xF0], ac.len[0xF0]); r -= 16; }
                    int av = v < 0 ? -v : v, s = bitlen(av), sym = (r << 4) | s;
                    if (s > 10 || !ac.len[sym]) return false;
                    bw.put(ac.code[sym], ac.len[sym]); bw.put((u32)(v < 0 ? v + (1 << s) - 1 : v), s); r = 0;
                }
                if (r > 0) { if (!ac.len[0]) return false; bw.put(ac.code[0], ac.len[0]); }
            }
        }
    }
    bw.pad(); return true;
}

// ---- coefficient model: several context-selected counters per decision, two selector-indexed mixers averaged, then an APM
class Model {
public:
    static constexpr int NC = 9;
    // Create the coefficient model: two context mixers and an APM.
    Model() : mw1_((size_t)kSel * (2 * NC + 1), JMW0), mw2_((size_t)kSel * (2 * NC + 1), JMW0), apm_((size_t)1024 * 33) {
        for (int i = 0; i < NC; i++) t_[i].assign((size_t)1 << JTB, kInit);
        for (size_t i = 0; i < apm_.size(); i++) apm_[i] = (u16)(squash(((int)(i % 33) - 16) * 128) * 16);
        for (size_t i = 0; i < apm2_.size(); i++) apm2_[i] = (u16)(squash(((int)(i % 33) - 16) * 128) * 16);
    }
    Enc* e = nullptr; Dec* d = nullptr;
    // Code one bit y: predict from n context counters, mix, refine, then update.
    int bit(int y, const u32* c, int n, u32 sel, u32 sel2) {
        const Tables& T = tables();
        u32* s[NC]; int st[2 * NC + 1]; int n2;
        for (int i = 0; i < n; i++) { s[i] = &t_[i][hmix(c[i], 0x51ED27u + (u32)i * 0x9E3779B1u) >> (32 - JTB)]; st[i] = T.stretch_[clampi((int)(*s[i] >> 20), 4, 4091)]; { int cn = (int)(*s[i] & 1023); int pp = (int)(*s[i] >> 20) - 2048; st[n + 1 + i] = cn == 0 ? 0 : (pp * std::min(cn, 24) * 12) >> 10; } }
        st[n] = 160; n2 = 2 * n + 1;
        i32* w1 = &mw1_[(size_t)(sel % kSel) * (2 * NC + 1)]; i32* w2 = &mw2_[(size_t)(sel2 % kSel) * (2 * NC + 1)];
        i64 d1 = 0, d2 = 0; for (int i = 0; i < n2; i++) { d1 += (i64)w1[i] * st[i]; d2 += (i64)w2[i] * st[i]; }
        int x1 = clampi((int)(d1 >> 16), -2047, 2047), x2 = clampi((int)(d2 >> 16), -2047, 2047);
        int p1 = clampi(squash(x1), 1, 4095), p2 = clampi(squash(x2), 1, 4095);
        int xm = (x1 + x2) >> 1, pm = clampi(squash(xm), 1, 4095);
        // APM on the averaged stretch, selected by sel
        int pos = (xm + 2048) * 32; int lo = pos >> 12, wt = pos & 4095; if (lo > 31) { lo = 31; wt = 4095; }
        u16* ap = &apm_[(size_t)(sel % 1024) * 33];
        int pa = (ap[lo] * (4096 - wt) + ap[lo + 1] * wt) >> 16;
        u16* ap2 = &apm2_[(size_t)(sel2 % 4096) * 33];
        int pa2 = (ap2[lo] * (4096 - wt) + ap2[lo + 1] * wt) >> 16;
        int p = clampi((2 * pm + pa + pa2 + 2) >> 2, 1, 4095);
        int yy; if (e) { e->bit(y, p); yy = y; } else yy = d->bit(p);
        nb_++; const int LR = JLR + (int)((i64)JLR0 * JLRK / (JLRK + (nb_ >> 10))); int er1 = ((yy << 12) - p1) * LR, er2 = ((yy << 12) - p2) * LR;
        for (int i = 0; i < n2; i++) { w1[i] += (st[i] * er1 + 0x8000) >> 16; w2[i] += (st[i] * er2 + 0x8000) >> 16; }
        { int tg = yy ? 65535 : 0; ap[lo] += (tg - ap[lo]) * (4096 - wt) >> JAR; ap[lo + 1] += (tg - ap[lo + 1]) * wt >> JAR; ap2[lo] += (tg - ap2[lo]) * (4096 - wt) >> JAR; ap2[lo + 1] += (tg - ap2[lo + 1]) * wt >> JAR; }
        for (int i = 0; i < n; i++) sm_up(s[i], yy, JLIM);
        return yy;
    }
private:
    static constexpr int kSel = 4096;
    std::vector<u16> apm2_ = std::vector<u16>((size_t)4096 * 33);
    u64 nb_ = 0;
    std::vector<u32> t_[NC]; std::vector<i32> mw1_, mw2_; std::vector<u16> apm_;
};
// Hash up to seven values into one context.
inline u32 H(u32 a, u32 b = 0, u32 c = 0, u32 d = 0, u32 e = 0, u32 f = 0, u32 g = 0) { return hmix(hmix(hmix(hmix(hmix(hmix(a + 1, b), c), d), e), f), g); }
// Quantised bit length (small values kept exact).
inline int qb(int x) { return x < 4 ? x : 2 + bitlen(x); }
static const u8 kZZ[64] = {0,1,8,16,9,2,3,10,17,24,32,25,18,11,4,5,12,19,26,33,40,48,41,34,27,20,13,6,7,14,21,28,35,42,49,56,57,50,43,36,29,22,15,23,30,37,44,51,58,59,52,45,38,31,39,46,53,60,61,54,47,55,62,63};
struct ZZinv { u8 inv[64]; ZZinv() { for (int k = 0; k < 64; k++) inv[kZZ[k]] = (u8)k; } };
// Inverse zigzag order, built once.
inline const ZZinv& zzinv() { static const ZZinv z; return z; }
static const int kCFCS[8][8] = {{5793,8035,7568,6811,5793,4551,3135,1598},{5793,6811,3135,-1598,-5793,-8035,-7568,-4551},{5793,4551,-3135,-8035,-5793,1598,7568,6811},{5793,1598,-7568,-4551,5793,6811,-3135,-8035},{5793,-1598,-7568,4551,5793,-6811,-3135,8035},{5793,-4551,-3135,8035,-5793,-1598,7568,-6811},{5793,-6811,3135,1598,-5793,8035,-7568,4551},{5793,-8035,7568,-6811,5793,-4551,3135,-1598}};
static const int kCS[8][8] = {{8192,8035,7568,6811,5793,4551,3135,1598},{8192,6811,3135,-1598,-5793,-8035,-7568,-4551},{8192,4551,-3135,-8035,-5793,1598,7568,6811},{8192,1598,-7568,-4551,5793,6811,-3135,-8035},{8192,-1598,-7568,4551,5793,-6811,-3135,8035},{8192,-4551,-3135,8035,-5793,-1598,7568,-6811},{8192,-6811,3135,1598,-5793,8035,-7568,4551},{8192,-8035,7568,-6811,5793,-4551,3135,-1598}};
inline i64 rdiv(i64 a, i64 b) { i64 q = a / b, r = a % b; if (r < 0) { r += b; q--; } return (2 * r >= b) ? q + 1 : q; }   // floor((a + b/2) / b) for b > 0
// real-valued (dequantised) coefficient at natural position (vfreq r, hfreq c)
inline i64 realF(const i16* blk, const Info& j, int tq, int r, int c) { int k = zzinv().inv[r * 8 + c]; i64 v = (i64)blk[k] * j.qz[tq][k]; return v > (1 << 20) ? (1 << 20) : (v < -(1 << 20) ? -(1 << 20) : v); }
// separable integer IDCT of a block (scale 2^26 per pixel)
inline void idct_block(const i16* blk, const Info& j, int tq, bool dc, i64 out[8][8]) {
    i64 F[8][8]; for (int r = 0; r < 8; r++) for (int c = 0; c < 8; c++) F[r][c] = realF(blk, j, tq, r, c); if (!dc) F[0][0] = 0;
    i64 T[8][8]; for (int r = 0; r < 8; r++) for (int u = 0; u < 8; u++) { i64 a = 0; for (int v = 0; v < 8; v++) a += (i64)kCFCS[r][v] * F[v][u]; T[r][u] = a; }
    for (int r = 0; r < 8; r++) for (int c = 0; c < 8; c++) { i64 a = 0; for (int u = 0; u < 8; u++) a += (i64)kCFCS[c][u] * T[r][u]; out[r][c] = a >> 2; }
}
// codes one block (both directions); coef values are read when encoding and written when decoding
// order: 7x7 interior (zig-zag) -> top edge row -> left edge column (predicted from the neighbours' pixels) -> DC (predicted from edge pixels)
inline void code_block(Model& M, Info& j, int ci, int bx, int by, int& prevNz, int& prevDcMag) {
    Comp& c = j.c[ci]; const bool enc = M.e != nullptr; const int ct = ci ? 1 : 0, bw = c.bw, tq = c.tq;
    const ZZinv& zi = zzinv();
    i16* blk = &c.coef[((size_t)by * (size_t)bw + (size_t)bx) * 64];
    const i16* L = bx > 0 ? blk - 64 : nullptr; const i16* A = by > 0 ? blk - (size_t)bw * 64 : nullptr; const i16* AL = (bx > 0 && by > 0) ? blk - (size_t)bw * 64 - 64 : nullptr;
    bool arOk = false; if (by > 0 && bx + 1 < bw) { int mx = bx / c.h, my = by / c.v, mx2 = (bx + 1) / c.h, my2 = (by - 1) / c.v; arOk = my2 < my || (my2 == my && (mx2 < mx || (mx2 == mx && ((by - 1) % c.v) * c.h + (bx + 1) % c.h < (by % c.v) * c.h + bx % c.h))); }
    const i16* AR = arOk ? blk - (size_t)bw * 64 + 64 : nullptr;
    u32 cx[Model::NC];
    const size_t bi = (size_t)by * (size_t)bw + (size_t)bx;
    // ---- chroma: luma context from the co-located luma blocks (already coded in this MCU)
    int lumaNz = -1, lumaMag[64]; bool haveLuma = false;
    if (ci > 0 && j.c[0].h >= c.h && j.c[0].v >= c.v && j.c[0].h % c.h == 0 && j.c[0].v % c.v == 0) {
        const Comp& y0 = j.c[0]; int sx = y0.h / c.h, sy = y0.v / c.v;
        int sum = 0, nn = 0; for (int dy = 0; dy < sy; dy++) for (int dx = 0; dx < sx; dx++) { int yx = bx * sx + dx, yy2 = by * sy + dy; if (yx < y0.bw && yy2 < y0.bh) { sum += y0.nz[(size_t)yy2 * y0.bw + yx]; nn++; } }
        if (nn) { lumaNz = (sum + nn / 2) / nn; haveLuma = true; }
        for (int k = 0; k < 64; k++) { int a = 0, m = 0; for (int dy = 0; dy < sy; dy++) for (int dx = 0; dx < sx; dx++) { int yx = bx * sx + dx, yy2 = by * sy + dy; if (yx < y0.bw && yy2 < y0.bh) { a += std::abs(y0.coef[((size_t)yy2 * y0.bw + yx) * 64 + k]); m++; } } lumaMag[k] = m ? (a * 2 + m) / (2 * m) : 0; }
    }
    // ---- Cr: cross-colour context from the co-located Cb block (same MCU, already coded)
    const i16* CB = nullptr; int cbNz = -1;
    if (ci == 2 && j.c[1].bw == bw && j.c[1].h == c.h && j.c[1].v == c.v) { CB = &j.c[1].coef[bi * 64]; cbNz = j.c[1].nz[bi]; }
    // ================= 1. interior 7x7: count, then coefficients
    int nl = L ? c.nz[bi - 1] : -1, na = A ? c.nz[bi - (size_t)bw] : -1, cnt = (nl >= 0) + (na >= 0), avg = cnt ? (std::max(nl, 0) + std::max(na, 0) + cnt / 2) / cnt : 0;
    int nal = AL ? c.nz[bi - (size_t)bw - 1] : -1, nar = AR ? c.nz[bi - (size_t)bw + 1] : -1;
    int wsum = 0, wcnt = 0; if (nl >= 0) { wsum += 2 * nl; wcnt += 2; } if (na >= 0) { wsum += 2 * na; wcnt += 2; } if (nal >= 0) { wsum += nal; wcnt++; } if (nar >= 0) { wsum += nar; wcnt++; }
    int wavg = wcnt ? (wsum + wcnt / 2) / wcnt : 0;
    int nzv = 0; if (enc) for (int k = 1; k < 64; k++) { int nat = kZZ[k]; if ((nat >> 3) && (nat & 7)) nzv += blk[k] != 0; }
    int node = 1;
    for (int b = 5; b >= 0; b--) {
        cx[0] = H(1, ct, node, avg, cnt); cx[1] = H(2, ct, node, nl + 1, na + 1); cx[2] = H(3, ct, node, prevNz);
        cx[3] = H(4, ct, node, wavg); cx[4] = H(5, ct, node, nal + 1, nar + 1); cx[5] = H(6, ct, node, haveLuma ? lumaNz : 99, wavg / 2, cbNz + 1);
        cx[6] = H(7, ct, node, wavg / 2, prevNz / 4);
        int y = M.bit((nzv >> b) & 1, cx, 7, 1 * 64 + (u32)(5 - b), 1 * 64 + 6 + (u32)(node & 63));
        node = (node << 1) | y;
    }
    nzv = node & 63; if (nzv > 49) nzv = 49; prevNz = nzv; c.nz[bi] = (u8)nzv;
    int remain = nzv, left = 49, q1 = 0, q2 = 0;                       // q1/q2: magnitudes of the previous two interior coefficients coded
    for (int k = 1; k < 64 && remain > 0; k++) {
        int nat = kZZ[k], rr = nat >> 3, cc = nat & 7; if (!rr || !cc) continue;
        int v = enc ? blk[k] : 0;
        int ml = L ? std::abs(L[k]) : -1, ma = A ? std::abs(A[k]) : -1, mal = AL ? std::abs(AL[k]) : -1, mar = AR ? std::abs(AR[k]) : -1;
        int nbm = (ml >= 0 && ma >= 0) ? (ml + ma + 1) / 2 : std::max(std::max(ml, ma), 0);
        int fu = rr >= 2 ? std::abs(blk[zi.inv[nat - 8]]) : 0, fl = cc >= 2 ? std::abs(blk[zi.inv[nat - 1]]) : 0;
        int fuu = rr >= 3 ? std::abs(blk[zi.inv[nat - 16]]) : 0, fll = cc >= 3 ? std::abs(blk[zi.inv[nat - 2]]) : 0;
        int wn = 0, wc2 = 0; if (ml >= 0) { wn += 2 * ml; wc2 += 2; } if (ma >= 0) { wn += 2 * ma; wc2 += 2; } if (mal >= 0) { wn += mal; wc2++; } if (mar >= 0) { wn += mar; wc2++; }
        int wnb = wc2 ? (wn * 2 + wc2) / (2 * wc2) : 0;
        int lm = haveLuma ? lumaMag[k] : -1;
        int nzf;
        if (remain == left) nzf = 1;                                             // every position left must be non-zero
        else {
            int rq = std::min(remain, 15), done = std::min(nzv - remain, 15);
            cx[0] = H(40, ct, (u32)k, qb(nbm), (ml >= 0) + (ma >= 0)); cx[1] = H(41, ct, (u32)k, std::min(q1, 7), std::min(q2, 7)); cx[2] = H(42, ct, (u32)k, rq, std::min(left / 4, 15));
            cx[3] = H(43, ct, (u32)k, qb(fu), qb(fl), qb(wnb)); cx[4] = H(44, ct, (u32)k, qb(ml), qb(ma), qb(mal));
            cx[5] = H(45, ct, (u32)k, nzv, rq); cx[6] = H(46, ct, (u32)k, lm + 1, qb(wnb), CB ? 1 + qb(std::abs(CB[k])) : 0);
            cx[7] = H(47, ct, (u32)k, qb(fu + fl + fuu + fll), qb(wnb), std::min(rq, 7)); cx[8] = H(48, ct, (u32)k, done, rq, qb(wnb));
            nzf = M.bit(v != 0, cx, 9, 2 * 64 + (u32)k, 1024 + (u32)std::min(rq, 15) * 16 + (u32)std::min(qb(wnb), 15));
        }
        left--;
        if (!nzf) { q2 = q1; q1 = 0; continue; }
        remain--;
        int av = v < 0 ? -v : v, sv = bitlen(av), mag;
        int sz = 1; for (; sz < 10; sz++) {
            cx[0] = H(50, ct, (u32)k, (u32)sz, qb(nbm)); cx[1] = H(51, ct, (u32)k, (u32)sz, bitlen(q1)); cx[2] = H(52, ct, (u32)sz, bitlen(nbm), std::min(remain, 7));
            cx[3] = H(53, ct, (u32)k, (u32)sz, qb(fu), qb(fl)); cx[4] = H(54, ct, (u32)sz, bitlen(wnb), bitlen(fu + fl));
            cx[5] = H(55, ct, (u32)k, (u32)sz, qb(ml), qb(ma)); cx[6] = H(56, ct, (u32)k, (u32)sz, lm + 1, bitlen(wnb), CB ? 1 + qb(std::abs(CB[k])) : 0);
            cx[7] = H(57, ct, (u32)sz, bitlen(wnb), nzv > 15 ? 15 : nzv, ct); cx[8] = H(58, ct, (u32)sz, bitlen(q1), bitlen(q2), bitlen(fu + fl));
            int more = M.bit(sv > sz, cx, 9, 3 * 64 + (u32)std::min(k, 63), 1024 + 512 + (u32)sz * 32 + (u32)std::min(bitlen(wnb) * 2 + (bitlen(fu + fl) > 1), 31)); if (!more) break;
        }
        mag = 1; for (int b = sz - 2; b >= 0; b--) { cx[0] = H(60, (u32)sz, (u32)b, b == sz - 2 ? (u32)k : 0u); cx[1] = H(61, ct, (u32)sz, (u32)b); cx[2] = H(62, (u32)b, qb(nbm)); cx[3] = H(63, (u32)sz, (u32)b, (u32)(mag & 3), (u32)bitlen(wnb)); int y = M.bit((av >> b) & 1, cx, 4, 4 * 64 + (u32)b, 4 * 64 + (u32)b + 8 * (u32)std::min(sz, 7)); mag = (mag << 1) | y; }
        int sl = L ? (L[k] > 0 ? 1 : (L[k] < 0 ? 2 : 0)) : 3, sa = A ? (A[k] > 0 ? 1 : (A[k] < 0 ? 2 : 0)) : 3;
        cx[0] = H(70, ct, (u32)k, sl, sa); cx[1] = H(71, (u32)k, sl, CB ? (CB[k] > 0 ? 1 : (CB[k] < 0 ? 2 : 0)) : 3); cx[2] = H(72, (u32)k, sa);
        int neg = M.bit(v < 0, cx, 3, 5 * 64 + (u32)k, 5 * 64 + (u32)k);
        if (!enc) blk[k] = (i16)(neg ? -mag : mag);
        q2 = q1; q1 = mag;
    }
    // ================= 2. edges: top row (0,1..7), then left column (1..7,0)
    int ne = 0; // packed counts of the neighbours' edges
    int nT[2] = {0, 0};
    int PV[2][8] = {{0,0,0,0,0,0,0,0},{0,0,0,0,0,0,0,0}};
    for (int side = 0; side < 2; side++) {
        const i16* NB = side ? L : A; if (!NB) continue;
        for (int t = 1; t < 8; t++) {
            int nat = side ? t * 8 : t, k = zi.inv[nat];
            i64 sumA = 0, sumX = 0;
            for (int w = 0; w < 8; w++) {
                int wA = 3 * kCS[7][w] - kCS[6][w];
                int wX = 3 * kCS[0][w] - kCS[1][w];
                int cf = w ? 8192 : 5793;
                i64 fa = side ? realF(NB, j, tq, t, w) : realF(NB, j, tq, w, t);
                sumA += (i64)cf * fa * wA;
                if (w) { i64 fx = side ? realF(blk, j, tq, t, w) : realF(blk, j, tq, w, t); sumX += (i64)cf * fx * wX; }
            }
            i64 diff = (sumA - sumX) >> 8; int pq = (int)rdiv(diff * 11585, (i64)j.qz[tq][k] << 32);
            PV[side][t] = pq > 4000 ? 4000 : (pq < -4000 ? -4000 : pq);
        }
    }
    for (int side = 0; side < 2; side++) {                                   // side 0: top row (needs the block above), side 1: left column (needs the block to the left)
        // Code how many of the 7 edge coefficients are non-zero (3 bits), using the neighbour block's count as context.
        const i16* NB = side ? L : A;
        int ecnt = 0; if (enc) for (int t = 1; t < 8; t++) ecnt += blk[zi.inv[side ? t * 8 : t]] != 0;
        int nbE = NB ? ((c.ne[bi - (side ? 1 : (size_t)bw)] >> (side * 4)) & 15) : 15, nbE2 = AR && !side ? ((c.ne[bi - (size_t)bw + 1]) & 15) : 15;
        int oth = side ? nT[0] : 15;
        int np1 = 0, np2 = 0, psum = 0; if (NB) for (int t = 1; t < 8; t++) { int a = std::abs(PV[side][t]); np1 += a >= 1; np2 += a >= 2; psum += std::min(a, 8); }
        int hasNB = NB != nullptr;
        int en = 1; for (int b = 2; b >= 0; b--) {
            cx[0] = H(100, ct, en, side, std::min(nzv / 4, 12)); cx[1] = H(101, ct, en, side, nbE); cx[2] = H(102, ct, en, side, oth, std::min(nzv / 8, 6));
            cx[3] = H(103, ct, en, side, nbE, nbE2); cx[4] = H(104, ct, en, side, nzv == 0, std::min(nzv, 20));
            cx[5] = H(105, ct, en, side, np1, hasNB); cx[6] = H(106, ct, en, side, np2, np1 > 0 ? 1 : 0, nbE); cx[7] = H(107, ct, en, side, std::min(psum / 2, 20), hasNB); cx[8] = H(108, ct, en, side, np2, nzv > 20);
            int y = M.bit((ecnt >> b) & 1, cx, 9, 10 * 64 + (u32)(side * 4 + (2 - b)), 10 * 64 + 8 + (u32)(en * 2 + side)); en = (en << 1) | y;
        }
        ecnt = en & 7; nT[side] = ecnt; ne |= ecnt << (side * 4);
        int remainE = ecnt;
        // For each edge coefficient: is it non-zero, its size, its magnitude bits and its sign, each predicted from the neighbours.
        for (int t = 1; t < 8 && remainE > 0; t++) {
            int nat = side ? t * 8 : t, k = zi.inv[nat], idx = t + 8 * side;
            int pvq = PV[side][t]; bool havePv = NB != nullptr;
            int apv = std::abs(pvq), v = enc ? blk[k] : 0;
            int ml = L ? std::abs(L[k]) : -1, ma = A ? std::abs(A[k]) : -1, nbm = (ml >= 0 && ma >= 0) ? (ml + ma + 1) / 2 : std::max(std::max(ml, ma), 0);
            int nzf;
            if (remainE == 8 - t) nzf = 1;
            else {
                int rq = std::min(remainE, 7);
                cx[0] = H(80, ct, idx, qb(apv), havePv); cx[1] = H(81, ct, idx, qb(apv), rq); cx[2] = H(82, ct, idx, qb(nbm), rq);
                cx[3] = H(83, ct, idx, std::min(nzv / 4, 12), qb(apv)); cx[4] = H(84, ct, idx, qb(ml), qb(ma)); cx[5] = H(85, ct, idx, rq, bitlen(nzv)); cx[6] = H(86, ct, idx, (u32)std::min(apv, 24)); cx[7] = H(87, ct, side, (u32)std::min(apv, 24), rq); cx[8] = H(88, ct, idx, (u32)std::min(apv, 6), qb(ml), qb(ma), CB ? 1 + qb(std::abs(CB[k])) : 0);
                nzf = M.bit(v != 0, cx, 9, 6 * 64 + (u32)idx, 1536 + (u32)std::min(qb(apv), 15) * 8 + (u32)rq);
            }
            if (!nzf) continue;
            remainE--;
            int av = v < 0 ? -v : v, sv = bitlen(av);
            int sz = 1; for (; sz < 11; sz++) {
                cx[0] = H(90, ct, idx, (u32)sz, bitlen(apv)); cx[1] = H(91, ct, idx, (u32)sz, qb(nbm)); cx[2] = H(92, ct, (u32)sz, bitlen(apv), bitlen(nzv)); cx[3] = H(93, ct, idx, (u32)sz, CB ? 1 + qb(std::abs(CB[k])) : 0);
                cx[4] = H(94, ct, (u32)sz, bitlen(apv), side); cx[5] = H(114, ct, (u32)sz, (u32)std::min(apv, 63)); cx[6] = H(115, ct, idx, (u32)sz, (u32)std::min(apv, 15), qb(nbm)); cx[7] = H(116, ct, (u32)sz, (u32)std::min(apv, 40), bitlen(nzv));
                int more = M.bit(sv > sz, cx, 8, 7 * 64 + (u32)idx, 1792 + (u32)sz * 16 + (u32)std::min(bitlen(apv), 15)); if (!more) break;
            }
            int mag = 1; for (int b = sz - 2; b >= 0; b--) {
                int agree = (apv >> (b + 1)) == mag; int pb = (apv >> b) & 1;
                cx[0] = H(95, (u32)sz, (u32)b, agree, pb); cx[1] = H(96, ct, (u32)sz, (u32)b); cx[2] = H(97, (u32)b, qb(nbm)); cx[3] = H(98, (u32)sz, (u32)b, agree, bitlen(apv)); cx[4] = H(117, (u32)sz, (u32)b, (u32)mag, (u32)std::min(apv, 127)); cx[5] = H(118, ct, (u32)sz, (u32)b, (u32)agree, (u32)std::min(apv >> b, 3), qb(nbm));
                int y = M.bit((av >> b) & 1, cx, 6, 8 * 64 + (u32)b, 8 * 64 + (u32)b + 8 * (u32)std::min(sz, 7)); mag = (mag << 1) | y;
            }
            int sp = pvq > 0 ? 1 : (pvq < 0 ? 2 : 0), sl = L ? (L[k] > 0 ? 1 : (L[k] < 0 ? 2 : 0)) : 3, sa = A ? (A[k] > 0 ? 1 : (A[k] < 0 ? 2 : 0)) : 3;
            cx[0] = H(110, ct, idx, sp, qb(apv)); cx[1] = H(111, idx, sp, bitlen(apv) > bitlen(mag)); cx[2] = H(112, ct, sp, bitlen(apv), (u32)sz); cx[3] = H(113, idx, sl, sa, sp, CB ? (CB[k] > 0 ? 1 : (CB[k] < 0 ? 2 : 0)) : 3);
            int neg = M.bit(v < 0, cx, 4, 9 * 64 + (u32)idx, 9 * 64 + (u32)sp * 16 + (u32)std::min(bitlen(apv), 15));
            if (!enc) blk[k] = (i16)(neg ? -mag : mag);
        }
    }
    c.ne[bi] = (u8)ne;
    // ================= 3. DC: predicted from the pixel continuity across the top / left block boundaries
    int pT = 0, pL = 0; bool hT = false, hL = false; i64 xx[8][8];
    if (A || L) idct_block(blk, j, tq, false, xx);
    i64 Q0 = j.qz[tq][0];
    i64 vT = 0, vL = 0;
    if (A) { i64 aa[8][8]; idct_block(A, j, tq, true, aa); i64 sum = 0, dv[8]; for (int x = 0; x < 8; x++) { dv[x] = (3 * aa[7][x] - aa[6][x]) - (3 * xx[0][x] - xx[1][x]); sum += dv[x]; } pT = (int)std::max<i64>(-70000, std::min<i64>(70000, rdiv(sum, ((i64)1 << 27) * Q0))); hT = true;
        for (int x = 0; x < 8; x++) { i64 q = (dv[x] * 8 - sum) >> 24; vT += q < 0 ? -q : q; } }
    if (L) { i64 aa[8][8]; idct_block(L, j, tq, true, aa); i64 sum = 0, dv[8]; for (int y = 0; y < 8; y++) { dv[y] = (3 * aa[y][7] - aa[y][6]) - (3 * xx[y][0] - xx[y][1]); sum += dv[y]; } pL = (int)std::max<i64>(-70000, std::min<i64>(70000, rdiv(sum, ((i64)1 << 27) * Q0))); hL = true;
        for (int y = 0; y < 8; y++) { i64 q = (dv[y] * 8 - sum) >> 24; vL += q < 0 ? -q : q; } }
    int pred, dd; // dd: disagreement of the two predictions
    if (hT && hL) { i64 wT = vL + 64, wL = vT + 64; pred = (pT + pL) / 2; (void)wT; (void)wL; dd = std::abs(pT - pL); } else if (hT) { pred = pT; dd = 63; } else if (hL) { pred = pL; dd = 63; } else { pred = 0; dd = 127; }
    int dcOld = 0; if (L && A) { int l = L[0], a = A[0], al = AL[0], g = l + a - al, lo = std::min(l, a), hi = std::max(l, a); dcOld = g < lo ? lo : (g > hi ? hi : g); } else if (L) dcOld = L[0]; else if (A) dcOld = A[0];
    int cbd = 0; if (CB) { const i16* cL = bx > 0 ? CB - 64 : nullptr; const i16* cA = by > 0 ? CB - (size_t)bw * 64 : nullptr;
        int ref = (cL && cA) ? (cL[0] + cA[0]) / 2 : (cL ? cL[0] : (cA ? cA[0] : CB[0])); int dlt = CB[0] - ref; cbd = 1 + (dlt > 0 ? 1 : (dlt < 0 ? 2 : 0)) * 8 + std::min(qb(std::abs(dlt)), 7); }
    int gb = qb(dd), od = qb(std::abs(dcOld - pred));
    int e = enc ? blk[0] - pred : 0, ae = e < 0 ? -e : e, s = bitlen(ae);
    cx[0] = H(20, ct, gb, cbd); cx[1] = H(21, ct, prevDcMag); cx[2] = H(22, ct, gb, prevDcMag); cx[3] = H(120, ct, gb, od); cx[4] = H(121, ct, bitlen(nzv), gb, JDCV ? std::min(bitlen((int)std::min<i64>(vT + vL, 1 << 30)), 31) : 0);
    int zero = M.bit(ae == 0, cx, 5, 20 * 64 + (u32)ct, 20 * 64 + 2 + (u32)std::min(gb, 15));
    int val = 0;
    if (!zero) {
        int sgn = pT > pL ? 1 : (pT < pL ? 2 : 0); if (!(hT && hL)) sgn = 3;
        cx[0] = H(23, ct, gb, sgn); cx[1] = H(24, ct, prevDcMag); cx[2] = H(25, ct, cbd); cx[3] = H(122, ct, gb, dcOld > pred ? 1 : (dcOld < pred ? 2 : 0), od);
        int sg = M.bit(e < 0, cx, 4, 21 * 64 + (u32)ct, 21 * 64 + 2 + (u32)sgn);
        int sz = 1; for (; sz < 12; sz++) { cx[0] = H(26, ct, gb, sz); cx[1] = H(27, ct, prevDcMag, sz); cx[2] = H(28, ct, sz, cbd); cx[3] = H(123, ct, sz, gb, od); cx[4] = H(124, ct, sz, bitlen(nzv));
            int more = M.bit(s > sz, cx, 5, 22 * 64 + (u32)sz, 22 * 64 + 16 + (u32)sz * 16 + (u32)std::min(gb, 15)); if (!more) break; }
        int mag = 1; for (int b = sz - 2; b >= 0; b--) { cx[0] = H(29, sz, b); cx[1] = H(30, ct, sz, b, mag & 3); cx[2] = H(31, b); cx[3] = H(125, sz, b, gb); int y = M.bit((ae >> b) & 1, cx, 4, 23 * 64 + (u32)b, 23 * 64 + (u32)b + 8 * (u32)std::min(sz, 7)); mag = (mag << 1) | y; }
        val = sg ? -mag : mag;
    }
    if (!enc) blk[0] = (i16)(pred + val);
    prevDcMag = bitlen(std::abs(val));
}
// Code every coefficient of every block (encode and decode share this path).
inline void code_all(Model& M, Info& j) {
    int prevNz[4] = {0, 0, 0, 0}, prevDc[4] = {0, 0, 0, 0};
    size_t total = (size_t)j.mcusX * (size_t)j.mcusY;
    for (size_t m = 0; m < total; m++) {
        int mx = (int)(m % (size_t)j.mcusX), my = (int)(m / (size_t)j.mcusX);
        for (int ci = 0; ci < j.ncomp; ci++) { Comp& c = j.c[ci]; for (int vy = 0; vy < c.v; vy++) for (int hx = 0; hx < c.h; hx++) code_block(M, j, ci, mx * c.h + hx, my * c.v + vy, prevNz[ci], prevDc[ci]); }
    }
}
// ---- v18.47: multi-scan JPEGs (progressive, or sequential with several scans)
// The file is split into a "blob" (every byte except the entropy-coded scan data) and the DCT coefficients. The coefficients
// go through the same model as baseline files; on restore each scan is re-encoded from the coefficients with the scan's own
// parameters and Huffman tables, following libjpeg's encoder rules (EOB runs, correction-bit buffering). A file is accepted
// only if this re-encoding reproduces it byte for byte.
struct Scan {
    int ns = 0, ci[4] = {0, 0, 0, 0}, td[4] = {0, 0, 0, 0}, ta[4] = {0, 0, 0, 0};   // components (frame indices) and table ids
    int ss = 0, se = 63, ah = 0, al = 0, restart = 0;                         // spectral range, successive approximation, DRI in force
    size_t dataPos = 0, dataEnd = 0;                                          // entropy-coded data [dataPos, dataEnd) in the parsed buffer
    std::shared_ptr<const Huff> dc[4], ac[4];                                 // the tables in force when the scan starts
};
// Parse a multi-scan JPEG. isBlob = true: the buffer has no entropy-coded data (each SOS is followed directly by the next
// marker). Fills the frame (j), allocates the coefficient arrays and lists the scans. False for anything not supported.
// endPos (optional): receives the offset just after EOI; alloc = false skips the coefficient arrays (boundary search only).
inline bool parse_multi(const u8* d, size_t n, bool isBlob, Info& j, std::vector<Scan>& scans, size_t* endPos = nullptr, bool alloc = true) {
    if (n < 4 || d[0] != 0xFF || d[1] != 0xD8) return false;
    size_t pos = 2; bool haveSof = false, progressive = false;
    std::shared_ptr<Huff> dcT[4], acT[4];
    while (pos + 2 <= n) {
        if (d[pos] != 0xFF) return false;
        while (pos + 1 < n && d[pos + 1] == 0xFF) pos++;                    // fill bytes before a marker
        if (pos + 1 >= n) return false;
        const int m = d[pos + 1]; pos += 2;
        if (m == 0xD9) { if (endPos) *endPos = pos; return haveSof && !scans.empty(); }   // EOI: whatever follows stays in the blob
        if (m == 0x01 || (m >= 0xD0 && m <= 0xD8)) return false;            // stray RST / TEM / SOI between scans
        if (pos + 2 > n) return false;
        const size_t len = ((size_t)d[pos] << 8) | d[pos + 1]; if (len < 2 || pos + len > n) return false;
        const u8* s = d + pos + 2; const size_t sl = len - 2;
        if (m == 0xC0 || m == 0xC1 || m == 0xC2) {                            // frame: baseline, extended or progressive Huffman
            if (haveSof || sl < 6 || s[0] != 8) return false;
            progressive = m == 0xC2; j.progressive = progressive;
            j.height = (s[1] << 8) | s[2]; j.width = (s[3] << 8) | s[4]; j.ncomp = s[5];
            if (j.width < 1 || j.height < 1 || j.ncomp < 1 || j.ncomp > 4 || sl < (size_t)(6 + 3 * j.ncomp)) return false;
            for (int i = 0; i < j.ncomp; i++) {
                j.c[i].id = s[6 + 3 * i]; j.c[i].h = s[7 + 3 * i] >> 4; j.c[i].v = s[7 + 3 * i] & 15; j.c[i].tq = s[8 + 3 * i] & 3;
                if (j.c[i].h < 1 || j.c[i].h > 4 || j.c[i].v < 1 || j.c[i].v > 4) return false;
                for (int k = 0; k < i; k++) if (j.c[k].id == j.c[i].id) return false;
            }
            if (j.ncomp == 1) { j.c[0].h = 1; j.c[0].v = 1; }                   // one component: an MCU is one block whatever the factors say
            for (int i = 0; i < j.ncomp; i++) { j.hmax = std::max(j.hmax, j.c[i].h); j.vmax = std::max(j.vmax, j.c[i].v); }
            j.mcusX = (j.width + 8 * j.hmax - 1) / (8 * j.hmax); j.mcusY = (j.height + 8 * j.vmax - 1) / (8 * j.vmax);
            u64 total = 0;
            for (int i = 0; i < j.ncomp; i++) { j.c[i].bw = j.mcusX * j.c[i].h; j.c[i].bh = j.mcusY * j.c[i].v; total += (u64)j.c[i].bw * j.c[i].bh * 64; }
            if (total > ((u64)200 << 20)) return false;
            if (alloc) for (int i = 0; i < j.ncomp; i++) { size_t nb = (size_t)j.c[i].bw * j.c[i].bh; j.c[i].coef.assign(nb * 64, 0); j.c[i].nz.assign(nb, 0); j.c[i].ne.assign(nb, 0); }
            haveSof = true;
        } else if ((m >= 0xC3 && m <= 0xCF && m != 0xC4 && m != 0xC8 && m != 0xCC) || m == 0xC8 || m == 0xCC || m == 0xDC) {
            return false;                                                     // lossless, hierarchical, arithmetic, DNL
        } else if (m == 0xC4) {                                               // Huffman tables (may change between scans)
            size_t o = 0;
            while (o + 17 <= sl) {
                int tc = s[o] >> 4, th = s[o] & 15; if (tc > 1 || th > 3) return false;
                auto t = std::make_shared<Huff>(); size_t tot = 0;
                for (int l = 1; l <= 16; l++) { t->bits[l] = s[o + l]; tot += t->bits[l]; }
                if (tot > 256 || o + 17 + tot > sl) return false;
                for (size_t i = 0; i < tot; i++) t->vals[i] = s[o + 17 + i];
                if (!build(*t)) return false;
                (tc ? acT : dcT)[th] = t; o += 17 + tot;
            }
            if (o != sl) return false;
        } else if (m == 0xDB) {                                               // quantisation tables (context for the model only)
            size_t o = 0;
            while (o < sl) { int pq = s[o] >> 4, tq = s[o] & 15; size_t ent = pq ? 2 : 1; if (tq > 3 || pq > 1 || o + 1 + 64 * ent > sl) return false;
                             for (int k = 0; k < 64; k++) { int q = pq ? ((s[o + 1 + 2 * k] << 8) | s[o + 2 + 2 * k]) : s[o + 1 + k]; j.qz[tq][k] = (u16)(q ? q : 1); }
                             j.qset[tq] = true; o += 1 + 64 * ent; }
        } else if (m == 0xDD) { if (sl < 2) return false; j.restart = (s[0] << 8) | s[1]; }
        else if (m == 0xDA) {                                                 // start of scan
            if (!haveSof || sl < 1 || scans.size() >= 1000) return false;
            Scan sc; sc.ns = s[0]; if (sc.ns < 1 || sc.ns > 4 || sl != (size_t)(1 + 2 * sc.ns + 3)) return false;
            int last = -1;
            for (int i = 0; i < sc.ns; i++) {
                int cid = s[1 + 2 * i], k = 0; while (k < j.ncomp && j.c[k].id != cid) k++;
                if (k == j.ncomp || k <= last) return false;                  // components in frame order, no repeats
                last = k; sc.ci[i] = k; sc.td[i] = s[2 + 2 * i] >> 4; sc.ta[i] = s[2 + 2 * i] & 15;
                if (sc.td[i] > 3 || sc.ta[i] > 3) return false;
                sc.dc[i] = dcT[sc.td[i]]; sc.ac[i] = acT[sc.ta[i]];
            }
            const size_t q = 1 + 2 * sc.ns; sc.ss = s[q]; sc.se = s[q + 1]; sc.ah = s[q + 2] >> 4; sc.al = s[q + 2] & 15; sc.restart = j.restart;
            if (progressive) {
                if (sc.ss > 63 || sc.se > 63 || sc.se < sc.ss || sc.ah > 13 || sc.al > 13 || (sc.ah && sc.ah != sc.al + 1)) return false;
                if (sc.ss == 0 && sc.se != 0) return false;                     // DC and AC never share a scan
                if (sc.ss > 0 && sc.ns != 1) return false;                      // AC scans hold one component
            } else if (sc.ss != 0 || sc.se != 63 || sc.ah || sc.al) return false;
            for (int i = 0; i < sc.ns; i++) {                                 // the tables the scan will use must exist
                const bool needDc = !progressive || (sc.ss == 0 && sc.ah == 0), needAc = !progressive || sc.ss > 0;
                if ((needDc && !sc.dc[i]) || (needAc && !sc.ac[i])) return false;
            }
            pos += len; sc.dataPos = pos;
            if (!isBlob) {                                                     // entropy data runs to the next marker that is not RSTn
                while (pos + 1 < n && !(d[pos] == 0xFF && d[pos + 1] != 0x00 && !(d[pos + 1] >= 0xD0 && d[pos + 1] <= 0xD7))) pos++;
                if (pos + 1 >= n) return false;
            }
            sc.dataEnd = pos; scans.push_back(std::move(sc));
            continue;
        }
        pos += len;
    }
    return false;                                                             // no EOI
}
// blocks of component c in a scan: interleaved scans cover whole MCUs, single-component scans only the component's own area
inline void scan_blocks(const Info& j, const Scan& sc, int i, int& w, int& h) {
    const Comp& c = j.c[sc.ci[i]];
    w = (int)(((u64)j.width * c.h + j.hmax - 1) / j.hmax + 7) / 8; h = (int)(((u64)j.height * c.v + j.vmax - 1) / j.vmax + 7) / 8;
}
// Walk the blocks of a scan in coding order, calling f(component index in scan, block pointer); MCU boundaries call r(mcuIndex).
template <class F, class R> inline void scan_walk(Info& j, const Scan& sc, F&& f, R&& r) {
    if (sc.ns == 1) {
        int w, h; scan_blocks(j, sc, 0, w, h); Comp& c = j.c[sc.ci[0]]; size_t m = 0;
        for (int by = 0; by < h; by++) for (int bx = 0; bx < w; bx++, m++) { r(m); f(0, &c.coef[((size_t)by * c.bw + bx) * 64]); }
        return;
    }
    const size_t total = (size_t)j.mcusX * j.mcusY;
    for (size_t m = 0; m < total; m++) {
        r(m); const int mx = (int)(m % (size_t)j.mcusX), my = (int)(m / (size_t)j.mcusX);
        for (int i = 0; i < sc.ns; i++) { Comp& c = j.c[sc.ci[i]];
            for (int vy = 0; vy < c.v; vy++) for (int hx = 0; hx < c.h; hx++) f(i, &c.coef[((size_t)(my * c.v + vy) * c.bw + (size_t)(mx * c.h + hx)) * 64]); }
    }
}
// Decode one scan's entropy data (libjpeg's decoder rules) into the coefficients; false on any error.
inline bool decode_scan_multi(const u8* d, Info& j, const Scan& sc, bool progressive) {
    BitReader br{d, sc.dataEnd, sc.dataPos}; int pred[4] = {0, 0, 0, 0}; unsigned eobrun = 0; size_t rst = 0; bool ok = true;
    const int p1 = 1 << sc.al, m1 = -(1 << sc.al);
    auto onMcu = [&](size_t m) {
        if (!ok || !sc.restart || !m || m % (size_t)sc.restart) return;
        if (!br.pad_ok() || br.pos + 2 > sc.dataEnd || d[br.pos] != 0xFF || d[br.pos + 1] != 0xD0 + (int)(rst & 7)) { ok = false; return; }
        br.pos += 2; rst++; for (int i = 0; i < 4; i++) pred[i] = 0; eobrun = 0;
    };
    auto refine = [&](i16& v) {                                               // correction bit for an already non-zero coefficient
        if (br.get() && (v & p1) == 0) v = (i16)(v + (v >= 0 ? p1 : m1));
    };
    auto onBlock = [&](int i, i16* blk) {
        if (!ok) return;
        if (!progressive) {                                                   // sequential scan: DC + all AC
            int t = hdecode(br, *sc.dc[i]); if (t < 0 || t > 11) { ok = false; return; }
            int diff = t ? extend(br.bits(t), t) : 0; pred[i] += diff; if (pred[i] < -2047 || pred[i] > 2047) { ok = false; return; } blk[0] = (i16)pred[i];
            for (int k = 1; k < 64;) {
                int rs = hdecode(br, *sc.ac[i]); if (rs < 0) { ok = false; return; }
                int r = rs >> 4, s = rs & 15;
                if (s == 0) { if (r == 15) { k += 16; continue; } break; }
                if (s > 10) { ok = false; return; }
                k += r; if (k > 63) { ok = false; return; } blk[k] = (i16)extend(br.bits(s), s); k++;
            }
        } else if (sc.ss == 0) {                                              // DC scan
            if (sc.ah == 0) {
                int t = hdecode(br, *sc.dc[i]); if (t < 0 || t > 11) { ok = false; return; }
                int diff = t ? extend(br.bits(t), t) : 0; pred[i] += diff;
                int v = pred[i] * (1 << sc.al); if (v < -2048 || v > 2047) { ok = false; return; } blk[0] = (i16)v;
            } else if (br.get()) blk[0] = (i16)(blk[0] | p1);
        } else if (sc.ah == 0) {                                              // AC first pass
            if (eobrun) { eobrun--; return; }
            for (int k = sc.ss; k <= sc.se; k++) {
                int rs = hdecode(br, *sc.ac[0]); if (rs < 0) { ok = false; return; }
                int r = rs >> 4, s = rs & 15;
                if (s) { if (s > 10) { ok = false; return; } k += r; if (k > sc.se) { ok = false; return; }
                         int v = extend(br.bits(s), s) * (1 << sc.al); if (v < -1024 || v > 1023) { ok = false; return; } blk[k] = (i16)v; }
                else if (r == 15) { k += 15; if (k > sc.se) { ok = false; return; } }
                else { eobrun = 1u << r; if (r) eobrun += (unsigned)br.bits(r); eobrun--; break; }
            }
        } else {                                                              // AC refinement
            int k = sc.ss;
            if (eobrun == 0) {
                for (; k <= sc.se; k++) {
                    int rs = hdecode(br, *sc.ac[0]); if (rs < 0) { ok = false; return; }
                    int r = rs >> 4, s = rs & 15, val = 0;
                    if (s) { if (s != 1) { ok = false; return; } val = br.get() ? p1 : m1; }
                    else if (r != 15) { eobrun = 1u << r; if (r) eobrun += (unsigned)br.bits(r); break; }
                    do { i16& v = blk[k]; if (v != 0) refine(v); else if (--r < 0) break; k++; } while (k <= sc.se);
                    if (s) { if (k > sc.se) { ok = false; return; } blk[k] = (i16)val; }
                }
            }
            if (eobrun > 0) { for (; k <= sc.se; k++) if (blk[k] != 0) refine(blk[k]); eobrun--; }
        }
        if (br.err) ok = false;
    };
    scan_walk(j, sc, onBlock, onMcu);
    if (!ok || !br.pad_ok() || br.err || br.pos != sc.dataEnd) return false;
    return true;
}
// Re-encode one scan from the coefficients, following libjpeg's encoder (jchuff / jcphuff) exactly.
inline bool encode_scan_multi(Info& j, const Scan& sc, bool progressive, std::vector<u8>& out) {
    BitWriter bw(out); int pred[4] = {0, 0, 0, 0}; unsigned eobrun = 0; size_t rst = 0; bool ok = true;
    std::vector<u8> be, br;                                                   // correction bits: pending EOB-run blocks, current block
    auto sym = [&](const Huff& t, int s) { if (!t.len[s]) { ok = false; return; } bw.put(t.code[s], t.len[s]); };
    auto bits = [&](const std::vector<u8>& b) { for (u8 x : b) bw.put(x, 1); };
    auto emit_eobrun = [&]() {
        if (eobrun > 0) { int nb = 0; unsigned t = eobrun; while (t >>= 1) nb++; sym(*sc.ac[0], nb << 4); if (nb) bw.put(eobrun & ((1u << nb) - 1), nb); eobrun = 0; }
        bits(be); be.clear();
    };
    auto onMcu = [&](size_t m) {
        if (!ok || !sc.restart || !m || m % (size_t)sc.restart) return;
        if (progressive && sc.ss > 0) emit_eobrun();
        bw.pad(); out.push_back(0xFF); out.push_back((u8)(0xD0 + (rst & 7))); rst++; for (int i = 0; i < 4; i++) pred[i] = 0;
    };
    auto putDiff = [&](const Huff& t, int diff, int maxBits) {
        int a = diff < 0 ? -diff : diff, nb = bitlen(a); if (nb > maxBits) { ok = false; return; }
        sym(t, nb); if (nb) bw.put((u32)(diff < 0 ? diff - 1 : diff) & ((1u << nb) - 1), nb);
    };
    auto onBlock = [&](int i, const i16* blk) {
        if (!ok) return;
        if (!progressive) {
            const Huff& dc = *sc.dc[i]; const Huff& ac = *sc.ac[i];
            putDiff(dc, blk[0] - pred[i], 11); pred[i] = blk[0];
            int r = 0;
            for (int k = 1; k < 64 && ok; k++) {
                int v = blk[k]; if (v == 0) { r++; continue; }
                while (r > 15) { sym(ac, 0xF0); r -= 16; }
                int av = v < 0 ? -v : v, s = bitlen(av); if (s > 10) { ok = false; return; }
                sym(ac, (r << 4) | s); bw.put((u32)(v < 0 ? v - 1 : v) & ((1u << s) - 1), s); r = 0;
            }
            if (r > 0) sym(ac, 0);
        } else if (sc.ss == 0) {
            if (sc.ah == 0) { int v = blk[0] >> sc.al; putDiff(*sc.dc[i], v - pred[i], 11); pred[i] = v; }
            else bw.put((u32)(blk[0] >> sc.al) & 1u, 1);
        } else if (sc.ah == 0) {
            const Huff& ac = *sc.ac[0]; int r = 0;
            for (int k = sc.ss; k <= sc.se && ok; k++) {
                int v = blk[k]; if (v == 0) { r++; continue; }
                int t = v < 0 ? -v : v; t >>= sc.al; if (t == 0) { r++; continue; }
                int t2 = v < 0 ? ~t : t;
                emit_eobrun();
                while (r > 15) { sym(ac, 0xF0); r -= 16; }
                int nb = bitlen(t); if (nb > 10) { ok = false; return; }
                sym(ac, (r << 4) | nb); bw.put((u32)t2 & ((1u << nb) - 1), nb); r = 0;
            }
            if (r > 0) { eobrun++; if (eobrun == 0x7FFF) emit_eobrun(); }
        } else {
            const Huff& ac = *sc.ac[0]; int absv[64], eob = 0;
            for (int k = sc.ss; k <= sc.se; k++) { int t = blk[k] < 0 ? -blk[k] : blk[k]; t >>= sc.al; absv[k] = t; if (t == 1) eob = k; }
            int r = 0; br.clear();
            for (int k = sc.ss; k <= sc.se && ok; k++) {
                int t = absv[k]; if (t == 0) { r++; continue; }
                while (r > 15 && k <= eob) { emit_eobrun(); sym(ac, 0xF0); r -= 16; bits(br); br.clear(); }
                if (t > 1) { br.push_back((u8)(t & 1)); continue; }
                emit_eobrun(); sym(ac, (r << 4) | 1); bw.put(blk[k] < 0 ? 0u : 1u, 1); bits(br); br.clear(); r = 0;
            }
            if (r > 0 || !br.empty()) {
                eobrun++; be.insert(be.end(), br.begin(), br.end()); br.clear();
                if (eobrun == 0x7FFF || be.size() > 1000 - 64 + 1) emit_eobrun();
            }
        }
    };
    scan_walk(j, sc, onBlock, onMcu);
    if (progressive && sc.ss > 0) emit_eobrun();
    bw.pad(); return ok;
}
// Decode every scan of a multi-scan JPEG into j; scans as found by parse_multi on the original file.
inline bool decode_multi(const u8* d, Info& j, const std::vector<Scan>& scans, bool progressive) {
    for (const Scan& sc : scans) if (!decode_scan_multi(d, j, sc, progressive)) return false;
    return true;
}
}  // namespace jpg

// payload = [varint hdrLen][varint tailLen][varint blobLen][blob stream][coefficient stream]; blob = header bytes + tail bytes
inline bool jpeg_restore(const std::vector<u8>& payload, std::vector<u8>& file);
// Try to recompress a JPEG; payload gets the model output, false if the file is not a supported baseline JPEG.
inline bool jpeg_try_multi(const u8* d, size_t n, std::vector<u8>& payload);
inline bool jpeg_try(const u8* d, size_t n, std::vector<u8>& payload) {
    jpg::Info j; if (!jpg::parse_header(d, n, j)) return jpeg_try_multi(d, n, payload);
    size_t scanEnd = 0; if (!jpg::decode_scan(d, n, j, scanEnd)) return jpeg_try_multi(d, n, payload);
    std::vector<u8> re; re.reserve(scanEnd - j.scanStart + 16);
    if (!jpg::encode_scan(j, re) || re.size() != scanEnd - j.scanStart || std::memcmp(re.data(), d + j.scanStart, re.size()) != 0) return false;   // must be bit-exact
    std::vector<u8> blob(d, d + j.scanStart); blob.insert(blob.end(), d + scanEnd, d + n);
    if (blob.size() > kSegment) return false;
    std::vector<u8> blobOut; Counters dummy; encode_segment(blob.data(), blob.size(), 20, Hint(), blobOut, dummy);
    std::vector<u8> coefOut; Enc enc(coefOut); std::unique_ptr<jpg::Model> M(new jpg::Model()); M->e = &enc; jpg::code_all(*M, j); M.reset(); enc.finish();
    payload.clear(); put_varint(payload, j.scanStart); put_varint(payload, n - scanEnd); put_varint(payload, blobOut.size());
    payload.insert(payload.end(), blobOut.begin(), blobOut.end()); payload.insert(payload.end(), coefOut.begin(), coefOut.end());
    { std::vector<u8> chk; if (!jpeg_restore(payload, chk) || chk.size() != n || std::memcmp(chk.data(), d, n) != 0) { payload.clear(); return false; } }   // self-check: the model must decode back to the exact file
    return true;
}
// Rebuild the original JPEG bytes from the model payload.
// v18.47 multi-scan payload = [varint 0][u8 1][varint blobLen][varint blobCodedLen][blob stream][coefficient stream];
// blob = the file without its entropy-coded scan data. Rebuilds the scans of `blob` from the coefficients in jc.
inline bool jpeg_rebuild_multi(const std::vector<u8>& blob, jpg::Info& jc, std::vector<u8>& file) {
    jpg::Info jb; std::vector<jpg::Scan> scans;
    if (!jpg::parse_multi(blob.data(), blob.size(), true, jb, scans) || jb.ncomp != jc.ncomp || jb.mcusX != jc.mcusX || jb.mcusY != jc.mcusY) return false;
    for (int i = 0; i < jb.ncomp; i++) { if (jb.c[i].bw != jc.c[i].bw || jb.c[i].bh != jc.c[i].bh) return false; jb.c[i].coef.swap(jc.c[i].coef); }
    file.clear(); file.reserve(blob.size() * 4); size_t at = 0; bool ok = true;
    for (const jpg::Scan& sc : scans) {
        file.insert(file.end(), blob.begin() + (long)at, blob.begin() + (long)sc.dataPos); at = sc.dataPos;
        if (!jpg::encode_scan_multi(jb, sc, jb.progressive, file)) { ok = false; break; }
    }
    if (ok) file.insert(file.end(), blob.begin() + (long)at, blob.end());
    for (int i = 0; i < jb.ncomp; i++) jb.c[i].coef.swap(jc.c[i].coef);           // give the coefficients back
    return ok;
}
inline bool jpeg_restore_multi(const u8* p, const u8* end, std::vector<u8>& file) {
    if (p >= end || *p++ != 1) return false;                                   // payload version
    u64 v[2];
    for (int i = 0; i < 2; i++) { v[i] = 0; int sh = 0; for (;;) { if (p >= end || sh > 56) return false; u8 c = *p++; v[i] |= (u64)(c & 127) << sh; if (!(c & 128)) break; sh += 7; } }
    const u64 blobLen = v[0], codedLen = v[1];
    if (blobLen < 4 || blobLen > kSegment || codedLen > (u64)(end - p)) return false;
    std::vector<u8> blob((size_t)blobLen);
    try { decode_segment(p, (size_t)codedLen, blob.data(), blob.size(), 20, Hint(), nullptr); } catch (const Failure&) { return false; }
    jpg::Info j; std::vector<jpg::Scan> scans;
    if (!jpg::parse_multi(blob.data(), blob.size(), true, j, scans)) return false;
    const u8* cp = p + codedLen; Dec dec(cp, (size_t)(end - cp));
    { std::unique_ptr<jpg::Model> M(new jpg::Model()); M->d = &dec; jpg::code_all(*M, j); }
    return jpeg_rebuild_multi(blob, j, file);
}
inline bool jpeg_try_multi(const u8* d, size_t n, std::vector<u8>& payload) {
    jpg::Info j; std::vector<jpg::Scan> scans;
    if (!jpg::parse_multi(d, n, false, j, scans) || !jpg::decode_multi(d, j, scans, j.progressive)) return false;
    std::vector<u8> blob; size_t at = 0;
    for (const jpg::Scan& sc : scans) { blob.insert(blob.end(), d + at, d + sc.dataPos); at = sc.dataEnd; }
    blob.insert(blob.end(), d + at, d + n);
    if (blob.size() > kSegment) return false;
    { std::vector<u8> chk; if (!jpeg_rebuild_multi(blob, j, chk) || chk.size() != n || std::memcmp(chk.data(), d, n) != 0) return false; }   // libjpeg rules must rebuild it exactly
    std::vector<u8> blobOut; Counters dummy; encode_segment(blob.data(), blob.size(), 20, Hint(), blobOut, dummy);
    std::vector<u8> coefOut; { Enc enc(coefOut); std::unique_ptr<jpg::Model> M(new jpg::Model()); M->e = &enc; jpg::code_all(*M, j); M.reset(); enc.finish(); }
    payload.clear(); put_varint(payload, 0); payload.push_back(1); put_varint(payload, blob.size()); put_varint(payload, blobOut.size());
    payload.insert(payload.end(), blobOut.begin(), blobOut.end()); payload.insert(payload.end(), coefOut.begin(), coefOut.end());
    { std::vector<u8> chk; if (!jpeg_restore(payload, chk) || chk.size() != n || std::memcmp(chk.data(), d, n) != 0) { payload.clear(); return false; } }   // self-check
    return true;
}
inline bool jpeg_restore(const std::vector<u8>& payload, std::vector<u8>& file) {
    const u8* p = payload.data(); const u8* end = p + payload.size(); u64 v[3];
    if (p < end && *p == 0) return jpeg_restore_multi(p + 1, end, file);       // v18.47 multi-scan payload
    for (int i = 0; i < 3; i++) { v[i] = 0; int sh = 0; for (;;) { if (p >= end || sh > 56) return false; u8 c = *p++; v[i] |= (u64)(c & 127) << sh; if (!(c & 128)) break; sh += 7; } }
    u64 hdrLen = v[0], tailLen = v[1], blobLen = v[2];
    if (blobLen > (u64)(end - p) || hdrLen < 4 || hdrLen > kSegment || tailLen > kSegment - hdrLen) return false;
    std::vector<u8> blob((size_t)(hdrLen + tailLen)); jpg::Info j;
    try { decode_segment(p, (size_t)blobLen, blob.data(), blob.size(), 20, Hint(), nullptr); } catch (const Failure&) { return false; }
    if (!jpg::parse_header(blob.data(), (size_t)hdrLen, j) || j.scanStart != hdrLen) return false;
    const u8* cp = p + blobLen; Dec dec(cp, (size_t)(end - cp)); std::unique_ptr<jpg::Model> M(new jpg::Model()); M->d = &dec; jpg::code_all(*M, j); M.reset();
    std::vector<u8> scan; if (!jpg::encode_scan(j, scan)) return false;
    file.assign(blob.begin(), blob.begin() + (size_t)hdrLen); file.insert(file.end(), scan.begin(), scan.end()); file.insert(file.end(), blob.begin() + (size_t)hdrLen, blob.end());
    return true;
}

// ------------------------------------------------------------------ deflate streams: exact re-creation of zlib output
// inflate()  : own decoder (no zlib needed).   Def : a faithful port of zlib's deflate (levels 1-9, default strategy), used to
// prove that a stream was written by zlib with some (level, memLevel, windowBits) and to rebuild it bit for bit on extraction.
namespace zl {
struct Huff { std::vector<u16> tab; int bits = 0; };           // entry = symbol << 4 | length, indexed by the next `bits` input bits
// Build a fast decode table for a deflate Huffman code.
inline bool build_huff(const u8* lens, int n, Huff& h) {
    int cnt[16] = {0}; for (int i = 0; i < n; i++) cnt[lens[i]]++;
    int maxl = 0, total = 0; for (int l = 1; l < 16; l++) if (cnt[l]) { maxl = l; total += cnt[l]; }
    if (maxl == 0) { h.bits = 1; h.tab.assign(2, 0); return true; }           // no codes: every lookup fails
    int left = 1; for (int l = 1; l < 16; l++) { left <<= 1; left -= cnt[l]; if (left < 0) return false; }
    if (left > 0 && !(total == 1 && maxl == 1)) return false;                  // incomplete (only a single 1-bit code is legal)
    unsigned next[17] = {0}; { unsigned c = 0; for (int l = 1; l <= 15; l++) { c = (c + (l > 1 ? (unsigned)cnt[l - 1] : 0u)) << 1; next[l] = c; } }
    h.bits = maxl; h.tab.assign((size_t)1 << maxl, 0);
    for (int s = 0; s < n; s++) {
        int l = lens[s]; if (!l) continue;
        unsigned c = next[l]++, r = 0; for (int i = 0; i < l; i++) { r = (r << 1) | (c & 1); c >>= 1; }
        for (unsigned j = r; j < ((unsigned)1 << maxl); j += (1u << l)) h.tab[j] = (u16)((s << 4) | l);
    }
    return true;
}
// Little-endian bit reader for deflate streams.
struct BitIn {
    const u8* p; const u8* end; const u8* start; u64 buf = 0; int cnt = 0; bool bad = false;
    // Read n bytes at b.
    BitIn(const u8* b, size_t n) : p(b), end(b + n), start(b) {}
    // Top up the bit buffer.
    inline void fill() { while (cnt <= 56 && p < end) { buf |= (u64)*p++ << cnt; cnt += 8; } }
    // Next n bits (sets `bad` when the input runs out).
    inline u32 get(int n) { if (n == 0) return 0; if (cnt < n) fill(); if (cnt < n) { bad = true; return 0; } u32 v = (u32)(buf & (((u64)1 << n) - 1)); buf >>= n; cnt -= n; return v; }
    // Decode one Huffman symbol.
    inline int sym(const Huff& h) {
        if (cnt < 15) fill();
        u16 e = h.tab[(size_t)(buf & (((u64)1 << h.bits) - 1))]; int l = e & 15;
        if (l == 0 || l > cnt) { bad = true; return -1; }
        buf >>= l; cnt -= l; return e >> 4;
    }
};
// Decodes one complete deflate stream. used = number of input bytes it occupies (last partial byte included).
inline bool inflate_raw(const u8* in, size_t n, size_t& used, std::vector<u8>& out, size_t maxOut, std::vector<u32>* storedLens = nullptr, bool* sawCoded = nullptr) {
    // Deflate's length and distance tables (RFC 1951).
    static const u16 lbase[29] = {3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258};
    static const u8 lext[29] = {0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0};
    static const u16 dbase[30] = {1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577};
    static const u8 dext[30] = {0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13};
    static const u8 corder[19] = {16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15};
    // The fixed Huffman trees are built once.
    static Huff fixL, fixD; static bool fixInit = false;
    if (!fixInit) { u8 l[288]; for (int i = 0; i < 144; i++) l[i] = 8; for (int i = 144; i < 256; i++) l[i] = 9; for (int i = 256; i < 280; i++) l[i] = 7; for (int i = 280; i < 288; i++) l[i] = 8;
                    build_huff(l, 288, fixL); u8 d[32]; for (int i = 0; i < 32; i++) d[i] = 5; build_huff(d, 32, fixD); fixInit = true; }
    BitIn br(in, n); out.clear();
    // One deflate block per pass: stored, fixed Huffman or dynamic Huffman.
    for (;;) {
        u32 fin = br.get(1), type = br.get(2); if (br.bad) return false;
        // Stored block: byte-aligned LEN / NLEN header, then raw bytes.
        if (type == 0) {
            br.buf >>= (br.cnt & 7); br.cnt -= (br.cnt & 7);
            u32 len = br.get(16), nlen = br.get(16); if (br.bad || (len ^ 0xffff) != nlen) return false;
            if (out.size() + len > maxOut) return false;
            if (storedLens) { if (storedLens->size() >= ((size_t)1 << 20)) return false; storedLens->push_back(len); }
            size_t o = out.size(); out.resize(o + len);
            for (u32 i = 0; i < len; i++) { out[o + i] = (u8)br.get(8); if (br.bad) return false; }
        } else if (type == 1 || type == 2) {
            if (sawCoded) *sawCoded = true;
            Huff dl, dd; const Huff* L = &fixL; const Huff* D = &fixD;
            // Dynamic block: read the code-length code, then the literal/length and distance code lengths.
            if (type == 2) {
                u32 hlit = br.get(5) + 257, hdist = br.get(5) + 1, hclen = br.get(4) + 4; if (br.bad || hlit > 286 || hdist > 30) return false;
                u8 cl[19] = {0}; for (u32 i = 0; i < hclen; i++) cl[corder[i]] = (u8)br.get(3); if (br.bad) return false;
                Huff ch; if (!build_huff(cl, 19, ch)) return false;
                u8 lens[320] = {0}; u32 i = 0;
                while (i < hlit + hdist) {
                    int s = br.sym(ch); if (s < 0) return false;
                    if (s < 16) lens[i++] = (u8)s;
                    else {
                        u32 rep; u8 val = 0;
                        if (s == 16) { if (i == 0) return false; val = lens[i - 1]; rep = 3 + br.get(2); }
                        else if (s == 17) rep = 3 + br.get(3); else rep = 11 + br.get(7);
                        if (br.bad || i + rep > hlit + hdist) return false;
                        while (rep--) lens[i++] = val;
                    }
                }
                if (lens[256] == 0) return false;
                if (!build_huff(lens, (int)hlit, dl) || !build_huff(lens + hlit, (int)hdist, dd)) return false;
                L = &dl; D = &dd;
            }
            // Decode literals and matches until end-of-block; every length and distance is bounds-checked.
            for (;;) {
                int s = br.sym(*L); if (s < 0) return false;
                if (s < 256) { if (out.size() >= maxOut) return false; out.push_back((u8)s); }
                else if (s == 256) break;
                else {
                    s -= 257; if (s >= 29) return false;
                    u32 len = lbase[s] + br.get(lext[s]); int ds = br.sym(*D); if (ds < 0 || ds >= 30) return false;
                    u32 dist = dbase[ds] + br.get(dext[ds]); if (br.bad || dist > out.size() || out.size() + len > maxOut) return false;
                    size_t o = out.size(); out.resize(o + len); u8* q = out.data() + o; const u8* src = q - dist;
                    for (u32 k = 0; k < len; k++) q[k] = src[k];
                }
            }
        } else return false;
        if (fin) break;
    }
    // Bytes of input used, counting the last partial byte.
    used = (size_t)(br.p - br.start) - (size_t)(br.cnt / 8);
    return true;
}

// ---- zlib deflate port
enum { MIN_MATCH = 3, MAX_MATCH = 258, MIN_LOOKAHEAD = MAX_MATCH + MIN_MATCH + 1, TOO_FAR = 4096, LENGTH_CODES = 29, LITERALS = 256,
       L_CODES = LITERALS + 1 + LENGTH_CODES, D_CODES = 30, BL_CODES = 19, HEAP_SIZE = 2 * L_CODES + 1, MAX_BITS = 15, MAX_BL_BITS = 7,
       END_BLOCK = 256, REP_3_6 = 16, REPZ_3_10 = 17, REPZ_11_138 = 18 };
struct CT { u16 fc, dl; };                       // fc = Freq / Code, dl = Dad / Len (a union in zlib: kept aliased on purpose)
static const int kExtraL[LENGTH_CODES] = {0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0};
static const int kExtraD[D_CODES] = {0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13};
static const int kExtraBL[BL_CODES] = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,2,3,7};
static const u8 kBlOrder[BL_CODES] = {16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15};
// Reverse the low len bits of code (deflate sends Huffman codes bit-reversed).
inline unsigned bi_reverse(unsigned code, int len) { unsigned r = 0; do { r |= code & 1; code >>= 1; r <<= 1; } while (--len > 0); return r >> 1; }
// Assign canonical codes from the bit-length counts (as zlib's gen_codes).
inline void gen_codes(CT* tree, int maxCode, const u16* blCount) {
    u16 next[MAX_BITS + 1]; unsigned code = 0;
    for (int bits = 1; bits <= MAX_BITS; bits++) { code = (code + blCount[bits - 1]) << 1; next[bits] = (u16)code; }
    for (int n = 0; n <= maxCode; n++) { int len = tree[n].dl; if (len == 0) continue; tree[n].fc = (u16)bi_reverse(next[len]++, len); }
}
// zlib's static tables: length / distance codes and the fixed trees.
struct Tabs {
    u8 lengthCode[256]; u8 distCode[512]; int baseLength[LENGTH_CODES]; int baseDist[D_CODES]; CT sl[L_CODES + 2]; CT sd[D_CODES];
    // Build the tables once, exactly as zlib does.
    Tabs() {
        int length = 0, code, n; for (code = 0; code < LENGTH_CODES - 1; code++) { baseLength[code] = length; for (n = 0; n < (1 << kExtraL[code]); n++) lengthCode[length++] = (u8)code; }
        lengthCode[length - 1] = (u8)code;
        int dist = 0; for (code = 0; code < 16; code++) { baseDist[code] = dist; for (n = 0; n < (1 << kExtraD[code]); n++) distCode[dist++] = (u8)code; }
        dist >>= 7;
        for (; code < D_CODES; code++) { baseDist[code] = dist << 7; for (n = 0; n < (1 << (kExtraD[code] - 7)); n++) distCode[256 + dist++] = (u8)code; }
        u16 bl[MAX_BITS + 1] = {0}; std::memset(sl, 0, sizeof sl);
        n = 0; while (n <= 143) { sl[n++].dl = 8; bl[8]++; } while (n <= 255) { sl[n++].dl = 9; bl[9]++; } while (n <= 279) { sl[n++].dl = 7; bl[7]++; } while (n <= 287) { sl[n++].dl = 8; bl[8]++; }
        gen_codes(sl, L_CODES + 1, bl);
        for (n = 0; n < D_CODES; n++) { sd[n].dl = 5; sd[n].fc = (u16)bi_reverse((unsigned)n, 5); }
    }
};
// Access the shared zlib tables.
inline const Tabs& tabs() { static Tabs t; return t; }

struct TreeDesc { CT* dyn; int maxCode; const CT* stat; const int* extra; int base, elems, maxLen; };
struct Cfg { int good, lazy, nice, chain; bool slow; };
static const Cfg kCfg[10] = {{0,0,0,0,false},{4,4,8,4,false},{4,5,16,8,false},{4,6,32,32,false},{4,4,16,16,true},{8,16,32,32,true},{8,16,128,128,true},{8,32,128,256,true},{32,128,258,1024,true},{32,258,258,4096,true}};

// A faithful re-implementation of zlib's deflate, used to re-create the original deflate stream bit for bit.
struct Def {
    const Tabs& T = tabs();
    int level, memLevel, wBits, strategy; unsigned wSize, wMask, hashBits, hashSize, hashMask, hashShift, litBufSize;
    std::vector<u8> window; std::vector<u16> prev, head;
    const u8* nextIn = nullptr; size_t availIn = 0;
    unsigned insH = 0; long blockStart = 0; unsigned matchLength = 0, prevMatch = 0, strStart = 0, matchStart = 0, lookahead = 0, prevLength = 0, insert = 0;
    int matchAvailable = 0; unsigned maxChain = 0, maxLazy = 0, goodMatch = 0, niceMatch = 0; size_t highWater = 0, windowSize = 0;
    CT dynL[HEAP_SIZE], dynD[2 * D_CODES + 1], blTree[2 * BL_CODES + 1];
    TreeDesc lDesc, dDesc, blDesc; u16 blCount[MAX_BITS + 1]; int heap[2 * L_CODES + 1]; int heapLen = 0, heapMax = 0; u8 depth[2 * L_CODES + 1];
    std::vector<u16> dBuf; std::vector<u8> lBuf; unsigned lastLit = 0; u64 optLen = 0, staticLen = 0; unsigned matches = 0;
    u64 biBuf = 0; int biValid = 0;
    // output (match mode compares against `expect` while producing and drops confirmed bytes)
    std::vector<u8> out; const u8* expect = nullptr; size_t expectLen = 0, emitted = 0; bool bad = false;

    // Set up a compressor with zlib's level, memLevel, windowBits and strategy.
    Def(int lev, int memLev, int wb, int strat) : level(lev), memLevel(memLev), wBits(wb), strategy(strat) {
        wSize = 1u << wb; wMask = wSize - 1; hashBits = (unsigned)memLev + 7; hashSize = 1u << hashBits; hashMask = hashSize - 1; hashShift = (hashBits + MIN_MATCH - 1) / MIN_MATCH;
        window.assign((size_t)wSize * 2 + 8, 0); prev.assign(wSize, 0); head.assign(hashSize, 0);
        litBufSize = 1u << (memLev + 6); dBuf.assign(litBufSize, 0); lBuf.assign(litBufSize, 0);
        windowSize = (size_t)2 * wSize;
        const Cfg& c = kCfg[lev]; maxLazy = (unsigned)c.lazy; goodMatch = (unsigned)c.good; niceMatch = (unsigned)c.nice; maxChain = (unsigned)c.chain;
        lDesc = {dynL, 0, T.sl, kExtraL, LITERALS + 1, L_CODES, MAX_BITS}; dDesc = {dynD, 0, T.sd, kExtraD, 0, D_CODES, MAX_BITS}; blDesc = {blTree, 0, nullptr, kExtraBL, 0, BL_CODES, MAX_BL_BITS};
        strStart = 0; blockStart = 0; lookahead = 0; insert = 0; matchLength = prevLength = MIN_MATCH - 1; matchAvailable = 0; insH = 0;
        initBlock();
    }
    // Furthest distance zlib allows for a match.
    unsigned maxDist() const { return wSize - MIN_LOOKAHEAD; }
    // ---- bit output
    inline void putByte(u8 b) { out.push_back(b); }
    // Append len bits to the output.
    inline void sendBits(unsigned v, int len) { biBuf |= (u64)v << biValid; biValid += len; while (biValid >= 8) { putByte((u8)biBuf); biBuf >>= 8; biValid -= 8; } }
    // Flush the remaining bits to a byte boundary.
    inline void windup() { if (biValid > 0) putByte((u8)biBuf); biBuf = 0; biValid = 0; }
    // Send symbol c using tree t.
    inline void sendCode(int c, const CT* t) { sendBits(t[c].fc, t[c].dl); }
    // Hash insertion used by zlib's level settings.
    void check() {
        if (!expect) return;
        if (emitted + out.size() > expectLen || (!out.empty() && std::memcmp(out.data(), expect + emitted, out.size()) != 0)) { bad = true; return; }
        emitted += out.size(); out.clear();
    }
    // ---- trees
    void initBlock() {
        for (int n = 0; n < L_CODES; n++) dynL[n].fc = 0;
        for (int n = 0; n < D_CODES; n++) dynD[n].fc = 0;
        for (int n = 0; n < BL_CODES; n++) blTree[n].fc = 0;
        dynL[END_BLOCK].fc = 1; optLen = staticLen = 0; lastLit = matches = 0;
    }
    // zlib's heap order: smaller frequency first, then smaller depth.
    inline bool smaller(const CT* t, int n, int m) const { return t[n].fc < t[m].fc || (t[n].fc == t[m].fc && depth[n] <= depth[m]); }
    // Restore the heap property from node k down.
    void pqdown(const CT* t, int k) {
        int v = heap[k], j = k << 1;
        while (j <= heapLen) { if (j < heapLen && smaller(t, heap[j + 1], heap[j])) j++; if (smaller(t, v, heap[j])) break; heap[k] = heap[j]; k = j; j <<= 1; }
        heap[k] = v;
    }
    // Compute optimal bit lengths with zlib's length limiting.
    void genBitlen(TreeDesc& d) {
        CT* tree = d.dyn; int maxCode = d.maxCode; const CT* stree = d.stat; const int* extra = d.extra; int base = d.base, maxLength = d.maxLen;
        int h, n, m, bits, xbits; int overflow = 0;
        for (bits = 0; bits <= MAX_BITS; bits++) blCount[bits] = 0;
        tree[heap[heapMax]].dl = 0;
        for (h = heapMax + 1; h < HEAP_SIZE; h++) {
            n = heap[h]; bits = tree[tree[n].dl].dl + 1;
            if (bits > maxLength) { bits = maxLength; overflow++; }
            tree[n].dl = (u16)bits;
            if (n > maxCode) continue;
            blCount[bits]++; xbits = 0; if (n >= base) xbits = extra[n - base];
            u16 f = tree[n].fc; optLen += (u64)f * (unsigned)(bits + xbits); if (stree) staticLen += (u64)f * (unsigned)(stree[n].dl + xbits);
        }
        if (overflow == 0) return;
        do { bits = maxLength - 1; while (blCount[bits] == 0) bits--; blCount[bits]--; blCount[bits + 1] += 2; blCount[maxLength]--; overflow -= 2; } while (overflow > 0);
        for (bits = maxLength; bits != 0; bits--) {
            n = blCount[bits];
            while (n != 0) { m = heap[--h]; if (m > maxCode) continue; if ((unsigned)tree[m].dl != (unsigned)bits) { optLen += ((u64)bits - tree[m].dl) * tree[m].fc; tree[m].dl = (u16)bits; } n--; }
        }
    }
    // Build one Huffman tree (zlib's build_tree).
    void buildTree(TreeDesc& d) {
        CT* tree = d.dyn; const CT* stree = d.stat; int elems = d.elems; int n, m, maxCode = -1, node;
        heapLen = 0; heapMax = HEAP_SIZE;
        for (n = 0; n < elems; n++) { if (tree[n].fc != 0) { heap[++heapLen] = maxCode = n; depth[n] = 0; } else tree[n].dl = 0; }
        while (heapLen < 2) { node = heap[++heapLen] = (maxCode < 2 ? ++maxCode : 0); tree[node].fc = 1; depth[node] = 0; optLen--; if (stree) staticLen -= stree[node].dl; }
        d.maxCode = maxCode;
        for (n = heapLen / 2; n >= 1; n--) pqdown(tree, n);
        node = elems;
        do {
            n = heap[1]; heap[1] = heap[heapLen--]; pqdown(tree, 1);
            m = heap[1];
            heap[--heapMax] = n; heap[--heapMax] = m;
            tree[node].fc = (u16)(tree[n].fc + tree[m].fc);
            depth[node] = (u8)((depth[n] >= depth[m] ? depth[n] : depth[m]) + 1);
            tree[n].dl = tree[m].dl = (u16)node;
            heap[1] = node++; pqdown(tree, 1);
        } while (heapLen >= 2);
        heap[--heapMax] = heap[1];
        genBitlen(d); gen_codes(tree, maxCode, blCount);
    }
    // Gather run-length statistics of a tree's code lengths.
    void scanTree(CT* tree, int maxCode) {
        int prevlen = -1, curlen, nextlen = tree[0].dl, count = 0, maxCount = 7, minCount = 4;
        if (nextlen == 0) { maxCount = 138; minCount = 3; }
        tree[maxCode + 1].dl = 0xffff;
        for (int n = 0; n <= maxCode; n++) {
            curlen = nextlen; nextlen = tree[n + 1].dl;
            if (++count < maxCount && curlen == nextlen) continue;
            else if (count < minCount) blTree[curlen].fc = (u16)(blTree[curlen].fc + count);
            else if (curlen != 0) { if (curlen != prevlen) blTree[curlen].fc++; blTree[REP_3_6].fc++; }
            else if (count <= 10) blTree[REPZ_3_10].fc++; else blTree[REPZ_11_138].fc++;
            count = 0; prevlen = curlen;
            if (nextlen == 0) { maxCount = 138; minCount = 3; } else if (curlen == nextlen) { maxCount = 6; minCount = 3; } else { maxCount = 7; minCount = 4; }
        }
    }
    // Send a tree's code lengths using the bit-length tree.
    void sendTree(CT* tree, int maxCode) {
        int prevlen = -1, curlen, nextlen = tree[0].dl, count = 0, maxCount = 7, minCount = 4;
        if (nextlen == 0) { maxCount = 138; minCount = 3; }
        for (int n = 0; n <= maxCode; n++) {
            curlen = nextlen; nextlen = tree[n + 1].dl;
            if (++count < maxCount && curlen == nextlen) continue;
            else if (count < minCount) { do { sendCode(curlen, blTree); } while (--count != 0); }
            else if (curlen != 0) { if (curlen != prevlen) { sendCode(curlen, blTree); count--; } sendCode(REP_3_6, blTree); sendBits((unsigned)(count - 3), 2); }
            else if (count <= 10) { sendCode(REPZ_3_10, blTree); sendBits((unsigned)(count - 3), 3); }
            else { sendCode(REPZ_11_138, blTree); sendBits((unsigned)(count - 11), 7); }
            count = 0; prevlen = curlen;
            if (nextlen == 0) { maxCount = 138; minCount = 3; } else if (curlen == nextlen) { maxCount = 6; minCount = 3; } else { maxCount = 7; minCount = 4; }
        }
    }
    // Build the bit-length tree; returns the index of the last code length sent.
    int buildBlTree() {
        scanTree(dynL, lDesc.maxCode); scanTree(dynD, dDesc.maxCode); buildTree(blDesc);
        int mb; for (mb = BL_CODES - 1; mb >= 3; mb--) if (blTree[kBlOrder[mb]].dl != 0) break;
        optLen += 3 * ((u64)mb + 1) + 5 + 5 + 4; return mb;
    }
    // Send the dynamic block header with all three trees.
    void sendAllTrees(int lcodes, int dcodes, int blcodes) {
        sendBits((unsigned)(lcodes - 257), 5); sendBits((unsigned)(dcodes - 1), 5); sendBits((unsigned)(blcodes - 4), 4);
        for (int r = 0; r < blcodes; r++) sendBits(blTree[kBlOrder[r]].dl, 3);
        sendTree(dynL, lcodes - 1); sendTree(dynD, dcodes - 1);
    }
    // Distance code for a distance (zlib's d_code).
    inline int dCode(unsigned dist) const { return dist < 256 ? T.distCode[dist] : T.distCode[256 + (dist >> 7)]; }
    // Send all buffered literals and matches of a block.
    void compressBlock(const CT* ltree, const CT* dtree) {
        unsigned lx = 0;
        if (lastLit != 0) do {
            unsigned dist = dBuf[lx]; int lc = lBuf[lx++];
            if (dist == 0) sendCode(lc, ltree);
            else {
                unsigned code = T.lengthCode[lc]; sendCode((int)code + LITERALS + 1, ltree);
                int extra = kExtraL[code]; if (extra != 0) { lc -= T.baseLength[code]; sendBits((unsigned)lc, extra); }
                dist--; code = (unsigned)dCode(dist); sendCode((int)code, dtree);
                extra = kExtraD[code]; if (extra != 0) { dist -= (unsigned)T.baseDist[code]; sendBits(dist, extra); }
            }
        } while (lx < lastLit);
        sendCode(END_BLOCK, ltree);
    }
    // Emit a stored (uncompressed) block.
    void storedBlock(const u8* buf, u64 len, int last) {
        sendBits((unsigned)(0 << 1) + (unsigned)last, 3); windup();
        putByte((u8)len); putByte((u8)(len >> 8)); putByte((u8)~len); putByte((u8)(~len >> 8));
        out.insert(out.end(), buf, buf + len);
    }
    // Pick stored, fixed or dynamic coding for the block, like zlib.
    void flushBlockTrees(const u8* buf, u64 storedLen, int last) {
        u64 optLenb, staticLenb; int maxBl = 0;
        buildTree(lDesc); buildTree(dDesc); maxBl = buildBlTree();
        optLenb = (optLen + 3 + 7) >> 3; staticLenb = (staticLen + 3 + 7) >> 3; if (staticLenb <= optLenb) optLenb = staticLenb;
        if (storedLen + 4 <= optLenb && buf != nullptr) storedBlock(buf, storedLen, last);
        else if (staticLenb == optLenb) { sendBits((unsigned)((1 << 1) + last), 3); compressBlock(T.sl, T.sd); }
        else { sendBits((unsigned)((2 << 1) + last), 3); sendAllTrees(lDesc.maxCode + 1, dDesc.maxCode + 1, maxBl + 1); compressBlock(dynL, dynD); }
        initBlock(); if (last) windup();
    }
    // Record a literal; true when the buffer is full and the block must be flushed.
    inline bool tallyLit(u8 c) { dBuf[lastLit] = 0; lBuf[lastLit++] = c; dynL[c].fc++; return lastLit == litBufSize - 1; }
    // Record a match; true when the buffer is full.
    inline bool tallyDist(unsigned dist, unsigned lenMinus3) {
        dBuf[lastLit] = (u16)dist; lBuf[lastLit++] = (u8)lenMinus3; matches++; dist--;
        dynL[T.lengthCode[lenMinus3] + LITERALS + 1].fc++; dynD[dCode(dist)].fc++; return lastLit == litBufSize - 1;
    }
    // Flush the current block.
    void flushBlock(int last) {
        flushBlockTrees(blockStart >= 0 ? &window[(size_t)blockStart] : nullptr, (u64)((long)strStart - blockStart), last);
        blockStart = (long)strStart; check();
    }
    // ---- matching
    inline void updateHash(unsigned c) { insH = ((insH << hashShift) ^ c) & hashMask; }
    // Insert the string at str into the hash chains and return the previous head.
    inline unsigned insertString(unsigned str) { updateHash(window[str + (MIN_MATCH - 1)]); unsigned h = head[insH]; prev[str & wMask] = (u16)h; head[insH] = (u16)str; return h; }
    // Slide the hash tables when the window moves.
    void slideHash() {
        for (unsigned i = 0; i < hashSize; i++) { unsigned m = head[i]; head[i] = (u16)(m >= wSize ? m - wSize : 0); }
        for (unsigned i = 0; i < wSize; i++) { unsigned m = prev[i]; prev[i] = (u16)(m >= wSize ? m - wSize : 0); }
    }
    // Read more input into the window.
    void fillWindow() {
        unsigned more, wsize = wSize;
        do {
            more = (unsigned)(windowSize - (size_t)lookahead - (size_t)strStart);
            if (strStart >= wsize + maxDist()) {
                std::memcpy(window.data(), window.data() + wsize, (size_t)wsize - more);
                matchStart -= wsize; strStart -= wsize; blockStart -= (long)wsize; slideHash(); more += wsize;
            }
            if (availIn == 0) break;
            unsigned len = (unsigned)std::min<size_t>(availIn, more);
            std::memcpy(window.data() + strStart + lookahead, nextIn, len); nextIn += len; availIn -= len; lookahead += len;
            if (lookahead + insert >= MIN_MATCH) {
                unsigned str = strStart - insert; insH = window[str]; updateHash(window[str + 1]);
                while (insert) { updateHash(window[str + MIN_MATCH - 1]); prev[str & wMask] = head[insH]; head[insH] = (u16)str; str++; insert--; if (lookahead + insert < MIN_MATCH) break; }
            }
        } while (lookahead < MIN_LOOKAHEAD && availIn != 0);
        if (highWater < windowSize) {
            size_t curr = (size_t)strStart + lookahead, init;
            if (highWater < curr) { init = windowSize - curr; if (init > MAX_MATCH) init = MAX_MATCH; std::memset(window.data() + curr, 0, init); highWater = curr + init; }
            else if (highWater < curr + MAX_MATCH) { init = curr + MAX_MATCH - highWater; if (init > windowSize - highWater) init = windowSize - highWater; std::memset(window.data() + highWater, 0, init); highWater += init; }
        }
    }
    // Longest match at the current position (zlib's longest_match).
    unsigned longestMatch(unsigned curMatch) {
        unsigned chain = maxChain; const u8* scan = window.data() + strStart; int bestLen = (int)prevLength; int nice = (int)niceMatch;
        unsigned limit = strStart > maxDist() ? strStart - maxDist() : 0; const u16* pv = prev.data(); unsigned wm = wMask;
        u8 scanEnd1 = scan[bestLen - 1], scanEnd = scan[bestLen];
        if (prevLength >= goodMatch) chain >>= 2;
        if ((unsigned)nice > lookahead) nice = (int)lookahead;
        do {
            const u8* match = window.data() + curMatch;
            if (match[bestLen] != scanEnd || match[bestLen - 1] != scanEnd1 || match[0] != scan[0] || match[1] != scan[1]) continue;
            int len = 3; while (len < MAX_MATCH && scan[len] == match[len]) len++;       // scan[2] == match[2] is guaranteed by the hash
            if (len > bestLen) { matchStart = curMatch; bestLen = len; if (len >= nice) break; scanEnd1 = scan[bestLen - 1]; scanEnd = scan[bestLen]; }
        } while ((curMatch = pv[curMatch & wm]) > limit && --chain != 0);
        if ((unsigned)bestLen <= lookahead) return (unsigned)bestLen;
        return lookahead;
    }
    // zlib's deflate_fast (levels 1-3).
    void deflateFast() {
        for (;;) {
            if (bad) return;
            if (lookahead < MIN_LOOKAHEAD) { fillWindow(); if (lookahead == 0) break; }
            unsigned hashHead = 0;
            if (lookahead >= MIN_MATCH) hashHead = insertString(strStart);
            if (hashHead != 0 && strStart - hashHead <= maxDist()) matchLength = longestMatch(hashHead);
            bool bflush;
            if (matchLength >= MIN_MATCH) {
                bflush = tallyDist(strStart - matchStart, matchLength - MIN_MATCH);
                lookahead -= matchLength;
                if (matchLength <= maxLazy && lookahead >= MIN_MATCH) {
                    matchLength--;
                    do { strStart++; insertString(strStart); } while (--matchLength != 0);
                    strStart++;
                } else { strStart += matchLength; matchLength = 0; insH = window[strStart]; updateHash(window[strStart + 1]); }
            } else { bflush = tallyLit(window[strStart]); lookahead--; strStart++; }
            if (bflush) flushBlock(0);
        }
        insert = strStart < MIN_MATCH - 1 ? strStart : MIN_MATCH - 1;
        flushBlock(1);
    }
    // zlib's deflate_slow with lazy matching (levels 4-9).
    void deflateSlow() {
        for (;;) {
            if (bad) return;
            if (lookahead < MIN_LOOKAHEAD) { fillWindow(); if (lookahead == 0) break; }
            unsigned hashHead = 0;
            if (lookahead >= MIN_MATCH) hashHead = insertString(strStart);
            prevLength = matchLength; prevMatch = matchStart; matchLength = MIN_MATCH - 1;
            if (hashHead != 0 && prevLength < maxLazy && strStart - hashHead <= maxDist()) {
                matchLength = longestMatch(hashHead);
                if (matchLength <= 5 && (strategy == 1 || (matchLength == MIN_MATCH && strStart - matchStart > TOO_FAR))) matchLength = MIN_MATCH - 1;
            }
            if (prevLength >= MIN_MATCH && matchLength <= prevLength) {
                unsigned maxInsert = strStart + lookahead - MIN_MATCH;
                bool bflush = tallyDist(strStart - 1 - prevMatch, prevLength - MIN_MATCH);
                lookahead -= prevLength - 1; prevLength -= 2;
                do { if (++strStart <= maxInsert) insertString(strStart); } while (--prevLength != 0);
                matchAvailable = 0; matchLength = MIN_MATCH - 1; strStart++;
                if (bflush) flushBlock(0);
            } else if (matchAvailable) {
                bool bflush = tallyLit(window[strStart - 1]);
                if (bflush) flushBlock(0);
                strStart++; lookahead--;
            } else { matchAvailable = 1; strStart++; lookahead--; }
        }
        if (matchAvailable) { tallyLit(window[strStart - 1]); matchAvailable = 0; }
        insert = strStart < MIN_MATCH - 1 ? strStart : MIN_MATCH - 1;
        flushBlock(1);
    }
    // zlib's Huffman-only strategy.
    void deflateHuff() {
        for (;;) {
            if (bad) return;
            if (lookahead == 0) { fillWindow(); if (lookahead == 0) break; }
            matchLength = 0; bool bflush = tallyLit(window[strStart]); lookahead--; strStart++;
            if (bflush) flushBlock(0);
        }
        insert = 0; flushBlock(1);
    }
    // zlib's RLE strategy.
    void deflateRle() {
        for (;;) {
            if (bad) return;
            if (lookahead <= MAX_MATCH) { fillWindow(); if (lookahead == 0) break; }
            matchLength = 0;
            if (lookahead >= MIN_MATCH && strStart > 0) {
                const u8* w = window.data() + strStart; u8 pv = w[-1];
                if (pv == w[0] && pv == w[1] && pv == w[2]) { unsigned len = 3; while (len < MAX_MATCH && pv == w[len]) len++; matchLength = len; if (matchLength > lookahead) matchLength = lookahead; }
            }
            bool bflush;
            if (matchLength >= MIN_MATCH) { bflush = tallyDist(1, matchLength - MIN_MATCH); lookahead -= matchLength; strStart += matchLength; matchLength = 0; }
            else { bflush = tallyLit(window[strStart]); lookahead--; strStart++; }
            if (bflush) flushBlock(0);
        }
        insert = 0; flushBlock(1);
    }
    // Compress n bytes with the configured strategy.
    void run(const u8* in, size_t n) { nextIn = in; availIn = n; if (strategy == 2) deflateHuff(); else if (strategy == 3) deflateRle(); else if (kCfg[level].slow) deflateSlow(); else deflateFast(); }
};
// Re-creates the raw deflate stream of `in`. expect != null: returns true only if the result equals expect (stops at the first difference).
// expect == null: the stream is appended to *result.
inline bool deflate_exact(const u8* in, size_t n, int level, int memLevel, int wBits, int strategy, const u8* expect, size_t expectLen, std::vector<u8>* result) {
    if (level < 1 || level > 9 || memLevel < 1 || memLevel > 9 || wBits < 9 || wBits > 15 || strategy < 0 || strategy > 3) return false;
    std::unique_ptr<Def> d(new Def(level, memLevel, wBits, strategy)); d->expect = expect; d->expectLen = expectLen; d->run(in, n);
    if (expect) { d->check(); return !d->bad && d->emitted == expectLen; }
    if (result) result->insert(result->end(), d->out.begin(), d->out.end());
    return true;
}
}  // namespace zl


// ------------------------------------------------------------------ v18.39 anyflate: exact rebuild of deflate streams from ANY encoder
namespace anyflate {
using u8 = std::uint8_t; using u16 = std::uint16_t; using u32 = std::uint32_t; using u64 = std::uint64_t;

// ------------------------------------------------------------------ static tables
static const u16 kLenBase[29] = {3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258};
static const u8  kLenExtra[29] = {0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0};
static const u16 kDistBase[30] = {1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577};
static const u8  kDistExtra[30] = {0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13};
static const u8  kClOrder[19] = {16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15};
inline int len_sym(int len) { int s = 0; while (s < 28 && kLenBase[s + 1] <= len) s++; return s; }   // 0..28 (+257); 258 -> 28
// Deflate distance symbol for a distance.
inline int dist_sym(int d) { int s = 0; while (s < 29 && kDistBase[s + 1] <= d) s++; return s; }

// ------------------------------------------------------------------ bit I/O (LSB first)
struct BitR {
    const u8* p; size_t nbits; size_t pos = 0; bool err = false;
    // Bit reader over nbytes of input.
    BitR(const u8* d, size_t nbytes) : p(d), nbits(nbytes * 8) {}
    // Bit reader over an exact number of bits.
    BitR(const u8* d, size_t bitsTotal, int) : p(d), nbits(bitsTotal) {}
    // Next single bit (sets err past the end).
    inline u32 bit() { if (pos >= nbits) { err = true; return 0; } u32 b = (p[pos >> 3] >> (pos & 7)) & 1; pos++; return b; }
    // Next k bits.
    inline u32 bits(int k) {
        if (pos + (size_t)k > nbits) { err = true; pos = nbits; return 0; }
        u32 v = 0; int got = 0;
        while (got < k) { size_t byte = pos >> 3; int off = (int)(pos & 7); int take = std::min(8 - off, k - got);
            v |= (u32)((p[byte] >> off) & ((1u << take) - 1)) << got; got += take; pos += (size_t)take; }
        return v;
    }
};
// Little-endian bit writer for deflate output.
struct BitW {
    std::vector<u8>& o; u64 acc = 0; int nacc = 0;
    // Write into out.
    explicit BitW(std::vector<u8>& out) : o(out) {}
    // Append k bits.
    inline void put(u32 v, int k) { acc |= (u64)v << nacc; nacc += k; while (nacc >= 8) { o.push_back((u8)acc); acc >>= 8; nacc -= 8; } }
    // Pad the last byte with padVal bits.
    inline void flush_pad(u32 padVal) { if (nacc) { put(padVal, 8 - nacc); } }
    // Bits waiting for a full byte.
    inline int pending() const { return nacc; }
};

// ------------------------------------------------------------------ canonical Huffman (puff-style decode)
struct Huff {
    u16 count[16]; u16 sym[320]; bool ok = false;
    // Build the decode table; false if the lengths are not a valid code.
    bool build(const u8* lens, int n) {
        std::memset(count, 0, sizeof(count));
        for (int i = 0; i < n; i++) count[lens[i]]++;
        if (count[0] == n) { ok = false; return true; }                  // empty code (allowed for distances)
        int left = 1; for (int l = 1; l < 16; l++) { left <<= 1; left -= count[l]; if (left < 0) return false; }
        u16 offs[16]; offs[1] = 0; for (int l = 1; l < 15; l++) offs[l + 1] = (u16)(offs[l] + count[l]);
        for (int i = 0; i < n; i++) if (lens[i]) sym[offs[lens[i]]++] = (u16)i;
        ok = true; return true;
    }
    // Decode one symbol.
    inline int decode(BitR& br) const {
        int code = 0, first = 0, index = 0;
        for (int l = 1; l < 16; l++) {
            code |= (int)br.bit(); if (br.err) return -1;
            int c = count[l]; if (code - c < first) return sym[index + (code - first)];
            index += c; first += c; first <<= 1; code <<= 1;
        }
        return -1;
    }
};
// encoder codes (bit-reversed for LSB-first output)
inline void make_codes(const u8* lens, int n, u16* codes) {
    u16 blc[16] = {0}; for (int i = 0; i < n; i++) blc[lens[i]]++; blc[0] = 0;
    u16 next[16]; u16 c = 0; for (int b = 1; b < 16; b++) { c = (u16)((c + blc[b - 1]) << 1); next[b] = c; }
    for (int i = 0; i < n; i++) { int l = lens[i]; if (!l) { codes[i] = 0; continue; } u16 v = next[l]++, r = 0; for (int k = 0; k < l; k++) { r = (u16)((r << 1) | (v & 1)); v >>= 1; } codes[i] = r; }
}
// Code lengths of deflate's fixed Huffman trees.
inline void fixed_lens(u8* ll, u8* dl) { int i = 0; for (; i < 144; i++) ll[i] = 8; for (; i < 256; i++) ll[i] = 9; for (; i < 280; i++) ll[i] = 7; for (; i < 288; i++) ll[i] = 8; for (i = 0; i < 30; i++) dl[i] = 5; }

// dynamic block header -> code lengths (works on the original stream and on the stored header bits)
inline bool read_dyn_header(BitR& br, u8* ll, u8* dl) {
    int nlen = (int)br.bits(5) + 257, ndist = (int)br.bits(5) + 1, ncode = (int)br.bits(4) + 4;
    if (br.err || nlen > 286 || ndist > 30) return false;
    u8 cl[19] = {0}; for (int i = 0; i < ncode; i++) cl[kClOrder[i]] = (u8)br.bits(3);
    Huff h; if (!h.build(cl, 19) || !h.ok) return false;
    u8 lens[320] = {0}; int idx = 0;
    while (idx < nlen + ndist) {
        int s = h.decode(br); if (s < 0) return false;
        if (s < 16) { lens[idx++] = (u8)s; continue; }
        int rep = 0; u8 val = 0;
        if (s == 16) { if (!idx) return false; val = lens[idx - 1]; rep = 3 + (int)br.bits(2); }
        else if (s == 17) rep = 3 + (int)br.bits(3); else rep = 11 + (int)br.bits(7);
        if (br.err || idx + rep > nlen + ndist) return false;
        while (rep--) lens[idx++] = val;
    }
    if (!lens[256]) return false;
    std::memset(ll, 0, 288); std::memset(dl, 0, 32);
    std::memcpy(ll, lens, (size_t)nlen); std::memcpy(dl, lens + nlen, (size_t)ndist);
    return true;
}

// ------------------------------------------------------------------ parsed stream
struct Tok { u16 len; u16 dist; };            // len 0 = literal (the byte comes from the raw data)
// One deflate block as parsed: type, header bits and its tokens.
struct Block {
    u8 type = 0, final = 0;                   // type 0 stored, 1 fixed, 2 dynamic
    u8 padBits = 0, padVal = 0;               // stored: alignment bits before LEN
    u32 storedLen = 0;
    u64 ntok = 0;                             // tokens (fixed/dynamic), EOB not counted
    std::vector<u8> hdr; u32 hdrBits = 0;     // dynamic: raw header bits (HLIT .. last code length)
};
struct Parsed { std::vector<Block> blocks; std::vector<Tok> toks; std::vector<u8> raw; size_t used = 0; u8 endPad = 0; };

// Copy nb bits starting at bit `from` of src into dst.
inline void copy_bits(const u8* src, size_t from, size_t nb, std::vector<u8>& dst) {
    dst.assign((nb + 7) / 8, 0);
    for (size_t i = 0; i < nb; i++) { size_t b = from + i; if ((src[b >> 3] >> (b & 7)) & 1) dst[i >> 3] |= (u8)(1u << (i & 7)); }
}

// Decodes one deflate stream. Fails on anything that could not be re-encoded exactly (non-canonical length 258 etc.).
inline bool parse(const u8* in, size_t n, size_t maxRaw, Parsed& P) {
    P = Parsed(); BitR br(in, n);
    for (;;) {
        Block B; B.final = (u8)br.bit(); B.type = (u8)br.bits(2); if (br.err || B.type == 3) return false;
        if (B.type == 0) {
            int pb = (int)((8 - (br.pos & 7)) & 7); B.padBits = (u8)pb; B.padVal = (u8)br.bits(pb);
            u32 len = br.bits(16), nlen = br.bits(16); if (br.err || (len ^ 0xFFFF) != nlen) return false;
            size_t at = br.pos >> 3; if (at + len > n || P.raw.size() + len > maxRaw) return false;
            P.raw.insert(P.raw.end(), in + at, in + at + len); br.pos += (size_t)len * 8; B.storedLen = len;
            P.blocks.push_back(std::move(B));
        } else {
            u8 ll[288], dl[32];
            if (B.type == 1) fixed_lens(ll, dl);
            else { size_t h0 = br.pos; if (!read_dyn_header(br, ll, dl)) return false; B.hdrBits = (u32)(br.pos - h0); copy_bits(in, h0, B.hdrBits, B.hdr); }
            Huff hl, hd; if (!hl.build(ll, 288) || !hd.build(dl, 30)) return false; if (!hl.ok) return false;
            for (;;) {
                int s = hl.decode(br); if (s < 0) return false;
                if (s < 256) { if (P.raw.size() >= maxRaw) return false; P.raw.push_back((u8)s); P.toks.push_back({0, 0}); B.ntok++; continue; }
                if (s == 256) break;
                s -= 257; if (s > 28) return false;
                int len = kLenBase[s] + (int)br.bits(kLenExtra[s]);
                if (len > 258 || len_sym(len) != s) return false;                     // only canonical length codes
                if (!hd.ok) return false;
                int ds = hd.decode(br); if (ds < 0 || ds > 29) return false;
                int dist = kDistBase[ds] + (int)br.bits(kDistExtra[ds]);
                if (br.err || (size_t)dist > P.raw.size() || dist > 32768 || P.raw.size() + (size_t)len > maxRaw) return false;
                size_t from = P.raw.size() - (size_t)dist; for (int k = 0; k < len; k++) P.raw.push_back(P.raw[from + (size_t)k]);
                P.toks.push_back({(u16)len, (u16)dist}); B.ntok++;
            }
            P.blocks.push_back(std::move(B));
        }
        if (br.err) return false;
        if (P.blocks.back().final) break;
        if (P.blocks.size() > 1000000) return false;
    }
    int rem = (int)((8 - (br.pos & 7)) & 7); P.endPad = (u8)br.bits(rem);
    P.used = br.pos >> 3; return !br.err;
}

// ------------------------------------------------------------------ token predictor (zlib-like lazy matcher)
struct Cfg { u16 good, lazy, nice, chain; u8 fast; };
static const Cfg kCfg[10] = { {0,0,0,0,1}, {4,4,8,4,1}, {4,5,16,8,1}, {4,6,32,32,1}, {4,4,16,16,0}, {8,16,32,32,0}, {8,16,128,128,0}, {8,32,128,256,0}, {32,128,258,1024,0}, {32,258,258,4096,0} };
// hm (hash mode): 0 = the original predictor (multiplicative 16-bit hash; every recipe written before 18.44);
// 1 / 2 = v18.44 (TODO 18): zlib's own hash with 15 / 16 bits (memLevel 8 / 9; GNU gzip uses 15) and zlib's rule for its
// fast levels 1-3 (deflate_fast: positions inside a match longer than max_lazy are not inserted; no TOO_FAR check). With
// a short hash chain (4 at level 1) the chain order decides the match, so only the exact hash reproduces those streams.
struct Predictor {
    const u8* d; size_t n; Cfg c; bool tooFar; int hm;
    std::vector<u32> head, prev;              // head: hash -> pos+1, prev: ring (32K) -> pos+1
    static constexpr u32 kW = 32768, kMask = kW - 1, kMaxDist = 32768 - 262;
    int special = 0;                          // v18.44: 10 = Huffman-only (Z_HUFFMAN_ONLY: literals only), 11 = Z_RLE (distance-1 runs only)
    // Token predictor: replays a zlib-like parse so only the places where the real stream differs need storing.
    Predictor(const u8* data, size_t len, int level, bool tf, int hashMode = 0) : d(data), n(len), c(kCfg[level > 9 ? 0 : level]), tooFar(tf && !(hashMode && kCfg[level > 9 ? 0 : level].fast)), hm(hashMode), head(level > 9 ? 0 : 1u << 16, 0), prev(level > 9 ? 0 : kW, 0) { if (level > 9) special = level; }
    // zlib-style 3-byte hash of position p.
    inline u32 h3(size_t p) const {
        if (hm == 3) { u32 v = (u32)d[p] | ((u32)d[p + 1] << 8) | ((u32)d[p + 2] << 16) | (p + 3 < n ? (u32)d[p + 3] << 24 : 0u); return (v * 2654435761u) >> 16; }   // zlib-ng: 4-byte hash
        if (hm) return (((u32)d[p] << 10) ^ ((u32)d[p + 1] << 5) ^ (u32)d[p + 2]) & (hm == 1 ? 0x7FFFu : 0xFFFFu);
        u32 v = (u32)d[p] | ((u32)d[p + 1] << 8) | ((u32)d[p + 2] << 16); return (v * 2654435761u) >> 16; }
    // Insert position p into the hash chains.
    inline void insert(size_t p) { if (special || p + 2 >= n) return; u32 h = h3(p); prev[p & kMask] = head[h]; head[h] = (u32)p + 1; }
    // longest match at p strictly longer than minLen (returns 0 if none)
    inline int longest(size_t p, int minLen, int& dist, int chainCap) const {
        if (p + 2 >= n) return 0;
        int maxLen = (int)std::min<size_t>(258, n - p), best = minLen; u32 cur = head[h3(p)]; int chain = chainCap;
        if (best >= maxLen) return 0;                                     // nothing longer can fit (also keeps d[p + best] in range)
        while (cur && chain-- > 0) {
            size_t q = cur - 1;
            if (q >= p) { cur = prev[q & kMask]; if (hm) chain++; continue; }   // zlib modes: the position itself is not a candidate and costs no chain step
            if (p - q > kMaxDist) break;
            if (d[q + (size_t)best] == d[p + (size_t)best] || best < 3) {
                int l = 0; while (l < maxLen && d[q + (size_t)l] == d[p + (size_t)l]) l++;
                if (l > best) { best = l; dist = (int)(p - q); if (l >= c.nice || l >= maxLen) break; }
            }
            u32 nx = prev[q & kMask]; if (nx && nx - 1 >= q) break; cur = nx;
        }
        return best > minLen ? best : 0;
    }
    // prediction at p; all positions < p inserted, p inserted here
    inline Tok predict(size_t p) {
        if (special == 10) return {0, 0};
        if (special == 11) {                                          // zlib deflate_rle
            if (p == 0 || n - p < 3) return {0, 0};
            const u8 v = d[p - 1]; if (d[p] != v || d[p + 1] != v || d[p + 2] != v) return {0, 0};
            size_t l = 3, mx = std::min<size_t>(258, n - p); while (l < mx && d[p + l] == v) l++;
            return {(u16)l, 1};
        }
        insert(p);
        int d0 = 0, l0 = longest(p, 2, d0, c.chain);
        if (l0 == 3 && tooFar && d0 > 4096) l0 = 0;
        if (l0 < 3) return {0, 0};
        if (!c.fast && l0 < c.lazy && p + 1 < n) {
            int d1 = 0; int cap = l0 >= c.good ? c.chain >> 2 : c.chain;
            int l1 = longest(p + 1, l0, d1, cap);
            if (l1 > l0) return {0, 0};
        }
        return {(u16)l0, (u16)d0};
    }
    // Insert the positions covered by a match of len bytes (zlib's rules for each level).
    inline void advance(size_t p, int len) { if (special || (hm && c.fast && len > c.lazy)) return; for (int k = 1; k < len; k++) insert(p + (size_t)k); }
};

// ------------------------------------------------------------------ side data ("recipe") I/O
inline void put_v(std::vector<u8>& v, u64 x) { while (x >= 128) { v.push_back((u8)(x | 128)); x >>= 7; } v.push_back((u8)x); }
// Read a varint from [p, e); false if it is malformed.
inline bool get_v(const u8*& p, const u8* e, u64& x) { x = 0; int sh = 0; for (;;) { if (p >= e || sh > 56) return false; u8 b = *p++; x |= (u64)(b & 127) << sh; if (!(b & 128)) return true; sh += 7; } }

// corrections of the predicted token sequence (same walk on both sides; stored blocks are skipped over)
inline void diff_tokens(const Parsed& P, int level, bool tf, std::vector<u8>& out, size_t limitTok = (size_t)-1, int hm = 0) {
    Predictor pr(P.raw.data(), P.raw.size(), level, tf, hm); size_t p = 0, t = 0; u64 gap = 0;
    for (const Block& b : P.blocks) {
        if (t >= limitTok) break;
        if (b.type == 0) { for (u32 k = 0; k < b.storedLen; k++) pr.insert(p + k); p += b.storedLen; continue; }
        for (u64 i = 0; i < b.ntok && t < limitTok; i++, t++) {
            Tok a = P.toks[t], e = pr.predict(p);
            if (a.len == e.len && a.dist == e.dist) gap++;
            else {
                put_v(out, gap); gap = 0;
                if (!a.len) out.push_back(0);
                else if (e.len && a.dist == e.dist) { out.push_back(1); out.push_back((u8)(a.len - 3)); }
                else { out.push_back(2); out.push_back((u8)(a.len - 3)); put_v(out, a.dist); }
            }
            int L = a.len ? a.len : 1; pr.advance(p, L); p += (size_t)L;
        }
    }
    put_v(out, gap); out.push_back(3);           // terminator
}
// Find the zlib level, TOO_FAR flag and hash mode that best predict this stream.
inline int choose_level(const Parsed& P, bool& tfOut, int& hmOut) {
    size_t lim = std::min<size_t>(P.toks.size(), 30000); size_t bestSz = (size_t)-1; int best = 6; tfOut = true; hmOut = 0;
    for (int hm = 0; hm <= 3; hm++) for (int lv = 1; lv <= 11; lv++) for (int tf = 1; tf >= 0; tf--) {
        if ((lv <= 3 || lv > 9) && !tf) continue;
        if (lv > 9 && hm != 1) continue;                              // the special predictors ignore the hash: try them once                                 // (fast levels never use TOO_FAR in the zlib modes anyway)
        std::vector<u8> o; diff_tokens(P, lv, tf != 0, o, lim, hm);
        if (o.size() < bestSz) { bestSz = o.size(); best = lv; tfOut = tf != 0; hmOut = hm; }   // ties keep the earlier (older) mode
    }
    return best;
}

// recipe = level/tf, blocks, end padding, token corrections
inline void make_recipe(const Parsed& P, std::vector<u8>& rec) {
    bool tf = true; int hm = 0; int lv = P.toks.empty() ? 6 : choose_level(P, tf, hm);
    rec.clear(); rec.push_back((u8)(lv | (tf ? 16 : 0) | (hm << 5))); put_v(rec, P.blocks.size()); rec.push_back(P.endPad);   // bits 5-6 of byte 0: hash mode (v18.44; 0 in older files)
    for (const Block& b : P.blocks) {
        rec.push_back((u8)(b.type | (b.final << 2) | (b.padVal ? 8 : 0)));
        if (b.type == 0) { if (b.padVal) rec.push_back(b.padVal); put_v(rec, b.storedLen); }
        else { put_v(rec, b.ntok); if (b.type == 2) { put_v(rec, b.hdrBits); rec.insert(rec.end(), b.hdr.begin(), b.hdr.end()); } }
    }
    diff_tokens(P, lv, tf, rec, (size_t)-1, hm);
}

// rebuild the original deflate bytes from raw data + recipe
inline bool rebuild(const u8* raw, size_t rawLen, const u8* rp, size_t rn, std::vector<u8>& out) {
    const u8* e = rp + rn; if (rn < 3) return false;
    u8 lt = *rp++; int lv = lt & 15; bool tf = (lt & 16) != 0; int hm = (lt >> 5) & 3; if (lv < 1 || lv > 11 || (lt & 128)) return false;
    u64 nb = 0; if (!get_v(rp, e, nb) || nb == 0 || nb > 1000000 || rp >= e) return false;
    u8 endPad = *rp++;
    struct BI { u8 type, final, padVal; u64 cnt; const u8* hdr; u32 hdrBits; };
    std::vector<BI> bl; bl.reserve((size_t)nb);
    for (u64 i = 0; i < nb; i++) {
        if (rp >= e) { return false; } u8 f = *rp++; BI b{(u8)(f & 3), (u8)((f >> 2) & 1), 0, 0, nullptr, 0};
        if (b.type == 3) return false;
        if (b.type == 0) { if (f & 8) { if (rp >= e) return false; b.padVal = *rp++; } if (!get_v(rp, e, b.cnt) || b.cnt > 65535) return false; }
        else { if (!get_v(rp, e, b.cnt)) return false; if (b.type == 2) { u64 hb; if (!get_v(rp, e, hb) || hb > 4000) return false; size_t by = (size_t)((hb + 7) / 8); if ((size_t)(e - rp) < by) return false; b.hdr = rp; b.hdrBits = (u32)hb; rp += by; } }
        bl.push_back(b);
    }
    // token corrections stream
    // Corrections: where the real stream differs from the predicted parse (gap = tokens to skip, then the real token).
    const u8* cp = rp; u64 gap = 0; int pendKind = -1; u8 pendLen = 0; u64 pendDist = 0;
    auto next_corr = [&]() -> bool {
        if (!get_v(cp, e, gap) || cp >= e) { return false; } u8 k = *cp++;
        pendKind = k; if (k == 1) { if (cp >= e) return false; pendLen = *cp++; } else if (k == 2) { if (cp >= e) return false; pendLen = *cp++; if (!get_v(cp, e, pendDist)) return false; } else if (k > 3) return false;
        return true;
    };
    if (!next_corr()) return false;
    // Replay the predictor over the raw data and re-emit every block bit for bit.
    Predictor pr(raw, rawLen, lv, tf, hm); size_t p = 0;
    out.clear(); BitW bw(out);
    for (const BI& b : bl) {
        bw.put(b.final, 1); bw.put(b.type, 2);
        // Stored block: padding bits, LEN / NLEN, raw bytes.
        if (b.type == 0) {
            int pad = (8 - bw.pending()) & 7; bw.put(b.padVal, pad);
            bw.put((u32)b.cnt, 16); bw.put((u32)b.cnt ^ 0xFFFF, 16);
            if (p + b.cnt > rawLen) return false;
            for (u64 k = 0; k < b.cnt; k++) { bw.put(raw[p + (size_t)k], 8); }
            for (u64 k = 0; k < b.cnt; k++) pr.insert(p + (size_t)k);
            p += (size_t)b.cnt; continue;
        }
        // Fixed or dynamic Huffman block: the stored header bits are copied as they were.
        u8 ll[288], dl[32];
        if (b.type == 1) fixed_lens(ll, dl);
        else { BitR hr(b.hdr, b.hdrBits, 0); if (!read_dyn_header(hr, ll, dl) || hr.pos != b.hdrBits) return false;
               for (u32 k = 0; k < b.hdrBits; k++) bw.put((b.hdr[k >> 3] >> (k & 7)) & 1, 1); }
        u16 lc[288], dc[32]; make_codes(ll, 288, lc); make_codes(dl, 30, dc);
        // Each token is the predicted one unless a correction applies at this position.
        for (u64 t = 0; t < b.cnt; t++) {
            if (p >= rawLen) return false;
            Tok tk = pr.predict(p);
            if (gap == 0 && pendKind != 3) {
                if (pendKind == 0) tk = {0, 0};
                else if (pendKind == 1) { tk.len = (u16)(pendLen + 3); }
                else { tk.len = (u16)(pendLen + 3); tk.dist = (u16)pendDist; }
                if (!next_corr()) return false;
            } else { if (gap == 0) return false; gap--; }
            if (!tk.len) { u8 s = raw[p]; if (!ll[s]) return false; bw.put(lc[s], ll[s]); pr.advance(p, 1); p++; continue; }
            if (tk.len < 3 || tk.len > 258 || !tk.dist || tk.dist > p || p + tk.len > rawLen) return false;
            int ls = len_sym(tk.len), sym = 257 + ls; if (!ll[sym]) return false;
            bw.put(lc[sym], ll[sym]); if (kLenExtra[ls]) bw.put((u32)(tk.len - kLenBase[ls]), kLenExtra[ls]);
            int ds = dist_sym(tk.dist); if (!dl[ds]) return false;
            bw.put(dc[ds], dl[ds]); if (kDistExtra[ds]) bw.put((u32)(tk.dist - kDistBase[ds]), kDistExtra[ds]);
            pr.advance(p, tk.len); p += tk.len;
        }
        if (!ll[256]) { return false; } bw.put(lc[256], ll[256]);
    }
    // All raw bytes must be used, then the final padding bits restored.
    if (p != rawLen) return false;
    bw.flush_pad(endPad);
    return true;
}

// one call for the encoder: parse + recipe + proof. Returns false when the stream cannot be rebuilt exactly.
inline bool make(const u8* in, size_t n, size_t maxRaw, std::vector<u8>& raw, std::vector<u8>& recipe, size_t& used) {
    Parsed P; if (!parse(in, n, maxRaw, P)) return false;
    make_recipe(P, recipe);
    std::vector<u8> chk; if (!rebuild(P.raw.data(), P.raw.size(), recipe.data(), recipe.size(), chk)) return false;
    if (chk.size() != P.used || std::memcmp(chk.data(), in, P.used) != 0) return false;
    raw.swap(P.raw); used = P.used; return true;
}
}  // namespace anyflate

// ------------------------------------------------------------------ deflate transform: inflate every stream zlib can reproduce exactly
// The file is scanned for zlib / gzip / ZIP-entry / PNG-IDAT streams. For each one that is inflated and then re-deflated by zl::Def
// to exactly the original bytes, the stream is replaced by its inflated data and a small record (level, memLevel, windowBits ...).
// The result (a normal byte stream, much more compressible) goes through the usual 3P model; extraction undoes it.
namespace zl {
// Adler-32 checksum (zlib trailer).
inline u32 adler32(const u8* p, size_t n) {
    u32 a = 1, b = 0; while (n) { size_t k = std::min<size_t>(n, 5552); n -= k; while (k--) { a += *p++; b += a; } a %= 65521; b %= 65521; } return (b << 16) | a;
}
struct DefRec {                                     // one replaced stream
    u64 gap = 0;                                    // untouched bytes since the previous record (original coordinates)
    u64 rawLen = 0;                                 // inflated size
    u8 wrap = 0;                                    // 0 raw deflate, 1 zlib (2-byte header + adler32), 2 raw deflate + gzip trailer (crc32, isize)
    u8 zh0 = 0, zh1 = 0, level = 6, memLevel = 8, wbits = 15, strategy = 0;
    std::vector<u32> sb;                            // strategy 4: lengths of the stored blocks
    std::vector<u8> recipe;                         // strategy 5 (v18.39): anyflate recipe (block layout + token corrections)
    u16 a85W = 0; u8 a85F = 0;                      // wrap 3 (v18.39): zlib stream inside PDF ASCII85 text - line width, flags (1 = CRLF, 2 = 'z' for zero groups)
    u8 pf = 0, pbpp = 0; u64 pstride = 0, prows = 0; std::vector<u8> filt;   // PNG pixels: stored unfiltered, one filter type per row kept here
    std::vector<u64> partLen, joinLen;              // PNG: one stream split over several IDAT chunks (all parts but the last, and the bytes between them)
};
struct PngInfo { int stride = 0, bpp = 0; bool pix = false; u64 phase = 0; };   // row geometry handed to the model (pix: unfiltered pixels, phase: stream offset of the first pixel byte)
struct Params { int level = 0, memLevel = 8, wbits = 15, strategy = 0; std::vector<u32> sb; std::vector<u8> recipe; };   // strategy 4: stored blocks only, sb = their lengths
struct Memo { Params last; bool have = false; int fails = 0, hits = 0, exactHits = 0, anyHits = 0; size_t tblBytes = 0; };
constexpr size_t kTblBudget = ((size_t)8 << 20) - ((size_t)512 << 10);   // v18.39: the stream table must fit one 8 MB segment; streams past the budget stay as they are

constexpr size_t kMaxRaw = (size_t)256 << 20;
constexpr u64 kMaxX = (u64)3 << 30;
constexpr size_t kMaxRecs = 200000;

// True if p starts a valid zlib header.
inline bool zlib_header_ok(const u8* p) { return (p[0] & 15) == 8 && (p[0] >> 4) <= 7 && ((p[0] << 8) | p[1]) % 31 == 0 && !(p[1] & 0x20); }

// PNG Paeth predictor.
inline u8 paeth(int a, int b, int c) { int p = a + b - c, pa = std::abs(p - a), pb = std::abs(p - b), pc = std::abs(p - c); return (u8)((pa <= pb && pa <= pc) ? a : (pb <= pc ? b : c)); }
// filtered scanlines (1 type byte + stride bytes per row) <-> pixel rows + filter types. Both directions are exact.
inline bool png_unfilter(const u8* f, size_t rows, size_t stride, size_t bpp, u8* pix, u8* filt) {
    for (size_t r = 0; r < rows; r++) {
        const u8* in = f + r * (stride + 1); u8* cur = pix + r * stride; const u8* up = r ? cur - stride : nullptr; u8 t = in[0]; filt[r] = t; in++;
        if (t > 4) return false;
        for (size_t i = 0; i < stride; i++) {
            int a = i >= bpp ? cur[i - bpp] : 0, b = up ? up[i] : 0, c = (up && i >= bpp) ? up[i - bpp] : 0, x = in[i];
            switch (t) { case 1: x += a; break; case 2: x += b; break; case 3: x += (a + b) >> 1; break; case 4: x += paeth(a, b, c); break; default: break; }
            cur[i] = (u8)x;
        }
    }
    return true;
}
// Re-apply PNG row filters to the restored pixels.
inline void png_refilter(const u8* pix, size_t rows, size_t stride, size_t bpp, const u8* filt, u8* f) {
    for (size_t r = 0; r < rows; r++) {
        const u8* cur = pix + r * stride; const u8* up = r ? cur - stride : nullptr; u8 t = filt[r]; u8* o = f + r * (stride + 1); *o++ = t;
        for (size_t i = 0; i < stride; i++) {
            int a = i >= bpp ? cur[i - bpp] : 0, b = up ? up[i] : 0, c = (up && i >= bpp) ? up[i - bpp] : 0, x = cur[i];
            switch (t) { case 1: x -= a; break; case 2: x -= b; break; case 3: x -= (a + b) >> 1; break; case 4: x -= paeth(a, b, c); break; default: break; }
            o[i] = (u8)x;
        }
    }
}
// Rebuild a stream made of stored deflate blocks with the given block lengths.
inline bool build_stored(const u8* raw, size_t n, const std::vector<u32>& lens, std::vector<u8>& out) {
    size_t at = 0;
    for (size_t i = 0; i < lens.size(); i++) {
        u32 l = lens[i]; if (l > 65535 || (size_t)l > n - at) return false;
        out.push_back(i + 1 == lens.size() ? 1 : 0); out.push_back((u8)l); out.push_back((u8)(l >> 8)); out.push_back((u8)~l); out.push_back((u8)(~l >> 8));
        out.insert(out.end(), raw + at, raw + at + l); at += l;
    }
    return at == n;
}
// p: start of the region (zlib header / deflate body). Returns true when the region is a complete stream that can be rebuilt exactly.
inline bool probe(const u8* p, size_t avail, int wrap, std::vector<u8>& raw, size_t& regionLen, Params& P, Memo& memo, bool& parsedOk, bool preferFiltered = false) {
    parsedOk = false;
    size_t hdr = wrap == 1 ? 2 : 0, used = 0;
    if (avail < hdr + 8) return false;
    if (wrap == 1 && !zlib_header_ok(p)) return false;
    std::vector<u32> sl; bool coded = false;
    if (!inflate_raw(p + hdr, avail - hdr, used, raw, kMaxRaw, &sl, &coded)) return false;
    size_t trail = wrap == 1 ? 4 : wrap == 2 ? 8 : 0;
    if (hdr + used + trail > avail) return false;
    const u8* t = p + hdr + used;
    if (wrap == 1) { u32 a = ((u32)t[0] << 24) | ((u32)t[1] << 16) | ((u32)t[2] << 8) | t[3]; if (a != adler32(raw.data(), raw.size())) return false; }
    if (wrap == 2) { if (rd32le(t) != crc32(raw.data(), raw.size()) || rd32le(t + 4) != (u32)raw.size()) return false; }
    regionLen = hdr + used + trail; parsedOk = true;
    if (regionLen < 64 || raw.size() < 32) return false;
    if (raw.size() > (size_t)regionLen * 512 + ((size_t)1 << 20)) return false;                 // absurd ratios: not worth the model time
    const u8* body = p + hdr; size_t bodyLen = used;
    std::vector<std::pair<int, int>> cand;                            // (level, strategy) in the order they are tried
    std::vector<int> wbs; const int mems[2] = {8, 9};
    auto addLevel = [&](int lv) { if (preferFiltered) { cand.push_back({lv, 1}); cand.push_back({lv, 0}); } else { cand.push_back({lv, 0}); cand.push_back({lv, 1}); } };
    if (wrap == 1) {
        int fl = p[1] >> 6; wbs.push_back((p[0] >> 4) + 8);
        if (wbs[0] < 9) return false;
        if (fl == 0) { addLevel(1); cand.push_back({1, 2}); cand.push_back({1, 3}); }
        else if (fl == 1) { for (int lv = 2; lv <= 5; lv++) addLevel(lv); }
        else if (fl == 2) addLevel(6);
        else { for (int lv = 7; lv <= 9; lv++) addLevel(lv); }
        if (fl != 0) { cand.push_back({1, 2}); cand.push_back({1, 3}); }   // v18.44: zlib-ng marks Huffman-only / RLE streams with the level's flag
    } else { wbs.push_back(15); for (int lv : {6, 9, 1, 4, 5, 7, 8, 2, 3}) addLevel(lv); cand.push_back({1, 2}); cand.push_back({1, 3}); }
    auto tryP = [&](int lv, int st, int ml, int wb) { return deflate_exact(raw.data(), raw.size(), lv, ml, wb, st, body, bodyLen, nullptr); };
    const bool skipExact = memo.anyHits >= 3 && memo.exactHits == 0;     // v18.39: this file's encoder is not zlib - go straight to anyflate
    if (!skipExact) {
        if (memo.have && memo.last.wbits == wbs[0] && std::find(cand.begin(), cand.end(), std::make_pair(memo.last.level, memo.last.strategy)) != cand.end() && tryP(memo.last.level, memo.last.strategy, memo.last.memLevel, memo.last.wbits)) { P = memo.last; P.recipe.clear(); memo.exactHits++; return true; }
        for (auto& c : cand) for (int ml : mems) for (int wb : wbs) {
            if (memo.have && c.first == memo.last.level && c.second == memo.last.strategy && ml == memo.last.memLevel && wb == memo.last.wbits) continue;
            if (tryP(c.first, c.second, ml, wb)) { P.level = c.first; P.strategy = c.second; P.memLevel = ml; P.wbits = wb; P.sb.clear(); P.recipe.clear(); memo.last = P; memo.have = true; memo.exactHits++; return true; }
        }
    }
    if (!coded && !sl.empty() && (wrap != 1 || (p[1] >> 6) == 0)) {                               // level 0: nothing but stored blocks
        std::vector<u8> st; if (build_stored(raw.data(), raw.size(), sl, st) && st.size() == bodyLen && std::memcmp(st.data(), body, bodyLen) == 0) {
            P.level = 1; P.strategy = 4; P.memLevel = 8; P.wbits = wbs[0]; P.sb = sl; P.recipe.clear(); return true;
        }
    }
    {   // v18.39: any other encoder - store the decoded data plus a small recipe that re-creates the exact bits
        std::vector<u8> r2, rec; size_t u2 = 0;
        if (memo.tblBytes + bodyLen / 64 < kTblBudget && anyflate::make(body, bodyLen, kMaxRaw, r2, rec, u2) && u2 == bodyLen && r2.size() == raw.size() && rec.size() <= bodyLen / 2 + 64 && memo.tblBytes + rec.size() + 64 <= kTblBudget) {
            memo.tblBytes += rec.size() + 32;
            P.level = 6; P.strategy = 5; P.memLevel = 8; P.wbits = wbs[0]; P.sb.clear(); P.recipe.swap(rec); memo.anyHits++; return true;
        }
    }
    return false;
}

// v18.39: ASCII85 (PDF /ASCII85Decode) - decode, and the canonical re-encoder used to prove and rebuild the exact text
inline bool a85_decode(const u8* s, size_t n, std::vector<u8>& out) {
    out.clear(); u32 v = 0; int k = 0;
    for (size_t i = 0; i < n; i++) {
        u8 c = s[i];
        if (c == ' ' || c == '\n' || c == '\r' || c == '\t' || c == '\f') continue;
        if (c == 'z') { if (k) return false; out.insert(out.end(), 4, 0); continue; }
        if (c < '!' || c > 'u') return false;
        u64 nv = (u64)v * 85 + (u64)(c - '!'); if (nv > 0xFFFFFFFFull) return false; v = (u32)nv;
        if (++k == 5) { for (int s2 = 24; s2 >= 0; s2 -= 8) out.push_back((u8)(v >> s2)); v = 0; k = 0; }
    }
    if (k == 1) return false;
    if (k) { for (int j = k; j < 5; j++) { u64 nv = (u64)v * 85 + 84; if (nv > 0xFFFFFFFFull) return false; v = (u32)nv; } for (int j = 0; j < k - 1; j++) out.push_back((u8)(v >> (24 - 8 * j))); }
    return true;
}
// ASCII85 encoder (PDF filter), rebuilding the original line layout.
inline void a85_encode(const u8* d, size_t n, u16 width, u8 flags, std::vector<u8>& out) {
    out.clear(); size_t col = 0;
    auto put = [&](u8 c) { out.push_back(c); if (width && ++col == width) { if (flags & 1) out.push_back('\r'); out.push_back('\n'); col = 0; } };
    size_t i = 0;
    for (; i + 4 <= n; i += 4) {
        u32 v = ((u32)d[i] << 24) | ((u32)d[i + 1] << 16) | ((u32)d[i + 2] << 8) | d[i + 3];
        if (!v && (flags & 2)) { put('z'); continue; }
        char c[5]; for (int j = 4; j >= 0; j--) { c[j] = (char)('!' + v % 85); v /= 85; } for (int j = 0; j < 5; j++) put((u8)c[j]);
    }
    if (i < n) { u8 b[4] = {0, 0, 0, 0}; size_t k = n - i; std::memcpy(b, d + i, k); u32 v = ((u32)b[0] << 24) | ((u32)b[1] << 16) | ((u32)b[2] << 8) | b[3];
        char c[5]; for (int j = 4; j >= 0; j--) { c[j] = (char)('!' + v % 85); v /= 85; } for (size_t j = 0; j <= k; j++) put((u8)c[j]); }
}

// Append one deflate-stream record to the side data.
inline void put_rec(std::vector<u8>& v, const DefRec& r) {
    put_varint(v, r.gap); put_varint(v, r.rawLen); v.push_back((u8)(r.wrap | (r.pf << 4))); if (r.wrap == 1 || r.wrap == 3) { v.push_back(r.zh0); v.push_back(r.zh1); } if (r.wrap == 3) { put_varint(v, r.a85W); v.push_back(r.a85F); }
    v.push_back((u8)(r.level | (r.memLevel << 4))); v.push_back((u8)(r.wbits | (r.strategy << 4)));
    if (r.strategy == 5) { put_varint(v, r.recipe.size()); v.insert(v.end(), r.recipe.begin(), r.recipe.end()); } // v18.39 anyflate recipe
    if (r.strategy == 4) { std::vector<std::pair<u32, u64>> runs; for (u32 l : r.sb) { if (!runs.empty() && runs.back().first == l) runs.back().second++; else runs.push_back({l, 1}); } put_varint(v, runs.size()); for (auto& q : runs) { put_varint(v, q.first); put_varint(v, q.second); } }
    if (r.pf) { put_varint(v, r.pstride); v.push_back(r.pbpp); put_varint(v, r.prows); v.insert(v.end(), r.filt.begin(), r.filt.end()); }
    put_varint(v, r.partLen.size() + 1); for (size_t i = 0; i < r.partLen.size(); i++) { put_varint(v, r.partLen[i]); put_varint(v, r.joinLen[i]); }
}
// Read a varint from [p, e).
inline bool get_varint_mem(const u8*& p, const u8* e, u64& v) { v = 0; int sh = 0; for (;;) { if (p >= e || sh > 56) return false; u8 c = *p++; v |= (u64)(c & 127) << sh; if (!(c & 128)) return true; sh += 7; } }
// Parse `count` deflate-stream records from the side data.
inline bool parse_recs(const std::vector<u8>& t, u64 count, std::vector<DefRec>& recs) {
    const u8* p = t.data(); const u8* e = p + t.size(); recs.clear(); if (count > kMaxRecs) return false;
    for (u64 i = 0; i < count; i++) {
        DefRec r; u64 np = 0;
        if (!get_varint_mem(p, e, r.gap) || !get_varint_mem(p, e, r.rawLen) || p >= e) return false;
        r.wrap = *p++; r.pf = r.wrap >> 4; r.wrap &= 15; if (r.wrap > 3 || r.pf > 1) return false;
        if (r.wrap == 1 || r.wrap == 3) { if (e - p < 2) return false; r.zh0 = *p++; r.zh1 = *p++; }
        if (r.wrap == 3) { u64 w = 0; if (!get_varint_mem(p, e, w) || w > 65535 || p >= e) return false; r.a85W = (u16)w; r.a85F = *p++; if (r.a85F > 3) return false; }
        if (e - p < 2) return false;
        u8 lm = *p++; u8 wsb = *p++; r.level = lm & 15; r.memLevel = lm >> 4; r.wbits = wsb & 15; r.strategy = wsb >> 4;
        if (r.level < 1 || r.level > 9 || r.memLevel < 1 || r.memLevel > 9 || r.wbits < 9 || r.wbits > 15 || r.strategy > 5 || r.rawLen > kMaxRaw) return false;
        if (r.strategy == 5) { u64 rl = 0; if (!get_varint_mem(p, e, rl) || rl < 3 || rl > (u64)(e - p) || rl > ((u64)64 << 20)) return false; r.recipe.assign(p, p + rl); p += rl; }
        if (r.strategy == 4) {
            u64 nr = 0; if (!get_varint_mem(p, e, nr) || nr < 1 || nr > ((u64)1 << 20)) return false;
            for (u64 k = 0; k < nr; k++) { u64 l, c; if (!get_varint_mem(p, e, l) || !get_varint_mem(p, e, c) || l > 65535 || c < 1 || r.sb.size() + c > ((u64)1 << 20)) return false; r.sb.insert(r.sb.end(), (size_t)c, (u32)l); }
        }
        if (r.pf) {
            if (!get_varint_mem(p, e, r.pstride) || p >= e) return false;
            r.pbpp = *p++; if (!get_varint_mem(p, e, r.prows)) return false;
            if (r.pstride < 1 || r.pstride > ((u64)1 << 26) || r.prows < 1 || r.pbpp < 1 || r.pbpp > 8 || r.prows > kMaxRaw || r.pstride * r.prows != r.rawLen || (u64)(e - p) < r.prows) return false;
            r.filt.assign(p, p + r.prows); p += r.prows; for (u8 ft : r.filt) if (ft > 4) return false;
        }
        if (!get_varint_mem(p, e, np) || np < 1 || np > 100000) return false;
        for (u64 k = 0; k + 1 < np; k++) { u64 a, b; if (!get_varint_mem(p, e, a) || !get_varint_mem(p, e, b) || b > 4096) return false; r.partLen.push_back(a); r.joinLen.push_back(b); }
        recs.push_back(std::move(r));
    }
    return p == e;
}
// Read a 32-bit big-endian value.
inline u32 be32(const u8* p) { return ((u32)p[0] << 24) | ((u32)p[1] << 16) | ((u32)p[2] << 8) | p[3]; }
// Read a 16-bit little-endian value.
inline u32 le16(const u8* p) { return (u32)p[0] | ((u32)p[1] << 8); }

// Scans d[0..n), writes the transformed stream to xf. Returns 1 = at least one stream replaced, 0 = nothing found, -1 = cancelled.
inline int transform(const u8* d, size_t n, FILE* xf, std::vector<DefRec>& recs, u64& xTotal, PngInfo& pi, const std::function<bool(double)>& prog) {
    recs.clear(); xTotal = 0; pi = PngInfo(); Memo memo; size_t pos = 0; std::vector<u8> raw, cat; bool giveUp = false;
    auto put = [&](const u8* p, size_t k) { if (k && std::fwrite(p, 1, k, xf) != k) throw Failure{Status::DiskFull, "cannot write the temporary file (disk full?)"}; xTotal += k; };
    u16 a85W = 0; u8 a85F = 0; std::vector<u8> a85bin, a85chk;                         // v18.39: ASCII85-wrapped PDF streams
    std::vector<u8> pix; DefRec png; bool pngPix = true;                                      // png.pf != 0: pixel form of the current PNG stream
    auto accept = [&](size_t start, size_t end, const Params& P, int wrap, const u8* zh, const std::vector<std::pair<size_t, size_t>>* parts) {
        const std::vector<u8>& body = png.pf ? pix : raw;
        DefRec r; r.gap = start - pos; r.rawLen = body.size(); if (png.pf) { r.pf = 1; r.pstride = png.pstride; r.pbpp = png.pbpp; r.prows = png.prows; r.filt = png.filt; } r.wrap = (u8)wrap; if (wrap == 1 || wrap == 3) { r.zh0 = zh[0]; r.zh1 = zh[1]; } if (wrap == 3) { r.a85W = a85W; r.a85F = a85F; }
        r.level = (u8)P.level; r.memLevel = (u8)P.memLevel; r.wbits = (u8)P.wbits; r.strategy = (u8)P.strategy; r.sb = P.sb; r.recipe = P.recipe;
        if (png.pf && !pi.stride) { pi.stride = (int)png.pstride; pi.bpp = png.pbpp; pi.pix = pngPix; pi.phase = xTotal + (start - pos); }
        put(d + pos, start - pos); put(body.data(), body.size());
        if (parts) { size_t total = 0; for (auto& q : *parts) total += q.second - q.first; (void)total;
            for (size_t i = 0; i + 1 < parts->size(); i++) { r.partLen.push_back((*parts)[i].second - (*parts)[i].first); size_t j = (*parts)[i + 1].first - (*parts)[i].second; r.joinLen.push_back(j); put(d + (*parts)[i].second, j); } }
        recs.push_back(std::move(r)); pos = end;
    };
    auto room = [&]() { return recs.size() < kMaxRecs && xTotal + raw.size() + n < kMaxX; };
    size_t nextProg = 0;
    auto tick = [&](size_t i) { if (i >= nextProg) { nextProg = i + ((size_t)4 << 20); if (prog && !prog((double)i / (double)n)) return false; } return true; };

    if (n >= 8 && std::memcmp(d, "\x89PNG\r\n\x1a\n", 8) == 0) {                         // PNG: the IDAT chunks hold one zlib stream
        size_t off = 8;
        while (off + 12 <= n && !giveUp) {
            u32 len = be32(d + off); bool isIdat = std::memcmp(d + off + 4, "IDAT", 4) == 0;
            if ((u64)off + 12 + len > n) break;
            if (!isIdat) { off += 12 + (size_t)len; continue; }
            std::vector<std::pair<size_t, size_t>> parts; cat.clear(); size_t o = off;
            while (o + 12 <= n && std::memcmp(d + o + 4, "IDAT", 4) == 0) {
                u32 l = be32(d + o); if ((u64)o + 12 + l > n) break;
                parts.push_back({o + 8, o + 8 + (size_t)l}); cat.insert(cat.end(), d + o + 8, d + o + 8 + l); o += 12 + (size_t)l;
            }
            off = o;
            if (!tick(off)) return -1;
            size_t regionLen = 0; Params P; bool parsed = false;
            if (probe(cat.data(), cat.size(), 1, raw, regionLen, P, memo, parsed, true) && regionLen == cat.size() && room()) {
                png = DefRec(); pix.clear();
                if (n >= 33 && be32(d + 8) == 13 && std::memcmp(d + 12, "IHDR", 4) == 0) {            // pixel form: undo the row filters (needs a plain, non-interlaced image)
                    u64 w = be32(d + 16), hh = be32(d + 20); int depth = d[24], ct = d[25], il = d[28];
                    int ch = ct == 0 ? 1 : ct == 2 ? 3 : ct == 3 ? 1 : ct == 4 ? 2 : ct == 6 ? 4 : 0;
                    if (ch && il == 0 && w > 0 && hh > 0 && w < ((u64)1 << 24) && hh < ((u64)1 << 24) && (depth == 1 || depth == 2 || depth == 4 || depth == 8 || depth == 16)) {
                        u64 bits = w * (u64)ch * (u64)depth, stride = (bits + 7) / 8; size_t bpp = std::max<size_t>(1, (size_t)(ch * depth / 8));
                        if (stride < ((u64)1 << 26) && hh * (stride + 1) == raw.size()) {
                            pix.resize((size_t)(hh * stride)); png.filt.resize((size_t)hh);
                            if (png_unfilter(raw.data(), (size_t)hh, (size_t)stride, bpp, pix.data(), png.filt.data())) {
                                // which form does the model like best?  A: filtered bytes   B: filtered bytes + row geometry   C: unfiltered pixels + row geometry
                                auto trial = [&](const u8* data, size_t L, int st, int bp, bool px = false) { Hint hn; hn.stride = st; hn.bpp = bp; hn.pix = px; std::vector<u8> o; Counters cn; encode_segment(data, L, 20, hn, o, cn); return std::min(o.size(), L); };
                                size_t rowsT = (size_t)std::min<u64>(hh, std::max<u64>(1, ((u64)(P3_FAST_TRIALS ? 64 : 768) << 10) / (stride + 1)));
                                size_t A = trial(raw.data(), rowsT * (size_t)(stride + 1), 0, 0), B = trial(raw.data(), rowsT * (size_t)(stride + 1), (int)stride + 1, (int)bpp), C = trial(pix.data(), rowsT * (size_t)stride, (int)stride, (int)bpp, true), D = trial(pix.data(), rowsT * (size_t)stride, (int)stride, (int)bpp, false);
                                if (!pi.stride) {
                                    size_t P = std::min(C, D);
                                    if (P + P / 50 < A && P <= B) { png.pf = 1; png.pstride = stride; png.pbpp = (u8)bpp; png.prows = hh; pngPix = C <= D; }
                                    else if (B + B / 50 < A) { pi.stride = (int)stride + 1; pi.bpp = (int)bpp; }
                                }
                            }
                        }
                    }
                }
                accept(parts.front().first, parts.back().second, P, 1, cat.data(), &parts);
                png = DefRec(); pix.clear();
            }
        }
    } else {
        size_t i = 0;
        // Scan the file for deflate streams: PDF ASCII85 streams, ZIP members, gzip members and zlib streams.
        while (i + 8 < n && !giveUp) {
            if (!tick(i)) return -1;
            u8 b = d[i]; size_t regionLen = 0; Params P; bool parsed = false; int wrap = -1; size_t bodyOff = i;
            if (b == 's' && i + 8 < n && std::memcmp(d + i, "stream", 6) == 0 && (d[i + 6] == '\n' || (d[i + 6] == '\r' && d[i + 7] == '\n'))) {   // v18.39: PDF stream with ASCII85 text
                size_t s = i + (d[i + 6] == '\r' ? 8 : 7), k = s, lineW = 0, firstEol = 0; bool crlf = false, zs = false;
                while (k < n && ((d[k] >= '!' && d[k] <= 'u') || d[k] == 'z' || d[k] == '\n' || d[k] == '\r')) {
                    if (d[k] == 'z') zs = true;
                    if (d[k] == '\n' || d[k] == '\r') { if (!firstEol) { firstEol = k; lineW = k - s; crlf = d[k] == '\r'; } }
                    k++;
                }
                if (k + 1 < n && d[k] == '~' && d[k + 1] == '>' && k - s >= 64 && lineW < 65536 && a85_decode(d + s, k - s, a85bin) && a85bin.size() >= 16 && zlib_header_ok(a85bin.data())) {
                    u16 W = (u16)(firstEol ? lineW : 0); u8 F = (u8)((crlf ? 1 : 0) | (zs ? 2 : 0));
                    a85_encode(a85bin.data(), a85bin.size(), W, F, a85chk);
                    bool same = a85chk.size() == k - s && std::memcmp(a85chk.data(), d + s, k - s) == 0;
                    if (!same && !zs) { F |= 2; a85_encode(a85bin.data(), a85bin.size(), W, F, a85chk); same = a85chk.size() == k - s && std::memcmp(a85chk.data(), d + s, k - s) == 0; }
                    size_t rl = 0; Params P2; bool parsed2 = false;
                    if (same && probe(a85bin.data(), a85bin.size(), 1, raw, rl, P2, memo, parsed2) && rl == a85bin.size() && room()) {
                        a85W = W; a85F = F; accept(s, k + 2, P2, 3, a85bin.data(), nullptr); memo.fails = 0; memo.hits++; i = k + 2; continue;
                    }
                }
                i += 6; continue;
            }
            // ZIP local file header with a deflate member.
            if (b == 'P' && d[i + 1] == 'K' && d[i + 2] == 3 && d[i + 3] == 4 && i + 30 <= n) {
                u32 flags = le16(d + i + 6), method = le16(d + i + 8), nl = le16(d + i + 26), el = le16(d + i + 28);
                if (method == 8 && !(flags & 1) && i + 30 + nl + el < n) { wrap = 0; bodyOff = i + 30 + nl + el; }
                else { i += 4; continue; }
            } else if (b == 0x1f && d[i + 1] == 0x8b && d[i + 2] == 8) {   // gzip member: skip the optional header fields to reach the deflate data.
                u32 fl = d[i + 3]; size_t q = i + 10;
                if (fl & 4) { if (q + 2 > n) { i++; continue; } q += 2 + le16(d + q); }
                if (fl & 8) { while (q < n && d[q]) q++; q++; }
                if (fl & 16) { while (q < n && d[q]) q++; q++; }
                if (fl & 2) q += 2;
                if (q >= n) { i++; continue; }
                wrap = 2; bodyOff = q;
            } else if ((b & 15) == 8 && (b >> 4) <= 7 && zlib_header_ok(d + i)) { wrap = 1; bodyOff = i; }   // Bare zlib stream.
            else { i++; continue; }
            // Try the stream: accepted only when it can be rebuilt exactly; give up after many failures with no success.
            bool ok = probe(d + bodyOff, n - bodyOff, wrap, raw, regionLen, P, memo, parsed);
            if (ok && room()) { accept(bodyOff, bodyOff + regionLen, P, wrap, d + bodyOff, nullptr); memo.fails = 0; memo.hits++; i = bodyOff + regionLen; }
            else if (parsed) { if (regionLen >= 256 && !memo.hits && ++memo.fails >= 24) giveUp = true; i = bodyOff + regionLen; }
            else i = (wrap == 0 || wrap == 2) ? i + 4 : i + 1;
        }
    }
    if (recs.empty()) return 0;
    put(d + pos, n - pos);
    return 1;
}

// Rebuilds the original file from the transformed stream. emit() receives the output in order.
inline void rebuild(FILE* xin, u64 xTotal, const std::vector<DefRec>& recs, const std::function<void(const u8*, size_t)>& emit) {
    u64 consumed = 0; std::vector<u8> raw, body, buf((size_t)1 << 20);
    auto rd = [&](u8* p, size_t k) { if (k && std::fread(p, 1, k, xin) != k) throw Failure{Status::Corrupt, "file is truncated or damaged"}; consumed += k; };
    auto copy = [&](u64 k) { while (k) { size_t c = (size_t)std::min<u64>(k, buf.size()); rd(buf.data(), c); emit(buf.data(), c); k -= c; } };
    for (const DefRec& r : recs) {
        if (consumed + r.gap + r.rawLen > xTotal) throw Failure{Status::Corrupt, "file is damaged (stream table)"};
        copy(r.gap);
        raw.resize((size_t)r.rawLen); rd(raw.data(), raw.size());
        if (r.pf) { std::vector<u8> fl((size_t)(r.prows * (r.pstride + 1))); png_refilter(raw.data(), (size_t)r.prows, (size_t)r.pstride, r.pbpp, r.filt.data(), fl.data()); raw.swap(fl); }
        u64 joinTotal = 0; for (u64 j : r.joinLen) joinTotal += j;
        if (consumed + joinTotal > xTotal) throw Failure{Status::Corrupt, "file is damaged (stream table)"};
        std::vector<u8> joins((size_t)joinTotal); rd(joins.data(), joins.size());
        body.clear();
        if (r.wrap == 1 || r.wrap == 3) { body.push_back(r.zh0); body.push_back(r.zh1); }
        if (r.strategy == 4) { if (!build_stored(raw.data(), raw.size(), r.sb, body)) throw Failure{Status::Corrupt, "file is damaged (stored blocks)"}; }
        else if (r.strategy == 5) { std::vector<u8> ab; if (!anyflate::rebuild(raw.data(), raw.size(), r.recipe.data(), r.recipe.size(), ab)) throw Failure{Status::Corrupt, "file is damaged (deflate recipe)"}; body.insert(body.end(), ab.begin(), ab.end()); }
        else if (!deflate_exact(raw.data(), raw.size(), r.level, r.memLevel, r.wbits, r.strategy, nullptr, 0, &body)) throw Failure{Status::Corrupt, "file is damaged (stream parameters)"};
        if (r.wrap == 1 || r.wrap == 3) { u32 a = adler32(raw.data(), raw.size()); for (int s = 24; s >= 0; s -= 8) body.push_back((u8)(a >> s)); }
        if (r.wrap == 3) { std::vector<u8> txt; a85_encode(body.data(), body.size(), r.a85W, r.a85F, txt); txt.push_back('~'); txt.push_back('>'); body.swap(txt); }
        if (r.wrap == 2) { u32 c = crc32(raw.data(), raw.size()), l = (u32)raw.size(); for (int s = 0; s < 32; s += 8) body.push_back((u8)(c >> s)); for (int s = 0; s < 32; s += 8) body.push_back((u8)(l >> s)); }
        size_t at = 0, jat = 0;
        for (size_t k = 0; k < r.partLen.size(); k++) {
            if (r.partLen[k] > body.size() - at) throw Failure{Status::Corrupt, "file is damaged (stream split)"};
            emit(body.data() + at, (size_t)r.partLen[k]); at += (size_t)r.partLen[k];
            emit(joins.data() + jat, (size_t)r.joinLen[k]); jat += (size_t)r.joinLen[k];
        }
        emit(body.data() + at, body.size() - at);
    }
    if (consumed > xTotal) throw Failure{Status::Corrupt, "file is damaged"};
    copy(xTotal - consumed);
}
}  // namespace zl

// Model hints (audio region, image stride, executable filter ...) for the segment at segStart.
inline Hint make_hint(const Header& h, u64 segStart, size_t L, int audioCode) {
    Hint t; t.stride = h.stride; t.bpp = h.bpp;
    if (h.defl && h.dStride) {                                                // PNG pixels
        t.stride = h.dStride; t.bpp = h.dBpp;
        if (h.dPix) { t.pix = true; u64 bp = (u64)h.dBpp; t.phase = (int)((segStart % bp + bp - h.dPhase % bp) % bp); }
    }
    if (h.grid.on()) { t.stride = h.grid.stride; t.bpp = h.grid.width; }
    if (h.audio.on() && audioCode > 0) {
        size_t ts, te; audio_region(h.audio, segStart, L, ts, te);
        if (te > ts) { t.ats = ts; t.ate = te; t.channels = h.audio.channels; t.width = h.audio.width; }
    }
    return t;
}
// Delete a file, ignoring errors.
inline void remove_quiet(const fs::path& p) { std::error_code ec; fs::remove(p, ec); }
// v18.48.1: rename a finished temporary file to its final name, retrying for up to ~3 s while another program holds
// it open. On Windows, antivirus scanners (Defender), search indexing and OneDrive / Dropbox often open a file for a
// moment right after it is written, and the rename then fails with "access denied" or "being used by another
// process". Other errors (missing folder, bad name) are not retried.
inline void rename_retry(const fs::path& from, const fs::path& to, std::error_code& ec) {
    for (int attempt = 0; ; attempt++) {
        ec.clear();
        fs::rename(from, to, ec);
        if (!ec) return;
        const int v = ec.value();
        const bool busy = ec == std::errc::permission_denied || ec == std::errc::device_or_resource_busy ||
                          ec == std::errc::text_file_busy
#ifdef _WIN32
                          || v == 5 /*ERROR_ACCESS_DENIED*/ || v == 32 /*ERROR_SHARING_VIOLATION*/ || v == 33 /*ERROR_LOCK_VIOLATION*/
#endif
                          ;
        (void)v;
        if (!busy || attempt >= 30) return;
        std::this_thread::sleep_for(std::chrono::milliseconds(attempt < 10 ? 50 : 120));
    }
}
struct TmpGuard { fs::path p; ~TmpGuard() { if (!p.empty()) { std::error_code ec; fs::remove(p, ec); } } };
// A failed Result with a message.
inline Result fail(Status s, const std::string& m) { Result r; r.status = s; r.message = m; return r; }

// shared state of one parallel run
struct Shared {
    sys::Mutex m; sys::CondVar cv;
    u64 nextWrite = 0; unsigned alive = 0; bool failed = false; Status st = Status::Ok; std::string msg;
    std::atomic<u64> nextSeg{0}; Counters cn; bool userCancel = false;
    // Record the first error of a parallel run; later errors are ignored.
    void error(Status s, const std::string& text) { sys::Lock l(m); if (!failed) { failed = true; st = s; msg = text; } cn.cancel = true; cv.notify_all(); }
};
// Memory per worker: ~24 MB (fast), ~64 MB (20-bit), ~120 MB (21-bit), ~200 MB (22-bit).
constexpr u64 kFixedBytes = (u64)32 << 20;   // v18.45: buffers outside the worker models (segment queue, I/O, header)
constexpr u64 kCopyRecBytes = 64;           // v18.45: memory per copy record (match + literal run + table bytes), compress and restore
// Memory one worker needs for the given segment size.
inline u64 per_thread_bytes(int tbMax) {
    if (tbMax == 1) return (u64)24 << 20;
    if (tbMax == 2) return (u64)96 << 20;          // Balanced: 8 MB segment + chain table + streams
    if (tbMax <= 20) return (u64)64 << 20;
    if (tbMax == 21) return (u64)120 << 20;
    return (u64)200 << 20;
}
// Worker count for this job: requested threads, segment count and the memory limit.
inline unsigned pick_threads(const Options& o, u64 segments, int tbMax) {
    unsigned t = o.threads ? o.threads : std::min(sys::hardware_threads(), 16u);
    u64 budget = o.memoryBudget ? o.memoryBudget : ((u64)2 << 30);
    u64 cap = budget / per_thread_bytes(tbMax); t = (unsigned)std::min<u64>(t, std::max<u64>(1, cap));
    if (t > segments) t = (unsigned)std::max<u64>(1, segments);
    return std::max(1u, t);
}
// compression: cache-aware table sizing to prevent DRAM-channel thrashing at high thread counts
inline void plan(const Options& o, u64 segments, unsigned& threads, int& tbMax) {
    unsigned want = o.threads ? o.threads : std::min(sys::hardware_threads(), 16u);
    if (want > segments) want = (unsigned)std::max<u64>(1, segments);
    u64 budget = o.memoryBudget ? o.memoryBudget : ((u64)2 << 30);
    if (o.balanced) { tbMax = 2; threads = (unsigned)std::min<u64>(want, std::max<u64>(1, budget / per_thread_bytes(2))); return; }
    if (o.fast) { tbMax = 1; threads = (unsigned)std::min<u64>(want, std::max<u64>(1, budget / per_thread_bytes(1))); return; }
    int idealTb = (want >= 8) ? 20 : ((want >= 4) ? 21 : 22);
    for (int tb = idealTb; tb >= 19; tb--) {
        if ((u64)want * per_thread_bytes(tb) <= budget) { threads = want; tbMax = tb; return; }
    }
    tbMax = 20; threads = (unsigned)std::min<u64>(want, std::max<u64>(1, budget / per_thread_bytes(20)));
}
// runs `worker` on n threads and polls progress on the calling thread until all are done
inline void run_workers(Shared& sh, unsigned n, u64 total, const std::function<void()>& worker, const ProgressFn& progress) {
    std::vector<std::unique_ptr<sys::Thread>> th;
    { sys::Lock l(sh.m); sh.alive = n; }
    for (unsigned i = 0; i < n; i++) {
        th.emplace_back(new sys::Thread());
        bool ok = th.back()->start([&sh, &worker] {
            try { worker(); } catch (const Cancelled&) {} catch (const Failure& f) { sh.error(f.status, f.msg); }
            catch (const std::bad_alloc&) { sh.error(Status::OutOfMemory, "not enough memory"); }
            catch (const std::exception& e) { sh.error(Status::IoError, e.what()); }
            sys::Lock l(sh.m); sh.alive--; sh.cv.notify_all();
        });
        if (!ok) { sys::Lock l(sh.m); sh.alive--; if (i == 0) { sh.failed = true; sh.st = Status::OutOfMemory; sh.msg = "cannot start worker threads"; } }
    }
    for (;;) {
        { sys::Lock l(sh.m); if (sh.alive == 0) break; sh.cv.wait_ms(sh.m, 100); }
        double f = total ? (double)sh.cn.done.load() / (double)total : 1.0;
        if (progress && !progress(f > 1.0 ? 1.0 : f, sh.cn.out.load())) { sys::Lock l(sh.m); sh.userCancel = true; sh.cn.cancel = true; sh.cv.notify_all(); }
    }
    for (auto& t : th) t->join();
}

}  // namespace detail

namespace detail {
// Encoder-side choice for one segment: 0 = plain bytes, 1..3 = audio presets 0..2. Trial-codes a sample of the
// PCM region each way (about 128 KB each) and keeps the smallest. Decoding never needs to repeat this.
inline int choose_audio_code(const Header& h, const u8* seg, size_t L, u64 segStart, int tbMax) {
    size_t ts, te; audio_region(h.audio, segStart, L, ts, te);
    if (te <= ts) return 0;
    size_t frame = (size_t)h.audio.frame(), span = te - ts, want = std::min<size_t>(span, (size_t)(P3_FAST_TRIALS ? 32 : 128) << 10);
    want -= want % frame; if (want < frame * 256) return 0;
    size_t from = ts + ((span - want) / 2 / frame) * frame;           // sample from the middle of the region
    if (tbMax == 2) return (h.audio.width == 2 && (h.audio.channels == 1 || h.audio.channels == 2)) ? 1 : 0;   // Balanced: LiteAudio inside the segment codec
    if (tbMax == 1) { // Fast: entropy estimate
        // Fast mode: pick best LMS preset via split-byte order-0 entropy (< 0.3 ms instead of 4 full encodes)
        const size_t w = (size_t)h.audio.width, chs = (size_t)h.audio.channels, nSamp = want / w;
        auto splitEnt = [&](const u8* buf) {
            double total = 0.0;
            std::vector<u32> hiAcc(nSamp, 0);
            for (int b = (int)w - 1; b >= 0; b--) {
                u32 c[16][256] = {}; u32 ct[16] = {}; u32 avg[8] = {};
                for (size_t k = 0; k < nSamp; k++) {
                    size_t ch = k % chs;
                    u8 v = buf[k * w + (size_t)b];
                    u32 bl = fast::fast_bitlen(avg[ch] >> 4);
                    u32 cx;
                    if (b == (int)w - 1) cx = std::min<u32>(15u, bl * 2u + (avg[ch] >= 16u ? 1u : 0u));
                    else { u32 hi = hiAcc[k]; cx = (hi == 0) ? std::min<u32>(11u, bl) : (hi == 1 ? 12u : (hi == 2 ? 13u : (hi < 8 ? 14u : 15u))); }
                    c[cx][v]++; ct[cx]++;
                    u32 curMag = (hiAcc[k] << 8) | (u32)v;
                    hiAcc[k] = curMag;
                    avg[ch] = (avg[ch] * 3u + (curMag << 4) + 2u) >> 2;
                }
                u64 bits = 0;   // Q16, integer
                for (int cx = 0; cx < 16; cx++) if (ct[cx]) bits += p3turbo::entropy_q16(c[cx], 256, ct[cx]) * ct[cx];
                total += (double)(bits / (u64)nSamp) / 65536.0; // exact conversion
            }
            return total;
        };
        const double plainE = splitEnt(seg + from);
        double bestE = plainE; int code = 0;
        std::vector<u8> work(want);
        for (int p = 0; p < 3; p++) {
            std::memcpy(work.data(), seg + from, want);
            AudioCodec(h.audio.channels, h.audio.width, p).forward(work.data(), want / frame);
            double e = splitEnt(work.data());
            if (e < bestE) { bestE = e; code = p + 1; }
        }
        if (bestE + 0.12 >= plainE) code = 0;
        return code;
    }
    std::vector<u8> work(seg + from, seg + from + want), out; Counters dummy;
    Hint none; encode_segment(work.data(), want, tbMax, none, out, dummy); const size_t plain = out.size();
    size_t best = (size_t)-1; int code = 0;
    for (int p = 0; p < 3; p++) {
        std::memcpy(work.data(), seg + from, want);
        AudioCodec(h.audio.channels, h.audio.width, p).forward(work.data(), want / frame);
        Hint hint; hint.ats = 0; hint.ate = want; hint.channels = h.audio.channels; hint.width = h.audio.width;
        encode_segment(work.data(), want, tbMax, hint, out, dummy);
        if (out.size() < best) { best = out.size(); code = p + 1; }
    }
    if (best + best / 64 >= plain) code = 0;          // plain bytes unless audio mode is clearly (1.5%) better
    return code;
}

// Headerless data: looks for (a) 16-bit PCM audio, (b) a record / image-row size, (c) a grid transform (word differences or
// gradient residuals). Cheap statistics on a 2 MB sample decide which candidates are worth a trial; each is trial-coded on a
// 256 KB slice against plain coding. If several beat plain, the finalists are re-tested head-to-head on a larger slice.
// Fast contiguous-strip SAD helper (AVX2 _mm256_sad_epu8 when available, auto-vectorized scalar fallback)
inline u64 sad_strip(const u8* a, const u8* b, size_t len) {
    u64 acc = 0;
    size_t i = 0;
#if P3_AVX2_MIXER
    __m256i vsum = _mm256_setzero_si256();
    for (; i + 32 <= len; i += 32) {
        __m256i va = _mm256_loadu_si256((const __m256i*)(a + i));
        __m256i vb = _mm256_loadu_si256((const __m256i*)(b + i));
        vsum = _mm256_add_epi64(vsum, _mm256_sad_epu8(va, vb));
    }
    alignas(32) u64 tmp[4];
    _mm256_store_si256((__m256i*)tmp, vsum);
    acc += tmp[0] + tmp[1] + tmp[2] + tmp[3];
#endif
    for (; i < len; i++) {
        int dv = (int)a[i] - (int)b[i];
        acc += (u64)(dv < 0 ? -dv : dv);
    }
    return acc;
}

// Detect audio, fixed-size records, image rows and executables in the file and fill the header.
inline void detect_structure(const fs::path& src, u64 n, Header& h, bool execOnly = false, int kTb = 22) {
    if (n < ((u64)512 << 10)) return;
    const size_t S = (size_t)std::min<u64>(n, (u64)2 << 20);
    std::vector<u8> smp(S); const u64 from = ((n - S) / 2) & ~(u64)7;
    { File f; if (!f.open(src, "rb") || seek64(f.f, from) != 0 || std::fread(smp.data(), 1, S, f.f) != S) return; }

    // Fast early-out for encrypted / already-compressed noise (order-0 & delta-1 entropy both near 8.0)
    if (!execOnly && S >= 32768) {
        const u8* q = smp.data() + (S / 2 - 16384);
        double h0 = block_entropy(q, 32768);
        if (h0 > 7.93) {
            u32 dc[256] = {};
            for (size_t i = 1; i < 32768; i++) dc[(u8)(q[i] - q[i - 1])]++;
            if (p3turbo::entropy_bits(dc, 256, 32767) > 7.93) return;
        }
    }

    // Reuse a single Model across all trial encodes (avoids repeated 20+ MB calloc/free churn)
    const int trialTb = (kTb == 1) ? 1 : std::min(kTb, 18);
    std::unique_ptr<Model> trialModel;
    if (trialTb != 1) trialModel.reset(new Model());

    struct Cand { int kind = -1; Audio a; int stride = 0, bpp = 0; Grid g; int ek = 0; size_t sz = (size_t)-1; };   // kind: 0 audio, 1 stride hint, 2 grid, 3 executable filter
    auto build = [&](const Cand& c, size_t off, size_t len, std::vector<u8>& data, Hint& hint) {
        data.assign(smp.begin() + off, smp.begin() + off + len); hint = Hint();
        if (c.kind == 0) {
            size_t frame = (size_t)c.a.frame(), usable = (len / frame) * frame; data.resize(usable);
            AudioCodec(c.a.channels, 2, 1).forward(data.data(), usable / frame);
            hint.ats = 0; hint.ate = usable; hint.channels = c.a.channels; hint.width = 2;
        } else if (c.kind == 1) { hint.stride = c.stride; hint.bpp = c.bpp; }
        else if (c.kind == 3) { exec_filter(data.data(), len, from + off, c.ek, true); }
        else {
            size_t ts, te; if (grid_region(c.g, from + off, len, ts, te)) GridCodec(c.g).forward(data.data() + ts, te - ts);
            hint.stride = c.g.stride; hint.bpp = c.g.width;
        }
    };
    auto trialOf = [&](const Cand& c, size_t off, size_t len) {
        std::vector<u8> d, o; Hint hint; Counters dummy; build(c, off, len, d, hint);
        encode_segment(d.data(), d.size(), trialTb, hint, o, dummy, trialModel.get()); return o.size();
    };
    const size_t T = std::min<size_t>(S, (size_t)(P3_FAST_TRIALS ? 32 : 256) << 10), tOff = ((S - T) / 2) & ~(size_t)7;
    Cand plainC; plainC.kind = 1;                                  // stride 0 / bpp 0 == plain
    size_t plain = 0; bool havePlain = false;
    auto plainSize = [&]() { if (!havePlain) { plain = trialOf(plainC, tOff, T); havePlain = true; } return plain; };
    Cand bestAudio, bestStr, bestGrid, bestExec;                    // best of each kind (vs plain, 2% margin)

    // (a) headerless 16-bit PCM, mono or stereo: samples must be much smoother than they are large
    for (int ch = 1; ch <= (execOnly ? 0 : 2); ch++) {
        size_t fb = (size_t)(2 * ch), frames = std::min<size_t>(S / fb, 40000) - 1; double d = 0, a = 0;
        for (size_t t = 1; t <= frames; t++) {
            int cur = (int)(i16)(smp[t * fb] | (smp[t * fb + 1] << 8)), prv = (int)(i16)(smp[(t - 1) * fb] | (smp[(t - 1) * fb + 1] << 8));
            d += std::abs(cur - prv); a += std::abs(cur);
        }
        if (a > 0 && d / a < 0.8) {
            Cand c; c.kind = 0; c.a.dataOff = 0; c.a.dataLen = n; c.a.channels = ch; c.a.width = 2;
            c.sz = trialOf(c, tOff, T); size_t ref = plainSize();
            if (c.sz + c.sz / 32 < ref && c.sz < bestAudio.sz) bestAudio = c;
        }
    }
    // (d) executable code: 8 stripes of 64 KB spread over the whole file (code is rarely in the middle); the stripe with the most
    //     branch instructions (x86 E8/E9, ARM64 BL, ARM32 BL) is trial-coded with and without the filter
    {
        const size_t SS = (size_t)(P3_FAST_TRIALS ? 48 : 256) << 10; const int ns = (int)std::min<u64>(8, n / SS);
        size_t bestHits[4] = {0, 0, 0, 0}; u64 bestOff[4] = {0, 0, 0, 0};
        File f2; std::vector<u8> st(SS);
        if (ns >= 1 && f2.open(src, "rb")) {
            for (int k = 0; k < ns; k++) {
                u64 off = (ns == 1 ? 0 : (u64)k * (n - SS) / (u64)(ns - 1)) & ~(u64)7;
                if (seek64(f2.f, off) != 0 || std::fread(st.data(), 1, SS, f2.f) != SS) break;
                size_t x86 = 0, a64 = 0, a32 = 0;
                for (size_t i = 0; i + 5 <= SS; i++) if ((st[i] == 0xE8 || st[i] == 0xE9) && (st[i + 4] == 0 || st[i + 4] == 0xFF)) x86++;
                for (size_t i = 0; i + 4 <= SS; i += 4) { if ((st[i + 3] >> 2) == 0x25) a64++; if (st[i + 3] == 0xEB) a32++; }
                size_t hs[4] = {0, x86, a64, a32};
                for (int q = 1; q <= 3; q++) if (hs[q] > bestHits[q]) { bestHits[q] = hs[q]; bestOff[q] = off; }
            }
            for (int q = 1; q <= 3; q++) {
                if (bestHits[q] < SS / 2500) continue;                            // ~100 hits per stripe
                if (seek64(f2.f, bestOff[q]) != 0 || std::fread(st.data(), 1, SS, f2.f) != SS) break;
                std::vector<u8> o1, o2, w = st; Counters dummy; Hint none;
                encode_segment(st.data(), SS, trialTb, none, o1, dummy, trialModel.get());
                exec_filter(w.data(), SS, bestOff[q], q, true);
                encode_segment(w.data(), SS, trialTb, none, o2, dummy, trialModel.get());
                if (o2.size() + o2.size() / 66 < o1.size() && o2.size() < bestExec.sz) { bestExec = Cand(); bestExec.kind = 3; bestExec.ek = q; bestExec.sz = o2.size(); }
            }
        }
    }
    if (execOnly) { if (bestExec.kind >= 0) h.exec = bestExec.ek; return; }

    // (b) record length / image row length: contiguous-strip SIMD SAD across 16 x 128-byte strips (2048 B total)
    //     Replaces 147M scattered scalar lookups with cache-friendly SIMD strips (~40-80x faster).
    const size_t maxLag = std::min<size_t>(S / 4, 49152), minLag = 8;
    const size_t kStripLen = 128, kStrips = 16;
    std::vector<double> sad(maxLag + 1, 0.0);
    if (S > maxLag + kStripLen * 2) {
        size_t first = maxLag, avail = S - first - kStripLen;
        size_t stepS = std::max<size_t>(kStripLen, avail / kStrips);
        size_t sOff[kStrips]; size_t nStrips = 0;
        for (size_t i = first; i + kStripLen <= S && nStrips < kStrips; i += stepS) sOff[nStrips++] = i;
        const double invN = 1.0 / (double)(nStrips * kStripLen);
        const u8* base = smp.data();
        for (size_t L = 1; L <= maxLag; L++) {
            u64 acc = 0;
            for (size_t s = 0; s < nStrips; s++) acc += sad_strip(base + sOff[s], base + sOff[s] - L, kStripLen);
            sad[L] = (double)acc * invN;
        }
    }
    std::vector<double> srt(sad.begin() + 1, sad.end()); std::nth_element(srt.begin(), srt.begin() + srt.size() / 2, srt.end());
    const double median = srt[srt.size() / 2];
    std::vector<size_t> cand;
    {
        std::vector<std::pair<double, size_t>> order;
        for (size_t L = minLag + 3; L + 3 <= maxLag; L++) {
            if (!(sad[L] < 0.8 * median)) continue;
            double nb = (sad[L - 3] + sad[L - 2] + sad[L + 2] + sad[L + 3]) / 4.0, prom = (nb - sad[L]) / (nb > 0 ? nb : 1.0);
            if (prom >= 0.03 && sad[L] <= sad[L - 1] && sad[L] <= sad[L + 1]) order.push_back({prom, L});
        }
        std::sort(order.begin(), order.end(), [](const std::pair<double, size_t>& x, const std::pair<double, size_t>& y) { return x.first != y.first ? x.first > y.first : x.second < y.second; });   // ties by lag: same order on every C++ library
        for (auto& pr : order) { size_t L = pr.second; bool tooClose = false; for (size_t c : cand) if ((L > c ? L - c : c - L) <= 4) tooClose = true; if (!tooClose) cand.push_back(L); if (cand.size() == 2) break; }
    }
    if (!cand.empty() && trialTb != 1) {
        int bppA = 1; double bs = sad[1]; for (int k = 2; k <= 4; k++) if (sad[k] < bs) { bs = sad[k]; bppA = k; }
        std::vector<int> bpps; bpps.push_back(bppA); if (bppA != 1) bpps.push_back(1);
        for (size_t L : cand) for (int bp : bpps) {
            Cand c; c.kind = 1; c.stride = (int)L; c.bpp = bp; c.sz = trialOf(c, tOff, T); size_t ref = plainSize();
            if (c.sz + c.sz / 50 < ref && c.sz < bestStr.sz) bestStr = c;
        }
    }
    // (c) grid transform, screened by order-0 entropy (top 2 configurations get a trial)
    {
        auto h0 = [](const u8* p, size_t len) { u32 c[256]; std::memset(c, 0, sizeof c); for (size_t i = 0; i < len; i++) c[p[i]]++; return p3turbo::entropy_bits(c, 256, len); };   // integer entropy (deterministic)
        std::vector<int> strides; for (size_t L : cand) strides.push_back((int)L); strides.push_back(2); strides.push_back(4);
        struct Cfg { Grid g; double ent; }; std::vector<Cfg> cfgs;
        for (int St : strides) for (int w : {1, 2, 4}) {
            if (St % w || St < w) continue;
            for (int mode = 0; mode < 2; mode++) {
                if (mode == 1 && St == w) continue;
                for (int zz = 0; zz < 2; zz++) {
                    Grid g; g.stride = St; g.width = w; g.mode = mode; g.zz = zz;
                    size_t ts, te; if (!grid_region(g, from + tOff, T, ts, te) || te - ts < (size_t)St * 8) continue;
                    std::vector<u8> w2(smp.begin() + tOff, smp.begin() + tOff + T); GridCodec(g).forward(w2.data() + ts, te - ts);
                    cfgs.push_back({g, h0(w2.data() + ts, te - ts)});
                }
            }
        }
        if (!cfgs.empty()) {
            double hPlain = h0(smp.data() + tOff, T);
            std::stable_sort(cfgs.begin(), cfgs.end(), [](const Cfg& a, const Cfg& b) { return a.ent < b.ent; });   // stable: ties keep generation order on every C++ library
            for (size_t i = 0; i < cfgs.size() && i < 2; i++) {
                if (cfgs[i].ent > 0.97 * hPlain) break;
                Cand c; c.kind = 2; c.g = cfgs[i].g; c.sz = trialOf(c, tOff, T); size_t ref = plainSize();
                if (c.sz + c.sz / 50 < ref && c.sz < bestGrid.sz) bestGrid = c;
            }
        }
    }
    std::vector<Cand> fin; if (bestAudio.kind >= 0) fin.push_back(bestAudio); if (bestStr.kind >= 0) fin.push_back(bestStr); if (bestGrid.kind >= 0) fin.push_back(bestGrid);
    if (bestExec.kind >= 0) { h.exec = bestExec.ek; return; }     // code files: the filter is chosen on its own stripes
    if (fin.empty()) return;
    size_t pick = 0;
    if (fin.size() > 1) {                                           // head-to-head on a larger slice
        const size_t big = std::min<size_t>(S, (size_t)(P3_FAST_TRIALS ? 96 : 768) << 10), bOff = ((S - big) / 2) & ~(size_t)7;
        size_t bestSz = (size_t)-1;
        for (size_t i = 0; i < fin.size(); i++) { size_t z = trialOf(fin[i], bOff, big); if (z < bestSz) { bestSz = z; pick = i; } }
    }
    const Cand& w = fin[pick];
    if (w.kind == 0) h.audio = w.a; else if (w.kind == 1) { h.stride = w.stride; h.bpp = w.bpp; } else if (w.kind == 3) h.exec = w.ek; else h.grid = w.g;
}
}  // namespace detail

// ------------------------------------------------------------------ public functions
// Compress src into <outDir>/<stem>.3p. The original name + extension are stored in the metadata.
// ------------------------------------------------------------------ v18.33 Turbo mode: speed-first LZ + Huffman (turbo3p.hpp)
// file := "3PTZ" ver(1) varint(nameLen) name checksum64(8, LE) turbo-stream
constexpr u8 kTurboMagic[4] = {'3', 'P', 'T', 'Z'};
// format 1: "3PTZ" 01 varint(nameLen) name checksum64 turbo-stream
// format 2: outer header (codec 2)  varint(nameLen) name checksum64 turbo-stream (with per-chunk checksums)
inline bool is_turbo_file(const fs::path& src) {
    detail::File f; u8 m[kOuterLen] = {0}; u8 codec = 0;
    if (!f.open(src, "rb")) return false;
    size_t got = std::fread(m, 1, kOuterLen, f.f);
    if (got >= 4 && std::memcmp(m, kTurboMagic, 4) == 0) return true;
    return got == kOuterLen && detail::check_outer(m, codec).empty() && (codec == kCodecTurbo || codec == 3);
}
namespace detail {
// v18.44 (TODO 16): long-range matching for Turbo. Turbo codes independent 1 MiB chunks, so its LZ never sees a repeat in
// an earlier chunk (and, through its small hash table, rarely one far back in the same chunk). An in-memory long-match
// finder runs first. Each chunk is then coded twice - as it is, and with its long repeats cut out and kept as copy
// records - and the smaller form is kept, so no chunk can get larger. Restore decodes all chunks in parallel, then fills
// in the copies chunk by chunk, in order. Wrapper (format 4 only; whole-file checksum64 always checked):
//   "P3D" 01 | varint total | per 1 MiB chunk:
//     u8 kind: 0 = plain | 1 = repeats cut out: varint records, records x (varint gap, varint len, varint dist), varint literal bytes
//     Turbo chunk body for the chunk (kind 0) or its literal bytes (kind 1; none if 0 bytes): u8 mode, varint length if mode 1/2, payload
//     u32 chunk checksum of the restored chunk (p3turbo::chunk_sum with the chunk index)
// In-memory long-match finder for Turbo (~1 ns per byte): gear rolling hash over a 64-byte window, content-defined anchors
// (1 in 64 positions, so both copies of a repeat share anchors), one table slot per bucket, matches verified and extended
// byte-exactly in both directions. Integer only, single pass: the result depends only on the data.
inline void turbo_long_matches(const u8* d, size_t n, size_t minLen, std::vector<Match>& out, u64& matched, size_t kNearDist = (size_t)1 << 16) {
    out.clear(); matched = 0; if (n < 2 * minLen || n >= ((size_t)1 << 32) - 1) return;   // u32 positions; larger files go without
    static const std::array<u64, 256> G = [] { std::array<u64, 256> g{}; u64 x = 0x35EEDull; for (auto& v : g) { x += 0x9E3779B97F4A7C15ull; u64 z = x; z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull; z = (z ^ (z >> 27)) * 0x94D049BB133111EBull; v = z ^ (z >> 31); } return g; }();
    int bits = 16; while (bits < 24 && ((size_t)1 << bits) < n / 48) bits++;
    std::vector<u32> tp((size_t)1 << bits, 0), tc((size_t)1 << bits, 0);   // position + 1 (n < 4 GiB here), check
    size_t litStart = 0; u64 h = 0, litCount = 0; size_t warm = 0;
    struct Region { size_t a, len; u64 cum; };                        // removed repeats; cum = bytes removed before a
    std::vector<Region> kept;
    for (size_t pos = 0; pos < n; pos++) {
        h = (h << 1) + G[d[pos]];
        if (++warm < 64 || (h >> 58) != 0) continue;
        const size_t p = pos + 1;                                   // anchor = end of the 64-byte window
        const size_t slot = (size_t)((h * 0x9E3779B97F4A7C15ull) >> (64 - bits)); const u32 chk = (u32)(h >> 16) | 1u;
        const size_t q = tp[slot]; const bool hit = q && tc[slot] == chk; tp[slot] = (u32)p; tc[slot] = chk;
        if (!hit || q >= p) continue;
        size_t bk = 0, maxb = std::min(p - litStart, q);
        while (bk + 8 <= maxb) { u64 a, b; std::memcpy(&a, d + p - 8 - bk, 8); std::memcpy(&b, d + q - 8 - bk, 8); if (a != b) break; bk += 8; }
        while (bk < maxb && d[p - 1 - bk] == d[q - 1 - bk]) bk++;
        size_t fw = 0, maxf = n - p;
        while (fw + 8 <= maxf) { u64 a, b; std::memcpy(&a, d + p + fw, 8); std::memcpy(&b, d + q + fw, 8); if (a != b) break; fw += 8; }
        while (fw < maxf && d[p + fw] == d[q + fw]) fw++;
        if (bk + fw < minLen) continue;
        const size_t start = p - bk, len = bk + fw, src0 = start - (p - q);
        {   // runs and other near-constant data cost Turbo's LZ almost nothing; taking them out only breaks its context
            u32 c[256] = {0}; const size_t m = std::min<size_t>(len, 1024); for (size_t k = 0; k < m; k++) c[d[start + k]]++;
            if (p3turbo::entropy_q16(c, 256, m) < 65536u) { pos = p + fw - 1; warm = 0; h = 0; continue; }   // < 1 bit per byte; skip the run (else zeros cost O(n^2))
        }
        // Keep only repeats Turbo cannot code itself: the source must lie in an earlier 1 MiB chunk of the literal stream
        // (or inside a removed repeat). Positions inside one chunk are left to Turbo's LZ, which codes them for less.
        const u64 litDest = litCount + (start - litStart);
        size_t lo = 0, hi = kept.size();                            // last kept region starting at or before src0
        while (lo < hi) { size_t mid = (lo + hi) / 2; if (kept[mid].a <= src0) lo = mid + 1; else hi = mid; }
        bool inRegion = lo && src0 < kept[lo - 1].a + kept[lo - 1].len;
        u64 before = lo ? kept[lo - 1].cum + (inRegion ? 0 : kept[lo - 1].len) : 0;
        // a rejected repeat is skipped over too: re-extending it from every following anchor would be quadratic (periodic data)
        if (!inRegion && p - q < kNearDist && (u64)(src0 - before) / p3turbo::kChunk == litDest / p3turbo::kChunk) { pos = p + fw - 1; warm = 0; h = 0; continue; }
        out.push_back(Match{start - litStart, len, p - q}); matched += len;
        kept.push_back(Region{start, len, matched - len});
        litCount = litDest; litStart = start + len; pos = litStart - 1; warm = 0; h = 0;
    }
}
// Append a Turbo chunk body: mode byte, varint length (if coded), payload.
inline void turbo_put_body(std::vector<u8>& o, const std::vector<u8>& b) { o.push_back(b[0]); if (b[0] != 0) put_varint_mem(o, b.size() - 1); o.insert(o.end(), b.begin() + 1, b.end()); }
// Turbo long-range pass (format 4): cut long repeats out of each 1 MiB chunk as copy records, then code the chunks.
inline bool turbo_long_encode(const std::vector<u8>& data, const Options& opt, std::vector<u8>& body, const ProgressFn& progress = ProgressFn(), bool* cancelled = nullptr) {
    const u64 n = data.size();
    if (!opt.dedup || opt.turbo < 2 || n < ((u64)2 << 20)) return false;   // -z only; -z1 stays the pure-speed mode
    std::vector<Match> found; u64 matched = 0;
    turbo_long_matches(data.data(), (size_t)n, 256, found, matched);
    if (progress && !progress(0.3, 0)) { if (cancelled) *cancelled = true; return false; }
    if (found.empty() || matched < std::max<u64>(n / 100, (u64)65536)) return false;
    const size_t C = p3turbo::kChunk, nc = (size_t)((n + C - 1) / C);
    struct R { u64 at, len, dist; }; std::vector<std::vector<R>> per(nc);
    u64 pos = 0;
    for (const Match& m : found) {                                    // split repeats at chunk borders
        pos += m.gap; u64 a = pos, l = m.len;
        while (l) { size_t c = (size_t)(a / C); u64 take = std::min<u64>(l, (u64)(c + 1) * C - a); per[c].push_back(R{a, take, m.dist}); a += take; l -= take; }
        pos += m.len;
    }
    { bool worth = false;                                             // a chunk qualifies when >= 5 % of it is long repeats
      for (size_t c = 0; c < nc && !worth; c++) { u64 rm = 0; for (const R& r : per[c]) rm += r.len; worth = rm * 20 >= (u64)std::min<u64>(C, n - (u64)c * C); }
      if (!worth) return false; }
    std::vector<std::vector<u8>> enc(nc); const int level = opt.turbo;
    // Code each chunk twice (plain, and with repeats cut out) and keep the smaller.
    p3turbo::parallel_for(nc, p3turbo::pick_threads(opt.threads, nc), [&](size_t c) {
        static thread_local p3turbo::Scratch S; static thread_local std::vector<u8> pa, lit;
        const u8* cp = data.data() + c * C; const size_t L = (size_t)std::min<u64>(C, n - (u64)c * C);
        u64 removed = 0; for (const R& r : per[c]) removed += r.len;
        const bool cut = removed * 20 >= L, both = cut && removed * 5 < L;   // >= 20 %: cut form only; 5-20 %: both, keep the smaller
        std::vector<u8> A;
        if (!cut || both) { A.push_back(0); pa.clear(); p3turbo::enc_chunk(cp, L, pa, S, level); turbo_put_body(A, pa); }
        if (cut) {                                      // >= 5 % of the chunk: below that it rarely pays (measured on Silesia)
            std::vector<u8> B; B.push_back(1); put_varint_mem(B, per[c].size()); lit.clear(); u64 cur = (u64)c * C;
            for (const R& r : per[c]) { put_varint_mem(B, r.at - cur); put_varint_mem(B, r.len); put_varint_mem(B, r.dist); lit.insert(lit.end(), data.begin() + (size_t)cur, data.begin() + (size_t)r.at); cur = r.at + r.len; }
            lit.insert(lit.end(), data.begin() + (size_t)cur, data.begin() + (size_t)((u64)c * C + L));
            put_varint_mem(B, lit.size());
            if (!lit.empty()) { pa.clear(); p3turbo::enc_chunk(lit.data(), lit.size(), pa, S, level); turbo_put_body(B, pa); }
            if (A.empty() || B.size() < A.size()) A.swap(B);
        }
        u32 sum = p3turbo::chunk_sum(cp, L, c); for (int i = 0; i < 4; i++) A.push_back((u8)(sum >> (8 * i)));
        enc[c].swap(A);
    });
    bool any = false; for (const auto& e : enc) if (e[0] == 1) { any = true; break; }
    if (!any) return false;                                           // no chunk gained: write a normal Turbo stream
    body.assign({'P', '3', 'D', 1}); put_varint_mem(body, n);
    for (auto& e : enc) { body.insert(body.end(), e.begin(), e.end()); std::vector<u8>().swap(e); }
    return true;
}
// Decode a format-4 long-range Turbo body back to the original bytes.
inline std::vector<u8> turbo_long_decode(const u8* p, const u8* e, unsigned threads, u64 maxOut) {
    auto bad = [](const char* w) { return p3turbo::Error(std::string("turbo: ") + w); };
    if (e - p < 5 || std::memcmp(p, "P3D", 3) != 0 || p[3] != 1) throw bad("bad long-range header");
    p += 4; const u64 n = p3turbo::get_var(p, e);
    if (n > ((u64)1 << 40) || (maxOut && n > maxOut)) throw bad("unsupported size");
    const size_t C = p3turbo::kChunk, nc = (size_t)((n + C - 1) / C);
    if (nc > (size_t)(e - p)) throw bad("truncated");
    struct Ck { u8 kind = 0, mode = 0; const u8* body = nullptr; size_t blen = 0, dlen = 0; size_t r0 = 0, nr = 0; u32 sum = 0; };
    struct R { u64 gap, len, dist; };
    std::vector<Ck> ck(nc); std::vector<R> recs;
    for (size_t c = 0; c < nc; c++) {
        Ck& k = ck[c]; const size_t L = (size_t)std::min<u64>(C, n - (u64)c * C);
        if (p >= e) throw bad("truncated");
        k.kind = *p++; k.dlen = L;
        if (k.kind == 1) {
            u64 nr = p3turbo::get_var(p, e); if (nr == 0 || nr > L || nr > (u64)(e - p) / 3) throw bad("bad copy records");
            k.r0 = recs.size(); k.nr = (size_t)nr; u64 used = 0, gaps = 0;
            for (u64 r = 0; r < nr; r++) {
                u64 g = p3turbo::get_var(p, e), l = p3turbo::get_var(p, e), d = p3turbo::get_var(p, e);
                if (l == 0 || d == 0 || g > L - used || l > L - used - g) throw bad("bad copy record");
                used += g + l; gaps += g; recs.push_back(R{g, l, d});
            }
            u64 ll = p3turbo::get_var(p, e); if (ll != gaps + (L - used)) throw bad("bad literal count");
            k.dlen = (size_t)ll;
        } else if (k.kind != 0) throw bad("bad chunk kind");
        if (k.dlen) {
            if (p >= e) throw bad("truncated");
            k.mode = *p++; u64 bl;
            if (k.mode == 0) bl = k.dlen; else if (k.mode == 1 || k.mode == 2) bl = p3turbo::get_var(p, e); else throw bad("bad chunk mode");
            if (bl > (u64)(e - p)) throw bad("truncated");
            k.body = p; k.blen = (size_t)bl; p += bl;
        }
        if (e - p < 4) throw bad("truncated");
        k.sum = (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24); p += 4;
    }
    if (p != e) throw bad("trailing data");
    std::vector<u8> out((size_t)n); std::vector<std::vector<u8>> lits(nc);
    // Decode the chunk bodies in parallel; copies are applied afterwards in order.
    p3turbo::parallel_for(nc, p3turbo::pick_threads(threads, nc), [&](size_t c) {
        const Ck& k = ck[c]; if (!k.dlen) return;
        static thread_local std::vector<u8> buf; buf.resize(C + p3turbo::kSlack);
        try { p3turbo::dec_chunk(k.mode, k.body, k.body + k.blen, buf.data(), k.dlen); }
        catch (const p3turbo::Error&) { throw p3turbo::Error("turbo: block " + std::to_string(c + 1) + " of " + std::to_string(nc) + " cannot be decoded"); }
        if (k.kind == 0) { std::memcpy(out.data() + c * C, buf.data(), k.dlen); if (p3turbo::chunk_sum(buf.data(), k.dlen, c) != k.sum) throw p3turbo::Error("turbo: block " + std::to_string(c + 1) + " of " + std::to_string(nc) + " failed its checksum"); }
        else lits[c].assign(buf.begin(), buf.begin() + k.dlen);
    });
    for (size_t c = 0; c < nc; c++) {                                // copies may reach into any earlier byte: fill in order
        const Ck& k = ck[c]; if (k.kind != 1) continue;
        const size_t L = (size_t)std::min<u64>(C, n - (u64)c * C); u64 pos = (u64)c * C; size_t li = 0; const std::vector<u8>& lv = lits[c];
        for (size_t r = k.r0; r < k.r0 + k.nr; r++) {
            const R& x = recs[r];
            std::memcpy(out.data() + pos, lv.data() + li, (size_t)x.gap); pos += x.gap; li += (size_t)x.gap;
            if (x.dist > pos) throw bad("bad copy record");
            u8* d = out.data() + pos; const u8* sp = d - x.dist;
            if (x.dist >= x.len) std::memcpy(d, sp, (size_t)x.len); else for (u64 q = 0; q < x.len; q++) d[q] = sp[q];
            pos += x.len;
        }
        std::memcpy(out.data() + pos, lv.data() + li, lv.size() - li);
        if (p3turbo::chunk_sum(out.data() + c * C, L, c) != k.sum) throw p3turbo::Error("turbo: block " + std::to_string(c + 1) + " of " + std::to_string(nc) + " failed its checksum");
        std::vector<u8>().swap(lits[c]);
    }
    return out;
}
}  // namespace detail
namespace detail {
// v18.45 (TODO 19-21): Turbo no longer holds whole files in memory. 18.44 read the file and built the whole compressed body
// in RAM (about 2.2 x the file size); the stream format is unchanged, but chunks are now coded and decoded in windows.
// Streaming version of p3turbo::checksum (same value): feed any lengths, then finish().
struct TurboSum {
    static constexpr u64 K1 = 0x9E3779B185EBCA87ull, K2 = 0xC2B2AE3D27D4EB4Full;
    u64 a, b, c, d; u8 tail[32]; size_t nt = 0;
    // One mixing step of the checksum.
    static u64 mix(u64 h, u64 w) { h ^= w * K2; h = (h << 31) | (h >> 33); return h * K1; }
    // Start a checksum for n bytes (same value as p3turbo::checksum).
    explicit TurboSum(u64 n) : a(n ^ K1), b(n ^ K2), c(~n), d(n * K1) {}
    // Mix one 32-byte block.
    void block(const u8* p) { a = mix(a, p3turbo::rd64(p)); b = mix(b, p3turbo::rd64(p + 8)); c = mix(c, p3turbo::rd64(p + 16)); d = mix(d, p3turbo::rd64(p + 24)); }
    // Feed any number of bytes.
    void feed(const u8* p, size_t n) {
        if (nt) { size_t k = std::min(n, 32 - nt); std::memcpy(tail + nt, p, k); nt += k; p += k; n -= k; if (nt == 32) { block(tail); nt = 0; } }
        for (; n >= 32; p += 32, n -= 32) block(p);
        if (n) { std::memcpy(tail, p, n); nt = n; }
    }
    // Final checksum value.
    u64 finish() const { u64 h = mix(mix(mix(mix(K2, a), b), c), d); for (size_t i = 0; i < nt; i++) h = mix(h, tail[i]); h ^= h >> 29; h *= K1; h ^= h >> 32; return h; }
};
// chunks per window: 4 per thread (at least 16); under a memory limit as many as fit (window + coded copy + read-ahead ~ 3 x),
// never fewer than 2. Coded bytes do not depend on the window.
inline size_t turbo_window_chunks(const Options& opt) {
    unsigned t = opt.threads ? opt.threads : std::min(sys::hardware_threads(), 16u); size_t wc = std::max<size_t>(16, (size_t)t * 4);
    if (opt.memoryBudget) { u64 fit = opt.memoryBudget > ((u64)16 << 20) ? (opt.memoryBudget - ((u64)16 << 20)) / (3 * (u64)p3turbo::kChunk) : 0; wc = (size_t)std::max<u64>(2, std::min<u64>(wc, fit)); }
    return wc;
}
// largest file whose long-range pass (whole file in memory, ~2.3 x its size) may run
inline u64 turbo_long_cap(const Options& opt) {
    if (!opt.memoryBudget) return (u64)1 << 30;
    return opt.memoryBudget > ((u64)64 << 20) ? (opt.memoryBudget - ((u64)64 << 20)) * 10 / 23 : 0;
}
// buffered reader over a FILE for the streamed Turbo restore
struct TurboReader {
    FILE* f; std::vector<u8> buf; size_t pos = 0, len = 0; u64 left;
    // Buffered reader over the Turbo body of a file.
    TurboReader(FILE* fp, u64 bytes) : f(fp), buf((size_t)1 << 20), left(bytes) {}
    // Refill the buffer; false at the end of the body.
    bool fill() { if (pos < len) return true; if (!left) return false; size_t k = (size_t)std::min<u64>(buf.size(), left); len = std::fread(buf.data(), 1, k, f); pos = 0; left -= len; return len > 0; }
    // Next byte (throws when the body is truncated).
    u8 byte() { if (!fill()) throw p3turbo::Error("turbo: truncated"); return buf[pos++]; }
    // Read n bytes.
    void read(u8* d, size_t n) { while (n) { if (!fill()) throw p3turbo::Error("turbo: truncated"); size_t k = std::min(n, len - pos); std::memcpy(d, buf.data() + pos, k); pos += k; d += k; n -= k; } }
    // Read a varint.
    u64 var() { u64 v = 0; for (int sh = 0; sh < 64; sh += 7) { u8 b = byte(); v |= (u64)(b & 127) << sh; if (!(b & 128)) return v; } throw p3turbo::Error("turbo: bad number"); }
    // Bytes of the body not read yet.
    u64 remaining() const { return left + (len - pos); }
};
// restores the Turbo body that starts at bodyOff of `f` into the file `out` (opened for reading and writing).
// Plain streams are decoded in windows of chunks; long-range (P3D) streams need the whole output in memory.
inline Result restore_turbo_body(File& f, u64 fsz, u64 bodyOff, u8 oflags, u64 ck, const Options& opt, FILE* out, const ProgressFn& progress = ProgressFn()) {
    Result r;
    if (seek64(f.f, bodyOff) != 0) return fail(Status::IoError, "cannot read the file");
    const u64 bodyLen = fsz - bodyOff;
    u8 mg[4] = {0, 0, 0, 0}; if (bodyLen < 5 || std::fread(mg, 1, 4, f.f) != 4) return fail(Status::Corrupt, "file is truncated");
    if ((oflags & kFlagExt4) && std::memcmp(mg, "P3D", 3) == 0) {
        std::vector<u8> head(16); if (seek64(f.f, bodyOff) != 0) return fail(Status::IoError, "cannot read the file");
        size_t hg = std::fread(head.data(), 1, (size_t)std::min<u64>(16, bodyLen), f.f);
        const u64 n = p3turbo::declared_size(head.data(), hg);
        if (opt.maxOutputBytes && n > opt.maxOutputBytes) return fail(Status::LimitExceeded, "restored file would be larger than the allowed limit");
        const u64 need = bodyLen + n + n / 4 + ((u64)32 << 20);
        if (opt.memoryBudget && need > opt.memoryBudget) return fail(Status::LimitExceeded, "this long-range Turbo file needs about " + std::to_string(need >> 20) + " MB to restore; the memory limit is " + std::to_string(opt.memoryBudget >> 20) + " MB");
        std::vector<u8> in((size_t)bodyLen); if (seek64(f.f, bodyOff) != 0 || std::fread(in.data(), 1, in.size(), f.f) != in.size()) return fail(Status::IoError, "cannot read the file");
        std::vector<u8> data = turbo_long_decode(in.data(), in.data() + in.size(), opt.threads, opt.maxOutputBytes);
        if (p3turbo::checksum(data.data(), data.size()) != ck) return fail(Status::Corrupt, "file is damaged (checksum mismatch)");
        if (data.size() && std::fwrite(data.data(), 1, data.size(), out) != data.size()) return fail(Status::DiskFull, "cannot write the restored file");
        r.outSize = data.size(); return r;
    }
    if (!p3turbo::is_turbo(mg, 4)) return fail(Status::Corrupt, "file is damaged: not a Turbo stream");
    if ((mg[3] & 0x7F) != P3T_CHUNK_LOG) return fail(Status::Corrupt, "file is damaged: unsupported chunk size");
    const bool sums = (mg[3] & p3turbo::kChunkSumFlag) != 0, allowRef = (oflags & kFlagExt) != 0;
    TurboReader br(f.f, bodyLen - 4);
    const u64 n = br.var();
    if (n > ((u64)1 << 40)) return fail(Status::Corrupt, "file is damaged: unsupported parameters");
    if (opt.maxOutputBytes && n > opt.maxOutputBytes) return fail(Status::LimitExceeded, "restored file would be larger than the allowed limit");
    const size_t C = p3turbo::kChunk, nc = (size_t)((n + C - 1) / C), WC = turbo_window_chunks(opt);
    if (opt.memoryBudget && opt.memoryBudget < (u64)WC * C * 3 + ((u64)16 << 20)) return fail(Status::LimitExceeded, "Turbo restore needs at least " + std::to_string(((u64)WC * C * 3 + ((u64)16 << 20)) >> 20) + " MB with these threads; the memory limit is " + std::to_string(opt.memoryBudget >> 20) + " MB (use fewer threads)");
    if (nc > br.remaining()) return fail(Status::Corrupt, "file is truncated");
    TurboSum sum(n);
    std::vector<std::vector<u8>> pay(WC); std::vector<u8> mode(WC); std::vector<u32> csum(WC); std::vector<size_t> src(WC);
    std::vector<u8> win((size_t)std::min<u64>((u64)WC * C, (u64)nc * C)), tmpc(C);
    for (size_t c0 = 0; c0 < nc; c0 += WC) {
        const size_t cnt = std::min(WC, nc - c0);
        for (size_t k = 0; k < cnt; k++) {                                   // read the window's chunk records
            const size_t c = c0 + k; const size_t L = (size_t)std::min<u64>(C, n - (u64)c * C);
            mode[k] = br.byte(); u64 bl = 0; src[k] = 0;
            if (mode[k] == 0) bl = L;
            else if (mode[k] == 1 || mode[k] == 2) { bl = br.var(); if (bl > C + 4096) throw p3turbo::Error("turbo: bad chunk length"); }
            else if (mode[k] == 3 && allowRef) { u64 back = br.var(); if (back == 0 || back > c || L != C) throw p3turbo::Error("turbo: bad chunk reference"); src[k] = c - (size_t)back; }
            else throw p3turbo::Error("turbo: bad chunk mode");
            csum[k] = 0; if (sums) { u8 b4[4]; br.read(b4, 4); csum[k] = (u32)b4[0] | ((u32)b4[1] << 8) | ((u32)b4[2] << 16) | ((u32)b4[3] << 24); }
            pay[k].resize((size_t)bl); if (bl) br.read(pay[k].data(), (size_t)bl);
        }
        auto where = [&](size_t c) { return "block " + std::to_string(c + 1) + " of " + std::to_string(nc); };
        // Decode the window's chunks in parallel.
        p3turbo::parallel_for(cnt, p3turbo::pick_threads(opt.threads, cnt), [&](size_t k) {
            if (mode[k] == 3) return;
            static thread_local std::vector<u8> buf; buf.resize(C + p3turbo::kSlack);
            const size_t c = c0 + k; const size_t L = (size_t)std::min<u64>(C, n - (u64)c * C);
            try { p3turbo::dec_chunk(mode[k], pay[k].data(), pay[k].data() + pay[k].size(), buf.data(), L); }
            catch (const p3turbo::Error&) { throw p3turbo::Error("turbo: " + where(c) + " cannot be decoded"); }
            if (sums && p3turbo::chunk_sum(buf.data(), L, c) != csum[k]) throw p3turbo::Error("turbo: " + where(c) + " failed its checksum");
            std::memcpy(win.data() + k * C, buf.data(), L);
        });
        for (size_t k = 0; k < cnt; k++) {                                   // references: source in this window or already written
            if (mode[k] != 3) continue;
            const size_t c = c0 + k, sc = src[k];
            if (sc >= c0) { if (mode[sc - c0] == 3) throw p3turbo::Error("turbo: bad chunk reference"); std::memcpy(win.data() + k * C, win.data() + (sc - c0) * C, C); }
            else {
                if (std::fflush(out) != 0 || seek64(out, (u64)sc * C) != 0 || std::fread(tmpc.data(), 1, C, out) != C) throw Failure{Status::IoError, "cannot read back the restored file"};
                std::memcpy(win.data() + k * C, tmpc.data(), C);
            }
            if (sums && p3turbo::chunk_sum(win.data() + k * C, C, c) != csum[k]) throw p3turbo::Error("turbo: " + where(c) + " failed its checksum");
        }
        const size_t len = (size_t)std::min<u64>((u64)cnt * C, n - (u64)c0 * C);
        sum.feed(win.data(), len);
        if (seek64(out, (u64)c0 * C) != 0 || (len && std::fwrite(win.data(), 1, len, out) != len)) throw Failure{Status::DiskFull, "cannot write the restored file"};
        if (progress && !progress((double)(c0 + cnt) / (double)nc, (u64)c0 * C + len)) return fail(Status::Cancelled, "cancelled");
    }
    if (br.remaining()) return fail(Status::Corrupt, "file is damaged: trailing data");
    if (sum.finish() != ck) return fail(Status::Corrupt, "file is damaged (checksum mismatch)");   // always checked: it is cheap when streaming
    if (std::fflush(out) != 0) return fail(Status::DiskFull, "cannot write the restored file");
    r.outSize = n; return r;
}
// verification of a streamed Turbo file just written: restore into a scratch file next to it, then delete it
inline Result restore_turbo_to(const fs::path& file, const Options& opt, void*, u64 ck) {
    std::error_code ec; u64 fsz = (u64)fs::file_size(file, ec); if (ec) return fail(Status::IoError, "cannot read file size");
    File f; if (!f.open(file, "rb")) return fail(Status::IoError, "cannot read the file");
    std::vector<u8> hb((size_t)std::min<u64>(fsz, (u64)kOuterLen + 16 + kMaxName + 64)); if (std::fread(hb.data(), 1, hb.size(), f.f) != hb.size()) return fail(Status::IoError, "cannot read the file");
    u8 codec = 0, oflags = 0; std::string err = check_outer(hb.data(), codec, &oflags); if (!err.empty()) return fail(Status::Corrupt, err);
    const u8* p = hb.data() + kOuterLen; const u8* e = hb.data() + hb.size(); u64 nl = p3turbo::get_var(p, e); p += nl + 8 + 4;
    fs::path scratch = file; scratch += ".verify";
    FILE* o = fopen_path(scratch, "w+b"); if (!o) return fail(Status::IoError, "cannot create a scratch file");
    Result r; try { r = restore_turbo_body(f, fsz, (u64)(p - hb.data()), oflags, ck, opt, o); }
    catch (const p3turbo::Error& x) { r = fail(Status::Corrupt, x.what()); } catch (const Failure& x) { r = fail(x.status, x.msg); }
    std::fclose(o); remove_quiet(scratch); return r;
}
}  // namespace detail
#include "stream3p.hpp"   // v18.46: Turbo stream container (format 5)

inline Result compress_turbo(const fs::path& src, const Options& opt, const ProgressFn& progress = ProgressFn()) {
    using namespace detail; fs::path tmp;
    try {
        std::error_code ec; u64 n = (u64)fs::file_size(src, ec); if (ec) return fail(Status::IoError, "cannot read file size: " + ec.message());
        std::string name = to_utf8(src.filename());
        if (name.empty() || name.size() > kMaxName) return fail(Status::IoError, "file name is empty or too long");
        if (n > ((u64)1 << 40)) return fail(Status::IoError, "file too large for Turbo mode");
        const size_t W = turbo_window_chunks(opt) * p3turbo::kChunk;
        if (opt.memoryBudget && opt.memoryBudget < (u64)W * 3 + ((u64)16 << 20)) return fail(Status::LimitExceeded, "Turbo needs at least " + std::to_string(((u64)W * 3 + ((u64)16 << 20)) >> 20) + " MB with these threads; the memory limit is " + std::to_string(opt.memoryBudget >> 20) + " MB (use fewer threads)");
        fs::path dir = opt.outDir.empty() ? src.parent_path() : opt.outDir; if (dir.empty()) dir = ".";
        fs::create_directories(dir, ec);
        fs::path finalPath = unique_path(dir, to_utf8(src.stem()) + extension()); tmp = finalPath; tmp += ".tmp";
        auto make_head = [&](int ext, u64 ck) {
            std::vector<u8> head = make_outer(kCodecTurbo, ext); put_varint(head, name.size());
            head.insert(head.end(), name.begin(), name.end()); for (int i = 0; i < 8; i++) head.push_back((u8)(ck >> (8 * i)));
            u32 hc = crc32(head.data() + kOuterLen, head.size() - kOuterLen); for (int i = 0; i < 4; i++) head.push_back((u8)(hc >> (8 * i)));
            return head;
        };
        File o; if (!o.open(tmp, "wb")) return fail(Status::IoError, "cannot create the output file");
        auto put = [&](const u8* p, size_t k) { if (k && std::fwrite(p, 1, k, o.f) != k) throw Failure{Status::DiskFull, "cannot write the output file"}; };
        u64 outBytes = 0; int ext = 0; u64 ck = 0;
        // (1) long-range pass (format 4) for files that fit the memory cap: whole file in memory, as in 18.44
        bool done = false;
        // (0) v18.46: -z above the cap -> Turbo stream (format 5), whose long-range copies use a sliding history window
        if (opt.turbo >= 2 && opt.dedup && stream_history_log(opt) && n > turbo_long_cap(opt)) {
            File in; if (!in.open(src, "rb")) { o.close(); remove_quiet(tmp); return fail(Status::IoError, "cannot open the source file"); }
            u64 readSoFar = 0; StreamRead rd = [&](u8* b, size_t k) -> int64_t { size_t g = std::fread(b, 1, k, in.f); if (std::ferror(in.f)) return -1; readSoFar += g; return (int64_t)g; };
            ProgressFn pr; if (progress) pr = [&](double, u64) { return progress(n ? (double)readSoFar / (double)n : 1.0, readSoFar); };
            Result sr = turbo_stream_compress(rd, file_writer(o.f), opt, name, pr);
            if (sr.status != Status::Ok) { o.close(); remove_quiet(tmp); return sr; }
            if (std::fflush(o.f) != 0) { o.close(); remove_quiet(tmp); return fail(Status::DiskFull, "cannot write the output file"); }
            o.close(); outBytes = sr.outSize;
            if (opt.verify) {
                Options v = opt; v.verify = false; File vf; if (!vf.open(tmp, "rb")) { remove_quiet(tmp); return fail(Status::IoError, "cannot read the output file"); }
                Result rr = turbo_stream_restore(file_reader(vf.f), [](const u8*, size_t) { return true; }, v, ProgressFn());
                if (rr.status != Status::Ok || rr.outSize != n) { remove_quiet(tmp); return fail(Status::Corrupt, "verification failed: " + rr.message); }
            }
            rename_retry(tmp, finalPath, ec); if (ec) { remove_quiet(tmp); return fail(Status::IoError, "cannot rename the output file: " + ec.message()); }
            Result r; r.inSize = n; r.outSize = outBytes; r.outPath = finalPath; r.storedName = name; return r;
        }
        if (opt.turbo >= 2 && opt.dedup && n >= ((u64)2 << 20) && n <= turbo_long_cap(opt)) {
            std::vector<u8> data((size_t)n);
            { File f; if (!f.open(src, "rb") || std::fread(data.data(), 1, (size_t)n, f.f) != (size_t)n) return fail(Status::IoError, "cannot read the source file"); }
            std::vector<u8> body;
            if (progress && !progress(0.0, 0)) { o.close(); remove_quiet(tmp); return fail(Status::Cancelled, "cancelled"); }
            bool cancelled = false; const bool longOk = turbo_long_encode(data, opt, body, progress, &cancelled);
            if (cancelled || (progress && !progress(0.5, body.size()))) { o.close(); remove_quiet(tmp); return fail(Status::Cancelled, "cancelled"); }
            if (longOk) {
                ck = p3turbo::checksum(data.data(), (size_t)n);
                if (opt.verify) { std::vector<u8> back = turbo_long_decode(body.data(), body.data() + body.size(), opt.threads, 0); if (back != data) { o.close(); remove_quiet(tmp); return fail(Status::Corrupt, "verification failed"); } }
                ext = 2; std::vector<u8> head = make_head(ext, ck); put(head.data(), head.size()); put(body.data(), body.size()); outBytes = head.size() + body.size(); done = true;
            }
        }
        // (2) windowed Turbo stream: memory is a few windows, whatever the file size
        if (!done) {
            std::vector<u8> head = make_head(0, 0); put(head.data(), head.size());          // checksum and version patched at the end
            std::vector<u8> sh(p3turbo::kMagic, p3turbo::kMagic + 3); sh.push_back((u8)(P3T_CHUNK_LOG | p3turbo::kChunkSumFlag)); p3turbo::put_var(sh, n);
            put(sh.data(), sh.size()); outBytes = head.size() + sh.size();
            File in; if (!in.open(src, "rb")) { o.close(); remove_quiet(tmp); return fail(Status::IoError, "cannot open the source file"); }
            File again; TurboSum sum(n); std::unordered_map<u64, size_t> first; bool usedRef = false;
            const size_t C = p3turbo::kChunk, nc = (size_t)((n + C - 1) / C), WC = W / C;
            std::vector<u8> win((size_t)std::min<u64>(W, (u64)nc * C)), prevChunk(C); std::vector<std::vector<u8>> parts(WC); std::vector<u32> sums(WC); std::vector<size_t> ref(WC);
            for (size_t c0 = 0; c0 < nc; c0 += WC) {
                const size_t cnt = std::min(WC, nc - c0); const u64 off = (u64)c0 * C; const size_t len = (size_t)std::min<u64>((u64)cnt * C, n - off);
                if (std::fread(win.data(), 1, len, in.f) != len) { o.close(); remove_quiet(tmp); return fail(Status::IoError, "cannot read the source file"); }
                sum.feed(win.data(), len);
                for (size_t k = 0; k < cnt; k++) {                                          // chunk references (v18.43), checked byte for byte
                    ref[k] = 0; const size_t L = std::min(C, len - k * C); if (L < C) continue;
                    const u64 h = p3turbo::checksum(win.data() + k * C, C); auto it = first.find(h);
                    if (it == first.end()) { first.emplace(h, c0 + k); continue; }
                    const size_t sc = it->second; const u8* sp;
                    if (sc >= c0) sp = win.data() + (sc - c0) * C;
                    else { if (!again.f && !again.open(src, "rb")) continue; if (seek64(again.f, (u64)sc * C) != 0 || std::fread(prevChunk.data(), 1, C, again.f) != C) continue; sp = prevChunk.data(); }
                    if (std::memcmp(sp, win.data() + k * C, C) == 0) ref[k] = c0 + k - sc;
                }
                // Decode the window's chunks in parallel.
                p3turbo::parallel_for(cnt, p3turbo::pick_threads(opt.threads, cnt), [&](size_t k) {
                    static thread_local p3turbo::Scratch S;
                    const size_t L = std::min(C, len - k * C); parts[k].clear();
                    if (!ref[k]) { parts[k].reserve(L / 2 + 64); p3turbo::enc_chunk(win.data() + k * C, L, parts[k], S, opt.turbo); }
                    sums[k] = p3turbo::chunk_sum(win.data() + k * C, L, c0 + k);
                });
                std::vector<u8> rec;
                for (size_t k = 0; k < cnt; k++) {
                    rec.clear(); const auto& pp = parts[k];
                    if (ref[k]) { rec.push_back(3); p3turbo::put_var(rec, ref[k]); usedRef = true; }
                    else if (pp[0] == 0) rec.push_back(0);
                    else { rec.push_back(pp[0]); p3turbo::put_var(rec, pp.size() - 1); }
                    for (int i = 0; i < 4; i++) rec.push_back((u8)(sums[k] >> (8 * i)));
                    put(rec.data(), rec.size()); outBytes += rec.size();
                    if (!ref[k]) { put(pp.data() + 1, pp.size() - 1); outBytes += pp.size() - 1; }
                }
                if (progress && !progress((double)(c0 + cnt) / (double)nc, outBytes)) { o.close(); remove_quiet(tmp); return fail(Status::Cancelled, "cancelled"); }
            }
            ck = sum.finish(); ext = usedRef ? 1 : 0;
            std::vector<u8> h2 = make_head(ext, ck);
            if (std::fflush(o.f) != 0 || seek64(o.f, 0) != 0) throw Failure{Status::DiskFull, "cannot write the output file"};
            put(h2.data(), h2.size());
        }
        if (std::fflush(o.f) != 0) { o.close(); remove_quiet(tmp); return fail(Status::DiskFull, "cannot write the output file"); }
        o.close();
        if (opt.verify && !done) {                                                           // streamed: check by restoring to nowhere
            Options v = opt; v.verify = false; Result rr = restore_turbo_to(tmp, v, nullptr, ck);
            if (rr.status != Status::Ok) { remove_quiet(tmp); return fail(Status::Corrupt, "verification failed: " + rr.message); }
        }
        rename_retry(tmp, finalPath, ec); if (ec) { remove_quiet(tmp); return fail(Status::IoError, "cannot rename the output file: " + ec.message()); }
        Result r; r.inSize = n; r.outSize = outBytes; r.outPath = finalPath; r.storedName = name; return r;
    } catch (const Failure& f) { if (!tmp.empty()) detail::remove_quiet(tmp); return fail(f.status, f.msg); }
    catch (const std::bad_alloc&) { if (!tmp.empty()) detail::remove_quiet(tmp); return fail(Status::OutOfMemory, "Turbo: out of memory"); }
    catch (const std::exception& e) { if (!tmp.empty()) detail::remove_quiet(tmp); return fail(Status::IoError, std::string("Turbo: ") + e.what()); }
}
// Restore a Turbo .3p file (formats 1 to 5) next to it or into opt.outDir.
inline Result restore_turbo(const fs::path& src, const Options& opt, const ProgressFn& progress = ProgressFn()) {
    using namespace detail; fs::path tmp;
    try {
        // header
        std::error_code ec; u64 fsz = (u64)fs::file_size(src, ec); if (ec) return fail(Status::IoError, "cannot read file size: " + ec.message());
        File f; if (!f.open(src, "rb")) return fail(Status::IoError, "cannot read the file");
        std::vector<u8> hb((size_t)std::min<u64>(fsz, (u64)kOuterLen + 16 + kMaxName + 64));
        if (std::fread(hb.data(), 1, hb.size(), f.f) != hb.size()) return fail(Status::IoError, "cannot read the file");
        const u8* p = hb.data(); const u8* e = hb.data() + hb.size(); u8 oflags = 0;
        if (hb.size() >= 4 && std::memcmp(p, kTurboMagic, 4) == 0) {                     // format 1
            p += 4; if (hb.size() < 6 || *p++ != 1) return fail(Status::BadFormat, "unsupported Turbo version");
        } else {                                                                         // format 2+
            u8 codec = 0; if (hb.size() < (size_t)kOuterLen + 2) return fail(Status::Corrupt, "file is truncated");
            std::string err = check_outer(p, codec, &oflags); if (!err.empty()) return fail(err.find("damaged") != std::string::npos ? Status::Corrupt : Status::BadFormat, err);
            if (codec == kCodecTurboStream) {                                          // v18.46 Turbo stream
                std::string nm; u64 total = 0; if (!turbo_stream_info(f.f, fsz, nm, total)) return fail(Status::Corrupt, "file is damaged: bad Turbo stream header or trailer");
                if (opt.maxOutputBytes && total > opt.maxOutputBytes) return fail(Status::LimitExceeded, "restored file would be larger than the allowed limit");
                if (seek64(f.f, 0) != 0) return fail(Status::IoError, "cannot read the file");
                fs::path dir = opt.outDir.empty() ? src.parent_path() : opt.outDir; if (dir.empty()) dir = ".";
                fs::create_directories(dir, ec);
                fs::path finalPath = unique_path(dir, safe_name(nm)); tmp = finalPath; tmp += ".tmp";
                File o; if (!o.open(tmp, "wb")) return fail(Status::IoError, "cannot create the restored file");
                ProgressFn pr; if (progress) pr = [&](double, u64 b) { return progress(total ? (double)b / (double)total : 1.0, b); };
                Result r = turbo_stream_restore(file_reader(f.f), file_writer(o.f), opt, pr);
                if (r.status == Status::Ok && std::fflush(o.f) != 0) r = fail(Status::DiskFull, "cannot write the restored file");
                o.close();
                if (r.status != Status::Ok) { remove_quiet(tmp); return r; }
                rename_retry(tmp, finalPath, ec); if (ec) { remove_quiet(tmp); return fail(Status::IoError, "cannot rename the restored file: " + ec.message()); }
                r.inSize = fsz; r.outPath = finalPath; r.storedName = nm; return r;
            }
            p += kOuterLen;
        }
        const bool fmt2 = p != hb.data() + 5; const u8* hs = p;
        u64 nl = p3turbo::get_var(p, e); if (nl == 0 || nl > kMaxName || (u64)(e - p) < nl + 8 + (fmt2 ? 4 : 0)) return fail(Status::Corrupt, "file is damaged: bad header");
        std::string name((const char*)p, (size_t)nl); p += nl;
        u64 ck = 0; for (int i = 0; i < 8; i++) ck |= (u64)p[i] << (8 * i); p += 8;
        if (fmt2) { u32 want = (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
                    if (crc32(hs, (size_t)(p - hs)) != want) { return fail(Status::Corrupt, "file is damaged: the header failed its checksum"); } p += 4; }
        const u64 bodyOff = (u64)(p - hb.data());
        fs::path dir = opt.outDir.empty() ? src.parent_path() : opt.outDir; if (dir.empty()) dir = ".";
        fs::create_directories(dir, ec);
        fs::path finalPath = unique_path(dir, safe_name(name)); tmp = finalPath; tmp += ".tmp";
        Result r;
        { FILE* o = fopen_path(tmp, "w+b"); if (!o) return fail(Status::IoError, "cannot create the restored file");
          try { r = restore_turbo_body(f, fsz, bodyOff, oflags, ck, opt, o, progress); } catch (...) { std::fclose(o); throw; }
          if (std::fclose(o) != 0 && r.status == Status::Ok) r = fail(Status::DiskFull, "cannot write the restored file"); }
        if (r.status != Status::Ok) { remove_quiet(tmp); return r; }
        rename_retry(tmp, finalPath, ec); if (ec) { remove_quiet(tmp); return fail(Status::IoError, "cannot rename the restored file: " + ec.message()); }
        r.inSize = fsz; r.outPath = finalPath; r.storedName = name; return r;
    } catch (const p3turbo::Error& x) { if (!tmp.empty()) detail::remove_quiet(tmp); return fail(Status::Corrupt, std::string("file is damaged: ") + x.what()); }
    catch (const Failure& x) { if (!tmp.empty()) detail::remove_quiet(tmp); return fail(x.status, x.msg); }
    catch (const std::bad_alloc&) { if (!tmp.empty()) detail::remove_quiet(tmp); return fail(Status::OutOfMemory, "Turbo: out of memory"); }
    catch (const std::exception& x) { if (!tmp.empty()) detail::remove_quiet(tmp); return fail(Status::IoError, x.what()); }
}
namespace detail { inline thread_local bool tl_usedDefl = false; inline thread_local bool tl_deflExt = false; }   // tl_deflExt: v18.44 recipe hash modes (format 4)
namespace detail {
// v18.44 (TODO 17): finds a record length worth the record transform (see rec_transform) by trial coding a sample of the
// file with the real codec (tb 1 = Fast, 2 = Balanced) against the current choice (plain, or byte-plane shuffle `bshuf`).
inline bool detect_records(const fs::path& dataPath, u64 streamLen, int tb, int bshuf, int& outR, std::vector<u8>& outMask) {
    const size_t T = tb == 1 ? ((size_t)256 << 10) : ((size_t)128 << 10);
            std::vector<u8> smp(T); File sf; bool got = false;
            if (streamLen >= T && sf.open(dataPath, "rb")) { u64 off = ((streamLen - T) / 2) & ~(u64)4095; got = seek64(sf.f, off) == 0 && std::fread(smp.data(), 1, T, sf.f) == T; }
            if (got) {
                const size_t LS = 65536, maxLag = 2048; std::vector<u32> eq(maxLag + 1, 0);
                const u8* q = smp.data() + (T - LS);
                for (size_t L = 2; L <= maxLag; L++) { u32 c = 0; for (size_t i = maxLag; i < LS; i++) c += (q[i] == q[i - L]); eq[L] = c; }
                std::vector<size_t> order; for (size_t L = 3; L < maxLag; L++) if (eq[L] > eq[L - 1] && eq[L] >= eq[L + 1]) order.push_back(L);
                // Strongest candidate lags first.
                std::stable_sort(order.begin(), order.end(), [&](size_t a, size_t b) { return eq[a] > eq[b]; });
                std::vector<size_t> cand;
                {   // the record length is often the common divisor of the strongest lags (24-byte rows peak at 120, 144, 456 ...)
                    size_t g = 0; for (size_t i = 0; i < std::min<size_t>(8, order.size()); i++) g = std::gcd(g, order[i]);
                    if (g >= 3 && order.size() >= 2 && (u64)eq[g] * 10 >= (u64)(LS - maxLag) * 3) cand.push_back(g);
                }
                for (size_t L : order) {
                    if (cand.size() >= 3) break;
                    if ((u64)eq[L] * 10 < (u64)(LS - maxLag) * 3) break;                  // >= 30 % equal bytes at this lag
                    bool mult = false; for (size_t c : cand) if (L % c == 0) mult = true;  // a multiple of a stronger lag adds nothing
                    if (!mult) cand.push_back(L);
                }
                if (!cand.empty()) {
                    std::vector<u8> work, outb, tmp; Counters dummy;
                    auto codeSize = [&](const std::vector<u8>& d) { outb.clear(); encode_segment(d.data(), d.size(), tb, Hint(), outb, dummy); return outb.size(); };
                    work = smp; if (bshuf) byte_plane_shuffle_delta(work.data(), T, bshuf, true, &tmp);
                    const size_t base = codeSize(work); size_t best = base; int bestR = 0; std::vector<u8> bestMask;
                    for (size_t R : cand) {
                        const size_t cnt = T / R; std::vector<u8> mask((R + 7) / 8, 0);
                        for (size_t k = 0; k < R; k++) {                                   // per column: raw or delta, whichever has lower order-0 entropy
                            u32 c0[256] = {0}, c1[256] = {0}; u8 prev = 0;
                            for (size_t i = 0; i < cnt; i++) { u8 v = smp[i * R + k]; c0[v]++; c1[(u8)(v - prev)]++; prev = v; }
                            if (p3turbo::entropy_q16(c1, 256, cnt) < p3turbo::entropy_q16(c0, 256, cnt)) mask[k >> 3] |= (u8)(1u << (k & 7));
                        }
                        work = smp; rec_transform(work.data(), T, (int)R, mask, true, tmp);
                        size_t sz = codeSize(work); if (sz < best) { best = sz; bestR = (int)R; bestMask = mask; }
                    }
                    if (bestR && best * 100 < base * 97) { outR = bestR; outMask = bestMask; return true; }
                }
            }
    return false;
}
}  // namespace detail
// Compress one file in Fast, Balanced or Max mode (Turbo has its own path).
inline Result compress_file_impl(const fs::path& src, const Options& opt, const ProgressFn& progress) {
    detail::tl_usedDefl = false; detail::tl_deflExt = false;
    using namespace detail;
    if (opt.turbo) return compress_turbo(src, opt, progress);
    fs::path tmp; TmpGuard xfGuard;
    try {
        std::error_code ec;
        u64 n = (u64)fs::file_size(src, ec); if (ec) return fail(Status::IoError, "cannot read file size: " + ec.message());
        Header h; h.name = to_utf8(src.filename()); h.total = n;
        if (h.name.empty() || h.name.size() > kMaxName) return fail(Status::IoError, "file name is empty or too long");
        { std::string e = to_utf8(src.extension()); for (char& c : e) c = (char)std::tolower((unsigned char)c); if (e == extension()) return fail(Status::BadFormat, "already a .3p file"); }
        { File f; if (!f.open(src, "rb")) return fail(Status::IoError, "cannot open the source file");
          if (!detect_wav(f.f, n, h.audio)) { h.audio = Audio(); seek64(f.f, 0); u8 head[64]; size_t got = std::fread(head, 1, sizeof head, f.f); detect_geometry(head, got, h.stride, h.bpp); } }

        // long-distance duplicates (not for WAV / BMP: their audio / pixel modelling relies on the exact byte layout)
        u64 streamLen = n; std::vector<LitRun> runs; double base = 0.0; fs::path dataPath = src;
        if (opt.detect && !opt.noUnwrap && !h.audio.on() && !h.stride && n >= 2048 && n <= ((u64)256 << 20)) {          // baseline JPEG: coefficient recompression (v18.38.2: also in Balanced - ~23% smaller photos)
            File jf; u8 sig[3] = {0, 0, 0};
            if (jf.open(src, "rb") && std::fread(sig, 1, 3, jf.f) == 3 && sig[0] == 0xFF && sig[1] == 0xD8 && sig[2] == 0xFF) {
                std::vector<u8> jd((size_t)n); seek64(jf.f, 0);
                if (std::fread(jd.data(), 1, jd.size(), jf.f) == jd.size()) {
                    std::vector<u8> payload;
                    if (jpeg_try(jd.data(), jd.size(), payload) && payload.size() + 64 < (size_t)n) { h.jpeg = true; h.jpegPayload = std::move(payload); h.fileCrc = crc32(jd.data(), jd.size()); streamLen = 0; }
                }
            }
        }
        if (opt.detect && !h.jpeg && !h.audio.on() && !h.stride && detect_mt19937(src, n, h)) streamLen = 0;      // whole file regenerable: no frames at all
        if (opt.detect && !opt.noUnwrap && !h.jpeg && !h.gen && !h.audio.on() && !h.stride && n >= 4096 && n <= ((u64)256 << 20)) {
            // Fast scan for embedded baseline JPEGs inside containers (PDF, solid .3pa, TAR, DOCX, PPTX, etc.)
            u8 sig4[4] = {0, 0, 0, 0}; size_t gs4 = 0;
            { File jf; if (jf.open(src, "rb")) gs4 = std::fread(sig4, 1, 4, jf.f); }
            bool isPngOrGz = (gs4 >= 4 && sig4[0] == 0x89 && sig4[1] == 'P' && sig4[2] == 'N' && sig4[3] == 'G') ||
                             (gs4 >= 3 && sig4[0] == 0x1f && sig4[1] == 0x8b && sig4[2] == 8);
            if (!isPngOrGz) {
                // Quick streaming probe to see if 0xFF 0xD8 0xFF appears anywhere in the file
                bool hasJpgSig = false;
                {
                    File jf;
                    if (jf.open(src, "rb")) {
                        std::vector<u8> sb(262144);
                        u8 prev2 = 0, prev1 = 0;
                        size_t got;
                        while ((got = std::fread(sb.data(), 1, sb.size(), jf.f)) > 0) {
                            if (prev2 == 0xFF && prev1 == 0xD8 && sb[0] == 0xFF) { hasJpgSig = true; break; }
                            if (prev1 == 0xFF && got >= 2 && sb[0] == 0xD8 && sb[1] == 0xFF) { hasJpgSig = true; break; }
                            const u8* p = sb.data();
                            const u8* end = p + got;
                            while (p + 2 < end) {
                                const void* hit = std::memchr(p, 0xFF, (size_t)(end - p - 2));
                                if (!hit) break;
                                const u8* q = static_cast<const u8*>(hit);
                                if (q[1] == 0xD8 && q[2] == 0xFF) { hasJpgSig = true; break; }
                                p = q + 1;
                            }
                            if (hasJpgSig) break;
                            if (got >= 2) { prev2 = sb[got - 2]; prev1 = sb[got - 1]; }
                            else { prev2 = prev1; prev1 = sb[0]; }
                        }
                    }
                }
                // Found a JPEG start marker: load the file and list every complete baseline JPEG of 2 KB or more.
                if (hasJpgSig) {
                    std::vector<u8> all((size_t)n);
                    bool loaded = false;
                    { File jf; if (jf.open(src, "rb")) loaded = (std::fread(all.data(), 1, all.size(), jf.f) == all.size()); }
                    if (loaded) {
                        struct JCand { size_t off, len; };
                        std::vector<JCand> cands;
                        const u8* d = all.data();
                        size_t pos = 0;
                        while (pos + 2048 <= all.size() && cands.size() < 4096) {
                            const void* hit = std::memchr(d + pos, 0xFF, all.size() - pos - 2);
                            if (!hit) break;
                            size_t i = (size_t)(static_cast<const u8*>(hit) - d);
                            if (d[i + 1] == 0xD8 && d[i + 2] == 0xFF) {
                                jpg::Info ji; size_t scanEnd = 0;
                                if (jpg::parse_header(d + i, all.size() - i, ji) && jpg::decode_scan(d + i, all.size() - i, ji, scanEnd)) {
                                    size_t eoi = scanEnd;
                                    while (eoi + 2 <= all.size() - i && d[i + eoi] == 0xFF && d[i + eoi + 1] == 0xFF) eoi++;
                                    if (eoi + 2 <= all.size() - i && d[i + eoi] == 0xFF && d[i + eoi + 1] == 0xD9) {
                                        size_t jlen = eoi + 2;
                                        if (jlen >= 2048) {
                                            cands.push_back({i, jlen});
                                            pos = i + jlen;
                                            continue;
                                        }
                                    }
                                } else {                              // v18.47: progressive / multi-scan JPEG: find its end by its markers
                                    jpg::Info jm; std::vector<jpg::Scan> sm; size_t jlen = 0;
                                    if (jpg::parse_multi(d + i, all.size() - i, false, jm, sm, &jlen, false) && jlen >= 2048) {
                                        cands.push_back({i, jlen}); pos = i + jlen; continue;
                                    }
                                }
                            }
                            pos = i + 1;
                        }
                        // Recompress the candidates on worker threads; keep only those that shrink by more than 32 bytes.
                        if (!cands.empty()) {
                            std::vector<std::vector<u8>> payloads(cands.size());
                            std::vector<u8> accepted(cands.size(), 0);
                            std::atomic<size_t> nextIdx{0};
                            unsigned jThreads = opt.threads ? opt.threads : std::min(sys::hardware_threads(), 16u);
                            jThreads = (unsigned)std::min<size_t>(std::max(1u, jThreads), cands.size());
                            auto jWorker = [&]() {
                                for (;;) {
                                    size_t k = nextIdx.fetch_add(1);
                                    if (k >= cands.size()) break;
                                    std::vector<u8> pl;
                                    if (jpeg_try(d + cands[k].off, cands[k].len, pl) && pl.size() + 32 < cands[k].len) {
                                        payloads[k] = std::move(pl);
                                        accepted[k] = 1;
                                    }
                                }
                            };
                            if (jThreads == 1) {
                                jWorker();
                            } else {
                                std::vector<std::unique_ptr<sys::Thread>> th;
                                for (unsigned ti = 0; ti < jThreads; ti++) {
                                    th.emplace_back(new sys::Thread());
                                    if (!th.back()->start(jWorker)) th.pop_back();
                                }
                                if (th.empty()) jWorker();
                                for (auto& t : th) t->join();
                            }
                            // Worth it (1 KB or more saved): write the bytes between the JPEGs to a temporary stream and keep the JPEG payloads as records.
                            u64 totalSaved = 0;
                            size_t kept = 0;
                            for (size_t k = 0; k < cands.size(); k++) {
                                if (accepted[k]) { totalSaved += cands[k].len - payloads[k].size(); kept++; }
                            }
                            if (kept > 0 && totalSaved >= 1024) {
                                fs::path xdir = opt.outDir.empty() ? src.parent_path() : opt.outDir; if (xdir.empty()) xdir = ".";
                                File xf; fs::path xp = unique_path(xdir, to_utf8(src.stem()) + ".ej.tmp");
                                if (xf.open(xp, "wb")) {
                                    xfGuard.p = xp;
                                    std::vector<EmbedJpegRec> recs; recs.reserve(kept);
                                    size_t cursor = 0; u64 gapTotal = 0; bool writeOk = true;
                                    for (size_t k = 0; k < cands.size(); k++) {
                                        if (!accepted[k]) continue;
                                        size_t gap = cands[k].off - cursor;
                                        if (gap && std::fwrite(d + cursor, 1, gap, xf.f) != gap) { writeOk = false; break; }
                                        gapTotal += gap;
                                        EmbedJpegRec r; r.gap = gap; r.origLen = cands[k].len; r.payload = std::move(payloads[k]);
                                        recs.push_back(std::move(r));
                                        cursor = cands[k].off + cands[k].len;
                                    }
                                    if (writeOk && cursor < all.size()) {
                                        size_t tail = all.size() - cursor;
                                        if (std::fwrite(d + cursor, 1, tail, xf.f) != tail) writeOk = false;
                                        gapTotal += tail;
                                    }
                                    if (writeOk && std::fflush(xf.f) == 0) {
                                        xf.close();
                                        h.embedJpeg = true; h.embedGapTotal = gapTotal; h.embedJpegs = std::move(recs);
                                        h.fileCrc = crc32(all.data(), all.size());
                                        dataPath = xp; streamLen = gapTotal; base = 0.05;
                                    } else {
                                        xf.close(); remove_quiet(xp); xfGuard.p.clear();
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        if (opt.detect && !opt.noDeflate && !opt.noUnwrap && !h.jpeg && !h.embedJpeg && !h.gen && !h.audio.on() && !h.stride && n >= 64 && n <= ((u64)256 << 20)) {      // zlib / gzip / ZIP / PNG / PDF streams: magic-byte gated
            u8 sig[4] = {0, 0, 0, 0}; size_t gotSig = 0;
            { File jf; if (jf.open(src, "rb")) gotSig = std::fread(sig, 1, 4, jf.f); }
            bool maybeDefl = (gotSig >= 2 && (
                (gotSig >= 4 && sig[0] == 0x89 && sig[1] == 'P' && sig[2] == 'N' && sig[3] == 'G') ||
                (gotSig >= 4 && sig[0] == 'P'  && sig[1] == 'K' && sig[2] == 3   && sig[3] == 4)   ||
                (gotSig >= 3 && sig[0] == 0x1f && sig[1] == 0x8b && sig[2] == 8)                   ||
                (gotSig >= 4 && sig[0] == '%'  && sig[1] == 'P' && sig[2] == 'D' && sig[3] == 'F') ||
                zl::zlib_header_ok(sig)
            ));
            std::vector<u8> all; bool got = false;
            if (maybeDefl) {
                all.resize((size_t)n);
                File jf; if (jf.open(src, "rb")) got = std::fread(all.data(), 1, all.size(), jf.f) == all.size();
            }
            fs::path xdir = opt.outDir.empty() ? src.parent_path() : opt.outDir; if (xdir.empty()) xdir = ".";
            File xf; fs::path xp = unique_path(xdir, to_utf8(src.stem()) + ".xf.tmp"); zl::PngInfo pinfo;
            if (got && xf.open(xp, "wb")) {
                xfGuard.p = xp; std::vector<zl::DefRec> recs; u64 xt = 0; int rc = 0;
                try { rc = zl::transform(all.data(), all.size(), xf.f, recs, xt, pinfo, [&](double f) { return !progress || progress(0.03 * f, 0); }); }
                catch (const Failure& fl) { xf.close(); return fail(fl.status, fl.msg); }
                if (std::fflush(xf.f) != 0) rc = 0;
                xf.close();
                if (rc < 0) return fail(Status::Cancelled, "cancelled");
                std::vector<u8> tbl; if (rc == 1) { for (const zl::DefRec& r : recs) zl::put_rec(tbl, r); if (tbl.size() > kSegment) rc = 0; }   // v18.39: up to one full segment (the reader has always accepted kSegment)
                if (rc == 1) {
                    std::vector<u8> pay; Counters dummy; encode_segment(tbl.data(), tbl.size(), 20, Hint(), pay, dummy);
                    bool modeled = pay.size() < tbl.size();
                    h.defl = true; h.deflFlag = modeled ? 1 : 0; h.deflTbl = modeled ? pay : tbl; h.deflRaw = tbl.size(); h.deflCount = recs.size(); h.xTotal = xt; h.dStride = pinfo.stride; h.dBpp = pinfo.bpp; h.dPix = pinfo.pix ? 1 : 0; h.dPhase = pinfo.phase; h.fileCrc = crc32(all.data(), all.size());
                    if (opt.verify) {
                        File vf; u32 c = 0; u64 cnt = 0; if (!vf.open(xp, "rb")) return fail(Status::IoError, "cannot reopen the temporary file");
                        std::vector<zl::DefRec> recs2; if (!zl::parse_recs(tbl, recs.size(), recs2)) return fail(Status::Corrupt, "verification failed: the stream table does not parse");
                        try { zl::rebuild(vf.f, xt, recs2, [&](const u8* q, size_t k) { c = crc32_update(c, q, k); cnt += k; }); } catch (const Failure& fl) { return fail(fl.status, fl.msg); }
                        if (cnt != n || c != h.fileCrc) return fail(Status::Corrupt, "verification failed: the deflate streams could not be rebuilt exactly");
                    }
                    dataPath = xp; streamLen = xt; base = 0.03;
                    tl_usedDefl = true;
                    for (const zl::DefRec& r : recs) if (r.strategy == 5 && !r.recipe.empty() && ((r.recipe[0] & 0x60) || (r.recipe[0] & 15) > 9)) tl_deflExt = true;   // older readers ignore those bits
                } else { remove_quiet(xp); xfGuard.p.clear(); }
            }
        }
        bool allowDedup = opt.dedup && n >= (opt.fast ? ((u64)8 << 20) : opt.balanced ? ((u64)8 << 20) + 1 : ((u64)2 << 20));   // Balanced: the 8 MB LZ window already covers smaller files
        if (allowDedup && opt.fast) {
            // Skip dedup in Fast mode on very low-entropy files (H0 < 2.0) to prevent rolling-hash collision thrashing
            // v18.44 (TODO 16): sample 4 places across the file, not only its start. A file that merely begins with zeros or a
            // padded header used to lose all long-range matching (16 x 1 MiB blocks repeated after a 64 KB zero header: 99.8 %).
            File df; u8 dsmp[16384];
            if (df.open(src, "rb")) {
                bool allLow = true;
                for (int k = 0; k < 4 && allLow; k++) {
                    u64 off = (n - sizeof dsmp) / 3 * (u64)k;
                    if (seek64(df.f, off) != 0) break;
                    size_t gotD = std::fread(dsmp, 1, sizeof dsmp, df.f);
                    if (gotD < 4096 || block_entropy(dsmp, gotD) >= 2.0) allLow = false;
                }
                if (allLow) allowDedup = false;
            }
        }
        if (!h.gen && !h.jpeg && !h.embedJpeg && !h.defl && !h.audio.on() && !h.stride && allowDedup) {
            CrcJob job; job.path = src; sys::Thread crcThread; crcThread.start([&job] { crc_file(&job); });
            std::vector<Match> found; u64 matched = 0; bool cancelled = false;
            #ifndef EXP_DEDUP_MIN
#define EXP_DEDUP_MIN 256
#endif
            // v18.45: with a memory limit, the duplicate finder gets a quarter of it for its table and reads the file whole only if a third fits
            const u64 ddTable = opt.memoryBudget ? std::min<u64>((u64)256 << 20, opt.memoryBudget / 4) : ((u64)256 << 20);
            const u64 ddRam = opt.memoryBudget ? std::min<u64>((u64)256 << 20, opt.memoryBudget / 3) : ((u64)256 << 20);
            const size_t ddRec = opt.memoryBudget ? (size_t)(opt.memoryBudget / 8 / kCopyRecBytes) : (size_t)-1;   // copy table: <= an eighth of the limit
            bool ok = find_duplicates(src, n, ddTable, [&](double f) { return !progress || progress(0.03 * f, 0); }, found, matched, cancelled, opt.fast ? 16 : (u64)EXP_DEDUP_MIN, ddRam, ddRec);
            crcThread.join();
            if (!ok) return fail(cancelled ? Status::Cancelled : Status::IoError, cancelled ? "cancelled" : "could not read the source file");
            base = 0.03;
            // v18.44: weak duplication (< 10 %) in Fast/Balanced loses to the record transform on record files (ledger rows:
            // +8 % with dedup); when records win the sample trial, keep the records and drop the copies
            int rR = 0; std::vector<u8> rM;
            if (job.ok && matched >= std::max<u64>(n / 100, (u64)65536) && (opt.fast || opt.balanced) && opt.detect && matched < n / 10 && n >= ((u64)1 << 20)
                && detect_records(src, n, opt.fast ? 1 : 2, 0, rR, rM)) { h.rec = rR; h.recMask = rM; }
            else if (job.ok && matched >= std::max<u64>(n / 100, (u64)65536)) {
                h.dedup = true; h.matches = std::move(found); h.fileCrc = job.crc; streamLen = n - matched; runs = make_runs(h.matches, n);
            }
        }
        if (!opt.fast) {
            if (!h.gen && !h.jpeg && !h.embedJpeg && !h.defl && !h.dedup && !h.rec && !h.audio.on() && !h.stride && opt.detect) detect_structure(src, n, h, false, opt.balanced ? 2 : 22);   // Balanced: trial with its own fast codec
            else if (h.dedup && opt.detect) detect_structure(src, n, h, true, opt.balanced ? 2 : 22);            // copy records + executable filter
        }
        Options effOpt = opt;
        if (h.stride || h.grid.on() || (h.defl && h.dStride)) effOpt.fast = false;
        unsigned wantThreads = effOpt.threads ? effOpt.threads : std::min(sys::hardware_threads(), 16u);
        double segSampleH0 = 5.0; // Sample entropy for adaptive segment sizing
        if (effOpt.fast && !h.dedup && streamLen >= 16384u) { // Probe sample for entropy & byte-plane shuffle
            File sf; std::vector<u8> ssmp(65536); // 64 KB sample buffer
            if (sf.open(dataPath, "rb")) { // Open input stream for quick probe
                size_t gotS = std::fread(ssmp.data(), 1, ssmp.size(), sf.f); // Read up to 64 KB
                if (gotS >= 4096) { // Sufficient sample size
                    segSampleH0 = block_entropy(ssmp.data(), gotS); // Measure baseline H0
                    if (opt.detect && !h.gen && !h.jpeg && !h.embedJpeg && !h.defl && !h.rec && !h.audio.on() && !h.stride && !h.grid.on() && !h.exec && segSampleH0 > 1.5) { // Eligible for byte-plane shuffle
                        int bestStride = 0; double bestH0 = segSampleH0; // Track best stride candidate
                        std::vector<u8> trial(gotS); // Scratch buffer for stride trial
                        for (int cand : {2, 4, 8}) { // Test 16-bit, 32-bit, and 64-bit record widths
                            std::memcpy(trial.data(), ssmp.data(), gotS); // Copy raw sample
                            byte_plane_shuffle_delta(trial.data(), gotS, cand, true); // Apply forward shuffle+delta
                            double ch = block_entropy(trial.data(), gotS); // Measure post-transform H0
                            if (ch < bestH0) { bestH0 = ch; bestStride = cand; } // Keep lowest entropy stride
                        } // End stride trial loop
                        if (bestStride && bestH0 + 0.35 < segSampleH0) { h.bshuf = bestStride; segSampleH0 = bestH0; } // Accept only on >= 0.35 b/B drop
                    } // End byte-plane shuffle probe
                } // End sample size check
            } // End file open check
        } // End fast-mode sample probe
        // v18.44 (TODO 17): fixed-width records for Fast and Balanced. Candidate record lengths come from byte equality at
        // each lag (integer counts on a 64 KB sample); the best few are trial-coded on a sample with the real codec, with a
        // per-column choice of raw or delta, against the current choice (plain or byte-plane shuffle). Kept only if >= 3 % smaller.
        if ((effOpt.fast || opt.balanced) && opt.detect && !h.dedup && !h.rec && streamLen >= ((u64)1 << 20) && !h.gen && !h.jpeg && !h.embedJpeg && !h.defl
            && !h.audio.on() && !h.stride && !h.grid.on() && !h.exec) {
            int rR = 0; std::vector<u8> rM;
            if (detect_records(dataPath, streamLen, effOpt.fast ? 1 : 2, h.bshuf, rR, rM)) { h.rec = rR; h.recMask = rM; h.bshuf = 0; }
        }
        // TODO item 4: the segment size must not depend on the thread count, or -t 1 and -t 8 write different files.
        // 8 MiB segments everywhere (the former single-thread choice, best ratio); bigger files still run in parallel per segment.
        h.segCode = (effOpt.blockCode >= 0 && effOpt.blockCode <= 5) ? effOpt.blockCode : 0; (void)wantThreads; (void)segSampleH0; // v18.42: user-chosen, deterministic
        const size_t segSize = seg_size_from_code(h.segCode);
        u64 nseg = (streamLen + segSize - 1) / segSize;
        unsigned threads = 1;
        plan(effOpt, nseg, threads, h.tbMax);
        if (opt.memoryBudget && per_thread_bytes(h.tbMax) + kFixedBytes > opt.memoryBudget)   // v18.45 (TODO 20): a real limit, not only a thread cap
            return fail(Status::LimitExceeded, std::string(opt.balanced ? "Balanced" : effOpt.fast ? "Fast" : "Max") + " mode needs at least " + std::to_string((per_thread_bytes(h.tbMax) + kFixedBytes) >> 20) + " MB; the memory limit is " + std::to_string(opt.memoryBudget >> 20) + " MB");


        fs::path dir = opt.outDir.empty() ? src.parent_path() : opt.outDir; if (dir.empty()) dir = ".";
        fs::path finalPath = unique_path(dir, to_utf8(src.stem()) + extension());
        tmp = finalPath; tmp += ".tmp";
        File out; if (!out.open(tmp, "wb")) return fail(Status::IoError, "cannot create the output file (folder not writable?)");
        std::vector<u8> hv = make_outer(kCodecCore); // format 2: outer header + core header + CRC-32 of the core header
        { std::vector<u8> core = make_header(h); u32 hc = crc32(core.data(), core.size()); hv.insert(hv.end(), core.begin(), core.end()); for (int i = 0; i < 4; i++) hv.push_back((u8)(hc >> (8 * i))); }
        if (std::fwrite(hv.data(), 1, hv.size(), out.f) != hv.size()) return fail(Status::IoError, "write failed");

        struct CompItem { std::vector<u8> fh, payload; };
        std::map<u64, CompItem> pending;
        bool draining = false;
        const size_t maxPending = std::max<size_t>((size_t)threads * 2u, 4u);
        std::atomic<bool> usedExt{false}, usedExt4{false}, usedExt7{false}; // v18.43: any format 3 frame written -> patch the outer header at the end (v18.48: LPC frames -> format 7)
        Shared sh; u64 written = hv.size(); sh.cn.out = hv.size();
        auto worker = [&]() {
            File f; if (!f.open(dataPath, "rb")) throw Failure{Status::IoError, "cannot open the source file"};
            std::vector<u8> seg(segSize), payload, check;
            std::unique_ptr<Model> threadModel;
            std::unique_ptr<fast::FastScratch> threadFast;
            if (h.tbMax != 1) threadModel.reset(new Model());
            if (h.tbMax == 1 || h.tbMax >= 16) threadFast.reset(new fast::FastScratch()); // v18.43: Max also trial-codes each block with Fast
            std::vector<u8> alt; // v18.43: trial payload for the extended frame kinds
            std::vector<u8> lpcBuf; // v18.48: LPC audio frame trial
            for (;;) {
                u64 idx = sh.nextSeg.fetch_add(1);
                if (idx >= nseg || sh.cn.cancel.load()) return;
                size_t L = (size_t)std::min<u64>(segSize, streamLen - idx * segSize);
                if (h.dedup ? !read_literals(f.f, runs, idx * segSize, L, seg.data()) : (seek64(f.f, idx * segSize) != 0 || std::fread(seg.data(), 1, L, f.f) != L)) throw Failure{Status::IoError, "could not read the source file (changed while reading?)"};
                u32 crc = crc32(seg.data(), L);
                // v18.48: LPC audio frame trial on the original PCM (before the mode's own audio transform)
                Hint lpcHint; bool lpcTry = false;
                if (h.audio.on() && !h.grid.on() && !h.exec && !h.bshuf && !h.rec) { lpcHint = make_hint(h, idx * segSize, L, 1); lpcTry = lpc_eligible(lpcHint); }
                if (lpcTry) encode_lpc_frame(seg.data(), L, lpcHint, lpcBuf, nullptr);
                int code = h.audio.on() ? choose_audio_code(h, seg.data(), L, idx * segSize, h.tbMax) : 0;
                Hint hint = make_hint(h, idx * segSize, L, code);
                size_t gts = 0, gte = 0; bool gridOn = grid_region(h.grid, idx * segSize, L, gts, gte);
                if (hint.ate > hint.ats && h.tbMax != 2) AudioCodec(h.audio.channels, h.audio.width, code - 1).forward(seg.data() + hint.ats, (size_t)((hint.ate - hint.ats) / (u64)h.audio.frame()));
                if (gridOn) GridCodec(h.grid).forward(seg.data() + gts, gte - gts);
                if (h.exec) exec_filter(seg.data(), L, idx * segSize, h.exec, true);
                if (h.bshuf) { thread_local std::vector<u8> bsTmp; byte_plane_shuffle_delta(seg.data(), L, h.bshuf, true, &bsTmp); } // Reusable thread-local scratch
                if (h.rec) { thread_local std::vector<u8> rcTmp; rec_transform(seg.data(), L, h.rec, h.recMask, true, rcTmp); }   // v18.44
                bool noHarmSkip = (!h.audio.on() && !h.stride && !h.grid.on() && !h.exec && !h.bshuf && !h.rec && !h.defl && is_incompressible_no_harm(seg.data(), L));
                bool modeled = false;
                if (noHarmSkip) {
                    sh.cn.done.fetch_add(L, std::memory_order_relaxed);
                    sh.cn.out.fetch_add(L, std::memory_order_relaxed);
                } else {
                    encode_segment(seg.data(), L, h.tbMax, hint, payload, sh.cn, threadModel.get(), threadFast.get());
                    modeled = payload.size() < L;
                }
                int kind = 0; // v18.43: 0 = file codec / raw, kFrameSplit, kFrameAlt (format 3)
                if (!noHarmSkip && code == 0) {
                    bool got = false;
                    if (h.tbMax >= 16) { Counters dummy; encode_segment(seg.data(), L, 1, hint, alt, dummy, nullptr, threadFast.get()); got = true; }   // TODO 13
                    else got = encode_split(seg.data(), L, h.tbMax, hint, alt, threadModel.get(), threadFast.get());                                 // TODO 14
                    if (got && alt.size() < (modeled ? payload.size() : L)) { payload.swap(alt); kind = h.tbMax >= 16 ? kFrameAlt : kFrameSplit; modeled = false; usedExt.store(true); }
                }
                if (lpcTry && lpcBuf.size() < (modeled || kind ? payload.size() : L)) {   // v18.48: LPC audio frame, kept only when smaller
                    payload.swap(lpcBuf); kind = kFrameLpc; modeled = false; usedExt.store(true); usedExt7.store(true);
                }
                if ((modeled || kind) && opt.verify) {
                    check.resize(L); decode_frame(kind, payload.data(), payload.size(), check.data(), L, h.tbMax, kind == kFrameLpc ? lpcHint : hint, nullptr, threadModel.get());
                    if (h.bshuf) { thread_local std::vector<u8> bsTmp; byte_plane_shuffle_delta(check.data(), L, h.bshuf, false, &bsTmp); }
                    if (h.rec) { thread_local std::vector<u8> rcTmp; rec_transform(check.data(), L, h.rec, h.recMask, false, rcTmp); }
                    if (h.exec) exec_filter(check.data(), L, idx * segSize, h.exec, false);
                    if (gridOn) GridCodec(h.grid).inverse(check.data() + gts, gte - gts);
                    if (hint.ate > hint.ats && h.tbMax != 2 && kind != kFrameLpc) AudioCodec(h.audio.channels, h.audio.width, code - 1).inverse(check.data() + hint.ats, (size_t)((hint.ate - hint.ats) / (u64)h.audio.frame()));
                    if (crc32(check.data(), L) != crc) throw Failure{Status::Corrupt, "verification failed: decoded data differs from the original"};
                }
                if (!modeled && !kind) {
                    if (hint.ate > hint.ats || gridOn || h.exec || h.bshuf || h.rec) { if (h.dedup ? !read_literals(f.f, runs, idx * segSize, L, seg.data()) : (seek64(f.f, idx * segSize) != 0 || std::fread(seg.data(), 1, L, f.f) != L)) throw Failure{Status::IoError, "could not read the source file"}; }
                    payload.assign(seg.begin(), seg.begin() + L);
                }
                std::vector<u8> fh; put_varint(fh, ((u64)payload.size() << 3) | (u64)((modeled ? code : kind) << 1) | (modeled ? 1u : 0u));
                for (int i = 0; i < 4; i++) fh.push_back((u8)(crc >> (8 * i)));

                // Non-blocking reorder queue: insert and immediately steal next segment unless draining head
                bool doDrain = false;
                {
                    sys::Lock l(sh.m);
                    while (idx != sh.nextWrite && pending.size() >= maxPending && !sh.cn.cancel.load()) sh.cv.wait(sh.m);
                    if (sh.cn.cancel.load()) return;
                    CompItem item; item.fh = std::move(fh); item.payload.swap(payload);
                    pending.emplace(idx, std::move(item));
                    if (!draining && pending.count(sh.nextWrite)) { draining = true; doDrain = true; }
                }
                while (doDrain) {
                    CompItem cur;
                    {
                        sys::Lock l(sh.m);
                        auto it = pending.find(sh.nextWrite);
                        if (it == pending.end() || sh.cn.cancel.load()) { draining = false; sh.cv.notify_all(); break; }
                        cur = std::move(it->second);
                        pending.erase(it);
                    }
                    if (std::fwrite(cur.fh.data(), 1, cur.fh.size(), out.f) != cur.fh.size() ||
                        std::fwrite(cur.payload.data(), 1, cur.payload.size(), out.f) != cur.payload.size()) {
                        sys::Lock l(sh.m);
                        draining = false; sh.failed = true; sh.st = Status::DiskFull; sh.msg = "write failed (disk full?)"; sh.cn.cancel = true; sh.cv.notify_all(); return;
                    }
                    {
                        sys::Lock l(sh.m);
                        written += cur.fh.size() + cur.payload.size();
                        sh.nextWrite++;
                        sh.cv.notify_all();
                    }
                }
            }
        };
        ProgressFn mapped = progress ? ProgressFn([&](double f, u64 o) { return progress(base + (1.0 - base) * f, o); }) : ProgressFn();
        run_workers(sh, threads, streamLen, worker, mapped);
        if (sh.failed) { out.close(); remove_quiet(tmp); return fail(sh.st, sh.msg); }
        if (sh.userCancel || sh.nextWrite != nseg) { out.close(); remove_quiet(tmp); return fail(Status::Cancelled, "cancelled"); }
        // 18.40-18.42 refuse non-dedup files compressed beyond 4096:1 (e.g. large zero files) as "damaged": mark those format 3 so they
        // get the clear "made by a newer version" message instead
        if (!h.dedup && written <= (~(u64)0 - kSegment) / 4096 && streamLen > written * 4096 + kSegment) usedExt.store(true);
        if (tl_deflExt || h.rec) { usedExt.store(true); usedExt4.store(true); }   // v18.44 features: format 4
        // v18.47: a multi-scan (progressive) JPEG payload (first byte 0) needs format 6, so 18.46 and older refuse it cleanly
        const bool usedExt7f = usedExt7.load();
        bool usedExt6 = usedExt7f || (h.jpeg && !h.jpegPayload.empty() && h.jpegPayload[0] == 0);
        for (const auto& e : h.embedJpegs) if (!e.payload.empty() && e.payload[0] == 0) usedExt6 = true;
        if (usedExt6) { usedExt.store(true); usedExt4.store(true); }
        if (usedExt.load()) {   // v18.43: the file uses format 3 frames - mark it so that 18.40-18.42 refuse it with a clear message
            std::vector<u8> ob = make_outer(kCodecCore, usedExt7f ? 5 : usedExt6 ? 4 : usedExt4.load() ? 2 : 1);
            if (std::fflush(out.f) != 0 || seek64(out.f, 0) != 0 || std::fwrite(ob.data(), 1, ob.size(), out.f) != ob.size()) { out.close(); remove_quiet(tmp); return fail(Status::IoError, "write failed"); }
        }
        if (std::fflush(out.f) != 0) { out.close(); remove_quiet(tmp); return fail(Status::DiskFull, "write failed (disk full?)"); }
        out.close();
        rename_retry(tmp, finalPath, ec);
        if (ec) { remove_quiet(tmp); return fail(Status::IoError, "cannot finalize the output file: " + ec.message()); }
        Result r; r.inSize = n; r.outSize = written; r.outPath = finalPath; r.storedName = h.name;
        if (progress) progress(1.0, written);
        return r;
    } catch (const std::bad_alloc&) { if (!tmp.empty()) remove_quiet(tmp); return fail(Status::OutOfMemory, "not enough memory");
    } catch (const std::exception& e) { if (!tmp.empty()) remove_quiet(tmp); return fail(Status::IoError, e.what()); }
}

namespace detail {
// Restore a file whose payload is a JPEG model stream.
inline Result restore_jpeg(const fs::path& src, u64 fileSize, const Header& h, const Options& opt, const ProgressFn& progress) {
    fs::path tmp;
    try {
        std::vector<u8> file;
        if (!jpeg_restore(h.jpegPayload, file) || file.size() != h.total || crc32(file.data(), file.size()) != h.fileCrc)
            return fail(Status::Corrupt, "file is damaged: the JPEG could not be rebuilt exactly");
        std::string name = safe_name(h.name);
        fs::path dir = opt.outDir.empty() ? src.parent_path() : opt.outDir; if (dir.empty()) dir = ".";
        { std::error_code e2; auto sp = fs::space(dir, e2); if (!e2 && sp.available < h.total) return fail(Status::DiskFull, "not enough free disk space for the restored file"); }
        fs::path finalPath = unique_path(dir, name); tmp = finalPath; tmp += ".tmp";
        File out; if (!out.open(tmp, "wb")) return fail(Status::IoError, "cannot create the output file (folder not writable?)");
        if (std::fwrite(file.data(), 1, file.size(), out.f) != file.size() || std::fflush(out.f) != 0) { out.close(); remove_quiet(tmp); return fail(Status::DiskFull, "write failed (disk full?)"); }
        out.close();
        std::error_code ec; rename_retry(tmp, finalPath, ec);
        if (ec) { remove_quiet(tmp); return fail(Status::IoError, "cannot finalize the output file: " + ec.message()); }
        if (progress) progress(1.0, h.total);
        Result r; r.inSize = fileSize; r.outSize = h.total; r.outPath = finalPath; r.storedName = h.name; return r;
    } catch (const std::exception& e) { if (!tmp.empty()) remove_quiet(tmp); return fail(Status::IoError, e.what()); }
}
// Restore a file recognised as generator output (MT19937): rebuild it from the stored state.
inline Result restore_generated(const fs::path& src, u64 fileSize, const Header& h, const Options& opt, const ProgressFn& progress) {
    fs::path tmp;
    try {
        std::string name = safe_name(h.name);
        fs::path dir = opt.outDir.empty() ? src.parent_path() : opt.outDir; if (dir.empty()) dir = ".";
        { std::error_code e2; auto sp = fs::space(dir, e2); if (!e2 && sp.available < h.total) return fail(Status::DiskFull, "not enough free disk space for the restored file"); }
        fs::path finalPath = unique_path(dir, name); tmp = finalPath; tmp += ".tmp";
        File out; if (!out.open(tmp, "wb")) return fail(Status::IoError, "cannot create the output file (folder not writable?)");
        u32 w[624]; for (int i = 0; i < 624; i++) w[i] = rd32le(&h.genPrefix[(size_t)i * 4]);
        Mt19937Stream mt(w); u32 crc = 0; u64 words = (h.total - h.genTail.size()) / 4, done = 0;
        std::vector<u8> buf((size_t)4 << 20);
        auto emit = [&](const u8* p, size_t n) { if (std::fwrite(p, 1, n, out.f) != n) throw Failure{Status::DiskFull, "write failed (disk full?)"}; crc = crc32_update(crc, p, n); };
        emit(h.genPrefix.data(), h.genPrefix.size()); done = 624;
        while (done < words) {
            size_t cnt = (size_t)std::min<u64>(buf.size() / 4, words - done);
            for (size_t i = 0; i < cnt; i++) { u32 v = mt.next(); buf[i * 4] = (u8)v; buf[i * 4 + 1] = (u8)(v >> 8); buf[i * 4 + 2] = (u8)(v >> 16); buf[i * 4 + 3] = (u8)(v >> 24); }
            emit(buf.data(), cnt * 4); done += cnt;
            if (progress && !progress((double)done / (double)words, done * 4)) { out.close(); remove_quiet(tmp); return fail(Status::Cancelled, "cancelled"); }
        }
        if (!h.genTail.empty()) emit(h.genTail.data(), h.genTail.size());
        if (std::fflush(out.f) != 0) throw Failure{Status::DiskFull, "write failed (disk full?)"};
        out.close();
        if (crc != h.fileCrc) { remove_quiet(tmp); return fail(Status::Corrupt, "file is damaged: checksum does not match"); }
        std::error_code ec; rename_retry(tmp, finalPath, ec);
        if (ec) { remove_quiet(tmp); return fail(Status::IoError, "cannot finalize the output file: " + ec.message()); }
        Result r; r.inSize = fileSize; r.outSize = h.total; r.outPath = finalPath; r.storedName = h.name; return r;
    } catch (const Failure& f) { if (!tmp.empty()) remove_quiet(tmp); return fail(f.status, f.msg);
    } catch (const std::exception& e) { if (!tmp.empty()) remove_quiet(tmp); return fail(Status::IoError, e.what()); }
}
}  // namespace detail

// Restore a .3p file under its original name and extension (read from the metadata).
// v18.39: Fast mode's light model can do worse on unwrapped deflate data (e.g. bilevel scans) than the original deflate,
// so when the transform was used, Fast also compresses without it and keeps the smaller file (never worse than v18.38).
inline Result compress_file(const fs::path& src, const Options& optIn, const ProgressFn& progress) {
    using namespace detail;
    // v18.45 (TODO 20): under a memory limit, skip the deflate / JPEG models when the file is too big for them (they hold
    // the file and its decoded streams in memory: up to ~3 x its size)
    Options opt = optIn;
    if (opt.memoryBudget && !opt.turbo) { std::error_code ec; u64 n = (u64)fs::file_size(src, ec); if (!ec && n * 3 + ((u64)64 << 20) > opt.memoryBudget) opt.noUnwrap = true; }
    Result r = compress_file_impl(src, opt, progress);
    // v18.43 (TODO 13): Max must never be larger than Fast. Blocks already fall back to Fast one by one; this also covers the
    // file-level steps only Fast takes (byte-plane shuffle, its segment layout). Fast costs ~5 % of Max's time.
    if (r.status == Status::Ok && !opt.turbo && !opt.fast && !opt.balanced) {
        std::error_code ec; fs::path dir = unique_path(r.outPath.parent_path().empty() ? fs::path(".") : r.outPath.parent_path(), ".p3alt");
        if (fs::create_directories(dir, ec) && !ec) {
            Options o2 = opt; o2.fast = true; o2.outDir = dir;
            Result r2 = compress_file(src, o2, ProgressFn());
            if (r2.status == Status::Ok && r2.outSize < r.outSize) {
                fs::remove(r.outPath, ec); rename_retry(r2.outPath, r.outPath, ec);
                if (!ec) r.outSize = r2.outSize;
            }
            fs::remove_all(dir, ec);
        }
        return r;
    }
    if (r.status != Status::Ok || opt.turbo || opt.noDeflate || !opt.fast || opt.balanced || !tl_usedDefl) return r;
    std::error_code ec; fs::path dir = unique_path(r.outPath.parent_path().empty() ? fs::path(".") : r.outPath.parent_path(), ".p3alt");
    if (!fs::create_directories(dir, ec) || ec) return r;
    Options o2 = opt; o2.noDeflate = true; o2.outDir = dir;
    Result r2 = compress_file_impl(src, o2, ProgressFn());
    if (r2.status == Status::Ok && r2.outSize < r.outSize) {
        fs::remove(r.outPath, ec); rename_retry(r2.outPath, r.outPath, ec);
        if (!ec) { r.outSize = r2.outSize; }
    }
    fs::remove_all(dir, ec);
    return r;
}

// Restore a single-file .3p (any mode) next to it or into opt.outDir.
inline Result restore_file(const fs::path& src, const Options& opt, const ProgressFn& progress) {
    using namespace detail;
    if (is_turbo_file(src)) return restore_turbo(src, opt, progress);
    fs::path tmp;
    try {
        std::error_code ec;
        u64 fileSize = (u64)fs::file_size(src, ec); if (ec) return fail(Status::IoError, "cannot read file size: " + ec.message());
        Header h;
        { File f; if (!f.open(src, "rb")) return fail(Status::IoError, "cannot open the file"); if (!read_header(f.f, h, fileSize)) return fail(h.err.find("damaged") != std::string::npos || h.err.find("truncated") != std::string::npos ? Status::Corrupt : Status::BadFormat, h.err.empty() ? "not a valid .3p file" : h.err); }
        if (opt.maxOutputBytes && (h.total > opt.maxOutputBytes || (h.defl && h.xTotal > 2 * opt.maxOutputBytes + kSegment))) return fail(Status::LimitExceeded, "restored file would be larger than the allowed limit");
        if (h.gen) return restore_generated(src, fileSize, h, opt, progress);
        if (h.jpeg) return restore_jpeg(src, fileSize, h, opt, progress);
        const u64 streamLen = h.dedup ? h.litTotal : h.defl ? h.xTotal : h.embedJpeg ? h.embedGapTotal : h.total;
        const size_t segSize = seg_size_from_code(h.segCode);
        u64 nseg = streamLen ? ((streamLen - 1) / segSize + 1) : 0;
        // v18.43: each block costs >= 5 bytes of frame, which bounds the block count; the former 4096:1 ratio bound refused valid all-zero files
        if (nseg > fileSize / 5) return fail(Status::BadFormat, "not a valid .3p file (damaged header)");
        std::vector<zl::DefRec> drecs;
        if (h.defl) {
            std::vector<u8> tbl;
            if (h.deflFlag) { tbl.resize((size_t)h.deflRaw); try { decode_segment(h.deflTbl.data(), h.deflTbl.size(), tbl.data(), tbl.size(), 20, Hint(), nullptr); } catch (const Failure&) { return fail(Status::Corrupt, "file is damaged (stream table)"); } }
            else tbl = h.deflTbl;
            if (tbl.size() != h.deflRaw || !zl::parse_recs(tbl, h.deflCount, drecs)) return fail(Status::Corrupt, "file is damaged (stream table)");
        }

        struct Frame { u64 off = 0, plen = 0; u32 crc = 0; bool modeled = false; int code = 0, kind = 0; };
        std::vector<Frame> frames((size_t)nseg);
        { File f; if (!f.open(src, "rb") || seek64(f.f, h.bytes) != 0) return fail(Status::IoError, "cannot open the file");
          u64 pos = h.bytes;
          for (u64 i = 0; i < nseg; i++) {
              u64 v = 0, used = 0; u8 c4[4];
              if (!get_varint(f.f, v, used) || std::fread(c4, 1, 4, f.f) != 4) return fail(Status::Corrupt, "file is truncated or damaged");
              Frame& fr = frames[(size_t)i]; fr.plen = v >> 3; fr.modeled = (v & 1) != 0; fr.code = (int)((v >> 1) & 3);
              if (!fr.modeled && fr.code) {   // v18.43: format 3 frame kinds (split / alt), only valid in files that carry the flag
                  if (!(h.oflags & kFlagExt) || (fr.code != kFrameSplit && fr.code != kFrameAlt && !(fr.code == kFrameLpc && (h.oflags & kFlagExt7)))) return fail(Status::Corrupt, "file is damaged (unknown block kind)");
                  fr.kind = fr.code; fr.code = 0;
              }
              fr.crc = (u32)c4[0] | ((u32)c4[1] << 8) | ((u32)c4[2] << 16) | ((u32)c4[3] << 24);
              if (used > fileSize - pos || fileSize - pos - used < 4) return fail(Status::Corrupt, "file is truncated or damaged");
              fr.off = pos + used + 4;
              u64 L = std::min<u64>(segSize, streamLen - i * segSize);
              if (fr.plen > L || (!fr.modeled && !fr.kind && fr.plen != L) || fr.plen > fileSize - fr.off) return fail(Status::Corrupt, "file is truncated or damaged");
              pos = fr.off + fr.plen; if (seek64(f.f, pos) != 0) return fail(Status::Corrupt, "file is truncated or damaged");
          } }

        std::string name = safe_name(h.name);
        fs::path dir = opt.outDir.empty() ? src.parent_path() : opt.outDir; if (dir.empty()) dir = ".";
        { std::error_code e2; auto sp = fs::space(dir, e2); if (!e2 && sp.available < h.total + (h.defl ? h.xTotal : h.embedJpeg ? h.embedGapTotal : 0)) return fail(Status::DiskFull, "not enough free disk space for the restored file"); }
        fs::path finalPath = unique_path(dir, name);
        tmp = finalPath; tmp += ".tmp";
        File out; if (!out.open(tmp, "wb")) return fail(Status::IoError, "cannot create the output file (folder not writable?)");

        unsigned threads = pick_threads(opt, nseg, h.tbMax);
        if (opt.memoryBudget && (u64)h.matches.size() * kCopyRecBytes > opt.memoryBudget / 2)
            return fail(Status::LimitExceeded, "this file's copy table needs about " + std::to_string(((u64)h.matches.size() * kCopyRecBytes) >> 20) + " MB to restore; the memory limit is " + std::to_string(opt.memoryBudget >> 20) + " MB");
        if (opt.memoryBudget && per_thread_bytes(h.tbMax) + kFixedBytes > opt.memoryBudget)
            return fail(Status::LimitExceeded, "restoring this file needs at least " + std::to_string((per_thread_bytes(h.tbMax) + kFixedBytes) >> 20) + " MB; the memory limit is " + std::to_string(opt.memoryBudget >> 20) + " MB");
        std::map<u64, std::vector<u8>> pending;
        bool draining = false;
        const size_t maxPending = std::max<size_t>((size_t)threads * 2u, 4u);
        Shared sh;
        OutWriter writer(out.f, tmp, h.dedup ? &h.matches : nullptr, sh.cn);
        auto worker = [&]() {
            File f; if (!f.open(src, "rb")) throw Failure{Status::IoError, "cannot open the file"};
            std::vector<u8> payload, seg;
            std::unique_ptr<Model> threadModel;
            if (h.tbMax != 1) threadModel.reset(new Model());
            for (;;) {
                u64 idx = sh.nextSeg.fetch_add(1);
                if (idx >= nseg || sh.cn.cancel.load()) return;
                const Frame& fr = frames[(size_t)idx];
                size_t L = (size_t)std::min<u64>(segSize, streamLen - idx * segSize);
                payload.resize((size_t)fr.plen); seg.resize(L);
                if (seek64(f.f, fr.off) != 0 || std::fread(payload.data(), 1, payload.size(), f.f) != payload.size()) throw Failure{Status::Corrupt, "file is truncated or damaged"};
                Hint hint = make_hint(h, idx * segSize, L, fr.modeled ? fr.code : (fr.kind == kFrameLpc ? 1 : 0));   // LPC frames need the audio region
                if (fr.modeled || fr.kind) {
                    try { decode_frame(fr.kind, payload.data(), payload.size(), seg.data(), L, h.tbMax, hint, &sh.cn, threadModel.get()); }
                    catch (Failure& x) {                                // say which block is damaged
                        if (x.status == Status::Corrupt) {
                            std::string why = x.msg; size_t k = why.find('('); if (why.rfind("file is damaged", 0) == 0) why = k != std::string::npos ? why.substr(k + 1, why.size() - k - 2) : "bad data";
                            x.msg = "file is damaged: block " + std::to_string(idx + 1) + " of " + std::to_string(nseg) + " (" + (h.dedup || h.defl || h.embedJpeg ? "stream" : "original") + " bytes " + std::to_string(idx * segSize) + "-" + std::to_string(idx * segSize + L - 1) + ") cannot be decoded (" + why + ")";
                        }
                        throw;
                    }
                    if (h.bshuf) { thread_local std::vector<u8> bsTmp; byte_plane_shuffle_delta(seg.data(), L, h.bshuf, false, &bsTmp); }
                    if (h.rec) { thread_local std::vector<u8> rcTmp; rec_transform(seg.data(), L, h.rec, h.recMask, false, rcTmp); }   // v18.44
                    if (h.exec) exec_filter(seg.data(), L, idx * segSize, h.exec, false);
                    { size_t gts = 0, gte = 0; if (grid_region(h.grid, idx * segSize, L, gts, gte)) GridCodec(h.grid).inverse(seg.data() + gts, gte - gts); }
                    if (hint.ate > hint.ats && h.tbMax != 2 && fr.kind != kFrameLpc) AudioCodec(h.audio.channels, h.audio.width, fr.code - 1).inverse(seg.data() + hint.ats, (size_t)((hint.ate - hint.ats) / (u64)h.audio.frame()));
                }
                else { std::memcpy(seg.data(), payload.data(), L); sh.cn.done.fetch_add(L); sh.cn.out.fetch_add(L); }
                if (crc32(seg.data(), L) != fr.crc) throw Failure{Status::Corrupt, "file is damaged: block " + std::to_string(idx + 1) + " of " + std::to_string(nseg) + " (" + (h.dedup || h.defl || h.embedJpeg ? "stream" : "original") + " bytes " + std::to_string(idx * segSize) + "-" + std::to_string(idx * segSize + L - 1) + ") failed its checksum"};

                bool doDrain = false;
                {
                    sys::Lock l(sh.m);
                    while (idx != sh.nextWrite && pending.size() >= maxPending && !sh.cn.cancel.load()) sh.cv.wait(sh.m);
                    if (sh.cn.cancel.load()) return;
                    pending.emplace(idx, std::move(seg));
                    if (!draining && pending.count(sh.nextWrite)) { draining = true; doDrain = true; }
                }
                while (doDrain) {
                    std::vector<u8> cur;
                    {
                        sys::Lock l(sh.m);
                        auto it = pending.find(sh.nextWrite);
                        if (it == pending.end() || sh.cn.cancel.load()) { draining = false; sh.cv.notify_all(); break; }
                        cur = std::move(it->second);
                        pending.erase(it);
                    }
                    try { writer.append(cur.data(), cur.size()); }
                    catch (...) { sys::Lock l(sh.m); draining = false; sh.cv.notify_all(); throw; }
                    {
                        sys::Lock l(sh.m);
                        sh.nextWrite++;
                        sh.cv.notify_all();
                    }
                }
            }
        };
        run_workers(sh, threads, streamLen, worker, progress);
        if (sh.failed) { out.close(); remove_quiet(tmp); return fail(sh.st, sh.msg); }
        if (sh.userCancel || sh.nextWrite != nseg) { out.close(); remove_quiet(tmp); return fail(Status::Cancelled, "cancelled"); }
        try { writer.finish(); } catch (const Failure& f) { out.close(); remove_quiet(tmp); return fail(f.status, f.msg); }
        if (writer.pos() != (h.defl ? h.xTotal : h.embedJpeg ? h.embedGapTotal : h.total) || (h.dedup && writer.crc() != h.fileCrc)) { out.close(); remove_quiet(tmp); return fail(Status::Corrupt, "file is damaged: checksum does not match"); }
        if (std::fflush(out.f) != 0) { out.close(); remove_quiet(tmp); return fail(Status::DiskFull, "write failed (disk full?)"); }
        out.close();
        if (h.defl) {                                            // second pass: put the deflate streams back
            fs::path tmp2 = finalPath; tmp2 += ".rb.tmp";
            { File xin, fo; if (!xin.open(tmp, "rb") || !fo.open(tmp2, "wb")) { remove_quiet(tmp); remove_quiet(tmp2); return fail(Status::IoError, "cannot create the output file (folder not writable?)"); }
              u32 crc = 0; u64 cnt = 0; std::string err; Status es = Status::Ok;
              try { zl::rebuild(xin.f, h.xTotal, drecs, [&](const u8* q, size_t k) { if (std::fwrite(q, 1, k, fo.f) != k) throw Failure{Status::DiskFull, "write failed (disk full?)"}; crc = crc32_update(crc, q, k); cnt += k; }); }
              catch (const Failure& fl) { err = fl.msg; es = fl.status; }
              if (es == Status::Ok && std::fflush(fo.f) != 0) { err = "write failed (disk full?)"; es = Status::DiskFull; }
              if (es == Status::Ok && (cnt != h.total || crc != h.fileCrc)) { err = "file is damaged: checksum does not match"; es = Status::Corrupt; }
              fo.close(); xin.close();
              if (es != Status::Ok) { remove_quiet(tmp); remove_quiet(tmp2); return fail(es, err); } }
            remove_quiet(tmp); tmp = tmp2;
        } else if (h.embedJpeg) { // second pass: restore embedded JPEGs in parallel and splice back into container
            // Rebuild each JPEG from its model payload on worker threads; any mismatch fails the restore.
            std::vector<std::vector<u8>> restored(h.embedJpegs.size());
            std::atomic<size_t> nextIdx{0};
            std::atomic<bool> jOk{true};
            unsigned jThreads = opt.threads ? opt.threads : std::min(sys::hardware_threads(), 16u);
            jThreads = (unsigned)std::min<size_t>(std::max(1u, jThreads), h.embedJpegs.size());
            auto jWorker = [&]() {
                for (;;) {
                    size_t k = nextIdx.fetch_add(1);
                    if (k >= h.embedJpegs.size() || !jOk.load(std::memory_order_relaxed)) break;
                    std::vector<u8> jf;
                    if (!jpeg_restore(h.embedJpegs[k].payload, jf) || jf.size() != h.embedJpegs[k].origLen) {
                        jOk.store(false, std::memory_order_relaxed);
                        break;
                    }
                    restored[k] = std::move(jf);
                }
            };
            if (jThreads == 1) {
                jWorker();
            } else {
                std::vector<std::unique_ptr<sys::Thread>> th;
                for (unsigned ti = 0; ti < jThreads; ti++) {
                    th.emplace_back(new sys::Thread());
                    if (!th.back()->start(jWorker)) th.pop_back();
                }
                if (th.empty()) jWorker();
                for (auto& t : th) t->join();
            }
            if (!jOk.load()) { remove_quiet(tmp); return fail(Status::Corrupt, "file is damaged: embedded JPEG could not be rebuilt exactly"); }
            // Splice the rebuilt JPEGs back between the stored gaps, checking size and CRC-32 of the result.
            fs::path tmp2 = finalPath; tmp2 += ".ej.tmp";
            {
                File xin, fo;
                if (!xin.open(tmp, "rb") || !fo.open(tmp2, "wb")) { remove_quiet(tmp); remove_quiet(tmp2); return fail(Status::IoError, "cannot create the output file (folder not writable?)"); }
                u32 crc = 0; u64 cnt = 0, consumed = 0; std::string err; Status es = Status::Ok;
                std::vector<u8> buf((size_t)1 << 20);
                auto copyGap = [&](u64 k) {
                    while (k) {
                        size_t c = (size_t)std::min<u64>(k, buf.size());
                        if (std::fread(buf.data(), 1, c, xin.f) != c) throw Failure{Status::Corrupt, "file is truncated or damaged"};
                        if (std::fwrite(buf.data(), 1, c, fo.f) != c) throw Failure{Status::DiskFull, "write failed (disk full?)"};
                        crc = crc32_update(crc, buf.data(), c); cnt += c; consumed += c; k -= c;
                    }
                };
                try {
                    for (size_t k = 0; k < h.embedJpegs.size(); k++) {
                        copyGap(h.embedJpegs[k].gap);
                        const auto& jf = restored[k];
                        if (!jf.empty()) {
                            if (std::fwrite(jf.data(), 1, jf.size(), fo.f) != jf.size()) throw Failure{Status::DiskFull, "write failed (disk full?)"};
                            crc = crc32_update(crc, jf.data(), jf.size()); cnt += jf.size();
                        }
                    }
                    if (consumed > h.embedGapTotal) throw Failure{Status::Corrupt, "file is damaged"};
                    copyGap(h.embedGapTotal - consumed);
                } catch (const Failure& fl) { err = fl.msg; es = fl.status; }
                if (es == Status::Ok && std::fflush(fo.f) != 0) { err = "write failed (disk full?)"; es = Status::DiskFull; }
                if (es == Status::Ok && (cnt != h.total || crc != h.fileCrc)) { err = "file is damaged: checksum does not match"; es = Status::Corrupt; }
                fo.close(); xin.close();
                if (es != Status::Ok) { remove_quiet(tmp); remove_quiet(tmp2); return fail(es, err); }
            }
            remove_quiet(tmp); tmp = tmp2;
        }
        // Everything checked: the temporary file becomes the restored file.
        rename_retry(tmp, finalPath, ec);
        if (ec) { remove_quiet(tmp); return fail(Status::IoError, "cannot finalize the output file: " + ec.message()); }
        Result r; r.inSize = fileSize; r.outSize = h.total; r.outPath = finalPath; r.storedName = h.name;
        if (progress) progress(1.0, h.total);
        return r;
    } catch (const std::bad_alloc&) { if (!tmp.empty()) remove_quiet(tmp); return fail(Status::OutOfMemory, "not enough memory");
    } catch (const std::exception& e) { if (!tmp.empty()) remove_quiet(tmp); return fail(Status::IoError, e.what()); }
}

namespace detail {
namespace solid {
static const u8 kSolidMagic[4] = {'3', 'P', 'A', 0x01};

// True if a stored name marks a solid folder archive (.3pa).
inline bool is_solid_name(const std::string& name) {
    if (name.size() < 4) return false;
    std::string ext = name.substr(name.size() - 4);
    for (char& c : ext) c = (char)std::tolower((unsigned char)c);
    return ext == ".3pa";
}

// Write a 16-bit little-endian value; false on error.
inline bool write_u16(FILE* f, u16 v) {
    u8 b[2] = {(u8)(v & 0xFF), (u8)((v >> 8) & 0xFF)};
    return std::fwrite(b, 1, 2, f) == 2;
}
// Write a 32-bit little-endian value.
inline bool write_u32(FILE* f, u32 v) {
    u8 b[4] = {(u8)(v & 0xFF), (u8)((v >> 8) & 0xFF), (u8)((v >> 16) & 0xFF), (u8)((v >> 24) & 0xFF)};
    return std::fwrite(b, 1, 4, f) == 4;
}
// Write a 64-bit little-endian value.
inline bool write_u64(FILE* f, u64 v) {
    u8 b[8]; for (int i = 0; i < 8; i++) b[i] = (u8)((v >> (8 * i)) & 0xFF);
    return std::fwrite(b, 1, 8, f) == 8;
}
// Read a 16-bit little-endian value.
inline bool read_u16(FILE* f, u16& v) {
    u8 b[2]; if (std::fread(b, 1, 2, f) != 2) return false;
    v = (u16)b[0] | ((u16)b[1] << 8); return true;
}
// Read a 32-bit little-endian value.
inline bool read_u32(FILE* f, u32& v) {
    u8 b[4]; if (std::fread(b, 1, 4, f) != 4) return false;
    v = (u32)b[0] | ((u32)b[1] << 8) | ((u32)b[2] << 16) | ((u32)b[3] << 24); return true;
}
// Read a 64-bit little-endian value.
inline bool read_u64(FILE* f, u64& v) {
    u8 b[8]; if (std::fread(b, 1, 8, f) != 8) return false;
    v = 0; for (int i = 0; i < 8; i++) v |= ((u64)b[i] << (8 * i)); return true;
}

// True if a stored relative path is safe to create (no absolute paths, no "..", no drive letters).
inline bool is_safe_relpath(const std::string& rel) {
    if (rel.empty() || rel.size() > 4096) return false;
    if (rel[0] == '/' || rel[0] == '\\') return false;
    for (char ch : rel) {
        if ((unsigned char)ch < 32 || std::strchr("<>:\"|?*", ch)) return false;
    }
    static const char* kWinReserved[] = {
        "CON","PRN","AUX","NUL",
        "COM1","COM2","COM3","COM4","COM5","COM6","COM7","COM8","COM9",
        "LPT1","LPT2","LPT3","LPT4","LPT5","LPT6","LPT7","LPT8","LPT9"
    };
    size_t start = 0;
    while (start <= rel.size()) {
        size_t pos = rel.find_first_of("/\\", start);
        size_t len = (pos == std::string::npos) ? (rel.size() - start) : (pos - start);
        if (len == 0 || len > 255) return false;
        if (len == 1 && rel[start] == '.') return false;
        if (len == 2 && rel[start] == '.' && rel[start + 1] == '.') return false;
        char last = rel[start + len - 1];
        if (last == '.' || last == ' ') return false;
        std::string stem;
        for (size_t k = 0; k < len && rel[start + k] != '.'; k++) stem += (char)std::toupper((unsigned char)rel[start + k]);
        for (const char* bad : kWinReserved) if (stem == bad) return false;
        if (pos == std::string::npos) break;
        start = pos + 1;
    }
    return true;
}

// Count the files and bytes under dir (symlinks are skipped).
inline bool scan_dir(const fs::path& dir, u64& totalBytes, size_t& fileCount) {
    totalBytes = 0; fileCount = 0;
    std::error_code ec;
    if (!fs::is_directory(dir, ec)) return false;
    for (auto it = fs::recursive_directory_iterator(dir, fs::directory_options::skip_permission_denied, ec);
         !ec && it != fs::recursive_directory_iterator(); it.increment(ec)) {
        std::error_code e2;
        if (it->is_symlink(e2) || e2) continue;
        if (!it->is_regular_file(e2) || e2) continue;
        u64 sz = (u64)it->file_size(e2);
        if (!e2) { totalBytes += sz; fileCount++; }
    }
    return true;
}

inline Status pack_dir(const fs::path& dir, const fs::path& tmpContainer, u64& totalRaw, size_t& fileCount,
                       const ProgressFn& progress, std::string& errMsg) {
    struct Entry { std::string relPath; fs::path absPath; u64 size; };
    std::vector<Entry> entries;
    std::error_code ec;
    for (auto it = fs::recursive_directory_iterator(dir, fs::directory_options::skip_permission_denied, ec);
         !ec && it != fs::recursive_directory_iterator(); it.increment(ec)) {
        std::error_code e2;
        if (it->is_symlink(e2) || e2) continue;
        if (!it->is_regular_file(e2) || e2) continue;
        u64 sz = (u64)it->file_size(e2);
        if (e2) { errMsg = "cannot read file size: " + e2.message(); return Status::IoError; }
        fs::path relP = fs::relative(it->path(), dir, e2);
        if (e2) { errMsg = "cannot compute relative path: " + e2.message(); return Status::IoError; }
        std::string rel = to_utf8(relP);
        for (char& c : rel) if (c == '\\') c = '/';
        if (!is_safe_relpath(rel)) continue;
        if (entries.size() >= (1u << 24)) { errMsg = "folder exceeds maximum file count (16M)"; return Status::IoError; }
        entries.push_back({std::move(rel), it->path(), sz});
    }
    if (entries.empty()) { errMsg = "folder is empty"; return Status::IoError; }
    // Sort entries by path so archives are reproducible.
    std::sort(entries.begin(), entries.end(), [](const Entry& a, const Entry& b) {
        return a.relPath < b.relPath;
    });

    File out;
    if (!out.open(tmpContainer, "wb")) { errMsg = "cannot create temporary solid container"; return Status::IoError; }
    if (std::fwrite(kSolidMagic, 1, 4, out.f) != 4 || !write_u32(out.f, (u32)entries.size())) {
        errMsg = "write failed (disk full?)"; return Status::DiskFull;
    }
    for (const auto& e : entries) {
        if (!write_u16(out.f, (u16)e.relPath.size()) || !write_u64(out.f, e.size) ||
            std::fwrite(e.relPath.data(), 1, e.relPath.size(), out.f) != e.relPath.size()) {
            errMsg = "write failed (disk full?)"; return Status::DiskFull;
        }
    }

    std::vector<u8> buf(1u << 20);
    totalRaw = 0;
    for (const auto& e : entries) {
        if (progress && !progress(0.0, 0)) { errMsg = "cancelled"; return Status::Cancelled; }
        File in;
        if (!in.open(e.absPath, "rb")) { errMsg = "cannot open file: " + e.relPath; return Status::IoError; }
        u64 rem = e.size;
        while (rem > 0) {
            size_t chunk = (size_t)std::min<u64>(rem, buf.size());
            if (std::fread(buf.data(), 1, chunk, in.f) != chunk) { errMsg = "read failed: " + e.relPath; return Status::IoError; }
            if (std::fwrite(buf.data(), 1, chunk, out.f) != chunk) { errMsg = "write failed (disk full?)"; return Status::DiskFull; }
            rem -= chunk;
        }
        totalRaw += e.size;
    }
    if (std::fflush(out.f) != 0) { errMsg = "write failed (disk full?)"; return Status::DiskFull; }
    fileCount = entries.size();
    return Status::Ok;
}

// True if a file is a solid folder archive.
inline bool is_solid_container(const fs::path& p) {
    File in;
    if (!in.open(p, "rb")) return false;
    u8 m[4];
    return std::fread(m, 1, 4, in.f) == 4 && std::memcmp(m, kSolidMagic, 4) == 0;
}

inline Status unpack_solid(const fs::path& container, const fs::path& destDir, size_t& fileCount,
                           const ProgressFn& progress, std::string& errMsg) {
    File in;
    if (!in.open(container, "rb")) { errMsg = "cannot open solid container"; return Status::IoError; }
    u8 m[4];
    if (std::fread(m, 1, 4, in.f) != 4 || std::memcmp(m, kSolidMagic, 4) != 0) {
        errMsg = "invalid solid container header"; return Status::BadFormat;
    }
    std::error_code fsec;
    u64 cSize = (u64)fs::file_size(container, fsec);
    if (fsec) { errMsg = "cannot read solid container size"; return Status::IoError; }
    u32 count = 0;
    if (!read_u32(in.f, count) || count == 0 || count > (1u << 24) || (u64)count > cSize / 11u) {
        errMsg = "corrupt solid container"; return Status::Corrupt;
    }

    std::vector<std::pair<std::string, u64>> meta;
    meta.reserve(count);
    for (u32 i = 0; i < count; i++) {
        u16 nlen = 0; u64 sz = 0;
        if (!read_u16(in.f, nlen) || !read_u64(in.f, sz) || nlen == 0 || nlen > 4096) {
            errMsg = "corrupt solid directory table"; return Status::Corrupt;
        }
        std::string rel(nlen, '\0');
        if (std::fread(&rel[0], 1, nlen, in.f) != nlen) { errMsg = "truncated solid directory table"; return Status::Corrupt; }
        if (!is_safe_relpath(rel)) { errMsg = "unsafe path in solid archive"; return Status::BadFormat; }
        meta.push_back({std::move(rel), sz});
    }

    std::error_code ec;
    fs::create_directories(destDir, ec);
    if (ec) { errMsg = "cannot create output folder: " + ec.message(); return Status::IoError; }

    std::vector<u8> buf(1u << 20);
    for (const auto& kv : meta) {
        if (progress && !progress(1.0, 0)) { errMsg = "cancelled"; return Status::Cancelled; }
        fs::path outPath = destDir / from_utf8(kv.first);
        fs::create_directories(outPath.parent_path(), ec);
        File out;
        if (!out.open(outPath, "wb")) { errMsg = "cannot create file: " + kv.first; return Status::IoError; }
        u64 rem = kv.second;
        while (rem > 0) {
            size_t chunk = (size_t)std::min<u64>(rem, buf.size());
            if (std::fread(buf.data(), 1, chunk, in.f) != chunk) { errMsg = "truncated solid payload"; return Status::Corrupt; }
            if (std::fwrite(buf.data(), 1, chunk, out.f) != chunk) { errMsg = "write failed (disk full?)"; return Status::DiskFull; }
            rem -= chunk;
        }
        if (std::fflush(out.f) != 0) { errMsg = "write failed (disk full?)"; return Status::DiskFull; }
    }
    fileCount = count;
    return Status::Ok;
}
}  // namespace solid
}  // namespace detail

// Scan a directory recursively for total raw size and file count (used by GUI/CLI).
inline bool scan_directory(const fs::path& dir, u64& totalBytes, size_t& fileCount) {
    return detail::solid::scan_dir(dir, totalBytes, fileCount);
}

// Compress a single file OR an entire directory (packed into a solid .3pa container).
inline Result compress_any(const fs::path& src, const Options& opt, const ProgressFn& progress) {
    using namespace detail;
    std::error_code ec;
    if (!fs::is_directory(src, ec)) return compress_file(src, opt, progress);

    fs::path cleanDir = src.lexically_normal();
    if (cleanDir.filename().empty()) cleanDir = cleanDir.parent_path();
    std::string baseName = to_utf8(cleanDir.filename());
    if (baseName.empty()) baseName = "archive";
    fs::path targetDir = opt.outDir.empty() ? cleanDir.parent_path() : opt.outDir;
    if (targetDir.empty()) targetDir = ".";

    fs::path tmpRoot = fs::temp_directory_path(ec);
    if (ec || tmpRoot.empty()) tmpRoot = targetDir;
    fs::path stageDir = unique_path(tmpRoot, "3p_solid_stage");
    fs::create_directories(stageDir, ec);
    if (ec) return fail(Status::IoError, "cannot create temp staging folder: " + ec.message());
    fs::path tmpSolid = stageDir / from_utf8(baseName + ".3pa");

    u64 rawTotal = 0; size_t solidFiles = 0; std::string errMsg;
    Status st = solid::pack_dir(cleanDir, tmpSolid, rawTotal, solidFiles, progress, errMsg);
    if (st != Status::Ok) { fs::remove_all(stageDir, ec); return fail(st, errMsg); }

    Options o2 = opt;
    o2.outDir = targetDir;
    Result r = compress_file(tmpSolid, o2, progress);
    fs::remove_all(stageDir, ec);
    if (r.status == Status::Ok) {
        r.isSolid = true;
        r.fileCount = solidFiles;
    }
    return r;
}

// Restore a .3p file; if it contains a solid .3pa container, transparently unpack the folder tree.
inline Result restore_any(const fs::path& src, const Options& opt, const ProgressFn& progress) {
    using namespace detail;
    Result r = restore_file(src, opt, progress);
    if (r.status != Status::Ok) return r;
    if (!solid::is_solid_name(r.storedName) || !solid::is_solid_container(r.outPath)) return r;

    fs::path parentDir = opt.outDir.empty() ? r.outPath.parent_path() : opt.outDir;
    if (parentDir.empty()) parentDir = ".";
    std::string stemName = to_utf8(r.outPath.stem());
    if (stemName.empty()) stemName = "restored";
    fs::path destDir = unique_path(parentDir, stemName);

    size_t solidFiles = 0; std::string errMsg;
    Status st = solid::unpack_solid(r.outPath, destDir, solidFiles, progress, errMsg);
    remove_quiet(r.outPath);
    if (st != Status::Ok) { std::error_code rmEc; fs::remove_all(destDir, rmEc); return fail(st, errMsg); }

    r.outPath = destDir;
    r.isSolid = true;
    r.fileCount = solidFiles;
    return r;
}

// Reads only the metadata: stored name, original size, and solid-archive flag (instant, any file size).
inline Result inspect_file(const fs::path& src) {
    using namespace detail;
    try {
        std::error_code ec; u64 fileSize = (u64)fs::file_size(src, ec); if (ec) return fail(Status::IoError, ec.message());
        File f; if (!f.open(src, "rb")) return fail(Status::IoError, "cannot open the file");
        { u8 ob[kOuterLen]; u8 cd = 0; if (std::fread(ob, 1, kOuterLen, f.f) == kOuterLen && check_outer(ob, cd).empty() && cd == kCodecTurboStream) {
              Result r; u64 total = 0; if (!turbo_stream_info(f.f, fileSize, r.storedName, total)) return fail(Status::Corrupt, "file is truncated or damaged");
              r.inSize = fileSize; r.outSize = total; return r; }
          if (seek64(f.f, 0) != 0) return fail(Status::IoError, "cannot read the file"); }
        if (is_turbo_file(src)) {                                   // name + original size from the Turbo container
            u8 b[kOuterLen + 10 + kMaxName + 8 + 32]; size_t got = std::fread(b, 1, sizeof b, f.f); const u8* p = b; const u8* e = b + got;
            const bool fmt1 = got >= 4 && std::memcmp(b, kTurboMagic, 4) == 0; p += fmt1 ? 5 : kOuterLen;
            try { u64 nl = p3turbo::get_var(p, e); if (nl == 0 || nl > kMaxName || (u64)(e - p) < nl + 8 + (fmt1 ? 0 : 4)) return fail(Status::Corrupt, "file is truncated or damaged");
                  Result r; r.storedName.assign((const char*)p, (size_t)nl); p += nl + 8 + (fmt1 ? 0 : 4); r.inSize = fileSize; r.outSize = p3turbo::declared_size(p, (size_t)(e - p)); return r; }
            catch (...) { return fail(Status::BadFormat, "not a valid .3p file"); }
        }
        Header h; if (!read_header(f.f, h, fileSize)) return fail(Status::BadFormat, h.err.empty() ? "not a valid .3p file" : h.err);
        Result r; r.inSize = fileSize; r.outSize = h.total; r.storedName = h.name; r.isSolid = solid::is_solid_name(h.name); return r;
    } catch (const std::exception& e) { return fail(Status::IoError, e.what()); }
}

}  // namespace p3
