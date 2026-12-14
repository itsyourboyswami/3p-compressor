// Copyright (c) 2025-2026 Pankaj KC. All rights reserved. Proprietary - see LICENSE.
// p3capi.cpp - C API of libp3 (include/p3.h) over the 3P engine (engine3p.hpp).
// Every call works inside a private folder (created atomically) in the context's temporary directory, so contexts never
// share files; the engine itself keeps no mutable global state (tables are immutable after a thread-safe first use, and
// per-call flags are thread_local and reset at the start of each call).
#include "p3.h"
#include "engine3p.hpp"
#include "p3io.hpp"

#include <atomic>
#include <condition_variable>
#include <deque>
#include <memory>
#include <mutex>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <new>
#include <string>
#include <thread>

namespace fs = std::filesystem;

struct P3Pipe;
// Opaque library context: parameters, last error, and the state of an open push/pull stream.
struct p3_ctx {
    int64_t mode = P3_MODE_FAST, threads = 0, memLimit = 0, block = 0, maxOut = 0, verify = 0, dedup = 1, detect = 1, noUnwrap = 0;
    std::string tempDir;
    p3_progress_fn prog = nullptr; void* progUser = nullptr;
    std::string err;
    // push / pull stream state
    int streamDir = -1;                 // -1 none, 1 compress, 0 decompress
    bool finished = false;
    fs::path work, inPath, outPath;
    FILE* in = nullptr; FILE* out = nullptr;
    std::vector<unsigned char> peek;   // decompress: first bytes, until the format is known
    std::unique_ptr<P3Pipe> pipe;      // v18.46: native streaming (Turbo modes, Turbo-stream input)
    ~p3_ctx();
};

namespace {

// Engine status to the public P3_ERR_* code.
int map_status(p3::Status s) {
    switch (s) {
        case p3::Status::Ok: return P3_OK;
        case p3::Status::Cancelled: return P3_ERR_CANCELLED;
        case p3::Status::IoError: return P3_ERR_IO;
        case p3::Status::BadFormat: return P3_ERR_FORMAT;
        case p3::Status::Corrupt: return P3_ERR_CORRUPT;
        case p3::Status::OutOfMemory: return P3_ERR_MEMORY;
        case p3::Status::DiskFull: return P3_ERR_DISK_FULL;
        case p3::Status::LimitExceeded: return P3_ERR_LIMIT;
    }
    return P3_ERR_IO;
}
// Store an error message in the context and return its code.
int fail(p3_ctx* c, int code, const std::string& msg) { if (c) c->err = msg; return code; }

// Engine options from the context's parameters.
p3::Options make_options(const p3_ctx* c) {
    p3::Options o;
    o.threads = (unsigned)c->threads; o.memoryBudget = (p3::u64)c->memLimit; o.blockCode = (int)c->block;
    o.maxOutputBytes = (p3::u64)c->maxOut; o.verify = c->verify != 0; o.dedup = c->dedup != 0; o.detect = c->detect != 0;
    o.noUnwrap = c->noUnwrap != 0;
    switch (c->mode) {
        case P3_MODE_TURBO_FASTEST: o.turbo = 1; break;
        case P3_MODE_TURBO: o.turbo = 2; break;
        case P3_MODE_BALANCED: o.balanced = true; o.fast = false; break;
        case P3_MODE_MAX: o.fast = false; break;
        default: o.fast = true; break;
    }
    return o;
}
// Engine progress callback that forwards to the caller's callback (non-zero return = cancel).
p3::ProgressFn make_progress(p3_ctx* c) {
    if (!c->prog) return p3::ProgressFn();
    p3_progress_fn fn = c->prog; void* u = c->progUser;
    return [fn, u](double f, p3::u64 b) -> bool { return fn(u, f, (uint64_t)b) == 0; };
}

// private work folder: created with create_directory, which fails if the name exists, so two contexts never share one
bool make_work(p3_ctx* c, fs::path& work) {
    std::error_code ec;
    fs::path base = c->tempDir.empty() ? fs::temp_directory_path(ec) : p3::detail::from_utf8(c->tempDir);
    if (ec || base.empty()) { base = "."; ec.clear(); }
    static_assert(sizeof(void*) <= 8, "");
    const unsigned long long seed = (unsigned long long)(uintptr_t)c ^ (unsigned long long)std::chrono::steady_clock::now().time_since_epoch().count()
                                  ^ ((unsigned long long)std::hash<std::thread::id>()(std::this_thread::get_id()) << 1);
    for (unsigned i = 0; i < 1000; i++) {
        char name[64]; std::snprintf(name, sizeof name, "p3lib-%016llx-%u", seed * 0x9E3779B97F4A7C15ull + i, i);
        fs::path p = base / name;
        if (fs::create_directory(p, ec)) { work = p; return true; }
        if (ec && ec != std::errc::file_exists) break;
        ec.clear();
    }
    return false;
}
// Delete a private work folder and everything in it.
void drop_work(fs::path& work) { if (!work.empty()) { std::error_code ec; fs::remove_all(work, ec); work.clear(); } }
struct WorkGuard { fs::path& w; ~WorkGuard() { drop_work(w); } };

// Copy everything a read callback delivers (after the bytes in `pre`) into a file.
bool spool_from_reader(p3_read_fn rd, void* u, const fs::path& to, std::string& err, const std::vector<unsigned char>* pre = nullptr) {
    p3::detail::File f; if (!f.open(to, "wb")) { err = "cannot create a temporary file"; return false; }
    if (pre && !pre->empty() && std::fwrite(pre->data(), 1, pre->size(), f.f) != pre->size()) { err = "cannot write a temporary file (disk full?)"; return false; }
    std::vector<unsigned char> buf((size_t)1 << 20);
    for (;;) {
        int64_t n = rd(u, buf.data(), buf.size());
        if (n < 0) { err = "the read callback reported an error"; return false; }
        if (n == 0) break;
        if ((uint64_t)n > buf.size()) { err = "the read callback returned more bytes than asked for"; return false; }
        if (std::fwrite(buf.data(), 1, (size_t)n, f.f) != (size_t)n) { err = "cannot write a temporary file (disk full?)"; return false; }
    }
    if (std::fflush(f.f) != 0) { err = "cannot write a temporary file (disk full?)"; return false; }
    return true;
}
// Hand a result file to a write callback in 1 MiB pieces.
bool drain_to_writer(const fs::path& from, p3_write_fn wr, void* u, std::string& err) {
    p3::detail::File f; if (!f.open(from, "rb")) { err = "cannot open the result"; return false; }
    std::vector<unsigned char> buf((size_t)1 << 20); size_t n;
    while ((n = std::fread(buf.data(), 1, buf.size(), f.f)) > 0) if (wr(u, buf.data(), n) != 0) { err = "the write callback reported an error"; return false; }
    return true;
}

// runs one job on a spooled input inside `work`; result file in outPath
int run_job(p3_ctx* c, bool compress, const fs::path& work, const fs::path& inPath, fs::path& outPath) {
    p3::Options o = make_options(c);
    fs::path od = work / "out"; std::error_code ec; fs::create_directory(od, ec);
    if (ec) return fail(c, P3_ERR_IO, "cannot create a temporary folder");
    o.outDir = od;
    p3::Result r = compress ? p3::compress_file(inPath, o, make_progress(c)) : p3::restore_file(inPath, o, make_progress(c));
    if (r.status != p3::Status::Ok) return fail(c, map_status(r.status), r.message);
    outPath = r.outPath; c->err.clear(); return P3_OK;
}

// Run f, turning any C++ exception into an error code (nothing may escape through the C API).
template <class F> int guarded(p3_ctx* c, F&& f) {
    try { return f(); }
    catch (const std::bad_alloc&) { return fail(c, P3_ERR_MEMORY, "out of memory"); }
    catch (const std::exception& e) { return fail(c, P3_ERR_IO, e.what()); }
    catch (...) { return fail(c, P3_ERR_IO, "unexpected error"); }
}

// ---- v18.46: native streaming (no temporary files) for the Turbo modes and for Turbo-stream (.3p format 5) input
bool native_compress(const p3_ctx* c) { return c->mode == P3_MODE_TURBO_FASTEST || c->mode == P3_MODE_TURBO; }
// True if the first bytes are a Turbo stream header (format 5).
bool is_stream_header(const unsigned char* b, size_t n) {
    if (n < (size_t)p3::kOuterLen) { return false; } unsigned char codec = 0;
    return p3::detail::check_outer(b, codec).empty() && codec == p3::detail::kCodecTurboStream;
}
// read callback wrapper: replays `pre` first; checks the callback's answers
p3::detail::StreamRead wrap_reader(p3_read_fn rd, void* u, const std::vector<unsigned char>* pre, std::string& err) {
    auto off = std::make_shared<size_t>(0);
    return [rd, u, pre, off, &err](p3::u8* b, size_t n) -> int64_t {
        if (pre && *off < pre->size()) { size_t k = std::min(n, pre->size() - *off); std::memcpy(b, pre->data() + *off, k); *off += k; return (int64_t)k; }
        int64_t g = rd(u, b, n);
        if (g < 0) { err = "the read callback reported an error"; return -1; }
        if ((uint64_t)g > n) { err = "the read callback returned more bytes than asked for"; return -1; }
        return g;
    };
}
// Turn a native-stream Result into a status code, preferring the callback's own error.
int native_result(p3_ctx* c, const p3::Result& r, const std::string& cbErr) {
    if (r.status == p3::Status::Ok) { c->err.clear(); return P3_OK; }
    if (!cbErr.empty()) return fail(c, P3_ERR_IO, cbErr);
    return fail(c, map_status(r.status), r.message);
}
// Compress or restore through callbacks with the Turbo stream engine (no temporary files).
int run_native(p3_ctx* c, bool compress, const p3::detail::StreamRead& rd, const p3::detail::StreamWrite& wr, const std::string& cbErr) {
    p3::Options o = make_options(c);
    p3::Result r = compress ? p3::detail::turbo_stream_compress(rd, wr, o, "data", make_progress(c))
                            : p3::detail::turbo_stream_restore(rd, wr, o, make_progress(c));
    return native_result(c, r, cbErr);
}

struct MemReader { const unsigned char* p; size_t left; };
// Read callback over a memory buffer.
int64_t mem_read(void* u, void* buf, size_t cap) { MemReader* m = (MemReader*)u; size_t k = std::min(cap, m->left); std::memcpy(buf, m->p, k); m->p += k; m->left -= k; return (int64_t)k; }

// p3_compress / p3_decompress: native for Turbo, otherwise through a private temporary folder.
int one_shot(p3_ctx* c, bool compress, const void* src, size_t n, void** dst, size_t* dsz) {
    if (!c || (!src && n) || !dst || !dsz) return fail(c, P3_ERR_PARAM, "NULL argument");
    *dst = nullptr; *dsz = 0;
    if (compress ? native_compress(c) : is_stream_header((const unsigned char*)src, n)) return guarded(c, [&]() -> int {   // v18.46: in memory
        MemReader mr{(const unsigned char*)src, n}; std::string e; std::vector<unsigned char> res;
        int rc = run_native(c, compress, wrap_reader(mem_read, &mr, nullptr, e), [&](const p3::u8* b, size_t k) { res.insert(res.end(), b, b + k); return true; }, e);
        if (rc) return rc;
        unsigned char* buf = (unsigned char*)std::malloc(res.empty() ? 1 : res.size()); if (!buf) return fail(c, P3_ERR_MEMORY, "out of memory");
        if (!res.empty()) std::memcpy(buf, res.data(), res.size());
        *dst = buf; *dsz = res.size(); return P3_OK;
    });
    return guarded(c, [&]() -> int {
        fs::path work; if (!make_work(c, work)) return fail(c, P3_ERR_IO, "cannot create a temporary folder");
        WorkGuard g{work};
        fs::path in = work / (compress ? "data" : "data.3p"), out;
        MemReader mr{(const unsigned char*)src, n}; std::string e;
        if (!spool_from_reader(mem_read, &mr, in, e)) return fail(c, P3_ERR_IO, e);
        int rc = run_job(c, compress, work, in, out); if (rc) return rc;
        std::error_code ec; uint64_t sz = fs::file_size(out, ec); if (ec) return fail(c, P3_ERR_IO, "cannot read the result");
        if (sz > (uint64_t)SIZE_MAX) return fail(c, P3_ERR_MEMORY, "result does not fit in memory");
        unsigned char* buf = (unsigned char*)std::malloc(sz ? (size_t)sz : 1); if (!buf) return fail(c, P3_ERR_MEMORY, "out of memory");
        p3::detail::File f; if (!f.open(out, "rb") || std::fread(buf, 1, (size_t)sz, f.f) != (size_t)sz) { std::free(buf); return fail(c, P3_ERR_IO, "cannot read the result"); }
        *dst = buf; *dsz = (size_t)sz; return P3_OK;
    });
}
// p3_compress_stream / p3_decompress_stream: native for Turbo, otherwise spooled.
int stream_job(p3_ctx* c, bool compress, p3_read_fn rd, void* ru, p3_write_fn wr, void* wu) {
    if (!c || !rd || !wr) return fail(c, P3_ERR_PARAM, "NULL argument");
    return guarded(c, [&]() -> int {
        std::string e; std::vector<unsigned char> pre;
        auto writer = [&](const p3::u8* b, size_t k) { if (wr(wu, b, k) != 0) { e = "the write callback reported an error"; return false; } return true; };
        if (compress && native_compress(c)) return run_native(c, true, wrap_reader(rd, ru, nullptr, e), writer, e);   // v18.46
        if (!compress) {                                     // peek at the header: Turbo streams are restored as they arrive
            pre.resize(p3::kOuterLen); size_t got = 0;
            while (got < pre.size()) { int64_t k = rd(ru, pre.data() + got, pre.size() - got); if (k < 0) return fail(c, P3_ERR_IO, "the read callback reported an error");
                                       if ((uint64_t)k > pre.size() - got) { return fail(c, P3_ERR_IO, "the read callback returned more bytes than asked for"); } if (k == 0) break; got += (size_t)k; }
            pre.resize(got);
            if (is_stream_header(pre.data(), pre.size())) return run_native(c, false, wrap_reader(rd, ru, &pre, e), writer, e);
        }
        fs::path work; if (!make_work(c, work)) return fail(c, P3_ERR_IO, "cannot create a temporary folder");
        WorkGuard g{work};
        fs::path in = work / (compress ? "data" : "data.3p"), out;
        if (!spool_from_reader(rd, ru, in, e, &pre)) return fail(c, P3_ERR_IO, e);
        int rc = run_job(c, compress, work, in, out); if (rc) return rc;
        if (!drain_to_writer(out, wr, wu, e)) return fail(c, P3_ERR_IO, e);
        return P3_OK;
    });
}

}  // namespace

// push / pull through a worker thread: the caller's writes feed the engine's reader; the engine's output is queued for
// p3_stream_read, which may be called at any time (reading as you go keeps memory to a few windows).
struct P3Pipe {
    std::mutex m; std::condition_variable cv;
    std::deque<std::vector<unsigned char>> inq; size_t inBytes = 0, inOff = 0; bool inEof = false, abort = false;
    std::deque<std::vector<unsigned char>> outq; size_t outOff = 0; uint64_t outTotal = 0;
    bool done = false; int rc = P3_OK; std::string err;
    std::thread th;
    static constexpr size_t kMaxIn = (size_t)16 << 20;
    // Engine side: wait for input from p3_stream_write; 0 = end of input.
    int64_t read(unsigned char* b, size_t n) {
        std::unique_lock<std::mutex> lk(m);
        cv.wait(lk, [&] { return abort || !inq.empty() || inEof; });
        if (abort) return -1;
        if (inq.empty()) return 0;
        size_t got = 0;
        while (got < n && !inq.empty()) {
            auto& f = inq.front(); size_t k = std::min(n - got, f.size() - inOff);
            std::memcpy(b + got, f.data() + inOff, k); got += k; inOff += k;
            if (inOff == f.size()) { inBytes -= f.size(); inq.pop_front(); inOff = 0; }
        }
        cv.notify_all(); return (int64_t)got;
    }
    // Engine side: queue output for p3_stream_read.
    bool write(const unsigned char* b, size_t n) {
        std::lock_guard<std::mutex> lk(m); if (abort) return false;
        outq.emplace_back(b, b + n); outTotal += n; return true;
    }
};
p3_ctx::~p3_ctx() = default;

namespace {
// Abort and join the worker of an open native stream.
void pipe_stop(p3_ctx* c) {
    if (!c->pipe) return;
    { std::lock_guard<std::mutex> lk(c->pipe->m); c->pipe->abort = true; }
    c->pipe->cv.notify_all();
    if (c->pipe->th.joinable()) c->pipe->th.join();
    c->pipe.reset();
}
// Start the worker thread that runs the Turbo stream engine for push/pull calls.
int pipe_start(p3_ctx* c, bool compress) {
    c->pipe.reset(new P3Pipe());
    P3Pipe* P = c->pipe.get(); p3::Options o = make_options(c); p3::ProgressFn pf = make_progress(c);
    P->th = std::thread([P, o, pf, compress]() {
        p3::Result r;
        try {
            p3::detail::StreamRead rd = [P](p3::u8* b, size_t n) { return P->read(b, n); };
            p3::detail::StreamWrite wr = [P](const p3::u8* b, size_t n) { return P->write(b, n); };
            r = compress ? p3::detail::turbo_stream_compress(rd, wr, o, "data", pf) : p3::detail::turbo_stream_restore(rd, wr, o, pf);
        } catch (const std::bad_alloc&) { r.status = p3::Status::OutOfMemory; r.message = "out of memory"; }
          catch (const std::exception& e) { r.status = p3::Status::IoError; r.message = e.what(); }
        std::lock_guard<std::mutex> lk(P->m);
        P->rc = r.status == p3::Status::Ok ? P3_OK : map_status(r.status); P->err = r.message; P->done = true;
        P->cv.notify_all();
    });
    return P3_OK;
}
// Caller side: queue input for the worker (waits while 16 MB are pending).
int pipe_feed(p3_ctx* c, const unsigned char* d, size_t n) {
    P3Pipe* P = c->pipe.get(); std::unique_lock<std::mutex> lk(P->m);
    P->cv.wait(lk, [&] { return P->done || P->inBytes < P3Pipe::kMaxIn; });
    if (P->done) { if (P->rc) return fail(c, P->rc, P->err); return fail(c, P3_ERR_CORRUPT, "file is damaged: data after the end of the stream"); }
    if (n) { P->inq.emplace_back(d, d + n); P->inBytes += n; }
    P->cv.notify_all(); return P3_OK;
}
// Caller side: take up to cap bytes of queued output.
size_t pipe_take(P3Pipe* P, unsigned char* buf, size_t cap) {
    std::lock_guard<std::mutex> lk(P->m); size_t got = 0;
    while (got < cap && !P->outq.empty()) {
        auto& f = P->outq.front(); size_t k = std::min(cap - got, f.size() - P->outOff);
        std::memcpy(buf + got, f.data() + P->outOff, k); got += k; P->outOff += k;
        if (P->outOff == f.size()) { P->outq.pop_front(); P->outOff = 0; }
    }
    return got;
}
// Close any open stream and remove its temporary files.
void close_stream(p3_ctx* c) {
    pipe_stop(c); c->peek.clear();
    if (c->in) { std::fclose(c->in); c->in = nullptr; }
    if (c->out) { std::fclose(c->out); c->out = nullptr; }
    drop_work(c->work); c->streamDir = -1; c->finished = false; c->inPath.clear(); c->outPath.clear();
}

}  // namespace

extern "C" {

// Engine version, e.g. "18.46.0".
const char* p3_version_string(void) { return p3::version_string(); }
// Version as a number: major*10000 + minor*100 + patch.
uint32_t p3_version_number(void) {
    unsigned a = 0, b = 0, d = 0; std::sscanf(p3::version_string(), "%u.%u.%u", &a, &b, &d); return a * 10000u + b * 100u + d;
}
// Version of this C API.
int p3_api_version(void) { return P3_API_VERSION; }
// Text for a status code.
const char* p3_status_string(int s) {
    switch (s) {
        case P3_OK: return "ok";
        case P3_ERR_CANCELLED: return "cancelled";
        case P3_ERR_IO: return "input/output error";
        case P3_ERR_FORMAT: return "not a .3p stream, or made by a newer 3P version";
        case P3_ERR_CORRUPT: return "damaged or truncated data";
        case P3_ERR_MEMORY: return "out of memory";
        case P3_ERR_DISK_FULL: return "disk full";
        case P3_ERR_LIMIT: return "a configured limit would be exceeded";
        case P3_ERR_PARAM: return "invalid argument";
        case P3_ERR_STATE: return "call not allowed in the current state";
    }
    return "unknown status";
}

// New context with default parameters (NULL if out of memory).
p3_ctx* p3_ctx_create(void) { return new (std::nothrow) p3_ctx(); }
// Free a context, closing any open stream.
void p3_ctx_free(p3_ctx* c) { if (!c) return; close_stream(c); delete c; }

// Set one parameter; P3_ERR_PARAM if the value is out of range.
int p3_ctx_set(p3_ctx* c, p3_param p, int64_t v) {
    if (!c) return P3_ERR_PARAM;
    auto bad = [&](const char* w) { return fail(c, P3_ERR_PARAM, std::string("invalid value for ") + w); };
    switch ((int)p) {
        case P3_PARAM_MODE: if (v < P3_MODE_TURBO_FASTEST || v > P3_MODE_MAX) return bad("P3_PARAM_MODE"); c->mode = v; break;
        case P3_PARAM_THREADS: if (v < 0 || v > 256) return bad("P3_PARAM_THREADS"); c->threads = v; break;
        case P3_PARAM_MEMORY_LIMIT: if (v < 0) return bad("P3_PARAM_MEMORY_LIMIT"); c->memLimit = v; break;
        case P3_PARAM_BLOCK_SIZE: if (v < 0 || v > 5) return bad("P3_PARAM_BLOCK_SIZE"); c->block = v; break;
        case P3_PARAM_MAX_OUTPUT: if (v < 0) return bad("P3_PARAM_MAX_OUTPUT"); c->maxOut = v; break;
        case P3_PARAM_VERIFY: if (v != 0 && v != 1) return bad("P3_PARAM_VERIFY"); c->verify = v; break;
        case P3_PARAM_DEDUP: if (v != 0 && v != 1) return bad("P3_PARAM_DEDUP"); c->dedup = v; break;
        case P3_PARAM_DETECT: if (v != 0 && v != 1) return bad("P3_PARAM_DETECT"); c->detect = v; break;
        case P3_PARAM_NO_UNWRAP: if (v != 0 && v != 1) return bad("P3_PARAM_NO_UNWRAP"); c->noUnwrap = v; break;
        default: return fail(c, P3_ERR_PARAM, "unknown parameter");
    }
    return P3_OK;
}
// Read one parameter.
int p3_ctx_get(const p3_ctx* c, p3_param p, int64_t* v) {
    if (!c || !v) return P3_ERR_PARAM;
    switch ((int)p) {
        case P3_PARAM_MODE: *v = c->mode; break;           case P3_PARAM_THREADS: *v = c->threads; break;
        case P3_PARAM_MEMORY_LIMIT: *v = c->memLimit; break; case P3_PARAM_BLOCK_SIZE: *v = c->block; break;
        case P3_PARAM_MAX_OUTPUT: *v = c->maxOut; break;    case P3_PARAM_VERIFY: *v = c->verify; break;
        case P3_PARAM_DEDUP: *v = c->dedup; break;          case P3_PARAM_DETECT: *v = c->detect; break;
        case P3_PARAM_NO_UNWRAP: *v = c->noUnwrap; break;
        default: return P3_ERR_PARAM;
    }
    return P3_OK;
}
// Folder for temporary files (NULL or "" = the system default).
int p3_ctx_set_temp_dir(p3_ctx* c, const char* d) {
    if (!c) return P3_ERR_PARAM;
    return guarded(c, [&]() -> int { c->tempDir = d ? d : ""; return P3_OK; });
}
// Progress callback for later calls (NULL = none).
int p3_ctx_set_progress(p3_ctx* c, p3_progress_fn fn, void* u) { if (!c) return P3_ERR_PARAM; c->prog = fn; c->progUser = u; return P3_OK; }
// Detail text of the last error.
const char* p3_ctx_last_error(const p3_ctx* c) { return c ? c->err.c_str() : ""; }

// Compress a buffer into a new buffer (free it with p3_free).
int p3_compress(p3_ctx* c, const void* s, size_t n, void** d, size_t* dn) { if (c && c->streamDir >= 0) return fail(c, P3_ERR_STATE, "a stream is open"); return one_shot(c, true, s, n, d, dn); }
// Restore a buffer into a new buffer (free it with p3_free).
int p3_decompress(p3_ctx* c, const void* s, size_t n, void** d, size_t* dn) { if (c && c->streamDir >= 0) return fail(c, P3_ERR_STATE, "a stream is open"); return one_shot(c, false, s, n, d, dn); }
// Free a buffer returned by the library.
void p3_free(void* p) { std::free(p); }

// Original size stored in a compressed buffer.
int p3_get_content_size(p3_ctx* c, const void* src, size_t n, uint64_t* size) {
    if (!c || (!src && n) || !size) return fail(c, P3_ERR_PARAM, "NULL argument");
    return guarded(c, [&]() -> int {
        fs::path work; if (!make_work(c, work)) return fail(c, P3_ERR_IO, "cannot create a temporary folder");
        WorkGuard g{work}; fs::path in = work / "data.3p"; MemReader mr{(const unsigned char*)src, n}; std::string e;
        if (!spool_from_reader(mem_read, &mr, in, e)) return fail(c, P3_ERR_IO, e);
        p3::Result r = p3::inspect_file(in);
        if (r.status != p3::Status::Ok) return fail(c, map_status(r.status), r.message);
        *size = r.outSize; return P3_OK;
    });
}

// Compress from a read callback to a write callback.
int p3_compress_stream(p3_ctx* c, p3_read_fn rd, void* ru, p3_write_fn wr, void* wu) { if (c && c->streamDir >= 0) return fail(c, P3_ERR_STATE, "a stream is open"); return stream_job(c, true, rd, ru, wr, wu); }
// Restore from a read callback to a write callback.
int p3_decompress_stream(p3_ctx* c, p3_read_fn rd, void* ru, p3_write_fn wr, void* wu) { if (c && c->streamDir >= 0) return fail(c, P3_ERR_STATE, "a stream is open"); return stream_job(c, false, rd, ru, wr, wu); }

// opens the spool file of the classic (temporary file) path
static int spool_open(p3_ctx* c, bool compress) {
    if (!make_work(c, c->work)) return fail(c, P3_ERR_IO, "cannot create a temporary folder");
    c->inPath = c->work / (compress ? "data" : "data.3p");
    c->in = p3::detail::fopen_path(c->inPath, "wb");
    if (!c->in) return fail(c, P3_ERR_IO, "cannot create a temporary file");
    return P3_OK;
}
// decompress: once the first bytes are known, restore Turbo streams natively, spool anything else
static int decide_input(p3_ctx* c) {
    std::vector<unsigned char> pk; pk.swap(c->peek);
    if (is_stream_header(pk.data(), pk.size())) { pipe_start(c, false); return pipe_feed(c, pk.data(), pk.size()); }
    int rc = spool_open(c, false); if (rc) return rc;
    if (!pk.empty() && std::fwrite(pk.data(), 1, pk.size(), c->in) != pk.size()) return fail(c, P3_ERR_IO, "cannot write a temporary file (disk full?)");
    return P3_OK;
}
// Open a push/pull stream (compress = 1, restore = 0).
int p3_stream_begin(p3_ctx* c, int compress) {
    if (!c) return P3_ERR_PARAM;
    if (c->streamDir >= 0) return fail(c, P3_ERR_STATE, "a stream is already open");
    return guarded(c, [&]() -> int {
        c->err.clear(); c->finished = false; c->peek.clear();
        if (compress && native_compress(c)) pipe_start(c, true);                    // v18.46: native, output as it is made
        else if (compress) { int rc = spool_open(c, true); if (rc) { close_stream(c); return rc; } }
        c->streamDir = compress ? 1 : 0; return P3_OK;                              // decompress: decided by the first bytes
    });
}
// Push input into the open stream.
int p3_stream_write(p3_ctx* c, const void* d, size_t n) {
    if (!c || (!d && n)) return fail(c, P3_ERR_PARAM, "NULL argument");
    if (c->streamDir < 0 || c->finished) return fail(c, P3_ERR_STATE, "no stream open for writing");
    return guarded(c, [&]() -> int {
        const unsigned char* b = (const unsigned char*)d;
        if (c->pipe) return pipe_feed(c, b, n);
        if (!c->in) {                                                               // decompress, format not known yet
            const size_t need = (size_t)p3::kOuterLen - c->peek.size(), k = std::min(n, need);
            c->peek.insert(c->peek.end(), b, b + k); b += k; n -= k;
            if (c->peek.size() < (size_t)p3::kOuterLen) return P3_OK;
            int rc = decide_input(c); if (rc) return rc;
            if (c->pipe) return n ? pipe_feed(c, b, n) : P3_OK;
        }
        if (n && std::fwrite(b, 1, n, c->in) != n) return fail(c, P3_ERR_IO, "cannot write a temporary file (disk full?)");
        return P3_OK;
    });
}
// End the input and wait for the job to finish.
int p3_stream_finish(p3_ctx* c, uint64_t* outSize) {
    if (!c) return P3_ERR_PARAM;
    if (c->streamDir < 0 || c->finished) return fail(c, P3_ERR_STATE, "no stream open for writing");
    return guarded(c, [&]() -> int {
        if (!c->pipe && !c->in) { int rc = decide_input(c); if (rc) return rc; }  // fewer bytes than a header
        if (c->pipe) {
            P3Pipe* P = c->pipe.get(); std::unique_lock<std::mutex> lk(P->m);
            P->inEof = true; P->cv.notify_all();
            P->cv.wait(lk, [&] { return P->done; });
            const int rc = P->rc; const std::string err = P->err; const uint64_t tot = P->outTotal; lk.unlock();
            if (P->th.joinable()) P->th.join();
            if (rc) return fail(c, rc, err);
            if (outSize) *outSize = tot;
            c->finished = true; c->err.clear(); return P3_OK;
        }
        bool ok = std::fflush(c->in) == 0; std::fclose(c->in); c->in = nullptr;
        if (!ok) return fail(c, P3_ERR_IO, "cannot write a temporary file (disk full?)");
        int rc = run_job(c, c->streamDir == 1, c->work, c->inPath, c->outPath); if (rc) return rc;
        std::error_code ec; fs::remove(c->inPath, ec);
        c->out = p3::detail::fopen_path(c->outPath, "rb"); if (!c->out) return fail(c, P3_ERR_IO, "cannot open the result");
        uint64_t sz = fs::file_size(c->outPath, ec); if (outSize) *outSize = ec ? 0 : sz;
        c->finished = true; return P3_OK;
    });
}
// v18.46: may be called before p3_stream_finish; it then returns the output made so far (*got may be 0 - not the end yet)
int p3_stream_read(p3_ctx* c, void* buf, size_t cap, size_t* got) {
    if (!c || !got || (!buf && cap)) return fail(c, P3_ERR_PARAM, "NULL argument");
    *got = 0;
    if (c->streamDir < 0) return fail(c, P3_ERR_STATE, "no stream is open");
    if (c->pipe) { *got = pipe_take(c->pipe.get(), (unsigned char*)buf, cap); return P3_OK; }
    if (!c->finished || !c->out) return P3_OK;                                      // temporary-file path: output comes at finish
    *got = std::fread(buf, 1, cap, c->out);
    if (*got < cap && std::ferror(c->out)) return fail(c, P3_ERR_IO, "cannot read the result");
    return P3_OK;
}
// Close the stream and free its resources.
int p3_stream_end(p3_ctx* c) { if (!c) return P3_ERR_PARAM; close_stream(c); return P3_OK; }

// Compress a file or folder to out (NULL = next to the input).
int p3_compress_file(p3_ctx* c, const char* in, const char* out) {
    if (!c || !in) return fail(c, P3_ERR_PARAM, "NULL argument");
    return guarded(c, [&]() -> int {
        p3::Result r = p3io::run(true, p3::detail::from_utf8(in), out ? p3::detail::from_utf8(out) : fs::path(), make_options(c), make_progress(c));
        if (r.status != p3::Status::Ok) return fail(c, map_status(r.status), r.message);
        c->err.clear(); return P3_OK;
    });
}
// Restore a .3p / .3pa file to out (NULL = next to it).
int p3_decompress_file(p3_ctx* c, const char* in, const char* out) {
    if (!c || !in) return fail(c, P3_ERR_PARAM, "NULL argument");
    return guarded(c, [&]() -> int {
        p3::Result r = p3io::run(false, p3::detail::from_utf8(in), out ? p3::detail::from_utf8(out) : fs::path(), make_options(c), make_progress(c));
        if (r.status != p3::Status::Ok) return fail(c, map_status(r.status), r.message);
        c->err.clear(); return P3_OK;
    });
}

}  // extern "C"
