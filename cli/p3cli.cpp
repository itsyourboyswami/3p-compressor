// Copyright (c) 2025-2026 Pankaj KC. All rights reserved. Proprietary - see LICENSE.
// p3cli.cpp - command-line front end of the 3P Compressor.
// Usage:
//   p3cli c <input|-> [output] [mode] [options]      compress a file or folder ("-" = standard input)
//   p3cli x <file.3p|-> [output] [options]           restore
//   p3cli t <file.3p|-> [options]                    test (restore and discard)
//   p3cli i <file.3p>                                show the header
// v18.45 (TODO 20): standard input/output, --memory, documented exit codes, Ctrl+C / SIGTERM cancel cleanly (exit 2).
#include <atomic>
#include <cctype>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <string>
#include "engine3p.hpp"
#include "p3io.hpp"
#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#define P3_ISATTY(fd) _isatty(fd)
#else
#include <unistd.h>
#define P3_ISATTY(fd) isatty(fd)
#endif

namespace fs = std::filesystem;

// exit codes (also the p3_status numbers of the C library)
enum Exit { kOk = 0, kUsage = 1, kCancelled = 2, kIo = 3, kFormat = 4, kCorrupt = 5, kMemory = 6, kDiskFull = 7, kLimit = 8 };

static std::atomic<bool> g_cancel{false};
// Ctrl+C / SIGTERM handler: asks the running job to stop at its next progress check.
extern "C" void on_signal(int) { g_cancel.store(true); }

// Print the usage text.
static void print_usage(FILE* to) {
    std::fprintf(to,
        "3P Compressor %s\n"
        "Usage:\n"
        "  p3cli c <input> [output] [-f|-m|-z|-z1|-z0] [options]   compress a file or folder\n"
        "  p3cli x <file.3p> [output] [options]                    restore\n"
        "  p3cli t <file.3p> [options]                             test: restore and discard\n"
        "  p3cli i <file.3p>                                       show what a .3p file holds\n"
        "  p3cli --version | --help\n"
        "Input \"-\" reads standard input; -c / --stdout writes the result to standard output.\n"
        "Output may be a folder (created if missing) or a file name; default: next to the input.\n"
        "Modes: -f Fast (default), -m Max ratio, -z Turbo, -z1 Turbo fastest, -z0 Balanced (strong ratio, fast restore)\n"
        "Options:\n"
        "  -t N              worker threads (1-256; default: all cores, up to 16)\n"
        "  --memory SIZE     memory limit, e.g. 512M or 2G: fewer threads, smaller tables; exit 8 if the mode cannot fit\n"
        "  --max-output SIZE restore: refuse files whose original size is larger (exit 8)\n"
        "  --block-size S    independent blocks for -f/-z0/-m: 8M (default), 4M, 2M, 1M, 512K, 256K\n"
        "  --name NAME       name stored for standard input (default: stdin)\n"
        "  -v --verify       decode every block again while compressing\n"
        "  -u --no-unwrap    do not recompress deflate / JPEG data (fastest restore)\n"
        "  --no-dedup --no-detect   switch off long-range matching / content detection\n"
        "  -q --quiet        no progress or summary\n"
        "  --force           allow compressed output to a terminal\n"
        "Exit codes: 0 ok, 1 usage error, 2 cancelled (Ctrl+C), 3 I/O error, 4 not a .3p file or newer format,\n"
        "            5 damaged file, 6 out of memory, 7 disk full, 8 limit exceeded (--memory / --max-output)\n",
        p3::version_string());
}

// Map an engine status to the documented exit code.
static int status_exit_code(p3::Status s) {
    switch (s) {
        case p3::Status::Ok: return kOk;
        case p3::Status::Cancelled: return kCancelled;
        case p3::Status::IoError: return kIo;
        case p3::Status::BadFormat: return kFormat;
        case p3::Status::Corrupt: return kCorrupt;
        case p3::Status::OutOfMemory: return kMemory;
        case p3::Status::DiskFull: return kDiskFull;
        case p3::Status::LimitExceeded: return kLimit;
    }
    return kIo;
}

// "123", "64K", "512M", "2G", "1T" (binary units; optional trailing B or iB)
static bool parse_size(const char* s, p3::u64& out) {
    char* end = nullptr; unsigned long long v = std::strtoull(s, &end, 10);
    if (!end || end == s) return false;
    std::string u = end; for (char& ch : u) ch = (char)std::toupper((unsigned char)ch);
    if (u == "IB" || u == "B") u.clear(); else if (u.size() >= 2 && (u.substr(u.size() - 2) == "IB")) u.resize(u.size() - 2); else if (!u.empty() && u.back() == 'B') u.pop_back();
    int sh = u.empty() ? 0 : u == "K" ? 10 : u == "M" ? 20 : u == "G" ? 30 : u == "T" ? 40 : -1;
    if (sh < 0 || (sh && v > (~0ull >> sh))) return false;
    out = (p3::u64)v << sh; return out > 0;
}

// private scratch folder for standard input / output
struct Scratch {
    fs::path dir;
    // Create a private scratch folder in the system temp directory.
    bool make() {
        std::error_code ec; fs::path base = fs::temp_directory_path(ec); if (ec || base.empty()) base = ".";
        unsigned long long seed = (unsigned long long)std::time(nullptr) ^ ((unsigned long long)(uintptr_t)this << 7);
        for (int i = 0; i < 1000; i++) {
            fs::path p = base / ("p3cli-" + std::to_string(seed + (unsigned long long)i * 7919ull));
            if (fs::create_directory(p, ec)) { dir = p; return true; }
            ec.clear();
        }
        return false;
    }
    // Remove the scratch folder and everything in it.
    ~Scratch() { if (!dir.empty()) { std::error_code ec; fs::remove_all(dir, ec); } }
};
// Copy all of `in` to `out`; false on error or Ctrl+C.
static bool copy_stream(FILE* in, FILE* out) {
    std::vector<unsigned char> buf((size_t)1 << 20); size_t n;
    while ((n = std::fread(buf.data(), 1, buf.size(), in)) > 0) {
        if (g_cancel.load()) return false;
        if (std::fwrite(buf.data(), 1, n, out) != n) return false;
    }
    return !std::ferror(in) && std::fflush(out) == 0;
}


// v18.46: native streaming (no temporary files) for Turbo compression from standard input and for restoring Turbo
// streams (.3p format 5). Output goes to standard output, to a file (written as name.tmp, renamed at the end) or nowhere (t).
struct NativeSink {
    FILE* f = nullptr; bool own = false; fs::path tmp, final; std::string err;
    // Write n bytes to the sink; false on Ctrl+C or a write error.
    bool write(const unsigned char* b, size_t n) { if (g_cancel.load()) { err = "cancelled"; return false; } if (n && std::fwrite(b, 1, n, f) != n) { err = "write"; return false; } return true; }
    // An unfinished output file is removed.
    ~NativeSink() { if (own && f) { std::fclose(f); std::error_code ec; fs::remove(tmp, ec); } }
};
// Open the output file (as name.tmp) in outArg, a folder, or the current folder.
static bool open_sink(NativeSink& s, const fs::path& outArg, const std::string& defName) {
    std::error_code ec; fs::path dir, file;
    if (!outArg.empty() && p3io::looks_like_file(outArg)) { file = outArg; dir = outArg.parent_path(); if (dir.empty()) dir = "."; }
    else { dir = outArg.empty() ? fs::path(".") : outArg; }
    fs::create_directories(dir, ec);
    s.final = file.empty() ? p3::detail::unique_path(dir, p3::detail::safe_name(defName)) : file;
    s.tmp = s.final; s.tmp += ".tmp";
    s.f = p3::detail::fopen_path(s.tmp, "wb"); s.own = s.f != nullptr; return s.f != nullptr;
}
// Finish the output: flush, close and rename name.tmp to its final name.
static bool close_sink(NativeSink& s) {
    if (!s.own) return std::fflush(s.f) == 0;
    bool ok = std::fflush(s.f) == 0; ok = std::fclose(s.f) == 0 && ok; s.f = nullptr; s.own = false;
    std::error_code ec; if (!ok) { fs::remove(s.tmp, ec); return false; }
    fs::remove(s.final, ec); p3::detail::rename_retry(s.tmp, s.final, ec); if (ec) { fs::remove(s.tmp, ec); return false; }
    return true;
}

// Command line entry point: parse arguments, run c / x / t / i, return an exit code.
int main(int argc, char** argv) {
#ifdef _WIN32
    _setmode(_fileno(stdin), _O_BINARY); _setmode(_fileno(stdout), _O_BINARY);
#else
    std::signal(SIGPIPE, SIG_IGN);                   // a closed pipe becomes a write error (exit 3), not a silent kill
#endif
    std::signal(SIGINT, on_signal); std::signal(SIGTERM, on_signal);
    if (argc < 2) { print_usage(stderr); return kUsage; }
    std::string cmd = argv[1];
    if (cmd == "-h" || cmd == "--help") { print_usage(stdout); return kOk; }
    if (cmd == "-V" || cmd == "--version") { std::printf("3P Compressor %s\n", p3::version_string()); return kOk; }
    if (argc < 3 || (cmd != "c" && cmd != "x" && cmd != "i" && cmd != "t")) { print_usage(stderr); return kUsage; }

    // Parse the options that follow the command and its input.
    const std::string inArg = argv[2];
    const bool fromStdin = inArg == "-";
    p3::Options opt; fs::path outArg; std::string stdinName = "stdin";
    bool quiet = false, toStdout = false, force = false;
    for (int i = 3; i < argc; i++) {
        std::string a = argv[i];
        auto need = [&](const char* what) -> const char* { if (i + 1 >= argc) { std::fprintf(stderr, "%s needs a value\n", what); return nullptr; } return argv[++i]; };
        // Modes: -f Fast, -m Max, -z Turbo, -z1 Turbo fastest, -z0 Balanced.
        if (a == "-f" || a == "--fast") { opt.fast = true; opt.turbo = 0; opt.balanced = false; }
        else if (a == "-m" || a == "--max") { opt.fast = false; opt.turbo = 0; opt.balanced = false; }
        else if (a == "-z" || a == "--turbo") opt.turbo = 2;
        else if (a == "-z1") opt.turbo = 1;
        else if (a == "-z0" || a == "--balanced") { opt.balanced = true; opt.fast = false; opt.turbo = 0; }
        else if (a == "-v" || a == "--verify") opt.verify = true;
        else if (a == "-q" || a == "--quiet") quiet = true;
        else if (a == "-c" || a == "--stdout") toStdout = true;
        else if (a == "--force") force = true;
        else if (a == "--no-dedup") opt.dedup = false;
        else if (a == "--no-detect") opt.detect = false;
        else if (a == "-u" || a == "--no-unwrap") opt.noUnwrap = true;
        else if (a == "--name") { const char* v = need("--name"); if (!v) return kUsage; stdinName = v; }
        // Size options accept 512M, 2G, 1T or a byte count.
        else if (a == "--memory" || a == "--max-output") {
            const char* v = need(a.c_str()); if (!v) return kUsage; p3::u64 x = 0;
            if (!parse_size(v, x)) { std::fprintf(stderr, "Invalid %s value: %s (use e.g. 512M, 2G or a byte count)\n", a.c_str(), v); return kUsage; }
            (a == "--memory" ? opt.memoryBudget : opt.maxOutputBytes) = x;
        }
        else if (a == "--block-size") {
            static const char* names[6] = {"8M", "4M", "2M", "1M", "512K", "256K"};
            const char* v0 = need("--block-size"); if (!v0) return kUsage;
            std::string v = v0; for (char& ch : v) ch = (char)std::toupper((unsigned char)ch);
            int code = -1; for (int k = 0; k < 6; k++) if (v == names[k] || v == std::string(names[k]) + "B" || v == std::string(names[k]) + "IB") code = k;
            if (code < 0) { std::fprintf(stderr, "Invalid --block-size (use 8M, 4M, 2M, 1M, 512K or 256K)\n"); return kUsage; }
            opt.blockCode = code;
        }
        else if (a == "-t") {
            const char* v = need("-t"); if (!v) return kUsage; char* end = nullptr; long th = std::strtol(v, &end, 10);
            if (!end || *end || th < 1 || th > 256) { std::fprintf(stderr, "Invalid thread count: %s\n", v); return kUsage; }
            opt.threads = (unsigned)th;
        }
        else if (!a.empty() && a[0] != '-' && outArg.empty()) outArg = p3::detail::from_utf8(a);
        else { std::fprintf(stderr, "Unknown argument: %s\n", a.c_str()); return kUsage; }
    }
    // Reject combinations that make no sense.
    if (toStdout && !outArg.empty()) { std::fprintf(stderr, "Give either an output name or -c, not both\n"); return kUsage; }
    if (cmd == "c" && toStdout && P3_ISATTY(1) && !force) { std::fprintf(stderr, "Refusing to write compressed data to a terminal (use --force or redirect)\n"); return kUsage; }
    if ((cmd == "i") && fromStdin) { std::fprintf(stderr, "i needs a file name, not standard input\n"); return kUsage; }

    // progress also carries Ctrl+C: returning false cancels; the engine then removes its partial output
    p3::ProgressFn prog = [quiet](double frac, p3::u64 outBytes) -> bool {
        if (!quiet) { std::fprintf(stderr, "\rProgress: %5.1f%%  (%llu bytes)", frac * 100.0, (unsigned long long)outBytes); std::fflush(stderr); }
        return !g_cancel.load();
    };
    auto report = [&](const p3::Result& r) -> int {
        if (!quiet) std::fprintf(stderr, "\n");
        if (r.status == p3::Status::Ok) return kOk;
        std::fprintf(stderr, "%s: %s\n", r.status == p3::Status::Corrupt && cmd == "t" ? "INTEGRITY FAIL" : "Error", r.message.c_str());
        return status_exit_code(r.status);
    };

    Scratch sc; fs::path input = p3::detail::from_utf8(inArg); bool spooled = false;
    // v18.46 native streaming
    {
        const bool turbo = opt.turbo > 0;
        p3::ProgressFn sprog = [quiet](double, p3::u64 b) -> bool {
            if (!quiet) { std::fprintf(stderr, "\rProcessed: %llu bytes", (unsigned long long)b); std::fflush(stderr); }
            return !g_cancel.load();
        };
        auto cancelled_or = [&](const p3::Result& r, const NativeSink& sk) -> int {
            if (g_cancel.load() || sk.err == "cancelled") { if (!quiet) std::fprintf(stderr, "\n"); std::fprintf(stderr, "Cancelled\n"); return kCancelled; }
            if (sk.err == "write" && r.status != p3::Status::Ok) { if (!quiet) std::fprintf(stderr, "\n"); std::fprintf(stderr, "Error: cannot write the output\n"); return kIo; }
            return report(r);
        };
        if (cmd == "c" && fromStdin && turbo) {
            if (stdinName.empty() || stdinName.find('/') != std::string::npos || stdinName.find('\\') != std::string::npos) { std::fprintf(stderr, "Invalid --name\n"); return kUsage; }
            NativeSink sk; if (toStdout) sk.f = stdout; else if (!open_sink(sk, outArg, stdinName + p3::extension())) { std::fprintf(stderr, "Error: cannot create the output file\n"); return kIo; }
            p3::Result r = p3::detail::turbo_stream_compress(p3::detail::file_reader(stdin), [&](const p3::u8* b, size_t n) { return sk.write(b, n); }, opt, stdinName, sprog);
            int rc = cancelled_or(r, sk); if (rc) return rc;
            if (!close_sink(sk)) { std::fprintf(stderr, "Error: cannot write the output\n"); return kIo; }
            if (!quiet) std::fprintf(stderr, "<stdin> -> %s (%llu -> %llu bytes)\n", toStdout ? "<stdout>" : p3::detail::to_utf8(sk.final).c_str(), (unsigned long long)r.inSize, (unsigned long long)r.outSize);
            return kOk;
        }
        if (cmd == "x" || cmd == "t") {
            FILE* src = stdin; p3::detail::File sf;
            if (!fromStdin) { if (!sf.open(input, "rb")) { std::fprintf(stderr, "Error: cannot open %s\n", inArg.c_str()); return kIo; } src = sf.f; }
            std::vector<unsigned char> pk(p3::kOuterLen); size_t got = 0;
            while (got < pk.size()) { size_t k = std::fread(pk.data() + got, 1, pk.size() - got, src); if (!k) break; got += k; }
            pk.resize(got); unsigned char codec = 0;
            const bool isStream = got == (size_t)p3::kOuterLen && p3::detail::check_outer(pk.data(), codec).empty() && codec == p3::detail::kCodecTurboStream;
            if (isStream && (fromStdin || toStdout || cmd == "t")) {
                size_t off = 0; FILE* srcF = src;
                p3::detail::StreamRead rd = [&](p3::u8* b, size_t n) -> int64_t {
                    if (off < pk.size()) { size_t k = std::min(n, pk.size() - off); std::memcpy(b, pk.data() + off, k); off += k; return (int64_t)k; }
                    size_t k = std::fread(b, 1, n, srcF); return std::ferror(srcF) ? -1 : (int64_t)k; };
                NativeSink sk; std::string name; bool lazy = false;
                if (cmd == "x") { if (toStdout) sk.f = stdout; else lazy = true; }
                p3::detail::StreamWrite wr = [&](const p3::u8* b, size_t n) -> bool {
                    if (cmd == "t") return !g_cancel.load();
                    if (lazy) { lazy = false; if (!open_sink(sk, outArg, name.empty() ? std::string("stdin") : name)) { sk.err = "open"; return false; } }
                    return sk.write(b, n); };
                // the stored name is known once the header is read, before the first write
                p3::Result r = p3::detail::turbo_stream_restore(rd, wr, opt, sprog, &name);
                if (sk.err == "open") { std::fprintf(stderr, "\nError: cannot create the output file\n"); return kIo; }
                int rc = cancelled_or(r, sk); if (rc) return rc;
                if (cmd == "t") { if (!quiet) std::printf("OK: %s (%llu bytes verified)\n", name.c_str(), (unsigned long long)r.outSize); return kOk; }
                if (lazy && !open_sink(sk, outArg, name)) { std::fprintf(stderr, "Error: cannot create the output file\n"); return kIo; }   // empty original
                if (!close_sink(sk)) { std::fprintf(stderr, "Error: cannot write the output\n"); return kIo; }
                if (!quiet && !toStdout) std::printf("%s -> %s (%llu bytes)\n", fromStdin ? "<stdin>" : inArg.c_str(), p3::detail::to_utf8(sk.final).c_str(), (unsigned long long)r.outSize);
                return kOk;
            }
            if (fromStdin) {                                  // not a Turbo stream: spool (with the bytes already read)
                if (!sc.make()) { std::fprintf(stderr, "Error: cannot create a temporary folder\n"); return kIo; }
                input = sc.dir / "in" / "stdin.3p"; std::error_code ec; fs::create_directories(input.parent_path(), ec);
                p3::detail::File f; if (!f.open(input, "wb") || (got && std::fwrite(pk.data(), 1, got, f.f) != got)) { std::fprintf(stderr, "Error: cannot create a temporary file\n"); return kIo; }
                if (!copy_stream(stdin, f.f)) { std::fprintf(stderr, g_cancel.load() ? "Cancelled\n" : "Error: cannot read standard input or write the temporary file\n"); return g_cancel.load() ? kCancelled : kIo; }
                spooled = true;
            }
        }
    }
    // standard input: spool to a private file first (the engine works on files)
    if (fromStdin && !spooled) {
        if (!sc.make()) { std::fprintf(stderr, "Error: cannot create a temporary folder\n"); return kIo; }
        std::string nm = cmd == "c" ? stdinName : "stdin.3p";
        if (nm.empty() || nm.find('/') != std::string::npos || nm.find('\\') != std::string::npos) { std::fprintf(stderr, "Invalid --name\n"); return kUsage; }
        input = sc.dir / "in" / p3::detail::from_utf8(nm); std::error_code ec; fs::create_directories(input.parent_path(), ec);
        p3::detail::File f; if (!f.open(input, "wb")) { std::fprintf(stderr, "Error: cannot create a temporary file\n"); return kIo; }
        if (!copy_stream(stdin, f.f)) { std::fprintf(stderr, g_cancel.load() ? "Cancelled\n" : "Error: cannot read standard input or write the temporary file\n"); return g_cancel.load() ? kCancelled : kIo; }
    }

    if (cmd == "i") {
        p3::Result r = p3::inspect_file(input);
        if (r.status != p3::Status::Ok) { std::fprintf(stderr, "Error: %s\n", r.message.c_str()); return status_exit_code(r.status); }
        double ratio = r.outSize ? (100.0 * (double)r.inSize / (double)r.outSize) : 0.0;
        std::printf("Archive : %s\nName    : %s\nType    : %s\nPacked  : %llu bytes\nOriginal: %llu bytes (%.2f%%)\n",
                    p3::detail::to_utf8(input).c_str(), r.storedName.c_str(), r.isSolid ? "Solid Directory (.3pa)" : "Single File",
                    (unsigned long long)r.inSize, (unsigned long long)r.outSize, ratio);
        return kOk;
    }

    if (cmd == "t" || toStdout) {                    // result goes to a scratch folder first
        if (sc.dir.empty() && !sc.make()) { std::fprintf(stderr, "Error: cannot create a temporary folder\n"); return kIo; }
        fs::path od = sc.dir / "out"; std::error_code ec; fs::create_directories(od, ec);
        p3::Options o = opt; o.outDir = od;
        p3::Result r = cmd == "c" ? p3::compress_any(input, o, prog) : p3::restore_any(input, o, prog);
        int rc = report(r); if (rc) return rc;
        if (cmd == "t") { if (!quiet) std::printf("OK: %s (%llu bytes verified)\n", r.storedName.c_str(), (unsigned long long)r.outSize); return kOk; }
        if (r.isSolid && cmd == "x") { std::fprintf(stderr, "Error: this archive holds a folder; it cannot be written to standard output\n"); return kUsage; }
        p3::detail::File f; if (!f.open(r.outPath, "rb")) { std::fprintf(stderr, "Error: cannot open the result\n"); return kIo; }
        if (!copy_stream(f.f, stdout)) { std::fprintf(stderr, g_cancel.load() ? "Cancelled\n" : "Error: cannot write standard output\n"); return g_cancel.load() ? kCancelled : kIo; }
        return kOk;
    }

    p3::Result r = p3io::run(cmd == "c", input, outArg.empty() && fromStdin ? fs::path(".") : outArg, opt, prog);
    int rc = report(r); if (rc) return rc;
    if (!quiet) {
        double ratio = r.inSize ? (100.0 * (double)r.outSize / (double)r.inSize) : 0.0;
        std::printf("%s -> %s (%llu -> %llu bytes, %.2f%%)\n", fromStdin ? "<stdin>" : inArg.c_str(), p3::detail::to_utf8(r.outPath).c_str(),
                    (unsigned long long)r.inSize, (unsigned long long)r.outSize, ratio);
    }
    return kOk;
}
