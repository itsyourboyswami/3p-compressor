// Copyright (c) 2025-2026 Pankaj KC. All rights reserved. Proprietary - see LICENSE.
// stream3p.hpp - v18.46: "Turbo stream" container (format 5, codec 3). Included by engine3p.hpp inside namespace p3.
//
// Why: Turbo containers (formats 1-4) start with the total size, so a writer must know it before the first byte, and the
// long-range pass held the whole file in memory (capped at 1 GiB). A Turbo stream is written and read strictly in order:
//   - compression and restore run from any byte source to any byte sink (pipes, sockets, the C library's callbacks) with
//     bounded memory and output from the first window on, no temporary files;
//   - long-range copies reach back up to a fixed history window (default 256 MiB for -z), so files of any size get them.
//
// Layout after the 14-byte outer header (major 5, codec 3):
//   "P3S" 01 | u8 flags (0) | u8 chunk log (20) | u8 history log (0 = no copies, else copies reach <= 2^log bytes back)
//   | varint name length | name | u32 CRC-32 of these header bytes
//   chunks, in order (each covers the next L bytes of the original):
//     u8 kind: 0 = plain | 1 = with copy records | 0xFF = end of chunks
//     varint L (1 .. 2^chunk log; every chunk but the last is full size)
//     kind 1: varint records (>= 1), records x (varint gap, varint len, varint dist), varint literal bytes
//             (gap = literal bytes before the copy inside this chunk; copy len bytes from dist back, dist <= history)
//     Turbo chunk body of the chunk (kind 0) or of its literal bytes (kind 1, absent if none): u8 mode (0 raw, 1/2 LZ),
//             varint length if mode 1/2, payload
//     u32 chunk checksum (p3turbo::chunk_sum of the restored chunk, with the chunk index)
//   trailer (fixed 24 bytes, so a reader can find the size from the end): u64 total, u64 checksum (TurboSum seeded
//   with 0 over all bytes), "P3SE", u32 CRC-32 of the previous 20 bytes.
#pragma once

namespace detail {

constexpr u8 kCodecTurboStream = 3;
using StreamRead = std::function<int64_t(u8*, size_t)>;     // bytes read, 0 = end of input, < 0 = error
using StreamWrite = std::function<bool(const u8*, size_t)>; // false = error

// Random 64-bit values for the rolling gear hash, the same on every platform.
inline const std::array<u64, 256>& gear_table() {
    static const std::array<u64, 256> G = [] { std::array<u64, 256> g{}; u64 x = 0x35EEDull; for (auto& v : g) { x += 0x9E3779B97F4A7C15ull; u64 z = x; z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull; z = (z ^ (z >> 27)) * 0x94D049BB133111EBull; v = z ^ (z >> 31); } return g; }();
    return G;
}

// buffered sink / source over the callbacks
struct SWriter {
    const StreamWrite& w; std::vector<u8> buf; u64 total = 0;
    // Buffer output in 1 MiB pieces before calling the sink.
    explicit SWriter(const StreamWrite& wr) : w(wr) { buf.reserve((size_t)1 << 20); }
    // Append n bytes, passing large blocks straight through.
    void put(const u8* p, size_t n) {
        total += n;
        if (buf.size() + n > ((size_t)1 << 20)) { flush(); if (n >= ((size_t)1 << 20)) { if (!w(p, n)) throw Failure{Status::IoError, "cannot write the output"}; return; } }
        buf.insert(buf.end(), p, p + n);
    }
    // Append a whole vector.
    void put(const std::vector<u8>& v) { put(v.data(), v.size()); }
    // Hand buffered bytes to the sink (throws if the sink fails).
    void flush() { if (!buf.empty()) { if (!w(buf.data(), buf.size())) throw Failure{Status::IoError, "cannot write the output"}; buf.clear(); } }
};
// Buffered reader over a StreamRead callback; counts the bytes it consumed.
struct SReader {
    const StreamRead& r; std::vector<u8> buf; size_t pos = 0, len = 0; bool eof = false; u64 consumed = 0;
    // Read through rd in 1 MiB pieces.
    explicit SReader(const StreamRead& rd) : r(rd), buf((size_t)1 << 20) {}
    // Refill the buffer; false at the end of the input (throws on a read error).
    bool fill() {
        if (pos < len) { return true; } if (eof) return false;
        int64_t n = r(buf.data(), buf.size());
        if (n < 0) throw Failure{Status::IoError, "cannot read the input"};
        if (n == 0) { eof = true; return false; }
        pos = 0; len = (size_t)n; return true;
    }
    // Read up to n bytes; fewer only at the end of the input.
    size_t read_some(u8* d, size_t n) { size_t got = 0; while (got < n && fill()) { size_t k = std::min(n - got, len - pos); std::memcpy(d + got, buf.data() + pos, k); pos += k; got += k; } consumed += got; return got; }
    // Read exactly n bytes (throws if the input ends first).
    void read(u8* d, size_t n) { if (read_some(d, n) != n) throw p3turbo::Error("turbo: truncated"); }
    // Read one byte.
    u8 byte() { u8 b; read(&b, 1); return b; }
    // Read a varint.
    u64 var() { u64 v = 0; for (int sh = 0; sh < 64; sh += 7) { u8 b = byte(); v |= (u64)(b & 127) << sh; if (!(b & 128)) return v; } throw p3turbo::Error("turbo: bad number"); }
};

// memory model (also what --memory / P3_PARAM_MEMORY_LIMIT is checked against)
inline int stream_table_bits(u64 H) { int bits = 16; while (bits < 22 && ((u64)1 << bits) < H / 48) bits++; return bits; }
// Bytes the history buffer may hold: the reachable history, half of it again as slack, plus one window.
inline u64 stream_hist_cap(u64 H, u64 W) { return H ? H + std::max<u64>(H / 2, (u64)8 << 20) + W : W; }
// Memory a writer needs with history log lg and wc window chunks.
inline u64 stream_compress_bytes(int lg, size_t wc) {
    const u64 H = lg ? (u64)1 << lg : 0, W = (u64)wc * p3turbo::kChunk;
    return stream_hist_cap(H, W) + (lg ? (u64)12 << stream_table_bits(H) : 0) + 2 * W + ((u64)24 << 20);
}
// Memory a reader needs with history log lg and wc window chunks.
inline u64 stream_restore_bytes(int lg, size_t wc) {
    const u64 H = lg ? (u64)1 << lg : 0, W = (u64)wc * p3turbo::kChunk;
    return stream_hist_cap(H, W) + 2 * W + ((u64)24 << 20);
}
// history log for a Turbo stream: 0 for -z1 or without dedup; 28 (256 MiB) for -z, less under a memory limit
inline int stream_history_log(const Options& opt) {
    if (opt.turbo < 2 || !opt.dedup) return 0;
    if (!opt.memoryBudget) return 28;
    const size_t wc = std::min<size_t>(turbo_window_chunks(opt), 16);
    for (int lg = 28; lg >= 20; lg--) if (stream_compress_bytes(lg, wc) <= opt.memoryBudget) return lg;
    return 0;
}
// window chunks under a memory limit: as many as fit next to the history (at least 2)
inline size_t stream_window_chunks(const Options& opt, int lg, bool restore) {
    size_t wc = turbo_window_chunks(opt);
    if (opt.memoryBudget) while (wc > 2 && (restore ? stream_restore_bytes(lg, wc) : stream_compress_bytes(lg, wc)) > opt.memoryBudget) wc--;
    return wc;
}

// sliding buffer: bytes [base, base + size) of the stream, allocated once; before each window, what no copy can
// reach any more is dropped (amortised: only when the next window would not fit)
struct History {
    std::vector<u8> b; u64 base = 0; size_t keep, cap;
    // Remember up to k bytes of history next to windows of w bytes.
    History(size_t k, size_t w) : keep(k), cap((size_t)stream_hist_cap(k, w)) {}
    void grow(size_t n) {                                   // small inputs stay small; large ones allocate cap once
        if (n > b.capacity()) b.reserve(b.capacity() ? std::max(n, cap) : n);   // first window as is, then the full size once
        b.resize(n);
    }
    // Absolute stream position just after the buffered bytes.
    u64 end() const { return base + b.size(); }
    // Drop history no copy can reach any more, when the next window would not fit.
    void make_room(size_t w) {
        if (b.size() + w <= cap) return;
        const size_t drop = b.size() > keep ? b.size() - keep : 0;
        if (drop) { std::memmove(b.data(), b.data() + drop, b.size() - drop); b.resize(b.size() - drop); base += drop; }
    }
};

// Compress everything rd delivers into a Turbo stream written to wr (no seeking, no size needed up front).
inline Result turbo_stream_compress_body(const StreamRead& rd, const StreamWrite& wr, const Options& opt, const std::string& name, const ProgressFn& progress) {
    if (name.empty() || name.size() > kMaxName) return fail(Status::IoError, "stored name is empty or too long");
    // windows are whole 16 MiB segments, and copies never cross a segment border, so the output does not depend on the
    // thread count (only a memory limit below ~64 MB, which forces windows under 16 chunks, changes it)
    static constexpr size_t kSeg = 16; const int histLog = stream_history_log(opt); const u64 H = histLog ? ((u64)1 << histLog) : 0;
    const size_t WC0 = stream_window_chunks(opt, histLog, false);
    const size_t C = p3turbo::kChunk, WC = WC0 >= kSeg ? WC0 / kSeg * kSeg : WC0, W = WC * C; const u64 SEG = (u64)kSeg * C;
    if (opt.memoryBudget && opt.memoryBudget < stream_compress_bytes(histLog, WC0)) return fail(Status::LimitExceeded, "Turbo needs at least " + std::to_string(stream_compress_bytes(histLog, WC0) >> 20) + " MB with these threads; the memory limit is " + std::to_string(opt.memoryBudget >> 20) + " MB");
    SWriter out(wr); SReader in(rd);
    { std::vector<u8> hd = make_outer(kCodecTurboStream, 3);
      std::vector<u8> sh = {'P', '3', 'S', 1, 0, (u8)P3T_CHUNK_LOG, (u8)histLog}; put_varint(sh, name.size()); sh.insert(sh.end(), name.begin(), name.end());
      u32 c = crc32(sh.data(), sh.size()); for (int i = 0; i < 4; i++) sh.push_back((u8)(c >> (8 * i)));
      hd.insert(hd.end(), sh.begin(), sh.end()); out.put(hd); }
    History hist((size_t)H, W);
    // long-match finder state (gear hash over 64 bytes, content-defined anchors; see turbo_long_matches)
    const auto& G = gear_table(); int bits = 0; std::vector<u64> tp; std::vector<u32> tc;
    bool tablesReady = false;   // sized after the first window: small inputs (< 16 MiB, the same for every window size) get small tables
    u64 hgear = 0, warm = 0, litStart = 0, scan = 0, skipTo = 0; TurboSum sum(0);
    struct R { u64 at, len, dist; };
    u64 total = 0; size_t chunkIdx = 0;
    std::vector<std::vector<u8>> enc(WC); std::vector<std::vector<R>> per(WC);
    for (;;) {
        // read up to one window
        hist.make_room(W); const size_t old = hist.b.size(); hist.grow(old + W);
        size_t got = 0; while (got < W) { size_t k = in.read_some(hist.b.data() + old + got, W - got); if (!k) break; got += k; }
        hist.b.resize(old + got);
        if (!got) break;
        const u64 A = hist.base + old;                                   // absolute start of this window
        if (H && !tablesReady) {
            const u64 span = got < SEG ? std::min<u64>(H, got) : H;
            bits = 10; while (bits < stream_table_bits(H) && ((u64)1 << bits) < span / 48) bits++;
            tp.assign((size_t)1 << bits, 0); tc.assign((size_t)1 << bits, 0); tablesReady = true;
        }
        sum.feed(hist.b.data() + old, got);
        const size_t cnt = (got + C - 1) / C;
        for (size_t k = 0; k < cnt; k++) per[k].clear();
        if (H) {                                                         // long matches whose source lies in the history
            const u8* d = hist.b.data(); const u64 bse = hist.base, end = A + got;
            for (u64 pos = std::max(scan, A); pos < end; pos++) {
                hgear = (hgear << 1) + G[d[pos - bse]];
                if (++warm < 64 || (hgear >> 58) != 0) continue;
                const u64 p = pos + 1; const size_t slot = (size_t)((hgear * 0x9E3779B97F4A7C15ull) >> (64 - bits)); const u32 chk = (u32)(hgear >> 16) | 1u;
                const u64 q = tp[slot]; const bool hit = q && tc[slot] == chk; tp[slot] = p; tc[slot] = chk;
                if (p <= skipTo) continue;            // inside a copy or a skipped run: anchors are still recorded, so later
                                                      // repeats find this newest instance (it may be the only one in reach)
                if (!hit || q >= p || q < bse || p - q > H) continue;
                const u64 segS = std::max(A, (p - 1) / SEG * SEG), segE = std::min(end, ((p - 1) / SEG + 1) * SEG);
                u64 bk = 0, maxb = std::min(p - std::max(litStart, segS), q - bse);
                while (bk < maxb && d[p - 1 - bk - bse] == d[q - 1 - bk - bse]) bk++;
                u64 fw = 0, maxf = segE - p; while (fw + 8 <= maxf) { u64 x, y; std::memcpy(&x, d + (p + fw - bse), 8); std::memcpy(&y, d + (q + fw - bse), 8); if (x != y) break; fw += 8; }
                while (fw < maxf && d[p + fw - bse] == d[q + fw - bse]) fw++;
                if (bk + fw < 256) continue;
                const u64 start = p - bk, len = bk + fw, dist = p - q;
                { u32 c[256] = {0}; const size_t m = (size_t)std::min<u64>(len, 1024); for (size_t k = 0; k < m; k++) c[d[start + k - bse]]++;
                  if (p3turbo::entropy_q16(c, 256, m) < 65536u) { skipTo = p + fw; continue; } }   // runs: LZ does them
                if (dist < 65536 && (start - dist) / C == start / C) { skipTo = p + fw; continue; } // near, same chunk: LZ does it
                u64 a = start, l = len;                                   // split at chunk borders
                while (l) { size_t c = (size_t)((a - A) / C); u64 take = std::min<u64>(l, A + (u64)(c + 1) * C - a); per[c].push_back(R{a, take, dist}); a += take; l -= take; }
                litStart = start + len; skipTo = litStart;
            }
            scan = std::max(scan, end);
        }
        const int level = opt.turbo;
        // Code each chunk of the window in parallel: plain, or with its long repeats cut out, whichever is smaller.
        p3turbo::parallel_for(cnt, p3turbo::pick_threads(opt.threads, cnt), [&](size_t k) {
            static thread_local p3turbo::Scratch S; static thread_local std::vector<u8> pa, lit;
            const u64 cs = A + (u64)k * C; const size_t L = (size_t)std::min<u64>(C, A + got - cs);
            const u8* cp = hist.b.data() + (cs - hist.base);
            u64 removed = 0; for (const R& r : per[k]) removed += r.len;
            const bool cut = removed * 20 >= L, both = cut && removed * 5 < L;
            std::vector<u8> Aenc;
            if (!cut || both) { Aenc.push_back(0); put_varint_mem(Aenc, L); pa.clear(); p3turbo::enc_chunk(cp, L, pa, S, level); turbo_put_body(Aenc, pa); }
            if (cut) {
                std::vector<u8> B; B.push_back(1); put_varint_mem(B, L); put_varint_mem(B, per[k].size()); lit.clear(); u64 cur = cs;
                for (const R& r : per[k]) { put_varint_mem(B, r.at - cur); put_varint_mem(B, r.len); put_varint_mem(B, r.dist); lit.insert(lit.end(), cp + (cur - cs), cp + (r.at - cs)); cur = r.at + r.len; }
                lit.insert(lit.end(), cp + (cur - cs), cp + L);
                put_varint_mem(B, lit.size());
                if (!lit.empty()) { pa.clear(); p3turbo::enc_chunk(lit.data(), lit.size(), pa, S, level); turbo_put_body(B, pa); }
                if (Aenc.empty() || B.size() < Aenc.size()) Aenc.swap(B);
            }
            u32 s = p3turbo::chunk_sum(cp, L, chunkIdx + k); for (int i = 0; i < 4; i++) Aenc.push_back((u8)(s >> (8 * i)));
            enc[k].swap(Aenc);
        });
        for (size_t k = 0; k < cnt; k++) { out.put(enc[k]); std::vector<u8>().swap(enc[k]); }
        total += got; chunkIdx += cnt; out.flush();                 // each window reaches the sink as soon as it is coded
        if (progress && !progress(0.5, out.total)) return fail(Status::Cancelled, "cancelled");
        if (got < W) break;
    }
    { u8 e = 0xFF; out.put(&e, 1);
      std::vector<u8> t; for (int i = 0; i < 8; i++) t.push_back((u8)(total >> (8 * i))); u64 ck = sum.finish(); for (int i = 0; i < 8; i++) t.push_back((u8)(ck >> (8 * i)));
      t.push_back('P'); t.push_back('3'); t.push_back('S'); t.push_back('E'); u32 c = crc32(t.data(), t.size()); for (int i = 0; i < 4; i++) t.push_back((u8)(c >> (8 * i)));
      out.put(t); out.flush(); }
    Result r; r.inSize = total; r.outSize = out.total; r.storedName = name; return r;
}

// Public entry: turbo_stream_compress_body with every error turned into a Result.
inline Result turbo_stream_compress(const StreamRead& rd, const StreamWrite& wr, const Options& opt, const std::string& name, const ProgressFn& progress) {
    try { return turbo_stream_compress_body(rd, wr, opt, name, progress); }
    catch (const Failure& x) { return fail(x.status, x.msg); }
    catch (const p3turbo::Error& x) { return fail(Status::IoError, x.what()); }
    catch (const std::bad_alloc&) { return fail(Status::OutOfMemory, "Turbo stream: out of memory"); }
}
// reads a Turbo stream from its first byte (outer header included); writes the original bytes to wr
inline Result turbo_stream_restore(const StreamRead& rd, const StreamWrite& wr, const Options& opt, const ProgressFn& progress, std::string* nameOut = nullptr) {
    try {
        SReader in(rd); SWriter out(wr);
        // Outer header, then the stream header ("P3S", version, chunk log, history log, name) with its CRC.
        u8 ob[kOuterLen]; if (in.read_some(ob, kOuterLen) != kOuterLen) return fail(Status::BadFormat, "not a .3p stream");
        u8 codec = 0; std::string err = check_outer(ob, codec); if (!err.empty()) return fail(err.find("damaged") != std::string::npos ? Status::Corrupt : Status::BadFormat, err);
        if (codec != kCodecTurboStream) return fail(Status::BadFormat, "not a Turbo stream");
        std::vector<u8> hdr(7); in.read(hdr.data(), 7);
        if (std::memcmp(hdr.data(), "P3S", 3) != 0 || hdr[3] != 1 || hdr[4] != 0 || hdr[5] != P3T_CHUNK_LOG || (hdr[6] && (hdr[6] < 16 || hdr[6] > 34))) return fail(Status::Corrupt, "file is damaged: bad stream header");
        const int histLog = hdr[6]; u64 nl = in.var(); if (nl == 0 || nl > kMaxName) return fail(Status::Corrupt, "file is damaged: bad stream header");
        put_varint(hdr, nl); size_t h0 = hdr.size(); hdr.resize(h0 + (size_t)nl); in.read(hdr.data() + h0, (size_t)nl);
        u8 c4[4]; in.read(c4, 4); u32 want = (u32)c4[0] | ((u32)c4[1] << 8) | ((u32)c4[2] << 16) | ((u32)c4[3] << 24);
        if (crc32(hdr.data(), hdr.size()) != want) return fail(Status::Corrupt, "file is damaged: the stream header failed its checksum");
        if (nameOut) nameOut->assign((const char*)hdr.data() + h0, (size_t)nl);
        // Window size and history follow the memory limit; a stream that cannot fit is refused before any decoding.
        const size_t C = p3turbo::kChunk, WC = stream_window_chunks(opt, histLog, true); const u64 H = histLog ? ((u64)1 << histLog) : 0;
        if (opt.memoryBudget && stream_restore_bytes(histLog, WC) > opt.memoryBudget) return fail(Status::LimitExceeded, "this Turbo stream needs about " + std::to_string(stream_restore_bytes(histLog, WC) >> 20) + " MB to restore; the memory limit is " + std::to_string(opt.memoryBudget >> 20) + " MB");
        History hist((size_t)H, WC * C); TurboSum sum(0); u64 total = 0; size_t chunkIdx = 0; bool ended = false, shortSeen = false;
        struct Rec { u64 gap, len, dist; };
        struct Ck { u8 kind = 0, mode = 0; size_t L = 0, dlen = 0; std::vector<u8> body; std::vector<Rec> recs; u32 sum = 0; std::vector<u8> lits; };
        std::vector<Ck> ck(WC);
        // Read one window of chunk records (kind, length, copy records, coded body, checksum); 0xFF ends the chunks.
        while (!ended) {
            size_t cnt = 0;
            while (cnt < WC) {
                u8 kind = in.byte(); if (kind == 0xFF) { ended = true; break; }
                if (kind > 1) throw p3turbo::Error("turbo: bad chunk kind");
                Ck& k = ck[cnt]; k.kind = kind; k.recs.clear(); u64 L = in.var(); if (L == 0 || L > C) throw p3turbo::Error("turbo: bad chunk length");
                if (shortSeen) throw p3turbo::Error("turbo: short chunk before the end");
                if (L < C) { shortSeen = true; } k.L = (size_t)L; k.dlen = k.L;
                // Copy records must stay inside the chunk and reach no further back than the history window.
                if (kind == 1) {
                    u64 nr = in.var(); if (nr == 0 || nr > L) throw p3turbo::Error("turbo: bad copy records");
                    u64 used = 0, gaps = 0;
                    for (u64 r = 0; r < nr; r++) { u64 g = in.var(), l = in.var(), d = in.var();
                        if (l == 0 || d == 0 || d > H || g > L - used || l > L - used - g) throw p3turbo::Error("turbo: bad copy record");
                        used += g + l; gaps += g; k.recs.push_back(Rec{g, l, d}); }
                    u64 ll = in.var(); if (ll != gaps + (L - used)) throw p3turbo::Error("turbo: bad literal count");
                    k.dlen = (size_t)ll;
                }
                if (k.dlen) {
                    k.mode = in.byte(); u64 bl;
                    if (k.mode == 0) bl = k.dlen; else if (k.mode == 1 || k.mode == 2) { bl = in.var(); if (bl > C + 4096) throw p3turbo::Error("turbo: bad chunk length"); } else throw p3turbo::Error("turbo: bad chunk mode");
                    k.body.resize((size_t)bl); in.read(k.body.data(), (size_t)bl);
                }
                in.read(c4, 4); k.sum = (u32)c4[0] | ((u32)c4[1] << 8) | ((u32)c4[2] << 16) | ((u32)c4[3] << 24);
                cnt++;
            }
            if (!cnt) break;
            // Make room in the history, then decode the window.
            size_t wlen = 0; for (size_t k = 0; k < cnt; k++) wlen += ck[k].L;
            hist.make_room(wlen); const u64 A = hist.end();
            if (opt.maxOutputBytes && A + wlen > opt.maxOutputBytes) return fail(Status::LimitExceeded, "restored data would be larger than the allowed limit");
            const size_t old = hist.b.size(); hist.grow(old + wlen);
            std::vector<size_t> off(cnt); { size_t o = old; for (size_t k = 0; k < cnt; k++) { off[k] = o; o += ck[k].L; } }
            // Decode the window's chunk bodies in parallel; copies are applied afterwards, in order.
            p3turbo::parallel_for(cnt, p3turbo::pick_threads(opt.threads, cnt), [&](size_t k) {
                Ck& c = ck[k]; if (!c.dlen) return;
                static thread_local std::vector<u8> buf; buf.resize(C + p3turbo::kSlack);
                try { p3turbo::dec_chunk(c.mode, c.body.data(), c.body.data() + c.body.size(), buf.data(), c.dlen); }
                catch (const p3turbo::Error&) { throw p3turbo::Error("turbo: block " + std::to_string(chunkIdx + k + 1) + " cannot be decoded"); }
                if (c.kind == 0) std::memcpy(hist.b.data() + off[k], buf.data(), c.dlen); else c.lits.assign(buf.begin(), buf.begin() + c.dlen);
            });
            for (size_t k = 0; k < cnt; k++) {
                Ck& c = ck[k]; u8* dst = hist.b.data() + off[k];
                if (c.kind == 1) {
                    u64 pos = 0; size_t li = 0; const u64 absStart = hist.base + off[k];
                    for (const Rec& r : c.recs) {
                        if (r.gap) { std::memcpy(dst + pos, c.lits.data() + li, (size_t)r.gap); } pos += r.gap; li += (size_t)r.gap;
                        const u64 at = absStart + pos; if (r.dist > at - hist.base) throw p3turbo::Error("turbo: copy reaches before the kept history");
                        u8* d = dst + pos; const u8* sp = d - r.dist;
                        if (r.dist >= r.len) std::memcpy(d, sp, (size_t)r.len); else for (u64 q = 0; q < r.len; q++) d[q] = sp[q];
                        pos += r.len;
                    }
                    if (c.lits.size() > li) std::memcpy(dst + pos, c.lits.data() + li, c.lits.size() - li);
                    std::vector<u8>().swap(c.lits);
                }
                if (p3turbo::chunk_sum(dst, c.L, chunkIdx + k) != c.sum) throw p3turbo::Error("turbo: block " + std::to_string(chunkIdx + k + 1) + " failed its checksum");
            }
            sum.feed(hist.b.data() + old, wlen); out.put(hist.b.data() + old, wlen); out.flush(); total += wlen; chunkIdx += cnt;
            if (progress && !progress(0.5, total)) return fail(Status::Cancelled, "cancelled");
        }
        u8 t[24]; in.read(t, 24);
        u64 tt = 0, tc = 0; for (int i = 0; i < 8; i++) { tt |= (u64)t[i] << (8 * i); tc |= (u64)t[8 + i] << (8 * i); }
        u32 tcrc = (u32)t[20] | ((u32)t[21] << 8) | ((u32)t[22] << 16) | ((u32)t[23] << 24);
        if (std::memcmp(t + 16, "P3SE", 4) != 0 || crc32(t, 20) != tcrc || tt != total || tc != sum.finish()) return fail(Status::Corrupt, "file is damaged (stream trailer or checksum mismatch)");
        u8 extra; if (in.read_some(&extra, 1)) return fail(Status::Corrupt, "file is damaged: data after the end of the stream");
        out.flush();
        Result r; r.outSize = total; r.inSize = in.consumed; return r;
    } catch (const p3turbo::Error& x) { return fail(Status::Corrupt, std::string("file is damaged: ") + x.what()); }
    catch (const Failure& x) { return fail(x.status, x.msg); }
    catch (const std::bad_alloc&) { return fail(Status::OutOfMemory, "Turbo stream: out of memory"); }
}
// file helpers
inline StreamRead file_reader(FILE* f) { return [f](u8* b, size_t n) -> int64_t { size_t k = std::fread(b, 1, n, f); return std::ferror(f) ? -1 : (int64_t)k; }; }
// StreamWrite over a FILE*.
inline StreamWrite file_writer(FILE* f) { return [f](const u8* b, size_t n) -> bool { return std::fwrite(b, 1, n, f) == n; }; }
// original size and name of a Turbo stream file, from its header and trailer
inline bool turbo_stream_info(FILE* f, u64 fsz, std::string& name, u64& total) {
    if (fsz < kOuterLen + 7 + 2 + 4 + 1 + 24) return false;
    u8 h[kOuterLen + 7 + 10 + kMaxName]; if (seek64(f, 0) != 0) return false; size_t got = std::fread(h, 1, sizeof h, f);
    const u8* p = h + kOuterLen + 7; const u8* e = h + got; u64 nl;
    try { nl = p3turbo::get_var(p, e); } catch (...) { return false; }
    if (nl == 0 || nl > kMaxName || (u64)(e - p) < nl) { return false; } name.assign((const char*)p, (size_t)nl);
    u8 t[24]; if (seek64(f, fsz - 24) != 0 || std::fread(t, 1, 24, f) != 24) return false;
    if (std::memcmp(t + 16, "P3SE", 4) != 0) { return false; } u32 c = (u32)t[20] | ((u32)t[21] << 8) | ((u32)t[22] << 16) | ((u32)t[23] << 24);
    if (crc32(t, 20) != c) return false;
    total = 0; for (int i = 0; i < 8; i++) total |= (u64)t[i] << (8 * i); return true;
}

}  // namespace detail
