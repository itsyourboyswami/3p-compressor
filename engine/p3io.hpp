// Copyright (c) 2025-2026 Pankaj KC. All rights reserved. Proprietary - see LICENSE.
// p3io.hpp - shared "input -> output" job runner used by p3cli and the Windows app (p3app.cpp).
// The output argument may be:  empty (next to the input),  an existing/new FOLDER,  or a FILE name (e.g. photo.3p / photo.jpg).
#pragma once
#include "engine3p.hpp"
#include <system_error>

namespace p3io {
namespace fs = std::filesystem;

// True if `p` names an output file rather than a folder: an existing file, or a new name with an extension.
inline bool looks_like_file(const fs::path& p) {
    std::error_code ec;
    if (fs::is_directory(p, ec)) return false;
    if (fs::exists(p, ec)) return true;
    return p.has_extension();                       // "result.3p" is a file name, "result" is a folder
}

// compress == true : input (file or folder) -> .3p / .3pa      compress == false : .3p / .3pa -> original file(s)
// On success r.outPath holds the final location.
inline p3::Result run(bool compress, const fs::path& input, const fs::path& output, p3::Options opt, const p3::ProgressFn& prog) {
    std::error_code ec;
    fs::path wantFile;
    opt.outDir.clear();
    if (!output.empty()) {
        if (looks_like_file(output)) {
            wantFile = output;
            fs::path dir = output.parent_path();
            if (dir.empty()) dir = ".";
            fs::create_directories(dir, ec);
            opt.outDir = dir;
        } else {
            fs::create_directories(output, ec);
            if (ec) { p3::Result r; r.status = p3::Status::IoError; r.message = "cannot create output folder: " + p3::detail::to_utf8(output); return r; }
            opt.outDir = output;
        }
    }
    p3::Result r = compress ? p3::compress_any(input, opt, prog) : p3::restore_any(input, opt, prog);
    if (r.status == p3::Status::Ok && !wantFile.empty() && !r.isSolid && r.outPath != wantFile) {
        // v18.46 fix: compare normalised paths ("./a.3p" and "a.3p" are the same file; 18.45 deleted the result here)
        fs::path abs1 = fs::absolute(r.outPath, ec).lexically_normal(), abs2 = fs::absolute(wantFile, ec).lexically_normal();
        std::error_code eq; const bool same = abs1 == abs2 || (fs::exists(wantFile, eq) && fs::equivalent(r.outPath, wantFile, eq));
        if (!same) {
            fs::remove(wantFile, ec);               // rename() cannot overwrite on Windows
            p3::detail::rename_retry(r.outPath, wantFile, ec);
            if (ec) { r.status = p3::Status::IoError; r.message = "finished, but could not rename the result to the requested name: " + p3::detail::to_utf8(wantFile); }
            else r.outPath = wantFile;
        }
    }
    return r;
}
} // namespace p3io
