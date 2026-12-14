// Copyright (c) 2025-2026 Pankaj KC. All rights reserved. Proprietary - see LICENSE.
// gui_studio.cpp - "KCP Studio File Compressor": dark, custom-drawn Win32 + GDI+ front end for the 3P engine.
//
// Look: segmented Compress / Decompress switch, dashed drag & drop zone, thin red progress bar with live
// Original / Compressed sizes, and a big COMPRESS NOW button (see the design mock-up).
// Under the button there is a small option row: Turbo / Fast / Balanced / Max, Verify, + Folder, Save to.
// v18.38: mode chips map to the engine modes  Turbo = -z (LZ+Huffman, fastest), Fast = -f, Balanced = -z0 (default:
// smaller than xz -9e / brotli -11 and faster than both), Max = -m (best ratio, slow).
//
// Engine: exactly the same job runner as p3cli and 3P-App (p3io.hpp -> p3::compress_any / p3::restore_any).
// Behaviour:
//   * drop or browse one or more files / folders; a folder is packed into one solid .3pa archive
//   * if everything you drop is a .3p / .3pa archive the window switches to Decompress by itself
//   * several items are processed one after the other, the bar shows the overall progress
//   * Cancel (button / Esc) stops safely; closing the window while busy asks first
#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#ifndef WINVER
#define WINVER 0x0601
#endif
#include <windows.h>
#include <objbase.h>
#include <objidl.h>
#include <shellapi.h>
#include <shlobj.h>
#include <commdlg.h>
#include <algorithm>
using std::min;
using std::max;
#include <gdiplus.h>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>
#include "engine3p.hpp"
#include "p3io.hpp"

#ifdef _MSC_VER
#pragma comment(lib, "gdiplus.lib")
#pragma comment(lib, "comdlg32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#endif

namespace {

typedef uint64_t u64;
namespace fs = std::filesystem;

const wchar_t* kAppTitle = L"KCP Studio File Compressor";
const UINT WM_JOB_PROGRESS = WM_APP + 1;
const UINT WM_JOB_DONE     = WM_APP + 2;

// ------------------------------------------------------------------ colours (dark theme)
using Gdiplus::Color;
const Color cBg(255, 30, 30, 30);
const Color cPanel(255, 38, 38, 38);
const Color cPanelHover(255, 44, 44, 44);
const Color cBorder(255, 62, 62, 62);
const Color cText(255, 238, 238, 238);
const Color cSubText(255, 140, 140, 140);
const Color cDash(255, 168, 168, 168);
const Color cDashHover(255, 214, 120, 128);
const Color cRed1(255, 124, 34, 44), cRed2(255, 92, 24, 33);          // selected tab / button gradient
const Color cRedHot1(255, 150, 42, 54), cRedHot2(255, 112, 30, 41);   // hover
const Color cRedOff1(255, 74, 40, 44), cRedOff2(255, 62, 34, 38);     // disabled look
const Color cBarTrack(255, 58, 58, 58);
const Color cBar1(255, 150, 28, 34), cBar2(255, 208, 52, 58);
const Color cOk(255, 126, 200, 138), cErr(255, 235, 112, 112);

struct Item { fs::path path; bool folder = false; u64 size = 0; };
struct Job  { bool compress; int mode; bool verify; std::vector<Item> items; fs::path outDir; };
// Result of a finished job, posted from the worker thread to the window.
struct DoneInfo {
    int status = 0;                 // 0 = ok, 1 = cancelled, 2 = error
    std::wstring message;
    u64 totalIn = 0, totalOut = 0;
    size_t doneCount = 0;
    fs::path lastOut;
    bool compress = true;
};

enum Hit { H_NONE = 0, H_TAB_C, H_TAB_D, H_DROP, H_BTN, H_STATUS, H_TURBO, H_FAST, H_BAL, H_MAX, H_VERIFY, H_FOLDER, H_OUT, H_OUTX };

struct Chip { int id; RECT r; std::wstring text; bool active; };

// All window state: selection, mode, options, job progress and layout.
struct App {
    HWND hwnd = nullptr;
    ULONG_PTR gdiToken = 0;
    float scale = 1.0f;

    // state
    bool decompress = false;
    bool busy = false;
    int mode = 2;                    // 0 Turbo, 1 Fast, 2 Balanced (default), 3 Max
    bool verify = false;
    std::vector<Item> items;
    fs::path outDir;
    u64 totalIn = 0, archiveInfoOut = 0;
    std::wstring status; bool statusErr = false; fs::path lastOut; bool done = false;
    u64 finalOut = 0;

    // live progress (written by worker, read by UI)
    std::atomic<u64> progressPpm{0}, curOut{0}, doneOut{0};
    std::atomic<bool> cancel{false};
    HANDLE thread = nullptr;

    // interaction
    int hover = H_NONE, pressed = H_NONE;

    // layout (physical pixels)
    RECT rTabBar{}, rTabC{}, rTabD{}, rDrop{}, rBar{}, rLabels{}, rBtn{}, rStatus{};
    int chipY = 0, chipH = 0, chipCx = 0;
    std::vector<Chip> chips;
} g;

// ------------------------------------------------------------------ helpers
int S(int v) { return (int)(v * g.scale + 0.5f); }
// Scale a size by the monitor's DPI factor.
float Sf(float v) { return v * g.scale; }
// True if point (x, y) is inside r.
bool inRect(const RECT& r, int x, int y) { POINT p = {x, y}; return PtInRect(&r, p) != 0; }
// Ask Windows to repaint the window.
void invalidate() { if (g.hwnd) InvalidateRect(g.hwnd, nullptr, FALSE); }

// UTF-8 to UTF-16 for the Windows API.
std::wstring widen(const std::string& s) {
    if (s.empty()) return std::wstring();
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0);
    std::wstring w((size_t)n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), &w[0], n);
    return w;
}
// ASCII to UTF-16.
std::wstring ascii(const char* s) { std::wstring w; while (*s) w += (wchar_t)(unsigned char)*s++; return w; }

// Human-readable size: B, KB, MB, GB.
std::wstring fmtSize(u64 bytes) {
    if (bytes == 0) return L"0 B";
    static const char* unit[] = {"B", "KB", "MB", "GB", "TB"};
    double v = (double)bytes; int u = 0;
    while (v >= 1024.0 && u < 4) { v /= 1024.0; u++; }
    char buf[48];
    if (u == 0) std::snprintf(buf, sizeof buf, "%llu B", (unsigned long long)bytes);
    else if (v >= 100.0) std::snprintf(buf, sizeof buf, "%.0f %s", v, unit[u]);
    else std::snprintf(buf, sizeof buf, "%.1f %s", v, unit[u]);
    return ascii(buf);
}

// True if a file name looks like a 3P archive (.3p / .3pa).
bool isArchiveName(const fs::path& p) {
    std::wstring e = p.extension().wstring();
    for (auto& c : e) c = (wchar_t)towlower(c);
    return e == L".3p" || e == L".3pa";
}

// Forget the selected files and folder.
void clearSelection() {
    g.items.clear(); g.totalIn = 0; g.archiveInfoOut = 0; g.done = false; g.status.clear(); g.statusErr = false;
    g.progressPpm = 0; g.curOut = 0; g.doneOut = 0; g.finalOut = 0;
}

// Show a status line (red when err).
void setStatus(const std::wstring& s, bool err) { g.status = s; g.statusErr = err; g.lastOut.clear(); }

// Replace the selection with the given paths (drop or browse).
void setSelection(const std::vector<fs::path>& paths) {
    if (g.busy) return;
    clearSelection();
    std::vector<Item> files, archives;
    bool skipped = false;
    for (const fs::path& p : paths) {
        std::error_code ec;
        Item it; it.path = p;
        if (fs::is_directory(p, ec)) {
            fs::path clean = p.lexically_normal();
            if (clean.filename().empty()) clean = clean.parent_path();
            u64 bytes = 0; size_t count = 0;
            if (!p3::scan_directory(clean, bytes, count) || count == 0) { skipped = true; continue; }
            it.path = clean; it.folder = true; it.size = bytes; files.push_back(it);
        } else if (fs::is_regular_file(p, ec)) {
            it.size = (u64)fs::file_size(p, ec);
            if (isArchiveName(p)) archives.push_back(it); else files.push_back(it);
        } else skipped = true;
    }
    if (!archives.empty() && files.empty()) {            // only archives -> Decompress
        g.decompress = true; g.items = archives;
        for (auto& it : g.items) {
            p3::Result r = p3::inspect_file(it.path);
            if (r.status != p3::Status::Ok) { clearSelection(); setStatus(L"\"" + it.path.filename().wstring() + L"\" is not a valid 3P archive.", true); invalidate(); return; }
            g.archiveInfoOut += r.outSize;
        }
    } else if (!files.empty()) {                         // normal files / folders -> Compress
        g.decompress = false; g.items = files;
        if (!archives.empty()) setStatus(L"Archives were ignored: switch to Decompress to extract them.", false);
    } else {
        setStatus(skipped ? L"Nothing usable was selected (empty folder or unreadable path)." : L"Nothing selected.", true);
        invalidate(); return;
    }
    for (auto& it : g.items) g.totalIn += it.size;
    invalidate();
}

// ------------------------------------------------------------------ dialogs
void browseFiles() {
    if (g.busy) return;
    std::vector<wchar_t> buf(65536, 0);
    OPENFILENAMEW ofn; ZeroMemory(&ofn, sizeof ofn);
    ofn.lStructSize = sizeof ofn; ofn.hwndOwner = g.hwnd; ofn.lpstrFile = buf.data(); ofn.nMaxFile = (DWORD)buf.size();
    if (g.decompress) {
        ofn.lpstrFilter = L"3P archives (*.3p;*.3pa)\0*.3p;*.3pa\0All files (*.*)\0*.*\0";
        ofn.lpstrTitle = L"Choose 3P archives to extract";
    } else {
        ofn.lpstrFilter = L"All files (*.*)\0*.*\0";
        ofn.lpstrTitle = L"Choose files to compress";
    }
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_EXPLORER | OFN_HIDEREADONLY | OFN_ALLOWMULTISELECT;
    if (!GetOpenFileNameW(&ofn)) return;
    std::vector<fs::path> out;
    const wchar_t* p = buf.data();
    std::wstring first = p; p += first.size() + 1;
    if (*p == 0) out.push_back(fs::path(first));         // a single file: full path
    else { while (*p) { std::wstring name = p; out.push_back(fs::path(first) / name); p += name.size() + 1; } }
    setSelection(out);
}

// Show the folder picker; false if the user cancels.
bool pickFolder(const wchar_t* title, fs::path& result) {
    BROWSEINFOW bi; ZeroMemory(&bi, sizeof bi);
    bi.hwndOwner = g.hwnd; bi.lpszTitle = title; bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE;
    PIDLIST_ABSOLUTE pidl = SHBrowseForFolderW(&bi);
    if (!pidl) return false;
    wchar_t path[MAX_PATH * 4] = {0};
    bool ok = SHGetPathFromIDListW(pidl, path) != FALSE;
    CoTaskMemFree(pidl);
    if (ok) result = fs::path(std::wstring(path));
    return ok;
}

// Let the user pick a folder to compress.
void addFolder() {
    if (g.busy) return;
    fs::path f;
    if (pickFolder(L"Choose a folder to pack into one solid .3pa archive", f)) setSelection(std::vector<fs::path>(1, f));
}

// Let the user pick where results are saved.
void chooseOutDir() {
    if (g.busy) return;
    fs::path f;
    if (pickFolder(L"Choose where the results are saved", f)) { g.outDir = f; invalidate(); }
}

// Open Explorer with the last result selected.
void showInFolder() {
    if (g.lastOut.empty()) return;
    std::wstring arg = L"/select,\"" + g.lastOut.wstring() + L"\"";
    ShellExecuteW(nullptr, L"open", L"explorer.exe", arg.c_str(), nullptr, SW_SHOWNORMAL);
}

// ------------------------------------------------------------------ worker thread
DWORD WINAPI jobThread(LPVOID param) {
    Job* job = (Job*)param;
    DoneInfo* di = new DoneInfo();
    di->compress = job->compress;
    p3::Options opt; opt.verify = job->verify;
    switch (job->mode) {                                           // same switches as p3cli -z / -f / -z0 / -m
    case 0: opt.fast = true; opt.turbo = 2; break;
    case 1: opt.fast = true; break;
    case 2: opt.fast = false; opt.balanced = true; break;
    default: opt.fast = false; break;
    }
    MEMORYSTATUSEX ms; ms.dwLength = sizeof ms;
    if (GlobalMemoryStatusEx(&ms)) {
        u64 budget = (u64)(ms.ullAvailPhys * 0.6);
        opt.memoryBudget = budget < ((u64)600 << 20) ? ((u64)600 << 20) : budget;
    }
    const size_t n = job->items.size();
    for (size_t i = 0; i < n; i++) {
        if (g.cancel.load()) { di->status = 1; break; }
        DWORD lastPost = 0;
        p3::ProgressFn prog = [&](double f, p3::u64 out) -> bool {
            g.progressPpm = (u64)(((double)i + f) / (double)n * 1000000.0);
            g.curOut = out;
            DWORD now = GetTickCount();
            if (lastPost == 0 || now - lastPost >= 100 || f >= 1.0) { lastPost = now; PostMessageW(g.hwnd, WM_JOB_PROGRESS, 0, 0); }
            return !g.cancel.load();
        };
        p3::Result r;
        try { r = p3io::run(job->compress, job->items[i].path, job->outDir, opt, prog); }
        catch (const std::exception& e) { r.status = p3::Status::IoError; r.message = e.what(); }
        catch (...) { r.status = p3::Status::IoError; r.message = "unexpected error"; }
        if (r.status == p3::Status::Ok) {
            di->totalIn += r.inSize; di->totalOut += r.outSize; di->lastOut = r.outPath; di->doneCount = i + 1;
            g.doneOut = di->totalOut; g.curOut = 0;
        } else if (r.status == p3::Status::Cancelled) { di->status = 1; break; }
        else {
            di->status = 2;
            di->message = job->items[i].path.filename().wstring() + L": " + widen(r.message);
            break;
        }
    }
    delete job;
    PostMessageW(g.hwnd, WM_JOB_DONE, 0, (LPARAM)di);
    return 0;
}

// Start compressing or restoring the selection on a worker thread.
void startJob() {
    if (g.busy) return;
    if (g.items.empty()) { browseFiles(); return; }
    Job* job = new Job{!g.decompress, g.mode, g.verify, g.items, g.outDir};
    g.cancel = false; g.progressPpm = 0; g.curOut = 0; g.doneOut = 0; g.finalOut = 0; g.done = false; g.status.clear();
    g.busy = true;
    g.thread = CreateThread(nullptr, 0, jobThread, job, 0, nullptr);
    if (!g.thread) { delete job; g.busy = false; setStatus(L"Could not start the worker thread.", true); }
    invalidate();
}

// Ask the running job to stop.
void cancelJob() {
    if (!g.busy) return;
    g.cancel = true; g.status = L"Cancelling..."; g.statusErr = false; invalidate();
}

// Job finished: show sizes or the error, and re-enable the controls.
void onDone(DoneInfo* di) {
    if (g.thread) { WaitForSingleObject(g.thread, INFINITE); CloseHandle(g.thread); g.thread = nullptr; }
    g.busy = false;
    if (di->status == 0) {
        g.done = true; g.progressPpm = 1000000; g.finalOut = di->totalOut; g.totalIn = di->totalIn;
        std::wstring name = di->lastOut.filename().wstring();
        if (di->compress) {
            double pct = di->totalIn ? 100.0 * (double)di->totalOut / (double)di->totalIn : 0.0;
            char b[48]; std::snprintf(b, sizeof b, "%.2f%%", pct);
            if (di->doneCount <= 1) g.status = L"Saved  " + name + L"    (" + ascii(b) + L" of original)  -  click to show in folder";
            else g.status = L"Compressed " + std::to_wstring(di->doneCount) + L" items    (" + ascii(b) + L" of original)  -  click to show in folder";
        } else {
            if (di->doneCount <= 1) g.status = L"Restored  " + name + L"  -  click to show in folder";
            else g.status = L"Restored " + std::to_wstring(di->doneCount) + L" items  -  click to show in folder";
        }
        g.statusErr = false; g.lastOut = di->lastOut;
    } else if (di->status == 1) {
        g.progressPpm = 0; g.curOut = 0; g.doneOut = 0; setStatus(L"Cancelled.", false);
    } else {
        g.progressPpm = 0; g.curOut = 0; g.doneOut = 0; setStatus(di->message.empty() ? L"Something went wrong." : di->message, true);
    }
    delete di;
    invalidate();
}

// ------------------------------------------------------------------ drawing helpers
void roundPath(Gdiplus::GraphicsPath& p, float x, float y, float w, float h, float r) {
    float d = r * 2.0f;
    if (d > w) d = w;
    if (d > h) d = h;
    p.AddArc(x, y, d, d, 180, 90);
    p.AddArc(x + w - d, y, d, d, 270, 90);
    p.AddArc(x + w - d, y + h - d, d, d, 0, 90);
    p.AddArc(x, y + h - d, d, d, 90, 90);
    p.CloseFigure();
}
// Fill a rounded rectangle.
void fillRound(Gdiplus::Graphics& gr, float x, float y, float w, float h, float r, const Color& c) {
    Gdiplus::GraphicsPath p; roundPath(p, x, y, w, h, r); Gdiplus::SolidBrush b(c); gr.FillPath(&b, &p);
}
// Fill a rounded rectangle with a vertical gradient.
void fillRoundGrad(Gdiplus::Graphics& gr, float x, float y, float w, float h, float r, const Color& top, const Color& bot) {
    Gdiplus::GraphicsPath p; roundPath(p, x, y, w, h, r);
    Gdiplus::LinearGradientBrush b(Gdiplus::PointF(x, y), Gdiplus::PointF(x, y + h), top, bot);
    gr.FillPath(&b, &p);
}
// Outline a rounded rectangle (optionally dashed).
void strokeRound(Gdiplus::Graphics& gr, float x, float y, float w, float h, float r, const Color& c, float pw, bool dashed = false) {
    Gdiplus::GraphicsPath p; roundPath(p, x, y, w, h, r);
    Gdiplus::Pen pen(c, pw);
    if (dashed) pen.SetDashStyle(Gdiplus::DashStyleDash);
    gr.DrawPath(&pen, &p);
}
// The UI font family, chosen once (Segoe UI or a fallback).
const Gdiplus::FontFamily* family() {
    static Gdiplus::FontFamily ff(L"Segoe UI");
    return (ff.GetLastStatus() == Gdiplus::Ok) ? &ff : Gdiplus::FontFamily::GenericSansSerif();
}
void drawText(Gdiplus::Graphics& gr, const std::wstring& t, float px, int style, const Color& col,
              float x, float y, float w, float h, Gdiplus::StringAlignment al = Gdiplus::StringAlignmentCenter) {
    Gdiplus::Font font(family(), px, style, Gdiplus::UnitPixel);
    Gdiplus::StringFormat fmt;
    fmt.SetAlignment(al); fmt.SetLineAlignment(Gdiplus::StringAlignmentCenter);
    fmt.SetTrimming(Gdiplus::StringTrimmingEllipsisCharacter); fmt.SetFormatFlags(Gdiplus::StringFormatFlagsNoWrap);
    Gdiplus::SolidBrush br(col);
    gr.DrawString(t.c_str(), (INT)t.size(), &font, Gdiplus::RectF(x, y, w, h), &fmt, &br);
}
// Width in pixels of text t at size px.
float measure(Gdiplus::Graphics& gr, const std::wstring& t, float px, int style) {
    Gdiplus::Font font(family(), px, style, Gdiplus::UnitPixel);
    Gdiplus::RectF box;
    gr.MeasureString(t.c_str(), (INT)t.size(), &font, Gdiplus::PointF(0, 0), &box);
    return box.Width;
}

// Document icon with a down arrow (drop zone)
void drawFileIcon(Gdiplus::Graphics& gr, float cx, float cy, float s, const Color& col) {
    float w = 50 * s, h = 62 * s, x = cx - w / 2 - 4 * s, y = cy - h / 2, fold = 16 * s;
    Gdiplus::GraphicsPath doc;
    doc.StartFigure();
    doc.AddLine(x + 6 * s, y, x + w - fold, y);
    doc.AddLine(x + w - fold, y, x + w, y + fold);
    doc.AddLine(x + w, y + fold, x + w, y + h - 6 * s);
    doc.AddArc(x + w - 12 * s, y + h - 12 * s, 12 * s, 12 * s, 0, 90);
    doc.AddLine(x + w - 6 * s, y + h, x + 6 * s, y + h);
    doc.AddArc(x, y + h - 12 * s, 12 * s, 12 * s, 90, 90);
    doc.AddLine(x, y + h - 6 * s, x, y + 6 * s);
    doc.AddArc(x, y, 12 * s, 12 * s, 180, 90);
    doc.CloseFigure();
    Gdiplus::Pen pen(col, 3.0f * s); pen.SetLineJoin(Gdiplus::LineJoinRound);
    gr.DrawPath(&pen, &doc);
    Gdiplus::GraphicsPath cornerPath;
    cornerPath.AddLine(x + w - fold, y, x + w - fold, y + fold);
    cornerPath.AddLine(x + w - fold, y + fold, x + w, y + fold);
    gr.DrawPath(&pen, &cornerPath);
    // arrow (halo in panel colour first so it separates from the page outline)
    float ax = x + w - 4 * s, ay = y + h - 6 * s;
    Gdiplus::PointF arrow[7] = {
        {ax - 6 * s, ay - 16 * s}, {ax + 6 * s, ay - 16 * s}, {ax + 6 * s, ay - 4 * s},
        {ax + 13 * s, ay - 4 * s}, {ax, ay + 12 * s}, {ax - 13 * s, ay - 4 * s}, {ax - 6 * s, ay - 4 * s}};
    Gdiplus::Pen halo(cPanel, 6.0f * s); halo.SetLineJoin(Gdiplus::LineJoinRound);
    gr.DrawPolygon(&halo, arrow, 7);
    Gdiplus::SolidBrush fill(col);
    gr.FillPolygon(&fill, arrow, 7);
}

// ------------------------------------------------------------------ layout
void layout(Gdiplus::Graphics& gr, int W, int H) {
    int cw = std::min(S(560), W - S(48));
    int cx = W / 2;
    int tabH = S(52), tabW = std::min(S(390), cw);
    int fixedH = tabH + S(48) + S(40) + S(8) + S(8) + S(26) + S(34) + S(54) + S(12) + S(24) + S(14) + S(32);
    int dropH = std::max(S(200), std::min(S(290), H - fixedH - S(60)));
    int total = fixedH + dropH;
    int y = std::max(S(20), (H - total) / 2);

    auto mk = [](RECT& r, int l, int t, int w, int h) { r.left = l; r.top = t; r.right = l + w; r.bottom = t + h; };
    mk(g.rTabBar, cx - tabW / 2, y, tabW, tabH);
    mk(g.rTabC, g.rTabBar.left + S(5), y + S(5), tabW / 2 - S(5), tabH - S(10));
    mk(g.rTabD, cx, y + S(5), tabW / 2 - S(5), tabH - S(10));
    y += tabH + S(48);
    mk(g.rDrop, cx - cw / 2, y, cw, dropH); y += dropH + S(40);
    mk(g.rBar, cx - cw / 2, y, cw, S(8)); y += S(8) + S(8);
    mk(g.rLabels, cx - cw / 2, y, cw, S(26)); y += S(26) + S(34);
    int bw = std::min(S(280), cw);
    mk(g.rBtn, cx - bw / 2, y, bw, S(54)); y += S(54) + S(12);
    mk(g.rStatus, cx - cw / 2, y, cw, S(24)); y += S(24) + S(14);
    g.chipY = y; g.chipH = S(32); g.chipCx = cx;

    // option chips (centered row)
    g.chips.clear();
    struct Spec { int id; std::wstring text; bool active; bool show; };
    std::wstring outTxt = g.outDir.empty() ? L"Save to: same folder" : (L"Save to: " + (g.outDir.filename().empty() ? g.outDir.wstring() : g.outDir.filename().wstring()));
    std::vector<Spec> specs = {
        {H_TURBO, L"Turbo", g.mode == 0, !g.decompress},
        {H_FAST, L"Fast", g.mode == 1, !g.decompress},
        {H_BAL, L"Balanced", g.mode == 2, !g.decompress},
        {H_MAX, L"Max", g.mode == 3, !g.decompress},
        {H_VERIFY, g.verify ? L"Verify: on" : L"Verify: off", g.verify, !g.decompress},
        {H_FOLDER, L"+ Folder", false, !g.decompress},
        {H_OUT, outTxt, !g.outDir.empty(), true},
        {H_OUTX, L"x", false, !g.outDir.empty()},
    };
    // two centered rows: modes (Turbo / Fast / Balanced / Max) on the first, Verify / + Folder / Save to on the second
    int gap = S(8), pad = S(14);
    auto placeRow = [&](const std::vector<Spec>& list, int top) {
        std::vector<Chip> row; int totalW = 0;
        for (auto& s : list) {
            if (!s.show) continue;
            float tw = measure(gr, s.text, Sf(14), Gdiplus::FontStyleRegular);
            Chip c; c.id = s.id; c.text = s.text; c.active = s.active;
            int w = (int)tw + 2 * pad; if (s.id == H_OUTX) w = g.chipH;
            c.r.left = 0; c.r.right = w; c.r.top = top; c.r.bottom = top + g.chipH;
            row.push_back(c); totalW += w + gap;
        }
        if (row.empty()) return;
        totalW -= gap;
        int x = cx - totalW / 2;
        if (x < S(8)) x = S(8);
        for (auto& c : row) { int w = c.r.right; c.r.left = x; c.r.right = x + w; x += w + gap; g.chips.push_back(c); }
    };
    std::vector<Spec> modes(specs.begin(), specs.begin() + 4), rest(specs.begin() + 4, specs.end());
    bool anyMode = false; for (auto& m : modes) anyMode |= m.show;
    placeRow(modes, g.chipY);
    placeRow(rest, anyMode ? g.chipY + g.chipH + S(8) : g.chipY);
}

// Which control is under the mouse at (mx, my).
int hitTest(int mx, int my) {
    if (inRect(g.rTabC, mx, my)) return H_TAB_C;
    if (inRect(g.rTabD, mx, my)) return H_TAB_D;
    if (inRect(g.rBtn, mx, my)) return H_BTN;
    if (inRect(g.rDrop, mx, my)) return H_DROP;
    if (!g.lastOut.empty() && inRect(g.rStatus, mx, my)) return H_STATUS;
    for (auto& c : g.chips) if (inRect(c.r, mx, my)) return c.id;
    return H_NONE;
}

// ------------------------------------------------------------------ paint
void draw(Gdiplus::Graphics& gr, int W, int H) {
    gr.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
    gr.SetTextRenderingHint(Gdiplus::TextRenderingHintAntiAliasGridFit);
    gr.SetPixelOffsetMode(Gdiplus::PixelOffsetModeHalf);
    Gdiplus::SolidBrush bg(cBg); gr.FillRectangle(&bg, 0, 0, W, H);
    layout(gr, W, H);
    const bool hasItems = !g.items.empty();

    // --- segmented control
    {
        const RECT& r = g.rTabBar;
        fillRound(gr, (float)r.left, (float)r.top, (float)(r.right - r.left), (float)(r.bottom - r.top), Sf(12), Color(255, 34, 34, 34));
        strokeRound(gr, (float)r.left + 0.5f, (float)r.top + 0.5f, (float)(r.right - r.left) - 1, (float)(r.bottom - r.top) - 1, Sf(12), cBorder, 1.0f);
        const RECT& sel = g.decompress ? g.rTabD : g.rTabC;
        fillRoundGrad(gr, (float)sel.left, (float)sel.top, (float)(sel.right - sel.left), (float)(sel.bottom - sel.top), Sf(9), cRed1, cRed2);
        auto tab = [&](const RECT& rc, const wchar_t* t, bool on, bool hot) {
            drawText(gr, t, Sf(23), Gdiplus::FontStyleRegular, on ? cText : (hot ? cText : Color(255, 214, 214, 214)),
                     (float)rc.left, (float)rc.top, (float)(rc.right - rc.left), (float)(rc.bottom - rc.top));
        };
        tab(g.rTabC, L"Compress", !g.decompress, g.hover == H_TAB_C);
        tab(g.rTabD, L"Decompress", g.decompress, g.hover == H_TAB_D);
    }

    // --- drop zone
    {
        const RECT& r = g.rDrop;
        float x = (float)r.left, y = (float)r.top, w = (float)(r.right - r.left), h = (float)(r.bottom - r.top);
        bool hot = (g.hover == H_DROP) && !g.busy;
        fillRound(gr, x, y, w, h, Sf(24), hot ? cPanelHover : cPanel);
        strokeRound(gr, x + 1.0f, y + 1.0f, w - 2, h - 2, Sf(24), hot ? cDashHover : cDash, Sf(1.6f), true);
        float cx = x + w / 2, iconY = y + h * 0.36f;
        drawFileIcon(gr, cx, iconY, g.scale, hot ? Color(255, 176, 176, 176) : Color(255, 140, 140, 140));
        float ty = iconY + Sf(58);
        if (!hasItems) {
            drawText(gr, g.decompress ? L"Drag & drop .3p archives here" : L"Drag & drop files here", Sf(24), Gdiplus::FontStyleRegular, cText, x, ty, w, Sf(34));
            drawText(gr, L"or click to browse", Sf(18), Gdiplus::FontStyleRegular, cSubText, x, ty + Sf(34), w, Sf(28));
        } else {
            std::wstring name = g.items.size() == 1 ? g.items[0].path.filename().wstring() : (std::to_wstring(g.items.size()) + L" items selected");
            if (g.items.size() == 1 && g.items[0].folder) name += L"   (folder)";
            drawText(gr, name, Sf(22), Gdiplus::FontStyleRegular, cText, x + Sf(16), ty, w - Sf(32), Sf(34));
            std::wstring sub;
            if (g.busy) sub = std::wstring(g.decompress ? L"Decompressing" : L"Compressing") + L"...";
            else sub = fmtSize(g.totalIn) + (g.decompress ? L" archive" : L"") + L"   -   click to change";
            drawText(gr, sub, Sf(17), Gdiplus::FontStyleRegular, cSubText, x + Sf(16), ty + Sf(34), w - Sf(32), Sf(28));
        }
    }

    // --- progress bar + labels
    {
        double frac = (double)g.progressPpm.load() / 1000000.0;
        if (frac < 0) frac = 0;
        if (frac > 1) frac = 1;
        const RECT& r = g.rBar;
        float x = (float)r.left, y = (float)r.top, w = (float)(r.right - r.left), h = (float)(r.bottom - r.top);
        fillRound(gr, x, y, w, h, h / 2, cBarTrack);
        float fw = (float)(w * frac);
        if (frac > 0.0 && fw < h) fw = h;
        if (frac > 0.0) {
            Gdiplus::GraphicsPath p; roundPath(p, x, y, fw, h, h / 2);
            Gdiplus::LinearGradientBrush b(Gdiplus::PointF(x, y), Gdiplus::PointF(x + std::max(fw, 1.0f), y), cBar1, cBar2);
            gr.FillPath(&b, &p);
        } else {
            fillRound(gr, x, y, h, h, h / 2, cBar1);   // small red dot at the start, like the mock-up
        }
        u64 in = g.totalIn;
        u64 outNow = g.busy ? (g.doneOut.load() + g.curOut.load()) : g.finalOut;
        std::wstring left;
        if (!g.decompress) {
            left = L"Original: " + (hasItems ? fmtSize(in) : std::wstring(L"-- KB")) + L"   |   Compressed: " +
                   ((g.busy || g.done) ? fmtSize(outNow) : std::wstring(L"-- KB"));
        } else {
            left = L"Archive: " + (hasItems ? fmtSize(in) : std::wstring(L"-- KB")) + L"   |   Restored: " +
                   (g.done ? fmtSize(g.finalOut) : (hasItems && g.archiveInfoOut ? fmtSize(g.archiveInfoOut) : std::wstring(L"-- KB")));
        }
        const RECT& lr = g.rLabels;
        float lw = (float)(lr.right - lr.left);
        drawText(gr, left, Sf(16), Gdiplus::FontStyleRegular, Color(255, 228, 228, 228), (float)lr.left, (float)lr.top, lw * 0.82f, (float)(lr.bottom - lr.top), Gdiplus::StringAlignmentNear);
        char pc[16]; std::snprintf(pc, sizeof pc, "%d%%", (int)(frac * 100.0 + 0.5));
        drawText(gr, ascii(pc), Sf(16), Gdiplus::FontStyleRegular, Color(255, 228, 228, 228), (float)lr.left + lw * 0.82f, (float)lr.top, lw * 0.18f, (float)(lr.bottom - lr.top), Gdiplus::StringAlignmentFar);
    }

    // --- main button
    {
        const RECT& r = g.rBtn;
        float x = (float)r.left, y = (float)r.top, w = (float)(r.right - r.left), h = (float)(r.bottom - r.top);
        bool hot = g.hover == H_BTN, down = g.pressed == H_BTN;
        const Color *a = &cRed1, *b = &cRed2;
        if (g.busy) { a = &cRedOff1; b = &cRedOff2; }
        else if (!hasItems) { a = &cRedOff1; b = &cRedOff2; }
        if (hot && !g.busy && hasItems) { a = &cRedHot1; b = &cRedHot2; }
        float off = down ? Sf(1.5f) : 0.0f;
        fillRoundGrad(gr, x, y + off, w, h, Sf(10), *a, *b);
        if (g.busy) strokeRound(gr, x + 0.5f, y + 0.5f + off, w - 1, h - 1, Sf(10), Color(255, 150, 60, 66), 1.2f);
        const wchar_t* label = g.busy ? L"CANCEL" : (g.decompress ? L"DECOMPRESS NOW" : L"COMPRESS NOW");
        drawText(gr, label, Sf(23), Gdiplus::FontStyleBold, hasItems || g.busy ? Color(255, 255, 255, 255) : Color(255, 190, 170, 172),
                 x, y + off, w, h);
    }

    // --- status line
    if (!g.status.empty()) {
        const RECT& r = g.rStatus;
        Color c = g.statusErr ? cErr : (g.done ? cOk : cSubText);
        drawText(gr, g.status, Sf(15), Gdiplus::FontStyleRegular, c, (float)r.left, (float)r.top, (float)(r.right - r.left), (float)(r.bottom - r.top));
    }

    // --- option chips
    for (auto& c : g.chips) {
        float x = (float)c.r.left, y = (float)c.r.top, w = (float)(c.r.right - c.r.left), h = (float)(c.r.bottom - c.r.top);
        bool hot = g.hover == c.id && !g.busy;
        bool toggle = (c.id == H_TURBO || c.id == H_FAST || c.id == H_BAL || c.id == H_MAX || c.id == H_VERIFY || c.id == H_OUT);
        if (c.active && toggle) {
            fillRoundGrad(gr, x, y, w, h, h / 2, hot ? cRedHot1 : cRed1, hot ? cRedHot2 : cRed2);
        } else {
            fillRound(gr, x, y, w, h, h / 2, hot ? cPanelHover : cPanel);
            strokeRound(gr, x + 0.5f, y + 0.5f, w - 1, h - 1, h / 2, hot ? Color(255, 110, 110, 110) : cBorder, 1.0f);
        }
        Color tc = g.busy ? Color(255, 110, 110, 110) : (c.active && toggle ? cText : Color(255, 200, 200, 200));
        drawText(gr, c.text, Sf(14), Gdiplus::FontStyleRegular, tc, x, y, w, h);
    }
}

// Draw the whole window into an off-screen buffer, then to the screen.
void paint(HDC hdc, int W, int H) {
    if (W <= 0 || H <= 0) return;
    Gdiplus::Bitmap bmp(W, H, PixelFormat32bppPARGB);
    { Gdiplus::Graphics gr(&bmp); draw(gr, W, H); }
    Gdiplus::Graphics dst(hdc);
    dst.DrawImage(&bmp, 0, 0, W, H);
}

// ------------------------------------------------------------------ actions
void setDecompress(bool d) {
    if (g.busy || g.decompress == d) return;
    g.decompress = d;
    clearSelection();                    // a selection of the other kind does not apply any more
    invalidate();
}

// Handle a click on control id.
void onClick(int id) {
    switch (id) {
    case H_TAB_C: setDecompress(false); break;
    case H_TAB_D: setDecompress(true); break;
    case H_DROP: if (!g.busy) browseFiles(); break;
    case H_BTN: if (g.busy) cancelJob(); else startJob(); break;
    case H_STATUS: showInFolder(); break;
    case H_TURBO: if (!g.busy) { g.mode = 0; invalidate(); } break;
    case H_FAST: if (!g.busy) { g.mode = 1; invalidate(); } break;
    case H_BAL: if (!g.busy) { g.mode = 2; invalidate(); } break;
    case H_MAX: if (!g.busy) { g.mode = 3; invalidate(); } break;
    case H_VERIFY: if (!g.busy) { g.verify = !g.verify; invalidate(); } break;
    case H_FOLDER: addFolder(); break;
    case H_OUT: chooseOutDir(); break;
    case H_OUTX: if (!g.busy) { g.outDir.clear(); invalidate(); } break;
    }
}

// Window procedure: paint, mouse, drag and drop, DPI changes and job messages.
LRESULT CALLBACK wndProc(HWND h, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    // Draw the whole window (double-buffered in paint()).
    case WM_PAINT: {
        PAINTSTRUCT ps; HDC dc = BeginPaint(h, &ps);
        RECT rc; GetClientRect(h, &rc);
        paint(dc, rc.right - rc.left, rc.bottom - rc.top);
        EndPaint(h, &ps); return 0; }
    case WM_ERASEBKGND: return 1;
    case WM_SIZE: invalidate(); return 0;
    case WM_GETMINMAXINFO: {
        MINMAXINFO* mm = (MINMAXINFO*)lp; mm->ptMinTrackSize.x = S(640); mm->ptMinTrackSize.y = S(660); return 0; }
    // Hover highlight and hand cursor over controls.
    case WM_MOUSEMOVE: {
        int mx = (int)(short)LOWORD(lp), my = (int)(short)HIWORD(lp);
        int hv = hitTest(mx, my);
        if (hv != g.hover) { g.hover = hv; invalidate(); }
        TRACKMOUSEEVENT t = {sizeof t, TME_LEAVE, h, 0}; TrackMouseEvent(&t);
        return 0; }
    case WM_MOUSELEAVE: g.hover = H_NONE; g.pressed = H_NONE; invalidate(); return 0;
    case WM_SETCURSOR:
        if (LOWORD(lp) == HTCLIENT && g.hover != H_NONE) { SetCursor(LoadCursor(nullptr, IDC_HAND)); return TRUE; }
        break;
    // A click counts only if the button is released over the control it was pressed on.
    case WM_LBUTTONDOWN: {
        int mx = (int)(short)LOWORD(lp), my = (int)(short)HIWORD(lp);
        g.pressed = hitTest(mx, my); if (g.pressed != H_NONE) SetCapture(h);
        SetFocus(h); invalidate(); return 0; }
    case WM_LBUTTONUP: {
        int mx = (int)(short)LOWORD(lp), my = (int)(short)HIWORD(lp);
        int was = g.pressed; g.pressed = H_NONE;
        if (was != H_NONE) ReleaseCapture();
        invalidate();
        if (was != H_NONE && hitTest(mx, my) == was) onClick(was);
        return 0; }
    // Ctrl+O browse, Enter start, Esc cancel.
    case WM_KEYDOWN:
        if (wp == 'O' && (GetKeyState(VK_CONTROL) & 0x8000)) { browseFiles(); return 0; }
        if (wp == VK_RETURN && !g.busy) { startJob(); return 0; }
        if (wp == VK_ESCAPE && g.busy) { cancelJob(); return 0; }
        break;
    // Files and folders dropped onto the window become the selection.
    case WM_DROPFILES: {
        HDROP drop = (HDROP)wp;
        UINT count = DragQueryFileW(drop, 0xFFFFFFFF, nullptr, 0);
        std::vector<fs::path> paths;
        for (UINT i = 0; i < count; i++) {
            UINT need = DragQueryFileW(drop, i, nullptr, 0);
            if (need == 0 || need >= 32768u) continue;
            std::wstring p(need + 1, L'\0');
            if (DragQueryFileW(drop, i, &p[0], need + 1)) { p.resize(need); paths.push_back(fs::path(p)); }
        }
        DragFinish(drop);
        if (!paths.empty()) setSelection(paths);
        return 0; }
    // Messages posted by the worker thread.
    case WM_JOB_PROGRESS: invalidate(); return 0;
    case WM_JOB_DONE: onDone((DoneInfo*)lp); return 0;
    // Closing during a job: ask, cancel the job and wait for the worker before the window goes.
    case WM_CLOSE:
        if (g.busy) {
            if (MessageBoxW(h, L"A job is still running. Cancel it and quit?", kAppTitle, MB_YESNO | MB_ICONQUESTION) != IDYES) return 0;
            g.cancel = true;
            if (g.thread) { WaitForSingleObject(g.thread, INFINITE); CloseHandle(g.thread); g.thread = nullptr; }
            g.busy = false;
        }
        { MSG dm; while (PeekMessageW(&dm, h, WM_JOB_DONE, WM_JOB_DONE, PM_REMOVE)) delete (DoneInfo*)dm.lParam; }
        DestroyWindow(h); return 0;
    case WM_DESTROY: PostQuitMessage(0); return 0;
    }
    return DefWindowProcW(h, msg, wp, lp);
}

// Ask Windows 10/11 for a dark title bar.
void setDarkTitleBar(HWND h) {
    HMODULE dwm = LoadLibraryW(L"dwmapi.dll");
    if (!dwm) return;
    typedef HRESULT(WINAPI * SetAttr)(HWND, DWORD, LPCVOID, DWORD);
    SetAttr fn = reinterpret_cast<SetAttr>(reinterpret_cast<void*>(GetProcAddress(dwm, "DwmSetWindowAttribute")));   // through void*: no function-type cast warning
    BOOL on = TRUE;
    if (fn) { if (FAILED(fn(h, 20, &on, sizeof on))) fn(h, 19, &on, sizeof on); }
    FreeLibrary(dwm);
}

// Turn on per-monitor DPI awareness so text stays sharp.
void enableDpiAwareness() {
    HMODULE u = GetModuleHandleW(L"user32.dll");
    if (!u) return;
    typedef BOOL(WINAPI * Fn)();
    Fn fn = reinterpret_cast<Fn>(reinterpret_cast<void*>(GetProcAddress(u, "SetProcessDPIAware")));
    if (fn) fn();
}

} // namespace

// Program entry: create the window and run the message loop.
int WINAPI wWinMain(HINSTANCE inst, HINSTANCE, PWSTR, int show) {
    enableDpiAwareness();
    HRESULT comHr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    Gdiplus::GdiplusStartupInput gsi;
    Gdiplus::GdiplusStartup(&g.gdiToken, &gsi, nullptr);

    HDC screen = GetDC(nullptr);
    g.scale = (float)GetDeviceCaps(screen, LOGPIXELSX) / 96.0f;
    ReleaseDC(nullptr, screen);

    WNDCLASSEXW wc; ZeroMemory(&wc, sizeof wc);
    wc.cbSize = sizeof wc; wc.lpfnWndProc = wndProc; wc.hInstance = inst; wc.lpszClassName = L"KcpStudioCompressorWindow";
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wc.hIcon = (HICON)LoadImageW(inst, MAKEINTRESOURCEW(1), IMAGE_ICON, 0, 0, LR_DEFAULTSIZE | LR_SHARED);
    wc.hIconSm = wc.hIcon;
    RegisterClassExW(&wc);

    DWORD style = WS_OVERLAPPEDWINDOW;
    RECT rc = {0, 0, S(1000), S(720)};
    AdjustWindowRectEx(&rc, style, FALSE, WS_EX_ACCEPTFILES);
    int w = rc.right - rc.left, hgt = rc.bottom - rc.top;
    int x = (GetSystemMetrics(SM_CXSCREEN) - w) / 2, y = (GetSystemMetrics(SM_CYSCREEN) - hgt) / 2;
    if (x < 0) x = 0;
    if (y < 0) y = 0;
    g.hwnd = CreateWindowExW(WS_EX_ACCEPTFILES, wc.lpszClassName, kAppTitle, style, x, y, w, hgt, nullptr, nullptr, inst, nullptr);
    if (!g.hwnd) { Gdiplus::GdiplusShutdown(g.gdiToken); if (SUCCEEDED(comHr)) CoUninitialize(); return 1; }
    setDarkTitleBar(g.hwnd);
    DragAcceptFiles(g.hwnd, TRUE);
    ShowWindow(g.hwnd, show);
    UpdateWindow(g.hwnd);

    // files passed on the command line / "Open with" / dropped on the .exe
    int argc = 0; LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (argv && argc > 1) { std::vector<fs::path> a; for (int i = 1; i < argc; i++) a.push_back(fs::path(std::wstring(argv[i]))); setSelection(a); }
    if (argv) LocalFree(argv);

    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) { TranslateMessage(&msg); DispatchMessageW(&msg); }
    Gdiplus::GdiplusShutdown(g.gdiToken);
    if (SUCCEEDED(comHr)) CoUninitialize();
    return (int)msg.wParam;
}
