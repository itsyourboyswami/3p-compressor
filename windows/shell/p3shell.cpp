// Copyright (c) 2025-2026 Pankaj KC. All rights reserved. Proprietary - see LICENSE.
// p3shell.cpp - Windows Explorer integration for 3P ("3P-Shell.exe").
//
// Right-click menu entries (per user, no administrator rights needed):
//   any file or folder      -> "Compress to 3P"       file.ext -> file.3p,  folder -> folder.3pa (next to it)
//   a .3p or .3pa file      -> "Extract here (3P)"    restores the original file or folder next to it
//   double-click on a .3p   -> the same as "Extract here"
//
// Command line:
//   3P-Shell.exe /install          add the menu entries and the .3p / .3pa file type (current user)
//   3P-Shell.exe /uninstall        remove them again
//   3P-Shell.exe c "<path>"        compress a file or folder (what the menu runs)
//   3P-Shell.exe x "<path>"        extract a .3p / .3pa (what the menu runs)
//
// A job shows a small progress window (only if it takes longer than half a second) with a Cancel button.
// Errors are shown in a message box; a cancelled or failed job leaves no partial output behind.
#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <commctrl.h>
#include <shlobj.h>
#include <shellapi.h>

#include <atomic>
#include <string>

#include "engine3p.hpp"
#include "p3io.hpp"

namespace fs = std::filesystem;

namespace {

const wchar_t* kTitle = L"3P Compressor";
constexpr UINT WM_JOB_PROGRESS = WM_APP + 1;     // posted by the worker: progress changed
constexpr UINT WM_JOB_DONE = WM_APP + 2;         // posted by the worker: job finished
constexpr int ID_CANCEL = 100;                    // the Cancel button
constexpr UINT_PTR ID_SHOW_TIMER = 1;             // shows the window after 500 ms

// State shared between the window (main thread) and the worker thread.
struct Job {
    bool compress = true;                         // true = compress, false = extract
    fs::path input;                               // the file or folder the user right-clicked
    p3::Result result;                            // filled in by the worker
    std::atomic<bool> cancel{false};              // set by Cancel / closing the window
    std::atomic<int> permille{0};                 // progress 0..1000
    HWND wnd = nullptr, bar = nullptr, label = nullptr, button = nullptr;
};
Job g_job;

// ------------------------------------------------------------------ registry (HKEY_CURRENT_USER\Software\Classes)

// Write one string value; the key is created if needed. name == nullptr writes the (Default) value.
bool set_value(const std::wstring& key, const wchar_t* name, const std::wstring& value) {
    HKEY h = nullptr;
    const std::wstring full = L"Software\\Classes\\" + key;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, full.c_str(), 0, nullptr, 0, KEY_SET_VALUE, nullptr, &h, nullptr) != ERROR_SUCCESS) return false;
    const LONG rc = RegSetValueExW(h, name, 0, REG_SZ, reinterpret_cast<const BYTE*>(value.c_str()), (DWORD)((value.size() + 1) * sizeof(wchar_t)));
    RegCloseKey(h);
    return rc == ERROR_SUCCESS;
}

// Delete a key and everything under it (missing keys are fine).
void delete_tree(const std::wstring& key) {
    const std::wstring full = L"Software\\Classes\\" + key;
    RegDeleteTreeW(HKEY_CURRENT_USER, full.c_str());
}

// Full path of this program, for the menu commands and icons.
std::wstring self_path() {
    wchar_t buf[MAX_PATH * 2];
    const DWORD n = GetModuleFileNameW(nullptr, buf, (DWORD)(sizeof buf / sizeof buf[0]));
    return std::wstring(buf, n);
}

// One menu entry: label, icon and the command Explorer runs ("%1" = the clicked item).
bool add_verb(const std::wstring& base, const std::wstring& verb, const std::wstring& label, const std::wstring& icon,
              const std::wstring& command, const wchar_t* appliesTo = nullptr) {
    const std::wstring k = base + L"\\shell\\" + verb;
    bool ok = set_value(k, L"MUIVerb", label) && set_value(k, L"Icon", icon) && set_value(k + L"\\command", nullptr, command);
    if (ok && appliesTo) ok = set_value(k, L"AppliesTo", appliesTo);    // hide the entry where it makes no sense
    return ok;
}

// /install: menu entries for files and folders, plus the .3p / .3pa file type with its icon and "Extract here".
int install() {
    const std::wstring exe = self_path(), q = L"\"" + exe + L"\"", icon = exe + L",0";
    const std::wstring compressCmd = q + L" c \"%1\"", extractCmd = q + L" x \"%1\"";
    bool ok = true;
    // "Compress to 3P" on every file except .3p / .3pa, and on every folder
    ok &= add_verb(L"*", L"3P.Compress", L"Compress to 3P", icon, compressCmd,
                   L"NOT System.FileExtension:=.3p AND NOT System.FileExtension:=.3pa");
    ok &= add_verb(L"Directory", L"3P.Compress", L"Compress to 3P", icon, compressCmd);
    // the file type: icon, name, and "Extract here" as the default action (double-click)
    for (const wchar_t* ext : {L".3p", L".3pa"}) {
        const std::wstring progId = std::wstring(L"3P.Archive") + (ext[3] == L'a' ? L"Folder" : L"");
        ok &= set_value(ext, nullptr, progId);
        ok &= set_value(progId, nullptr, ext[3] == L'a' ? L"3P folder archive" : L"3P compressed file");
        ok &= set_value(progId + L"\\DefaultIcon", nullptr, icon);
        ok &= add_verb(progId, L"open", L"Extract here (3P)", icon, extractCmd);
        ok &= set_value(progId + L"\\shell", nullptr, L"open");
        // also on SystemFileAssociations, so the entry stays even if another program takes over the extension
        ok &= add_verb(std::wstring(L"SystemFileAssociations\\") + ext, L"3P.Extract", L"Extract here (3P)", icon, extractCmd);
    }
    SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, nullptr, nullptr);   // let Explorer see the change now
    MessageBoxW(nullptr, ok ? L"3P is now in the right-click menu of files and folders.\n\nWindows 11: it is under \"Show more options\" (or Shift+F10)."
                            : L"Some menu entries could not be written to the registry.", kTitle, ok ? MB_ICONINFORMATION : MB_ICONWARNING);
    return ok ? 0 : 1;
}

// /uninstall: remove everything /install wrote.
int uninstall() {
    delete_tree(L"*\\shell\\3P.Compress");
    delete_tree(L"Directory\\shell\\3P.Compress");
    for (const wchar_t* ext : {L".3p", L".3pa"}) delete_tree(std::wstring(L"SystemFileAssociations\\") + ext + L"\\shell\\3P.Extract");
    delete_tree(L"3P.Archive");
    delete_tree(L"3P.ArchiveFolder");
    // the extension keys are removed only if they still point at 3P
    for (const wchar_t* ext : {L".3p", L".3pa"}) {
        wchar_t val[64] = {0}; DWORD sz = sizeof val;
        const std::wstring full = std::wstring(L"Software\\Classes\\") + ext;
        if (RegGetValueW(HKEY_CURRENT_USER, full.c_str(), nullptr, RRF_RT_REG_SZ, nullptr, val, &sz) == ERROR_SUCCESS &&
            std::wstring(val).rfind(L"3P.Archive", 0) == 0)
            delete_tree(ext);
    }
    SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, nullptr, nullptr);
    MessageBoxW(nullptr, L"3P was removed from the right-click menu.", kTitle, MB_ICONINFORMATION);
    return 0;
}

// ------------------------------------------------------------------ the job and its progress window

// Worker thread: runs the job next to the input file; the result goes back to the window.
DWORD WINAPI worker(LPVOID) {
    p3::Options opt;                              // defaults: Fast mode, all cores, verify off
    p3::ProgressFn prog = [](double f, p3::u64) -> bool {
        g_job.permille.store((int)(f * 1000.0));
        PostMessageW(g_job.wnd, WM_JOB_PROGRESS, 0, 0);
        return !g_job.cancel.load();              // false = stop; the engine removes its partial output
    };
    try {
        g_job.result = p3io::run(g_job.compress, g_job.input, fs::path(), opt, prog);
    } catch (const std::exception& e) {
        g_job.result.status = p3::Status::IoError; g_job.result.message = e.what();
    }
    PostMessageW(g_job.wnd, WM_JOB_DONE, 0, 0);
    return 0;
}

// Message box text for a failed job.
std::wstring error_text(const p3::Result& r) {
    std::wstring w = g_job.compress ? L"Could not compress\n" : L"Could not extract\n";
    w += g_job.input.wstring() + L"\n\n";
    w += p3::detail::from_utf8(r.message).wstring();
    return w;
}

// Progress window: label, progress bar and Cancel button.
LRESULT CALLBACK wnd_proc(HWND h, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_TIMER:                                // still running after 500 ms: show the window
        KillTimer(h, ID_SHOW_TIMER);
        ShowWindow(h, SW_SHOWNORMAL);
        return 0;
    case WM_JOB_PROGRESS:
        SendMessageW(g_job.bar, PBM_SETPOS, (WPARAM)g_job.permille.load(), 0);
        return 0;
    case WM_COMMAND:
        if (LOWORD(wp) == ID_CANCEL) {            // Cancel: ask the worker to stop
            g_job.cancel.store(true);
            EnableWindow(g_job.button, FALSE);
            SetWindowTextW(g_job.label, L"Cancelling...");
        }
        return 0;
    case WM_CLOSE:                                // closing the window cancels the job; it ends at WM_JOB_DONE
        g_job.cancel.store(true);
        return 0;
    case WM_JOB_DONE: {
        const p3::Result& r = g_job.result;
        ShowWindow(h, SW_HIDE);
        if (r.status != p3::Status::Ok && r.status != p3::Status::Cancelled)
            MessageBoxW(nullptr, error_text(r).c_str(), kTitle, MB_ICONERROR);
        else if (r.status == p3::Status::Ok)      // tell Explorer a new item appeared, so it shows at once
            SHChangeNotify(SHCNE_CREATE, SHCNF_PATHW | SHCNF_FLUSHNOWAIT, r.outPath.wstring().c_str(), nullptr);
        DestroyWindow(h);
        return 0;
    }
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(h, msg, wp, lp);
}

// Run one compress / extract job with the progress window; returns the process exit code.
int run_job(HINSTANCE inst, bool compress, const fs::path& input) {
    g_job.compress = compress; g_job.input = input;
    INITCOMMONCONTROLSEX icc = {sizeof icc, ICC_PROGRESS_CLASS}; InitCommonControlsEx(&icc);

    WNDCLASSW wc = {};
    wc.lpfnWndProc = wnd_proc; wc.hInstance = inst; wc.lpszClassName = L"P3ShellProgress";
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW); wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    wc.hIcon = LoadIconW(inst, MAKEINTRESOURCEW(1));
    RegisterClassW(&wc);

    // window: 440 x 150 at the centre of the screen, hidden until the timer fires
    const int W = 440, H = 150;
    const int x = (GetSystemMetrics(SM_CXSCREEN) - W) / 2, y = (GetSystemMetrics(SM_CYSCREEN) - H) / 2;
    const std::wstring caption = std::wstring(compress ? L"Compressing - " : L"Extracting - ") + input.filename().wstring();
    g_job.wnd = CreateWindowExW(WS_EX_TOOLWINDOW, wc.lpszClassName, caption.c_str(), WS_CAPTION | WS_SYSMENU,
                                x, y, W, H, nullptr, nullptr, inst, nullptr);
    if (!g_job.wnd) return 3;
    HFONT font = (HFONT)GetStockObject(DEFAULT_GUI_FONT);
    const std::wstring text = std::wstring(compress ? L"Compressing " : L"Extracting ") + input.filename().wstring();
    g_job.label = CreateWindowW(L"STATIC", text.c_str(), WS_CHILD | WS_VISIBLE | SS_ENDELLIPSIS, 16, 14, W - 48, 20, g_job.wnd, nullptr, inst, nullptr);
    g_job.bar = CreateWindowW(PROGRESS_CLASSW, nullptr, WS_CHILD | WS_VISIBLE, 16, 40, W - 48, 18, g_job.wnd, nullptr, inst, nullptr);
    g_job.button = CreateWindowW(L"BUTTON", L"Cancel", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, W - 124, 70, 92, 28, g_job.wnd, (HMENU)(INT_PTR)ID_CANCEL, inst, nullptr);
    for (HWND c : {g_job.label, g_job.button}) SendMessageW(c, WM_SETFONT, (WPARAM)font, TRUE);
    SendMessageW(g_job.bar, PBM_SETRANGE32, 0, 1000);
    SetTimer(g_job.wnd, ID_SHOW_TIMER, 500, nullptr);

    // start the worker, then run the message loop until the window is destroyed
    HANDLE th = CreateThread(nullptr, 0, worker, nullptr, 0, nullptr);
    if (!th) { DestroyWindow(g_job.wnd); MessageBoxW(nullptr, L"Could not start the job.", kTitle, MB_ICONERROR); return 3; }
    MSG m;
    while (GetMessageW(&m, nullptr, 0, 0) > 0) { TranslateMessage(&m); DispatchMessageW(&m); }
    WaitForSingleObject(th, INFINITE);
    CloseHandle(th);
    const p3::Status s = g_job.result.status;
    return s == p3::Status::Ok ? 0 : (s == p3::Status::Cancelled ? 2 : 1);
}

}  // namespace

// Program entry: /install, /uninstall, or a job from the right-click menu.
int WINAPI wWinMain(HINSTANCE inst, HINSTANCE, PWSTR, int) {
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (!argv) return 1;
    const std::wstring cmd = argc > 1 ? argv[1] : L"";
    int rc;
    if (cmd == L"/install") rc = install();
    else if (cmd == L"/uninstall") rc = uninstall();
    else if ((cmd == L"c" || cmd == L"x") && argc > 2) rc = run_job(inst, cmd == L"c", fs::path(std::wstring(argv[2])));
    else {
        MessageBoxW(nullptr, L"Usage:\n  3P-Shell.exe /install\n  3P-Shell.exe /uninstall\n  3P-Shell.exe c \"file or folder\"\n  3P-Shell.exe x \"file.3p\"",
                    kTitle, MB_ICONINFORMATION);
        rc = 1;
    }
    LocalFree(argv);
    return rc;
}
