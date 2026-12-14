# 3P Compressor for Windows

← [Back to main README](../README.md)

## Install (from a release zip)
1. Unzip `3P-Compressor-<version>-windows-x64.zip` anywhere.
2. Desktop app: run `dist\KCP-Studio.exe` (drag files in, choose a mode, Compress / Decompress).
3. Right-click menu (optional): run `shell\install.bat`. It copies the programs to `%LOCALAPPDATA%\Programs\3P`
   (no administrator rights needed) and adds **Compress to 3P** to files and folders and **Extract here (3P)** to
   `.3p` files. `shell\uninstall.bat` removes it again.
4. Command line: `dist\p3cli.exe` (add its folder to PATH to use it anywhere).

The programs are single static executables: no installer, DLLs or Visual C++ runtime needed. Windows 7 or newer, 64-bit.

## Build from source
From the `windows` folder, run `build.bat` (double-click works). It needs either
- MSVC: run it in the "x64 Native Tools Command Prompt for VS 2019/2022", or
- MinGW-w64 g++ (MSYS2 UCRT64 or winlibs) on PATH.

Output: `windows\dist\KCP-Studio.exe`, `p3cli.exe`, `3P-Shell.exe`. Targets: `build.bat [deploy|cli|studio|shell|clean]`.
